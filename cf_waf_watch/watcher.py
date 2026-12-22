"""The main loop: which window to check next, and what to remember about it."""

import json
import logging
import math
import os
import threading
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

from .cloudflare import Cloudflare, CloudflareError, Rows, Window, iso
from .config import Config
from .detect import MAX_ALERTS, cap, host_spike_alerts, ip_spike_alert, ip_spikes, waf_alerts
from .notify import Alert, DeliveryError, Field, Notifier, Untrusted

WINDOW = 300
MAX_CATCHUP = 3600
MAX_HEARTBEAT_AGE = 900
FAILURE_LIMIT = 3
MAX_COOLDOWNS = 20_000  # the watcher and the health check, which both hold them, share 256 MiB
CHECKS = ("waf", "traffic")
MAX_TIME = 253_402_300_799  # the last second datetime can represent

log = logging.getLogger(__name__)


class StateError(Exception):
    pass


class _Stopped(Exception):
    """A shutdown was requested in the middle of a window."""


@dataclass
class Check:
    cursor: int | None = None  # end of the last finished window
    failures: int = 0
    failure_notified: bool = False


@dataclass
class State:
    heartbeat: float = 0.0
    checks: dict[str, Check] = field(default_factory=lambda: {name: Check() for name in CHECKS})
    cooldowns: dict[str, float] = field(default_factory=dict)


def _time(value: object) -> float:
    if type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value <= MAX_TIME:
        raise ValueError("not a time")
    return value


def _check(raw: dict) -> Check:
    cursor, failures, notified = raw["cursor"], raw["failures"], raw["failure_notified"]
    if cursor is not None and (type(cursor) is not int or _time(cursor) % WINDOW):
        raise ValueError("bad cursor")
    if type(failures) is not int or failures < 0 or type(notified) is not bool:
        raise ValueError("bad failure record")
    return Check(cursor, failures, notified)


def load_state(path: Path) -> State:
    """Raise FileNotFoundError if there is none, StateError if it cannot be used."""
    try:
        raw = json.loads(path.read_bytes())
        if raw["version"] != 1:
            raise ValueError("unknown version")
        return State(
            heartbeat=_time(raw["heartbeat"]),
            checks={name: _check(raw["checks"][name]) for name in CHECKS},
            cooldowns={key: _time(value) for key, value in raw["cooldowns"].items()},
        )
    except FileNotFoundError:
        raise
    except (OSError, ValueError, LookupError, TypeError, AttributeError, OverflowError, RecursionError) as error:
        raise StateError(f"cannot use the state file ({type(error).__name__})") from None


def save_state(path: Path, state: State) -> None:
    temporary = path.with_name(path.name + ".tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with open(descriptor, "w", encoding="utf-8") as f:
        os.fchmod(f.fileno(), 0o600)
        json.dump({"version": 1, **asdict(state)}, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(temporary, path)


def healthcheck(state_file: Path, now: float) -> tuple[bool, str]:
    try:
        state = load_state(state_file)
    except FileNotFoundError:
        return False, "no state file"
    except StateError as error:
        return False, str(error)
    age = now - state.heartbeat
    if age > MAX_HEARTBEAT_AGE:
        return False, f"last sign of life {age:.0f} s ago"
    for name, check in state.checks.items():
        if check.failures >= FAILURE_LIMIT:
            return False, f"the {name} check failed {check.failures} times in a row"
    return True, "healthy"


def _at(seconds: float) -> datetime:
    return datetime.fromtimestamp(seconds, UTC)


def _span(w: Window) -> str:
    return f"{iso(w.start)}..{iso(w.end)}"


class Watcher:
    def __init__(
        self,
        cfg: Config,
        cf: Cloudflare,
        notifier: Notifier,
        stop: threading.Event,
        now: Callable[[], float] = time.time,
    ):
        self._cfg = cfg
        self._cf = cf
        self._notifier = notifier
        self._stop = stop
        self._now = now
        self._state = State()
        self._use_file = False  # only the main loop touches the state file
        self._last_error: dict[str, str] = {}

    # --- main loop ---

    def run_forever(self) -> None:
        self.start()
        while not self._stop.is_set():
            self._stop.wait(self.run_pass())
        log.info("stopped")

    def start(self) -> None:
        """Load the state and prove that it can be saved, before anything is sent."""
        path = self._cfg.state_file
        try:
            self._state = load_state(path)
        except FileNotFoundError:
            log.info("no state file yet, starting fresh")
        except StateError as error:
            log.warning("%s, starting fresh", error)
        self._prune_cooldowns()
        try:
            self._write()
        except OSError as error:
            raise StateError(f"cannot write {path} ({type(error).__name__})") from None
        self._use_file = True

    def run_pass(self) -> float:
        """Do all due work and return the seconds until the next pass."""
        lag = self._cfg.ingest_lag_seconds
        ready = math.floor((self._now() - lag) / WINDOW) * WINDOW
        for name in CHECKS:
            self._catch_up(name, ready)
        for name in CHECKS:
            self._send_notice(name)
        self._save()
        # The upper bound matters only if the clock was moved back during this pass.
        return max(1.0, min(ready + WINDOW + lag - self._now(), WINDOW))

    def _catch_up(self, name: str, ready: int) -> None:
        check = self._state.checks[name]
        if check.cursor is None:
            check.cursor = ready - WINDOW
        elif check.cursor > ready + MAX_CATCHUP:
            log.warning("%s: the clock was moved back, continuing at %s", name, iso(_at(ready)))
            check.cursor = ready
        elif check.cursor < ready - MAX_CATCHUP:
            skipped = Window(_at(check.cursor), _at(ready - MAX_CATCHUP))
            log.warning("%s: skipped %s, older than the catch-up limit", name, _span(skipped))
            check.cursor = ready - MAX_CATCHUP
        while check.cursor < ready and not self._stop.is_set():
            w = Window(_at(check.cursor), _at(check.cursor + WINDOW))
            error = self._try_window(name, w)
            if error is None:
                check.cursor += WINDOW
                check.failures = 0
            elif self._stop.is_set():
                return  # interrupted: the window stays open and does not count as failed
            else:
                check.failures += 1
                self._last_error[name] = error
            self._save()
            if error is not None:
                return

    def _try_window(self, name: str, w: Window) -> str | None:
        """Check one window. Return None if it is finished, else a description of the problem."""
        try:
            self._run_window(name, w)
        except _Stopped:
            return "stopped"
        except (CloudflareError, DeliveryError) as error:
            log.error("%s %s failed: %s", name, _span(w), error)
            return str(error)
        except Exception as error:
            # One odd row must not stop the program. The message may hold anything, so only the log gets it.
            log.exception("%s %s failed unexpectedly", name, _span(w))
            return type(error).__name__
        return None

    def _send_notice(self, name: str) -> None:
        check = self._state.checks[name]
        if self._stop.is_set():
            return
        if check.failures >= FAILURE_LIMIT and not check.failure_notified:
            problem = Untrusted(self._last_error.get(name, "see the log"))
            fields = (Field("Failures in a row", ((str(check.failures),),)), Field("Last error", ((problem,),)))
            notice = Alert(f"cf-waf-watch cannot complete the {name} check", "info", fields)
        elif check.failures == 0 and check.failure_notified:
            notice = Alert(f"cf-waf-watch recovered: {name}", "ok")
        else:
            return
        try:
            self._notifier.send(notice)
        except DeliveryError as error:
            log.error("notice about the %s check not delivered: %s", name, error)
        else:
            check.failure_notified = not check.failure_notified

    # --- one window ---

    def _run_window(self, name: str, w: Window) -> None:
        rows, sent = self._run_waf(w) if name == "waf" else self._run_traffic(w)
        log.info("%s %s: %d rows, %d alerts", name, _span(w), rows, sent)

    def _run_waf(self, w: Window) -> tuple[int, int]:
        rows = self._cf.firewall_events(w)
        if rows.truncated:
            log.warning("waf %s: result limit reached, the counts are minimums", _span(w))
        alerts = waf_alerts(rows, w, self._cfg, self._cooling)
        return len(rows.rows), self._deliver(alerts, "sources tripping the WAF")

    def _run_traffic(self, w: Window) -> tuple[int, int]:
        by_ip = self._cf.requests_by_ip(w)
        by_host = self._cf.requests_by_host(w)
        self._warn_if_cut("requests by IP", by_ip, self._cfg.ip_req_threshold, w)
        self._warn_if_cut("requests by hostname", by_host, self._cfg.host_req_threshold, w)
        alerts = []
        for n, spike in enumerate(ip_spikes(by_ip, self._cfg, self._cooling)):
            detail = self._detail(w, spike.ip) if n < MAX_ALERTS else None
            alerts.append(ip_spike_alert(spike, detail, w))
        sent = self._deliver(alerts, "IPs with request spikes")
        sent += self._deliver(host_spike_alerts(by_host, w, self._cfg, self._cooling), "hostnames with traffic spikes")
        return len(by_ip.rows) + len(by_host.rows), sent

    @staticmethod
    def _warn_if_cut(what: str, rows: Rows, threshold: int, w: Window) -> None:
        # The groups are sorted by size, so those cut off matter only if the last one shown is this large.
        if rows.truncated and rows.rows[-1]["count"] >= threshold:
            log.warning("traffic %s: result limit reached for %s, some are missing", _span(w), what)

    def _detail(self, w: Window, ip: str) -> Rows | None:
        if self._stop.is_set():
            raise _Stopped
        try:
            return self._cf.requests_of_ip(w, ip)
        except CloudflareError as error:
            log.warning("no details for %s: %s", ip, error)
            return None

    def _deliver(self, alerts: list[Alert], label: str) -> int:
        for alert in alerts:
            log.info("detected %s", alert.log_text)
        capped = cap(alerts, label)
        for alert in capped:
            if self._stop.is_set():
                raise _Stopped
            self._notifier.send(alert)
            now = self._now()
            self._state.cooldowns.update((key, now) for key in alert.cooldown_keys)
            self._save()
        return len(capped)

    # --- state ---

    def _is_cooling(self, key: str) -> bool:
        recorded = self._state.cooldowns.get(key)
        return recorded is not None and 0 <= self._now() - recorded < self._cfg.cooldown_seconds

    def _cooling(self, key: str) -> bool:
        cooling = self._is_cooling(key)
        if cooling:
            log.info("%r is still in cooldown, no alert", key)
        return cooling

    def _prune_cooldowns(self) -> None:
        cooldowns = [(k, v) for k, v in self._state.cooldowns.items() if self._is_cooling(k)]
        if len(cooldowns) > MAX_COOLDOWNS:
            # Forgetting one can only repeat an alert, never suppress one.
            log.warning("too many cooldowns, dropping the %d oldest", len(cooldowns) - MAX_COOLDOWNS)
            cooldowns = sorted(cooldowns, key=lambda item: item[1])[-MAX_COOLDOWNS:]
        self._state.cooldowns = dict(cooldowns)

    def _write(self) -> None:
        self._state.heartbeat = self._now()
        save_state(self._cfg.state_file, self._state)

    def _save(self) -> None:
        self._prune_cooldowns()  # also in a replay, which has no file
        if not self._use_file:
            return
        try:
            self._write()
        except OSError as error:
            # Go on in memory. The old heartbeat turns the container unhealthy.
            log.error("cannot save the state (%s)", type(error).__name__)

    # --- one-off commands ---

    def replay(self, start: datetime, end: datetime) -> bool:
        """Check a past period and send real alerts, without the stored cooldowns."""
        self._state = State()
        finished = 0
        while start < end:
            w = Window(start, min(start + timedelta(seconds=WINDOW), end))
            for name in CHECKS:
                if self._stop.is_set() or self._try_window(name, w) is not None:
                    log.error("replay stopped after %d windows; resume it at %s", finished, iso(start))
                    return False
            finished += 1
            start = w.end
        log.info("replay finished: %d windows", finished)
        return True

    def test(self) -> bool:
        """Try every query on the latest finished window, then send one message."""
        ready = math.floor((self._now() - self._cfg.ingest_lag_seconds) / WINDOW) * WINDOW
        w = Window(_at(ready - WINDOW), _at(ready))
        queries = {
            "firewall events": lambda: self._cf.firewall_events(w),
            "requests by IP": lambda: self._cf.requests_by_ip(w),
            "requests by hostname": lambda: self._cf.requests_by_host(w),
            "requests of one IP": lambda: self._cf.requests_of_ip(w, "192.0.2.1"),
        }
        failed = 0
        for name, query in queries.items():
            try:
                log.info("%s: ok, %d rows", name, len(query().rows))
            except CloudflareError as error:
                log.error("%s: %s", name, error)
                failed += 1
        result = f"{failed} of {len(queries)} queries failed, see the log" if failed else "works"
        fields = [Field("Cloudflare access", ((result,),))]
        if self._cfg.zone_name:
            fields.append(Field("Zone", ((Untrusted(self._cfg.zone_name),),)))
        try:
            self._notifier.send(Alert("cf-waf-watch test message", "info" if failed else "ok", tuple(fields)))
        except DeliveryError as error:
            log.error("test message: %s", error)
            return False
        log.info("test message: delivered")
        return not failed
