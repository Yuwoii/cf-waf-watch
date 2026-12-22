import json
import logging
import math
import stat
import threading
from datetime import timedelta

import pytest

from cf_waf_watch import watcher
from cf_waf_watch.cloudflare import CloudflareError, Rows, Window
from cf_waf_watch.notify import DeliveryError, Untrusted
from cf_waf_watch.watcher import Check, StateError, Watcher, healthcheck, load_state

from .conftest import START, event, group

T0 = int(START.timestamp())  # a multiple of 300
LAG = 120  # the default
NOTHING = Rows([], False)


class Clock:
    def __init__(self):
        self.time = T0 + 300 + LAG + 3.5  # [T0, T0 + 300) is ready

    def __call__(self):
        return self.time


class FakeCloudflare:
    """Answers with prepared rows per window start and records every call."""

    def __init__(self):
        self.calls = []
        self.answers = {}  # (method, window start) or method -> Rows or exception

    def __getattr__(self, method):
        def query(w, *ip):
            start = int(w.start.timestamp())
            self.calls.append((method, start - T0, int((w.end - w.start).total_seconds()), *ip))
            answer = self.answers.get((method, start - T0), self.answers.get(method, NOTHING))
            if isinstance(answer, Exception):
                raise answer
            return answer

        return query

    def windows(self, method):
        return [start for name, start, *_ in self.calls if name == method]


class FakeNotifier:
    def __init__(self):
        self.sent = []
        self.fail_on = set()  # numbers of the attempts that fail, or "all"
        self.attempts = 0
        self.after_send = lambda: None

    def send(self, alert):
        self.attempts += 1
        if self.fail_on == "all" or self.attempts in self.fail_on:
            raise DeliveryError("webhook refused the message (HTTP 404)")
        self.sent.append(alert)
        self.after_send()

    @property
    def titles(self):
        return [a.title for a in self.sent]


class World:
    def __init__(self, make_config, path, **settings):
        self.clock, self.cf, self.notifier, self.stop = Clock(), FakeCloudflare(), FakeNotifier(), threading.Event()
        self.path = path
        self.cfg = make_config(STATE_FILE=path, **settings)
        self.restart()

    def restart(self):
        self.watcher = Watcher(self.cfg, self.cf, self.notifier, self.stop, self.clock)

    def run_pass(self):
        return self.watcher.run_pass()

    def next_pass(self):
        self.clock.time += 300
        return self.run_pass()

    @property
    def saved(self):
        return json.loads(self.path.read_text())

    def cursor(self, check="waf"):
        return self.saved["checks"][check]["cursor"] - T0


@pytest.fixture
def world(make_config, tmp_path, caplog):
    caplog.set_level(logging.INFO)

    def make(start=True, **settings):
        w = World(make_config, tmp_path / "state.json", **settings)
        if start:
            w.watcher.start()
        return w

    return make


def managed(*ips):
    return Rows([event(ip, source="firewallManaged") for ip in ips], False)


# --- windows ---


def test_first_pass_checks_one_window(world):
    w = world()
    delay = w.run_pass()
    assert w.cf.calls == [("firewall_events", 0, 300), ("requests_by_ip", 0, 300), ("requests_by_host", 0, 300)]
    assert w.cursor("waf") == w.cursor("traffic") == 300
    assert delay == pytest.approx(300 - 3.5)


def test_each_window_is_checked_once_and_aligned(world):
    w = world()
    w.run_pass()
    w.run_pass()  # nothing new yet
    assert w.cf.windows("firewall_events") == [0]
    w.next_pass()
    assert w.cf.windows("firewall_events") == [0, 300]


@pytest.mark.parametrize("lag", [0, 120, 900])
def test_the_lag_is_respected(world, lag):
    w = world(INGEST_LAG_SECONDS=lag)
    w.clock.time = T0 + 600 + lag - 1
    assert w.run_pass() == 1
    assert w.cf.windows("firewall_events") == [0]
    w.clock.time += 1
    assert w.run_pass() == 300
    assert w.cf.windows("firewall_events") == [0, 300]


def test_catch_up_after_an_hour(world, caplog):
    w = world()
    w.run_pass()
    w.clock.time += 3600
    w.run_pass()
    expected = list(range(0, 3900, 300))
    assert w.cf.windows("firewall_events") == w.cf.windows("requests_by_ip") == expected
    assert {call[2] for call in w.cf.calls} == {300}
    assert "skipped" not in caplog.text


def test_a_longer_gap_is_skipped_with_a_warning(world, caplog):
    w = world()
    w.run_pass()
    w.clock.time += 3600 + 600
    w.run_pass()
    assert w.cf.windows("firewall_events") == [0, *range(900, 4500, 300)]
    assert "waf: skipped 2026-01-01T10:05:00Z..2026-01-01T10:15:00Z, older than the catch-up limit" in caplog.text


def test_clock_moved_back(world, caplog):
    w = world()
    w.run_pass()
    w.clock.time -= 1800
    assert 1 <= w.run_pass() <= 300
    assert w.cursor() == 300  # less than an hour ahead: wait
    w.clock.time -= 3600
    w.run_pass()
    assert w.cursor() == -5100
    assert "clock was moved back" in caplog.text
    w.next_pass()
    assert w.cf.windows("firewall_events") == [0, -5100]


def test_a_clock_moved_back_during_a_pass_does_not_cause_a_long_sleep(world):
    w = world()
    w.cf.answers["firewall_events"] = managed("192.0.2.1")
    w.notifier.after_send = lambda: setattr(w.clock, "time", w.clock.time - 86400)
    assert w.run_pass() == 300


# --- alerts and cooldowns ---


def test_failed_delivery_is_retried_without_repeating_what_was_sent(world):
    w = world()
    w.cf.answers["firewall_events", 0] = managed("192.0.2.1", "192.0.2.2", "192.0.2.3")
    w.notifier.fail_on = {2}
    w.run_pass()
    assert len(w.notifier.sent) == 1
    assert w.saved["checks"]["waf"]["failures"] == 1
    assert set(w.saved["cooldowns"]) == {"managed:192.0.2.1", "waf:192.0.2.1"}
    w.restart()  # what matters is what was saved
    w.watcher.start()
    w.next_pass()
    assert [t.split(": ")[1] for t in w.notifier.titles] == ["192.0.2.1", "192.0.2.2", "192.0.2.3"]
    assert w.saved["checks"]["waf"] == {"cursor": T0 + 600, "failures": 0, "failure_notified": False}


def test_each_delivery_is_saved_at_once(world):
    # A crash in the middle of a window must not repeat the alerts already sent.
    w = world()
    w.cf.answers["firewall_events"] = managed("192.0.2.1", "192.0.2.2")
    saved = []
    w.notifier.after_send = lambda: saved.append(set(w.saved["cooldowns"]))
    w.run_pass()
    assert saved == [set(), {"managed:192.0.2.1", "waf:192.0.2.1"}]


def test_cooldown_expires(world):
    w = world(COOLDOWN_SECONDS=600)
    w.cf.answers["firewall_events"] = managed("192.0.2.1")
    sent = []
    for _ in range(4):
        w.run_pass()
        sent.append(len(w.notifier.sent))
        w.clock.time += 300
    assert sent == [1, 1, 2, 2]


def test_no_cooldown_at_zero(world):
    w = world(COOLDOWN_SECONDS=0)
    w.cf.answers["firewall_events"] = managed("192.0.2.1")
    w.run_pass()
    w.next_pass()
    assert len(w.notifier.sent) == 2
    assert w.saved["cooldowns"] == {}


def test_a_cooldown_recorded_in_the_future_is_ignored(world):
    w = world()
    w.cf.answers["firewall_events"] = managed("192.0.2.1")
    w.run_pass()
    w.clock.time -= 7200
    w.run_pass()
    w.next_pass()
    assert len(w.notifier.sent) == 2


def test_the_oldest_cooldowns_are_dropped_when_there_are_too_many(world, monkeypatch, caplog):
    monkeypatch.setattr(watcher, "MAX_COOLDOWNS", 4)
    w = world()
    for n in range(3):
        w.cf.answers["firewall_events", n * 300] = managed(f"192.0.2.{n}")
        w.run_pass()
        w.clock.time += 300
    expected = {f"{kind}:192.0.2.{n}" for kind in ("managed", "waf") for n in (1, 2)}
    assert set(w.saved["cooldowns"]) == expected
    assert "too many cooldowns, dropping the 2 oldest" in caplog.text
    w.watcher.replay(START, START + timedelta(seconds=900))  # without a state file, but with the same limit
    assert set(w.watcher._state.cooldowns) == expected


def test_traffic_alerts_fetch_details_only_for_the_first_ten(world, caplog):
    w = world()
    w.cf.answers["requests_by_ip"] = Rows([group(1000 - n, clientIP=f"192.0.2.{n}") for n in range(1, 14)], False)
    w.cf.answers["requests_by_host"] = Rows([group(5000, clientRequestHTTPHost="example.com")], False)
    w.run_pass()
    assert [call[3] for call in w.cf.calls if call[0] == "requests_of_ip"] == [f"192.0.2.{n}" for n in range(1, 11)]
    assert w.notifier.titles[9:] == [
        "Request spike from 192.0.2.10",
        "3 more IPs with request spikes",
        "Traffic spike on a hostname",
    ]
    assert {f"ip:192.0.2.{n}" for n in range(1, 14)} <= set(w.saved["cooldowns"])
    assert "detected 192.0.2.13: 987 requests" in caplog.text  # also those only in the summary


def test_a_failed_detail_query_does_not_stop_the_alert(world):
    w = world()
    w.cf.answers["requests_by_ip"] = Rows([group(1000, clientIP="192.0.2.1")], False)
    w.cf.answers["requests_of_ip"] = CloudflareError("no")
    w.run_pass()
    assert w.notifier.titles == ["Request spike from 192.0.2.1"]
    assert w.cursor("traffic") == 300


@pytest.mark.parametrize(("smallest", "warned"), [(299, False), (300, True)])
def test_cut_overviews_are_reported_only_if_it_matters(world, caplog, smallest, warned):
    w = world(EXCLUDE_IPS="192.0.2.0/24")
    w.cf.answers["requests_by_ip"] = Rows([group(smallest, clientIP="192.0.2.1")], True)
    w.run_pass()
    assert ("result limit reached" in caplog.text) is warned


def test_truncated_waf_rows_are_reported(world, caplog):
    w = world()
    w.cf.answers["firewall_events"] = Rows([event()] * 5, True)
    w.run_pass()
    assert "result limit reached" in caplog.text
    assert "192.0.2.10: at least 5 WAF events" in caplog.text


# --- failures ---


def test_one_check_fails_while_the_other_moves_on(world):
    w = world()
    w.cf.answers["firewall_events"] = CloudflareError("no access")
    w.run_pass()
    w.next_pass()
    assert (w.cursor("waf"), w.cursor("traffic")) == (0, 600)
    assert w.cf.windows("firewall_events") == [0, 0]
    del w.cf.answers["firewall_events"]
    w.next_pass()
    assert w.cf.windows("firewall_events") == [0, 0, 0, 300, 600]


def test_failure_notice_once_then_recovery(world):
    w = world()
    w.cf.answers["firewall_events"] = CloudflareError("no `access`")
    for _ in range(5):
        w.next_pass()
    assert w.notifier.titles == ["cf-waf-watch cannot complete the waf check"]
    assert w.notifier.sent[0].severity == "info"
    assert w.notifier.sent[0].fields[1].lines == ((Untrusted("no `access`"),),)
    w.restart()  # the flag survives a restart
    w.watcher.start()
    w.next_pass()
    assert len(w.notifier.sent) == 1
    w.cf.answers.clear()
    w.next_pass()
    w.next_pass()
    assert w.notifier.titles[1:] == ["cf-waf-watch recovered: waf"]


def test_an_undelivered_notice_is_tried_again(world):
    w = world()
    w.cf.answers["requests_by_ip"] = CloudflareError("no")
    w.notifier.fail_on = {1, 3}
    for _ in range(3):
        w.next_pass()
    assert w.notifier.sent == []
    assert w.saved["checks"]["traffic"] == {"cursor": T0 + 300, "failures": 3, "failure_notified": False}
    w.next_pass()
    assert w.notifier.titles == ["cf-waf-watch cannot complete the traffic check"]
    w.cf.answers.clear()
    w.next_pass()
    assert w.saved["checks"]["traffic"]["failure_notified"] is True
    w.next_pass()
    assert w.notifier.titles[1:] == ["cf-waf-watch recovered: traffic"]


def test_an_unexpected_error_does_not_stop_the_program(world, caplog):
    w = world()
    w.cf.answers["firewall_events"] = RuntimeError("private detail")
    for _ in range(3):
        w.next_pass()
    assert w.cursor("traffic") == 1200
    assert "Traceback" in caplog.text and "private detail" in caplog.text
    assert w.notifier.sent[0].fields[1].lines == ((Untrusted("RuntimeError"),),)


# --- stopping ---


def test_stop_between_two_alerts_leaves_the_window_open(world):
    w = world()
    w.cf.answers["firewall_events"] = managed("192.0.2.1", "192.0.2.2")
    w.notifier.after_send = w.stop.set
    w.run_pass()
    assert len(w.notifier.sent) == 1
    assert w.saved["checks"]["waf"] == {"cursor": T0, "failures": 0, "failure_notified": False}
    assert w.cf.windows("requests_by_ip") == []
    w.stop.clear()
    w.notifier.after_send = lambda: None
    w.run_pass()
    assert [t.split(": ")[1] for t in w.notifier.titles] == ["192.0.2.1", "192.0.2.2"]


def test_an_error_during_shutdown_is_not_counted(world):
    w = world()
    w.cf.answers["firewall_events"] = managed("192.0.2.1")

    def interrupted():
        w.stop.set()
        raise DeliveryError("retry pause was cut short")

    w.notifier.after_send = interrupted
    w.run_pass()
    assert w.saved["checks"]["waf"]["failures"] == 0
    assert w.cursor() == 0


def test_run_forever_ends_on_stop(world):
    w = world(start=False)
    w.cf.answers["firewall_events"] = managed("192.0.2.1")
    w.notifier.after_send = w.stop.set
    w.watcher.run_forever()
    assert len(w.notifier.sent) == 1


# --- state ---


def test_state_file(world):
    w = world()
    w.run_pass()
    assert w.saved == {
        "version": 1,
        "heartbeat": w.clock.time,
        "checks": dict.fromkeys(("waf", "traffic"), {"cursor": T0 + 300, "failures": 0, "failure_notified": False}),
        "cooldowns": {},
    }
    assert stat.S_IMODE(w.path.stat().st_mode) == 0o600
    assert [p.name for p in w.path.parent.iterdir()] == ["state.json"]


GOOD = {
    "version": 1,
    "heartbeat": T0,
    "checks": {name: {"cursor": T0, "failures": 0, "failure_notified": False} for name in ("waf", "traffic")},
    "cooldowns": {"waf:192.0.2.1": T0},
}


def with_check(**changes):
    return {**GOOD, "checks": {**GOOD["checks"], "waf": {**GOOD["checks"]["waf"], **changes}}}


@pytest.mark.parametrize(
    "content",
    [
        "",
        "{",
        "[]",
        "null",
        "\udcff",
        "[" * 100_000,
        {**GOOD, "version": 2},
        {**GOOD, "heartbeat": math.nan},
        {**GOOD, "heartbeat": "now"},
        {**GOOD, "heartbeat": 10**400},
        {**GOOD, "checks": {"waf": GOOD["checks"]["waf"]}},
        {**GOOD, "cooldowns": []},
        {**GOOD, "cooldowns": {"waf:192.0.2.1": math.inf}},
        with_check(cursor=T0 + 1),
        with_check(cursor=float(T0)),
        with_check(cursor=300 * 10**15),
        with_check(failures=-1),
        with_check(failures=True),
        with_check(failure_notified=0),
    ],
)
def test_unusable_state_means_a_fresh_start(world, caplog, content):
    w = world(start=False)
    text = content if isinstance(content, str) else json.dumps(content)
    w.path.write_text(text, errors="surrogateescape")
    with pytest.raises(StateError):
        load_state(w.path)
    assert not healthcheck(w.path, T0)[0]
    w.watcher.start()
    assert "starting fresh" in caplog.text
    w.run_pass()
    assert w.cf.windows("firewall_events") == [0]


def test_good_state_is_loaded(world):
    w = world(start=False)
    w.path.write_text(json.dumps(GOOD))
    assert load_state(w.path).checks["waf"] == Check(T0, 0, False)
    w.cf.answers["firewall_events"] = Rows([event("192.0.2.1")] * 5, False)
    w.watcher.start()
    w.run_pass()
    assert w.notifier.sent == []  # still in cooldown


def test_unwritable_state_is_noticed_before_anything_is_sent(make_config, tmp_path):
    w = World(make_config, tmp_path / "missing" / "state.json")
    w.cf.answers["firewall_events"] = managed("192.0.2.1")
    with pytest.raises(StateError, match="cannot write"):
        w.watcher.run_forever()
    assert (w.cf.calls, w.notifier.attempts) == ([], 0)


def test_a_state_file_that_becomes_unwritable_does_not_stop_the_program(world, caplog):
    w = world()
    w.run_pass()
    (w.path.parent / "state.json.tmp").mkdir()
    w.cf.answers["firewall_events"] = managed("192.0.2.1")
    for _ in range(4):
        w.next_pass()
    assert "cannot save the state" in caplog.text
    assert len(w.notifier.sent) == 1  # the cooldown is kept in memory
    assert healthcheck(w.path, w.clock.time)[0] is False


# --- health ---


def test_health(world):
    w = world(start=False)
    assert healthcheck(w.path, w.clock.time) == (False, "no state file")
    w.watcher.start()
    assert healthcheck(w.path, w.clock.time) == (True, "healthy")
    assert healthcheck(w.path, w.clock.time + 900)[0] is True
    assert healthcheck(w.path, w.clock.time + 901) == (False, "last sign of life 901 s ago")
    w.cf.answers["firewall_events"] = CloudflareError("no")
    healthy = []
    for _ in range(3):
        w.next_pass()
        healthy.append(healthcheck(w.path, w.clock.time)[0])
    assert healthy == [True, True, False]
    assert healthcheck(w.path, w.clock.time)[1] == "the waf check failed 3 times in a row"


# --- replay and test ---


def test_replay(world):
    w = world(start=False)
    w.path.write_text("untouched")
    w.cf.answers["firewall_events"] = managed("192.0.2.1")
    assert w.watcher.replay(START, START + timedelta(seconds=700)) is True
    assert [c[1:3] for c in w.cf.calls if c[0] == "firewall_events"] == [(0, 300), (300, 300), (600, 100)]
    assert len(w.notifier.sent) == 1
    assert w.path.read_text() == "untouched"


@pytest.mark.parametrize("problem", ["cloudflare", "delivery", "stop"])
def test_replay_stops_at_the_first_problem_and_says_where(world, caplog, problem):
    w = world(start=False)
    w.cf.answers["firewall_events", 300] = managed("192.0.2.1")
    if problem == "cloudflare":
        w.cf.answers["firewall_events", 300] = CloudflareError("no")
    elif problem == "delivery":
        w.notifier.fail_on = "all"
    else:
        w.notifier.after_send = w.stop.set
    assert w.watcher.replay(START, START + timedelta(hours=1)) is False
    assert w.cf.windows("firewall_events") == [0, 300]
    assert "stopped after 1 windows; resume it at 2026-01-01T10:05:00Z" in caplog.text


QUERIES = ["firewall_events", "requests_by_ip", "requests_by_host", "requests_of_ip"]


def test_test_runs_every_query_and_sends_one_message(world):
    w = world(start=False, CF_ZONE_NAME="example.com")
    assert w.watcher.test() is True
    assert w.cf.calls == [*((name, 0, 300) for name in QUERIES[:3]), ("requests_of_ip", 0, 300, "192.0.2.1")]
    assert w.notifier.titles == ["cf-waf-watch test message"]
    assert w.notifier.sent[0].fields[0].lines == (("works",),)
    assert w.notifier.sent[0].fields[1].lines == ((Untrusted("example.com"),),)
    assert not w.path.exists()


@pytest.mark.parametrize("name", QUERIES)
def test_test_fails_if_any_query_does(world, name):
    w = world(start=False)
    w.cf.answers[name] = CloudflareError("no")
    assert w.watcher.test() is False
    assert len(w.cf.calls) == 4
    assert w.notifier.sent[0].fields[0].lines == (("1 of 4 queries failed, see the log",),)


def test_test_fails_if_the_message_does(world):
    w = world(start=False)
    w.notifier.fail_on = "all"
    assert w.watcher.test() is False


def test_window_type_is_what_the_client_expects(world):
    seen = []
    w = world(start=False)
    w.watcher._cf = type("Cf", (), {"firewall_events": lambda self, window: seen.append(window) or NOTHING})()
    w.watcher.replay(START, START + timedelta(seconds=300))
    assert seen == [Window(START, START + timedelta(seconds=300))]
