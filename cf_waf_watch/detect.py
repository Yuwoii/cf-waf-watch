"""Decide what deserves an alert. Pure functions: no clock, no I/O."""

from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from ipaddress import ip_address

from .cloudflare import Rows, Window
from .config import Config
from .notify import Alert, Field, Line, Untrusted

MAX_ALERTS = 10

PASSED = {"allow", "skip", "bypass", "log", "rewrite"}
PASSED_ENDINGS = ("solved", "bypassed", "skipped", "withheld")
SEVERITY_ORDER = ("critical", "warning", "info", "ok")

Cooling = Callable[[str], bool]


def _text(value: object) -> str:
    return "unknown" if value is None else str(value)


def _ip(value: object) -> str | None:
    """One spelling per address; None for anything that is not an address."""
    try:
        return str(ip_address(value)) if isinstance(value, str) else None
    except ValueError:
        return None


def _action(event: dict) -> str:
    # Cloudflare writes the same action as managed_challenge and managedchallenge.
    return _text(event.get("action")).lower().replace("_", "")


def _mitigated(event: dict) -> bool:
    action = _action(event)
    return action not in PASSED and not action.endswith(PASSED_ENDINGS)


def _managed(event: dict) -> bool:
    return event.get("source") == "firewallManaged" and (_mitigated(event) or _action(event) == "log")


def _count(counter: Counter[str], n: int) -> tuple[Line, ...]:
    return tuple((Untrusted(text), f" ×{count}") for text, count in counter.most_common(n))


def _period(start: datetime, end: datetime) -> str:
    return f"{start:%Y-%m-%d %H:%M:%S} to {end:%H:%M:%S} UTC"


def _event_period(events: list[dict], w: Window) -> str:
    times = []
    for event in events:
        try:
            t = datetime.fromisoformat(_text(event.get("datetime")))
            times.append(t.replace(tzinfo=t.tzinfo or UTC).astimezone(UTC))
        except (ValueError, OverflowError):
            continue
    return _period(min(times), max(times)) if times else _period(w.start, w.end)


def _source(event: dict) -> Line:
    asn = _text(event.get("clientAsn"))
    number: Line = (f"AS{asn}",) if asn.isascii() and asn.isdecimal() else ("AS ", Untrusted(asn))
    return (
        Untrusted(_text(event.get("clientCountryName"))),
        " · ",
        *number,
        " · ",
        Untrusted(_text(event.get("clientASNDescription"))),
    )


def _waf_alert(ip: str, events: list[dict], w: Window, truncated: bool) -> Alert:
    managed = [e for e in events if _managed(e)]
    if not managed:
        title = "WAF blocking traffic"
    elif all(_action(e) == "block" for e in managed):
        title = "Exploit attempt blocked"
    else:
        title = "Managed rule hit"
    total = f"at least {len(events)}" if truncated else str(len(events))
    actions = Counter(_text(e.get("action")) for e in events)
    agents = len({_text(e.get("userAgent")) for e in events})
    return Alert(
        title=f"{title}: {ip}",
        severity="critical" if managed else "warning",
        fields=(
            Field("Source", (_source(events[0]),)),
            Field("Events", ((total,), *_count(actions, 5)), inline=True),
            Field("Window", ((_event_period(events, w),),), inline=True),
            Field("Hosts", _count(Counter(_text(e.get("clientRequestHTTPHost")) for e in events), 5)),
            Field("Rules", _count(Counter(_text(e.get("description") or e.get("source")) for e in events), 5)),
            Field("Paths", _count(Counter(_text(e.get("clientRequestPath")) for e in events), 5)),
            Field(
                "User agents",
                ((f"{agents} distinct" + (" (rotating, likely a scanner)" if agents > 3 else ""),),),
                inline=True,
            ),
        ),
        cooldown_keys=(f"managed:{ip}", f"waf:{ip}") if managed else (f"waf:{ip}",),
        log_text=f"{ip}: {total} WAF events" + (f", {len(managed)} from managed rules" if managed else ""),
    )


def waf_alerts(rows: Rows, w: Window, cfg: Config, cooling: Cooling) -> list[Alert]:
    by_ip: defaultdict[str, list[dict]] = defaultdict(list)
    for event in rows.rows:
        ip = _ip(event.get("clientIP"))
        if ip and (_mitigated(event) or _managed(event)):
            by_ip[ip].append(event)
    found = []
    for ip, events in by_ip.items():
        if cfg.excluded(ip):
            continue
        managed = any(_managed(e) for e in events)
        if not managed and len(events) < cfg.waf_min_events:
            continue
        if not cooling(f"managed:{ip}" if managed else f"waf:{ip}"):
            found.append((not managed, -len(events), ip))
    found.sort(key=lambda item: item[:2])
    return [_waf_alert(ip, by_ip[ip], w, rows.truncated) for _, _, ip in found]


@dataclass(frozen=True)
class IpSpike:
    ip: str
    country: str
    count: int


def ip_spikes(rows: Rows, cfg: Config, cooling: Cooling) -> list[IpSpike]:
    """Largest first."""
    counts: Counter[str] = Counter()
    countries: dict[str, str] = {}
    for row in rows.rows:
        ip = _ip(row["dimensions"].get("clientIP"))
        if ip:
            counts[ip] += row["count"]
            countries.setdefault(ip, _text(row["dimensions"].get("clientCountryName")))
    return [
        IpSpike(ip, countries[ip], count)
        for ip, count in counts.most_common()
        if count >= cfg.ip_req_threshold and not cfg.excluded(ip) and not cooling(f"ip:{ip}")
    ]


def _sum(rows: Iterable[dict], dimension: str) -> Counter[str]:
    counts: Counter[str] = Counter()
    for row in rows:
        counts[_text(row["dimensions"].get(dimension))] += row["count"]
    return counts


def ip_spike_alert(spike: IpSpike, detail: Rows | None, w: Window) -> Alert:
    fields = [
        Field("Requests", ((str(spike.count),),), inline=True),
        Field("Window", ((_period(w.start, w.end),),), inline=True),
        Field("Country", ((Untrusted(spike.country),),), inline=True),
    ]
    if detail is not None and detail.rows:
        fields += [
            Field("Hosts", _count(_sum(detail.rows, "clientRequestHTTPHost"), 5)),
            Field("Edge status", _count(_sum(detail.rows, "edgeResponseStatus"), 5)),
            Field("Top paths", _count(_sum(detail.rows, "clientRequestPath"), 8)),
        ]
    return Alert(
        title=f"Request spike from {spike.ip}",
        severity="warning",
        fields=tuple(fields),
        cooldown_keys=(f"ip:{spike.ip}",),
        log_text=f"{spike.ip}: {spike.count} requests",
    )


def host_spike_alerts(rows: Rows, w: Window, cfg: Config, cooling: Cooling) -> list[Alert]:
    counts: Counter[str] = Counter()
    for host, count in _sum(rows.rows, "clientRequestHTTPHost").items():
        counts[host.lower()] += count
    return [
        Alert(
            title="Traffic spike on a hostname",
            severity="warning",
            fields=(
                Field("Hostname", ((Untrusted(host),),)),
                Field("Requests", ((str(count),),), inline=True),
                Field("Window", ((_period(w.start, w.end),),), inline=True),
            ),
            cooldown_keys=(f"host:{host}",),
            log_text=f"{host!r}: {count} requests",
        )
        for host, count in counts.most_common()
        if count >= cfg.host_req_threshold and not cooling(f"host:{host}")
    ]


def cap(alerts: list[Alert], label: str) -> list[Alert]:
    """Keep the first ten and sum up the rest in one more."""
    kept, rest = alerts[:MAX_ALERTS], alerts[MAX_ALERTS:]
    if not rest:
        return kept
    lines: list[Line] = [(Untrusted(a.log_text),) for a in rest[:10]]
    if len(rest) > 10:
        lines.append((f"… {len(rest) - 10} more, see the log",))
    summary = Alert(
        title=f"{len(rest)} more {label}",
        severity=min((a.severity for a in rest), key=SEVERITY_ORDER.index),
        fields=(Field("Sources", tuple(lines)),),
        cooldown_keys=tuple(key for a in rest for key in a.cooldown_keys),
        log_text=f"{len(rest)} more {label}",
    )
    return [*kept, summary]
