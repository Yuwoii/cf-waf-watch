import pytest

from cf_waf_watch.cloudflare import Rows
from cf_waf_watch.detect import cap, host_spike_alerts, ip_spike_alert, ip_spikes, waf_alerts
from cf_waf_watch.notify import Alert, Untrusted

from .conftest import WINDOW, event, group


@pytest.fixture
def cfg(make_config):
    return make_config()


def never(key):
    return False


def waf(events, cfg, cooling=never, truncated=False):
    return waf_alerts(Rows(events, truncated), WINDOW, cfg, cooling)


def field(alert, name):
    """The lines of a field as plain text, with untrusted parts in angle brackets."""
    lines = next(f.lines for f in alert.fields if f.name == name)
    return ["".join(f"<{p.text}>" if isinstance(p, Untrusted) else p for p in line) for line in lines]


# --- WAF ---


def test_block_threshold(cfg):
    assert waf([event()] * 4, cfg) == []
    (alert,) = waf([event()] * 5, cfg)
    assert (alert.title, alert.severity) == ("WAF blocking traffic: 192.0.2.10", "warning")
    assert alert.cooldown_keys == ("waf:192.0.2.10",)


@pytest.mark.parametrize(
    "action",
    ["allow", "skip", "bypass", "log", "rewrite", "challengeSolved", "jschallenge_solved", "managedChallengeBypassed"]
    + ["managed_challenge_interactive_solved", "managedchallengeskipped", "example_withheld", "ALLOW"],
)
def test_passed_actions_are_ignored(cfg, action):
    assert waf([event(action=action)] * 10, cfg) == []


@pytest.mark.parametrize(
    "action", ["block", "challenge", "jschallenge", "managed_challenge", "managedchallenge", "brand_new", None]
)
def test_other_actions_count(cfg, action):
    assert len(waf([event(action=action)] * 5, cfg)) == 1


def test_passed_events_do_not_add_to_the_count(cfg):
    assert waf([event()] * 4 + [event(action="skip")] * 10, cfg) == []
    (alert,) = waf([event()] * 5 + [event(action="skip")] * 10, cfg)
    assert field(alert, "Events") == ["5", "<block> ×5"]


@pytest.mark.parametrize(
    ("actions", "title"),
    [
        (["block"], "Exploit attempt blocked"),
        (["log"], "Managed rule hit"),
        (["managed_challenge"], "Managed rule hit"),
        (["block", "log"], "Managed rule hit"),
    ],
)
def test_one_managed_hit_is_enough(cfg, actions, title):
    (alert,) = waf([event(action=a, source="firewallManaged") for a in actions], cfg)
    assert (alert.title, alert.severity) == (f"{title}: 192.0.2.10", "critical")
    assert alert.cooldown_keys == ("managed:192.0.2.10", "waf:192.0.2.10")


def test_a_skipped_managed_rule_is_no_hit(cfg):
    assert waf([event(action="skip", source="firewallManaged")] * 9, cfg) == []


def test_managed_hits_have_their_own_cooldown(cfg):
    managed = [event(source="firewallManaged")]
    assert len(waf(managed, cfg, lambda key: key.startswith("waf:"))) == 1
    assert waf(managed, cfg, lambda key: key.startswith("managed:")) == []
    assert waf([event()] * 5, cfg, lambda key: key.startswith("waf:")) == []


def test_spellings_of_one_ip_are_added_up(cfg):
    events = [event("2001:db8::1")] * 3 + [event("2001:0DB8:0::1")] * 2
    assert [a.title for a in waf(events, cfg)] == ["WAF blocking traffic: 2001:db8::1"]


def test_excluded_ips(make_config):
    cfg = make_config(EXCLUDE_IPS="2001:DB8:0::1,198.51.100.0/24")
    events = [event(ip, source="firewallManaged") for ip in ("2001:db8::1", "198.51.100.9", "192.0.2.1")]
    assert [a.title for a in waf(events, cfg)] == ["Exploit attempt blocked: 192.0.2.1"]


def test_null_and_odd_values(cfg):
    assert waf([event(ip) for ip in (None, "", "nonsense", 7)] * 5, cfg) == []
    odd = dict.fromkeys(event(), None) | {"clientIP": "192.0.2.1", "clientRequestPath": ["a"], "datetime": "nonsense"}
    (alert,) = waf([odd] * 5, cfg)
    assert field(alert, "Source") == ["<unknown> · AS <unknown> · <unknown>"]
    assert field(alert, "Hosts") == ["<unknown> ×5"]
    assert field(alert, "Paths") == ["<['a']> ×5"]
    assert field(alert, "Window") == ["2026-01-01 10:00:00 to 10:05:00 UTC"]


def test_waf_fields(cfg):
    events = [
        event(
            datetime=f"2026-01-01T10:0{n}:30Z",
            clientRequestPath=f"/{min(n, 1)}",
            userAgent=f"agent {n}",
            description=None if n else "Example rule",
        )
        for n in range(5)
    ]
    (alert,) = waf(events, cfg)
    assert field(alert, "Source") == ["<XX> · AS64500 · <EXAMPLE-NET>"]
    assert field(alert, "Window") == ["2026-01-01 10:00:30 to 10:04:30 UTC"]
    assert field(alert, "Rules") == ["<firewallCustom> ×4", "<Example rule> ×1"]
    assert field(alert, "Paths") == ["</1> ×4", "</0> ×1"]
    assert field(alert, "User agents") == ["5 distinct (rotating, likely a scanner)"]
    assert field(waf([event()] * 5, cfg)[0], "User agents") == ["1 distinct"]


def test_truncated_totals_are_minimums(cfg):
    (alert,) = waf([event()] * 5, cfg, truncated=True)
    assert field(alert, "Events")[0] == "at least 5"
    assert "at least 5" in alert.log_text


def test_critical_first_then_by_count(cfg):
    events = [event("192.0.2.1")] * 5 + [event("192.0.2.2")] * 9 + [event("192.0.2.3", source="firewallManaged")]
    assert [a.title.split(": ")[1] for a in waf(events, cfg)] == ["192.0.2.3", "192.0.2.2", "192.0.2.1"]


# --- traffic ---


def test_ip_threshold_and_order(cfg):
    rows = Rows(
        [
            group(299, clientIP="192.0.2.1", clientCountryName="XX"),
            group(300, clientIP="192.0.2.2", clientCountryName="XX"),
            group(200, clientIP="2001:db8::1", clientCountryName=None),
            group(150, clientIP="2001:DB8:0::1", clientCountryName="YY"),
            group(999, clientIP=None),
        ],
        False,
    )
    spikes = ip_spikes(rows, cfg, never)
    assert [(s.ip, s.country, s.count) for s in spikes] == [("2001:db8::1", "unknown", 350), ("192.0.2.2", "XX", 300)]
    assert ip_spikes(rows, cfg, lambda key: key == "ip:192.0.2.2") == spikes[:1]


def test_excluded_ips_still_count_towards_the_host(make_config):
    cfg = make_config(EXCLUDE_IPS="192.0.2.0/24")
    assert ip_spikes(Rows([group(9000, clientIP="192.0.2.1")], False), cfg, never) == []
    (alert,) = host_spike_alerts(Rows([group(9000, clientRequestHTTPHost="example.com")], False), WINDOW, cfg, never)
    assert field(alert, "Requests") == ["9000"]


def test_ip_spike_alert(cfg):
    (spike,) = ip_spikes(Rows([group(420, clientIP="192.0.2.1", clientCountryName="XX")], False), cfg, never)
    detail = Rows(
        [
            group(400, clientRequestHTTPHost="example.com", edgeResponseStatus=404, clientRequestPath="/a"),
            group(20, clientRequestHTTPHost="example.com", edgeResponseStatus=200, clientRequestPath="/b"),
        ],
        False,
    )
    alert = ip_spike_alert(spike, detail, WINDOW)
    assert (alert.title, alert.severity) == ("Request spike from 192.0.2.1", "warning")
    assert alert.cooldown_keys == ("ip:192.0.2.1",)
    assert field(alert, "Hosts") == ["<example.com> ×420"]
    assert field(alert, "Edge status") == ["<404> ×400", "<200> ×20"]
    assert field(alert, "Top paths") == ["</a> ×400", "</b> ×20"]
    basic = ["Requests", "Window", "Country"]
    assert [f.name for f in ip_spike_alert(spike, None, WINDOW).fields] == basic
    assert [f.name for f in ip_spike_alert(spike, Rows([], False), WINDOW).fields] == basic


def test_host_threshold(cfg):
    rows = Rows(
        [
            group(600, clientRequestHTTPHost="Example.com"),
            group(400, clientRequestHTTPHost="example.com"),
            group(999, clientRequestHTTPHost="www.example.com"),
        ],
        False,
    )
    (alert,) = host_spike_alerts(rows, WINDOW, cfg, never)
    assert (alert.title, alert.cooldown_keys) == ("Traffic spike on a hostname", ("host:example.com",))
    assert field(alert, "Hostname") == ["<example.com>"]
    assert field(alert, "Requests") == ["1000"]
    assert host_spike_alerts(rows, WINDOW, cfg, lambda key: key == "host:example.com") == []


# --- cap ---


def test_cap(cfg):
    events = [event(f"192.0.2.{n}", source="firewallManaged") for n in range(1, 12)]
    alerts = waf(events, cfg)
    assert cap(alerts[:10], "sources") == alerts[:10]
    capped = cap(alerts, "sources tripping the WAF")
    assert capped[:10] == alerts[:10]
    assert len(capped) == 11
    assert (capped[10].title, capped[10].severity) == ("1 more sources tripping the WAF", "critical")
    assert capped[10].cooldown_keys == alerts[10].cooldown_keys
    assert field(capped[10], "Sources") == [f"<{alerts[10].log_text}>"]


def test_cap_lists_ten_and_keeps_the_highest_severity():
    alerts = [Alert("t", "warning", cooldown_keys=(f"k{n}",), log_text=f"source {n}") for n in range(30)]
    alerts[29] = Alert("t", "critical", cooldown_keys=("k29",))
    summary = cap(alerts, "things")[10]
    assert (summary.title, summary.severity) == ("20 more things", "critical")
    assert summary.cooldown_keys == tuple(f"k{n}" for n in range(10, 30))
    assert field(summary, "Sources") == [*(f"<source {n}>" for n in range(10, 20)), "… 10 more, see the log"]
