import json
import re
from datetime import datetime, timedelta

import pytest

from cf_waf_watch import cloudflare
from cf_waf_watch.cloudflare import Cloudflare, CloudflareError, Window
from cf_waf_watch.transport import Response, ResponseTooLarge, TransportError

from .conftest import START, TOKEN, WINDOW, event, graphql, group

ZONE = "0123456789abcdef0123456789abcdef"
BETWEEN = 'datetime_geq: "2026-01-01T10:00:00Z", datetime_lt: "2026-01-01T10:05:00Z"'


class FakePost:
    def __init__(self, answer):
        self.answer = answer
        self.queries = []

    def __call__(self, url, headers, payload, timeout):
        assert url == "https://api.cloudflare.com/client/v4/graphql"
        assert headers == {"Authorization": f"Bearer {TOKEN}"}
        assert timeout == 30
        self.queries.append(payload["query"])
        result = self.answer(payload["query"]) if callable(self.answer) else self.answer
        if isinstance(result, Exception):
            raise result
        return Response(*result) if isinstance(result, tuple) else Response(200, {}, result)


def client(answer):
    post = FakePost(answer)
    return Cloudflare(TOKEN, ZONE, post), post


@pytest.mark.parametrize(
    ("call", "dataset", "query"),
    [
        (
            lambda cf: cf.firewall_events(WINDOW),
            "firewallEventsAdaptive",
            f"firewallEventsAdaptive(limit: 10000, filter: {{{BETWEEN}}}, orderBy: [datetime_ASC]) {{ datetime "
            "clientIP clientRequestHTTPHost clientRequestPath action source description clientCountryName "
            "clientASNDescription clientAsn userAgent }",
        ),
        (
            lambda cf: cf.requests_by_ip(WINDOW),
            "httpRequestsAdaptiveGroups",
            f"httpRequestsAdaptiveGroups(limit: 5000, filter: {{{BETWEEN}}}, orderBy: [count_DESC]) "
            "{ count dimensions { clientIP clientCountryName } }",
        ),
        (
            lambda cf: cf.requests_by_host(WINDOW),
            "httpRequestsAdaptiveGroups",
            f"httpRequestsAdaptiveGroups(limit: 5000, filter: {{{BETWEEN}}}, orderBy: [count_DESC]) "
            "{ count dimensions { clientRequestHTTPHost } }",
        ),
        (
            lambda cf: cf.requests_of_ip(WINDOW, "2001:DB8:0::1"),
            "httpRequestsAdaptiveGroups",
            f'httpRequestsAdaptiveGroups(limit: 5000, filter: {{{BETWEEN}, clientIP: "2001:db8::1"}}, '
            "orderBy: [count_DESC]) { count dimensions { clientRequestHTTPHost edgeResponseStatus "
            "clientRequestPath } }",
        ),
    ],
)
def test_queries(call, dataset, query):
    cf, post = client(graphql(dataset, []))
    assert call(cf).rows == []
    assert post.queries == [f'{{ viewer {{ zones(filter: {{zoneTag: "{ZONE}"}}) {{ {query} }} }} }}']


def test_only_a_real_ip_gets_into_a_query():
    cf, post = client(graphql("httpRequestsAdaptiveGroups", []))
    with pytest.raises(ValueError):
        cf.requests_of_ip(WINDOW, '1"}) { evil }')
    assert not post.queries


def test_rows_are_returned(fixture_body):
    rows = client(fixture_body("firewall_events"))[0].firewall_events(WINDOW)
    assert [r["clientIP"] for r in rows.rows] == ["192.0.2.10", "2001:db8::10"]
    assert not rows.truncated
    rows = client(fixture_body("requests_by_ip"))[0].requests_by_ip(WINDOW)
    assert [r["count"] for r in rows.rows] == [420, 7]


@pytest.mark.parametrize(
    ("answer", "message"),
    [
        ("path_denied", "zone '0123' does not have access to the path 'zones,example'"),
        ("no_zone", cloudflare.NO_ZONE),
        ((403, {}, b'{"success": false, "errors": [{"code": 1, "message": "Unauthorized"}]}'), "Unauthorized"),
        (b'{"data": {"viewer": {"zones": [{}]}}, "errors": [{"message": "partly broken"}]}', "partly broken"),
        (json.dumps({"errors": [{"message": "x" * 1000}]}).encode(), "x" * 300),
        (b'{"errors": [{"message": ""}]}', cloudflare.UNEXPECTED),
        (b'{"errors": ["text"]}', cloudflare.UNEXPECTED),
        ((502, {}, b"<html>bad gateway</html>"), "Cloudflare answered HTTP 502"),
        ((301, {}, b""), "Cloudflare answered HTTP 301"),
        (b"not json", cloudflare.UNEXPECTED),
        (b"\xff\xfe\xfd", cloudflare.UNEXPECTED),
        (b"[" * 100_000, cloudflare.UNEXPECTED),
        (b"[]", cloudflare.UNEXPECTED),
        (b'{"data": null}', cloudflare.UNEXPECTED),
        (b'{"data": {"viewer": {"zones": [{}]}}}', cloudflare.UNEXPECTED),
        (graphql("httpRequestsAdaptiveGroups", None), cloudflare.UNEXPECTED),
        (graphql("httpRequestsAdaptiveGroups", ["text"]), cloudflare.UNEXPECTED),
        (graphql("httpRequestsAdaptiveGroups", [{"count": "5", "dimensions": {}}]), cloudflare.UNEXPECTED),
        (graphql("httpRequestsAdaptiveGroups", [{"count": 5}]), cloudflare.UNEXPECTED),
        (TransportError("connection failed (TimeoutError)"), "connection failed (TimeoutError)"),
        (ResponseTooLarge("too large"), "too large"),
    ],
)
def test_errors(answer, message, fixture_body):
    cf, _ = client(fixture_body(answer) if isinstance(answer, str) else answer)
    with pytest.raises(CloudflareError) as caught:
        cf.requests_by_ip(WINDOW)
    assert str(caught.value) == message


def test_the_empty_zone_message_names_both_permissions():
    assert "Zone Read" in cloudflare.NO_ZONE and "Analytics Read" in cloudflare.NO_ZONE


def test_long_texts_are_cut():
    cf, _ = client(graphql("firewallEventsAdaptive", [event(clientRequestPath="/" * 5000, userAgent="u" * 300)]))
    row = cf.firewall_events(WINDOW).rows[0]
    assert (len(row["clientRequestPath"]), len(row["userAgent"])) == (300, 300)
    rows = [group(1, clientRequestPath="/" * 5000)]
    cf, _ = client(graphql("httpRequestsAdaptiveGroups", rows))
    assert len(cf.requests_of_ip(WINDOW, "192.0.2.1").rows[0]["dimensions"]["clientRequestPath"]) == 300


class FakeZone:
    """Holds one event for each given second and answers range queries the way Cloudflare does."""

    def __init__(self, seconds, too_large=lambda rows, limit: False):
        self.times = [START + timedelta(seconds=s) for s in seconds]
        self.too_large = too_large
        self.limits = []

    def __call__(self, query):
        start, end = (datetime.fromisoformat(t) for t in re.findall(r'datetime_\w+: "([^"]+)"', query))
        assert start < end
        limit = int(re.search(r"limit: (\d+)", query)[1])
        self.limits.append(limit)
        rows = [event(datetime=t.isoformat()) for t in self.times if start <= t < end][:limit]
        if self.too_large(rows, limit):
            return ResponseTooLarge("too large")
        return graphql("firewallEventsAdaptive", rows)


@pytest.fixture
def small_limit(monkeypatch):
    monkeypatch.setattr(cloudflare, "WAF_LIMIT", 10)


@pytest.mark.parametrize(
    ("seconds", "requests"),
    [
        (range(0, 9), 1),  # one row below the limit
        (range(0, 270, 30), 1),
        (range(0, 300, 30), 3),  # exactly at the limit: it cannot be told whether rows are missing
        ([*range(0, 9), 80, 150, 299], 5),
        (range(0, 300, 9), 7),
    ],
)
def test_splitting_loses_and_doubles_nothing(small_limit, seconds, requests):
    zone = FakeZone(seconds)
    cf, _ = client(zone)
    rows = cf.firewall_events(WINDOW)
    assert not rows.truncated
    assert [r["datetime"] for r in rows.rows] == [t.isoformat() for t in zone.times]
    assert len(zone.limits) == requests


def test_still_full_after_two_splits(small_limit):
    zone = FakeZone(range(300))
    rows = client(zone)[0].firewall_events(WINDOW)
    assert rows.truncated
    assert len(zone.limits) == 7
    assert [r["datetime"][14:19] for r in rows.rows[::10]] == ["00:00", "01:15", "02:30", "03:45"]
    assert len(rows.rows) == 40


def test_a_window_of_one_second_is_not_split(small_limit):
    zone = FakeZone([0] * 20)
    rows = client(zone)[0].firewall_events(Window(START, START + timedelta(seconds=1)))
    assert (len(rows.rows), rows.truncated, len(zone.limits)) == (10, True, 1)


def test_too_large_responses_are_split():
    zone = FakeZone(range(0, 300, 30), too_large=lambda rows, limit: len(rows) > 5)
    rows = client(zone)[0].firewall_events(WINDOW)
    assert (len(rows.rows), rows.truncated, len(zone.limits)) == (10, False, 3)


def test_too_large_quarters_are_asked_for_fewer_rows():
    zone = FakeZone(range(300), too_large=lambda rows, limit: limit > 100)
    rows = client(zone)[0].firewall_events(WINDOW)
    assert rows.truncated
    assert zone.limits.count(10_000) == 7 and zone.limits.count(100) == 4
    assert len(rows.rows) == 300


def test_too_large_even_with_few_rows_is_an_error():
    cf, _ = client(ResponseTooLarge("too large"))
    with pytest.raises(CloudflareError, match="too large even with few rows"):
        cf.firewall_events(WINDOW)


def test_full_group_page_is_marked(monkeypatch):
    monkeypatch.setattr(cloudflare, "GROUP_LIMIT", 2)
    for n, truncated in ((1, False), (2, True)):
        cf, _ = client(graphql("httpRequestsAdaptiveGroups", [group(1, clientIP="192.0.2.1")] * n))
        assert cf.requests_by_ip(WINDOW).truncated is truncated
