"""Client for the two GraphQL analytics datasets that a Free zone offers."""

import json
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from ipaddress import ip_address

from .transport import Post, ResponseTooLarge, TransportError, post_json

ENDPOINT = "https://api.cloudflare.com/client/v4/graphql"
TIMEOUT = 30.0
WAF_LIMIT = 10_000
WAF_FALLBACK_LIMIT = 100  # fits into transport.MAX_BODY even with 160 KB per row
WAF_SPLITS = 2
GROUP_LIMIT = 5_000
MAX_TEXT = 300

FIREWALL_COLUMNS = (
    "datetime clientIP clientRequestHTTPHost clientRequestPath action source description "
    "clientCountryName clientASNDescription clientAsn userAgent"
)
NO_ZONE = (
    "Cloudflare returned no zone for CF_ZONE_ID. The token needs Zone Read and Analytics Read on this zone "
    '(see "Token setup" in the README), or the zone ID is wrong.'
)
UNEXPECTED = "unexpected response from Cloudflare"


class CloudflareError(Exception):
    pass


@dataclass(frozen=True)
class Window:
    start: datetime  # aware UTC, whole seconds; start inclusive, end exclusive
    end: datetime


@dataclass(frozen=True)
class Rows:
    rows: list[dict]
    truncated: bool


def iso(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def _between(w: Window) -> str:
    return f"datetime_geq: {json.dumps(iso(w.start))}, datetime_lt: {json.dumps(iso(w.end))}"


def _cut(row: dict) -> dict:
    """Shorten the texts, which the visitor chooses, while parsing: this keeps the collected rows small."""
    return {k: v[:MAX_TEXT] if isinstance(v, str) else v for k, v in row.items()}


def _is_group(row: dict) -> bool:
    return type(row.get("count")) is int and isinstance(row.get("dimensions"), dict)


def _parse(status: int, body: bytes, dataset: str) -> list[dict]:
    try:
        data = json.loads(body, object_hook=_cut)
    except (ValueError, RecursionError):
        data = None
    errors = data.get("errors") if isinstance(data, dict) else None
    if errors:
        try:
            message = errors[0]["message"]
        except (LookupError, TypeError):
            message = None
        # Cloudflare also reports errors with status 200, and beside partial data.
        message = " ".join(message.split())[:300] if isinstance(message, str) else ""
        raise CloudflareError(message or UNEXPECTED)
    if status != 200:
        raise CloudflareError(f"Cloudflare answered HTTP {status}")
    try:
        zones = data["data"]["viewer"]["zones"]
        if zones == []:
            raise CloudflareError(NO_ZONE)
        rows = zones[0][dataset]
    except (LookupError, TypeError):
        raise CloudflareError(UNEXPECTED) from None
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise CloudflareError(UNEXPECTED)
    return rows


class Cloudflare:
    def __init__(self, token: str, zone_id: str, post: Post = post_json):
        self._headers = {"Authorization": f"Bearer {token}"}
        self._zone_id = zone_id
        self._post = post

    def firewall_events(self, w: Window) -> Rows:
        return self._firewall_events(w, WAF_SPLITS)

    def requests_by_ip(self, w: Window) -> Rows:
        return self._groups(_between(w), "clientIP clientCountryName")

    def requests_by_host(self, w: Window) -> Rows:
        return self._groups(_between(w), "clientRequestHTTPHost")

    def requests_of_ip(self, w: Window, ip: str) -> Rows:
        address = json.dumps(str(ip_address(ip)))
        return self._groups(
            f"{_between(w)}, clientIP: {address}", "clientRequestHTTPHost edgeResponseStatus clientRequestPath"
        )

    def _firewall_events(self, w: Window, splits: int) -> Rows:
        rows = self._unless_too_large(lambda: self._firewall_page(w, WAF_LIMIT))
        if rows is not None and len(rows) < WAF_LIMIT:
            return Rows(rows, truncated=False)
        middle = (w.start + (w.end - w.start) / 2).replace(microsecond=0)
        if splits and w.start < middle:
            rows = None  # free the memory before asking for the halves
            first = self._firewall_events(Window(w.start, middle), splits - 1)
            second = self._firewall_events(Window(middle, w.end), splits - 1)
            return Rows(first.rows + second.rows, first.truncated or second.truncated)
        if rows is None:
            rows = self._unless_too_large(lambda: self._firewall_page(w, WAF_FALLBACK_LIMIT))
        if rows is None:
            raise CloudflareError("Cloudflare's response is too large even with few rows")
        return Rows(rows, truncated=True)

    @staticmethod
    def _unless_too_large(query: Callable[[], list[dict]]) -> list[dict] | None:
        try:
            return query()
        except ResponseTooLarge:
            return None

    def _firewall_page(self, w: Window, limit: int) -> list[dict]:
        node = (
            f"firewallEventsAdaptive(limit: {limit}, filter: {{{_between(w)}}}, orderBy: [datetime_ASC]) "
            f"{{ {FIREWALL_COLUMNS} }}"
        )
        return self._query("firewallEventsAdaptive", node)

    def _groups(self, conditions: str, dimensions: str) -> Rows:
        node = (
            f"httpRequestsAdaptiveGroups(limit: {GROUP_LIMIT}, filter: {{{conditions}}}, orderBy: [count_DESC]) "
            f"{{ count dimensions {{ {dimensions} }} }}"
        )
        try:
            rows = self._query("httpRequestsAdaptiveGroups", node)
        except ResponseTooLarge as error:
            raise CloudflareError(str(error)) from None
        if not all(_is_group(row) for row in rows):
            raise CloudflareError(UNEXPECTED)
        return Rows(rows, truncated=len(rows) >= GROUP_LIMIT)

    def _query(self, dataset: str, node: str) -> list[dict]:
        zone = json.dumps(self._zone_id)
        query = f"{{ viewer {{ zones(filter: {{zoneTag: {zone}}}) {{ {node} }} }} }}"
        try:
            response = self._post(ENDPOINT, self._headers, {"query": query}, TIMEOUT)
        except ResponseTooLarge:
            raise
        except TransportError as error:
            raise CloudflareError(str(error)) from None
        return _parse(response.status, response.body, dataset)
