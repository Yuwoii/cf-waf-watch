"""Settings from the environment, and logging that never shows them."""

import logging
import re
import sys
import time
import unicodedata
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from ipaddress import IPv4Network, IPv6Network, ip_address, ip_network
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

DEFAULT_STATE_FILE = "/state/state.json"
MIN_SECRET_LENGTH = 8

log = logging.getLogger(__name__)


class ConfigError(Exception):
    def __init__(self, problems: list[str]):
        super().__init__("; ".join(problems))
        self.problems = problems


@dataclass(frozen=True)
class Config:
    api_token: str = field(repr=False)
    zone_id: str
    webhook_kind: Literal["discord", "slack"]
    webhook_url: str = field(repr=False)
    account_id: str | None
    zone_name: str | None
    waf_min_events: int
    ip_req_threshold: int
    host_req_threshold: int
    cooldown_seconds: int
    exclude: tuple[IPv4Network | IPv6Network, ...]
    ingest_lag_seconds: int
    state_file: Path

    @property
    def events_url(self) -> str | None:
        if self.account_id and self.zone_name:
            return f"https://dash.cloudflare.com/{self.account_id}/{self.zone_name}/security/events"
        return None

    @property
    def secrets(self) -> list[str]:
        """Everything that must not appear in a log line."""
        url = urlsplit(self.webhook_url)
        # Redacting a path such as "/" would ruin every line.
        parts = [p for p in (url.path, url.query) if len(p) >= MIN_SECRET_LENGTH]
        return [self.api_token, self.webhook_url, *parts]

    def excluded(self, ip: str) -> bool:
        address = ip_address(ip)
        return any(address in network for network in self.exclude)


def _printable(value: str) -> bool:
    return re.fullmatch(r"[!-~]+", value) is not None


def _valid_webhook(value: str) -> bool:
    try:
        url = urlsplit(value)
        _ = url.port  # raises ValueError when it is not a valid port
    except ValueError:
        return False
    return _printable(value) and url.scheme == "https" and bool(url.hostname) and "@" not in url.netloc


def state_file(env: Mapping[str, str]) -> Path:
    return Path(env.get("STATE_FILE", "").strip() or DEFAULT_STATE_FILE)


def load_config(env: Mapping[str, str]) -> Config:
    problems: list[str] = []

    def get(name: str) -> str:
        return env.get(name, "").strip()

    def checked(name: str, valid: Callable[[str], object], rule: str, required: bool = False) -> str | None:
        value = get(name)
        if not value:
            if required:
                problems.append(f"{name} is not set")
            return None
        if not valid(value):
            problems.append(f"{name} must be {rule}")
            return None
        return value

    def number(name: str, default: int, low: int, high: int | None = None) -> int:
        value = get(name)
        if not value:
            return default
        if not re.fullmatch(r"[0-9]{1,15}", value) or int(value) < low or (high is not None and int(value) > high):
            limits = f"of at least {low}" if high is None else f"from {low} to {high}"
            problems.append(f"{name} must be a whole number {limits}")
            return default
        return int(value)

    def is_id(value: str) -> object:
        return re.fullmatch(r"[0-9a-fA-F]{32}", value)

    def is_hostname(value: str) -> object:
        label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
        return len(value) <= 253 and re.fullmatch(rf"{label}(?:\.{label})+", value, re.IGNORECASE)

    token = checked("CF_API_TOKEN", _printable, "printable ASCII without spaces", required=True)
    zone_id = checked("CF_ZONE_ID", is_id, "32 hex characters", required=True)
    account_id = checked("CF_ACCOUNT_ID", is_id, "32 hex characters")
    zone_name = checked("CF_ZONE_NAME", is_hostname, "a domain such as example.com")

    webhook_rule = "an https:// URL without spaces, user name or password"
    discord = checked("DISCORD_WEBHOOK_URL", _valid_webhook, webhook_rule)
    slack = checked("SLACK_WEBHOOK_URL", _valid_webhook, webhook_rule)
    if bool(get("DISCORD_WEBHOOK_URL")) == bool(get("SLACK_WEBHOOK_URL")):
        problems.append("set exactly one of DISCORD_WEBHOOK_URL and SLACK_WEBHOOK_URL")

    path = state_file(env)
    if not path.name:
        problems.append("STATE_FILE must be the path of a file")

    exclude = []
    for item in filter(None, (part.strip() for part in get("EXCLUDE_IPS").split(","))):
        try:
            exclude.append(ip_network(item, strict=False))
        except ValueError:
            problems.append(f"EXCLUDE_IPS: {item!r} is not an IP address or CIDR range")

    numbers = {
        "waf_min_events": number("WAF_MIN_EVENTS", 5, 1),
        "ip_req_threshold": number("IP_REQ_THRESHOLD", 300, 1),
        "host_req_threshold": number("HOST_REQ_THRESHOLD", 1000, 1),
        "cooldown_seconds": number("COOLDOWN_SECONDS", 21600, 0),
        "ingest_lag_seconds": number("INGEST_LAG_SECONDS", 120, 0, 900),
    }

    if problems:
        raise ConfigError(problems)
    if bool(account_id) != bool(zone_name):
        log.warning("alerts link to the security events only if both CF_ACCOUNT_ID and CF_ZONE_NAME are set")
    return Config(
        api_token=token or "",
        zone_id=(zone_id or "").lower(),
        webhook_kind="discord" if discord else "slack",
        webhook_url=discord or slack or "",
        account_id=account_id.lower() if account_id else None,
        zone_name=zone_name.lower() if zone_name else None,
        exclude=tuple(exclude),
        state_file=path,
        **numbers,
    )


def _escape(text: str, keep: str = "") -> str:
    """Make control, invisible and line-breaking characters visible."""
    return "".join(
        c.encode("unicode_escape").decode()
        if c not in keep and unicodedata.category(c) in ("Cc", "Cf", "Cs", "Zl", "Zp")
        else c
        for c in text
    )


class _Formatter(logging.Formatter):
    converter = time.gmtime

    def __init__(self, secrets: Iterable[str]):
        super().__init__("%(asctime)sZ %(levelname)s %(message)s", "%Y-%m-%dT%H:%M:%S")
        self._secrets = sorted({s for s in secrets if s}, key=len, reverse=True)

    def _redact(self, text: str) -> str:
        for secret in self._secrets:
            text = text.replace(secret, "[redacted]")
        return text

    def format(self, record: logging.LogRecord) -> str:
        record.message = record.getMessage()
        record.asctime = self.formatTime(record, self.datefmt)
        line = _escape(self._redact(self.formatMessage(record)))
        if record.exc_info:
            line += "\n" + _escape(self._redact(self.formatException(record.exc_info)), keep="\n")
        return line


def setup_logging(secrets: Iterable[str]) -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(_Formatter(secrets))
    logger = logging.getLogger("cf_waf_watch")
    logger.setLevel(logging.INFO)
    logger.handlers[:] = [handler]
