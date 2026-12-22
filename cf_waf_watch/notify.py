"""Alerts, and turning them into Discord and Slack messages without trusting their content."""

import logging
import math
import time
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Literal, Protocol
from urllib.parse import urlsplit, urlunsplit

from .transport import Post, TransportError, post_json

ATTEMPTS = 3
TIMEOUT = 15.0
COLOURS = {"critical": 0xE74C3C, "warning": 0xE67E22, "info": 0x95A5A6, "ok": 0x2ECC71}

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class Untrusted:
    text: str  # anything that came from Cloudflare except a validated IP or a number


Line = tuple[str | Untrusted, ...]  # plain str = text written in our source code, an IP or a number


@dataclass(frozen=True)
class Field:
    name: str
    lines: tuple[Line, ...]
    inline: bool = False


@dataclass(frozen=True)
class Alert:
    title: str  # never contains untrusted text
    severity: Literal["critical", "warning", "info", "ok"]
    fields: tuple[Field, ...] = ()
    cooldown_keys: tuple[str, ...] = ()  # recorded once the alert is delivered
    log_text: str = ""  # short description for the log


class DeliveryError(Exception):
    pass


class Notifier(Protocol):
    def send(self, alert: Alert) -> None: ...  # returns only if the webhook accepted it


def clean(text: str, limit: int = 100) -> str:
    text = "".join(
        "\ufffd" if (category := unicodedata.category(c))[0] == "C" or category in ("Zl", "Zp") else c for c in text
    )
    text = " ".join(text.replace("`", "'").split())
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return text or "(empty)"


def _plain(text: str) -> str:
    return text


def _slack_escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _length(text: str) -> int:
    """UTF-16 units: never fewer than the "characters" a platform counts."""
    return len(text.encode("utf-16-le", "surrogatepass")) // 2


def _render_line(line: Line, escape: Callable[[str], str]) -> str:
    # Escaping comes after cutting, so that an entity is never split.
    return "".join(f"`{escape(clean(p.text))}`" if isinstance(p, Untrusted) else escape(p) for p in line)


def _render_lines(lines: tuple[Line, ...], escape: Callable[[str], str], limit: int) -> str | None:
    """As many whole lines as fit, or None if there is no room at all."""
    rendered = [_render_line(line, escape) for line in lines]
    for kept in range(len(rendered), -1, -1):
        rest = [f"… {len(rendered) - kept} more"] if kept < len(rendered) else []
        text = "\n".join(rendered[:kept] + rest)
        if _length(text) <= limit:
            return text
    return None


def render_discord(alert: Alert, events_url: str | None, now: datetime) -> dict:
    title = alert.title[:256]
    room = 6000 - _length(title)
    fields = []
    for f in alert.fields[:25]:
        name = f.name[:256]
        value = _render_lines(f.lines, _plain, min(1024, room - _length(name)))
        if not value:
            continue
        fields.append({"name": name, "value": value, "inline": f.inline})
        room -= _length(name) + _length(value)
    embed = {
        "title": title,
        "color": COLOURS[alert.severity],
        "timestamp": now.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "fields": fields,
    }
    if events_url:
        embed["url"] = events_url
    return {"username": "cf-waf-watch", "allowed_mentions": {"parse": []}, "embeds": [embed]}


def _slack_section(text: str) -> dict:
    return {"type": "section", "text": {"type": "mrkdwn", "verbatim": True, "text": text}}


def render_slack(alert: Alert, events_url: str | None) -> dict:
    title = _slack_escape(alert.title[:150])
    blocks: list[dict] = [{"type": "header", "text": {"type": "plain_text", "text": title, "emoji": False}}]
    for f in alert.fields[:25]:
        heading = f"*{_slack_escape(f.name)}*\n"
        value = _render_lines(f.lines, _slack_escape, 3000 - _length(heading))
        if value:
            blocks.append(_slack_section(heading + value))
    if events_url:
        blocks.append(_slack_section(f"<{events_url}|Security events>"))
    return {"text": title, "unfurl_links": False, "unfurl_media": False, "blocks": blocks}


def _retry_after(value: str | None) -> float:
    try:
        seconds = float(value or "")
    except ValueError:
        return 2.0
    return 2.0 if math.isnan(seconds) else min(max(seconds, 1.0), 30.0)


class _WebhookNotifier:
    def __init__(
        self,
        url: str,
        events_url: str | None,
        post: Post = post_json,
        sleep: Callable[[float], object] = time.sleep,
    ):
        self._url = url
        self._events_url = events_url
        self._post = post
        self._sleep = sleep

    def _render(self, alert: Alert) -> dict:
        raise NotImplementedError

    def send(self, alert: Alert) -> None:
        status = self._deliver(self._render(alert))
        if status in (400, 413):
            # Text chosen by an attacker must not be able to suppress the alert.
            log.warning("webhook refused the content (HTTP %d), sending only the title", status)
            status = self._deliver(self._render(replace(alert, fields=())))
        if not 200 <= status < 300:
            raise DeliveryError(f"webhook refused the message (HTTP {status})")

    def _deliver(self, payload: dict) -> int:
        """Return the final HTTP status, or raise DeliveryError when all attempts are used up."""
        problem = ""
        for attempt in range(1, ATTEMPTS + 1):
            pause = 2.0
            try:
                response = self._post(self._url, {}, payload, TIMEOUT)
            except TransportError as error:
                problem = str(error)
            else:
                if response.status != 429 and response.status < 500:
                    return response.status
                problem = f"HTTP {response.status}"
                if response.status == 429:
                    pause = _retry_after(response.headers.get("retry-after"))
            if attempt < ATTEMPTS:
                self._sleep(pause)
        raise DeliveryError(f"webhook not reachable after {ATTEMPTS} attempts: {problem}")


def _with_wait(url: str) -> str:
    """Without wait=true, Discord reports success even for a message that it did not save."""
    parts = urlsplit(url)
    query = [p for p in parts.query.split("&") if p and p.partition("=")[0] != "wait"]
    return urlunsplit(parts._replace(query="&".join([*query, "wait=true"])))


class DiscordNotifier(_WebhookNotifier):
    def __init__(
        self,
        url: str,
        events_url: str | None,
        post: Post = post_json,
        sleep: Callable[[float], object] = time.sleep,
    ):
        super().__init__(_with_wait(url), events_url, post, sleep)

    def _render(self, alert: Alert) -> dict:
        return render_discord(alert, self._events_url, datetime.now(UTC))


class SlackNotifier(_WebhookNotifier):
    def _render(self, alert: Alert) -> dict:
        return render_slack(alert, self._events_url)
