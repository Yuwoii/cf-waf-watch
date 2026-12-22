import json
import re
from datetime import UTC, datetime

import pytest

from cf_waf_watch.notify import (
    Alert,
    DeliveryError,
    DiscordNotifier,
    Field,
    SlackNotifier,
    Untrusted,
    clean,
    render_discord,
    render_slack,
)
from cf_waf_watch.transport import Response, TransportError

NOW = datetime(2026, 1, 1, 10, 7, 3, tzinfo=UTC)
LINK = "https://dash.cloudflare.com/x/example.com/security/events"
HOSTILE = [
    "`code` escape ``` fence",
    "two\nlines\r\n# heading",
    "@everyone @here",
    "<!channel> <@U0EXAMPLE> <https://example.com|click>",
    "[x](https://example.com)",
    "https://example.com/plain",
    "a\u202eb\u200bc\u2066d\ufeffe\x00f\x1b[31m",
    "x" * 10_000,
    "\U0001f4a5" * 10_000,
    "&" * 10_000,
    "&amp;<>" * 50,
    "*bold* _it_ ~s~ ||spoiler||",
    "   ",
    "",
    "\ud800",
]


def units(text):
    return len(text.encode("utf-16-le")) // 2


def alert(*texts, fields=1, lines=1):
    line = tuple(part for text in texts for part in (Untrusted(text), " ×1 "))
    return Alert("Managed rule hit: 192.0.2.10", "critical", (Field("Paths", (line,) * lines),) * fields)


@pytest.mark.parametrize("text", HOSTILE)
def test_hostile_text_stays_inside_its_code_span_on_discord(text):
    value = render_discord(alert(text, text), None, NOW)["embeds"][0]["fields"][0]["value"]
    # Exactly the four backticks and the plain text written by the program are outside the spans.
    assert re.sub(r"`[^`\n]+`", "SPAN", value) == "SPAN ×1 SPAN ×1 "
    value.encode()  # no lone surrogates left
    assert not re.search("[\u202e\u200b\u2066\ufeff\x00\x1b]", value)


@pytest.mark.parametrize("text", HOSTILE)
def test_hostile_text_stays_inside_its_code_span_on_slack(text):
    section = render_slack(alert(text, text), None)["blocks"][1]["text"]["text"]
    assert re.sub(r"`[^`\n]+`", "SPAN", section) == "*Paths*\nSPAN ×1 SPAN ×1 "
    assert "<" not in section and ">" not in section
    assert re.fullmatch(r"(?:[^&]|&(?:amp|lt|gt);)*", section)  # no entity is split
    section.encode()


def test_clean():
    assert clean("a`b") == "a'b"
    assert clean("  a \u00a0 b  ") == "a b"
    assert clean("a\nb") == "a\ufffdb"
    assert clean("abcdef", 5) == "abcd…"
    assert clean("abcde", 5) == "abcde"
    assert clean(" ") == "(empty)"


@pytest.mark.parametrize("text", HOSTILE)
def test_platform_limits_hold(text):
    big = alert(*[text[:300]] * 3, fields=30, lines=40)
    embed = render_discord(big, LINK, NOW)["embeds"][0]
    assert 1 <= len(embed["fields"]) <= 25
    assert all(1 <= units(f["value"]) <= 1024 for f in embed["fields"])
    assert units(embed["title"]) + sum(units(f["name"]) + units(f["value"]) for f in embed["fields"]) <= 6000
    blocks = render_slack(big, LINK)["blocks"]
    assert len(blocks) <= 50
    assert all(units(b["text"]["text"]) <= 3000 for b in blocks[1:])


def test_long_lists_end_with_the_number_of_lines_left_out():
    lines = tuple((Untrusted("x" * 90), f" ×{n}") for n in range(20))
    long = Alert("t", "info", (Field("Paths", lines),))
    value = render_discord(long, None, NOW)["embeds"][0]["fields"][0]["value"].split("\n")
    assert value[-1] == f"… {20 - (len(value) - 1)} more"
    assert all(re.fullmatch(r"`x{90}` ×\d+", line) for line in value[:-1])
    assert len(value) == 11


def test_discord_payload():
    a = Alert("Managed rule hit: 192.0.2.10", "critical", (Field("Paths", ((Untrusted("/wp-login.php"), " ×12"),)),))
    assert render_discord(a, LINK, NOW) == {
        "username": "cf-waf-watch",
        "allowed_mentions": {"parse": []},
        "embeds": [
            {
                "title": "Managed rule hit: 192.0.2.10",
                "color": 15158332,
                "url": LINK,
                "timestamp": "2026-01-01T10:07:03Z",
                "fields": [{"name": "Paths", "value": "`/wp-login.php` ×12", "inline": False}],
            }
        ],
    }
    assert "url" not in render_discord(a, None, NOW)["embeds"][0]


def test_slack_payload():
    a = Alert("Managed rule hit: 192.0.2.10", "critical", (Field("Paths", ((Untrusted("/a&b"), " ×12"),)),))
    payload = render_slack(a, LINK)
    assert (payload["text"], payload["unfurl_links"], payload["unfurl_media"]) == (a.title, False, False)
    assert payload["blocks"] == [
        {"type": "header", "text": {"type": "plain_text", "text": a.title, "emoji": False}},
        {"type": "section", "text": {"type": "mrkdwn", "verbatim": True, "text": "*Paths*\n`/a&amp;b` ×12"}},
        {"type": "section", "text": {"type": "mrkdwn", "verbatim": True, "text": f"<{LINK}|Security events>"}},
    ]
    assert len(render_slack(a, None)["blocks"]) == 2


class FakePost:
    """Answers with the given statuses, (status, Retry-After) pairs or exceptions, in order."""

    def __init__(self, *results):
        self.results = list(results)
        self.calls = []

    def __call__(self, url, headers, payload, timeout):
        self.calls.append((url, headers, json.dumps(payload), timeout))
        result = self.results.pop(0)
        if isinstance(result, Exception):
            raise result
        status, retry_after = result if isinstance(result, tuple) else (result, None)
        return Response(status, {} if retry_after is None else {"retry-after": retry_after}, b"private reply")


LOST = TransportError("connection failed (TimeoutError)")


@pytest.mark.parametrize("notifier", [DiscordNotifier, SlackNotifier])
@pytest.mark.parametrize(
    ("results", "sleeps", "error"),
    [
        ([200], [], None),
        ([204], [], None),
        ([(429, "3"), 200], [3], None),
        ([(429, "0.1"), (429, "9999"), 200], [1, 30], None),
        ([(429, None), (429, "soon"), 200], [2, 2], None),
        ([(429, "nan"), (429, "inf"), 200], [2, 30], None),
        ([(429, "1")] * 3, [1, 1], "HTTP 429"),
        ([500, LOST, 200], [2, 2], None),
        ([503] * 3, [2, 2], "HTTP 503"),
        ([LOST] * 3, [2, 2], "TimeoutError"),
        ([400, 200], [], None),
        ([413, 500, 200], [2], None),
        ([400, 400], [], r"refused the message \(HTTP 400\)"),
        ([400, 404], [], r"refused the message \(HTTP 404\)"),
        ([302], [], r"refused the message \(HTTP 302\)"),
        ([404], [], r"refused the message \(HTTP 404\)"),
    ],
)
def test_delivery(notifier, results, sleeps, error, caplog):
    post, slept = FakePost(*results), []
    sender = notifier("https://example.com/hook", None, post, slept.append)
    if error:
        with pytest.raises(DeliveryError, match=error):
            sender.send(alert("/marker"))
    else:
        sender.send(alert("/marker"))
    assert slept == sleeps
    assert not post.results  # every prepared answer was used, and no more
    assert "private reply" not in caplog.text
    assert all(headers == {} and timeout == 15 for _, headers, _, timeout in post.calls)


@pytest.mark.parametrize("notifier", [DiscordNotifier, SlackNotifier])
def test_refused_content_is_sent_again_as_title_only(notifier):
    post = FakePost(400, 200)
    notifier("https://example.com/hook", None, post, None).send(alert("/marker"))
    first, second = (body for _, _, body, _ in post.calls)
    assert "/marker" in first and "/marker" not in second
    assert "Managed rule hit: 192.0.2.10" in second


@pytest.mark.parametrize(
    ("url", "sent_to"),
    [
        ("https://example.com/hook", "https://example.com/hook?wait=true"),
        ("https://example.com/hook?thread_id=1&wait=false", "https://example.com/hook?thread_id=1&wait=true"),
    ],
)
def test_discord_is_asked_to_confirm_that_the_message_was_saved(url, sent_to):
    post = FakePost(200, 200)
    DiscordNotifier(url, None, post).send(alert("x"))
    SlackNotifier(url, None, post).send(alert("x"))
    assert [call[0] for call in post.calls] == [sent_to, url]
