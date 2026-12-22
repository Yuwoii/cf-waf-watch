import logging

import pytest

from cf_waf_watch.config import ConfigError, load_config, setup_logging

from .conftest import ENV, TOKEN, WEBHOOK


def problems(env):
    with pytest.raises(ConfigError) as caught:
        load_config(env)
    return caught.value.problems


@pytest.fixture
def logger():
    yield logging.getLogger("cf_waf_watch.test")
    logging.getLogger("cf_waf_watch").handlers.clear()


def test_defaults():
    cfg = load_config(ENV)
    assert (cfg.webhook_kind, cfg.webhook_url) == ("discord", WEBHOOK)
    assert (cfg.waf_min_events, cfg.ip_req_threshold, cfg.host_req_threshold) == (5, 300, 1000)
    assert (cfg.cooldown_seconds, cfg.ingest_lag_seconds) == (21600, 120)
    assert (cfg.exclude, str(cfg.state_file), cfg.events_url) == ((), "/state/state.json", None)


def test_empty_and_blank_values_mean_unset():
    names = ["SLACK_WEBHOOK_URL", "CF_ACCOUNT_ID", "WAF_MIN_EVENTS", "EXCLUDE_IPS", "STATE_FILE", "COOLDOWN_SECONDS"]
    assert load_config({**ENV, **dict.fromkeys(names, "  ")}) == load_config(ENV)
    assert "CF_API_TOKEN is not set" in problems({**ENV, "CF_API_TOKEN": " "})


def test_all_problems_are_reported_together():
    found = problems({"CF_ZONE_ID": "xyz", "WAF_MIN_EVENTS": "0", "EXCLUDE_IPS": "192.0.2.1, nonsense"})
    text = "\n".join(found)
    assert len(found) == 5
    for name in ("CF_API_TOKEN", "CF_ZONE_ID", "DISCORD_WEBHOOK_URL", "WAF_MIN_EVENTS", "'nonsense'"):
        assert name in text


def test_exactly_one_webhook():
    slack = "https://hooks.example.com/services/T0/B0/example"
    neither = {k: v for k, v in ENV.items() if k != "DISCORD_WEBHOOK_URL"}
    assert "exactly one" in problems(neither)[0]
    assert "exactly one" in problems({**ENV, "SLACK_WEBHOOK_URL": slack})[0]
    cfg = load_config({**neither, "SLACK_WEBHOOK_URL": slack})
    assert (cfg.webhook_kind, cfg.webhook_url) == ("slack", slack)


@pytest.mark.parametrize(
    "url",
    [
        "http://example.com/hook",
        "https:///hook",
        "https://user:pw@example.com/hook",
        "https://example.com:99999/hook",
        "https://example.com/a b",
        "https://[broken/hook",
        "https://example.com/ü",
    ],
)
def test_bad_webhook_urls_are_refused_without_being_shown(url):
    found = problems({**ENV, "DISCORD_WEBHOOK_URL": url})
    assert found == ["DISCORD_WEBHOOK_URL must be an https:// URL without spaces, user name or password"]


@pytest.mark.parametrize(
    ("name", "bad", "good"),
    [
        ("WAF_MIN_EVENTS", ["0", "-1", "1.5", "1_000", "five"], "1"),
        ("IP_REQ_THRESHOLD", ["0"], "1"),
        ("HOST_REQ_THRESHOLD", ["0"], "1"),
        ("COOLDOWN_SECONDS", ["-1"], "0"),
        ("INGEST_LAG_SECONDS", ["-1", "901"], "900"),
        ("CF_ZONE_NAME", ["localhost", "https://example.com", "-a.example.com"], "Example.com"),
        ("CF_ACCOUNT_ID", ["0123"], "0123456789ABCDEF0123456789ABCDEF"),
    ],
)
def test_ranges(name, bad, good):
    for value in bad:
        assert problems({**ENV, name: value})[0].startswith(f"{name} must be")
    load_config({**ENV, name: good})


@pytest.mark.parametrize("path", [".", "/"])
def test_the_state_file_needs_a_name(path):
    assert problems({**ENV, "STATE_FILE": path}) == ["STATE_FILE must be the path of a file"]


def test_events_url_needs_account_and_zone_name(caplog):
    account = "ABCDEF0123456789ABCDEF0123456789"
    cfg = load_config({**ENV, "CF_ACCOUNT_ID": account, "CF_ZONE_NAME": "Example.com"})
    assert cfg.events_url == f"https://dash.cloudflare.com/{account.lower()}/example.com/security/events"
    assert not caplog.records
    assert load_config({**ENV, "CF_ACCOUNT_ID": account}).events_url is None
    assert "CF_ZONE_NAME" in caplog.text


def test_exclusions_match_by_value_not_by_spelling():
    cfg = load_config({**ENV, "EXCLUDE_IPS": "2001:DB8:0:0::1, 198.51.100.7/24,"})
    assert cfg.excluded("2001:db8::1")
    assert cfg.excluded("198.51.100.200")
    assert not cfg.excluded("2001:db8::2")
    assert not cfg.excluded("192.0.2.1")


def test_secrets_are_not_in_repr_or_errors():
    assert TOKEN not in repr(load_config(ENV))
    assert WEBHOOK not in repr(load_config(ENV))
    found = problems({**ENV, "CF_API_TOKEN": "secret with spaces", "DISCORD_WEBHOOK_URL": "http://example.com/secret"})
    assert "secret" not in " ".join(found)


def test_secrets_are_not_in_logs(capsys, logger):
    url = WEBHOOK + "?thread_id=example-thread"
    setup_logging(load_config({**ENV, "DISCORD_WEBHOOK_URL": url}).secrets)
    logger.info("token %s url %s", TOKEN, url)
    logger.info("path /api/webhooks/1/example-webhook-secret and query thread_id=example-thread")
    try:
        raise RuntimeError(f"failed for {url} with {TOKEN}")
    except RuntimeError:
        logger.exception("oops")
    out = capsys.readouterr().out
    assert out.count("[redacted]") == 6
    for secret in (TOKEN, "example-webhook-secret", "example-thread"):
        assert secret not in out
    assert "Traceback (most recent call last):\n" in out


def test_a_short_webhook_path_does_not_ruin_the_log(capsys, logger):
    setup_logging(load_config({**ENV, "DISCORD_WEBHOOK_URL": "https://example.com/"}).secrets)
    logger.info("GET /a/b from https://example.com/")
    assert capsys.readouterr().out.endswith("Z INFO GET /a/b from [redacted]\n")


def test_log_lines_cannot_be_forged(capsys, logger):
    setup_logging([])
    logger.info("host %s", "a\n2026-01-01T00:00:00Z INFO fake\x1b[31m\u202e\u2028\ud800")
    out = capsys.readouterr().out
    assert out.count("\n") == 1
    assert r"a\n2026-01-01T00:00:00Z INFO fake\x1b[31m\u202e\u2028\ud800" in out
