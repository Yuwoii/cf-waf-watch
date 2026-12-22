import json
import logging
import signal
import subprocess
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from cf_waf_watch.__main__ import main
from cf_waf_watch.transport import Response

from .conftest import ENV, TOKEN, WEBHOOK, event, graphql, group

ROOT = Path(__file__).parent.parent
PAST = ["2026-01-01T10:00:00Z", "2026-01-01T11:00:00Z"]


def command(module, args):
    return [sys.executable, "-m", module, *args]


def run(*args, env=ENV, module="tests.run_with_fakes"):
    result = subprocess.run(command(module, args), cwd=ROOT, env=env, capture_output=True, text=True, timeout=30)
    return result.returncode, result.stdout + result.stderr


def test_missing_configuration():
    # The real entry point: it stops before it contacts anyone.
    code, output = run(env={}, module="cf_waf_watch")
    assert code == 2
    for name in ("CF_API_TOKEN", "CF_ZONE_ID", "DISCORD_WEBHOOK_URL"):
        assert name in output


def test_healthcheck_needs_only_the_state_file(tmp_path):
    env = {"STATE_FILE": str(tmp_path / "state.json")}
    assert run("--healthcheck", env=env, module="cf_waf_watch") == (1, "no state file\n")


@pytest.mark.parametrize(
    "args",
    [
        ["--unknown"],
        ["--test", "--healthcheck"],
        ["--replay", PAST[0]],
        ["--replay", PAST[1], PAST[0]],
        ["--replay", PAST[0], PAST[0]],
        ["--replay", "2026-01-01T10:00:00", PAST[1]],
        ["--replay", "2026-01-01T10:00:00.5Z", PAST[1]],
        ["--replay", "yesterday", PAST[1]],
        ["--replay", "0001-01-01T00:00:00+05:00", PAST[1]],
        ["--replay", PAST[0], "2026-01-01T16:00:01Z"],
        ["--replay", *((datetime.now(UTC) + timedelta(hours=h)).isoformat(timespec="seconds") for h in (0, 1))],
    ],
)
def test_bad_arguments(args):
    code, output = run(*args)
    assert code == 2
    assert "Traceback" not in output


def test_replay_and_test(tmp_path):
    env = {**ENV, "STATE_FILE": str(tmp_path / "missing" / "state.json")}  # neither command needs it
    code, output = run("--replay", "2026-01-01T12:00:00+02:00", "2026-01-01T18:00:00+02:00", env=env)
    assert code == 0
    assert "waf 2026-01-01T10:00:00Z..2026-01-01T10:05:00Z" in output
    assert "replay finished: 72 windows" in output
    assert run("--test", env=env)[0] == 0
    assert run("--test", env={**env, "FAKE_WEBHOOK_STATUS": "404"})[0] == 1


@pytest.fixture
def restore_process():
    """main() changes signal handlers and logging, which matters when it runs inside the test process."""
    handlers = {sig: signal.getsignal(sig) for sig in (signal.SIGTERM, signal.SIGINT)}
    yield
    for sig, handler in handlers.items():
        signal.signal(sig, handler)
    logging.getLogger("cf_waf_watch").handlers.clear()


SLACK = "https://hooks.example.com/services/T0/B0/example"


@pytest.mark.parametrize(("variable", "url"), [("DISCORD_WEBHOOK_URL", WEBHOOK), ("SLACK_WEBHOOK_URL", SLACK)])
def test_an_alert_reaches_the_configured_webhook_with_a_link(restore_process, variable, url):
    account = "abcdef0123456789abcdef0123456789"
    env = {k: v for k, v in ENV.items() if k != "DISCORD_WEBHOOK_URL"}
    env |= {variable: url, "CF_ACCOUNT_ID": account, "CF_ZONE_NAME": "example.com"}
    sent = []

    def post(to, headers, payload, timeout):
        if to.startswith("https://api.cloudflare.com/"):
            if "firewallEventsAdaptive" in payload["query"]:
                return Response(200, {}, graphql("firewallEventsAdaptive", [event(source="firewallManaged")]))
            return Response(200, {}, graphql("httpRequestsAdaptiveGroups", [group(1)]))
        sent.append((to, payload))
        return Response(200, {}, b"")

    assert main(["--replay", PAST[0], "2026-01-01T10:05:00Z"], env, post) == 0
    [(to, payload)] = sent
    assert to.partition("?")[0] == url
    assert ("embeds" if variable.startswith("DISCORD") else "blocks") in payload
    assert f"https://dash.cloudflare.com/{account}/example.com/security/events" in json.dumps(payload)


def test_secrets_are_removed_from_the_log(restore_process, capsys):
    def post(to, headers, payload, timeout):
        body = {"errors": [{"message": f"bad token {TOKEN} for {WEBHOOK}"}]}
        return Response(200, {}, json.dumps(body).encode())

    assert main(["--test"], ENV, post) == 1
    output = capsys.readouterr().out
    assert "bad token [redacted] for [redacted]" in output
    assert TOKEN not in output and "example-webhook-secret" not in output


def test_a_signal_cuts_a_retry_pause_short(restore_process):
    def post(to, headers, payload, timeout):
        if to.startswith("https://api.cloudflare.com/"):
            return Response(200, {}, b"{}")
        signal.raise_signal(signal.SIGTERM)
        return Response(429, {"retry-after": "5"}, b"")

    started = time.monotonic()
    assert main(["--test"], ENV, post) == 1
    assert time.monotonic() - started < 4  # two full pauses take ten seconds


def test_unwritable_state(tmp_path):
    code, output = run(env={**ENV, "STATE_FILE": str(tmp_path / "missing" / "state.json")})
    assert code == 2
    assert "cannot write" in output


@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGINT])
def test_a_signal_ends_the_watcher_cleanly(tmp_path, sig):
    env = {**ENV, "STATE_FILE": str(tmp_path / "state.json"), "PYTHONUNBUFFERED": "1"}
    process = subprocess.Popen(
        command("tests.run_with_fakes", []),
        cwd=ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        for line in process.stdout:
            if " traffic " in line:  # the first pass is complete
                break
        process.send_signal(sig)
        rest, _ = process.communicate(timeout=10)
    finally:
        process.kill()
    assert process.returncode == 0
    assert "stopped" in rest
    healthy = run("--healthcheck", env={"STATE_FILE": env["STATE_FILE"]}, module="cf_waf_watch")
    assert healthy == (0, "healthy\n")
