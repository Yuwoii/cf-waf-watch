import json
import socket
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from cf_waf_watch.cloudflare import Window
from cf_waf_watch.config import load_config

START = datetime(2026, 1, 1, 10, 0, tzinfo=UTC)
WINDOW = Window(START, START + timedelta(minutes=5))
TOKEN = "example-api-token-0123456789"
WEBHOOK = "https://discord.example.com/api/webhooks/1/example-webhook-secret"
ENV = {
    "CF_API_TOKEN": TOKEN,
    "CF_ZONE_ID": "0123456789abcdef0123456789abcdef",
    "DISCORD_WEBHOOK_URL": WEBHOOK,
}


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    connect = socket.socket.connect

    def loopback_only(self, address):
        if address[0] not in ("127.0.0.1", "::1"):
            raise AssertionError(f"test tried to connect to {address!r}")
        return connect(self, address)

    monkeypatch.setattr(socket.socket, "connect", loopback_only)


@pytest.fixture
def make_config():
    def make(**overrides):
        return load_config({**ENV, **{k: str(v) for k, v in overrides.items()}})

    return make


@pytest.fixture
def fixture_body():
    return lambda name: (Path(__file__).parent / "fixtures" / f"{name}.json").read_bytes()


def event(ip="192.0.2.10", **overrides):
    return {
        "datetime": "2026-01-01T10:01:00Z",
        "clientIP": ip,
        "clientRequestHTTPHost": "www.example.com",
        "clientRequestPath": "/",
        "action": "block",
        "source": "firewallCustom",
        "description": "Example rule",
        "clientCountryName": "XX",
        "clientASNDescription": "EXAMPLE-NET",
        "clientAsn": "64500",
        "userAgent": "example-agent/1.0",
        **overrides,
    }


def group(count, **dimensions):
    return {"count": count, "dimensions": dimensions}


def graphql(dataset, rows):
    return json.dumps({"data": {"viewer": {"zones": [{dataset: rows}]}}, "errors": None}).encode()
