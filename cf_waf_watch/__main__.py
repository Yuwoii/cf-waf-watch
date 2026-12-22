"""Command line: python -m cf_waf_watch [--test | --replay START END | --healthcheck]"""

import argparse
import logging
import os
import signal
import sys
import threading
import time
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta

from . import __version__
from .cloudflare import Cloudflare
from .config import Config, ConfigError, load_config, setup_logging, state_file
from .notify import DiscordNotifier, SlackNotifier
from .transport import Post, post_json
from .watcher import StateError, Watcher, healthcheck

MAX_REPLAY = timedelta(hours=6)

log = logging.getLogger("cf_waf_watch")


def _parse_time(text: str) -> datetime:
    try:
        t = datetime.fromisoformat(text)
        if t.tzinfo is None:
            raise argparse.ArgumentTypeError(f"{text!r} needs a time zone, e.g. 2026-01-01T10:00:00Z")
        t = t.astimezone(UTC)
    except (ValueError, OverflowError):
        raise argparse.ArgumentTypeError(f"{text!r} is not a time such as 2026-01-01T10:00:00Z") from None
    if t.microsecond:
        raise argparse.ArgumentTypeError(f"{text!r} must be in whole seconds")
    return t


def _arguments(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="cf-waf-watch",
        description="Post WAF hits and traffic spikes on a Cloudflare zone to Discord or Slack.",
        epilog="Without an option it watches until stopped. Settings are environment variables, see the README.",
        allow_abbrev=False,
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--test", action="store_true", help="check Cloudflare access and post a test message")
    group.add_argument(
        "--replay",
        nargs=2,
        type=_parse_time,
        metavar=("START", "END"),
        help="check a past period of up to six hours; posts real alerts",
    )
    group.add_argument("--healthcheck", action="store_true", help="exit 0 if the running watcher is healthy, else 1")
    args = parser.parse_args(argv)
    if args.replay:
        start, end = args.replay
        if not start < end <= datetime.now(UTC):
            parser.error("--replay: START must be before END, and END must not be in the future")
        if end - start > MAX_REPLAY:
            parser.error("--replay: the period can be at most six hours long")
    return args


def _run(args: argparse.Namespace, cfg: Config, post: Post) -> int:
    stop = threading.Event()

    def request_stop(*_: object) -> None:
        # Not stop.set() itself: the handler can interrupt stop.wait() while that holds the event's lock.
        threading.Thread(target=stop.set, daemon=True).start()

    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)

    notifier_class = DiscordNotifier if cfg.webhook_kind == "discord" else SlackNotifier
    notifier = notifier_class(cfg.webhook_url, cfg.events_url, post, stop.wait)
    watcher = Watcher(cfg, Cloudflare(cfg.api_token, cfg.zone_id, post), notifier, stop)
    if args.test:
        return 0 if watcher.test() else 1
    if args.replay:
        return 0 if watcher.replay(*args.replay) else 1
    log.info(
        "cf-waf-watch %s: per 5 minutes, WAF events >= %d, requests per IP >= %d, requests per hostname >= %d",
        __version__,
        cfg.waf_min_events,
        cfg.ip_req_threshold,
        cfg.host_req_threshold,
    )
    try:
        watcher.run_forever()
    except StateError as error:
        log.error("%s; the directory must be writable for uid %d", error, os.getuid())
        return 2
    return 0


def main(argv: list[str], env: Mapping[str, str], post: Post = post_json) -> int:
    args = _arguments(argv)
    if args.healthcheck:
        healthy, reason = healthcheck(state_file(env), time.time())
        print(reason)
        return 0 if healthy else 1
    setup_logging([])
    try:
        cfg = load_config(env)
    except ConfigError as error:
        for problem in error.problems:
            log.error("configuration: %s", problem)
        return 2
    setup_logging(cfg.secrets)
    try:
        return _run(args, cfg, post)
    except Exception:
        # Without this, Python would print the traceback without redaction.
        log.exception("unexpected error")
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:], os.environ))
