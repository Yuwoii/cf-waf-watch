#!/usr/bin/env python3
"""Fail if the repository contains details of a private environment.

Two rule sets:
  * generic rules (below): private IPs, home paths, chat snowflake IDs, cloud account IDs, email addresses
  * private terms: one regex per line, never committed. Read from $SCRUB_PRIVATE_PATTERNS (a CI secret) or from
    the file $SCRUB_PRIVATE_FILE (default ~/.config/oss-scrub/private-patterns.txt).

Findings show the place and the rule, never the matched text, because CI logs can be public.

usage: scrub_check.py [--history] [--require-private]
  --history          also scan every blob, commit message and commit identity reachable from any ref
  --require-private  exit 2 when no private terms are loaded, instead of a warning
"""
import os
import re
import subprocess
import sys
from pathlib import Path

GENERIC = {
    "private-ipv4": r"\b192\.168\.\d{1,3}\.\d{1,3}\b",
    "cgnat-ipv4": r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b",
    "home-path": r"/home/(?!node\b|app\b|runner\b|user\b)[a-z]\w*",
    "data-path": r"/mnt/dat[a]\b",
    "snowflake-id": r"(?<![\w.])\d{17,20}(?![\w.])",
    "account-id": r"(?<![\w.])\d{12}(?![\w.])",
    "email": r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}",
}
ALLOWED = re.compile(
    r"192\.168\.0\.0|100\.64\.0\.0"  # the ranges themselves, for docs
    r"|123456789012"  # the placeholder account ID used in cloud documentation
    r"|[^@]+@(?:[\w-]+\.)*(?:example\.(?:com|org|net)|users\.noreply\.github\.com)"
    r"|noreply@anthropic\.com|(?:git|noreply|support)@github\.com"
)
SKIP_FILES = re.compile(r"(?:^|/)(?:package-lock\.json|uv\.lock)$")  # hashes and maintainers' addresses


def git(*args: str) -> bytes:
    return subprocess.run(["git", *args], check=True, capture_output=True).stdout


def load_private() -> list[re.Pattern]:
    raw = os.environ.get("SCRUB_PRIVATE_PATTERNS", "")
    if not raw.strip():
        path = Path(os.environ.get("SCRUB_PRIVATE_FILE") or Path.home() / ".config/oss-scrub/private-patterns.txt")
        raw = path.read_text() if path.is_file() else ""
    return [re.compile(s.strip(), re.I) for s in raw.splitlines() if s.strip()]


def allowed(rule: str, text: str) -> bool:
    if ALLOWED.fullmatch(text):
        return True
    # Obviously made-up IDs such as 100000000000000001 are fine in fixtures.
    return rule in ("snowflake-id", "account-id") and len(set(text)) <= 2


def scan(where: str, text: str, private: list[re.Pattern], generic: bool = True) -> list[str]:
    found = []
    for n, line in enumerate(text.splitlines(), 1):
        if generic:
            for rule, rx in GENERIC.items():
                if any(not allowed(rule, m.group()) for m in re.finditer(rx, line)):
                    found.append(f"{where}:{n}: {rule}")
        for i, rx in enumerate(private, 1):
            if rx.search(line):
                found.append(f"{where}:{n}: private term #{i}")
    return found


def main() -> int:
    private = load_private()
    if not private:
        print("scrub-check: no private terms loaded, only the generic rules ran", file=sys.stderr)
        if "--require-private" in sys.argv:
            return 2
    os.chdir(git("rev-parse", "--show-toplevel").decode().strip())
    found = []
    files = git("ls-files", "-z", "--cached", "--others", "--exclude-standard").decode().split("\0")
    for name in filter(None, files):
        found += scan("file name", name, private)
        path = Path(name)
        if path.is_file():
            found += scan(name, path.read_bytes().decode("utf-8", "replace"), private, not SKIP_FILES.search(name))
    if "--history" in sys.argv:
        for line in git("rev-list", "--all", "--objects").decode().splitlines():
            sha, _, name = line.partition(" ")
            if name and git("cat-file", "-t", sha).strip() == b"blob":
                text = git("cat-file", "blob", sha).decode("utf-8", "replace")
                found += scan(f"{name}@{sha[:8]}", text, private, not SKIP_FILES.search(name))
        found += scan("git log", git("log", "--all", "--format=%an <%ae>%n%cn <%ce>%n%B").decode(), private)
    for item in found:
        print(item)
    print(f"scrub-check: {len(found)} finding(s), {len(private)} private term(s) loaded")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
