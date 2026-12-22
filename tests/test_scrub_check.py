"""scripts/scrub_check.py must accept the addresses that GitHub itself puts into commits, and no others."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parent.parent / "scripts" / "scrub_check.py"


# The addresses are split, because this file is scanned too.
@pytest.mark.parametrize(
    ("user", "host", "code"),
    [("noreply", "github.com", 0), ("support", "github.com", 0), ("someone", "github.com", 1)],
)
def test_email_addresses_in_the_history(tmp_path, user, host, code):
    address = f"{user}@{host}"
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(tmp_path),
        "GIT_AUTHOR_NAME": "Example",
        "GIT_AUTHOR_EMAIL": address,
        "GIT_COMMITTER_NAME": "Example",
        "GIT_COMMITTER_EMAIL": address,
    }

    def run(*command):
        return subprocess.run(command, cwd=tmp_path, env=env, capture_output=True, text=True)

    assert run("git", "init", "-q").returncode == 0
    message = f"Example\n\nSigned-off-by: Example <{address}>"
    assert run("git", "commit", "-q", "--allow-empty", "-m", message).returncode == 0
    result = run(sys.executable, str(SCRIPT), "--history")
    assert result.returncode == code, result.stdout + result.stderr
    assert address not in result.stdout
