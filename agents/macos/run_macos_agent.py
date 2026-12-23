import fcntl
import os
import subprocess
import sys
from pathlib import Path

AGENT_DIR = Path.home() / "siem-macos-agent"
PYTHON = "/usr/bin/python3"
LOCK_FILE = AGENT_DIR / "macos_agent.lock"

os.umask(0o077)

with LOCK_FILE.open("a+") as lock:
    try:
        fcntl.flock(
            lock.fileno(),
            fcntl.LOCK_EX | fcntl.LOCK_NB
        )
    except BlockingIOError:
        print("Agent already running. Skipping.")
        sys.exit(0)

    print("Starting macOS collection...", flush=True)

    subprocess.run(
        [PYTHON, str(AGENT_DIR / "macos_collector.py")],
        check=True
    )

    print("Starting event forwarding...", flush=True)

    subprocess.run(
        [PYTHON, str(AGENT_DIR / "macos_forwarder.py")],
        check=True
    )

    print("Agent cycle completed.", flush=True)
