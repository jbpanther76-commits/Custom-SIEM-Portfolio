import json
import os
import socket
from pathlib import Path

AGENT_DIR = Path.home() / "siem-macos-agent"
EVENT_FILE = AGENT_DIR / "macos_events.jsonl"
SENT_FILE = AGENT_DIR / "macos_forwarded_ids.txt"

SIEM_HOST = os.environ.get("SIEM_HOST", "127.0.0.1")
SIEM_PORT = 9999

def forward_events():
    if not EVENT_FILE.exists():
        print("No collected events file found.")
        return

    if not SENT_FILE.exists():
        print("Forwarding tracking file missing. Nothing sent.")
        return

    sent_ids = set(SENT_FILE.read_text().splitlines())

    events = []

    for line in EVENT_FILE.read_text().splitlines():
        if not line.strip():
            continue

        event = json.loads(line)
        event_id = event.get("source_event_id")

        if not isinstance(event_id, str) or not event_id:
            raise ValueError("Event missing source_event_id")

        events.append((event_id, line))

    forwarded = 0
    skipped = 0

    for event_id, line in events:
        if event_id in sent_ids:
            skipped += 1
            continue

        try:
            with socket.create_connection(
                (SIEM_HOST, SIEM_PORT), timeout=5
            ) as sock:
                sock.sendall((line + "\n").encode("utf-8"))

                with sock.makefile("r", encoding="utf-8") as reader:
                    response = reader.readline(4096)

                if not response.endswith("\n"):
                    raise ValueError("Missing or incomplete acknowledgment")

                ack = json.loads(response)

                if ack.get("status") not in ("stored", "duplicate"):
                    raise ValueError("Invalid acknowledgment status")

                if ack.get("source_event_id") != event_id:
                    raise ValueError("Acknowledgment fingerprint mismatch")

        except (OSError, ValueError) as error:
            print("Forwarding or ACK verification failed:", error)
            print("Stopping without marking this event as sent.")
            raise SystemExit(1)

        with SENT_FILE.open("a") as file:
            file.write(event_id + "\n")

        sent_ids.add(event_id)
        forwarded += 1

    print("Events found:", len(events))
    print("Already forwarded:", skipped)
    print("New events transmitted:", forwarded)


if __name__ == "__main__":
    forward_events()
