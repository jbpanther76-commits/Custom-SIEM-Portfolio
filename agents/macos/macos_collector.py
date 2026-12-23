import json
import hashlib
import os
import socket
import subprocess
from pathlib import Path

AGENT_DIR = Path.home() / "siem-macos-agent"
OUTPUT_FILE = AGENT_DIR / "macos_events.jsonl"

PREDICATE = (
    '(process == "sudo" OR process == "sudoersd") AND '
    '(eventMessage CONTAINS[c] "credential" OR '
    'eventMessage CONTAINS[c] "auth")'
)


def collect_macos_events():
    command = [
        "log", "show",
        "--last", "2h",
        "--style", "json",
        "--info",
        "--predicate", PREDICATE,
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        check=True,
    )

    records = json.loads(result.stdout)
    normalized_events = []

    for record in records:
        message = record.get("eventMessage", "")

        if not isinstance(message, str) or not message.strip():
            continue

        identity = [
            record.get("timestamp"),
            record.get("processID"),
            record.get("eventType"),
            record.get("processImagePath"),
            message,
        ]

        source_event_id = hashlib.sha256(
            json.dumps(identity, ensure_ascii=False).encode("utf-8")
        ).hexdigest()

        normalized_events.append({
            "platform": "macos",
            "provider": Path(
                record.get("processImagePath") or "sudo"
            ).name,
            "hostname": socket.gethostname(),
            "username": "unknown",
            "event_id": "MACOS_SUDO_ACTIVITY",
            "source_event_id": source_event_id,
            "event_type": "SUDO_ACTIVITY",
            "severity": "low",
            "timestamp": record.get("timestamp"),
            "macos_event_type": record.get("eventType"),
            "process_id": record.get("processID"),
            "message": message,
        })

    os.umask(0o077)

    known_ids = set()

    if OUTPUT_FILE.exists():
       with OUTPUT_FILE.open("r", encoding="utf-8") as file:
           for line in file:
              if line.strip():
                  saved_event = json.loads(line)
                  fingerprint = saved_event.get("source_event_id")

                  if fingerprint:
                      known_ids.add(fingerprint)

    new_events = []

    for event in normalized_events:
        fingerprint = event["source_event_id"]

        if fingerprint not in known_ids:
            new_events.append(event)
            known_ids.add(fingerprint)

    with OUTPUT_FILE.open("a", encoding="utf-8") as file:
        for event in new_events:
            file.write(json.dumps(event) + "\n")

    OUTPUT_FILE.chmod(0o600)

    print(f"Found {len(normalized_events)} matching macOS records.")
    print(f"Added {len(new_events)} new records.")
    print(f"Event file: {OUTPUT_FILE}")

if __name__ == "__main__":
    collect_macos_events()
