import json
import sqlite3

import pytest

from collector import event_collector


@pytest.mark.parametrize(
    "reported_ip,expected_ip",
    [
        ("198.51.100.44", "198.51.100.44"),
        ("2001:db8::7", "2001:db8::7"),
        ("", ""),
        ("invalid-address", ""),
        (None, "192.0.2.55"),
    ],
)
def test_source_ip_storage(
    tmp_path, monkeypatch, reported_ip, expected_ip
):
    db = tmp_path / "isolated-siem.db"

    with sqlite3.connect(db) as conn:
        conn.executescript("""
            CREATE TABLE events (
                id INTEGER PRIMARY KEY,
                timestamp TEXT,
                hostname TEXT,
                username TEXT,
                event_id TEXT,
                event_type TEXT,
                source_ip TEXT,
                destination_ip TEXT,
                destination_port INTEGER,
                message TEXT,
                severity TEXT,
                platform TEXT,
                provider TEXT,
                source_event_id TEXT
            );

            CREATE UNIQUE INDEX unique_event_id
            ON events(source_event_id)
            WHERE source_event_id IS NOT NULL;
        """)

    monkeypatch.setattr(event_collector, "DB_PATH", db)

    event = {
        "platform": "windows",
        "hostname": "WIN11-TEST",
        "username": "testuser",
        "event_id": 4625,
        "event_type": "Windows Security Event",
        "severity": "medium",
        "message": "Isolated source IP test",
        "destination_ip": "192.0.2.10",
        "source_event_id": "a" * 64,
    }

    if reported_ip is not None:
        event["source_ip"] = reported_ip

    raw = json.dumps(event)
    peer_ip = "192.0.2.55"

    assert event_collector.save_event(raw, peer_ip) == "stored"
    assert event_collector.save_event(raw, peer_ip) == "duplicate"

    with sqlite3.connect(db) as conn:
        rows = conn.execute(
            "SELECT source_ip FROM events"
        ).fetchall()

    assert rows == [(expected_ip,)]
