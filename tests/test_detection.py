## DETECTOR TESTS
import runpy
import sqlite3
from datetime import datetime
from pathlib import Path

import config.settings as settings

def create_test_database(db_path):
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE events (
            id INTEGER PRIMARY KEY,
            timestamp TEXT NOT NULL,
            hostname TEXT,
            username TEXT,
            event_id TEXT,
            event_type TEXT,
            source_ip TEXT,
            destination_ip TEXT,
            destination_port INTEGER,
            message TEXT,
            severity TEXT
        )
    """)

    cursor.execute("""
        CREATE TABLE alerts (
            alert_id INTEGER PRIMARY KEY,
            timestamp TEXT,
            hostname TEXT,
            source_ip TEXT,
            username TEXT,
            severity TEXT,
            failed_attempts INTEGER,
            alert_type TEXT,
            status TEXT DEFAULT 'open',
            notes TEXT,
            rule_id TEXT,
            rule_name TEXT,
            mitre_tactic TEXT,
            mitre_technique TEXT
        )
    """)

    conn.commit()
    conn.close()

def test_failed_login_threshold_creates_one_alert(tmp_path, monkeypatch):
    db_path = tmp_path / "test_siem.db"
    create_test_database(db_path)

    monkeypatch.setattr(settings, "DATABASE_PATH", db_path)

    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    timestamp = datetime.now().isoformat()

    for event_id in ("20001", "20002", "20003"):
        cursor.execute(
            """
            INSERT INTO events (
                timestamp,
                hostname,
                username,
                event_id,
                event_type,
                source_ip,
                message,
                severity
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
               timestamp,
               "PYTEST-BRUTE",
               "testuser",
               event_id,
               "FAILED_LOGIN",
               "127.0.0.1",
               "failed login attempt",
               "high",
            ),
        )

    conn.commit()
    conn.close()

    runpy.run_path(
        str(Path("detection/failed_login_detector.py")),
        run_name="__main__",
    )

    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    cursor.execute("""
        SELECT COUNT(*), MAX(failed_attempts)
        FROM alerts
        WHERE hostname = 'PYTEST-BRUTE'
          AND alert_type = 'Multiple Failed Login Attempts'
    """)

    alert_count, failed_attempts = cursor.fetchone()

    conn.close()

    assert alert_count == 1
    assert failed_attempts == 3

def test_failed_login_existing_alert_updates_count(tmp_path, monkeypatch):
    db_path = tmp_path / "test_siem.db"
    create_test_database(db_path)

    monkeypatch.setattr(settings, "DATABASE_PATH", db_path)

    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    timestamp = datetime.now().isoformat()

    for event_id in ("21001", "21002", "21003"):
        cursor.execute(
            """
            INSERT INTO events (
                timestamp,
                hostname,
                username,
                event_id,
                event_type,
                source_ip,
                message,
                severity
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
               timestamp,
               "PYTEST-UPDATE",
               "testuser",
               event_id,
               "FAILED_LOGIN",
               "127.0.0.1",
               "failed login attempt",
               "high",
            ),
        )

    conn.commit()
    conn.close()

    runpy.run_path(
        str(Path("detection/failed_login_detector.py")),
        run_name="__main__",
    )

    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    for event_id in ("21004", "21005"):
        cursor.execute(
            """
            INSERT INTO events (
                timestamp,
                hostname,
                username,
                event_id,
                event_type,
                source_ip,
                message,
                severity
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
               datetime.now().isoformat(),
               "PYTEST-UPDATE",
               "testuser",
               event_id,
               "FAILED_LOGIN",
               "127.0.0.1",
               "failed login attempt",
               "high",
            ),
        )

    conn.commit()
    conn.close()

    runpy.run_path(
        str(Path("detection/failed_login_detector.py")),
        run_name="__main__",
    )

    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    cursor.execute("""
        SELECT COUNT(*), MAX(failed_attempts)
        FROM alerts
        WHERE hostname = 'PYTEST-UPDATE'
          AND alert_type = 'Multiple Failed Login Attempts'
    """)

    alert_count, failed_attempts = cursor.fetchone()

    conn.close()

    assert alert_count == 1
    assert failed_attempts == 5

def test_port_scan_creates_one_alert(tmp_path, monkeypatch):
    db_path = tmp_path / "test_siem.db"
    create_test_database(db_path)

    monkeypatch.setattr(settings, "DATABASE_PATH", db_path)

    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    timestamp = datetime.now().isoformat()

    for event_id, port in (
        ("22001", 21),
        ("22002", 22),
        ("22003", 23),
        ("22004", 25),
        ("22005", 80),
        ("22006", 443),
    ):
        cursor.execute(
            """
            INSERT INTO events (
                timestamp,
                hostname,
                username,
                event_id,
                event_type,
                source_ip,
                destination_ip,
                destination_port,
                message,
                severity
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
               timestamp,
               "PYTEST-SCAN",
               "scanner",
               event_id,
               "PORT_SCAN",
               "127.0.0.1",
               "192.168.253.101",
               port,
               f"scan probe to port {port}",
               "medium",
            ),
        )

    conn.commit()
    conn.close()

    runpy.run_path(
        str(Path("detection/port_scan_detector.py")),
        run_name="__main__",
    )

    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    cursor.execute("""
        SELECT COUNT(*), MAX(alert_type)
        FROM alerts
        WHERE hostname = 'PYTEST-SCAN'
    """)

    alert_count, alert_type = cursor.fetchone()

    assert alert_count == 1
    assert alert_type == "Possible Port Scan"

def test_port_scan_stores_mitre_metadata(tmp_path, monkeypatch):
    test_port_scan_creates_one_alert(tmp_path, monkeypatch)

    db_path = tmp_path / "test_siem.db"
    conn = sqlite3.connect(db_path)

    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT rule_id, rule_name, mitre_tactic, mitre_technique
            FROM alerts
            WHERE hostname = ?
            """,
            ("PYTEST-SCAN",),
        )

        result = cursor.fetchone()

        assert result == (
            "PORT_SCAN_001",
            "Possible Port Scan",
            "Discovery",
            "T1046 - Network Service Scanning",
        )

    finally:
        conn.close()

def test_failed_login_stores_mitre_metadata(tmp_path, monkeypatch):
    test_failed_login_threshold_creates_one_alert(tmp_path, monkeypatch)

    db_path = tmp_path / "test_siem.db"
    conn = sqlite3.connect(db_path)

    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT rule_id, rule_name, mitre_tactic, mitre_technique
            FROM alerts
            WHERE hostname = ?
              AND alert_type = ?
            """,
            ("PYTEST-BRUTE", "Multiple Failed Login Attempts"),
        )

        result = cursor.fetchone()

        assert result == (
            "BRUTE_FORCE_001",
            "Multiple Failed Login Attempts",
            "Credential Access",
            "T1110 - Brute Force",
        )

    finally:
        conn.close()


# macOS attempt-aware detection tests

import pytest
from datetime import timedelta


@pytest.mark.parametrize(
    "scenario,expected_attempts",
    [
        ("single_failure", 0),
        ("two_failures", 0),
        ("three_failures", 3),
        ("aggregated_failure", 3),
        ("normal_sudo", 0),
        ("expired_failures", 0),
        ("different_users", 0),
        ("different_hosts", 0),
        ("windows_4625", 3),
        ("malformed_failure", 0),
        ("historical_sudo", 0),
    ]
)
def test_macos_attempt_aware(
    tmp_path, monkeypatch, scenario, expected_attempts
):
    db_path = tmp_path / "macos_detection.db"

    create_test_database(db_path)

    monkeypatch.setattr(settings, "DATABASE_PATH", db_path)
    monkeypatch.setattr(settings, "FAILED_LOGIN_THRESHOLD", 3)
    monkeypatch.setattr(settings, "FAILED_LOGIN_WINDOW_SECONDS", 60)

    now = datetime.now()

    def make_event(
        attempts=1,
        hostname='lab-MACBOOK-01',
        username="testuser",
        age=0,
        event_id="MACOS_SUDO_FAILED_LOGIN",
        event_type="FAILED_LOGIN",
        message=None
    ):
        if message is None:
            message = (
                f"{username} : {attempts} "
                "incorrect password attempts"
            )

        return (
            (now - timedelta(seconds=age)).isoformat(),
            hostname,
            username,
            event_id,
            event_type,
            "127.0.0.1",
            message,
            "low"
        )

    scenarios = {
        "single_failure": [
            make_event()
        ],
        "two_failures": [
            make_event() for _ in range(2)
        ],
        "three_failures": [
            make_event() for _ in range(3)
        ],
        "aggregated_failure": [
            make_event(attempts=3)
        ],
        "normal_sudo": [
            make_event(
                event_id="MACOS_SUDO_ACTIVITY",
                event_type="SUDO_ACTIVITY",
                message="Verify basic credentials"
            ) for _ in range(3)
        ],
        "expired_failures": [
            make_event(age=120) for _ in range(3)
        ],
        "different_users": [
            make_event(username=f"user{i}")
            for i in range(3)
        ],
        "different_hosts": [
            make_event(hostname=f"PYTEST-MAC-{i}")
            for i in range(3)
        ],
        "windows_4625": [
            make_event(
                hostname="PYTEST-WINDOWS",
                event_id="4625",
                event_type="WINDOWS_SECURITY",
                message="Windows logon failure"
            ) for _ in range(3)
        ],
        "malformed_failure": [
            make_event(
                message="SmartCard authentication information"
            ) for _ in range(3)
        ],
        "historical_sudo": [
            make_event(
                event_id="MACOS_SUDO_ACTIVITY",
                event_type="SUDO_ACTIVITY"
            ) for _ in range(3)
        ]
    }

    conn = sqlite3.connect(db_path)

    conn.executemany("""
        INSERT INTO events (
            timestamp, hostname, username,
            event_id, event_type, source_ip,
            message, severity
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, scenarios[scenario])

    conn.commit()
    conn.close()

    # Execute twice to verify duplicate alert suppression.
    for _ in range(2):
        runpy.run_path(
            str(Path("detection/failed_login_detector.py")),
            run_name="__main__"
        )

    conn = sqlite3.connect(db_path)

    alert_count, attempts = conn.execute("""
        SELECT COUNT(*), COALESCE(MAX(failed_attempts), 0)
        FROM alerts
        WHERE alert_type = 'Multiple Failed Login Attempts'
    """).fetchone()

    conn.close()

    expected_alerts = 1 if expected_attempts >= 3 else 0

    assert alert_count == expected_alerts
    assert attempts == expected_attempts
