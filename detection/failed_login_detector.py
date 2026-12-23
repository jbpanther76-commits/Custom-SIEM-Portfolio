import re
import sqlite3
import sys
from datetime import datetime, timedelta
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config.settings import (
    DATABASE_PATH,
    FAILED_LOGIN_THRESHOLD,
    FAILED_LOGIN_WINDOW_SECONDS,
)


# Count validated macOS sudo password attempts.
MACOS_FAILURE_PATTERN = re.compile(
    r"^\s*(?:[^:;\r\n]+:\s*)?"
    r"([1-9][0-9]{0,8})\s+"
    r"incorrect password attempts?\s*(?:;|$)",
    re.IGNORECASE | re.ASCII,
)


def macos_failed_attempts(message):
    if not isinstance(message, str):
        return 0

    match = MACOS_FAILURE_PATTERN.match(message)

    if match is None:
        return 0

    return int(match.group(1))


ATTEMPT_WEIGHT = """
CASE
    WHEN UPPER(event_id) = 'MACOS_SUDO_FAILED_LOGIN'
        THEN macos_failed_attempts(message)
    WHEN UPPER(event_id) = 'MACOS_SUDO_ACTIVITY'
        THEN 0
    WHEN (
        message LIKE '%failed login%'
        OR event_id = '4625'
        OR UPPER(event_type) = 'FAILED_LOGIN'
    )
        THEN 1
    ELSE 0
END
"""


DB_PATH = DATABASE_PATH

conn = sqlite3.connect(DB_PATH)
conn.create_function("macos_failed_attempts", 1, macos_failed_attempts, deterministic=True)
cursor = conn.cursor()

window_start = (
    datetime.now() - timedelta(seconds=FAILED_LOGIN_WINDOW_SECONDS)
).isoformat()

cursor.execute(f"""
WITH weighted_events AS (
    SELECT timestamp, hostname, source_ip,
           username, severity,
           {ATTEMPT_WEIGHT} AS attempts
    FROM events
    WHERE timestamp >= ?
)
SELECT MAX(timestamp), hostname, source_ip,
       username, severity, SUM(attempts)
FROM weighted_events
WHERE attempts > 0
GROUP BY hostname, source_ip, username, severity
HAVING SUM(attempts) >= ?
""", (window_start, FAILED_LOGIN_THRESHOLD,))

alerts = cursor.fetchall()

if alerts:
    for timestamp, hostname, source_ip, username, severity, count in alerts:

        alert_type = "Multiple Failed Login Attempts"

        cursor.execute("""
        SELECT COUNT (*)
        FROM alerts
        WHERE hostname = ?
          AND source_ip = ?
          AND username IS ?
          AND status IN ('open', 'acknowledged')
          AND alert_type = ?
        """, (
            hostname,
            source_ip,
            username,
            alert_type
        ))

        existing_alert = cursor.fetchone()[0]

        if existing_alert == 0:

            print("ALERT: Multiple failed login attempts detected!")
            print(f"Timestamp: {timestamp}")
            print(f"Hostname: {hostname}")
            print(f"Source IP: {source_ip}")
            print(f"Username: {username}")
            print(f"Severity: {severity}")
            print(f"Failed login attempts: {count}")
            print()

            cursor.execute(
                """
                INSERT INTO alerts (
                    timestamp,
                    hostname,
                    source_ip,
                    username,
                    severity,
                    failed_attempts,
                    alert_type,
                    rule_id,
                    rule_name,
                    mitre_tactic,
                    mitre_technique
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                   timestamp,
                   hostname,
                   source_ip,
                   username,
                   severity,
                   count,
                   alert_type,
                   "BRUTE_FORCE_001",
                   "Multiple Failed Login Attempts",
                   "Credential Access",
                   "T1110 - Brute Force",
                ),
            )

        else:
            cursor.execute(
                """
                UPDATE alerts
                SET failed_attempts = CASE
                    WHEN failed_attempts < ? THEN ?
                    ELSE failed_attempts
                END,
                    timestamp = ?,
                    severity = ?,
                    rule_id = ?,
                    rule_name = ?,
                    mitre_tactic = ?,
                    mitre_technique = ?
                WHERE hostname = ?
                  AND source_ip = ?
                  AND username IS ?
                  AND alert_type = ?
                  AND status IN ('open', 'acknowledged')
                """,
                (
                    count,
                    count,
                    timestamp,
                    severity,
                    "BRTUE_FORCE_001",
                    "Multiple Failed Login Attempts",
                    "Credential Access",
                    "T1110 - Brute Force",
                    hostname,
                    source_ip,
                    username,
                    alert_type,
                ),
            )

            print(
                f"Existing alert updated for {source_ip}"
                f"with {count} failed attempts."
            )

        conn.commit()

else:
        cursor.execute(f"""
        SELECT COALESCE(SUM({ATTEMPT_WEIGHT}), 0)
        FROM events
        WHERE timestamp >= ?
        """, (window_start,))

        count = cursor.fetchone()[0]
        print(
            f"Failed login attempts in last "
            f"{FAILED_LOGIN_WINDOW_SECONDS} seconds: {count}"
        )

conn.close()
