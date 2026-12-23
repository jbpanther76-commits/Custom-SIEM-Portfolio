#High Severity Detector
import sqlite3
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config.settings import DATABASE_PATH, HIGH_SEVERITY_LEVEL

DB_PATH = DATABASE_PATH

conn=sqlite3.connect(DB_PATH)
cursor = conn.cursor()

cursor.execute("""
SELECT id,
       timestamp,
       hostname,
       username,
       source_ip,
       message,
       severity,
       source_ip,
       destination_ip,
       message
FROM events
WHERE LOWER(severity) = ?
  AND NOT (
      UPPER(COALESCE(event_type, '')) IN ('FAILED_LOGIN', 'PORT_SCAN')
      OR event_id = '4625'
      OR LOWER(COALESCE(message, '')) LIKE '%failed login%'
  )
ORDER BY timestamp DESC;
""", (HIGH_SEVERITY_LEVEL,))

events = cursor.fetchall()

#HSD Alert Print
print("\n===== HIGH SEVERITY EVENT DETECTOR =====\n")

if not events:
    print("No high severity events detected.")

else:
    print(f"High severity events detected: {len(events)}\n")

    for event in events:
        event_id = event[0]
        timestamp = event[1]
        hostname = event[2]
        username = event[3]
        source_ip = event[4]
        message = event[5]
        severity = event[6]

        alert_type = "High Severity Event"

        cursor.execute(
            """
            SELECT alert_id
            FROM alerts
            WHERE timestamp = ?
              AND hostname = ?
              AND source_ip = ?
              AND username IS ?
              AND severity = ?
              AND alert_type = ?
            LIMIT 1
            """,
            (
                timestamp,
                hostname,
                source_ip,
                username,
                severity,
                alert_type,
            ),
        )

        existing_alert = cursor.fetchone()

        if existing_alert is None:
            cursor.execute("""
            INSERT INTO alerts
            (
                timestamp,
                hostname,
                source_ip,
                username,
                severity,
                failed_attempts,
                alert_type,
                status,
                notes,
                rule_id,
                rule_name
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                timestamp,
                hostname,
                source_ip,
                username,
                severity,
                0,
                alert_type,
                "open",
                None,
                "HIGH_SEVERITY_001",
                "High Severity Event",
            ))

            print("Alert: High severity event detected!")
            print(f"Event ID: {event_id}")
            print(f"Timestamp: {timestamp}")
            print(f"Hostname: {hostname}")
            print(f"Username: {username}")
            print(f"Source IP: {source_ip}")
            print(f"Message: {message}")
            print(f"Severity: {severity}")
            print()

        else:
            print(
                f"Existing high severity alert found for event {event_id} "
                "- no duplicate created."
            )

    conn.commit()

conn.close()
