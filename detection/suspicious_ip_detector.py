#Suspicious IP Detector
import sqlite3
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config.settings import DATABASE_PATH, SUSPICIOUS_IP_THRESHOLD

DB_PATH = DATABASE_PATH

conn = sqlite3.connect(DB_PATH)
cursor = conn.cursor()

cursor.execute(
    """
    SELECT source_ip, COUNT(*) AS event_count
    FROM events
    WHERE source_ip IS NOT NULL
     AND source_ip != ''
    GROUP BY source_ip
    ORDER BY event_count DESC
    """
)

results = cursor.fetchall()

THRESHOLD = SUSPICIOUS_IP_THRESHOLD
suspicious_found = False

for source_ip, event_count in results:
    if event_count >= THRESHOLD:
        suspicious_found = True
        alert_type = "Suspicious Source IP"
        severity = "medium"

        cursor.execute(
            """
            SELECT alert_id
            FROM alerts
            WHERE source_ip = ?
              AND alert_type = ?
            LIMIT 1
            """,
            (source_ip, alert_type),
        )

        existing_alert = cursor.fetchone()

        if existing_alert is None:
            cursor.execute(
            """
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
        VALUES (
            datetime('now'),
            NULL,
            ?,
            NULL,
            ?,
            ?,
            ?,
            ?,
            NULL,
            ?,
            ?
        )
        """,
        (
            source_ip,
            severity,
            event_count,
            alert_type,
            "open",
            "SUSPICIOUS_IP_001",
            "Suspicious Source IP",
        ),
    )

            print(f"Alert created for {source_ip}")
        else:
            print(f"Existing alert found for {source_ip} - no duplicate created")

        print(f"SUSPICIOUS: {source_ip} - {event_count} events")

if not suspicious_found:
    print("No suspicious source IPs detected.")

conn.commit()
conn.close()
