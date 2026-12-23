import sqlite3
import sys
from datetime import datetime, timedelta
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config.settings import (
    DATABASE_PATH,
    PORT_SCAN_THRESHOLD,
    PORT_SCAN_WINDOW_SECONDS,
)

DB_PATH = DATABASE_PATH

conn = sqlite3.connect(DB_PATH)
cursor = conn.cursor()

window_start = (
    datetime.now() - timedelta(seconds=PORT_SCAN_WINDOW_SECONDS)
).isoformat()

cursor.execute(
    """
    SELECT
        source_ip,
        destination_ip,
        COUNT(DISTINCT destination_port) AS unique_ports,
        MAX(timestamp) AS latest_timestamp,
        MAX(hostname) AS hostname,
        MAX(username) AS username,
        MAX(severity) AS severity
    FROM events
    WHERE UPPER(event_type) = 'PORT_SCAN'
      AND timestamp >= ?
      AND destination_port IS NOT NULL
    GROUP BY source_ip, destination_ip
    HAVING COUNT(DISTINCT destination_port) > ?
    """,
    (window_start, PORT_SCAN_THRESHOLD),
)

results = cursor.fetchall()

print("\n===== PORT SCAN DETECTOR =====\n")

if not results:
    print(
        f"No port scans detected in the last "
        f"{PORT_SCAN_WINDOW_SECONDS} seconds."
    )
else:
    for (
        source_ip,
        destination_ip,
        unique_ports,
        latest_timestamp,
        hostname,
        username,
        severity,
    ) in results:

        alert_type = "Possible Port Scan"
        alert_severity = "high"
        notes = (
            f"Destination IP: {destination_ip};"
            f"Unique destination ports: {unique_ports};"
            f"Window: {PORT_SCAN_WINDOW_SECONDS} seconds"
        )

        cursor.execute(
            """
            SELECT COUNT(*)
            FROM alerts
            WHERE source_ip = ?
              AND alert_type = ?
              AND status IN ('open', 'acknowledged')
              AND notes LIKE ?
            """,
            (
               source_ip,
               alert_type,
               f"%Destination IP: {destination_ip}%",
            ),
         )

        existing_alert = cursor.fetchone()[0]

    if existing_alert == 0:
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
                status,
                notes,
                rule_id,
                rule_name,
                mitre_tactic,
                mitre_technique
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
               latest_timestamp,
               hostname,
               source_ip,
               username,
               alert_severity,
               0,
               alert_type,
               "open",
               notes,
               "PORT_SCAN_001",
               "Possible Port Scan",
               "Discovery",
               "T1046 - Network Service Scanning",
            ),
        )

        conn.commit()

        print("ALERT: Possible port scan detected!")
        print(f"Timestamp: {latest_timestamp}")
        print(f"Hostname: {hostname}")
        print(f"Source IP: {source_ip}")
        print(f"Destination IP: {destination_ip}")
        print(f"Username: {username}")
        print(f"Unique destination ports: {unique_ports}")
        print(f"Severity: {alert_severity}")
        print(f"Alert stored in database.")
        print()

    else:
        print(
            f"Existing open port-scan alert found for "
            f"{source_ip} -> {destination_ip}; no duplicate created."
        )

conn.close()
