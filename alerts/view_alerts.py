import sqlite3
import ipaddress
import re
import sys
from datetime import datetime
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config.settings import DATABASE_PATH

DB_PATH = DATABASE_PATH

#Prompts

severity_filter = input(
	"Enter severity filter (low, medium, high) or press Enter for all alerts: "
).strip().lower()

ip_filter = input(
	"Enter source IP to search or press Enter for all IPs:"
).strip()

username_filter = input(
	"Enter username to search or press Enter for all users:"
).strip().lower()

hostname_filter = input(
	"Eneter hostname to search or press Enter for all hosts:"
).strip().lower()

status_filter = input(
	"Enter status to filter (open, acknowledged, closed) or press Enter for all statuses:"
).strip().lower()

start_time_filter = input(
	"Enter start timestamp (YYYY-MM-DD HH:MM:SS) or press Enter for all times:"
).strip()

end_time_filter = input(
	"Enter end timestamp (YYYY-MM-DD HH:MM:SS) or press Enter for all times:"
).strip()


valid_severities = {"low", "medium", "high"}

if severity_filter and severity_filter not in valid_severities:
    print("\nInvalid severity.")
    print("Use: low, medium, high")
    raise SystemExit

valid_statuses = {"open", "acknowledged", "closed"}

if status_filter and status_filter not in valid_statuses:
    print("\nInvalid status.")
    print("Use: open, acknowledged, or closed")
    raise SystemExit

conn = sqlite3.connect(DB_PATH)
cursor = conn.cursor()

cursor.execute("SELECT COUNT(*) FROM alerts")
total_alerts = cursor.fetchone()[0]

cursor.execute("""
SELECT COUNT (*)
FROM alerts
WHERE LOWER(severity) = 'high'
""")

high_alerts = cursor.fetchone()[0]

cursor.execute("""
SELECT COUNT(*)
FROM alerts
WHERE LOWER(severity) = 'medium'
""")

medium_alerts = cursor.fetchone()[0]

cursor.execute("""
SELECT COUNT(*)
FROM alerts
WHERE LOWER(severity) = 'low'
""")

low_alerts = cursor.fetchone()[0]

cursor.execute("""
SELECT source_ip, COUNT(*)
FROM alerts
GROUP BY source_ip
ORDER BY COUNT(*) DESC;
""")

if total_alerts > 0:
	high_percent = (high_alerts / total_alerts) * 100
	medium_percent = (medium_alerts / total_alerts) * 100
	low_percent = (low_alerts / total_alerts) * 100
else:
	high_percent = 0
	medium_percent = 0
	low_percent = 0

alerts_by_ip = cursor.fetchall()

cursor.execute("""
SELECT username, COUNT(*)
FROM alerts
GROUP BY username
ORDER  BY COUNT(*) DESC;
""")

alerts_by_username = cursor.fetchall()

cursor.execute("""
SELECT hostname, COUNT(*)
FROM alerts
GROUP BY hostname
ORDER BY COUNT(*) DESC;
""")

alerts_by_hostname = cursor.fetchall()

cursor.execute("""
SELECT alert_type, COUNT(*)
FROM alerts
GROUP BY alert_type
ORDER BY COUNT(*) DESC;
""")


alerts_by_type = cursor.fetchall()

#Validate timestamp format
def valid_timestamp(value):
    try:
        datetime.strptime(value, "%Y-%m-%d %H:%M:%S")
        return True
    except ValueError:
        return False

if start_time_filter and not valid_timestamp(start_time_filter):
    print("\nInvalid start timestamp format.")
    print("Use: YYYY-MM-DD HH:MM:SS")
    raise SystemExit

if end_time_filter and not valid_timestamp(end_time_filter):
    print("\nInvalid end timestamp format.")
    print("Use: YYYY-MM-DD HH:MM:SS")
    raise SystemExit

#Validate time range
if start_time_filter and end_time_filter:
    start_dt = datetime.fromisoformat(start_time_filter)
    end_dt = datetime.fromisoformat(end_time_filter)

    if end_dt < start_dt:
        print("\nInvalid time range.")
        print("End timestamp cannot be earlier than start timestamp.")
        raise SystemExit

#Validate IP
if ip_filter:
    try:
        ipaddress.ip_address(ip_filter)
    except ValueError:
        print("\nInvalid source IP address.")
        print("Use a valid IPv4 address, for exampe: 192.0.2.10")
        raise SystemExit

#Validate username
if username_filter:
    if not re.fullmatch(r"[A-Za-z0-9._-]+", username_filter):
        print("\nInvalid username.")
        print("Use only letters, numbers, periods, underscores, or hyphens.")
        raise SystemExit

#Validate hostname
if hostname_filter:
    if not re.fullmatch(r"[A-Za-z0-9._-]+", hostname_filter):
        print("\nInvalid hostname.")
        print("Use only letters, numbers, periods, underscores or hyphens.")
        raise SystemExit

#BUild alert query based on selected filters
query = """
SELECT alert_id,
       timestamp,
       hostname,
       source_ip,
       username,
       severity,
       failed_attempts,
       alert_type,
       status,
       notes
FROM alerts
"""

conditions = []
parameters = []

if severity_filter:
    conditions.append("LOWER(severity) = ?")
    parameters.append(severity_filter)

if ip_filter:
    conditions.append("source_ip = ?")
    parameters.append(ip_filter)

if username_filter:
    conditions.append("LOWER(username) = ?")
    parameters.append(username_filter)

if hostname_filter:
    conditions.append("LOWER(hostname) = ?")
    parameters.append(hostname_filter)

if status_filter:
    conditions.append("LOWER(status) = ?")
    parameters.append(status_filter)

if start_time_filter:
    conditions.append("timestamp >= ?")
    parameters.append(start_time_filter)

if end_time_filter:
    conditions.append("timestamp <= ?")
    parameters.append(end_time_filter)

if conditions:
    query += " WHERE " + " AND ".join(conditions)

query += """
ORDER BY
CASE
    WHEN LOWER(severity) = 'high' THEN 1
    WHEN LOWER(severity) = 'medium' THEN 2
    WHEN LOWER(severity) = 'low' THEN 3
    ELSE 4
End,
alert_id;
"""

cursor.execute(query, parameters)

alerts = cursor.fetchall()

#Output display

if not alerts:
    print("\nNo matching alerts found")

print("\n===== SIEM ALERT SUMMARY =====\n")
print(f"Total Alerts: {total_alerts}")
print(f"High Severity: {high_alerts} ({high_percent:.1f}%)")
print(f"Medium Severity: {medium_alerts} ({medium_percent:.1f}%)")
print(f"Low Severity: {low_alerts} ({low_percent:.1f}%)")
print("\nAlerts by Source IP:")

for source_ip, count in alerts_by_ip:
    print(f"{source_ip}: {count}")

print("\nAlerts by Username:")

for username, count in alerts_by_username:
    display_username = username if username else "Unknown"
    print(f"{display_username}: {count}")

print("\nAlerts by Hostname:")

for hostname, count in alerts_by_hostname:
    display_hostname = hostname if hostname else "Unknown"
    print(f"{display_hostname}: {count}")

print("\nAlerts by Alert Type:")

for alert_type, count in alerts_by_type:
    display_alert_type = alert_type if alert_type else "Unknown"
    print(f"{display_alert_type}: {count}")

print("\n===== SIEM ALERTS =====\n")

for alert in alerts:
	print(f"Alert ID: {alert[0]}")
	print(f"Timestamp: {alert[1]}")
	print(f"Hostname: {alert[2]}")
	print(f"Source IP: {alert[3]}")
	print(f"Username: {alert[4]}")
	print(f"Severity: {alert[5]}")
	print(f"Failed Attempts: {alert[6]}")
	print(f"Alert Type: {alert[7]}")
	print(f"Status: {alert[8]}")
	print(f"Notes: {alert[9] if alert[9] else 'None'}")
	print("-" * 40)

conn.close()
