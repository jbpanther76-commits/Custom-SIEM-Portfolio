#Alert History Viewer code
import sqlite3
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config.settings import DATABASE_PATH

DB_PATH = DATABASE_PATH

alert_id_filter = input(
	"Enter Alert ID to filter or press Enter for all history: "
).strip()

action_filter = input(
	"Enter action to filter (status_changed, notes_changed, noted_cleared) or press Enter for all actions: "
).strip().lower()

valid_actions = {
    "status_changed",
    "notes_changed",
    "notes_cleared"
}

if action_filter and action_filter not in valid_actions:
    print("\nInvalid action.")
    print("Use: status_changed, notes_changed, noted_cleared")
    raise SystemExit

conn = sqlite3.connect(DB_PATH)

cursor = conn.cursor()

cursor.execute("""
SELECT COUNT(*)
FROM alert_history;
""")

total_history = cursor.fetchone()[0]

cursor.execute("""
SELECT action, COUNT(*)
FROM alert_history
GROUP BY action
ORDER BY COUNT(*) DESC;
""")

history_counts = cursor.fetchall()

cursor.execute("""
SELECT alert_id, COUNT(*)
FROM alert_history
GROUP BY alert_id
ORDER BY COUNT(*) DESC;
""")

history_by_alert = cursor.fetchall()

cursor.execute("""
SELECT old_value, new_value, COUNT(*)
FROM alert_history
WHERE action = 'status_changed'
GROUP BY old_value, new_value
ORDER BY COUNT(*) DESC;
""")

status_transitions = cursor.fetchall()

cursor.execute("""
SELECT status, COUNT(*)
FROM alerts
GROUP BY status
ORDER BY COUNT(*) DESC;
""")

current_status_counts = cursor.fetchall()

cursor.execute("""
SELECT COUNT(*)
FROM alerts;
""")

total_current_alerts = cursor.fetchone()[0]

cursor.execute("""
SELECT severity, COUNT(*)
FROM alerts
GROUP BY severity;
""")

current_severity_counts = cursor.fetchall()

cursor.execute("""
SELECT username, COUNT(*)
FROM alerts
GROUP BY username
ORDER BY COUNT (*) DESC;
""")

current_username_counts = cursor.fetchall()

cursor.execute("""
SELECT hostname, COUNT(*)
FROM alerts
GROUP BY hostname
ORDER BY COUNT(*) DESC;
""")

current_hostname_counts = cursor.fetchall()

cursor.execute("""
SELECT source_ip, COUNT(*)
FROM alerts
GROUP BY source_ip
ORDER BY COUNT(*) DESC;
""")

current_source_ip_counts = cursor.fetchall()

cursor.execute("""
SELECT alert_type, COUNT(*)
FROM alerts
GROUP BY alert_type
ORDER BY COUNT(*) DESC;
""")

current_alert_type_counts = cursor.fetchall()

cursor.execute("""
SELECT severity, status, COUNT(*)
From alerts
GROUP BY severity, status
ORDER BY COUNT(*) DESC;
""")

current_severity_status_counts = cursor.fetchall()

cursor.execute("""
SELECT hostname, severity, COUNT(*)
FROM alerts
GROUP BY hostname, severity
ORDER BY COUNT(*) DESC;
""")

current_hostname_severity_counts = cursor.fetchall()

cursor.execute("""
SELECT source_ip, severity, COUNT(*)
FROM alerts
GROUP BY source_ip, severity
ORDER BY COUNT(*) DESC;
""")

current_source_ip_severity_counts = cursor.fetchall()

cursor.execute("""
SELECT username, severity, COUNT(*)
FROM alerts
GROUP BY username, severity
ORDER BY COUNT(*) DESC;
""")

current_username_severity_counts = cursor.fetchall()

cursor.execute("""
SELECT username, status, COUNT(*)
FROM alerts
GROUP BY username, status
ORDER BY COUNT(*) DESC;
""")

current_username_status_counts = cursor.fetchall()

cursor.execute("""
SELECT hostname, status, COUNT(*)
FROM alerts
GROUP BY hostname, status
ORDER BY COUNT(*) DESC;
""")

current_hostname_status_counts = cursor.fetchall()

cursor.execute("""
SELECT source_ip, status, COUNT(*)
FROM alerts
GROUP BY source_ip, status
ORDER BY COUNT(*) DESC;
""")

current_source_ip_status_counts = cursor.fetchall()

cursor.execute("""
SELECT alert_type, severity, COUNT(*)
FROM alerts
GROUP BY alert_type, severity
ORDER BY COUNT(*) DESC;
""")

current_alert_type_severity_counts = cursor.fetchall()

cursor.execute("""
SELECT alert_type, status, COUNT(*)
FROM alerts
GROUP BY alert_type, status
ORDER BY COUNT(*) DESC;
""")

current_alert_type_status_counts = cursor.fetchall()

cursor.execute("""
SELECT hostname, username, COUNT(*)
FROM alerts
GROUP BY hostname, username
ORDER BY COUNT(*) DESC;
""")

current_hostname_username_counts = cursor.fetchall()

cursor.execute("""
SELECT source_ip, username, COUNT(*)
FROM alerts
GROUP BY source_ip, username
ORDER BY COUNT(*) DESC;
""")

current_source_ip_username_counts = cursor.fetchall()

cursor.execute("""
SELECT hostname, source_ip, COUNT(*)
FROM alerts
GROUP BY hostname, source_ip
ORDER BY COUNT(*) DESC;
""")

current_hostname_source_ip_counts = cursor.fetchall()

cursor.execute("""
SELECT failed_attempts, COUNT(*)
FROM alerts
GROUP BY failed_attempts
ORDER BY failed_attempts DESC;
""")

current_failed_attempt_counts = cursor.fetchall()

cursor.execute("""
SELECT failed_attempts, severity, COUNT(*)
FROM alerts
GROUP BY failed_attempts, severity
ORDER BY failed_attempts DESC;
""")

current_failed_attempts_severity_counts = cursor.fetchall()

cursor.execute("""
SELECT failed_attempts, status, COUNT(*)
FROM alerts
GROUP BY failed_attempts, status
ORDER BY failed_attempts DESC;
""")

current_failed_attempts_status_counts = cursor.fetchall()

cursor.execute("""
SELECT failed_attempts, username, COUNT(*)
FROM alerts
GROUP BY failed_attempts, username
ORDER BY failed_attempts DESC;
""")

current_failed_attempt_username_counts = cursor.fetchall()

if alert_id_filter and action_filter:
    if not alert_id_filter.isdigit():
        print("Invalid Alert ID")
        conn.close()
        raise SystemExit

    cursor.execute("""
    SELECT history_id,
           alert_id,
           timestamp,
           action,
           old_value,
           new_value
    FROM alert_history
    WHERE alert_id = ?
      AND LOWER(action) = ?
    ORDER BY history_id DESC;
    """, (int(alert_id_filter), action_filter))

elif alert_id_filter:
    if not alert_id_filter.isdigit():
        print("Invalid Alert ID.")
        conn.close()
        raise SystemExit

    cursor.execute("""
    SELECT history_id,
           alert_id,
           timestamp,
           action,
           old_value,
           new_value
    FROM alert_history
    WHERE alert_id = ?
    ORDER BY history_id DESC;
    """, (int(alert_id_filter),))

elif action_filter:
    cursor.execute("""
    SELECT history_id,
           alert_id,
           timestamp,
           action,
           old_value,
           new_value
    FROM alert_history
    WHERE LOWER(action) = ?
    ORDER BY history_id DESC;
    """, (action_filter,))

else:
    cursor.execute("""
    SELECT history_id,
           alert_id,
           timestamp,
           action,
           old_value,
           new_value
    FROM alert_history
    ORDER BY history_id DESC;
    """)
history = cursor.fetchall()

#Alert Print
print("\n===== ALERT HISTORY SUMMARY =====")
print(f"Total History Records: {total_history}")

for action, count in history_counts:
    print(f"{action}: {count}")

print("\nHistory Records by Alert ID: ")

for alert_id, count in history_by_alert:
    print(f"Alert ID {alert_id}: {count}")

print("\nStatus Change Transitions:")

for old_value, new_value, count in status_transitions:
    old_display = old_value if old_value else "None"
    new_display = new_value if new_value else "None"
    print(f"{old_display} -> {new_display}: {count}")

print("\nCurrent Alert Status:")

for status, count in current_status_counts:
    display_status = status if status else "Unknown"
    print(f"{display_status}: {count}")

print("\nCurrent Alert Statuses:")

status_dict = {
    status: count
    for status, count in current_status_counts

}

for status in ["open", "acknowledged", "closed"]:
    count =  status_dict.get(status, 0)

    if total_current_alerts > 0:
        percent = (count / total_current_alerts) * 100
    else:
        percent = 0
    print(f"{status}: {count} ({percent:.1f}%)")

print("\nCurrent Alert Severities:")

severity_dict = {
    severity: count
    for severity, count in current_severity_counts
}

for severity in ["high", "medium", "low"]:
    count = severity_dict.get(severity, 0)

    if total_current_alerts > 0:
        percent = (count / total_current_alerts) * 100
    else:
        percent = 0

    print(f"{severity}: {count} ({percent:.1f}%)")

print("\nCurrent Alerts by Username")

for username, count in current_username_counts:
    display_username = username if username else "Unknown"
    print(f"{display_username}: {count}")

print("\nCurrent Alerts by Hostname:")

for hostname, count in current_hostname_counts:
    display_hostname = hostname if hostname else "Unknown"
    print(f"{display_hostname}: {count}")

print("\nCurrent Alerts by Source IP:")

for source_ip, count in current_source_ip_counts:
    display_source_ip = source_ip if source_ip else "Unknown"
    print(f"{display_source_ip}: {count}")

print("\nCurrent Alerts by Alert Type:")

for alert_type, count in current_alert_type_counts:
    display_alert_type = alert_type if alert_type else "Unknown"
    print(f"{display_alert_type}: {count}")

print("\nCurrent Alerts by Severity and Status")

for severity, status, count in current_severity_status_counts:
    display_severity = severity if severity else "Unknown"
    display_status = status if status else "Unknown"
    print(f"{display_severity} / {display_status}: {count}")

print("\nCurrent Alerts by Hostname and Severity:")

for hostname, severity, count in current_hostname_severity_counts:
    display_hostname = hostname if hostname else "Unknown"
    display_severity = severity if severity else "Unknown"
    print(f"{display_hostname} / {display_severity}: {count}")

print("\nCurrent Alerts by Source IP and Severity:")

for source_ip, severity, count in current_source_ip_severity_counts:
    display_source_ip = source_ip if source_ip else "Unknown"
    display_severity = severity if severity else "Unknown"
    print(f"{display_source_ip} / {display_severity}: {count}")

print("\nCurrent Alerts by Username and Severity:")

for username, severity, count in current_username_severity_counts:
    display_username = username if username else "Unknown"
    display_severity = severity if severity else "Unknown"
    print(f"{display_username} / {display_severity}: {count}")

print("\nCurrent Alerts by Username and Status:")

for username, status, count in current_username_status_counts:
    display_username = username if username else "Unknown"
    display_status = status if status else "Unknown"
    print(f"{display_username} / {display_status}: {count}")

print("\nCurrent Alerts by Hostname and Status:")

for hostname, status, count in current_hostname_status_counts:
    display_hostname = hostname if hostname else "Unknown"
    display_status = status if status else "Unknown"
    print(f"{display_hostname} / {display_status}: {count}")

print("\nCurrent Alerts by Source IP and Status:")

for source_ip, status, count in current_source_ip_status_counts:
    display_source_ip = source_ip if source_ip else "Unknown"
    display_status = status if status else "Unknown"
    print(f"{display_source_ip} / {display_status}: {count}")

print("\nCurrent Alerts by Alert Type and Severity:")

for alert_type, severity, count in current_alert_type_severity_counts:
    display_alert_type = alert_type if alert_type else "Unknown"
    display_severity = severity if severity else "Unknown"
    print(f"{display_alert_type} / {display_severity}: {count}")

print("\nCurrent Alerts by Alert Type and Status:")

for alert_type, status, count in current_alert_type_status_counts:
    display_alert_type = alert_type if alert_type else "Unknown"
    display_status = status if status else "Unknown"
    print(f"{display_alert_type} / {display_status}: {count}")

print("\nCurrent Alerts by Hostname and Username:")

for hostname, username, count in current_hostname_username_counts:
    display_hostname = hostname if hostname else "Unknown"
    display_username = username if username else "Unknown"
    print(f"{display_hostname} / {display_username}: {count}")

print("\nCurrent Alerts by Source IP and Username")

for source_ip, username, count in current_source_ip_username_counts:
    display_source_ip = source_ip if source_ip else "Unknown"
    display_username = username if username else "Unknown"
    print(f"{display_source_ip} / {display_username}: {count}")

print("\nCurrent Alerts by Hostname and Source IP:")

for hostname, source_ip, count in current_hostname_source_ip_counts:
    display_source_ip = source_ip if source_ip else "Unknown"
    display_hostname = hostname if hostname else "Unknown"
    print(f"{display_source_ip} / {display_hostname}: {count}")

print("\nCurrent Alerts by Failed Attempts:")

for failed_attempts, count in current_failed_attempt_counts:
    display_failed_attempts = failed_attempts if failed_attempts else "Unknown"
    print(f"{display_failed_attempts} failed attempts: {count}")

print("\nCurrent Alerts by Failed Attempts and Severity:")

for failed_attempts, severity, count in current_failed_attempts_severity_counts:
    display_failed_attempts = (
        failed_attempts if failed_attempts is not None else "Unknown"
    )
    display_severity = severity if severity else "Unknown"
    print(
        f"{display_failed_attempts} failed attempts / "
        f"{display_severity}: {count}"
    )

print("\nCurrent Alerts by Failed Attempts and Status:")

for failed_attempts, status, count in current_failed_attempts_status_counts:
    display_failed_attempts = (
        failed_attempts if failed_attempts is not None else "Unknown"
    )
    display_status = status if status else "Unknown"

    print(
        f"{display_failed_attempts} failed attempts / "
        f"{display_status}: {count}"
    )

print("\nCurrent Alerts by Failed Attempts and Username:")

for failed_attempts, username, count in current_failed_attempt_username_counts:
    display_failed_attempts = (
        failed_attempts if failed_attempts is not None else "Unknown"
    )
    display_username = username if username else "Unknown"

    print(
        f"{display_failed_attempts} failed attempts / "
        f"{display_username}: {count}"
    )

print()

print("\n===== ALERT HISTORY =====\n")

if not history:

    print("No alert history found.")
else:
    for entry in history:
        print(f"History ID: {entry[0]}")
        print(f"Alert ID: {entry[1]}")
        print(f"Timestamp: {entry[2]}")
        print(f"Action: {entry[3]}")
        print(f"Old Value: {entry[4] if entry[4] is not None else 'None'}")
        print(f"New Value: {entry[5] if entry[5] is not None else 'None'}")
        print("-" * 40)

conn.close()
