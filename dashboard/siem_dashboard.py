#Code for SIEM dashboard
import sqlite3
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0,str(PROJECT_ROOT))

from config.settings import DATABASE_PATH

DB_PATH = DATABASE_PATH

conn = sqlite3.connect(DB_PATH)
cursor = conn.cursor()

cursor.execute("SELECT COUNT(*) FROM events")
total_events = cursor.fetchone()[0]

cursor.execute("SELECT COUNT(*) FROM alerts")
total_alerts = cursor.fetchone()[0]

cursor.execute("SELECT COUNT(*) FROM alert_history")
total_history = cursor.fetchone()[0]

cursor.execute("SELECT COUNT(*) FROM alerts WHERE severity = 'high'")
high_alerts = cursor.fetchone()[0]

cursor.execute("SELECT COUNT(*) FROM alerts WHERE severity = 'medium'")
medium_alerts = cursor.fetchone()[0]

cursor.execute("SELECT COUNT(*) FROM alerts WHERE severity = 'low'")
low_alerts = cursor.fetchone()[0]

cursor.execute("SELECT COUNT(*) FROM alerts WHERE status = 'open'")
open_alerts = cursor.fetchone()[0]

cursor.execute("SELECT COUNT(*) FROM alerts WHERE status = 'acknowledged'")
acknowledged_alerts = cursor.fetchone()[0]

cursor.execute("SELECT COUNT(*) FROM alerts WHERE status = 'closed'")
closed_alerts = cursor.fetchone()[0]

cursor.execute("""
    SELECT alert_type, COUNT(*)
    FROM alerts
    GROUP BY alert_type
    ORDER BY COUNT(*) DESC
""")
alert_by_type = cursor.fetchall()

cursor.execute("""
    SELECT source_ip, COUNT(*)
    FROM alerts
    GROUP BY source_ip
    ORDER BY COUNT(*) DESC
""")
alerts_by_ip = cursor.fetchall()

cursor.execute("""
    SELECT LOWER(severity), COUNT(*)
    FROM events
    GROUP BY LOWER(severity)
    ORDER BY COUNT(*) DESC
""")
events_by_severity = cursor.fetchall()

cursor.execute("""
    SELECT source_ip, COUNT(*)
    FROM events
    GROUP BY source_ip
    ORDER BY COUNT(*) DESC
""")
events_by_ip = cursor.fetchall()

cursor.execute("""
    SELECT hostname, COUNT(*)
    FROM events
    GROUP BY hostname
    ORDER BY COUNT(*) DESC
""")
events_by_hostname = cursor.fetchall()

cursor.execute("""
    SELECT username, COUNT(*)
    FROM events
    GROUP BY username
    ORDER BY COUNT(*) DESC
""")
events_by_username = cursor.fetchall()

cursor.execute("""
    SELECT LOWER( event_type), COUNT(*)
    FROM events
    GROUP BY LOWER(event_type)
    ORDER BY COUNT(*) DESC
""")
events_by_type = cursor.fetchall()

high_percent = (high_alerts / total_alerts * 100) if total_alerts else 0
medium_percent = (medium_alerts / total_alerts * 100) if total_alerts else 0
low_percent = (low_alerts / total_alerts * 100) if total_alerts else 0

open_percent = (open_alerts / total_alerts * 100) if total_alerts else 0
acknowledged_percent = (acknowledged_alerts / total_alerts * 100) if total_alerts else 0
closed_percent = (closed_alerts /total_alerts * 100) if total_alerts else 0

cursor.execute("""
    SELECT destination_ip, COUNT(*)
    FROM events
    GROUP BY destination_ip
    ORDER BY COUNT(*) DESC
""")
events_by_destination_ip = cursor.fetchall()

cursor.execute("""
    SELECT action, COUNT(*)
    FROM alert_history
    GROUP BY action
    ORDER BY COUNT(*) DESC
""")
history_by_action = cursor.fetchall()

cursor.execute("""
    SELECT event_id, COUNT(*)
    FROM events
    GROUP BY event_id
    ORDER BY COUNT(*) DESC
""")
events_by_event_id = cursor.fetchall()

cursor.execute("""
    SELECT username, COUNT(*)
    FROM alerts
    GROUP BY username
    ORDER BY COUNT(*) DESC
""")
alerts_by_username = cursor.fetchall()

cursor.execute("""
    SELECT hostname, COUNT(*)
    FROM alerts
    GROUP BY hostname
    ORDER BY COUNT(*) DESC
""")
alerts_by_hostname = cursor.fetchall()

cursor.execute("""
    SELECT failed_attempts, COUNT(*)
    FROM alerts
    GROUP BY failed_attempts
    ORDER BY failed_attempts DESC
""")
alerts_by_failed_attempts = cursor.fetchall()

cursor.execute("""
    SELECT severity, status, COUNT(*)
    FROM alerts
    GROUP BY severity, status
    ORDER BY severity, status
""")
alerts_by_severity_status = cursor.fetchall()

cursor.execute("""
    SELECT hostname, LOWER(severity), COUNT(*)
    FROM events
    GROUP BY hostname, LOWER(severity)
    ORDER BY hostname, COUNT(*) DESC
""")
events_by_hostname_severity = cursor.fetchall()

cursor.execute("""
    SELECT source_ip, LOWER(severity), COUNT(*)
    FROM events
    GROUP BY source_ip, LOWER(severity)
    ORDER BY source_ip, COUNT(*) DESC
""")
events_by_ip_severity = cursor.fetchall()

cursor.execute("""
    SELECT source_ip, status, COUNT(*)
    FROM alerts
    GROUP BY source_ip, status
    ORDER BY source_ip, status
""")
alerts_by_ip_status = cursor.fetchall()

cursor.execute("""
    SELECT alert_type, status, COUNT(*)
    FROM alerts
    GROUP BY alert_type, status
    ORDER BY alert_type, status
""")
alerts_by_type_status = cursor.fetchall()

cursor.execute("""
    SELECT alert_type, severity, COUNT(*)
    FROM alerts
    GROUP BY alert_type, severity
    ORDER BY alert_type, severity
""")
alerts_by_type_severity = cursor.fetchall()

cursor.execute("""
    SELECT username, status, COUNT(*)
    FROM alerts
    GROUP BY username, status
    ORDER BY username, status
""")
alerts_by_username_status = cursor.fetchall()

cursor.execute("""
    SELECT hostname, status, COUNT(*)
    FROM alerts
    GROUP BY hostname, status
    ORDER BY hostname, status
""")
alerts_by_hostname_status = cursor.fetchall()

cursor.execute("""
    SELECT username, LOWER(severity), COUNT(*)
    FROM events
    GROUP BY username, LOWER(severity)
    ORDER BY username, COUNT(*) DESC
""")
events_by_username_severity = cursor.fetchall()

cursor.execute("""
    SELECT source_ip, username, COUNT(*)
    FROM events
    GROUP BY source_ip, username
    ORDER BY source_ip, COUNT(*) DESC
""")
events_by_ip_username = cursor.fetchall()

cursor.execute("""
    SELECT hostname, username, COUNT(*)
    FROM events
    GROUP BY hostname, username
    ORDER BY hostname, COUNT(*) DESC
""")
events_by_hostname_username = cursor.fetchall()

cursor.execute("""
    SELECT hostname, username, COUNT(*)
    FROM alerts
    GROUP BY hostname, username
    ORDER BY hostname, COUNT(*) DESC
""")
alerts_by_hostname_username = cursor.fetchall()

cursor.execute("""
    SELECT source_ip, username, COUNT(*)
    FROM alerts
    GROUP BY source_ip, username
    ORDER BY source_ip, COUNT(*) DESC
""")
alerts_by_ip_username = cursor.fetchall()

cursor.execute("""
    SELECT failed_attempts, severity, COUNT(*)
    FROM alerts
    GROUP BY failed_attempts, severity
    ORDER BY failed_attempts DESC, severity
""")
alerts_by_attempts_severity = cursor.fetchall()

cursor.execute("""
   SELECT failed_attempts, status, COUNT(*)
   FROM alerts
   GROUP BY failed_attempts, status
   ORDER BY failed_attempts DESC, status
""")
alerts_by_attempts_status = cursor.fetchall()

conn.close()

print("\n=== SIEM Dashboard ===\n")
print(f"Total Events: {total_events}")
print(f"Total Alerts: {total_alerts}")
print(f"Alert History Records: {total_history}")
print()
print("=== Alerts by Severity ===")
print(f"High Severity Alerts: {high_alerts}")
print(f"Medium Severity Alerts: {medium_alerts}")
print(f"Low Severity Alerts: {low_alerts}")
print()
print("=== Alert Severity Percentage ===")
print(f"High: {high_percent:.1f}%")
print(f"Medium: {medium_percent:.1f}%")
print(f"Low: {low_percent:.1f}%")
print()
print("=== Alert Status ===")
print(f"Open Alerts: {open_alerts}")
print(f"Acknowledged Alerts: {acknowledged_alerts}")
print(f"Closed Alerts: {closed_alerts}")
print()
print("=== Alert Status Percentages ===")
print(f"Open: {open_percent:.1f}%")
print(f"Acknowledged: {acknowledged_percent:.1f}%")
print(f"Closed: {closed_percent:.1f}%")
print()
print("=== Alerts by Detection Type ==")

for alert_type, count in alert_by_type:
    print(f"{alert_type}: {count}")
print()
print("=== Alerts by Souce IP ===")

for source_ip, count in alerts_by_ip:
    print(f"{source_ip}: {count}")
print()
print("=== Events by Severity ===")

for severity, count in events_by_severity:
    print(f"{severity}: {count}")
print()
print("=== Events by Source IP ===")

for source_ip, count in events_by_ip:
    print(f"{source_ip}: {count}")
print()
print("=== Events by Hostname ===")

for hostname, count in events_by_hostname:
    print(f"{hostname}: {count}")
print()
print("=== Events by Username ===")

for username, count in events_by_username:
    display_username = username if username else "Unknown"
    print(f"{display_username}: {count}")
print()
print("=== Events by Event Type ===")
for event_type, count in events_by_type:
    display_type = event_type if event_type else "Unknown"
    print(f"{display_type}: {count}")
print()
print("=== Events by Destination IP ===")

for destination_ip, count in events_by_destination_ip:
    display_ip = destination_ip if destination_ip else "Unknown"
    print(f"{display_ip}: {count}")
print()
print("=== Alert History by Action ===")

for action, count in history_by_action:
    display_action = action if action else "Unknown"
    print(f"{display_action}: {count}")
print()
print("=== Events by Event ID ===")

for event_id, count in events_by_event_id:
    display_event_id = event_id if event_id else "Unknown"
    print(f"{display_event_id}: {count}")
print()
print("=== Alerts by Username ===")

for username, count in alerts_by_username:
    display_username = username if username else "Unknown"
    print(f"{display_username}: {count}")
print()
print("=== Alerts by Hostname ===")

for hostname, count in alerts_by_hostname:
    display_hostname = hostname if hostname else "Unknown"
    print(f"{display_hostname}: {count}")
print()
print("=== Alerts by Failed Attempts ===")

for failed_attempts, count in alerts_by_failed_attempts:
    display_attempts = failed_attempts if failed_attempts is not None else "Unknown"
    print(f"{display_attempts}: {count}")
print()
print("=== Alerts by Severity and Status ===")

for severity, status, count in alerts_by_severity_status:
    display_severity = severity if severity else "Unknown"
    display_status = status if status else "Unknown"
    print(f"{display_severity} / {display_status}: {count}")
print()
print("=== Events by Hostname and Severity ===")

for hostname, severity, count in events_by_hostname_severity:
    display_hostname = hostname if hostname else "Unknown"
    display_severity = severity if severity else "Unknown"
    print(f"{display_hostname} / {display_severity}: {count}")
print()
print("=== Events by Source IP and Severity ===")

for source_ip, severity, count in events_by_ip_severity:
    display_ip = source_ip if source_ip else "Unknown"
    display_severity = severity if severity else "Unknown"
    print(f"{display_ip} / {display_severity}: {count}")
print()
print("=== Alerts by Souce IP and Status ===")

for source_ip, status, count in alerts_by_ip_status:
    display_ip = source_ip if source_ip else "Unknown"
    display_status = status if status else "Unknown"
    print(f"{display_ip} / {display_status}: {count}")
print()
print("=== Alerts by Detection Type and Status ===")

for alert_type, status, count in  alerts_by_type_status:
    display_type = alert_type if alert_type else "Unknown"
    display_status = status if status else "Unknown"
    print(f"{display_type} / {display_status}: {count}")
print()
print("=== Alerts by Detection Type and Severity ===")

for alert_type, severity, count in alerts_by_type_severity:
    display_type = alert_type if alert_type else "Unknown"
    display_severity = severity if severity else "Unknown"
    print(f"{display_type} / {display_severity}: {count}")
print()
print("=== Alerts by Username and Status ===")

for username, status, count in alerts_by_username_status:
    display_username = username if username else "Unknown"
    display_status = status if status else "Unknown"
    print(f"{display_username} / {display_status}: {count}")
print()
print("=== Alerts by Hostname and Status ===")

for hostname, status, count in alerts_by_hostname_status:
    display_hostname = hostname if hostname else "Unknown"
    display_status = status if status else "Unknown"
    print(f"{display_hostname} / {display_status}: {count}")
print()
print("=== Events by Username and Severity ===")

for username, severity, count in events_by_username_severity:
    display_username = username if username else "Unknown"
    display_severity = severity if severity else "Unknown"
    print(f"{display_username} / {display_severity}: {count}")
print()
print("=== Events by Source IP and Username ===")

for source_ip, username, count in events_by_ip_username:
    display_ip = source_ip if source_ip else "Unknown"
    display_username = username if username else "Unknown"
    print(f"{display_ip} / {display_username}: {count}")
print()
print("=== Events by Hostname and Username ===")

for hostname, username, count in events_by_hostname_username:
    display_hostname = hostname if hostname else "Unknown"
    display_username = username if username else "Unknown"
    print(f"{display_hostname} / {display_username}: {count}")
print()
print("=== Alerts by Hostname and Username ===")

for hostname, username, count in alerts_by_hostname_username:
    display_hostname = hostname if hostname else "Unknown"
    display_username = username if username else "Unknown"
    print(f"{display_hostname} / {display_username}: {count}")
print()
print("=== Alerts by Source IP and Username ===")

for source_ip, username, count in alerts_by_ip_username:
    display_ip = source_ip if source_ip else "Unknown"
    display_username = username if username else "Unknown"
    print(f"{display_ip} / {display_username}: {count}")
print()
print("=== Alerts by Failed Attempts and Severity ===")
 
for failed_attempts, severity, count in alerts_by_attempts_severity:
    display_attempts = failed_attempts if failed_attempts is not None else "Unknown"
    display_severity = severity if severity else "Unknown"
    print(f"{display_attempts} / {display_severity}: {count}")
print()
print("=== Alerts by Failed Attempts and Status ===")

for failed_attempts, status, count in alerts_by_attempts_status:
    display_attempts = failed_attempts if failed_attempts is not None else "Unknown"
    display_status = status if status else "Unknown"
    print(f"{display_attempts} / {display_status}: {count}")
