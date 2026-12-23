#Database Summary
import sqlite3
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config.settings import DATABASE_PATH

DB_PATH = DATABASE_PATH

conn = sqlite3.connect(DB_PATH)
cursor = conn.cursor()

cursor.execute("SELECT COUNT(*) FROM events")
event_count = cursor.fetchone()[0]

cursor.execute("SELECT COUNT(*) FROM alerts")
alert_count = cursor.fetchone()[0]

cursor.execute("SELECT COUNT(*) FROM alert_history")
history_count = cursor.fetchone()[0]

print("\n===== SIEM DATABASE SUMMARY =====")
print(f"Events: {event_count}")
print(f"Alerts: {alert_count}")
print(f"Alert History: {history_count}")

conn.close()
