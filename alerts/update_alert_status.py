import sqlite3
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config.settings import DATABASE_PATH

DB_PATH = DATABASE_PATH

valid_statuses = {"open", "acknowledged", "closed"}

alert_id = input("Enter Alert ID: ").strip()
new_status = input(
	"Enter new status (open, acknowledged, closed):"
).strip().lower()

#Alert update status

if not alert_id.isdigit():
    print("Invalid Alert ID.")
    raise SystemExit

if new_status not in valid_statuses:
    print("Invalid status.")
    print("USe: open, acknowledged, or closed")
    raise SystemExit

conn = sqlite3.connect(DB_PATH)
cursor = conn.cursor()

cursor.execute("""
SELECT alert_id, status
FROM alerts
WHERE alert_id = ?
""", (int(alert_id),))

alert = cursor.fetchone()

old_status = alert[1]

if alert is None:
    print("Alert ID not found.")
    conn.close()
    raise SystemExit

cursor.execute("""
UPDATE alerts
SET status = ?
WHERE alert_id = ?
""", (new_status, int(alert_id)))

cursor.execute("""
INSERT INTO alert_history
(alert_id, action, old_value, new_value)
VALUES (?, ?, ?, ?)
""", (
   int(alert_id),
   "status_changed",
   old_status,
   new_status
))

conn.commit()

print(f"Alert ID {alert_id} status updated to {new_status}.")

conn.close()
