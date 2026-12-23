#Clearing notes code
import sqlite3
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config.settings import DATABASE_PATH

DB_PATH = DATABASE_PATH

alert_id = input("Enter Alert ID to clear notes: ").strip()

if not alert_id.isdigit():
    print("Invalid Alert ID.")
    raise SystemExit

conn = sqlite3.connect(DB_PATH)

cursor = conn.cursor()

cursor.execute("""
SELECT alert_id, notes
FROM alerts
WHERE alert_id = ?
""", (int(alert_id),))

alert = cursor.fetchone()

if alert is None:
    print("Alert ID not found.")
    conn.close()
    raise SystemExit

old_note = alert[1]

cursor.execute("""
UPDATE alerts
SET notes = NULL
WHERE alert_id = ?
""", (int(alert_id),))

cursor.execute("""
INSERT INTO alert_history
(alert_id, action, old_value, new_value)
VALUES (?, ?, ?, ?)
""", (
    int(alert_id),
    "notes_cleared",
    old_note,
    None
))

conn.commit()

print(f"Notes cleared for Alert ID {alert_id}.")

conn.close()
