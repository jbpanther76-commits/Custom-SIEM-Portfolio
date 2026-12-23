#Alert update code
import sqlite3
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config.settings import DATABASE_PATH

DB_PATH = DATABASE_PATH

alert_id = input("Enter Alret ID: ").strip()
note = input("Enter alert note: ").strip()

if not alert_id:
    print("Invalid Alert ID.")
    raise SystemExit

if not note:
    print("Note cannot be empty")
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
    print("Alert ID not found")
    conn.close()
    raise SystemExit

old_note = alert[1]

cursor.execute("""
UPDATE alerts
SET notes = ?
WHERE alert_id = ?
""", (note, int(alert_id)))

cursor.execute("""
INSERT INTO alert_history
(alert_id, action, old_value, new_value)
VALUES (?, ?, ?, ?)
""", (
    int(alert_id),
    "notes_changed",
    old_note,
    note
))

conn.commit()

print(f"Note added to Alert ID {alert_id}.")

conn.close()
