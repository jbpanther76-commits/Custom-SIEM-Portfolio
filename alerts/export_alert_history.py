#Code for Export Alerts
import csv
import sqlite3
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config.settings import DATABASE_PATH, EXPORT_DIR

DB_PATH = DATABASE_PATH
EXPORT_PATH = EXPORT_DIR / "alert_history.csv"
EXPORT_PATH.parent.mkdir(exist_ok=True)

conn = sqlite3.connect(DB_PATH)
cursor = conn.cursor()

cursor.execute("SELECT * FROM alert_history")
rows = cursor.fetchall()

column_names = [description[0] for description in cursor.description]

with open(EXPORT_PATH, "w", newline="") as csv_file:
    writer = csv.writer(csv_file)
    writer.writerow(column_names)
    writer.writerows(rows)

conn.close()

print(f"Exported {len(rows)} alert history records to {EXPORT_PATH}")
