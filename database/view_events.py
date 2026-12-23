#Database View Events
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

conn = sqlite3.connect(DB_PATH)
cursor = conn.cursor()

severity_filter = input(
    "Filter events by severity (low/medium/high or press Enter for all):"
).strip().lower()

source_ip_filter = input(
    "Filter events by source IP or press enter for all:"
).strip()

username_filter = input(
     "Filter events by username or press Enter for all:"
).strip().lower()

hostname_filter = input(
    "Filter events by hostname or press Enter for all:"
).strip().lower()

event_type_filter = input(
    "Filter events by event type or press Enter for all:"
).strip().lower()

event_id_filter = input(
    "Filter events by event ID or Enter for all:"
).strip()

destination_ip_filter = input(
    "Filter events by destination IP or press Enter for all:"
).strip()

message_filter = input(
    "Filter events by message text or press Enter for all:"
).strip().lower()

start_time_filter = input(
    "Filter evetns by start timestamp (YYYY-MM-DD HH:MM:SS) or press Enter for all:"
).strip()

end_time_filter = input(
    "Filter events through end timestamp (YYYY-MM-DD HH:MM:SS) or press Enter for all:"
).strip()

limit_filter = input(
    "Limit number of results or press enter for all:"
).strip()

sort_filter = input(
    "Sort events by newest/oldest or press Enter for newest:"
).strip().lower()

if not sort_filter:
    sort_filter = "newest"

if sort_filter not in ["newest", "oldest"]:
    print("Invalid sort option.")
    print("Choose newest or oldest")
    conn.close()
    exit()

if limit_filter and not limit_filter.isdigit():
    print("Invalid result limit.")
    conn.close()
    exit()

if limit_filter:
    if not limit_filter.isdigit() or int(limit_filter) < 1:
        print("Invalid result limit.")
        print("Result limit must be 1 or greater.")
        conn.close()
        exit()

if end_time_filter:
    try:
        datetime.strptime(end_time_filter, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        print("Invalid end timestamp.")
        print("Use: YYYY-MM-DD HH:MM:SS")
        conn.close()
        exit()

if start_time_filter:
    try:
        datetime.strptime(start_time_filter, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        print("Invalid start timestamp.")
        print("Use: YYYY-MM-DD HH:MM:SS")
        conn.close()
        exit()

if start_time_filter and end_time_filter:
    start_dt = datetime.strptime(start_time_filter, "%Y-%m-%d %H:%M:%S")
    end_dt = datetime.strptime(end_time_filter, "%Y-%m-%d %H:%M:%S")

    if end_dt < start_dt:
        print("Invalid time range.")
        print("End timestamp cannot be earlier than start timestamp.")
        conn.close()
        exit()

if destination_ip_filter:
    try:
        ipaddress.ip_address(destination_ip_filter)
    except ValueError:
        print("Invalid destination IP.")
        conn.close()
        exit()

if event_id_filter and not event_id_filter.isdigit():
    print("Invalid event ID.")
    conn.close()
    exit()

if event_type_filter:
    if not re.fullmatch(r"[A-Za-z0-9._-]+", event_type_filter):
        print("Invalid event type.")
        conn.close()
        exit()

if hostname_filter:
    if not re.fullmatch(r"[A-Za-z0-9._-]+", hostname_filter):
        print("Invalid hostname.")
        conn.close()
        exit()

if username_filter:
    if not re.fullmatch(r"[A-Za-z0-9._-]+", username_filter):
        print("Invalid username.")
        conn.close()
        exit()

if source_ip_filter:
    try:
        ipaddress.ip_address(source_ip_filter)
    except ValueError:
        print("Invalid source IP.")
        conn.close()
        exit()

valid_severities = ["low", "medium", "high"]

if severity_filter and severity_filter not in valid_severities:
    print("Invalid severity.")
    conn.close()
    exit()

base_query = """
SELECT id,
       timestamp,
       hostname,
       username,
       event_id,
       event_type,
       source_ip,
       destination_ip,
       message,
       severity
FROM events
"""

conditions = []
parameters = []

if severity_filter:
    conditions.append("LOWER(severity) = ?")
    parameters.append(severity_filter)

if source_ip_filter:
    conditions.append("source_ip = ?")
    parameters.append(source_ip_filter)

if username_filter:
    conditions.append("LOWER(username) = ?")
    parameters.append(username_filter)

if hostname_filter:
    conditions.append("LOWER(hostname) =?")
    parameters.append(hostname_filter)

if event_type_filter:
    conditions.append("LOWER(event_type) = ?")
    parameters.append(event_type_filter)

if event_id_filter:
    conditions.append("event_id = ?")
    parameters.append(event_id_filter)

if destination_ip_filter:
    conditions.append("destination_ip = ?")
    parameters.append(destination_ip_filter)

if message_filter:
    conditions.append("LOWER(message) LIKE ?")
    parameters.append(message_filter)

if  start_time_filter:
    conditions.append("timestamp >= ?")
    parameters.append(start_time_filter)

if end_time_filter:
    conditions.append("timestamp <= ?")
    parameters.append(end_time_filter)

if conditions:
    base_query += " WHERE " + " AND ".join(conditions)

if sort_filter == "oldest":
    base_query += " ORDER BY timestamp ASC"
else:
    base_query += "ORDER BY timestamp DESC"

if limit_filter:
    base_query += " LIMIT ?"
    parameters.append(int(limit_filter))

cursor.execute(base_query, parameters)

events = cursor.fetchall()
total_events = len(events)

#Alert print
print("\n===== SIEM EVENTS =====")
print(f"Total Events: {total_events}\n")

if not events:
    print("No events found.")
else:
    for event in events:
        print(f"ID: {event[0]}")
        print(f"Timestamp: {event[1]}")
        print(f"Hostname: {event[2]}")
        print(f"Username: {event[3]}")
        print(f"Event ID: {event[4]}")
        print(f"Event Type: {event[5]}")
        print(f"Source IP: {event[6]}")
        print(f"Destination IP: {event[7]}")
        print(f"Message: {event[8]}")
        print(f"Severity: {event[9]}")
        print("-" * 40)

conn.close()
