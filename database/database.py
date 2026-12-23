# Database Code
import sqlite3
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config.settings import DATABASE_PATH

def get_connection():
    return sqlite3.connect(DATABASE_PATH)

def get_event_count():
    connection = get_connection()
    try:
        cursor = connection.cursor()
        cursor.execute("SELECT COUNT(*) FROM events")
        return cursor.fetchone()[0]
    finally:
        connection.close

def get_alert_count():
    connection = get_connection()
    try:
        cursor = connection.cursor()
        cursor.execute("SELECT COUNT(*) FROM alerts")
        return cursor.fetchone()[0]
    finally:
        connection.close()

def get_alert_history_count():
    connection = get_connection()
    try:
        cursor = connection.cursor()
        cursor.execute("SELECT COUNT(*) FROM alert_history")
        return cursor.fetchone()[0]
    finally:
        connection.close()

def get_recent_events(limit=10):
    connection = get_connection()
    try:
        connection.row_factory = sqlite3.Row
        cursor = connection.cursor()
        cursor.execute(
            """
            SELECT
                id,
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
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        )
        return [dict(row) for row in cursor.fetchall()]
    finally:
        connection.close()

def get_recent_alerts(limit=10):
    connection = get_connection()
    try:
        connection.row_factory = sqlite3.Row
        cursor = connection.cursor()
        cursor.execute(
            """
            SELECT
                alert_id,
                timestamp,
                hostname,
                username,
                severity,
                failed_attempts,
                alert_type,
                status,
                notes
            FROM alerts
            ORDER BY alert_id DESC
            LIMIT ?
            """,
            (limit,),
        )
        return [dict(row) for row in cursor.fetchall()]
    finally:
        connection.close()

def get_recent_alert_history(limit=10):
    connection = get_connection()
    try:
        connection.row_factory = sqlite3.Row
        cursor = connection.cursor()
        cursor.execute(
            """
            SELECT
                history_id,
                alert_id,
                timestamp,
                action,
                old_value,
                new_value
            FROM alert_history
            ORDER BY history_id DESC
            LIMIT ?
            """,
            (limit,),
        )
        return [dict(row) for row in cursor.fetchall()]
    finally:
        connection.close()

def filter_alert_history(alert_id=None, action=None, limit=100, offset=0):
    connection = get_connection()

    try:
        connection.row_factory = sqlite3.Row
        cursor = connection.cursor()

        query = """
            SELECT
                history_id,
                alert_id,
                timestamp,
                action,
                old_value,
                new_value
            FROM alert_history
            WHERE 1=1
        """

        params = []

        if alert_id is not None:
            query += " AND alert_id = ?"
            params.append(alert_id)

        if action:
            query += " AND LOWER(action) = LOWER(?)"
            params.append(action)

        query += " ORDER BY history_id DESC LIMIT ? OFFSET ?"
        params.append(limit)
        params.append(offset)

        cursor.execute(query, params)
        return [dict(row) for row in cursor.fetchall()]

    finally:
        connection.close()

def get_event_by_id(event_id):
    connection = get_connection()
    try:
        connection.row_factory = sqlite3.Row
        cursor = connection.cursor()
        cursor.execute(
            """
            SELECT
                id,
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
            WHERE id = ?
            """,
            (event_id,),
        )
        row = cursor.fetchone()
        return dict(row) if row else None
    finally:
        connection.close()

def get_event_details(event_id):
    event = get_event_by_id(event_id)

    if event is None:
        return None

    return {
        "event": event,
    }

def get_alert_by_id(alert_id):
    connection = get_connection()
    try:
        connection.row_factory = sqlite3.Row
        cursor = connection.cursor()
        cursor.execute(
            """
            SELECT
                alert_id,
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
            FROM alerts
            WHERE alert_id = ?
            """,
            (alert_id,),
        )
        row = cursor.fetchone()
        return dict(row) if row else None
    finally:
        connection.close()

def get_alert_history_by_alert_id(alert_id):
    connection = get_connection()
    try:
        connection.row_factory = sqlite3.Row
        cursor = connection.cursor()
        cursor.execute(
            """
            SELECT
                history_id,
                alert_id,
                timestamp,
                action,
                old_value,
                new_value
            FROM alert_history
            WHERE alert_id = ?
            ORDER BY history_id DESC
            """,
            (alert_id,),
        )
        return [dict(row) for row in cursor.fetchall()]
    finally:
        connection.close()

def get_alert_details(alert_id):
    alert = get_alert_by_id(alert_id)

    if alert is None:
        return None

    return {
        "alert": alert,
        "history": get_alert_history_by_alert_id(alert_id)
    }

def get_event_severity_counts():
    connection = get_connection()
    try:
        cursor = connection.cursor()
        cursor.execute(
            """
            SELECT LOWER(severity), COUNT(*)
            FROM events
            GROUP BY LOWER(severity)
            """
        )
        return dict(cursor.fetchall())
    finally:
        connection.close()

def get_alert_severity_counts():
    connection = get_connection()
    try:
        cursor = connection.cursor()
        cursor.execute(
            """
            SELECT LOWER(severity), COUNT(*)
            FROM alerts
            GROUP BY LOWER(severity)
            """
        )
        return dict(cursor.fetchall())
    finally:
        connection.close()

def get_alert_status_counts():
    connection = get_connection()
    try:
        cursor = connection.cursor()
        cursor.execute(
            """
            SELECT LOWER(status), COUNT(*)
            FROM alerts
            GROUP BY LOWER(status)
            """
        )
        return dict(cursor.fetchall())
    finally:
        connection.close()

def get_alert_type_counts():
    connection = get_connection()
    try:
        cursor = connection.cursor()
        cursor.execute(
            """
            SELECT alert_type, COUNT(*)
            FROM alerts
            GROUP BY alert_type
            ORDER BY COUNT(*) DESC
            """
        )
        return dict(cursor.fetchall())
    finally:
        connection.close()

def get_event_activity_by_day(days=7):
    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute(
            """
            SELECT
                substr(timestamp, 1, 10) AS event_date,
                COUNT (*) AS event_count
            FROM events
            WHERE timestamp IS NOT NULL
            GROUP BY substr(timestamp, 1, 10)
            ORDER BY event_date DESC
            LIMIT ?
            """,
            (days,),
        )

        rows = cursor.fetchall()

        return [
            {
               "date": row[0],
               "count": row[1],
            }
            for row in reversed(rows)
        ]

    finally:
        connection.close()

def get_alert_activity_by_day(days=7):
    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute(
            """
            SELECT
                substr(timestamp, 1, 10) AS alert_date,
                COUNT (*) AS alert_count
            FROM alerts
            WHERE timestamp IS NOT NULL
            GROUP BY substr(timestamp, 1, 10)
            ORDER BY alert_date DESC
            LIMIT ?
            """,
            (days,),
        )

        rows = cursor.fetchall()

        return [
            {
               "date": row[0],
               "count": row[1],
            }
            for row in reversed(rows)
        ]

    finally:
        connection.close()

def get_top_source_ips(limit=5):
    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute(
            """
            SELECT
                source_ip,
                COUNT (*) AS event_count
            FROM events
            WHERE source_ip IS NOT NULL
              AND source_ip != ' '
            GROUP BY source_ip
            ORDER BY event_count DESC
            LIMIT ?
            """,
            (limit,),
        )

        rows = cursor.fetchall()

        return [
            {
               "source_ip": row[0],
               "count": row[1],
            }
            for row in rows
        ]

    finally:
        connection.close()

def get_top_hostnames(limit=5):
    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute(
            """
            SELECT
                hostname,
                COUNT (*) AS event_count
            FROM events
            WHERE hostname IS NOT NULL
              AND hostname != ' '
            GROUP BY hostname
            ORDER BY event_count DESC
            LIMIT ?
            """,
            (limit,),
        )

        rows = cursor.fetchall()

        return [
            {
               "hostname": row[0],
               "count": row[1],
            }
            for row in rows

        ]

    finally:
        connection.close()

def get_top_usernames(limit=5):
    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute(
            """
            SELECT
                username,
                COUNT (*) AS event_count
            FROM events
            WHERE username IS NOT NULL
              AND username != ' '
            GROUP BY username
            ORDER BY event_count DESC
            LIMIT ?
            """,
           (limit,),
        )

        rows = cursor.fetchall()

        return [
            {
               "username": row[0],
               "count": row[1],
            }
            for row in rows
        ]

    finally:
        connection.close()

def get_top_high_severity_hostnames(limit=5):
    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute(
            """
            SELECT
                hostname,
                COUNT (*) AS event_count
            FROM events
            WHERE LOWER(severity) = 'high'
              AND hostname IS NOT NULL
              AND hostname != ' '
            GROUP BY hostname
            ORDER BY event_count DESC
            LIMIT ?
            """,
            (limit,),
        )

        rows = cursor.fetchall()

        return [
            {
               "hostname": row[0],
               "count": row[1],
            }
            for row in rows
        ]

    finally:
        connection.close()

def get_top_high_severity_source_ips(limit=5):
    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute(
            """
            SELECT
                source_ip,
                COUNT (*) AS event_count
            FROM events
            WHERE LOWER(severity) = "high"
              AND source_ip IS NOT NULL
              AND source_ip != 'high'
            GROUP BY source_ip
            ORDER BY event_count DESC
            LIMIT ?
            """,
            (limit,),
        )

        rows = cursor.fetchall()

        return [
            {
               "source_ip": row[0],
               "count": row[1],
            }
            for row in rows

        ]

    finally:
        connection.close()

def get_dashboard_summary():
    return {
        "events": get_event_count(),
        "alerts": get_alert_count(),
        "alert_history": get_alert_history_count(),
        "event_severity": get_event_severity_counts(),
        "alert_severity": get_alert_severity_counts(),
        "alert_status": get_alert_status_counts(),
        "alert_types": get_alert_type_counts(),
    }

def get_dashboard_data(event_limit=10, alert_limit=10):
    return {
        "summary": get_dashboard_summary(),
        "recent_events": get_recent_events(event_limit),
        "recent_alerts": get_recent_alerts(alert_limit),
        "event_activity": get_event_activity_by_day(7),
        "alert_activity": get_alert_activity_by_day(7),
        "top_source_ips": get_top_source_ips(5),
        "top_hostnames": get_top_hostnames(5),
        "top_usernames": get_top_usernames(5),
        "top_event_types": get_top_event_types(5),
        "top_high_severity_hostnames": get_top_high_severity_hostnames(5),
        "top_high_severity_source_ips": get_top_high_severity_source_ips(5),
        "recent_high_severity_events": get_recent_high_severity_events(5),
        "recent_high_severity_alerts": filter_alerts(
           severity="high",
           limit=5,
        ),
    }

def filter_events(
    severity=None,
    hostname=None,
    username=None,
    event_type=None,
    source_ip=None,
    message=None,
    limit=100,
    offset=0,
):

    connection = get_connection()
    try:
        connection.row_factory = sqlite3.Row
        cursor = connection.cursor()

        query = """
            SELECT
                id,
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
            WHERE 1=1
        """

        params = []

        if severity:
            query += " AND LOWER(severity) = LOWER(?)"
            params.append(severity)

        if hostname:
            query += " AND hostname = ?"
            params.append(hostname)

        if username:
            query += " AND username = ?"
            params.append(username)

        if event_type:
            query += " AND event_type = ?"
            params.append(event_type)

        if source_ip:
            query += " AND source_ip =?"
            params.append(source_ip)

        if message:
            query += " AND LOWER(message) LIKE LOWER(?)"
            params.append(f"%{message}%")

        query += " ORDER BY id DESC LIMIT ? OFFSET ?"
        params.append(limit)
        params.append(offset)

        cursor.execute(query, params)
        return [dict(row) for row in cursor.fetchall()]
    finally:
        connection.close()

def get_top_event_types(limit=5):
    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute(
            """
            SELECT
                event_type,
                COUNT (*) AS event_count
            FROM events
            WHERE event_type IS NOT NULL
              AND event_type != ' '
            GROUP BY event_type
            ORDER BY event_count DESC
            LIMIT ?
            """,
            (limit,),
        )

        rows = cursor.fetchall()

        return [
            {
               "event_type": row[0],
               "count": row[1],
            }
            for row in rows
        ]

    finally:
        connection.close()

def get_recent_high_severity_events(limit=5):
    connection = get_connection()

    try:
        connection.row_factory = sqlite3.Row
        cursor = connection.cursor()

        cursor.execute(
            """
            SELECT
                id,
                timestamp,
                hostname,
                username,
                event_type,
                source_ip,
                message,
                severity
            FROM events
            WHERE LOWER(severity) = 'high'
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        )

        return [dict(row) for row in cursor.fetchall()]

    finally:
        connection.close()

def filter_alerts(
    alert_id=None,
    severity=None,
    status=None,
    hostname=None,
    username=None,
    source_ip=None,
    alert_type=None,
    notes=None,
    limit=100,
    offset=0,
):

    connection = get_connection()
    try:
        connection.row_factory = sqlite3.Row
        cursor = connection.cursor()

        query = """
            SELECT
                alert_id,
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
            FROM alerts
            WHERE 1=1
        """

        params = []

        if alert_id:
            query += " AND alert_id = ?"
            params.append(alert_id)

        if severity:
            query += " AND LOWER(severity) = LOWER(?)"
            params.append(severity)

        if status:
            query += " AND LOWER(status) = LOWER(?)"
            params.append(status)

        if hostname:
            query += " AND hostname = ?"
            params.append(hostname)

        if username:
            query += " AND username = ?"
            params.append(username)

        if source_ip:
            query += " AND source_ip = ?"
            params.append(source_ip)

        if alert_type:
            query += " AND alert_type = ?"
            params.append(alert_type)

        if notes:
            query += " AND LOWER(notes) LIKE LOWER(?)"
            params.append(f"%{notes}%")

        query += " ORDER BY alert_id DESC LIMIT ? OFFSET ?"
        params.append(limit)
        params.append(offset)

        cursor.execute(query, params)
        return [dict(row) for row in cursor.fetchall()]
    finally:
        connection.close()

def update_alert_status(alert_id, new_status):
    valid_statuses = {"open", "acknowledged", "closed"}

    if new_status not in valid_statuses:
        return False

    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute(
            """
            SELECT status
            FROM alerts
            WHERE alert_id = ?
            """,
            (alert_id,),
        )

        alert = cursor.fetchone()

        if alert is None:
            return False

        old_status = alert[0]

        if old_status == new_status:
            return False

        cursor.execute(
            """
            UPDATE alerts
            SET status = ?
            WHERE alert_id = ?
            """,
            (new_status, alert_id),
        )

        cursor.execute(
            """
            INSERT INTO alert_history
                (alert_id, action, old_value, new_value)
            VALUES (?, ?, ?, ?)
            """,
            (
                alert_id,
                "status_changed",
                old_status,
                new_status,
            ),
        )

        connection.commit()
        return True

    finally:
        connection.close()

def update_alert_notes(alert_id, new_note):
    if new_note is None or not str(new_note).strip():
        return False

    new_note = str(new_note).strip()

    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute(
            """
            SELECT notes
            FROM alerts
            WHERE alert_id = ?
            """,
            (alert_id,),
        )

        alert = cursor.fetchone()

        if alert is None:
            return False

        old_note = alert[0]

        if old_note == new_note:
            return False

        cursor.execute(
            """
            UPDATE alerts
            SET notes = ?
            WHERE alert_id = ?
            """,
            (new_note, alert_id),
        )

        cursor.execute(
            """
            INSERT INTO alert_history
                (alert_id, action, old_value, new_value)
            VALUES (?, ?, ?, ?)
            """,
            (
               alert_id,
               "notes_changed",
               old_note,
               new_note,
            ),
        )

        connection.commit()
        return True

    finally:
        connection.close()

def clear_alert_notes(alert_id):
    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute(
            """
            SELECT notes
            FROM alerts
            WHERE alert_id = ?
            """,
            (alert_id,),
        )

        alert = cursor.fetchone()

        if alert is None:
            return False

        old_note = alert[0]

        if old_note is None or not str(old_note).strip():
            return False

        cursor.execute(
            """
            UPDATE alerts
            SET notes = NULL
            WHERE alert_id = ?
            """,
           (alert_id,),
        )

        cursor.execute(
            """
            INSERT INTO alert_history
                (alert_id, action, old_value, new_value)
            VALUES (?, ?, ?, ?)
            """,
            (
               alert_id,
               "notes_changed",
               old_note,
               None,
            ),
        )

        connection.commit()
        return True

    finally:
        connection.close()

def initialize_database():
    connection = get_connection()
    cursor = connection.cursor ()

    cursor.execute("""
	CREATE TABLE IF NOT EXISTS events (
	    id INTERGER PRIMARY KEY,
	    timestamp TEXT NOT NULL,
	    hostname TEXT,
	    username TEXT,
	    event_id TEXT,
	    event_type TEXT,
	    source_ip TEXT,
	    destination_ip TEXT,
	    destination_port INTEGER,
	    message TEXT,
	    severity TEXT,
            platform TEXT,
            provider TEXT,
            source_event_id TEXT
	)
    """)

    # Add cross-platform fields to existing event database
    cursor.execute("PRAGMA table_info(events)")
    event_columns = [row[1] for row in cursor.fetchall()]

    if "platform" not in event_columns:
        cursor.execute("ALTER TABLE events ADD COLUMN platform TEXT")

    if "provider" not in event_columns:
        cursor.execute("ALTER TABLE events ADD COLUMN provider TEXT")

    if "source_event_id" not in event_columns:
        cursor.execute("ALTER TABLE events ADD COLUMN source_event_id TEXT")

    cursor.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS idx_events_source_event_id
        ON events(source_event_id)
        WHERE source_event_id IS NOT NULL
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            alert_id INTEGER PRIMARY KEY,
            timestamp TEXT,
            hostname TEXT,
            source_ip TEXT,
            username TEXT,
            severity TEXT,
            failed_attempts INTEGER,
            alert_type TEXT,
            status TEXT DEFAULT 'open',
            notes TEXT,
            rule_id TEXT,
            rule_name TEXT,
            mitre_tactic TEXT,
            mitre_technique TEXT
        )
    """)

    cursor.execute("PRAGMA table_info(alerts)")
    alert_columns = [row[1] for row in cursor.fetchall()]

    if "rule_id" not in alert_columns:
        cursor.execute("ALTER TABLE alerts ADD COLUMN rule_id TEXT")

    if "rule_name" not in alert_columns:
        cursor.execute("ALTER TABLE alerts ADD COLUMN rule_name TEXT")

    if "mitre_tactic" not in alert_columns:
        cursor.execute("ALTER TABLE alerts ADD COLUMN mitre_tactic TEXT")

    if "mitre_technique" not in alert_columns:
        cursor.execute("ALTER TABLE alerts ADD COLUMN mitre_technique TEXT")

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS alert_history (
            history_id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_id INTEGER NOT NULL,
            timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
            action TEXT NOT NULL,
            old_value TEXT,
            new_value TEXT,
            FOREIGN KEY (alert_id) REFERENCES alerts(alert_id)
        )
    """)

    connection.commit()
    connection.close()


if __name__ == "__main__":
    initialize_database()
    print(f"Database initialized: {DATABASE_PATH}")
