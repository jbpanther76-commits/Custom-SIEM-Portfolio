from pathlib import Path
from functools import wraps
from werkzeug.security import check_password_hash
import sys
import os
import secrets
import time

PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from flask import Flask, render_template, request, redirect, url_for, session

from database.database import (
    get_dashboard_data,
    filter_events,
    filter_alerts,
    get_recent_alert_history,
    get_alert_history_by_alert_id,
    filter_alert_history,
    get_alert_by_id,
    get_event_by_id,
    update_alert_status,
    update_alert_notes,
    clear_alert_notes,
)

app = Flask(__name__)
def load_siem_secret_key():
    key = os.environ.get("SIEM_SECRET_KEY", "")

    if len(key) < 32 or key == "dev-only-change-me":
        raise RuntimeError(
            "SIEM_SECRET_KEY must be configured with a "
            "strong secret of at least 32 characters."
        )

    return key


app.secret_key = load_siem_secret_key()

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = True

login_attempts = {}
MAX_LOGIN_ATTEMPTS = 5
LOGIN_LOCKOUT_SECONDS = 300

def login_required(view_function):
    @wraps(view_function)
    def wrapped_view(*args, **kwargs):
        if not session.get("authenticated"):
            return redirect(url_for("login"))
        return view_function(*args, **kwargs)

    return wrapped_view

@app.route("/login", methods=["GET", "POST"])
def login():
    error = None

    csrf_token = session.get("csrf_token")

    if not csrf_token:
        csrf_token = secrets.token_hex(32)
        session["csrf_token"] = csrf_token

    if request.method == "POST":
        client_ip = request.remote_addr or "unknown"
        now = time.time()

        attempt_data = login_attempts.get(client_ip)

        if attempt_data and attempt_data["locked_until"] and attempt_data["locked_until"] <= now:
            login_attempts.pop(client_ip, None)
            attempt_data = None

        if attempt_data and attempt_data["locked_until"] > now:
            remaining_seconds = int(attempt_data["locked_until"] - now)
            return f"Too many failed login attempts. Try again in {remaining_seconds} seconds.", 429

        submitted_token = request.form.get("csrf_token", "")

        if not secrets.compare_digest(submitted_token, csrf_token):
            return "Invalid CSRF token", 403

        username = request.form.get("username", "")
        password = request.form.get("password", "")

        expected_username = os.environ.get("SIEM_USERNAME", "")
        expected_password_hash = os.environ.get("SIEM_PASSWORD_HASH", "")

        if (
            expected_username.strip() and username == expected_username
            and expected_password_hash
            and check_password_hash(expected_password_hash, password)
        ):
            login_attempts.pop(client_ip, None)
            session["authenticated"] = True
            return redirect(url_for("index"))

        attempt_data = login_attempts.get(
            client_ip,
            {"count": 0, "locked_until": 0},
        )

        attempt_data["count"] += 1

        if attempt_data["count"] >= MAX_LOGIN_ATTEMPTS:
            attempt_data["locked_until"] = now + LOGIN_LOCKOUT_SECONDS
            attempt_data["count"] = 0

        login_attempts[client_ip] = attempt_data

        error = "Invalid username or password."

    return render_template(
        "login.html",
        error=error,
        csrf_token=csrf_token,
    )

@app.route("/logout")
def lougout():
    session.clear()
    return redirect(url_for("login"))

@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response

@app.route("/")
@login_required
def index():
    data = get_dashboard_data(event_limit=5, alert_limit=5)
    return render_template("index.html", data=data)

@app.route("/events")
@login_required
def events():
    severity = request.args.get("severity") or None
    hostname = request.args.get("hostname") or None
    username = request.args.get("username") or None
    event_type = request.args.get("event_type") or None
    source_ip = request.args.get("source_ip") or None
    message = request.args.get("message") or None
    page = request.args.get("page", 1, type=int)

    if page < 1:
        page = 1

    per_page = 25
    offset = (page - 1) * per_page

    rows = filter_events(
        severity=severity,
        hostname=hostname,
        username=username,
        event_type=event_type,
        source_ip=source_ip,
        message=message,
        limit=per_page + 1,
        offset=offset,
    )

    has_next = len(rows) > per_page
    rows = rows[:per_page]

    return render_template(
        "events.html",
        events=rows,
        page=page,
        per_page=per_page,
        has_next=has_next,
        severity=severity or "",
        hostname=hostname or "",
        username=username or "",
        event_type=event_type or "",
        source_ip=source_ip or "",
        message=message or "",
    )

@app.route("/alerts")
@login_required
def alerts():
    alert_id = request.args.get("alert_id") or None
    severity = request.args.get("severity") or None
    status = request.args.get("status") or None
    hostname = request.args.get("hostname") or None
    username = request.args.get("username") or None
    source_ip = request.args.get("source_ip") or None
    alert_type = request.args.get("alert_type") or None
    notes = request.args.get("notes") or None
    page = request.args.get("page", 1, type=int)

    if page < 1:
        page = 1

    per_page = 25
    offset = (page - 1) * per_page

    rows = filter_alerts(
        alert_id=alert_id,
        severity=severity,
        status=status,
        hostname=hostname,
        username=username,
        source_ip=source_ip,
        alert_type=alert_type,
        notes=notes,
        limit=per_page + 1,
        offset=offset
    )

    has_next = len(rows) > per_page
    rows = rows[:per_page]

    return render_template(
        "alerts.html",
        alerts=rows,
        page=page,
        per_page=per_page,
        has_next=has_next,
        alert_id=alert_id or "",
        severity=severity or "",
        status=status or "",
        hostname=hostname or "",
        username=username or "",
        source_ip=source_ip or "",
        alert_type=alert_type or "",
        notes=notes or "",
    )
@app.route("/alerts/<int:alert_id>", methods=["GET", "POST"])
@login_required
def alert_details(alert_id):
    alert = get_alert_by_id(alert_id)

    if alert is None:
        return f"Alert {alert_id} not found", 404

    csrf_token = session.get("csrf_token")

    if not csrf_token:
        csrf_token = secrets.token_hex(32)
        session["csrf_token"] = csrf_token

    if request.method == "POST":
        submitted_token = request.form.get("csrf_token", "")

        if not secrets.compare_digest(submitted_token, csrf_token):
            return "Invalid CSRF token", 403

        action = request.form.get("action", "").strip().lower()
        message = "No changes were made."

        if action == "status":
            new_status = request.form.get("status", "").strip().lower()

            if new_status:
                updated = update_alert_status(alert_id, new_status)

                if updated:
                    message = "Alert status updated successfully."

        elif action == "notes":
            new_notes = request.form.get("notes", "").strip()

            if new_notes:
                updated = update_alert_notes(alert_id, new_notes)

                if updated:
                    message = "Alert notes updated successfully."

        elif action == "clear_notes":
            updated = clear_alert_notes(alert_id)

            if updated:
                message = "Alert notes cleared successfully."

        return redirect(
            url_for(
                "alert_details",
                alert_id=alert_id,
                message=message,
            )
        )

    history = get_alert_history_by_alert_id(alert_id)

    return render_template(
        "alert_details.html",
        alert=alert,
        history=history,
        csrf_token=csrf_token
    )

@app.route("/history")
@login_required
def history():
    alert_id = request.args.get("alert_id", "").strip()
    action = request.args.get("action", "").strip()
    page = request.args.get("page", 1, type=int)

    if page < 1:
        page = 1

    per_page = 25
    offset = (page - 1) * per_page

    if alert_id:
        try:
            alert_id_int = int(alert_id)
        except ValueError:
            rows =[]
        else:
            rows = filter_alert_history(
                alert_id=alert_id_int,
                action=action or None,
                limit=per_page + 1,
                offset=offset,
            )

    else:
        rows = filter_alert_history(
            action=action or None,
            limit=per_page + 1,
            offset=offset,
        )

    has_next = len(rows) > per_page
    rows = rows[:per_page]

    return render_template(
        "history.html",
        history=rows,
        page=page,
        per_page=per_page,
        has_next=has_next,
        alert_id=alert_id,
        action=action,
    )

@app.route("/events/<int:event_id>")
@login_required
def events_details(event_id):
    event = get_event_by_id(event_id)

    if event is None:
        return f"Event {event_id} not found", 404

    return render_template(
        "events_details.html",
        event=event,
    )

if __name__ == "__main__":
    app.run(
        debug=False,
        ssl_context=(
            os.path.expanduser("~/.config/my-siem/tls/siem.crt"),
            os.path.expanduser("~/.config/my-siem/tls/siem.key"),
        ),
    )
