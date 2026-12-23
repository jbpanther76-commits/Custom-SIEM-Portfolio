from web.app import app

def test_login_page_loads():
    client = app.test_client()

    response = client.get("/login")

    assert response.status_code == 200
    assert b"login" in response.data.lower()

def test_dashboard_requires_login():
    client = app.test_client()

    response = client.get("/")

    assert response.status_code == 302
    assert "/login" in response.headers["Location"]

def test_logout_redirects_to_login():
    client = app.test_client()

    with client.session_transaction() as session:
        session["authenticate"] = True

    response = client.get("/logout")

    assert response.status_code == 302
    assert "/login" in response.headers["Location"]

def test_authenticated_dashboard_loads():
    client = app.test_client()

    with client.session_transaction() as session:
        session["authenticated"] = True

    response = client.get("/")

    assert response.status_code == 200

def test_authenticated_events_page_loads():
    client = app.test_client()

    with client.session_transaction() as session:
        session["authenticated"] = True

    response = client.get("/events")

    assert response.status_code == 200

def test_authenticate_alerts_page_loads():
    client = app.test_client()

    with client.session_transaction() as session:
        session["authenticated"] = True

    response = client.get("/alerts")

    assert response.status_code == 200

def test_authenticated_history_page_loads():
    client = app.test_client()

    with client.session_transaction() as session:
        session["authenticated"] = True

    response = client.get("/history")

    assert response.status_code == 200

def test_invalid_event_id_returns_404():
    client = app.test_client()

    with client.session_transaction() as session:
        session["authenticated"] = True

    response = client.get("/events/999999")

    assert response.status_code == 404

def test_invalid_alert_id_returns_404():
    client = app.test_client()

    with client.session_transaction() as session:
        session["authenticated"] = True

    response = client.get("/alerts/999999")

    assert response.status_code == 404

def test_alerts_page_display_mitre_metadata(monkeypatch):
    import importlib

    web_module = importlib.import_module("web.app")

    test_alert = {
        "alert_id": 999,
        "timestamp": "2026-10-19T12:00:00",
        "hostname": "PYTEST-SCAN",
        "source_ip": "127.0.0.1",
        "username": "scanner",
        "severity": "high",
        "failed_attempts": 0,
        "alert_type": "Possible Port Scan",
        "status": "open",
        "notes": "MITRE metadata test",
        "rule_id": "PORT_SCAN_001",
        "rule_name": "Possible Port Scan",
        "mitre_tactic": "Discovery",
        "mitre_technique": "T1046 - Network Service Scanning",
    }

    monkeypatch.setattr(
        web_module,
        "filter_alerts",
        lambda **kwargs: [test_alert],
    )

    client = app.test_client()

    with client.session_transaction() as session:
        session["authenticated"] = True

    response = client.get("/alerts")

    assert response.status_code == 200

    page = response.get_data(as_text=True)

    assert "Rule ID" in page
    assert "Rule Name" in page
    assert "MITRE Tactic" in page
    assert "MITRE Technique" in page

    assert "PORT_SCAN_001" in page
    assert "Possible Port Scan" in page
    assert "Discovery" in page
    assert "T1046 - Network Service Scanning" in page


def test_alert_details_displays_mitre_metadata(monkeypatch):
    import importlib

    web_module = importlib.import_module("web.app")

    test_alert = {
        "alert_id": 999,
        "timestamp": "2026-10-19T12:00:00",
        "hostname": "PYTEST-SCAN",
        "source_ip": "127.0.0.1",
        "username": "scanner",
        "severity": "high",
        "failed_attempts": 0,
        "alert_type": "Possible Port Scan",
        "status": "open",
        "notes": "MITRE metadata test",
        "rule_id": "PORT_SCAN_001",
        "rule_name": "Possible Port Scan",
        "mitre_tactic": "Discovery",
        "mitre_technique": "T1046 - Network Service Scanning",
    }

    monkeypatch.setattr(
        web_module,
        "get_alert_by_id",
        lambda alert_id: test_alert,
    )

    monkeypatch.setattr(
        web_module,
        "get_alert_history_by_alert_id",
        lambda alert_id: [],
    )

    client = app.test_client()

    with client.session_transaction() as session:
        session["authenticated"] = True

    response = client.get("/alerts/999")

    assert response.status_code == 200

    page = response.get_data(as_text=True)

    assert "PORT_SCAN_001" in page
    assert "Possible Port Scan" in page
    assert "Discovery" in page
    assert "T1046 - Network Service Scanning" in page

