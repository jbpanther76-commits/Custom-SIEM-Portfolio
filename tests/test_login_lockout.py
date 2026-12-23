import time

from werkzeug.security import generate_password_hash

from web.app import app, login_attempts


def test_failed_login_lockout_and_expiration(monkeypatch):
    test_ip = "198.51.100.199"

    monkeypatch.setenv("SIEM_USERNAME", "lockout-test-user")
    monkeypatch.setenv(
        "SIEM_PASSWORD_HASH",
        generate_password_hash("test-password-not-for-production"),
    )
    monkeypatch.setitem(app.config, "TESTING", True)

    login_attempts.pop(test_ip, None)

    try:
        with app.test_client() as client:
            response = client.get("/login")
            assert response.status_code == 200

            with client.session_transaction() as session:
                token = session["csrf_token"]

            def bad_login():
                return client.post(
                    "/login",
                    data={
                        "username": "lockout-test-user",
                        "password": "incorrect-password",
                        "csrf_token": token,
                    },
                    environ_overrides={
                        "REMOTE_ADDR": test_ip
                    },
                )

            # Five incorrect attempts must not crash.
            for _ in range(5):
                response = bad_login()
                assert response.status_code == 200

            # The next attempt should be blocked.
            response = bad_login()
            assert response.status_code == 429

            # Simulate expiration of the lockout.
            login_attempts[test_ip]["locked_until"] = (
                time.time() - 1
            )

            # A new attempt should be processed normally.
            response = bad_login()
            assert response.status_code == 200

    finally:
        login_attempts.pop(test_ip, None)
