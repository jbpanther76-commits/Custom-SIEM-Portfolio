"""Regression tests for collector/tls_event_collector.py.

Run from the SIEM repository root with: python3 -m pytest -q tests/test_tls_collector.py

Safety: never uses the production SIEM database, port 9999, or TLS port 10003.
TLS tests use temporary certificates and a random local loopback port.
"""

import json
import shutil
import socket
import sqlite3
import ssl
import subprocess
import threading
from pathlib import Path

import pytest

from collector import tls_event_collector as tls


FINGERPRINT = "a" * 64


class FakeConnection:
    """Small in-memory socket replacement for event/ACK tests."""

    def __init__(self, data):
        self.remaining = data
        self.sent = []

    def recv(self, size):
        piece, self.remaining = self.remaining[:size], self.remaining[size:]
        return piece

    def sendall(self, data):
        self.sent.append(data)

    def getpeername(self):
        return ("127.0.0.1", 51000)


def make_event(fingerprint=FINGERPRINT):
    return {
        "hostname": "TLS-PYTEST-ONLY",
        "username": "pytest",
        "event_id": 99002,
        "event_type": "TLS_PYTEST",
        "destination_ip": "127.0.0.1",
        "destination_port": 10003,
        "message": "Isolated TLS regression test",
        "severity": "low",
        "platform": "linux",
        "provider": "pytest",
        "source_event_id": fingerprint,
    }


def event_bytes(event):
    return (json.dumps(event, separators=(",", ":")) + "\n").encode("utf-8")


def test_reads_newline_terminated_event_in_small_pieces():
    connection = FakeConnection(event_bytes(make_event()))
    assert json.loads(tls.read_event_line(connection))["hostname"] == "TLS-PYTEST-ONLY"


def test_rejects_event_without_newline():
    connection = FakeConnection(event_bytes(make_event()).rstrip(b"\n"))
    with pytest.raises(ValueError, match="newline"):
        tls.read_event_line(connection)


def test_rejects_oversized_event(monkeypatch):
    monkeypatch.setattr(tls, "MAX_EVENT_SIZE", 12)
    connection = FakeConnection(b"x" * 20 + b"\n")
    with pytest.raises(ValueError, match="maximum size"):
        tls.read_event_line(connection)


def test_rejects_two_events_on_one_connection():
    connection = FakeConnection(event_bytes(make_event()) + b"more-data\n")
    with pytest.raises(ValueError, match="Only one event"):
        tls.read_event_line(connection)


def test_rejects_invalid_utf8():
    connection = FakeConnection(b"\xff\n")
    with pytest.raises(UnicodeDecodeError):
        tls.read_event_line(connection)


@pytest.mark.parametrize("status", ["stored", "duplicate"])
def test_ack_matches_fingerprint_only_after_success(monkeypatch, status):
    captured = []

    def fake_save(raw, source_ip):
        captured.append((json.loads(raw), source_ip))
        return status

    monkeypatch.setattr(tls.existing_collector, "save_event", fake_save)
    connection = FakeConnection(event_bytes(make_event()))
    tls.handle_connection(connection)

    assert captured[0][0]["source_event_id"] == FINGERPRINT
    assert captured[0][1] == "127.0.0.1"
    assert len(connection.sent) == 1
    assert connection.sent[0].endswith(b"\n")
    assert json.loads(connection.sent[0]) == {
        "status": status,
        "source_event_id": FINGERPRINT,
    }


@pytest.mark.parametrize("fingerprint", ["", "short", "z" * 64, None])
def test_invalid_fingerprint_never_reaches_database(monkeypatch, fingerprint):
    def forbidden_save(*args, **kwargs):
        pytest.fail("Invalid event reached save_event")

    monkeypatch.setattr(tls.existing_collector, "save_event", forbidden_save)
    connection = FakeConnection(event_bytes(make_event(fingerprint)))
    with pytest.raises(ValueError, match="source_event_id"):
        tls.handle_connection(connection)
    assert connection.sent == []


def test_malformed_json_never_reaches_database(monkeypatch):
    def forbidden_save(*args, **kwargs):
        pytest.fail("Malformed JSON reached save_event")

    monkeypatch.setattr(tls.existing_collector, "save_event", forbidden_save)
    connection = FakeConnection(b"{invalid-json}\n")
    with pytest.raises(json.JSONDecodeError):
        tls.handle_connection(connection)
    assert connection.sent == []


def test_storage_failure_must_not_be_acknowledged(monkeypatch):
    def failed_save(*args, **kwargs):
        raise sqlite3.OperationalError("simulated write failure")

    monkeypatch.setattr(tls.existing_collector, "save_event", failed_save)
    connection = FakeConnection(event_bytes(make_event()))
    with pytest.raises(sqlite3.OperationalError):
        tls.handle_connection(connection)
    assert connection.sent == []


def test_unexpected_storage_status_must_not_be_acknowledged(monkeypatch):
    monkeypatch.setattr(tls.existing_collector, "save_event", lambda *args: "unknown")
    connection = FakeConnection(event_bytes(make_event()))
    with pytest.raises(RuntimeError, match="Unexpected save_event status"):
        tls.handle_connection(connection)
    assert connection.sent == []


def test_real_sqlite_insert_then_duplicate_uses_temporary_database(tmp_path, monkeypatch):
    """Exercise the real save_event SQL, but never the production database."""
    database = tmp_path / "tls_test_only.db"
    with sqlite3.connect(database) as db:
        db.executescript("""
            CREATE TABLE events (
                id INTEGER PRIMARY KEY,
                timestamp TEXT,
                hostname TEXT,
                username TEXT,
                event_id INTEGER,
                event_type TEXT,
                source_ip TEXT,
                destination_ip TEXT,
                destination_port INTEGER,
                message TEXT,
                severity TEXT,
                platform TEXT,
                provider TEXT,
                source_event_id TEXT
            );
            CREATE UNIQUE INDEX unique_source_event_id_for_tls_test
              ON events(source_event_id)
              WHERE source_event_id IS NOT NULL;
        """)
    monkeypatch.setattr(tls.existing_collector, "DB_PATH", database)
    # Event-parser behavior is already covered by your existing test_parser.py.
    monkeypatch.setattr(tls.existing_collector, "parse_event", json.loads)

    first = FakeConnection(event_bytes(make_event()))
    second = FakeConnection(event_bytes(make_event()))
    tls.handle_connection(first)
    tls.handle_connection(second)

    assert json.loads(first.sent[0])["status"] == "stored"
    assert json.loads(second.sent[0])["status"] == "duplicate"
    with sqlite3.connect(database) as db:
        assert db.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 1


@pytest.fixture
def temporary_certificate(tmp_path):
    """Create a separate, short-lived test certificate outside the repository."""
    if shutil.which("openssl") is None:
        pytest.skip("OpenSSL executable not installed")
    config = tmp_path / "cert.cnf"
    config.write_text(
        "[req]\n"
        "prompt = no\n"
        "distinguished_name = dn\n"
        "x509_extensions = server_ext\n"
        "[dn]\n"
        "CN = localhost\n"
        "[server_ext]\n"
        "subjectAltName = DNS:localhost,IP:127.0.0.1\n"
        "basicConstraints = critical,CA:FALSE\n"
        "extendedKeyUsage = serverAuth\n",
        encoding="utf-8",
    )
    cert = tmp_path / "server.crt"
    key = tmp_path / "server.key"
    try:
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-days", "1", "-keyout", str(key), "-out", str(cert),
             "-config", str(config), "-batch"],
            check=True, capture_output=True, timeout=30,
        )
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        pytest.fail(f"Could not generate isolated TLS test certificate: {error}")
    return cert, key


def run_local_tls_round_trip(cert, key, payload, server_hostname="localhost", trust_cert=True, tls_version=ssl.TLSVersion.TLSv1_3):
    """One TLS 1.3 connection on an OS-assigned loopback port; no live SIEM ports."""
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.minimum_version = tls_version
    server_context.maximum_version = tls_version
    server_context.load_cert_chain(str(cert), str(key))

    results = {"server_errors": []}
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(5)
        port = listener.getsockname()[1]

        def server():
            try:
                client, _ = listener.accept()
                with client:
                    client.settimeout(5)
                    with server_context.wrap_socket(client, server_side=True) as secure:
                        tls.handle_connection(secure)
            except (OSError, ssl.SSLError, ValueError) as error:
                results["server_errors"].append(error)

        thread = threading.Thread(target=server, daemon=True)
        thread.start()

        context = ssl.create_default_context(cafile=str(cert) if trust_cert else None)
        context.minimum_version = tls_version
        context.maximum_version = tls_version
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
                with context.wrap_socket(raw, server_hostname=server_hostname) as secure:
                    results["tls_version"] = secure.version()
                    secure.settimeout(5)
                    secure.sendall(payload)
                    with secure.makefile("rb") as reader:
                        results["ack"] = reader.readline(4096)
        finally:
            thread.join(timeout=6)
            assert not thread.is_alive(), "Local TLS test server did not finish"
    return results


def test_tls13_trusted_certificate_hostname_and_ack(monkeypatch, temporary_certificate):
    monkeypatch.setattr(tls.existing_collector, "save_event", lambda *_: "stored")
    result = run_local_tls_round_trip(
        *temporary_certificate, event_bytes(make_event()))
    assert result["tls_version"] == "TLSv1.3"
    assert json.loads(result["ack"]) == {
        "status": "stored", "source_event_id": FINGERPRINT}
    assert result["server_errors"] == []


@pytest.mark.parametrize("hostname,trust_cert", [
    ("not-localhost", True),  # correct CA but wrong server identity
    ("localhost", False),     # untrusted self-signed certificate
])
def test_tls_rejects_wrong_hostname_or_untrusted_certificate(
        monkeypatch, temporary_certificate, hostname, trust_cert):
    def forbidden_save(*args, **kwargs):
        pytest.fail("Untrusted TLS connection reached the event database")

    monkeypatch.setattr(tls.existing_collector, "save_event", forbidden_save)
    with pytest.raises(ssl.SSLCertVerificationError):
        run_local_tls_round_trip(
            *temporary_certificate, event_bytes(make_event()),
            server_hostname=hostname, trust_cert=trust_cert)


def test_tls12_trusted_certificate_hostname_and_ack(
    monkeypatch, temporary_certificate
):
    monkeypatch.setattr(
        tls.existing_collector,
        "save_event",
        lambda *args, **kwargs: "stored"
    )

    result = run_local_tls_round_trip(
        *temporary_certificate,
        event_bytes(make_event()),
        tls_version=ssl.TLSVersion.TLSv1_2
    )

    assert result["tls_version"] == "TLSv1.2"
    assert json.loads(result["ack"]) == {
        "status": "stored",
        "source_event_id": FINGERPRINT
    }
    assert result["server_errors"] == []
