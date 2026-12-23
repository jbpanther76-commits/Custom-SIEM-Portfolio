"""Local-only TLS 1.3 SIEM ingestion test (no plaintext bridge).

Place this file at ~/my-siem/collector/tls_event_collector.py.
It reuses your existing event_collector.save_event() transaction and parser.

IMPORTANT: This is a development test listener. It uses a 30-day localhost
certificate and does not authenticate individual agents. Do not expose its
port to another network or use this as the production TLS service.
"""

import json
import hashlib
import os
import re
import socket
import ssl
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from collector import event_collector as existing_collector
from config.settings import (
    CLIENT_TIMEOUT_SECONDS,
    COLLECTOR_BACKLOG,
    MAX_EVENT_SIZE,
)

LISTEN_HOST = os.environ.get(
    "SIEM_TLS_LISTEN_HOST", "127.0.0.1"
).strip()

# Localhost is the secure default.
# LAN access requires explicit authorization.
if LISTEN_HOST != "127.0.0.1":
    import ipaddress

    if os.environ.get("SIEM_TLS_ALLOW_LAN") != "yes":
        raise SystemExit("LAN listener not authorized")

    try:
        address = ipaddress.IPv4Address(LISTEN_HOST)
    except ValueError:
        raise SystemExit("Invalid listener IPv4 address")

    if (
        not address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_unspecified
    ):
        raise SystemExit("Listener must use a private LAN IPv4 address")

LISTEN_PORT = 10003
TLS_DIRECTORY = Path.home() / "siem-tls-lab"
CERT_FILE = Path(os.environ.get("SIEM_TLS_CERT_FILE") or (TLS_DIRECTORY / "signed-server" / "server.crt")).expanduser()
KEY_FILE = Path(os.environ.get("SIEM_TLS_KEY_FILE") or (TLS_DIRECTORY / "signed-server" / "server.key")).expanduser()
FINGERPRINT_PATTERN = re.compile(r"^[a-fA-F0-9]{64}$")


def read_event_line(connection):
    """Read one newline-terminated UTF-8 event with an enforced byte limit."""
    buffer = bytearray()
    while b"\n" not in buffer:
        available = MAX_EVENT_SIZE + 2 - len(buffer)
        if available <= 0:
            raise ValueError("Event exceeds the configured maximum size")
        part = connection.recv(min(4096, available))
        if not part:
            raise ValueError("Connection closed before event newline")
        buffer.extend(part)

    line, _, extra = buffer.partition(b"\n")
    if len(line) > MAX_EVENT_SIZE:
        raise ValueError("Event exceeds the configured maximum size")
    if extra.strip():
        raise ValueError("Only one event per connection is supported")
    return line.decode("utf-8", errors="strict").strip()


def handle_connection(connection):
    raw = read_event_line(connection)
    event = json.loads(raw)
    if not isinstance(event, dict):
        raise ValueError("Event must be a JSON object")

    fingerprint = event.get("source_event_id")
    if not isinstance(fingerprint, str) or not FINGERPRINT_PATTERN.fullmatch(fingerprint):
        raise ValueError("Event needs a valid 64-character source_event_id")

    # The existing code owns parsing, SQLite commit, and duplicate detection.
    # Never acknowledge an event until save_event() returns successfully.
    status = existing_collector.save_event(raw, connection.getpeername()[0])
    if status not in ("stored", "duplicate"):
        raise RuntimeError("Unexpected save_event status")

    response = json.dumps({
        "status": status,
        "source_event_id": fingerprint,
    }, separators=(",", ":")) + "\n"
    connection.sendall(response.encode("utf-8"))
    print(f"TLS event acknowledged: {status} | {fingerprint[:12]}...", flush=True)


def main():
    if not CERT_FILE.is_file() or not KEY_FILE.is_file():
        raise SystemExit("TLS certificate/key not found in ~/siem-tls-lab")

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(certfile=str(CERT_FILE), keyfile=str(KEY_FILE))
    context.load_verify_locations(cafile=str(TLS_DIRECTORY / "ca" / "root-ca.crt"))
    context.verify_mode = ssl.CERT_REQUIRED

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((LISTEN_HOST, LISTEN_PORT))
        listener.listen(COLLECTOR_BACKLOG)
        print(f"Local TLS SIEM collector listening on {LISTEN_HOST}:{LISTEN_PORT}", flush=True)
        print("Waiting for encrypted events (Ctrl+C to stop)...", flush=True)

        try:
            while True:
                client, address = listener.accept()
                with client:
                    client.settimeout(CLIENT_TIMEOUT_SECONDS)
                    try:
                        with context.wrap_socket(client, server_side=True) as tls_client:
                            peer_der = tls_client.getpeercert(binary_form=True)
                            if not peer_der:
                                raise ValueError('Client certificate missing')
                            allowlist = Path.home() / 'siem-tls-lab/auth/allowed-client-sha256.txt'
                            allowed = [line.strip().lower() for line in allowlist.read_text(encoding='ascii').splitlines() if line.strip()]
                            if not allowed or any(not re.fullmatch(r'[0-9a-f]{64}', x) for x in allowed):
                                raise ValueError('Invalid or empty client authorization list')
                            if hashlib.sha256(peer_der).hexdigest() not in allowed:
                                raise ValueError('Unauthorized client certificate')
                            handle_connection(tls_client)
                    except (OSError, ssl.SSLError, UnicodeError, ValueError,
                            json.JSONDecodeError, KeyError, TypeError, RuntimeError) as exc:
                        print(f"Rejected TLS connection from {address[0]}: {exc}", flush=True)
        except KeyboardInterrupt:
            print("\nLocal TLS SIEM collector stopped.", flush=True)


if __name__ == "__main__":
    main()
