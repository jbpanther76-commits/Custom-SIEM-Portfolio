# Event Collector

import json
import socket
import sqlite3
import sys
import logging
from datetime import datetime
from pathlib import Path
from contextlib import closing
from logging.handlers import RotatingFileHandler

PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config.settings import (
    DATABASE_PATH,
    COLLECTOR_HOST,
    COLLECTOR_PORT,
    MAX_EVENT_SIZE,
    CLIENT_TIMEOUT_SECONDS,
    COLLECTOR_BACKLOG,
    COLLECTOR_LOG_PATH,
    COLLECTOR_LOG_MAX_BYTES,
    COLLECTOR_LOG_BACKUP_COUNT,
)
from collector.event_parser import parse_event

DB_PATH = DATABASE_PATH

collector_logger = logging.getLogger("collector")
collector_logger.setLevel(logging.INFO)
collector_logger.propagate = False

collector_log_handler = RotatingFileHandler(
    COLLECTOR_LOG_PATH,
    maxBytes=COLLECTOR_LOG_MAX_BYTES,
    backupCount=COLLECTOR_LOG_BACKUP_COUNT
)

if not collector_logger.handlers:
    collector_logger.addHandler(collector_log_handler)

def log_collector(message):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    collector_logger.info(f"{timestamp} | {message}")

def close_collector_resources(server):
    if server is not None:
        server.close()

    if collector_log_handler in collector_logger.handlers:
        collector_logger.removeHandler(collector_log_handler)

    collector_log_handler.close()


def save_event(message, source_ip):
    try:
       with closing(sqlite3.connect(DB_PATH)) as conn:
           cursor = conn.cursor()

           parsed = parse_event(message)
           # Preserve event source IP when explicitly supplied.
           reported_ip = parsed.get("source_ip")
           if reported_ip is not None:
               source_ip = reported_ip

           hostname = parsed["hostname"]
           username = parsed["username"]
           event_id = parsed["event_id"]
           event_type = parsed["event_type"]
           destination_ip = parsed["destination_ip"]
           destination_port = parsed["destination_port"]
           event_message = parsed["message"]
           severity = parsed["severity"]
           platform = parsed["platform"]
           provider = parsed["provider"]
           source_event_id = parsed.get("source_event_id")

           cursor.execute("""
               INSERT INTO events (
               timestamp,
               hostname,
                       username,
                       event_id,
               event_type,
               source_ip,
               destination_ip,
               destination_port,
               message,
               severity,
               platform,
               provider,
               source_event_id
              )
              VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
              ON CONFLICT(source_event_id)
              WHERE source_event_id IS NOT NULL
              DO NOTHING
           """, (
               datetime.now().isoformat(),
               hostname,
                   username,
                   event_id,
               event_type,
               source_ip,
               destination_ip,
               destination_port,
               event_message,
               severity,
               platform,
               provider,
               source_event_id
           ))

           inserted = cursor.rowcount == 1
           conn.commit()
           return "stored" if inserted else "duplicate"


    except sqlite3.Error as error:
       print(f"Database error while saving event: {error}")
       log_collector(f"Database error while saving event: {error}")
       raise


def start_server():

    server = None
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((COLLECTOR_HOST, COLLECTOR_PORT))
        server.listen(COLLECTOR_BACKLOG)

    except OSError as error:
        print(f"Collector startup error: {error}")
        log_collector(f"Collector startup error: {error}")
        close_collector_resources(server)
        return

    print(f"Listening on port {COLLECTOR_PORT}...")
    log_collector(f"Collector started on port {COLLECTOR_PORT}")

    try:
        while True:
            client, address = server.accept()
            client.settimeout(CLIENT_TIMEOUT_SECONDS)

            try:
                with client:
                    with client.makefile("r", encoding="utf-8", errors="ignore") as reader:
                         message = reader.readline(MAX_EVENT_SIZE + 1).strip()

                    if len(message) > MAX_EVENT_SIZE:
                        print(f"Rejected oversized event from {address[0]}")
                        log_collector(f"Rejected oversized event from {address[0]}")
                        continue

                    if message:
                        print(f"Received from {address[0]}: {message}")

                        status = save_event(message, address[0])

                        fingerprint = parse_event(message).get("source_event_id")

                        if fingerprint:
                            ack = json.dumps({
                                "status": status,
                                "source_event_id": fingerprint
                            }) + "\n"

                            try:
                                client.sendall(ack.encode("utf-8"))
                            except OSError as error:
                                log_collector(f"ACK send failed: {error}")

                        print("Event processinf result: {status}")
                        log_collector(f"Event processing result: {status} from {address[0]}")

            except sqlite3.Error as error:
                print(f"Database error while processing event from {address[0]}: {error}")

            except Exception as error:
                print(f"Client processing error from {address[0]}: {error}")
                log_collector(f"Client processing error from {address[0]}: {error}")

    except KeyboardInterrupt:
        print("\nCollector stopped by user.")
        log_collector("Collector stopped by user")

    finally:
        close_collector_resources(server)

if __name__ == "__main__":
    start_server()

