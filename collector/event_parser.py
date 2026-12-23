# Event Parser
import ipaddress
import json

def parse_event(message):
    parts = message.split("|", 7)
    platform = None
    provider = None
    data = None
    source_event_id = None
    source_ip = None

    if message.lstrip().startswith("{",):
        try:
            data = json.loads(message)
        except json.JSONDecodeError:
            data = None

    if isinstance(data, dict):
        # None means the event omitted the source IP field.
        # An empty string means it explicitly supplied no valid IP.
        if "source_ip" in data:
            candidate = data["source_ip"]

            if isinstance(candidate, str):
                candidate = candidate.strip()

                try:
                    source_ip = str(ipaddress.ip_address(candidate))
                except ValueError:
                    source_ip = ""
            else:
                source_ip = ""
        candidate = data.get("source_event_id")
        if isinstance(candidate, str) and candidate.strip():
            source_event_id = candidate.strip()

        raw_platform = data.get("platform")
        if isinstance(raw_platform, str):
            candidate = raw_platform.strip().lower()
            if candidate in ("windows", "macos", "linux"):
                platform = candidate

        raw_provider = data.get("provider")
        if isinstance(raw_provider, str):
            provider = raw_provider.strip() or None
        fields = (
            "hostname", "username", "event_id", "event_type",
            "severity", "destination_ip", "destination_port", "message",
        )

        parts = [
            str(data[field]).strip() if data.get(field) is not None else ""
            for field in fields
        ]

    if len(parts) == 6:
        parts = parts[:5] + ["", "", parts[5]]

    if len(parts) == 8:
        hostname, username, event_id, event_type, severity, destination_ip, destination_port, event_message = [
            part.strip() for part in parts
        ]

        if not username:
            username = "unknown"

        if not hostname:
            hostname = "UNKNOWN"

        if not event_id:
            event_id = None

        if not event_type:
            event_type = "UNKNOWN"

        if not destination_ip:
            destination_ip = None

        if destination_port:
            try:
                destination_port = int(destination_port)
            except ValueError:
                destination_port = None
        else:
            destination_port = None

        severity = severity.lower()

        if severity not in ("low", "medium", "high"):
            severity = "low"

        if not event_message:
            event_message = "No message provided"

        return {
            "hostname": hostname,
            "username": username,
            "event_id": event_id,
            "event_type": event_type,
            "destination_ip": destination_ip,
            "destination_port": destination_port,
            "platform": platform,
            "provider": provider,
            "source_event_id": source_event_id,
            "source_ip": source_ip,
            "message": event_message,
            "severity": severity,

        }

    return {
        "source_ip": None,
        "hostname": "UNKNOWN",
        "username": "unknown",
        "event_id": None,
        "event_type": "UNKNOWN",
        "destination_ip": None,
        "destination_port": None,
        "platform": None,
        "provider": None,
        "message": message,
        "severity": "low",
    }
