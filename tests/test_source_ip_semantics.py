import json

import pytest

from collector.event_parser import parse_event


@pytest.mark.parametrize(
    "source_ip,expected",
    [
        ("198.51.100.44", "198.51.100.44"),
        ("2001:db8::7", "2001:db8::7"),
        ("", ""),
        ("invalid-address", ""),
    ],
)
def test_json_event_source_ip(source_ip, expected):
    event = {
        "platform": "windows",
        "hostname": "WIN11-TEST",
        "username": "testuser",
        "event_id": 4625,
        "event_type": "Windows Security Event",
        "severity": "medium",
        "message": "Test authentication failure",
        "source_ip": source_ip,
        "destination_ip": "192.0.2.10",
    }

    result = parse_event(json.dumps(event))

    assert result.get("source_ip") == expected


def test_missing_source_ip_legacy_compatibility():
    event = {
        "hostname": "LEGACY-TEST",
        "username": "testuser",
        "event_id": 4624,
        "event_type": "Windows Security Event",
        "severity": "low",
        "message": "Legacy test",
    }

    result = parse_event(json.dumps(event))

    assert result.get("source_ip") is None
