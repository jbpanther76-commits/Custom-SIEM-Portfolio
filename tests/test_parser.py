import json

import pytest

from collector.event_parser import parse_event

@pytest.mark.parametrize(
    "platform,provider,event_id",
    [
        ("Windows", "Microsoft-Windows-Security-Auditing", "4625"),
        ("macOS", "com.openssh.sshd", "AUTH_FAIL"),
        ("linux", "sshd", "AUTH_FAIL"),
    ],
)

def test_json_event_parsing(platform, provider, event_id):
    message = json.dumps({
        "platform": platform,
        "provider": provider,
        "hostname": "LAB-TEST",
        "username": "testuser",
        "event_id": event_id,
        "event_type": "FAILED_LOGIN",
        "severity": "medium",
        "message": "Authentication failed",
    })

    result = parse_event(message)

    assert result["platform"] == platform.lower()
    assert result["provider"] == provider
    assert result["event_id"] == event_id
    assert result["event_type"] == "FAILED_LOGIN"
    assert result["hostname"] == "LAB-TEST"


def test_legacy_event_compatibility():
    message = (
        "OLD-HOST|testuser|4625|FAILED_LOGIN|medium|failed login"
    )

    result = parse_event(message)

    assert result["hostname"] == "OLD-HOST"
    assert result["event_id"] == "4625"
    assert result["event_type"] == "FAILED_LOGIN"
    assert result["platform"] is None
    assert result["provider"] is None

def test_source_event_id_parsin():
    message = json.dumps({
        "platform": "macos",
        "hostname": "MAC-TEST",
        "event_id": "MACOS_SUDO_ACTIVITY",
        "event_type": "SUDO_ACTIVITY",
        "severity": "low",
        "message": "Fingerprint test",
        "source_event_id": "test-fingerprint-123"
    })

    result = parse_event(message)

    assert result["source_event_id"] == "test-fingerprint-123"
