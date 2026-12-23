"""Strict verification of the expected SIEM firewall chain."""

import argparse
import ipaddress
import re
import sys


def normalize(text):
    """Normalize whitespace and changing firewall counters."""
    lines = []

    for line in text.splitlines():
        line = " ".join(line.split())

        line = re.sub(
            r"\bcounter packets [0-9]+ bytes [0-9]+\b",
            "counter",
            line,
        )

        if line:
            lines.append(line)

    return lines


def build_expected(allowed_ips):
    """Build the expected policy from two authorized IPv4 addresses."""
    if not isinstance(allowed_ips, (list, tuple)):
        raise ValueError("Two authorized IPv4 addresses required")

    if len(allowed_ips) != 2:
        raise ValueError("Exactly two authorized addresses required")

    addresses = []

    for value in allowed_ips:
        if not isinstance(value, str):
            raise ValueError("IPv4 address must be a string")

        address = ipaddress.IPv4Address(value)

        if (
            address.is_unspecified
            or address.is_loopback
            or address.is_multicast
            or address.is_link_local
            or address.is_reserved
        ):
            raise ValueError("Invalid authorized IPv4 address")

        addresses.append(str(address))

    if len(set(addresses)) != 2:
        raise ValueError("Authorized addresses must be distinct")

    first, second = addresses

    return f"""
table inet siem_mtls {{
    chain input {{
        type filter hook input priority filter - 10; policy accept;
        iifname "wlan0" tcp dport {{ 5000, 9999 }} counter drop
        iifname "wlan0" ip saddr {{ {first}, {second} }} tcp dport 10003 counter accept
        iifname "wlan0" tcp dport 10003 counter drop
        iifname != {{ "lo", "wlan0" }} tcp dport 10003 counter drop
    }}
}}
"""


def verify_firewall(text, allowed_ips):
    """Reject invalid configuration or unexpected firewall rules."""
    if not isinstance(text, str) or not text.strip():
        return False

    try:
        expected = build_expected(allowed_ips)
    except (ValueError, TypeError):
        return False

    return normalize(text) == normalize(expected)


def main():
    parser = argparse.ArgumentParser(
        description="Verify SIEM firewall rules from standard input"
    )

    parser.add_argument(
        "allowed_ips",
        nargs=2,
        metavar="IP",
        help="Authorized IPv4 addresses in expected firewall order",
    )

    args = parser.parse_args()

    passed = verify_firewall(
        sys.stdin.read(),
        args.allowed_ips,
    )

    print("SIEM firewall verification:", passed)

    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
