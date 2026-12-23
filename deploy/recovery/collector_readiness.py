"""Portable collector readiness verification."""

from ipaddress import IPv4Address
import re
import subprocess

SERVICE = "siem-mtls-collector.service"
EXPECTED_GROUP = "/system.slice/" + SERVICE

SHOW_COMMAND = [
    "/usr/bin/systemctl",
    "show", SERVICE,
    "-p", "ActiveState",
    "-p", "SubState",
    "-p", "MainPID",
    "-p", "ControlGroup",
    "--no-pager"
]

SOCKET_COMMAND = [
    "/usr/bin/ss",
    "-H", "-lntp",
    "( sport = :10003 )"
]


def collector_ready(
    run=subprocess.run,
    *,
    expected_address
):
    """Verify collector service and socket readiness."""
    if not isinstance(expected_address, str):
        return False

    try:
        address = IPv4Address(expected_address)
    except ValueError:
        return False

    if (
        address.is_unspecified
        or address.is_multicast
        or address.is_loopback
        or address.is_reserved
    ):
        return False

    expected_listener = f"{address}:10003"


    def command(args):
        try:
            result = run(
                args,
                capture_output=True,
                text=True,
                timeout=5,
                check=False
            )
        except (
            OSError,
            UnicodeError,
            subprocess.TimeoutExpired
        ):
            return None

        if result.returncode != 0:
            return None

        return result.stdout

    def snapshot():
        output = command(SHOW_COMMAND)

        if not output:
            return None

        fields = {}

        for line in output.splitlines():
            key, sep, value = line.partition("=")

            if not sep or key in fields:
                return None

            fields[key] = value

        if fields.get("ActiveState") != "active":
            return None

        if fields.get("SubState") != "running":
            return None

        pid = fields.get("MainPID", "")

        if not re.fullmatch(r"[1-9][0-9]*", pid):
            return None

        group = fields.get("ControlGroup")

        if group != EXPECTED_GROUP:
            return None

        return pid, group

    before = snapshot()

    if before is None:
        return False

    output = command(SOCKET_COMMAND)

    if not output:
        return False

    rows = [
        line.strip()
        for line in output.splitlines()
        if line.strip()
    ]

    if len(rows) != 1:
        return False

    fields = rows[0].split(None, 5)

    if len(fields) != 6:
        return False

    if fields[0] != "LISTEN":
        return False

    if fields[3] != expected_listener:
        return False

    owners = fields[5]

    if not owners.startswith("users:("):
        return False

    pids = re.findall(
        r"pid=([1-9][0-9]*),",
        owners
    )

    if not pids or set(pids) != {before[0]}:
        return False

    after = snapshot()

    return after is not None and before == after
