"""Portable SIEM collector startup authorization guard."""

import subprocess

from .check_collector_firewall import verify_firewall


CHECKER = "/usr/local/libexec/siem/check_home_runtime.sh"

NETWORK_COMMAND = (
    "/usr/bin/timeout",
    "15s",
    CHECKER,
)

FIREWALL_COMMAND = (
    "/usr/sbin/nft",
    "list",
    "chain",
    "inet",
    "siem_mtls",
    "input",
)


def command(args, timeout, *, run=subprocess.run):
    """Execute a bounded command and fail closed on errors."""
    try:
        return run(
            list(args),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (
        OSError,
        UnicodeError,
        subprocess.TimeoutExpired,
    ):
        return None


def main(allowed_ips, *, run=subprocess.run):
    """Authorize startup only when both security checks pass."""
    network = command(
        NETWORK_COMMAND,
        18,
        run=run,
    )

    network_ok = (
        network is not None
        and network.returncode == 0
    )

    print("Startup network verification:", network_ok)

    firewall = command(
        FIREWALL_COMMAND,
        5,
        run=run,
    )

    firewall_ok = False

    if firewall is not None and firewall.returncode == 0:
        try:
            firewall_ok = verify_firewall(
                firewall.stdout,
                allowed_ips,
            ) is True
        except (TypeError, ValueError):
            firewall_ok = False

    print("Startup firewall verification:", firewall_ok)

    passed = network_ok and firewall_ok

    print(
        "Independent startup guard:",
        "PASS" if passed else "FAIL",
    )

    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(
        "Explicit startup guard configuration required."
    )
