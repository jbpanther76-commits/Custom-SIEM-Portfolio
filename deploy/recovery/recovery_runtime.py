import stat
import subprocess
from pathlib import Path

from .collector_recovery import reconcile
from .check_collector_firewall import verify_firewall

SERVICE = "siem-mtls-collector.service"

CHECKER = "/usr/local/libexec/siem/check_home_runtime.sh"

MARKER = Path(
    "/usr/local/libexec/siem/collector-recovery.enabled"
)

def recovery_authorized(inspect_marker):
    try:
        info = inspect_marker(MARKER)
    except OSError:
        return False

    return (
        stat.S_ISREG(info.st_mode)
        and stat.S_IMODE(info.st_mode) == 0o600
        and info.st_uid == 0
        and info.st_gid == 0
    )


def run_cycle(run, inspect_marker, *, allowed_ips):

    def command(args):
        try:
            return run(
                args,
                capture_output=True,
                text=True,
                timeout=20,
                check=False
            )
        except (OSError, UnicodeError, subprocess.TimeoutExpired):
            return None

    def security_checks():
        network = command([
            "/usr/bin/timeout", "15s", CHECKER
        ])

        firewall = command([
            "/usr/sbin/nft", "list", "chain",
            "inet", "siem_mtls", "input"
        ])

        network_ok = (
            network is not None
            and network.returncode == 0
        )

        firewall_ok = (
            firewall is not None
            and firewall.returncode == 0
            and verify_firewall(firewall.stdout, allowed_ips)
        )

        return network_ok, firewall_ok

    def get_state():
        result = command([
            "/usr/bin/systemctl", "show",
            SERVICE, "-p", "ActiveState", "--value"
        ])

        if result is None or result.returncode != 0:
            return "unknown"

        return result.stdout.strip() or "unknown"

    errors = []
    start_requested = []

    def service_action(action):

        if action == "start":
            start_requested.append(True)

            # Recheck security immediately before startup.
            if (
                not all(security_checks())
                or not recovery_authorized(inspect_marker)
            ):
                errors.append("start")
                return

        result = command([
            "/usr/bin/systemctl", action, SERVICE
        ])

        if result is None or result.returncode != 0:
            errors.append(action)

    network_ok, firewall_ok = security_checks()

    result = reconcile(
        network_ok,
        firewall_ok,
        recovery_authorized(inspect_marker),
        get_state,
        service_action
    )

    # Recheck security after attempted recovery.
    if start_requested:
        if (
            not all(security_checks())
            or not recovery_authorized(inspect_marker)
        ):
            stopped = reconcile(
                False, False, False,
                get_state, service_action
            )

            if stopped == "STOP_FAILED" or "stop" in errors:
                return "STOP_FAILED"

            return "RECOVERY_ABORTED"

    if "stop" in errors:
        return "STOP_FAILED"

    if "start" in errors:
        return "START_FAILED"

    if result == "DEFERRED" and get_state() == "unknown":
        return "STATE_UNKNOWN"

    return result
