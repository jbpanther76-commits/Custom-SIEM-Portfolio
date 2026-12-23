import subprocess
import time
from .collector_readiness import collector_ready

from .recovery_runtime import (
    SERVICE,
    CHECKER,
    recovery_authorized
)

from .check_collector_firewall import verify_firewall


def run_cycle(run, inspect_marker, sleep=time.sleep, *, allowed_ips, expected_address):

    def command(args, timeout=5):
        try:
            return run(
                args,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False
            )
        except (
            OSError,
            UnicodeError,
            subprocess.TimeoutExpired
        ):
            return None

    def successful(result):
        return result is not None and result.returncode == 0

    def security_checks():
        network = command(
            ["/usr/bin/timeout", "15s", CHECKER],
            timeout=18
        )

        firewall = command([
            "/usr/sbin/nft", "list", "chain",
            "inet", "siem_mtls", "input"
        ])

        return (
            successful(network)
            and successful(firewall)
            and verify_firewall(firewall.stdout, allowed_ips)
        )

    def get_state():
        result = command([
            "/usr/bin/systemctl", "show",
            SERVICE, "-p", "ActiveState", "--value"
        ])

        if not successful(result):
            return "unknown"

        return result.stdout.strip() or "unknown"

    def no_pending_jobs():
        result = command([
            "/usr/bin/systemctl", "list-jobs",
            "--no-legend", "--no-pager"
        ])

        if not successful(result):
            return False

        return not any(
            SERVICE in line.split()
            for line in result.stdout.splitlines()
        )

    def stop_and_verify():
        # Replace any pending collector startup job.
        stopped = command([
            "/usr/bin/systemctl",
            "--job-mode=replace",
            "stop", SERVICE
        ], timeout=45)

        state = get_state()
        jobs_clear = no_pending_jobs()

        return (
            successful(stopped)
            and state == "inactive"
            and jobs_clear
        )


    def cleanup(decision):
        return decision if stop_and_verify() else "STOP_FAILED"

    def security_abort(started_here):
        return cleanup(
            "RECOVERY_ABORTED"
            if started_here else "SECURITY_STOP"
        )

    def authorization_abort(started_here):
        if started_here:
            return cleanup("RECOVERY_ABORTED")
        return "RECOVERY_DISABLED"

    def verify_ready(started_here):
        for attempt in range(2):

            if not security_checks():
                return security_abort(started_here)

            if not recovery_authorized(inspect_marker):
                return authorization_abort(started_here)

            if collector_ready(run, expected_address=expected_address) and no_pending_jobs():

                if not security_checks():
                    return security_abort(started_here)

                if not recovery_authorized(inspect_marker):
                    return authorization_abort(started_here)

                return (
                    "RECOVERED"
                    if started_here else "ALREADY_ACTIVE"
                )

            if attempt == 0:
                sleep(1)

        return cleanup(
            "START_FAILED_CLEANED"
            if started_here
            else "ACTIVE_NOT_READY_CLEANED"
        )

    # Security shutdown always takes priority.
    if not security_checks():
        return (
            "SECURITY_STOP"
            if stop_and_verify()
            else "STOP_FAILED"
        )

    if not recovery_authorized(inspect_marker):
        return "RECOVERY_DISABLED"

    state = get_state()

    if state == "active":
        return verify_ready(False)

    if state == "unknown":
        return "STATE_UNKNOWN"

    if state not in ("inactive", "failed"):
        return "DEFERRED"

    # Verify security immediately before startup.
    if (
        not security_checks()
        or not recovery_authorized(inspect_marker)
    ):
        return (
            "RECOVERY_ABORTED"
            if stop_and_verify()
            else "STOP_FAILED"
        )

    started = command([
        "/usr/bin/systemctl",
        "start", SERVICE
    ], timeout=80)

    # A failed or timed-out start may leave a queued job.
    if not successful(started):
        return (
            "START_FAILED_CLEANED"
            if stop_and_verify()
            else "STOP_FAILED"
        )

    return verify_ready(True)
