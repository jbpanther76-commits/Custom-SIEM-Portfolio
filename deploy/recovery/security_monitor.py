"""Portable SIEM runtime security monitor."""

import subprocess


SERVICE = 'siem-mtls-collector.service'


def enforce(run, guard):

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
        return (
            result is not None
            and result.returncode == 0
        )

    try:
        secure = guard() is True
    except Exception:
        secure = False

    if secure:
        return "SECURE_UNCHANGED"

    stopped = command([
        "/usr/bin/systemctl",
        "--job-mode=replace",
        "stop",
        SERVICE
    ], timeout=45)

    state = command([
        "/usr/bin/systemctl",
        "show", SERVICE,
        "-p", "ActiveState",
        "--value"
    ])

    jobs = command([
        "/usr/bin/systemctl",
        "list-jobs",
        "--no-legend",
        "--no-pager"
    ])

    sockets = command([
        "/usr/bin/ss",
        "-H", "-lnt",
        "( sport = :10003 )"
    ])

    inactive = (
        successful(state)
        and state.stdout.strip() == "inactive"
    )

    jobs_clear = (
        successful(jobs)
        and not any(
            SERVICE in line.split()
            for line in jobs.stdout.splitlines()
        )
    )

    listener_closed = (
        successful(sockets)
        and not sockets.stdout.strip()
    )

    if (
        successful(stopped)
        and inactive
        and jobs_clear
        and listener_closed
    ):
        return "SECURITY_STOP_VERIFIED"

    return "STOP_FAILED"


def main(allowed_ips, *, run):
    """Evaluate runtime security using explicit configuration."""
    from .startup_guard import main as guard_main

    decision = enforce(
        run,
        lambda: guard_main(
            allowed_ips,
            run=run,
        ) == 0,
    )

    print("Security monitor decision:", decision)

    return 0 if decision in (
        "SECURE_UNCHANGED",
        "SECURITY_STOP_VERIFIED",
    ) else 1


if __name__ == "__main__":
    raise SystemExit(
        "Explicit configuration and command runner required."
    )
