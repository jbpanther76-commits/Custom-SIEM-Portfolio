"""Portable collector recovery execution policy."""

import argparse
import os
import subprocess
import time

if __name__ == "__main__":
    print("Explicit recovery configuration required.")
    raise SystemExit(1)

from .recovery_runtime_hardened import run_cycle
from .collector_readiness import SHOW_COMMAND, SOCKET_COMMAND
from .recovery_runtime import SERVICE, CHECKER


def main(
    allowed_ips,
    expected_address,
    *,
    run,
    inspect_marker,
    argv,
    sleep=time.sleep,
):
    """Run one explicitly configured recovery cycle."""

    if os.geteuid() != 0:
        print("Root execution required.")
        return 1

    parser = argparse.ArgumentParser(
        allow_abbrev=False,
    )

    modes = parser.add_mutually_exclusive_group(
        required=True,
    )

    modes.add_argument(
        "--dry-run",
        action="store_true",
    )

    modes.add_argument(
        "--apply",
        action="store_true",
    )

    args = parser.parse_args(argv)

    read_only_commands = {
        tuple(SHOW_COMMAND),
        tuple(SOCKET_COMMAND),
        (
            "/usr/bin/timeout",
            "15s",
            CHECKER,
        ),
        (
            "/usr/sbin/nft",
            "list",
            "chain",
            "inet",
            "siem_mtls",
            "input",
        ),
        (
            "/usr/bin/systemctl",
            "show",
            SERVICE,
            "-p",
            "ActiveState",
            "--value",
        ),
        (
            "/usr/bin/systemctl",
            "list-jobs",
            "--no-legend",
            "--no-pager",
        ),
    }

    service_commands = {
        (
            "/usr/bin/systemctl",
            "start",
            SERVICE,
        ),
        (
            "/usr/bin/systemctl",
            "--job-mode=replace",
            "stop",
            SERVICE,
        ),
    }

    actions = []
    blocked = []

    def reject(command):
        blocked.append(command)

        return subprocess.CompletedProcess(
            command,
            1,
            "",
            "Command blocked by execution policy",
        )

    def execute(command, **kwargs):
        if not isinstance(command, (list, tuple)):
            return reject(command)

        if not all(
            type(item) is str for item in command
        ):
            return reject(command)

        key = tuple(command)

        if set(kwargs) != {
            "capture_output",
            "text",
            "timeout",
            "check",
        }:
            return reject(command)

        timeout = kwargs["timeout"]

        if (
            kwargs["capture_output"] is not True
            or kwargs["text"] is not True
            or kwargs["check"] is not False
            or type(timeout) not in (int, float)
            or not 0 < timeout <= 80
        ):
            return reject(command)

        if key in read_only_commands:
            return run(
                list(key),
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )

        if key in service_commands:
            actions.append(key)

            if args.apply:
                return run(
                    list(key),
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                    check=False,
                )

        return reject(command)

    print(
        "Execution mode:",
        "DRY RUN" if args.dry_run else "APPLY",
        flush=True,
    )

    result = run_cycle(
        execute,
        inspect_marker,
        sleep=sleep,
        allowed_ips=allowed_ips,
        expected_address=expected_address,
    )

    print("Recovery decision:", result)
    print("Service actions requested:", len(actions))
    print("Commands blocked:", len(blocked))

    if args.dry_run:
        print("Live service changes executed: 0")

    successful_results = {
        "RECOVERED",
        "ALREADY_ACTIVE",
        "RECOVERY_DISABLED",
        "SECURITY_STOP",
        "DEFERRED",
    }

    passed = (
        result in successful_results
        and not blocked
    )

    print(
        "Recovery cycle status:",
        "PASS" if passed else "FAIL",
    )

    return 0 if passed else 1
