import stat
import subprocess
from types import SimpleNamespace

import pytest

from deploy.recovery import recovery_runtime_hardened as runtime


SERVICE = "siem-mtls-collector.service"
ADDRESS = "192.0.2.10"
ALLOWED_IPS = ("192.0.2.20", "192.0.2.30")
GROUP = "/system.slice/" + SERVICE

FIREWALL = """
table inet siem_mtls {
    chain input {
        type filter hook input priority filter - 10; policy accept;
        iifname "wlan0" tcp dport { 5000, 9999 } counter drop
        iifname "wlan0" ip saddr { 192.0.2.20, 192.0.2.30 } tcp dport 10003 counter accept
        iifname "wlan0" tcp dport 10003 counter drop
        iifname != { "lo", "wlan0" } tcp dport 10003 counter drop
    }
}
"""


class SimulatedHost:
    def __init__(
        self,
        state="inactive",
        network_bad=(),
        firewall_bad=(),
        marker_bad=(),
        readiness_bad=(),
        start_failure=None,
        stop_failure=False,
        pending=False,
    ):
        self.state = state
        self.network_bad = network_bad
        self.firewall_bad = firewall_bad
        self.marker_bad = marker_bad
        self.readiness_bad = readiness_bad
        self.start_failure = start_failure
        self.stop_failure = stop_failure
        self.pending = pending

        self.network_checks = 0
        self.firewall_checks = 0
        self.marker_checks = 0
        self.readiness_checks = 0

        self.actions = []
        self.calls = []
        self.sleeps = []

    def inspect_marker(self, path):
        self.marker_checks += 1

        if self.marker_checks in self.marker_bad:
            raise FileNotFoundError(path)

        return SimpleNamespace(
            st_mode=stat.S_IFREG | 0o600,
            st_uid=0,
            st_gid=0,
        )

    def sleep(self, seconds):
        self.sleeps.append(seconds)

    def run(self, args, **kwargs):
        args = tuple(args)
        self.calls.append((args, kwargs))

        assert kwargs.get("shell", False) is False

        def completed(code=0, output=""):
            return subprocess.CompletedProcess(
                args, code, output, ""
            )

        if args[0] == "/usr/bin/timeout":
            self.network_checks += 1

            assert kwargs["timeout"] == 18

            return completed(
                1 if self.network_checks in self.network_bad else 0
            )

        if args[0] == "/usr/sbin/nft":
            self.firewall_checks += 1

            if self.firewall_checks in self.firewall_bad:
                return completed(0, "unexpected firewall")

            return completed(0, FIREWALL)

        if args[0] == "/usr/bin/systemctl":
            if "start" in args:
                assert args[-1] == SERVICE
                assert kwargs["timeout"] == 80

                self.actions.append("start")

                if self.start_failure == "timeout":
                    self.state = "activating"
                    self.pending = True

                    raise subprocess.TimeoutExpired(args, 80)

                if self.start_failure == "error":
                    self.state = "failed"
                    self.pending = True

                    return completed(1)

                self.state = "active"

                return completed()

            if "stop" in args:
                assert args[-1] == SERVICE
                assert "--job-mode=replace" in args
                assert kwargs["timeout"] == 45

                self.actions.append("stop")

                if self.stop_failure:
                    return completed(1)

                self.state = "inactive"
                self.pending = False

                return completed()

            if "list-jobs" in args:
                output = (
                    f"17 {SERVICE} start running\n"
                    if self.pending else ""
                )

                return completed(0, output)

            if "show" in args:
                if "--value" in args:
                    return completed(
                        0, self.state + "\n"
                    )

                substate = (
                    "running"
                    if self.state == "active"
                    else "dead"
                )

                return completed(
                    0,
                    f"ActiveState={self.state}\n"
                    f"SubState={substate}\n"
                    "MainPID=1234\n"
                    f"ControlGroup={GROUP}\n"
                )

        if args[0] == "/usr/bin/ss":
            self.readiness_checks += 1

            if (
                self.state != "active"
                or self.readiness_checks in self.readiness_bad
            ):
                return completed()

            return completed(
                0,
                f"LISTEN 0 128 {ADDRESS}:10003 "
                '0.0.0.0:* users:(("python",pid=1234,fd=3))\n'
            )

        raise AssertionError(
            f"Unexpected simulated command: {args!r}"
        )

    def execute(
        self,
        allowed_ips=ALLOWED_IPS,
        expected_address=ADDRESS,
    ):
        return runtime.run_cycle(
            self.run,
            self.inspect_marker,
            sleep=self.sleep,
            allowed_ips=allowed_ips,
            expected_address=expected_address,
        )


@pytest.mark.parametrize(
    "options, expected, actions",
    [
        pytest.param(
            {"state": "active"},
            "ALREADY_ACTIVE", [],
            id="healthy_collector",
        ),
        pytest.param(
            {},
            "RECOVERED", ["start"],
            id="automatic_recovery",
        ),
        pytest.param(
            {"state": "failed"},
            "RECOVERED", ["start"],
            id="failed_service_recovery",
        ),
        pytest.param(
            {"marker_bad": (1,)},
            "RECOVERY_DISABLED", [],
            id="maintenance_mode",
        ),
        pytest.param(
            {"state": "active", "marker_bad": (1,)},
            "RECOVERY_DISABLED", [],
            id="maintenance_preserves_active",
        ),
        pytest.param(
            {"state": "activating"},
            "DEFERRED", [],
            id="transitional_service",
        ),
        pytest.param(
            {"state": "unknown"},
            "STATE_UNKNOWN", [],
            id="unknown_service_state",
        ),
        pytest.param(
            {"state": "active", "network_bad": (1,)},
            "SECURITY_STOP", ["stop"],
            id="untrusted_network_shutdown",
        ),
        pytest.param(
            {"state": "active", "firewall_bad": (1,)},
            "SECURITY_STOP", ["stop"],
            id="firewall_failure_shutdown",
        ),
        pytest.param(
            {"network_bad": (2,)},
            "RECOVERY_ABORTED", ["stop"],
            id="prestart_network_change",
        ),
        pytest.param(
            {"firewall_bad": (2,)},
            "RECOVERY_ABORTED", ["stop"],
            id="prestart_firewall_change",
        ),
        pytest.param(
            {"marker_bad": (2,)},
            "RECOVERY_ABORTED", ["stop"],
            id="prestart_authorization_revoked",
        ),
        pytest.param(
            {"network_bad": (3,)},
            "RECOVERY_ABORTED", ["start", "stop"],
            id="poststart_network_change",
        ),
        pytest.param(
            {"marker_bad": (3,)},
            "RECOVERY_ABORTED", ["start", "stop"],
            id="poststart_authorization_revoked",
        ),
        pytest.param(
            {"firewall_bad": (4,)},
            "RECOVERY_ABORTED", ["start", "stop"],
            id="final_firewall_recheck",
        ),
        pytest.param(
            {"readiness_bad": (1,)},
            "RECOVERED", ["start"],
            id="readiness_retry_success",
        ),
        pytest.param(
            {"readiness_bad": (1, 2)},
            "START_FAILED_CLEANED", ["start", "stop"],
            id="startup_never_ready",
        ),
        pytest.param(
            {"state": "active", "readiness_bad": (1, 2)},
            "ACTIVE_NOT_READY_CLEANED", ["stop"],
            id="active_collector_not_ready",
        ),
        pytest.param(
            {"start_failure": "timeout"},
            "START_FAILED_CLEANED", ["start", "stop"],
            id="startup_timeout_cleanup",
        ),
        pytest.param(
            {"start_failure": "error"},
            "START_FAILED_CLEANED", ["start", "stop"],
            id="startup_error_cleanup",
        ),
        pytest.param(
            {
                "state": "active",
                "network_bad": (1,),
                "stop_failure": True,
            },
            "STOP_FAILED", ["stop"],
            id="failed_security_shutdown",
        ),
        pytest.param(
            {"state": "active", "pending": True},
            "ACTIVE_NOT_READY_CLEANED", ["stop"],
            id="pending_service_job",
        ),
        pytest.param(
            {"state": "active", "marker_bad": (2,)},
            "RECOVERY_DISABLED", [],
            id="active_authorization_revoked",
        ),
        pytest.param(
            {"state": "active", "network_bad": (2,)},
            "SECURITY_STOP", ["stop"],
            id="active_security_recheck_failure",
        ),
    ],
)
def test_hardened_runtime(options, expected, actions):
    host = SimulatedHost(**options)

    assert host.execute() == expected
    assert host.actions == actions

    if actions and actions[-1] == "stop":
        if expected != "STOP_FAILED":
            assert host.state == "inactive"
            assert host.pending is False

    if expected == "RECOVERED":
        assert host.state == "active"
        assert host.readiness_checks >= 1

    if options.get("readiness_bad"):
        assert host.sleeps == [1]


def test_invalid_collector_address():
    host = SimulatedHost()

    assert host.execute(
        expected_address="0.0.0.0"
    ) == "START_FAILED_CLEANED"

    assert host.actions == ["start", "stop"]
    assert host.state == "inactive"


def test_invalid_firewall_configuration():
    host = SimulatedHost(state="active")

    assert host.execute(
        allowed_ips=()
    ) == "SECURITY_STOP"

    assert host.actions == ["stop"]
    assert host.state == "inactive"


def test_security_priority_over_maintenance():
    host = SimulatedHost(
        state="active",
        network_bad=(1,),
        marker_bad=(1,),
    )

    assert host.execute() == "SECURITY_STOP"
    assert host.actions == ["stop"]


def test_cleanup_failure_reported():
    host = SimulatedHost(
        start_failure="timeout",
        stop_failure=True,
    )

    assert host.execute() == "STOP_FAILED"
    assert host.actions == ["start", "stop"]
