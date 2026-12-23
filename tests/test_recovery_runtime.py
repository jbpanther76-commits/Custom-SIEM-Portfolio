import stat
import subprocess
from collections import deque
from types import SimpleNamespace

import pytest

from deploy.recovery import recovery_runtime as runtime


ALLOWED_IPS = ("192.0.2.10", "192.0.2.20")

VALID_FIREWALL = """
table inet siem_mtls {
    chain input {
        type filter hook input priority filter - 10; policy accept;
        iifname "wlan0" tcp dport { 5000, 9999 } counter drop
        iifname "wlan0" ip saddr { 192.0.2.10, 192.0.2.20 } tcp dport 10003 counter accept
        iifname "wlan0" tcp dport 10003 counter drop
        iifname != { "lo", "wlan0" } tcp dport 10003 counter drop
    }
}
"""


def marker_info(
    mode=stat.S_IFREG | 0o600,
    uid=0,
    gid=0,
):
    return SimpleNamespace(
        st_mode=mode,
        st_uid=uid,
        st_gid=gid,
    )


@pytest.fixture(autouse=True)
def block_real_commands(monkeypatch):
    def blocked(*args, **kwargs):
        pytest.fail("Real subprocess execution prohibited")

    monkeypatch.setattr(subprocess, "run", blocked)


@pytest.mark.parametrize(
    "mode,uid,gid,expected",
    [
        (stat.S_IFREG | 0o600, 0, 0, True),
        (stat.S_IFREG | 0o644, 0, 0, False),
        (stat.S_IFREG | 0o640, 0, 0, False),
        (stat.S_IFREG | 0o400, 0, 0, False),
        (stat.S_IFREG | 0o600, 1000, 0, False),
        (stat.S_IFREG | 0o600, 0, 1000, False),
        (stat.S_IFDIR | 0o600, 0, 0, False),
        (stat.S_IFLNK | 0o600, 0, 0, False),
        (stat.S_IFIFO | 0o600, 0, 0, False),
    ],
)
def test_marker_authorization(mode, uid, gid, expected):
    def inspect(path):
        assert path == runtime.MARKER
        return marker_info(mode, uid, gid)

    assert runtime.recovery_authorized(inspect) is expected


@pytest.mark.parametrize(
    "error",
    [FileNotFoundError, PermissionError, OSError],
)
def test_marker_inspection_failure(error):
    def inspect(path):
        raise error("Simulated marker inspection failure")

    assert runtime.recovery_authorized(inspect) is False


class SimulatedRuntime:
    def __init__(
        self,
        *,
        state="inactive",
        network=(True,),
        firewall=(True,),
        authorization=(True,),
        start_success=True,
        stop_success=True,
    ):
        self.state = state
        self.network = deque(network)
        self.firewall = deque(firewall)
        self.authorization = deque(authorization)
        self.start_success = start_success
        self.stop_success = stop_success
        self.actions = []
        self.commands = []

    @staticmethod
    def next_value(values):
        if len(values) > 1:
            return values.popleft()
        return values[0]

    def inspect_marker(self, path):
        assert path == runtime.MARKER

        if not self.next_value(self.authorization):
            raise FileNotFoundError("Simulated authorization absent")

        return marker_info()

    def run(self, args, **kwargs):
        args = tuple(args)
        self.commands.append(args)

        assert kwargs.get("capture_output") is True
        assert kwargs.get("text") is True
        assert kwargs.get("check") is False
        assert kwargs.get("timeout") == 20
        assert not kwargs.get("shell", False)

        def result(code=0, output=""):
            return subprocess.CompletedProcess(
                args, code, stdout=output, stderr=""
            )

        if args == (
            "/usr/bin/timeout",
            "15s",
            runtime.CHECKER,
        ):
            return result(
                0 if self.next_value(self.network) else 1
            )

        if args == (
            "/usr/sbin/nft",
            "list",
            "chain",
            "inet",
            "siem_mtls",
            "input",
        ):
            output = (
                VALID_FIREWALL
                if self.next_value(self.firewall)
                else "unexpected firewall rules"
            )

            return result(output=output)

        if args == (
            "/usr/bin/systemctl",
            "show",
            runtime.SERVICE,
            "-p",
            "ActiveState",
            "--value",
        ):
            return result(output=self.state + "\n")

        if args == (
            "/usr/bin/systemctl",
            "start",
            runtime.SERVICE,
        ):
            self.actions.append("start")

            if self.start_success:
                self.state = "active"
                return result()

            return result(1)

        if args == (
            "/usr/bin/systemctl",
            "stop",
            runtime.SERVICE,
        ):
            self.actions.append("stop")

            if self.stop_success:
                self.state = "inactive"
                return result()

            return result(1)

        pytest.fail(f"Unexpected simulated command: {args}")

    def cycle(self):
        return runtime.run_cycle(
            self.run,
            self.inspect_marker,
            allowed_ips=ALLOWED_IPS,
        )


@pytest.mark.parametrize(
    "options,expected,actions",
    [
        (
            {"state": "active"},
            "ALREADY_ACTIVE",
            [],
        ),
        (
            {},
            "RECOVERED",
            ["start"],
        ),
        (
            {"state": "failed"},
            "RECOVERED",
            ["start"],
        ),
        (
            {"authorization": (False,)},
            "RECOVERY_DISABLED",
            [],
        ),
        (
            {"state": "activating"},
            "DEFERRED",
            [],
        ),
        (
            {"state": "deactivating"},
            "DEFERRED",
            [],
        ),
        (
            {"state": "unknown"},
            "STATE_UNKNOWN",
            [],
        ),
        (
            {"network": (False,)},
            "SECURITY_STOP",
            [],
        ),
        (
            {"state": "active", "network": (False,)},
            "SECURITY_STOP",
            ["stop"],
        ),
        (
            {"state": "active", "firewall": (False,)},
            "SECURITY_STOP",
            ["stop"],
        ),
        (
            {
                "state": "active",
                "network": (False,),
                "authorization": (False,),
            },
            "SECURITY_STOP",
            ["stop"],
        ),
        (
            {
                "state": "active",
                "network": (False,),
                "stop_success": False,
            },
            "STOP_FAILED",
            ["stop"],
        ),
        (
            {"start_success": False},
            "START_FAILED",
            ["start"],
        ),
        (
            {"network": (True, False, True)},
            "START_FAILED",
            [],
        ),
        (
            {"firewall": (True, False, True)},
            "START_FAILED",
            [],
        ),
        (
            {"authorization": (True, False, True)},
            "START_FAILED",
            [],
        ),
        (
            {"network": (True, True, False)},
            "RECOVERY_ABORTED",
            ["start", "stop"],
        ),
        (
            {"firewall": (True, True, False)},
            "RECOVERY_ABORTED",
            ["start", "stop"],
        ),
        (
            {"authorization": (True, True, False)},
            "RECOVERY_ABORTED",
            ["start", "stop"],
        ),
        (
            {
                "network": (True, True, False),
                "stop_success": False,
            },
            "STOP_FAILED",
            ["start", "stop"],
        ),
    ],
    ids=[
        "healthy_collector",
        "automatic_recovery",
        "failed_collector_recovery",
        "maintenance_mode",
        "activating_service",
        "deactivating_service",
        "unknown_service_state",
        "untrusted_already_inactive",
        "untrusted_network_shutdown",
        "firewall_failure_shutdown",
        "security_priority",
        "failed_shutdown",
        "failed_startup",
        "prestart_network_change",
        "prestart_firewall_change",
        "prestart_authorization_revoked",
        "poststart_network_change",
        "poststart_firewall_change",
        "poststart_authorization_revoked",
        "poststart_cleanup_failure",
    ],
)
def test_runtime_decisions(options, expected, actions):
    simulated = SimulatedRuntime(**options)

    assert simulated.cycle() == expected
    assert simulated.actions == actions


@pytest.mark.parametrize("stage", ["network", "firewall"])
@pytest.mark.parametrize(
    "error",
    ["timeout", "os_error", "unicode_error"],
)
def test_security_command_exception(stage, error):
    simulated = SimulatedRuntime(state="active")

    executable = (
        "/usr/bin/timeout"
        if stage == "network"
        else "/usr/sbin/nft"
    )

    def run(args, **kwargs):
        if args[0] == executable:
            if error == "timeout":
                raise subprocess.TimeoutExpired(args, 20)

            if error == "os_error":
                raise OSError("Simulated command failure")

            raise UnicodeDecodeError(
                "utf-8", b"\xff", 0, 1, "invalid"
            )

        return simulated.run(args, **kwargs)

    result = runtime.run_cycle(
        run,
        simulated.inspect_marker,
        allowed_ips=ALLOWED_IPS,
    )

    assert result == "SECURITY_STOP"
    assert simulated.actions == ["stop"]


def test_recovery_security_checks_repeated():
    simulated = SimulatedRuntime()

    assert simulated.cycle() == "RECOVERED"

    network_checks = [
        command for command in simulated.commands
        if command[0] == "/usr/bin/timeout"
    ]

    firewall_checks = [
        command for command in simulated.commands
        if command[0] == "/usr/sbin/nft"
    ]

    assert len(network_checks) == 3
    assert len(firewall_checks) == 3
    assert simulated.actions == ["start"]
