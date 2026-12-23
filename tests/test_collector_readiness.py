"""Isolated collector readiness regression tests."""

import importlib.util
import subprocess
from pathlib import Path

import pytest


ADDRESS = "192.0.2.10"

SERVICE = "siem-mtls-collector.service"

GROUP = "/system.slice/" + SERVICE

SHOW = [
    "/usr/bin/systemctl",
    "show", SERVICE,
    "-p", "ActiveState",
    "-p", "SubState",
    "-p", "MainPID",
    "-p", "ControlGroup",
    "--no-pager",
]

SOCKET = [
    "/usr/bin/ss",
    "-H",
    "-lntp",
    "( sport = :10003 )",
]


@pytest.fixture
def readiness(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Real subprocess execution attempted")

    monkeypatch.setattr(subprocess, "run", forbidden)

    path = (
        Path(__file__).resolve().parents[1]
        / "deploy/recovery/collector_readiness.py"
    )

    spec = importlib.util.spec_from_file_location(
        "readiness_under_test", path
    )

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    return module


def snapshot(
    active="active",
    substate="running",
    pid="4242",
    group=GROUP,
):
    return (
        f"ActiveState={active}\n"
        f"SubState={substate}\n"
        f"MainPID={pid}\n"
        f"ControlGroup={group}\n"
    )


def listener(
    address=ADDRESS,
    port=10003,
    pid="4242",
):
    return (
        f'LISTEN 0 20 {address}:{port} '
        f'0.0.0.0:* users:(("python",pid={pid},fd=4))\n'
    )


HEALTHY = snapshot()
LISTENER = listener()


@pytest.mark.parametrize(
    "scenario,responses,expected",
    [
        (
            "healthy",
            [HEALTHY, LISTENER, HEALTHY],
            True,
        ),
        (
            "inactive",
            [snapshot(active="inactive")],
            False,
        ),
        (
            "transitioning",
            [snapshot(substate="start-pre")],
            False,
        ),
        (
            "zero_pid",
            [snapshot(pid="0")],
            False,
        ),
        (
            "invalid_pid",
            [snapshot(pid="invalid")],
            False,
        ),
        (
            "wrong_control_group",
            [snapshot(group="/system.slice/other.service")],
            False,
        ),
        (
            "duplicate_state_field",
            [HEALTHY + "MainPID=4242\n"],
            False,
        ),
        (
            "malformed_state",
            ["invalid systemd output"],
            False,
        ),
        (
            "empty_state",
            [""],
            False,
        ),
        (
            "state_command_failure",
            [1],
            False,
        ),
        (
            "missing_listener",
            [HEALTHY, ""],
            False,
        ),
        (
            "multiple_listeners",
            [HEALTHY, LISTENER + LISTENER],
            False,
        ),
        (
            "wildcard_listener",
            [HEALTHY, listener(address="0.0.0.0")],
            False,
        ),
        (
            "wrong_address",
            [HEALTHY, listener(address="192.0.2.11")],
            False,
        ),
        (
            "wrong_port",
            [HEALTHY, listener(port=10004)],
            False,
        ),
        (
            "wrong_socket_owner",
            [HEALTHY, listener(pid="9999")],
            False,
        ),
        (
            "multiple_socket_owners",
            [
                HEALTHY,
                LISTENER.rstrip()[:-1]
                + ',("other",pid=9999,fd=5))\n',
            ],
            False,
        ),
        (
            "missing_socket_owner",
            [HEALTHY, LISTENER.split("users:")[0]],
            False,
        ),
        (
            "incorrect_socket_state",
            [HEALTHY, LISTENER.replace("LISTEN", "ESTAB")],
            False,
        ),
        (
            "pid_changed",
            [HEALTHY, LISTENER, snapshot(pid="4243")],
            False,
        ),
        (
            "service_stopped",
            [HEALTHY, LISTENER, snapshot(active="inactive")],
            False,
        ),
        (
            "socket_command_failure",
            [HEALTHY, 1],
            False,
        ),
        (
            "state_command_timeout",
            [subprocess.TimeoutExpired("systemctl", 5)],
            False,
        ),
        (
            "socket_command_timeout",
            [HEALTHY, subprocess.TimeoutExpired("ss", 5)],
            False,
        ),
        (
            "command_os_error",
            [OSError("simulated execution failure")],
            False,
        ),
    ],
)
def test_collector_readiness(
    readiness,
    scenario,
    responses,
    expected,
):
    calls = []
    commands = [SHOW, SOCKET, SHOW]

    def fake_run(args, **kwargs):
        index = len(calls)

        assert index < len(responses)
        assert args == commands[index]

        calls.append(args)

        response = responses[index]

        if isinstance(response, Exception):
            raise response

        return subprocess.CompletedProcess(
            args=args,
            returncode=response if isinstance(response, int) else 0,
            stdout=response if isinstance(response, str) else "",
            stderr="",
        )

    result = readiness.collector_ready(
        run=fake_run,
        expected_address=ADDRESS,
    )

    assert result is expected
    assert len(calls) == len(responses)


@pytest.mark.parametrize(
    "address",
    [
        None,
        123,
        "",
        "invalid",
        "0.0.0.0",
        "127.0.0.1",
        "224.0.0.1",
        "255.255.255.255",
        "::1",
        "192.0.2.10:10003",
    ],
)
def test_invalid_address_rejected(readiness, address):
    def forbidden(*args, **kwargs):
        pytest.fail("Invalid address reached command execution")

    assert readiness.collector_ready(
        run=forbidden,
        expected_address=address,
    ) is False
