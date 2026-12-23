import inspect
import runpy
import stat
import subprocess
from types import SimpleNamespace

import pytest

from deploy.recovery import recovery_entry as entry
from deploy.recovery.check_collector_firewall import build_expected


ALLOWED = ("192.0.2.20", "192.0.2.30")
ADDRESS = "192.0.2.10"

OPTIONS = {
    "capture_output": True,
    "text": True,
    "timeout": 5,
    "check": False,
}

READ_ONLY = [
    tuple(entry.SHOW_COMMAND),
    tuple(entry.SOCKET_COMMAND),
    ("/usr/bin/timeout", "15s", entry.CHECKER),
    (
        "/usr/sbin/nft",
        "list", "chain", "inet", "siem_mtls", "input",
    ),
    (
        "/usr/bin/systemctl",
        "show", entry.SERVICE,
        "-p", "ActiveState", "--value",
    ),
    (
        "/usr/bin/systemctl",
        "list-jobs", "--no-legend", "--no-pager",
    ),
]

START = (
    "/usr/bin/systemctl",
    "start",
    entry.SERVICE,
)

STOP = (
    "/usr/bin/systemctl",
    "--job-mode=replace",
    "stop",
    entry.SERVICE,
)

FORBIDDEN = [
    ("/usr/bin/true",),
    ("/usr/bin/systemctl", "restart", entry.SERVICE),
    ("/usr/bin/systemctl", "start", "unrelated.service"),
    "/usr/bin/true",
    (123,),
]


def completed(command, code=0, output=""):
    return subprocess.CompletedProcess(
        command,
        code,
        output,
        "",
    )


def forbidden_live_runner(*args, **kwargs):
    raise AssertionError("Unexpected real subprocess execution")


@pytest.fixture(autouse=True)
def simulated_environment(monkeypatch):
    monkeypatch.setattr(entry.os, "geteuid", lambda: 0)
    monkeypatch.setattr(
        subprocess,
        "run",
        forbidden_live_runner,
    )


def invoke(mode, runner, marker=None):
    if marker is None:
        marker = lambda path: SimpleNamespace(
            st_mode=stat.S_IFREG | 0o600,
            st_uid=0,
            st_gid=0,
        )

    return entry.main(
        ALLOWED,
        ADDRESS,
        run=runner,
        inspect_marker=marker,
        argv=[mode],
        sleep=lambda seconds: None,
    )


def probe_policy(
    monkeypatch,
    mode,
    command,
    options,
    permitted,
):
    calls = []

    def runner(command, **kwargs):
        calls.append((tuple(command), kwargs))
        return completed(command)

    def fake_cycle(
        execute,
        inspect_marker,
        **kwargs,
    ):
        assert kwargs["allowed_ips"] == ALLOWED
        assert kwargs["expected_address"] == ADDRESS

        response = execute(command, **options)

        assert response.returncode == (
            0 if permitted else 1
        )

        if not permitted:
            assert "blocked" in response.stderr.lower()

        return "ALREADY_ACTIVE"

    monkeypatch.setattr(
        entry,
        "run_cycle",
        fake_cycle,
    )

    result = invoke(mode, runner)

    assert result == (0 if permitted else 1)

    if permitted:
        assert calls == [
            (tuple(command), options)
        ]
    else:
        assert calls == []


@pytest.mark.parametrize(
    "mode",
    ["--dry-run", "--apply"],
)
@pytest.mark.parametrize("command", READ_ONLY)
def test_read_only_commands_allowed(
    monkeypatch,
    mode,
    command,
):
    probe_policy(
        monkeypatch,
        mode,
        command,
        OPTIONS,
        True,
    )


@pytest.mark.parametrize(
    "mode",
    ["--dry-run", "--apply"],
)
@pytest.mark.parametrize("command", [START, STOP])
def test_service_command_execution_policy(
    monkeypatch,
    mode,
    command,
):
    probe_policy(
        monkeypatch,
        mode,
        command,
        OPTIONS,
        mode == "--apply",
    )


@pytest.mark.parametrize(
    "mode",
    ["--dry-run", "--apply"],
)
@pytest.mark.parametrize("command", FORBIDDEN)
def test_unauthorized_commands_blocked(
    monkeypatch,
    mode,
    command,
):
    probe_policy(
        monkeypatch,
        mode,
        command,
        OPTIONS,
        False,
    )


@pytest.mark.parametrize(
    "options",
    [
        {},
        dict(OPTIONS, shell=True),
        dict(OPTIONS, env={}),
        dict(OPTIONS, cwd="/tmp"),
        dict(OPTIONS, capture_output=False),
        dict(OPTIONS, text=False),
        dict(OPTIONS, check=True),
        dict(OPTIONS, timeout=0),
        dict(OPTIONS, timeout=81),
        dict(OPTIONS, timeout=True),
        dict(OPTIONS, timeout=float("nan")),
        dict(OPTIONS, timeout=float("inf")),
    ],
)
def test_unexpected_subprocess_options_blocked(
    monkeypatch,
    options,
):
    probe_policy(
        monkeypatch,
        "--apply",
        READ_ONLY[0],
        options,
        False,
    )


def test_non_root_execution_rejected(
    monkeypatch,
    capsys,
):
    monkeypatch.setattr(
        entry.os,
        "geteuid",
        lambda: 1000,
    )

    monkeypatch.setattr(
        entry,
        "run_cycle",
        forbidden_live_runner,
    )

    assert invoke(
        "--apply",
        forbidden_live_runner,
    ) == 1

    assert "Root execution required" in (
        capsys.readouterr().out
    )


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["--dry-run", "--apply"],
        ["--app"],
    ],
)
def test_invalid_execution_modes_rejected(
    monkeypatch,
    argv,
):
    monkeypatch.setattr(
        entry,
        "run_cycle",
        forbidden_live_runner,
    )

    with pytest.raises(SystemExit) as error:
        entry.main(
            ALLOWED,
            ADDRESS,
            run=forbidden_live_runner,
            inspect_marker=forbidden_live_runner,
            argv=argv,
        )

    assert error.value.code == 2


@pytest.mark.parametrize(
    "decision, expected",
    [
        ("RECOVERED", 0),
        ("ALREADY_ACTIVE", 0),
        ("RECOVERY_DISABLED", 0),
        ("SECURITY_STOP", 0),
        ("DEFERRED", 0),
        ("STOP_FAILED", 1),
        ("STATE_UNKNOWN", 1),
        ("RECOVERY_ABORTED", 1),
        ("START_FAILED_CLEANED", 1),
        ("ACTIVE_NOT_READY_CLEANED", 1),
    ],
)
def test_recovery_decision_exit_status(
    monkeypatch,
    capsys,
    decision,
    expected,
):
    monkeypatch.setattr(
        entry,
        "run_cycle",
        lambda *args, **kwargs: decision,
    )

    assert invoke(
        "--apply",
        forbidden_live_runner,
    ) == expected

    output = capsys.readouterr().out

    assert "Recovery decision: " + decision in output
    assert "Commands blocked: 0" in output

    status = "PASS" if expected == 0 else "FAIL"

    assert "Recovery cycle status: " + status in output


def test_explicit_dependencies_required():
    signature = inspect.signature(entry.main)

    for name in ("run", "inspect_marker", "argv"):
        parameter = signature.parameters[name]

        assert parameter.kind == (
            inspect.Parameter.KEYWORD_ONLY
        )

        assert parameter.default is (
            inspect.Parameter.empty
        )


def test_unconfigured_direct_execution_rejected(
    capsys,
):
    with pytest.raises(SystemExit) as error:
        runpy.run_path(
            entry.__file__,
            run_name="__main__",
        )

    assert error.value.code == 1

    assert "Explicit recovery configuration required" in (
        capsys.readouterr().out
    )


@pytest.mark.parametrize(
    "mode, trusted, initial, expected",
    [
        ("--apply", True, "inactive", 0),
        ("--apply", False, "active", 0),
        ("--dry-run", True, "inactive", 1),
    ],
)
def test_hardened_runtime_integration(
    mode,
    trusted,
    initial,
    expected,
):
    state = initial
    actions = []
    firewall = build_expected(ALLOWED)

    def runner(command, **kwargs):
        nonlocal state

        key = tuple(command)

        if key == START:
            actions.append("start")
            state = "active"
            return completed(command)

        if key == STOP:
            actions.append("stop")
            state = "inactive"
            return completed(command)

        if key == READ_ONLY[0]:
            output = (
                "ActiveState=" + state + "\n"
                "SubState=running\n"
                "MainPID=1234\n"
                "ControlGroup=/system.slice/"
                + entry.SERVICE + "\n"
            )
            return completed(command, output=output)

        if key == READ_ONLY[1]:
            output = ""

            if state == "active":
                output = (
                    "LISTEN 0 128 "
                    + ADDRESS
                    + ":10003 0.0.0.0:* "
                    + 'users:(("python",pid=1234,fd=3))'
                )

            return completed(command, output=output)

        if key == READ_ONLY[2]:
            return completed(
                command,
                0 if trusted else 1,
            )

        if key == READ_ONLY[3]:
            return completed(
                command,
                output=firewall,
            )

        if key == READ_ONLY[4]:
            return completed(
                command,
                output=state + "\n",
            )

        if key == READ_ONLY[5]:
            return completed(command)

        raise AssertionError(
            "Unexpected simulated command: " + repr(key)
        )

    assert invoke(mode, runner) == expected

    if mode == "--dry-run":
        assert actions == []
        assert state == initial
    elif trusted:
        assert actions == ["start"]
        assert state == "active"
    else:
        assert actions == ["stop"]
        assert state == "inactive"
