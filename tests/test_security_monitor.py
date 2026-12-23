"""Regression tests for fail-closed runtime security enforcement."""

import subprocess

import pytest

from deploy.recovery import security_monitor as monitor
from deploy.recovery import startup_guard


SERVICE = "siem-mtls-collector.service"

COMMANDS = [
    [
        "/usr/bin/systemctl",
        "--job-mode=replace",
        "stop",
        SERVICE,
    ],
    [
        "/usr/bin/systemctl",
        "show",
        SERVICE,
        "-p",
        "ActiveState",
        "--value",
    ],
    [
        "/usr/bin/systemctl",
        "list-jobs",
        "--no-legend",
        "--no-pager",
    ],
    [
        "/usr/bin/ss",
        "-H",
        "-lnt",
        "( sport = :10003 )",
    ],
]


def valid_responses():
    return [
        (0, ""),
        (0, "inactive\n"),
        (0, ""),
        (0, ""),
    ]


def fake_runner(responses):
    calls = []

    def run(args, **kwargs):
        index = len(calls)
        calls.append(args)

        assert index < len(COMMANDS)
        assert index < len(responses)
        assert args == COMMANDS[index]

        assert kwargs == {
            "capture_output": True,
            "text": True,
            "timeout": 45 if index == 0 else 5,
            "check": False,
        }

        response = responses[index]

        if isinstance(response, Exception):
            raise response

        code, stdout = response

        return subprocess.CompletedProcess(
            args, code, stdout, ""
        )

    return run, calls


def forbidden_runner(*args, **kwargs):
    pytest.fail("Unexpected command execution")


def test_secure_collector_preserved():
    assert monitor.enforce(
        forbidden_runner,
        lambda: True,
    ) == "SECURE_UNCHANGED"


def broken_guard():
    raise RuntimeError("Simulated guard failure")


@pytest.mark.parametrize(
    "guard",
    [
        lambda: False,
        lambda: None,
        lambda: 1,
        broken_guard,
    ],
    ids=[
        "denied",
        "missing_result",
        "non_boolean_result",
        "guard_exception",
    ],
)
def test_insecure_state_shutdown(guard):
    run, calls = fake_runner(valid_responses())

    assert monitor.enforce(
        run, guard
    ) == "SECURITY_STOP_VERIFIED"

    assert calls == COMMANDS


@pytest.mark.parametrize(
    "index",
    range(4),
    ids=["stop", "state", "jobs", "listener"],
)
def test_command_failure(index):
    responses = valid_responses()
    responses[index] = (1, "")

    run, calls = fake_runner(responses)

    assert monitor.enforce(
        run, lambda: False
    ) == "STOP_FAILED"

    assert calls == COMMANDS


@pytest.mark.parametrize(
    "index",
    range(4),
    ids=["stop", "state", "jobs", "listener"],
)
@pytest.mark.parametrize(
    "error_type",
    ["timeout", "os_error", "unicode_error"],
)
def test_command_exception(index, error_type):
    errors = {
        "timeout": subprocess.TimeoutExpired(
            COMMANDS[index], 5
        ),
        "os_error": OSError("Simulated command error"),
        "unicode_error": UnicodeError("Invalid output"),
    }

    responses = valid_responses()
    responses[index] = errors[error_type]

    run, calls = fake_runner(responses)

    assert monitor.enforce(
        run, lambda: False
    ) == "STOP_FAILED"

    assert calls == COMMANDS


@pytest.mark.parametrize(
    "index,output",
    [
        (1, "active\n"),
        (2, f"42 {SERVICE} start waiting\n"),
        (
            3,
            "LISTEN 0 20 192.0.2.10:10003 0.0.0.0:*\n",
        ),
    ],
    ids=[
        "collector_still_active",
        "collector_job_pending",
        "tls_listener_still_open",
    ],
)
def test_incomplete_shutdown_rejected(index, output):
    responses = valid_responses()
    responses[index] = (0, output)

    run, calls = fake_runner(responses)

    assert monitor.enforce(
        run, lambda: False
    ) == "STOP_FAILED"

    assert calls == COMMANDS


def test_unrelated_systemd_job_allowed():
    responses = valid_responses()
    responses[2] = "42 unrelated.service start waiting\n"
    responses[2] = (0, responses[2])

    run, calls = fake_runner(responses)

    assert monitor.enforce(
        run, lambda: False
    ) == "SECURITY_STOP_VERIFIED"

    assert calls == COMMANDS


@pytest.mark.parametrize(
    "guard_code,stop_failure,expected_code,expected_decision",
    [
        (0, False, 0, "SECURE_UNCHANGED"),
        (1, False, 0, "SECURITY_STOP_VERIFIED"),
        (1, True, 1, "STOP_FAILED"),
    ],
    ids=[
        "secure_runtime",
        "verified_shutdown",
        "failed_shutdown",
    ],
)
def test_portable_main(
    monkeypatch,
    capsys,
    guard_code,
    stop_failure,
    expected_code,
    expected_decision,
):
    allowed_ips = ("192.0.2.10", "192.0.2.20")
    guard_calls = []

    responses = valid_responses()

    if stop_failure:
        responses[0] = (1, "")

    run, calls = fake_runner(responses)

    def fake_guard(addresses, *, run):
        guard_calls.append(addresses)
        assert addresses == allowed_ips
        assert run is runner
        return guard_code

    runner = run

    monkeypatch.setattr(
        startup_guard, "main", fake_guard
    )

    result = monitor.main(
        allowed_ips,
        run=runner,
    )

    assert result == expected_code
    assert expected_decision in capsys.readouterr().out
    assert guard_calls == [allowed_ips]
    assert calls == ([] if guard_code == 0 else COMMANDS)


def test_explicit_runner_required():
    with pytest.raises(TypeError):
        monitor.main(("192.0.2.10", "192.0.2.20"))
