"""Regression tests for portable startup authorization."""

import importlib.util
import runpy
import subprocess
import warnings

import pytest

from deploy.recovery import startup_guard as guard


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

EXPECTED_COMMANDS = [
    [
        "/usr/bin/timeout",
        "15s",
        "/usr/local/libexec/siem/check_home_runtime.sh",
    ],
    [
        "/usr/sbin/nft",
        "list",
        "chain",
        "inet",
        "siem_mtls",
        "input",
    ],
]


def simulated_runner(responses):
    calls = []

    def run(args, **kwargs):
        index = len(calls)

        assert index < len(responses)
        assert args == EXPECTED_COMMANDS[index]

        assert kwargs == {
            "capture_output": True,
            "text": True,
            "timeout": (18, 5)[index],
            "check": False,
        }

        calls.append(args)
        response = responses[index]

        if isinstance(response, Exception):
            raise response

        return response

    return run, calls


def completed(index, code=0, stdout=""):
    return subprocess.CompletedProcess(
        EXPECTED_COMMANDS[index],
        code,
        stdout=stdout,
        stderr="",
    )


@pytest.mark.parametrize(
    "network_code,firewall_code,rules,allowed_ips,expected",
    [
        pytest.param(
            0, 0, VALID_FIREWALL, ALLOWED_IPS, 0,
            id="trusted_network_valid_firewall",
        ),
        pytest.param(
            1, 0, VALID_FIREWALL, ALLOWED_IPS, 1,
            id="untrusted_network",
        ),
        pytest.param(
            0, 1, VALID_FIREWALL, ALLOWED_IPS, 1,
            id="firewall_command_failure",
        ),
        pytest.param(
            1, 1, VALID_FIREWALL, ALLOWED_IPS, 1,
            id="both_security_checks_failed",
        ),
        pytest.param(
            0, 0, "", ALLOWED_IPS, 1,
            id="empty_firewall_output",
        ),
        pytest.param(
            0, 0,
            VALID_FIREWALL.replace(
                "192.0.2.20", "192.0.2.30"
            ),
            ALLOWED_IPS, 1,
            id="unexpected_firewall_address",
        ),
        pytest.param(
            0, 0, VALID_FIREWALL,
            ("192.0.2.10", "192.0.2.30"), 1,
            id="incorrect_allowlist",
        ),
        pytest.param(
            0, 0, VALID_FIREWALL,
            None, 1,
            id="missing_allowlist",
        ),
        pytest.param(
            0, 0, VALID_FIREWALL,
            ("0.0.0.0", "192.0.2.20"), 1,
            id="invalid_allowlist",
        ),
        pytest.param(
            0, 0, VALID_FIREWALL,
            ("192.0.2.10", "192.0.2.10"), 1,
            id="duplicate_allowlist",
        ),
    ],
)
def test_startup_decision(
    network_code,
    firewall_code,
    rules,
    allowed_ips,
    expected,
    capsys,
):
    run, calls = simulated_runner([
        completed(0, network_code),
        completed(1, firewall_code, rules),
    ])

    assert guard.main(allowed_ips, run=run) == expected
    assert calls == EXPECTED_COMMANDS

    output = capsys.readouterr().out

    assert "Independent startup guard: " + (
        "PASS" if expected == 0 else "FAIL"
    ) in output


@pytest.mark.parametrize(
    "command_index",
    [0, 1],
    ids=["network", "firewall"],
)
@pytest.mark.parametrize(
    "error_type",
    ["timeout", "os_error", "unicode_error"],
)
def test_command_error_denies_startup(
    command_index,
    error_type,
    capsys,
):
    errors = {
        "timeout": subprocess.TimeoutExpired(
            EXPECTED_COMMANDS[command_index],
            timeout=5,
        ),
        "os_error": OSError("Simulated command failure"),
        "unicode_error": UnicodeError("Simulated decode failure"),
    }

    responses = [
        completed(0),
        completed(1, stdout=VALID_FIREWALL),
    ]

    responses[command_index] = errors[error_type]

    run, calls = simulated_runner(responses)

    assert guard.main(ALLOWED_IPS, run=run) == 1
    assert calls == EXPECTED_COMMANDS

    assert "Independent startup guard: FAIL" in (
        capsys.readouterr().out
    )


def test_import_does_not_execute_commands(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Unexpected subprocess execution")

    monkeypatch.setattr(subprocess, "run", forbidden)

    spec = importlib.util.spec_from_file_location(
        "deploy.recovery._startup_guard_import_test",
        guard.__file__,
    )

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    assert callable(module.main)


def test_unconfigured_execution_rejected(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Unexpected subprocess execution")

    monkeypatch.setattr(subprocess, "run", forbidden)

    with warnings.catch_warnings():
        warnings.filterwarnings(
            "ignore",
            message=".*found in sys.modules.*",
            category=RuntimeWarning,
        )

        with pytest.raises(SystemExit) as exc:
            runpy.run_module(
                "deploy.recovery.startup_guard",
                run_name="__main__",
            )

    assert exc.value.code == (
        "Explicit startup guard configuration required."
    )
