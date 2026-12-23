"""Regression tests for pure collector recovery decisions."""

import pytest

from deploy.recovery.collector_recovery import reconcile


@pytest.mark.parametrize(
    (
        "network_ok,firewall_ok,recovery_enabled,"
        "initial_state,action_result,"
        "expected_decision,expected_actions"
    ),
    [
        pytest.param(
            False, True, True,
            "active", "inactive",
            "SECURITY_STOP", ["stop"],
            id="untrusted_network_shutdown",
        ),
        pytest.param(
            True, False, True,
            "active", "inactive",
            "SECURITY_STOP", ["stop"],
            id="firewall_failure_shutdown",
        ),
        pytest.param(
            False, True, True,
            "inactive", None,
            "SECURITY_STOP", [],
            id="untrusted_network_already_inactive",
        ),
        pytest.param(
            False, True, False,
            "active", "inactive",
            "SECURITY_STOP", ["stop"],
            id="security_shutdown_priority",
        ),
        pytest.param(
            False, True, True,
            "active", None,
            "STOP_FAILED", ["stop"],
            id="failed_shutdown",
        ),
        pytest.param(
            True, True, False,
            "inactive", None,
            "RECOVERY_DISABLED", [],
            id="maintenance_mode",
        ),
        pytest.param(
            True, True, True,
            "active", None,
            "ALREADY_ACTIVE", [],
            id="healthy_collector_preservation",
        ),
        pytest.param(
            True, True, True,
            "activating", None,
            "DEFERRED", [],
            id="transitional_service_state",
        ),
        pytest.param(
            True, True, True,
            "inactive", "active",
            "RECOVERED", ["start"],
            id="automatic_recovery",
        ),
        pytest.param(
            True, True, True,
            "failed", "active",
            "RECOVERED", ["start"],
            id="failed_service_recovery",
        ),
        pytest.param(
            True, True, True,
            "inactive", None,
            "START_FAILED", ["start"],
            id="failed_startup",
        ),
    ],
)
def test_recovery_decision(
    network_ok,
    firewall_ok,
    recovery_enabled,
    initial_state,
    action_result,
    expected_decision,
    expected_actions,
):
    state = [initial_state]
    actions = []

    def get_state():
        return state[0]

    def service_action(action):
        actions.append(action)

        if action_result is not None:
            state[0] = action_result

    decision = reconcile(
        network_ok,
        firewall_ok,
        recovery_enabled,
        get_state,
        service_action,
    )

    assert decision == expected_decision
    assert actions == expected_actions
