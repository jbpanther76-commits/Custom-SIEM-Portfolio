# Collector Recovery Architecture

## Overview

The custom SIEM implements security-aware automatic
collector recovery using systemd timers, independent
startup verification, runtime security monitoring,
and a hardened recovery execution workflow.

The objective is to restore collector availability
without overriding network restrictions, firewall
requirements, or intentional maintenance shutdowns.

## Security Design Principles

- Security enforcement takes priority over availability.
- Collector startup requires trusted-network verification.
- Collector startup requires firewall verification.
- Automatic recovery requires explicit authorization.
- Healthy collector processes are not unnecessarily restarted.
- Transitional service states are handled conservatively.
- Production event records remain separate from test data.

## Systemd Components

### Collector Service

Service: siem-mtls-collector.service

The collector runs under a non-root account.

Native automatic restart is disabled with Restart=no.

Startup includes a network verification script and
an independent Python startup guard.

Recovery is managed separately from systemd's native
restart mechanism.

### Recovery Service

Service: siem-collector-recovery.service

Timer: siem-collector-recovery.timer

The recovery service runs as a privileged oneshot
process with a restricted command execution policy.

Its timer is configured with a 30-second interval.

The recovery entry point invokes the hardened
recovery runtime using Python isolated mode.

### Security Monitor

Service: siem-home-runtime-check.service

Timer: siem-home-runtime-check.timer

The security monitor independently enforces runtime
security requirements.

Its timer is configured with a 30-second interval.

Security enforcement remains operational even when
automatic recovery is disabled.

## Recovery Components

| Component | Responsibility |
| --- | --- |
| startup_guard.py | Independent startup security verification |
| check_collector_firewall.py | Firewall policy verification |
| collector_readiness.py | Collector readiness verification |
| collector_recovery.py | Core recovery decision logic |
| recovery_runtime.py | Runtime and authorization functions |
| recovery_runtime_hardened.py | Hardened recovery workflow |
| recovery_entry.py | Recovery service entry point and command policy |
| security_monitor.py | Independent runtime security enforcement |

## Recovery Decision Model

The core reconciliation function evaluates network
security, firewall security, recovery authorization,
and collector service state.

| Decision | Meaning |
| --- | --- |
| SECURITY_STOP | Unsafe conditions require an inactive collector |
| STOP_FAILED | Collector shutdown could not be verified |
| RECOVERY_DISABLED | Automatic recovery is not authorized |
| ALREADY_ACTIVE | Collector is active and requires no restart |
| DEFERRED | Collector is in a transitional service state |
| RECOVERED | Collector reached an active state after startup |
| START_FAILED | Collector failed to reach an active state |

These decisions describe the core reconciliation
function. The hardened runtime adds authorization
rechecks, security checks, and readiness verification.

## Recovery Authorization

Automatic recovery is controlled through a protected
authorization marker.

The recovery workflow rechecks authorization during
execution and includes handling for authorization
changes during recovery.

Security shutdown takes precedence over recovery
authorization.

## Filesystem Security

The installed recovery directory is owned by root
and uses permissions of 0700.

The installed recovery Python modules use root
ownership and permissions of 0600.

The recovery authorization marker is owned by root
and uses permissions of 0600.

The recovery and security monitor entry points use
Python isolated mode and disable bytecode generation.

## Network Isolation

The collector is restricted to the designated
trusted home network.

On an untrusted network, the expected state is:

- Collector inactive.
- TLS listener closed.
- Recovery timer active.
- Security monitor timer active.
- Firewall active.

The recovery and security monitor services remain
available to enforce these restrictions.

## Validation Evidence

Verified during development:

- Trusted-network startup verification.
- Independent firewall verification.
- Automatic collector recovery.
- Maintenance authorization handling.
- Recovery timer persistence across reboot.
- Collector isolation on an untrusted network.
- Windows and macOS event ingestion.
- Source event identifier uniqueness.
- SQLite database integrity.
- Full isolated regression suite: 71 tests passed.

## Operational Limitations

The recovery components are installed locally and
are not yet fully represented in the tracked
deployment source.

This document describes the verified architecture
but is not a complete recovery installation guide.

Systemd sandboxing and privileged execution
dependencies require further security review.

Final operational validation following the latest
source changes must be performed on the trusted
home network.

## Security Considerations

Deployment documentation must not contain private
keys, credentials, production event records,
personal device identifiers, or private network
configuration values.

Testing must use isolated databases and must not
modify production event records.

### Reviewed link-local regression fixture

The pre-commit sensitive-information review identified
an IPv4 link-local address in the parametrized
`test_invalid_address_configuration` regression test
in `tests/test_collector_firewall.py`.

The finding was reviewed in its negative-test context.
The fixture is retained to preserve coverage of invalid
firewall address configuration rejection.

This review applies only to the identified test fixture.
It does not authorize link-local addresses in production
allowlists or establish a general security scanner exception.

Production network configuration and certificate material
must remain outside the portable recovery package.
