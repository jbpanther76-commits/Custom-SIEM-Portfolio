# Custom SIEM Project

[![SIEM CI](https://github.com/jbpanther76-commits/Custom-SIEM-Portfolio/actions/workflows/siem-ci.yml/badge.svg?branch=main)](https://github.com/jbpanther76-commits/Custom-SIEM-Portfolio/actions/workflows/siem-ci.yml)

A Python-based Security Information and Event Management
(SIEM) project developed as a hands-on cybersecurity
homelab and engineering portfolio.

The project demonstrates security event ingestion,
detection engineering, alert investigation, secure
application design, collector recovery, and automated
regression testing.

## Architecture

```text
Authorized security event sources
             |
     TLS 1.3 / mutual TLS
             |
     Security event collector
             |
       Parsing and storage
             |
          SQLite
             |
       Detection engine
             |
       Alerts and history
             |
     HTTPS analyst dashboard
```

The authenticated collector supports TLS 1.3,
client certificate validation, and an authorized
client certificate fingerprint allowlist.

The original plaintext TCP collector and macOS
forwarder are retained as legacy development
components, not recommended secure deployment paths.

## Core Capabilities

- Security event collection and normalization
- SQLite-backed event, alert, and history storage
- Event fingerprinting and duplicate suppression
- Rolling failed-login correlation
- Destination-port correlation for port-scan detection
- High-severity and suspicious-source-IP detection
- Alert acknowledgement, closure, notes, and history
- Flask-based analyst dashboard
- Event and alert filtering and exports
- HTTPS web interface served through Gunicorn
- Password hashing, CSRF protection, secure session
  cookies, login lockout, and security headers
- Access logging, error logging, and log rotation
- Collector readiness and security-aware recovery

## Detection Engineering

| Rule ID | Detection | MITRE ATT&CK |
|---|---|---|
| BRUTE_FORCE_001 | Multiple failed login attempts | T1110 - Credential Access |
| PORT_SCAN_001 | Possible port scan | T1046 - Discovery |
| HIGH_SEVERITY_001 | High severity event | Not assigned |
| SUSPICIOUS_IP_001 | Suspicious source IP | Not assigned |

ATT&CK technique mappings are assigned only when
the detected behavior supports a specific technique.
The generic severity and source-IP rules do not
claim unsupported technique mappings.

## Secure Collector Architecture

The TLS collector includes:

- TLS 1.3 enforcement
- Mutual certificate authentication
- Client certificate fingerprint authorization
- Bounded event input
- Event acknowledgement after successful processing
- Loopback binding by default
- Explicit authorization for private LAN binding

The Linux deployment examples also document:

- Trusted-network verification
- nftables firewall restrictions
- NetworkManager event handling
- systemd service monitoring
- Independent startup and readiness verification
- Authorization-aware collector recovery
- Runtime security enforcement

See [Secure Linux Deployment](deploy/README.md)
and [Collector Recovery Architecture](docs/collector-recovery-architecture.md).

These examples require host-specific security review
and configuration before deployment.

## Project Structure

| Directory | Responsibility |
|---|---|
| collector/ | Event ingestion and parsing |
| config/ | Application configuration |
| database/ | SQLite storage and queries |
| detection/ | Detection rules and correlation |
| alerts/ | Alert management and history |
| dashboard/ | Dashboard functionality |
| web/ | Flask-based analyst interface |
| agents/macos/ | Legacy macOS collection example |
| deploy/ | Secure Linux deployment examples |
| docs/ | Architecture and validation documentation |
| tests/ | Automated regression coverage |

## Installation and Configuration

The project is intended for an isolated Linux lab.

The verified CI baseline uses Python 3.14.8.
Create and activate a dedicated virtual environment
before installing the pinned project requirements.

```bash
python3 -m venv venv
source venv/bin/activate
python -m pip install -r requirements.txt
python -m pip check
```

Review `env.example` before creating local application
configuration. Required application settings include:

- SIEM_USERNAME
- SIEM_PASSWORD_HASH
- SIEM_SECRET_KEY

The startup script expects the following local layout:

- Project directory: ~/my-siem
- Virtual environment: ~/my-siem/venv
- Application configuration: ~/.config/my-siem/env
- HTTPS certificate: ~/.config/my-siem/tls/siem.crt
- HTTPS private key: ~/.config/my-siem/tls/siem.key
- mTLS server certificate and key:
  ~/siem-tls-lab/home-server/
- Trusted CA: ~/siem-tls-lab/ca/root-ca.crt
- Authorized client fingerprints:
  ~/siem-tls-lab/auth/allowed-client-sha256.txt

Provision these files separately with appropriate access
controls. Do not copy an existing operational SIEM into
a test environment or commit actual credentials,
private keys, authorization lists, or event databases.

This release does not include a turnkey installer.
Review `start_siem.sh` and the deployment documentation
before starting services.

Do not expose either the collector or web interface
directly to the public internet.

## Automated Testing and CI

The verified regression baseline consists of 329 tests
across 17 test modules.

The GitHub Actions workflow uses:

- A GitHub-hosted Ubuntu runner
- Python 3.14.8
- Version-pinned dependencies
- Read-only repository token permissions
- Actions pinned to full commit SHAs
- A disposable source workspace
- Fresh SQLite database initialization
- Temporary logging directories
- A minimum baseline of 329 passing tests

| Recorded validation | Result |
|---|---|
| Isolated local regression | 329 passed |
| Initial portfolio GitHub CI | 329 passed |
| Failed or skipped tests in those runs | 0 |

These results describe the verified initial portfolio
snapshot. Consult the CI badge for subsequent runs.

The regression environment does not require production
databases, logs, certificates, or private keys.
The CI workflow downloads pinned package versions;
it does not reproduce the exact offline-attested
dependency artifacts.

See [Operational Validation](docs/collector-recovery-validation.md)
for historical homelab recovery validation.

## Project Scope and Limitations

This is a cybersecurity learning and engineering
portfolio, not a commercially supported SIEM.

Passing regression tests does not establish complete
security, production availability, or compliance.

Deployment templates require configuration and testing
for the individual environment. The included macOS
legacy forwarder does not implement encrypted transport;
see its documentation for limitations.

Future development areas include additional detection
coverage, hardened portable endpoint agents, expanded
deployment automation, and scalability testing.

## License

Released under the MIT license. See [LICENSE](LICENSE).
