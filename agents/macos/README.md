# macOS Agent - Legacy Development Example

## Scope

This directory contains the original macOS Unified Log
collection and plaintext TCP forwarding implementation.

It demonstrates event collection, JSON normalization,
event fingerprints, duplicate handling, application-level
acknowledgements, and scheduled execution.

It is not the authenticated TLS 1.3 endpoint forwarder.

The included legacy agent uses TCP port 9999, while
the separate authenticated collector uses port 10003.
The two interfaces are not interchangeable.

## Components

| File | Purpose |
|---|---|
| macos_collector.py | Collect and normalize macOS events |
| macos_forwarder.py | Legacy TCP forwarding and acknowledgement |
| run_macos_agent.py | Coordinate collection and forwarding |
| config.example.env | Example host configuration |
| launchd.example.plist | Example scheduled execution template |

## Security Limitations

The legacy forwarder does not encrypt event data or
authenticate the collector using TLS certificates.

Application-level acknowledgement and event
fingerprinting do not provide transport encryption
or cryptographic server authentication.

Use this example only within an isolated development
environment with synthetic or non-sensitive test data.
Do not expose its listener publicly or forward real
security logs over an untrusted network.

The secure collector architecture is documented in
[Secure Linux Deployment](../../deploy/README.md).

A compatible authenticated endpoint forwarder and
separately provisioned client certificates are required
for secure mTLS ingestion.

## Configuration and Scheduling

The example environment file documents the SIEM_HOST
setting. It is not automatically loaded by the agent.

The example launchd template illustrates scheduled
execution. Review all paths and configuration values
before installing any LaunchAgent.

Do not activate legacy forwarding on a live endpoint
without a separate deployment review.

## Data Protection

Never commit:

- Collected endpoint security events
- Local forwarding history
- Runtime logs
- Private configuration values
- Certificates or private keys

Use synthetic data for demonstrations and screenshots.
