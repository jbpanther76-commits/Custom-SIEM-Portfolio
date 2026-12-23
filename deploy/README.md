# Custom SIEM — Secure Linux Deployment

This directory contains reusable deployment examples for
the custom Python SIEM collector.

The deployment supports TLS 1.3, mutual TLS authentication,
trusted-network verification, systemd monitoring, NetworkManager
event handling, and nftables firewall restrictions.

## Status

These files are deployment examples.

They have undergone syntax checks and selected isolated
functional tests. They are not a turnkey installation and
must be reviewed and configured for each host.

## Requirements

- Linux with systemd
- NetworkManager for the supplied dispatcher
- nftables
- Python environment with SIEM dependencies
- SIEM server certificate and private key
- Trusted certificate authority
- Authorized mTLS client certificate fingerprints
- Reserved server and client IP addresses

## Deployment components

### Systemd

- templates/siem-mtls-collector.service.example
- systemd/siem-home-runtime-check.service
- systemd/siem-home-runtime-check.timer

### Network security

- templates/siem-home-network.conf.example
- firewall/siem_mtls.nft.example

### Runtime protection

- scripts/check_home_runtime.sh
- scripts/enforce_home_runtime.sh
- networkmanager/90-siem-collector-guard
- networkmanager/pre-down.d/90-siem-collector-pre-down

## Configuration

Create a local configuration file at:

/etc/siem/home-network.conf

Use the provided example as a starting point.

Replace all REPLACE_* placeholders with verified
machine-specific values.

The configuration must be owned by root and have
permissions 0600.

Do not commit the configured production file.

## Secure installation

Install scripts under:

/usr/local/libexec/siem/

Install systemd units under:

/etc/systemd/system/

Install NetworkManager dispatcher files under:

/etc/NetworkManager/dispatcher.d/

Install the pre-down handler in the dedicated pre-down.d
subdirectory.

Place the configured nftables rules under the host's
appropriate firewall configuration directory.

Review all file paths and service dependencies before
installation.

Suggested permissions:

- Security scripts: root:root 0700
- NetworkManager handlers: root:root 0700
- Systemd unit files: root:root 0644
- Firewall configuration: root:root 0644
- Trusted-network configuration: root:root 0600

## TLS security

The collector must enforce:

- TLS 1.3
- Client certificate authentication
- Authorized client certificate fingerprints
- Certificate hostname validation by clients

Never commit private keys, authentication secrets,
production certificates, or live event databases.

## Network restrictions

The example firewall permits configured client IPs
on the designated trusted interface.

TCP port 10003 is the mTLS collector port.

Other interfaces are restricted from accessing the
collector port, except the local loopback interface.

The example is not a complete host firewall.

Source IP restrictions complement mTLS authentication;
they do not replace certificate verification.

Do not expose port 10003 using internet port forwarding.

## Runtime protection

The startup guard checks the trusted network before
starting the collector.

The NetworkManager dispatcher responds to network changes.

The pre-down handler attempts to stop the collector
before a managed disconnection.

The periodic systemd timer independently checks the
trusted-network configuration.

These controls reduce exposure but cannot guarantee
instantaneous shutdown during every network transition.

The deployment intentionally disables automatic collector
restart. Restart only after verifying the trusted network.

## Validation

Before deployment, check the configured files using:

- bash -n for shell scripts
- systemd-analyze verify for systemd units
- nft -c -f for nftables rules
- Python regression tests
- Manual TLS listener verification
- Authorized and unauthorized client testing

Review the complete installed firewall ruleset and
network interface configuration.

Test failure recovery before relying on the deployment.

## GitHub security

Never commit:

- Production private keys
- CA private keys
- Credentials or application secrets
- Client certificate private keys
- Production event databases
- Production network configuration
- Machine-specific service files
- Runtime checkpoints

Review staged files before every commit.

## Operational note

The Linux collector may be configured to stop when the
trusted network becomes unavailable.

It does not automatically resume ingestion afterward.

Operational monitoring and documented recovery procedures
are required for continuous SIEM availability.
