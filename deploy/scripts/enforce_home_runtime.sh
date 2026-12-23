#!/usr/bin/env bash
set -euo pipefail

PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

service="siem-mtls-collector.service"
checker="/usr/local/libexec/siem/check_home_runtime.sh"

# Keep running only when the trusted-network check passes.
if /usr/bin/timeout 15s "$checker" >/dev/null 2>&1; then
    echo "Trusted home network: True"
    echo "Collector stop required: False"
    exit 0
fi

echo "Trusted home network: False"
echo "Collector stop required: True"

# Stop the collector if it is currently running.
if /usr/bin/systemctl is-active --quiet "$service"; then
    if ! /usr/bin/systemctl stop "$service"; then
        echo "Collector stop command failed"
        exit 1
    fi
fi

# Verify the service is no longer active.
if /usr/bin/systemctl is-active --quiet "$service"; then
    echo "Collector stopped successfully: False"
    exit 1
fi

echo "Collector stopped successfully: True"
exit 0
