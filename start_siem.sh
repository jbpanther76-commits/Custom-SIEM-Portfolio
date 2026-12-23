#!/bin/bash

set -a
source "$HOME/.config/my-siem/env"
set +a

source "$HOME/my-siem/venv/bin/activate"

cd "$HOME/my-siem"

mkdir -p "$HOME/my-siem/logs"

# SIEM_SECURE_MTLS_STARTUP
# Keep the collector local until secure LAN deployment is approved.
export SIEM_TLS_LISTEN_HOST="127.0.0.1"
unset SIEM_TLS_ALLOW_LAN

export SIEM_TLS_CERT_FILE="$HOME/siem-tls-lab/home-server/server.crt"
export SIEM_TLS_KEY_FILE="$HOME/siem-tls-lab/home-server/server.key"

# Refuse startup if required security files are unavailable.
for required in     "$SIEM_TLS_CERT_FILE"     "$SIEM_TLS_KEY_FILE"     "$HOME/siem-tls-lab/ca/root-ca.crt"     "$HOME/siem-tls-lab/auth/allowed-client-sha256.txt"
do
    if [ ! -r "$required" ]; then
        echo "Required mTLS file unavailable: $required" >&2
        exit 1
    fi
done

# SIEM_MTLS_STARTUP_READINESS
# Prevent accidental duplicate collector startup.
if ss -H -lnt '( sport = :10003 )' | grep -q .; then
    echo "mTLS port 10003 is already in use." >&2
    exit 1
fi

python collector/tls_event_collector.py >> "$HOME/my-siem/logs/collector-runtime.log" 2>&1 &
COLLECTOR_PID=$!

# Wait for the collector to become ready.
COLLECTOR_READY=0

for attempt in $(seq 1 50); do
    if ! kill -0 "$COLLECTOR_PID" 2>/dev/null; then
        echo "mTLS collector exited during startup." >&2
        wait "$COLLECTOR_PID" 2>/dev/null || true
        exit 1
    fi

    if ss -H -lnt '( sport = :10003 )' | grep -q .; then
        COLLECTOR_READY=1
        break
    fi

    sleep 0.1
done

if [ "$COLLECTOR_READY" -ne 1 ]; then
    echo "mTLS collector readiness check failed." >&2
    kill "$COLLECTOR_PID" 2>/dev/null || true
    wait "$COLLECTOR_PID" 2>/dev/null || true
    exit 1
fi

python detection/run_all_detectors.py >> "$HOME/my-siem/logs/detection-runtime.log" 2>&1 &
DETECTOR_PID=$!

cleanup() {
    kill "$COLLECTOR_PID" "$DETECTOR_PID" 2>/dev/null
    wait "$COLLECTOR_PID" "$DETECTOR_PID" 2>/dev/null
}

trap cleanup EXIT INT TERM

gunicorn \
--bind 127.0.0.1:5000 \
--workers 2 \
--timeout 30 \
--access-logfile "$HOME/my-siem/logs/gunicorn-access.log" \
--error-logfile "$HOME/my-siem/logs/gunicorn-error.log" \
--certfile "$HOME/.config/my-siem/tls/siem.crt" \
--keyfile "$HOME/.config/my-siem/tls/siem.key" \
web.app:app
