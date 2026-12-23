#!/usr/bin/env bash
set -euo pipefail

PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

CONFIG="/etc/siem/home-network.conf"

fail() {
    echo "Runtime network check: False"
    echo "Reason: $1"
    exit 1
}

# Require a protected configuration file.
[[ -f "$CONFIG" && ! -L "$CONFIG" ]] \
    || fail "Configuration unavailable"

[[ "$(stat -c '%u' "$CONFIG")" == "0" ]] \
    || fail "Configuration must be root-owned"

[[ "$(stat -c '%a' "$CONFIG")" == "600" ]] \
    || fail "Configuration permissions must be 600"

# Parse configuration as data, not executable shell code.
declare -A settings=()

required=(
    SIEM_INTERFACE
    SIEM_CONNECTION_NAME
    SIEM_CONNECTION_UUID
    SIEM_IPV4_CIDR
    SIEM_GATEWAY
    SIEM_SERVICE_USER
    SIEM_TLS_CERT_FILE
    SIEM_TLS_KEY_FILE
    SIEM_TLS_CA_FILE
    SIEM_TLS_ALLOWLIST_FILE
)

while IFS= read -r line || [[ -n "$line" ]]; do
    line=${line%$'\r'}

    [[ -z "${line//[[:space:]]/}" ||
       "$line" =~ ^[[:space:]]*# ]] && continue

    if [[ "$line" =~ ^(SIEM_[A-Z0-9_]+)=\"([^\"]*)\"$ ]]; then
        key="${BASH_REMATCH[1]}"
        value="${BASH_REMATCH[2]}"
    else
        fail "Invalid configuration entry"
    fi

    valid=false
    for expected in "${required[@]}"; do
        if [[ "$key" == "$expected" ]]; then
            valid=true
            break
        fi
    done

    [[ "$valid" == true ]] \
        || fail "Unknown configuration setting"

    [[ ! -v settings[$key] ]] \
        || fail "Duplicate configuration setting"

    settings["$key"]="$value"

done < "$CONFIG"

for key in "${required[@]}"; do
    value="${settings[$key]:-}"

    [[ -n "$value" && "$value" != REPLACE_* ]] \
        || fail "Missing or unconfigured setting"
done

iface="${settings[SIEM_INTERFACE]}"
user="${settings[SIEM_SERVICE_USER]}"

# Verify NetworkManager connection identity.
name=$(nmcli -g GENERAL.CONNECTION device show "$iface") \
    || fail "NetworkManager connection unavailable"

uuid=$(nmcli -g GENERAL.CON-UUID device show "$iface") \
    || fail "Connection UUID unavailable"

[[ "$name" == "${settings[SIEM_CONNECTION_NAME]}" ]] \
    || fail "Wrong network connection"

[[ "$uuid" == "${settings[SIEM_CONNECTION_UUID]}" ]] \
    || fail "Wrong connection UUID"

# Verify local IPv4 address.
ip -4 -o addr show dev "$iface" |
    awk -v expected="${settings[SIEM_IPV4_CIDR]}" \
        '$3 == "inet" && $4 == expected { found=1 }
         END { exit !found }' \
    || fail "Wrong LAN address"

# Verify default gateway and outgoing interface.
ip -4 route show default |
    awk -v gateway="${settings[SIEM_GATEWAY]}" \
        -v iface="$iface" \
        '$1 == "default" && $2 == "via" &&
         $3 == gateway && $4 == "dev" &&
         $5 == iface { found=1 }
         END { exit !found }' \
    || fail "Wrong default gateway"

# Firewall must be running.
systemctl is-active --quiet nftables.service \
    || fail "Firewall service inactive"

# Required security files must be readable
# by the SIEM collector account.
for key in \
    SIEM_TLS_CERT_FILE \
    SIEM_TLS_KEY_FILE \
    SIEM_TLS_CA_FILE \
    SIEM_TLS_ALLOWLIST_FILE
do
    file="${settings[$key]}"

    runuser -u "$user" -- /usr/bin/test -r "$file" \
        || fail "Required security file unavailable"
done

echo "Runtime network check: True"
exit 0
