#!/bin/bash
# ==========================================================================
# npm Network Activity Monitor
# ==========================================================================
# Monitors network connections during npm operations to detect suspicious
# outbound connections that could indicate supply chain compromise.
#
# Usage:
#   ./monitor-npm-network.sh npm install          # Monitor an npm command
#   ./monitor-npm-network.sh --watch              # Continuous monitoring
#
# Requires: ss (iproute2), lsof (optional for process details)
# ==========================================================================

set -euo pipefail

RED='\033[0;31m'
YELLOW='\033[1;33m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
NC='\033[0m'

# Known safe domains for npm operations
SAFE_DOMAINS=(
    "registry.npmjs.org"
    "registry.yarnpkg.com"
    "npm.pkg.github.com"
    "registry.npmmirror.com"
    "objects.githubusercontent.com"
    "github.com"
    "gitlab.com"
    "bitbucket.org"
)

# Suspicious patterns to watch for
SUSPICIOUS_PATTERNS=(
    "raw.githubusercontent.com"  # Often used for malware payload delivery
    "pastebin.com"
    "hastebin.com"
    "requestbin"
    "webhook.site"
    "ngrok.io"
    "localtunnel"
    "serveo.net"
    # CanisterWorm C2 infrastructure (ICP blockchain canisters)
    "ic0.app"                    # Internet Computer mainnet
    "icp0.io"                    # ICP alternate domain
    "raw.icp0.io"               # Raw ICP canister access
    "internetcomputer.org"      # ICP project domain
    "boundary.dfinity.network"  # DFINITY boundary nodes
    # General exfiltration patterns
    "pipedream.net"
    "hookbin.com"
    "burpcollaborator.net"
)

LOG_FILE="/tmp/npm-network-monitor-$$.log"
WATCH_MODE=false

cleanup() {
    rm -f "$LOG_FILE" 2>/dev/null || true
}
trap cleanup EXIT

check_domain() {
    local ip="$1"
    local domain=""

    # Try reverse DNS lookup
    domain=$(host "$ip" 2>/dev/null | grep -oP 'pointer \K.*' | sed 's/\.$//' || echo "")

    if [[ -z "$domain" ]]; then
        echo "$ip"
    else
        echo "$domain"
    fi
}

is_safe_domain() {
    local domain="$1"
    for safe in "${SAFE_DOMAINS[@]}"; do
        if [[ "$domain" == *"$safe"* ]]; then
            return 0
        fi
    done
    return 1
}

is_suspicious() {
    local domain="$1"
    for pattern in "${SUSPICIOUS_PATTERNS[@]}"; do
        if [[ "$domain" == *"$pattern"* ]]; then
            return 0
        fi
    done
    return 1
}

monitor_connections() {
    local duration="${1:-60}"
    local end_time=$((SECONDS + duration))

    echo -e "${BLUE}Monitoring network connections for ${duration}s...${NC}"
    echo "Press Ctrl+C to stop"
    echo ""

    declare -A seen_connections

    while [[ $SECONDS -lt $end_time ]]; do
        # Get all node/npm connections
        while IFS= read -r line; do
            local remote_ip=$(echo "$line" | awk '{print $5}' | cut -d: -f1)
            local remote_port=$(echo "$line" | awk '{print $5}' | cut -d: -f2)
            local pid=$(echo "$line" | grep -oP 'pid=\K\d+' || echo "unknown")

            # Skip if we've seen this connection
            local conn_key="${remote_ip}:${remote_port}"
            if [[ -n "${seen_connections[$conn_key]:-}" ]]; then
                continue
            fi
            seen_connections[$conn_key]=1

            # Resolve domain
            local domain=$(check_domain "$remote_ip")

            # Check if suspicious
            if is_suspicious "$domain"; then
                echo -e "${RED}⚠️  SUSPICIOUS: $domain ($remote_ip:$remote_port) [PID: $pid]${NC}"
                echo "$(date '+%Y-%m-%d %H:%M:%S') SUSPICIOUS $domain $remote_ip:$remote_port $pid" >> "$LOG_FILE"
            elif is_safe_domain "$domain"; then
                echo -e "${GREEN}✓ Safe: $domain ($remote_ip:$remote_port)${NC}"
            else
                echo -e "${YELLOW}? Unknown: $domain ($remote_ip:$remote_port) [PID: $pid]${NC}"
                echo "$(date '+%Y-%m-%d %H:%M:%S') UNKNOWN $domain $remote_ip:$remote_port $pid" >> "$LOG_FILE"
            fi

        done < <(ss -tunap 2>/dev/null | grep -E "node|npm|python" | grep ESTAB || true)

        sleep 1
    done
}

run_monitored_command() {
    local cmd="$*"

    echo -e "${BLUE}Running monitored command: $cmd${NC}"
    echo "========================================"
    echo ""

    # Start background monitoring
    (
        declare -A seen_connections
        while true; do
            while IFS= read -r line; do
                local remote_ip=$(echo "$line" | awk '{print $5}' | cut -d: -f1)
                local remote_port=$(echo "$line" | awk '{print $5}' | cut -d: -f2)
                local conn_key="${remote_ip}:${remote_port}"

                if [[ -z "${seen_connections[$conn_key]:-}" ]]; then
                    seen_connections[$conn_key]=1
                    local domain=$(check_domain "$remote_ip")

                    if is_suspicious "$domain"; then
                        echo -e "\n${RED}⚠️  SUSPICIOUS CONNECTION: $domain ($remote_ip:$remote_port)${NC}"
                    fi
                fi
            done < <(ss -tunap 2>/dev/null | grep -E "node|npm|python" | grep ESTAB || true)
            sleep 0.5
        done
    ) &
    local monitor_pid=$!

    # Run the actual command
    eval "$cmd"
    local exit_code=$?

    # Stop monitoring
    kill $monitor_pid 2>/dev/null || true
    wait $monitor_pid 2>/dev/null || true

    echo ""
    echo "========================================"
    echo -e "Command exited with code: $exit_code"

    return $exit_code
}

# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------
echo "========================================"
echo -e "${BLUE}npm Network Activity Monitor${NC}"
echo "========================================"
echo ""

if [[ $# -eq 0 ]]; then
    echo "Usage:"
    echo "  $0 npm install           # Monitor an npm command"
    echo "  $0 --watch [seconds]     # Continuous monitoring (default 60s)"
    echo ""
    exit 0
fi

if [[ "$1" == "--watch" ]]; then
    duration="${2:-60}"
    monitor_connections "$duration"
else
    run_monitored_command "$@"
fi

# Show summary if there were suspicious connections
if [[ -f "$LOG_FILE" ]] && [[ -s "$LOG_FILE" ]]; then
    echo ""
    echo -e "${RED}========================================"
    echo "SUSPICIOUS/UNKNOWN CONNECTIONS DETECTED"
    echo "========================================${NC}"
    cat "$LOG_FILE"
    echo ""
    echo "Review these connections carefully!"
fi
