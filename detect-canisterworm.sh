#!/bin/bash
# ==========================================================================
# CanisterWorm Detection Script
# ==========================================================================
# Detects indicators of compromise (IOCs) for the CanisterWorm npm supply
# chain attack (March 2026) attributed to TeamPCP.
#
# CanisterWorm exploits stolen npm tokens to inject postinstall hooks,
# deploys Python backdoors with systemd persistence, and uses Internet
# Computer (ICP) blockchain canisters as decentralized C2 infrastructure.
#
# Sources:
#   - The Hacker News (March 2026)
#   - Charlie Eriksen (security researcher)
#
# Usage: ./detect-canisterworm.sh [--scan-path /path/to/scan] [--quick]
#
# Exit codes:
#   0 - Clean, no indicators detected
#   1 - Warnings found, manual investigation recommended
#   2 - Critical IOCs found, immediate action required
# ==========================================================================

set -euo pipefail

# Colors for output
RED='\033[0;31m'
YELLOW='\033[1;33m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Counters
FOUND=0
CRITICAL=0

# Default scan path and mode
SCAN_PATH="$HOME"
QUICK_MODE=false

# Known compromised package scopes and packages
COMPROMISED_SCOPES=(
    "@EmilGroup"
    "@opengov"
)

COMPROMISED_PACKAGES=(
    "@teale.io/eslint-config"
    "@airtm/uuid-base32"
    "@pypestream/floating-ui-dom"
)

# Known malicious ICP canister IDs used for C2
MALICIOUS_CANISTERS=(
    "tdtqy-oyaaa-aaaae-af2dq-cai"
)

# Parse arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        --scan-path)
            SCAN_PATH="$2"
            shift 2
            ;;
        --quick)
            QUICK_MODE=true
            shift
            ;;
        --help|-h)
            echo "Usage: $0 [OPTIONS]"
            echo ""
            echo "Scans for CanisterWorm npm supply chain attack indicators."
            echo ""
            echo "Options:"
            echo "  --scan-path PATH  Directory to scan (default: \$HOME)"
            echo "  --quick           Quick scan (skips deep file scanning)"
            echo "  --help, -h        Show this help message"
            exit 0
            ;;
        *)
            echo "Unknown option: $1"
            exit 1
            ;;
    esac
done

echo "========================================"
echo -e "${BLUE}CanisterWorm Detection Scanner${NC}"
echo "========================================"
echo "Scan path: $SCAN_PATH"
echo "Scan started: $(date)"
echo ""

# --------------------------------------------------------------------------
# [1/7] Check for systemd persistence (pgmon service)
# --------------------------------------------------------------------------
echo -e "${BLUE}[1/7] Checking for systemd persistence...${NC}"
pgmon_found=0

SYSTEMD_USER_DIR="$HOME/.config/systemd/user"
if [[ -f "$SYSTEMD_USER_DIR/pgmon.service" ]]; then
    echo -e "  ${RED}CRITICAL: Found pgmon.service (CanisterWorm persistence)${NC}"
    echo "  Location: $SYSTEMD_USER_DIR/pgmon.service"
    echo "  Contents:"
    sed 's/^/    /' "$SYSTEMD_USER_DIR/pgmon.service" 2>/dev/null || true
    pgmon_found=1
    CRITICAL=$((CRITICAL + 1))
fi

# Also check if the service is active
if command -v systemctl &> /dev/null; then
    if systemctl --user is-active pgmon &> /dev/null 2>&1; then
        echo -e "  ${RED}CRITICAL: pgmon service is currently RUNNING${NC}"
        systemctl --user status pgmon 2>/dev/null | sed 's/^/    /' || true
        if [[ $pgmon_found -eq 0 ]]; then
            CRITICAL=$((CRITICAL + 1))
        fi
        pgmon_found=1
    fi

    # Check for enabled state
    if systemctl --user is-enabled pgmon &> /dev/null 2>&1; then
        echo -e "  ${RED}CRITICAL: pgmon service is enabled (will start on boot)${NC}"
        if [[ $pgmon_found -eq 0 ]]; then
            CRITICAL=$((CRITICAL + 1))
        fi
        pgmon_found=1
    fi
fi

if [[ $pgmon_found -eq 0 ]]; then
    echo -e "  ${GREEN}OK: No pgmon persistence found${NC}"
fi

# --------------------------------------------------------------------------
# [2/7] Check for Python backdoor processes
# --------------------------------------------------------------------------
echo -e "\n${BLUE}[2/7] Checking for suspicious Python processes...${NC}"
python_suspicious=0

# Look for python processes making periodic HTTPS calls (backdoor behavior)
if command -v pgrep &> /dev/null; then
    while IFS= read -r pid; do
        if [[ -z "$pid" ]]; then continue; fi

        # Get the command line
        cmdline=$(cat "/proc/$pid/cmdline" 2>/dev/null | tr '\0' ' ' || true)

        # Check for ICP canister references
        for canister in "${MALICIOUS_CANISTERS[@]}"; do
            if [[ "$cmdline" == *"$canister"* ]]; then
                echo -e "  ${RED}CRITICAL: Python process $pid references malicious canister: $canister${NC}"
                echo "  Command: $cmdline"
                python_suspicious=$((python_suspicious + 1))
            fi
        done

        # Check if it is connecting to ICP infrastructure
        if [[ -d "/proc/$pid/fd" ]]; then
            # Check open network connections for this process
            connections=$(ls -la "/proc/$pid/fd" 2>/dev/null | grep socket || true)
            if [[ -n "$connections" ]]; then
                # Check via ss for this specific PID
                icp_conn=$(ss -tunap 2>/dev/null | grep "pid=$pid" | grep -iE "icp|canister|ic0\.app" || true)
                if [[ -n "$icp_conn" ]]; then
                    echo -e "  ${RED}CRITICAL: Python process $pid has ICP network connections${NC}"
                    echo "$icp_conn" | sed 's/^/    /'
                    python_suspicious=$((python_suspicious + 1))
                fi
            fi
        fi
    done < <(pgrep -x "python3\|python" 2>/dev/null || true)
fi

if [[ $python_suspicious -gt 0 ]]; then
    CRITICAL=$((CRITICAL + python_suspicious))
else
    echo -e "  ${GREEN}OK: No suspicious Python processes detected${NC}"
fi

# --------------------------------------------------------------------------
# [3/7] Scan for ICP canister references in files
# --------------------------------------------------------------------------
echo -e "\n${BLUE}[3/7] Scanning for ICP canister C2 references...${NC}"
canister_refs=0

if $QUICK_MODE; then
    echo -e "  ${YELLOW}(Quick mode - scanning npm/node_modules paths only)${NC}"
    CANISTER_SCAN_DIRS=("$SCAN_PATH/node_modules" "$HOME/.npm" "$HOME/.nvm")
else
    echo -e "  ${YELLOW}(Full scan - this may take several minutes)${NC}"
    CANISTER_SCAN_DIRS=("$SCAN_PATH")
fi

for canister_id in "${MALICIOUS_CANISTERS[@]}"; do
    for scan_dir in "${CANISTER_SCAN_DIRS[@]}"; do
        if [[ -d "$scan_dir" ]]; then
            count=$(
                set +o pipefail
                grep -rl "$canister_id" "$scan_dir" 2>/dev/null | wc -l | tr -d '[:space:]'
            ) || true
            count=${count:-0}
            if [[ -n "$count" && "$count" -gt 0 ]] 2>/dev/null; then
                echo -e "  ${RED}CRITICAL: Found $count files referencing canister $canister_id in $scan_dir${NC}"
                (
                    set +o pipefail
                    grep -rl "$canister_id" "$scan_dir" 2>/dev/null | head -10
                ) | sed 's/^/    /' || true
                canister_refs=$((canister_refs + count))
            fi
        fi
    done
done

# Also check for generic ICP canister communication patterns
for scan_dir in "${CANISTER_SCAN_DIRS[@]}"; do
    if [[ -d "$scan_dir" ]]; then
        count=$(
            set +o pipefail
            grep -rlE "ic0\.app|icp0\.io|raw\.icp0\.io|internetcomputer\.org/api" "$scan_dir" 2>/dev/null | \
                grep -v "node_modules/.package-lock.json" | wc -l | tr -d '[:space:]'
        ) || true
        count=${count:-0}
        if [[ -n "$count" && "$count" -gt 0 ]] 2>/dev/null; then
            echo -e "  ${YELLOW}WARNING: Found $count files referencing ICP infrastructure in $scan_dir${NC}"
            (
                set +o pipefail
                grep -rlE "ic0\.app|icp0\.io|raw\.icp0\.io|internetcomputer\.org/api" "$scan_dir" 2>/dev/null | \
                    grep -v "node_modules/.package-lock.json" | head -10
            ) | sed 's/^/    /' || true
            FOUND=$((FOUND + count))
        fi
    fi
done

if [[ $canister_refs -gt 0 ]]; then
    CRITICAL=$((CRITICAL + canister_refs))
elif [[ $FOUND -eq 0 ]]; then
    echo -e "  ${GREEN}OK: No ICP canister references found${NC}"
fi

# --------------------------------------------------------------------------
# [4/7] Check for compromised packages
# --------------------------------------------------------------------------
echo -e "\n${BLUE}[4/7] Checking for known compromised packages...${NC}"
compromised_found=0

# Search in node_modules for affected scopes
for scope in "${COMPROMISED_SCOPES[@]}"; do
    scope_dir="$SCAN_PATH/node_modules/$scope"
    if [[ -d "$scope_dir" ]]; then
        echo -e "  ${RED}CRITICAL: Found compromised scope: $scope${NC}"
        ls "$scope_dir" 2>/dev/null | sed 's/^/    /'
        compromised_found=$((compromised_found + 1))
    fi
done

# Check for specific compromised packages
for pkg in "${COMPROMISED_PACKAGES[@]}"; do
    pkg_dir="$SCAN_PATH/node_modules/$pkg"
    if [[ -d "$pkg_dir" ]]; then
        echo -e "  ${RED}CRITICAL: Found compromised package: $pkg${NC}"
        compromised_found=$((compromised_found + 1))
    fi
done

# Also check lockfiles for references to compromised packages
for lockfile in "package-lock.json" "yarn.lock" "pnpm-lock.yaml"; do
    if [[ -f "$SCAN_PATH/$lockfile" ]]; then
        for scope in "${COMPROMISED_SCOPES[@]}"; do
            if grep -q "$scope" "$SCAN_PATH/$lockfile" 2>/dev/null; then
                echo -e "  ${YELLOW}WARNING: Lockfile $lockfile references scope $scope${NC}"
                FOUND=$((FOUND + 1))
            fi
        done
        for pkg in "${COMPROMISED_PACKAGES[@]}"; do
            if grep -q "$pkg" "$SCAN_PATH/$lockfile" 2>/dev/null; then
                echo -e "  ${YELLOW}WARNING: Lockfile $lockfile references package $pkg${NC}"
                FOUND=$((FOUND + 1))
            fi
        done
    fi
done

if [[ $compromised_found -gt 0 ]]; then
    CRITICAL=$((CRITICAL + compromised_found))
elif [[ $FOUND -eq 0 ]]; then
    echo -e "  ${GREEN}OK: No known compromised packages found${NC}"
fi

# --------------------------------------------------------------------------
# [5/7] Check for malicious postinstall hooks
# --------------------------------------------------------------------------
echo -e "\n${BLUE}[5/7] Checking for suspicious postinstall hooks...${NC}"
postinstall_suspicious=0

while IFS= read -r -d '' pkg_json; do
    # Extract the postinstall script content
    postinstall=$(grep -oP '"postinstall"\s*:\s*"\K[^"]*' "$pkg_json" 2>/dev/null || true)

    if [[ -z "$postinstall" ]]; then
        continue
    fi

    # Flag patterns commonly used by CanisterWorm
    # - Python execution
    # - Downloading and executing payloads
    # - Base64 decoding
    # - Writing to systemd directories
    if echo "$postinstall" | grep -qEi 'python|curl.*\|.*sh|wget.*\|.*sh|base64.*-d|systemd|systemctl|\.service|eval\('; then
        pkg_dir=$(dirname "$pkg_json")
        pkg_name=$(basename "$pkg_dir")
        echo -e "  ${RED}CRITICAL: Suspicious postinstall in $pkg_name${NC}"
        echo "    Script: $postinstall"
        postinstall_suspicious=$((postinstall_suspicious + 1))
    fi
done < <(find "$SCAN_PATH" -path "*/node_modules/*/package.json" -print0 2>/dev/null)

if [[ $postinstall_suspicious -gt 0 ]]; then
    CRITICAL=$((CRITICAL + postinstall_suspicious))
else
    echo -e "  ${GREEN}OK: No suspicious postinstall hooks found${NC}"
fi

# --------------------------------------------------------------------------
# [6/7] Check for npm token theft indicators
# --------------------------------------------------------------------------
echo -e "\n${BLUE}[6/7] Checking for npm token theft indicators...${NC}"
token_theft=0

# Check if .npmrc has been recently modified (possible token injection)
if [[ -f "$HOME/.npmrc" ]]; then
    npmrc_mtime=$(stat -c %Y "$HOME/.npmrc" 2>/dev/null || stat -f %m "$HOME/.npmrc" 2>/dev/null || echo "0")
    now=$(date +%s)
    age_hours=$(( (now - npmrc_mtime) / 3600 ))

    if [[ $age_hours -lt 24 ]]; then
        echo -e "  ${YELLOW}WARNING: .npmrc was modified within the last 24 hours ($age_hours hours ago)${NC}"
        FOUND=$((FOUND + 1))
    fi

    # Check for multiple auth tokens (could indicate injection)
    token_lines=$(grep -c "//.*:_authToken=" "$HOME/.npmrc" 2>/dev/null || echo "0")
    token_lines=$(echo "$token_lines" | tr -d '[:space:]')
    if [[ "$token_lines" -gt 2 ]]; then
        echo -e "  ${YELLOW}WARNING: .npmrc contains $token_lines auth tokens (review for unauthorized entries)${NC}"
        FOUND=$((FOUND + 1))
    fi
fi

# Check for npm token files in unexpected locations
while IFS= read -r -d '' token_file; do
    # Skip the expected .npmrc
    if [[ "$token_file" == "$HOME/.npmrc" ]]; then continue; fi
    if echo "$token_file" | grep -qE "node_modules|\.npm/_"; then continue; fi

    if grep -q "_authToken\|npm_token\|NPM_TOKEN" "$token_file" 2>/dev/null; then
        echo -e "  ${YELLOW}WARNING: Found npm token reference in unexpected location: $token_file${NC}"
        token_theft=$((token_theft + 1))
    fi
done < <(find "$SCAN_PATH" -maxdepth 4 -type f -name ".npmrc" -print0 2>/dev/null)

# Check for recently created npm tokens
if command -v npm &> /dev/null; then
    token_count=$(npm token list 2>/dev/null | grep -c "token" || echo "0")
    token_count=$(echo "$token_count" | tr -d '[:space:]')
    token_count=${token_count:-0}
    if [[ -n "$token_count" && "$token_count" -gt 0 ]] 2>/dev/null; then
        echo -e "  ${YELLOW}INFO: Found $token_count npm tokens - review with 'npm token list'${NC}"
        echo "  CanisterWorm harvests tokens for self-propagation."
        echo "  Rotate tokens if any compromise is suspected."
    fi
fi

if [[ $token_theft -gt 0 ]]; then
    FOUND=$((FOUND + token_theft))
elif [[ $FOUND -eq 0 ]]; then
    echo -e "  ${GREEN}OK: No token theft indicators found${NC}"
fi

# --------------------------------------------------------------------------
# [7/7] Check active network connections for C2
# --------------------------------------------------------------------------
echo -e "\n${BLUE}[7/7] Checking active network connections for C2 activity...${NC}"
c2_connections=0

if command -v ss &> /dev/null; then
    # Check for python processes with established outbound connections
    python_conns=$(ss -tunap 2>/dev/null | grep -E "python|pgmon" | grep ESTAB || true)

    if [[ -n "$python_conns" ]]; then
        echo -e "  ${YELLOW}WARNING: Found active Python/pgmon network connections:${NC}"
        echo "$python_conns" | sed 's/^/    /'
        c2_connections=$((c2_connections + 1))

        # Check if any connect to ICP infrastructure
        if echo "$python_conns" | grep -qiE "ic0\.app|icp|canister"; then
            echo -e "  ${RED}CRITICAL: Connection to ICP canister infrastructure detected!${NC}"
            CRITICAL=$((CRITICAL + 1))
        fi
    fi

    # Check for suspicious User-Agent patterns in connection metadata
    # CanisterWorm uses spoofed User-Agent headers with 50-minute intervals
    if command -v lsof &> /dev/null; then
        periodic_python=$(lsof -i -nP 2>/dev/null | grep -E "python.*ESTABLISHED" || true)
        if [[ -n "$periodic_python" ]]; then
            echo -e "  ${YELLOW}INFO: Active Python network connections:${NC}"
            echo "$periodic_python" | head -5 | sed 's/^/    /'
        fi
    fi
fi

if [[ $c2_connections -gt 0 ]]; then
    FOUND=$((FOUND + c2_connections))
else
    echo -e "  ${GREEN}OK: No suspicious C2 connections detected${NC}"
fi

# --------------------------------------------------------------------------
# Summary
# --------------------------------------------------------------------------
echo ""
echo "========================================"
echo "SCAN COMPLETE"
echo "========================================"
echo "Scan finished: $(date)"
echo ""

if [[ $CRITICAL -gt 0 ]]; then
    echo -e "${RED}CRITICAL: $CRITICAL confirmed CanisterWorm indicators found!${NC}"
    echo ""
    echo "IMMEDIATE ACTIONS REQUIRED:"
    echo "  1. Disconnect from network immediately"
    echo "  2. Stop the pgmon service:"
    echo "     systemctl --user stop pgmon"
    echo "     systemctl --user disable pgmon"
    echo "     rm ~/.config/systemd/user/pgmon.service"
    echo "  3. Kill suspicious Python processes:"
    echo "     pkill -f pgmon"
    echo "  4. Revoke ALL npm tokens:"
    echo "     npm token list && npm token revoke <token-id>"
    echo "  5. Rotate all credentials (npm, GitHub, cloud providers)"
    echo "  6. Audit your published packages for unauthorized versions:"
    echo "     npm access ls-packages"
    echo "  7. Check for unauthorized postinstall hooks in your packages"
    echo "  8. Report compromised packages to npm: npm@npmjs.com"
    echo ""
    echo "NOTE: CanisterWorm uses decentralized ICP canisters for C2."
    echo "The canister controller can push new payloads at any time."
    echo "Full credential rotation is essential even after cleanup."
    echo ""
    exit 2
elif [[ $FOUND -gt 0 ]]; then
    echo -e "${YELLOW}WARNING: $FOUND suspicious items found${NC}"
    echo "Manual investigation recommended."
    echo "Run the Shai-Hulud scanner too: ./detect-shai-hulud.sh"
    exit 1
else
    echo -e "${GREEN}All clean - no CanisterWorm indicators detected${NC}"
    echo "Consider also running: ./detect-shai-hulud.sh"
    exit 0
fi
