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
# Usage: ./detect-canisterworm.sh [--scan-path /path] [--quick] [--format json|text]
#
# Exit codes:
#   0 - Clean, no indicators detected
#   1 - Warnings found, manual investigation recommended
#   2 - Critical IOCs found, immediate action required
# ==========================================================================

set -euo pipefail

# Source shared output library
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
source "$SCRIPT_DIR/lib/output.sh"

# Parse --format flag first, then re-set remaining args
eval "$(parse_format_flag "$@")"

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
            echo "  --format FORMAT   Output format: text (default) or json"
            echo "  --help, -h        Show this help message"
            exit 0
            ;;
        *)
            echo "Unknown option: $1"
            exit 1
            ;;
    esac
done

step_msg "========================================"
step_msg "${BLUE}CanisterWorm Detection Scanner${NC}"
step_msg "========================================"
step_msg "Scan path: $SCAN_PATH"
step_msg "Scan started: $(date)"
step_msg ""

# --------------------------------------------------------------------------
# [1/7] Check for systemd persistence (pgmon service)
# --------------------------------------------------------------------------
step_msg "${BLUE}[1/7] Checking for systemd persistence...${NC}"
pgmon_found=0

SYSTEMD_USER_DIR="$HOME/.config/systemd/user"
if [[ -f "$SYSTEMD_USER_DIR/pgmon.service" ]]; then
    contents=$(sed 's/^/  /' "$SYSTEMD_USER_DIR/pgmon.service" 2>/dev/null || echo "(unable to read)")
    finding "critical" "Found pgmon.service (CanisterWorm persistence)" \
        "Location: $SYSTEMD_USER_DIR/pgmon.service" "$contents"
    pgmon_found=1
fi

if command -v systemctl &> /dev/null; then
    if systemctl --user is-active pgmon &> /dev/null 2>&1; then
        status_info=$(systemctl --user status pgmon 2>/dev/null | head -5 || echo "(unable to get status)")
        finding "critical" "pgmon service is currently RUNNING" "$status_info"
        if [[ $pgmon_found -eq 0 ]]; then pgmon_found=1; fi
    fi

    if systemctl --user is-enabled pgmon &> /dev/null 2>&1; then
        finding "critical" "pgmon service is enabled (will start on boot)"
        if [[ $pgmon_found -eq 0 ]]; then pgmon_found=1; fi
    fi
fi

if [[ $pgmon_found -eq 0 ]]; then
    step_ok "No pgmon persistence found"
fi

# --------------------------------------------------------------------------
# [2/7] Check for Python backdoor processes
# --------------------------------------------------------------------------
step_msg "\n${BLUE}[2/7] Checking for suspicious Python processes...${NC}"
python_suspicious=0

if command -v pgrep &> /dev/null; then
    while IFS= read -r pid; do
        if [[ -z "$pid" ]]; then continue; fi

        cmdline=$(cat "/proc/$pid/cmdline" 2>/dev/null | tr '\0' ' ' || true)

        for canister in "${MALICIOUS_CANISTERS[@]}"; do
            if [[ "$cmdline" == *"$canister"* ]]; then
                finding "critical" "Python process $pid references malicious canister: $canister" \
                    "Command: $cmdline"
                python_suspicious=$((python_suspicious + 1))
            fi
        done

        if [[ -d "/proc/$pid/fd" ]]; then
            icp_conn=$(ss -tunap 2>/dev/null | grep "pid=$pid" | grep -iE "icp|canister|ic0\.app" || true)
            if [[ -n "$icp_conn" ]]; then
                finding "critical" "Python process $pid has ICP network connections" "$icp_conn"
                python_suspicious=$((python_suspicious + 1))
            fi
        fi
    done < <(pgrep -x "python3\|python" 2>/dev/null || true)
fi

if [[ $python_suspicious -eq 0 ]]; then
    step_ok "No suspicious Python processes detected"
fi

# --------------------------------------------------------------------------
# [3/7] Scan for ICP canister references in files
# --------------------------------------------------------------------------
step_msg "\n${BLUE}[3/7] Scanning for ICP canister C2 references...${NC}"

if $QUICK_MODE; then
    step_msg "  ${YELLOW}(Quick mode - scanning npm/node_modules paths only)${NC}"
    CANISTER_SCAN_DIRS=("$SCAN_PATH/node_modules" "$HOME/.npm" "$HOME/.nvm")
else
    step_msg "  ${YELLOW}(Full scan - this may take several minutes)${NC}"
    CANISTER_SCAN_DIRS=("$SCAN_PATH")
fi

canister_refs=0
for canister_id in "${MALICIOUS_CANISTERS[@]}"; do
    for scan_dir in "${CANISTER_SCAN_DIRS[@]}"; do
        if [[ -d "$scan_dir" ]]; then
            count=$(
                set +o pipefail
                grep -rl "$canister_id" "$scan_dir" 2>/dev/null | wc -l | tr -d '[:space:]'
            ) || true
            count=${count:-0}
            if [[ -n "$count" && "$count" -gt 0 ]] 2>/dev/null; then
                files=$(
                    set +o pipefail
                    grep -rl "$canister_id" "$scan_dir" 2>/dev/null | head -10
                ) || true
                finding "critical" "Found $count files referencing canister $canister_id in $scan_dir" $files
                canister_refs=$((canister_refs + count))
            fi
        fi
    done
done

# Check for generic ICP communication patterns
icp_warnings=0
for scan_dir in "${CANISTER_SCAN_DIRS[@]}"; do
    if [[ -d "$scan_dir" ]]; then
        count=$(
            set +o pipefail
            grep -rlE "ic0\.app|icp0\.io|raw\.icp0\.io|internetcomputer\.org/api" "$scan_dir" 2>/dev/null | \
                grep -v "node_modules/.package-lock.json" | wc -l | tr -d '[:space:]'
        ) || true
        count=${count:-0}
        if [[ -n "$count" && "$count" -gt 0 ]] 2>/dev/null; then
            files=$(
                set +o pipefail
                grep -rlE "ic0\.app|icp0\.io|raw\.icp0\.io|internetcomputer\.org/api" "$scan_dir" 2>/dev/null | \
                    grep -v "node_modules/.package-lock.json" | head -10
            ) || true
            finding "warning" "Found $count files referencing ICP infrastructure in $scan_dir" $files
            icp_warnings=$((icp_warnings + count))
        fi
    fi
done

if [[ $canister_refs -eq 0 && $icp_warnings -eq 0 ]]; then
    step_ok "No ICP canister references found"
fi

# --------------------------------------------------------------------------
# [4/7] Check for compromised packages
# --------------------------------------------------------------------------
step_msg "\n${BLUE}[4/7] Checking for known compromised packages...${NC}"
compromised_found=0

for scope in "${COMPROMISED_SCOPES[@]}"; do
    scope_dir="$SCAN_PATH/node_modules/$scope"
    if [[ -d "$scope_dir" ]]; then
        pkgs=$(ls "$scope_dir" 2>/dev/null || echo "(unable to list)")
        finding "critical" "Found compromised scope: $scope" "$pkgs"
        compromised_found=$((compromised_found + 1))
    fi
done

for pkg in "${COMPROMISED_PACKAGES[@]}"; do
    pkg_dir="$SCAN_PATH/node_modules/$pkg"
    if [[ -d "$pkg_dir" ]]; then
        finding "critical" "Found compromised package: $pkg"
        compromised_found=$((compromised_found + 1))
    fi
done

# Check lockfiles
for lockfile in "package-lock.json" "yarn.lock" "pnpm-lock.yaml"; do
    if [[ -f "$SCAN_PATH/$lockfile" ]]; then
        for scope in "${COMPROMISED_SCOPES[@]}"; do
            if grep -q "$scope" "$SCAN_PATH/$lockfile" 2>/dev/null; then
                finding "warning" "Lockfile $lockfile references scope $scope"
            fi
        done
        for pkg in "${COMPROMISED_PACKAGES[@]}"; do
            if grep -q "$pkg" "$SCAN_PATH/$lockfile" 2>/dev/null; then
                finding "warning" "Lockfile $lockfile references package $pkg"
            fi
        done
    fi
done

if [[ $compromised_found -eq 0 && $_WARNINGS -eq 0 ]]; then
    step_ok "No known compromised packages found"
fi

# --------------------------------------------------------------------------
# [5/7] Check for malicious postinstall hooks
# --------------------------------------------------------------------------
step_msg "\n${BLUE}[5/7] Checking for suspicious postinstall hooks...${NC}"
postinstall_suspicious=0

while IFS= read -r -d '' pkg_json; do
    postinstall=$(grep -oP '"postinstall"\s*:\s*"\K[^"]*' "$pkg_json" 2>/dev/null || true)

    if [[ -z "$postinstall" ]]; then
        continue
    fi

    if echo "$postinstall" | grep -qEi 'python|curl.*\|.*sh|wget.*\|.*sh|base64.*-d|systemd|systemctl|\.service|eval\('; then
        pkg_dir=$(dirname "$pkg_json")
        pkg_name=$(basename "$pkg_dir")
        finding "critical" "Suspicious postinstall in $pkg_name" "Script: $postinstall"
        postinstall_suspicious=$((postinstall_suspicious + 1))
    fi
done < <(find "$SCAN_PATH" -path "*/node_modules/*/package.json" -print0 2>/dev/null)

if [[ $postinstall_suspicious -eq 0 ]]; then
    step_ok "No suspicious postinstall hooks found"
fi

# --------------------------------------------------------------------------
# [6/7] Check for npm token theft indicators
# --------------------------------------------------------------------------
step_msg "\n${BLUE}[6/7] Checking for npm token theft indicators...${NC}"

if [[ -f "$HOME/.npmrc" ]]; then
    npmrc_mtime=$(stat -c %Y "$HOME/.npmrc" 2>/dev/null || stat -f %m "$HOME/.npmrc" 2>/dev/null || echo "0")
    now=$(date +%s)
    age_hours=$(( (now - npmrc_mtime) / 3600 ))

    if [[ $age_hours -lt 24 ]]; then
        finding "warning" ".npmrc was modified within the last 24 hours ($age_hours hours ago)"
    fi

    token_lines=$(grep -c "//.*:_authToken=" "$HOME/.npmrc" 2>/dev/null || echo "0")
    token_lines=$(echo "$token_lines" | tr -d '[:space:]')
    if [[ "$token_lines" -gt 2 ]]; then
        finding "warning" ".npmrc contains $token_lines auth tokens (review for unauthorized entries)"
    fi
fi

# Check for npm token files in unexpected locations
while IFS= read -r -d '' token_file; do
    if [[ "$token_file" == "$HOME/.npmrc" ]]; then continue; fi
    if echo "$token_file" | grep -qE "node_modules|\.npm/_"; then continue; fi

    if grep -q "_authToken\|npm_token\|NPM_TOKEN" "$token_file" 2>/dev/null; then
        finding "warning" "Found npm token reference in unexpected location: $token_file"
    fi
done < <(find "$SCAN_PATH" -maxdepth 4 -type f -name ".npmrc" -print0 2>/dev/null)

if command -v npm &> /dev/null; then
    token_count=$(npm token list 2>/dev/null | grep -c "token" || echo "0")
    token_count=$(echo "$token_count" | tr -d '[:space:]')
    token_count=${token_count:-0}
    if [[ -n "$token_count" && "$token_count" -gt 0 ]] 2>/dev/null; then
        finding "info" "Found $token_count npm tokens - review with 'npm token list'" \
            "CanisterWorm harvests tokens for self-propagation."
    fi
fi

# --------------------------------------------------------------------------
# [7/7] Check active network connections for C2
# --------------------------------------------------------------------------
step_msg "\n${BLUE}[7/7] Checking active network connections for C2 activity...${NC}"

if command -v ss &> /dev/null; then
    python_conns=$(ss -tunap 2>/dev/null | grep -E "python|pgmon" | grep ESTAB || true)

    if [[ -n "$python_conns" ]]; then
        finding "warning" "Found active Python/pgmon network connections" "$python_conns"

        if echo "$python_conns" | grep -qiE "ic0\.app|icp|canister"; then
            finding "critical" "Connection to ICP canister infrastructure detected!"
        fi
    fi

    if command -v lsof &> /dev/null; then
        periodic_python=$(lsof -i -nP 2>/dev/null | grep -E "python.*ESTABLISHED" | head -5 || true)
        if [[ -n "$periodic_python" ]]; then
            finding "info" "Active Python network connections" "$periodic_python"
        fi
    fi
else
    step_ok "No suspicious C2 connections detected"
fi

# --------------------------------------------------------------------------
# Summary
# --------------------------------------------------------------------------
step_msg ""
step_msg "========================================"
step_msg "SCAN COMPLETE"
step_msg "========================================"
step_msg "Scan finished: $(date)"
step_msg ""

_exit_code=0
if [[ $_CRITICAL -gt 0 ]]; then
    _exit_code=2
elif [[ $_WARNINGS -gt 0 ]]; then
    _exit_code=1
fi

if [[ "$OUTPUT_FORMAT" == "text" ]]; then
    if [[ $_CRITICAL -gt 0 ]]; then
        echo -e "${RED}CRITICAL: $_CRITICAL confirmed CanisterWorm indicators found!${NC}"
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
    elif [[ $_WARNINGS -gt 0 ]]; then
        echo -e "${YELLOW}WARNING: $_WARNINGS suspicious items found${NC}"
        echo "Manual investigation recommended."
        echo "Run the other scanners too: ./detect-shai-hulud.sh ./detect-glassworm.sh"
    else
        echo -e "${GREEN}All clean - no CanisterWorm indicators detected${NC}"
        echo "Consider also running: ./detect-shai-hulud.sh ./detect-glassworm.sh"
    fi
fi

output_results "detect-canisterworm" "$SCAN_PATH" || _exit_code=$?

exit $_exit_code
