#!/bin/bash
# ==========================================================================
# Shai-Hulud 2.0 Worm Detection Script
# ==========================================================================
# Detects indicators of compromise (IOCs) for the Shai-Hulud 2.0 npm worm
# that emerged in November 2025.
#
# Sources:
#   - Datadog Security Labs
#   - Wiz Research
#   - Unit42 (Palo Alto Networks)
#   - Elastic Security
#
# Usage: ./detect-shai-hulud.sh [--scan-path /path] [--quick] [--format json|text]
#
# Exit codes:
#   0 - Clean, no malware detected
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
            echo "Scans for Shai-Hulud 2.0 npm worm indicators of compromise."
            echo ""
            echo "Options:"
            echo "  --scan-path PATH  Directory to scan (default: \$HOME)"
            echo "  --quick           Quick scan (skips large cache directories)"
            echo "  --format FORMAT   Output format: text (default) or json"
            echo "  --help, -h        Show this help message"
            echo ""
            echo "Note: Full scan may take 10-15 minutes. Use --quick for faster"
            echo "      but less thorough scanning."
            exit 0
            ;;
        *)
            echo "Unknown option: $1"
            exit 1
            ;;
    esac
done

# Known malicious file hashes (SHA256)
# setup_bun.js
HASH_SETUP_BUN="a3894003ad1d293ba96d77881ccd2071446dc3f65f434669b49b3da92421901a"

# bun_environment.js variants
declare -a KNOWN_HASHES=(
    "a3894003ad1d293ba96d77881ccd2071446dc3f65f434669b49b3da92421901a"
    "62ee164b9b306250c1172583f138c9614139264f889fa99614903c12755468d0"
    "cbb9bc5a8496243e02f3cc080efbe3e4a1430ba0671f2e43a202bf45b05479cd"
    "f099c5d9ec417d4445a0328ac0ada9cde79fc37410914103ae9c609cbc0ee068"
    "f1df4896244500671eb4aa63ebb48ea11cee196fafaa0e9874e17b24ac053c02"
    "9d59fd0bcc14b671079824c704575f201b74276238dc07a9c12a93a84195648a"
    "e0250076c1d2ac38777ea8f542431daf61fcbaab0ca9c196614b28065ef5b918"
)

# Function to check if a hash matches known malware
check_hash() {
    local file_hash="$1"
    for known in "${KNOWN_HASHES[@]}"; do
        if [[ "$file_hash" == "$known" ]]; then
            return 0
        fi
    done
    return 1
}

step_msg "========================================"
step_msg "${BLUE}Shai-Hulud 2.0 Worm Detection Scanner${NC}"
step_msg "========================================"
step_msg "Scan path: $SCAN_PATH"
step_msg "Scan started: $(date)"
step_msg ""

# --------------------------------------------------------------------------
# [1/7] Scan for malicious files by name
# --------------------------------------------------------------------------
step_msg "${BLUE}[1/7] Scanning for malicious files...${NC}"
step1_found=0
for pattern in "setup_bun.js" "bun_environment.js"; do
    while IFS= read -r -d '' file; do
        # Verify hash
        hash_info=""
        if command -v sha256sum &> /dev/null; then
            file_hash=$(sha256sum "$file" 2>/dev/null | cut -d' ' -f1)
            if check_hash "$file_hash"; then
                hash_info="CONFIRMED hash match: $file_hash"
            else
                hash_info="Unknown variant hash: $file_hash"
            fi
        fi
        finding "critical" "Found malicious file: $file" "$hash_info"
        step1_found=$((step1_found + 1))
    done < <(find "$SCAN_PATH" -type f -name "$pattern" -print0 2>/dev/null)
done

if [[ $step1_found -eq 0 ]]; then
    step_ok "No malicious files found"
fi

# --------------------------------------------------------------------------
# [2/7] Check for malware installation directory
# --------------------------------------------------------------------------
step_msg "\n${BLUE}[2/7] Checking for malware installation directory...${NC}"
if [[ -d "$HOME/.dev-env" ]]; then
    dir_contents=$(ls -la "$HOME/.dev-env/" 2>/dev/null || echo "(unable to list)")
    finding "warning" "Found $HOME/.dev-env/ (malware runner directory)" "$dir_contents"
else
    step_ok "No .dev-env directory found"
fi

# --------------------------------------------------------------------------
# [3/7] Scan caches for suspicious strings
# --------------------------------------------------------------------------
step_msg "\n${BLUE}[3/7] Scanning caches for suspicious strings...${NC}"

if $QUICK_MODE; then
    step_msg "  ${YELLOW}(Quick mode - scanning npm/nvm/yarn/pnpm only)${NC}"
    CACHE_DIRS=("$HOME/.npm" "$HOME/.nvm" "$HOME/.yarn" "$HOME/.pnpm-store")
else
    step_msg "  ${YELLOW}(Full scan - this may take 10-15 minutes)${NC}"
    CACHE_DIRS=("$HOME/.cache" "$HOME/.npm" "$HOME/.nvm" "$HOME/.yarn" "$HOME/.pnpm-store")
fi

for cache_dir in "${CACHE_DIRS[@]}"; do
    if [[ -d "$cache_dir" ]]; then
        step_msg "  Scanning $cache_dir..."
        count=$(
            set +o pipefail
            grep -rl "shai-hulud\|Second Coming\|trufflehog.*github" "$cache_dir" 2>/dev/null | \
                wc -l | tr -d '[:space:]'
        ) || true
        count=${count:-0}
        if [[ -n "$count" && "$count" -gt 0 ]] 2>/dev/null; then
            files=$(
                set +o pipefail
                grep -rl "shai-hulud\|Second Coming\|trufflehog.*github" "$cache_dir" 2>/dev/null | head -10
            ) || true
            finding "warning" "Found $count suspicious files in $cache_dir" $files
        else
            step_ok "$cache_dir clean"
        fi
    fi
done

# --------------------------------------------------------------------------
# [4/7] Check for suspicious preinstall scripts
# --------------------------------------------------------------------------
step_msg "\n${BLUE}[4/7] Checking for suspicious preinstall scripts...${NC}"
preinstall_count=0

while IFS= read -r -d '' pkg_json; do
    if grep -q '"preinstall".*setup_bun\|"preinstall".*bun_environment' "$pkg_json" 2>/dev/null; then
        script_content=$(grep -A2 '"preinstall"' "$pkg_json" 2>/dev/null || echo "(unable to read)")
        finding "critical" "Suspicious preinstall in: $pkg_json" "$script_content"
        preinstall_count=$((preinstall_count + 1))
    fi
done < <(find "$SCAN_PATH" -path "*/node_modules/*/package.json" -print0 2>/dev/null)

if [[ $preinstall_count -eq 0 ]]; then
    step_ok "No suspicious preinstall scripts found"
fi

# --------------------------------------------------------------------------
# [5/7] Check GitHub for compromised repositories
# --------------------------------------------------------------------------
step_msg "\n${BLUE}[5/7] Checking GitHub for compromised repositories...${NC}"
if command -v gh &> /dev/null; then
    if gh auth status &> /dev/null 2>&1; then
        compromised_repos=$(gh repo list --json name,description -q \
            '.[] | select(.description != null) | select(.description | test("Second Coming|Shai.Hulud"; "i")) | .name' 2>/dev/null | wc -l || echo 0)
        compromised_repos=${compromised_repos:-0}
        if [[ $compromised_repos -gt 0 ]]; then
            repo_names=$(gh repo list --json name,description -q \
                '.[] | select(.description != null) | select(.description | test("Second Coming|Shai.Hulud"; "i")) | .name' 2>/dev/null || true)
            finding "critical" "Found $compromised_repos repos with malware markers" $repo_names
        else
            step_ok "No compromised repos found in your account"
        fi
    else
        step_msg "  ${YELLOW}SKIPPED: gh CLI not authenticated (run 'gh auth login')${NC}"
    fi
else
    step_msg "  ${YELLOW}SKIPPED: gh CLI not installed${NC}"
fi

# --------------------------------------------------------------------------
# [6/7] Check for credential exfiltration artifacts
# --------------------------------------------------------------------------
step_msg "\n${BLUE}[6/7] Checking for credential exfiltration artifacts...${NC}"
exfil_count=0

for exfil_file in "contents.json" "environment.json" "cloud.json"; do
    while IFS= read -r -d '' file; do
        if grep -q "token\|password\|secret\|api_key\|apikey" "$file" 2>/dev/null; then
            finding "warning" "Potential exfil artifact: $file"
            exfil_count=$((exfil_count + 1))
        fi
    done < <(find "$SCAN_PATH" -maxdepth 4 -type f -name "$exfil_file" -print0 2>/dev/null)
done

if [[ $exfil_count -eq 0 ]]; then
    step_ok "No exfiltration artifacts found"
fi

# --------------------------------------------------------------------------
# [7/7] Check npm token and recent activity
# --------------------------------------------------------------------------
step_msg "\n${BLUE}[7/7] Checking npm configuration...${NC}"
if command -v npm &> /dev/null; then
    ignore_scripts=$(npm config get ignore-scripts 2>/dev/null || echo "false")
    if [[ "$ignore_scripts" == "true" ]]; then
        step_ok "ignore-scripts is enabled"
    else
        finding "info" "Consider enabling 'npm config set ignore-scripts true'"
    fi

    token_count=$(npm token list 2>/dev/null | grep -c "token" || echo "0")
    token_count=$(echo "$token_count" | tr -d '[:space:]')
    token_count=${token_count:-0}
    if [[ -n "$token_count" && "$token_count" -gt 0 ]] 2>/dev/null; then
        finding "info" "Found $token_count npm tokens - review with 'npm token list'"
    fi
else
    step_msg "  ${YELLOW}SKIPPED: npm not installed${NC}"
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
        echo -e "${RED}CRITICAL: $_CRITICAL confirmed malware indicators found!${NC}"
        echo ""
        echo "IMMEDIATE ACTIONS REQUIRED:"
        echo "  1. Disconnect from network immediately"
        echo "  2. Revoke ALL npm tokens:"
        echo "     npm token list && npm token revoke <token-id>"
        echo "  3. Revoke ALL GitHub PATs:"
        echo "     https://github.com/settings/tokens"
        echo "  4. Rotate SSH keys"
        echo "  5. Check for unauthorized npm publishes:"
        echo "     npm access ls-packages"
        echo "  6. Review GitHub for unauthorized repos/commits"
        echo "  7. Consider credential rotation for cloud providers"
        echo ""
    elif [[ $_WARNINGS -gt 0 ]]; then
        echo -e "${YELLOW}WARNING: $_WARNINGS suspicious items found${NC}"
        echo "Manual investigation recommended."
    else
        echo -e "${GREEN}All clean - no worm artifacts detected${NC}"
        echo ""
        echo "TIP: Also run ./detect-canisterworm.sh and ./detect-glassworm.sh"
    fi
fi

output_results "detect-shai-hulud" "$SCAN_PATH" || _exit_code=$?

exit $_exit_code
