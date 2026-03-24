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
# Usage: ./detect-shai-hulud.sh [--scan-path /path/to/scan]
#
# Exit codes:
#   0 - Clean, no malware detected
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

echo "========================================"
echo -e "${BLUE}Shai-Hulud 2.0 Worm Detection Scanner${NC}"
echo "========================================"
echo "Scan path: $SCAN_PATH"
echo "Scan started: $(date)"
echo ""

# --------------------------------------------------------------------------
# [1/7] Scan for malicious files by name
# --------------------------------------------------------------------------
echo -e "${BLUE}[1/7] Scanning for malicious files...${NC}"
for pattern in "setup_bun.js" "bun_environment.js"; do
    while IFS= read -r -d '' file; do
        echo -e "  ${RED}CRITICAL: Found malicious file: $file${NC}"
        CRITICAL=$((CRITICAL + 1))

        # Verify hash
        if command -v sha256sum &> /dev/null; then
            file_hash=$(sha256sum "$file" 2>/dev/null | cut -d' ' -f1)
            if check_hash "$file_hash"; then
                echo -e "    ${RED}CONFIRMED: Hash matches known malware${NC}"
                echo "    Hash: $file_hash"
            else
                echo -e "    ${YELLOW}Hash does not match known variants (may be new variant)${NC}"
                echo "    Hash: $file_hash"
            fi
        fi
    done < <(find "$SCAN_PATH" -type f -name "$pattern" -print0 2>/dev/null)
done

if [[ $CRITICAL -eq 0 ]]; then
    echo -e "  ${GREEN}OK: No malicious files found${NC}"
fi

# --------------------------------------------------------------------------
# [2/7] Check for malware installation directory
# --------------------------------------------------------------------------
echo -e "\n${BLUE}[2/7] Checking for malware installation directory...${NC}"
if [[ -d "$HOME/.dev-env" ]]; then
    echo -e "  ${RED}WARNING: Found $HOME/.dev-env/ (malware runner directory)${NC}"
    ls -la "$HOME/.dev-env/" 2>/dev/null || true
    FOUND=$((FOUND + 1))
else
    echo -e "  ${GREEN}OK: No .dev-env directory found${NC}"
fi

# --------------------------------------------------------------------------
# [3/7] Scan caches for suspicious strings
# --------------------------------------------------------------------------
echo -e "\n${BLUE}[3/7] Scanning caches for suspicious strings...${NC}"

if $QUICK_MODE; then
    echo -e "  ${YELLOW}(Quick mode - scanning npm/nvm/yarn/pnpm only)${NC}"
    CACHE_DIRS=("$HOME/.npm" "$HOME/.nvm" "$HOME/.yarn" "$HOME/.pnpm-store")
else
    echo -e "  ${YELLOW}(Full scan - this may take 10-15 minutes)${NC}"
    CACHE_DIRS=("$HOME/.cache" "$HOME/.npm" "$HOME/.nvm" "$HOME/.yarn" "$HOME/.pnpm-store")
fi
suspicious=0

for cache_dir in "${CACHE_DIRS[@]}"; do
    if [[ -d "$cache_dir" ]]; then
        echo -e "  Scanning $cache_dir..."
        # Thorough recursive scan - security over speed
        # Use subshell to isolate pipefail issues
        count=$(
            set +o pipefail
            grep -rl "shai-hulud\|Second Coming\|trufflehog.*github" "$cache_dir" 2>/dev/null | \
                wc -l | tr -d '[:space:]'
        ) || true
        count=${count:-0}
        if [[ -n "$count" && "$count" -gt 0 ]] 2>/dev/null; then
            echo -e "  ${YELLOW}WARNING: Found $count suspicious files in $cache_dir${NC}"
            (
                set +o pipefail
                grep -rl "shai-hulud\|Second Coming\|trufflehog.*github" "$cache_dir" 2>/dev/null | head -10
            ) || true
            suspicious=$((suspicious + count))
        else
            echo -e "  ${GREEN}OK: $cache_dir clean${NC}"
        fi
    fi
done

if [[ $suspicious -gt 0 ]]; then
    FOUND=$((FOUND + suspicious))
else
    echo -e "  ${GREEN}OK: No suspicious strings in caches${NC}"
fi

# --------------------------------------------------------------------------
# [4/7] Check for suspicious preinstall scripts
# --------------------------------------------------------------------------
echo -e "\n${BLUE}[4/7] Checking for suspicious preinstall scripts...${NC}"
preinstall_count=0

while IFS= read -r -d '' pkg_json; do
    if grep -q '"preinstall".*setup_bun\|"preinstall".*bun_environment' "$pkg_json" 2>/dev/null; then
        echo -e "  ${RED}CRITICAL: Suspicious preinstall in: $pkg_json${NC}"
        grep -A2 '"preinstall"' "$pkg_json" 2>/dev/null || true
        preinstall_count=$((preinstall_count + 1))
    fi
done < <(find "$SCAN_PATH" -path "*/node_modules/*/package.json" -print0 2>/dev/null)

if [[ $preinstall_count -gt 0 ]]; then
    CRITICAL=$((CRITICAL + preinstall_count))
else
    echo -e "  ${GREEN}OK: No suspicious preinstall scripts found${NC}"
fi

# --------------------------------------------------------------------------
# [5/7] Check GitHub for compromised repositories
# --------------------------------------------------------------------------
echo -e "\n${BLUE}[5/7] Checking GitHub for compromised repositories...${NC}"
if command -v gh &> /dev/null; then
    if gh auth status &> /dev/null 2>&1; then
        compromised_repos=$(gh repo list --json name,description -q \
            '.[] | select(.description != null) | select(.description | test("Second Coming|Shai.Hulud"; "i")) | .name' 2>/dev/null | wc -l || echo 0)
        compromised_repos=${compromised_repos:-0}
        if [[ $compromised_repos -gt 0 ]]; then
            echo -e "  ${RED}CRITICAL: Found $compromised_repos repos with malware markers!${NC}"
            gh repo list --json name,description -q \
                '.[] | select(.description != null) | select(.description | test("Second Coming|Shai.Hulud"; "i")) | .name' 2>/dev/null
            CRITICAL=$((CRITICAL + compromised_repos))
        else
            echo -e "  ${GREEN}OK: No compromised repos found in your account${NC}"
        fi
    else
        echo -e "  ${YELLOW}SKIPPED: gh CLI not authenticated (run 'gh auth login')${NC}"
    fi
else
    echo -e "  ${YELLOW}SKIPPED: gh CLI not installed${NC}"
fi

# --------------------------------------------------------------------------
# [6/7] Check for credential exfiltration artifacts
# --------------------------------------------------------------------------
echo -e "\n${BLUE}[6/7] Checking for credential exfiltration artifacts...${NC}"
exfil_count=0

for exfil_file in "contents.json" "environment.json" "cloud.json"; do
    while IFS= read -r -d '' file; do
        # Check if file contains credential-like data
        if grep -q "token\|password\|secret\|api_key\|apikey" "$file" 2>/dev/null; then
            echo -e "  ${YELLOW}WARNING: Potential exfil artifact: $file${NC}"
            exfil_count=$((exfil_count + 1))
        fi
    done < <(find "$SCAN_PATH" -maxdepth 4 -type f -name "$exfil_file" -print0 2>/dev/null)
done

if [[ $exfil_count -gt 0 ]]; then
    FOUND=$((FOUND + exfil_count))
else
    echo -e "  ${GREEN}OK: No exfiltration artifacts found${NC}"
fi

# --------------------------------------------------------------------------
# [7/7] Check npm token and recent activity
# --------------------------------------------------------------------------
echo -e "\n${BLUE}[7/7] Checking npm configuration...${NC}"
if command -v npm &> /dev/null; then
    # Check if ignore-scripts is enabled
    ignore_scripts=$(npm config get ignore-scripts 2>/dev/null || echo "false")
    if [[ "$ignore_scripts" == "true" ]]; then
        echo -e "  ${GREEN}OK: ignore-scripts is enabled${NC}"
    else
        echo -e "  ${YELLOW}RECOMMENDATION: Consider enabling 'npm config set ignore-scripts true'${NC}"
    fi

    # Check for tokens
    token_count=$(npm token list 2>/dev/null | grep -c "token" || echo "0")
    token_count=$(echo "$token_count" | tr -d '[:space:]')
    token_count=${token_count:-0}
    if [[ -n "$token_count" && "$token_count" -gt 0 ]] 2>/dev/null; then
        echo -e "  ${YELLOW}INFO: Found $token_count npm tokens - review with 'npm token list'${NC}"
    fi
else
    echo -e "  ${YELLOW}SKIPPED: npm not installed${NC}"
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
    echo -e "${RED}🚨 CRITICAL: $CRITICAL confirmed malware indicators found!${NC}"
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
    exit 2
elif [[ $FOUND -gt 0 ]]; then
    echo -e "${YELLOW}⚠️  WARNING: $FOUND suspicious items found${NC}"
    echo "Manual investigation recommended."
    exit 1
else
    echo -e "${GREEN}✅ All clean - no worm artifacts detected${NC}"
    echo ""
    echo "TIP: Also run ./detect-canisterworm.sh to check for the"
    echo "     CanisterWorm supply chain attack (March 2026)."
    exit 0
fi
