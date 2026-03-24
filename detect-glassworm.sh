#!/bin/bash
# ==========================================================================
# GlassWorm Detection Script
# ==========================================================================
# Detects indicators of compromise (IOCs) for the GlassWorm supply chain
# attack (March 2026) - a cross-ecosystem worm targeting npm, VS Code
# extensions, Open VSX, and GitHub repositories.
#
# GlassWorm uses invisible Unicode characters (Private Use Area) to encode
# payloads, Solana blockchain as a dead-drop C2, and Google Calendar as
# a fallback C2 channel. It deploys a multi-stage RAT that steals
# credentials, crypto wallets, SSH keys, and CI/CD tokens.
#
# Sources:
#   - Aikido Security (March 2026)
#   - Koi Security (initial discovery, October 2025)
#   - Truesec Research
#   - The Hacker News (March 2026)
#
# Usage: ./detect-glassworm.sh [--scan-path /path] [--quick] [--format json|text]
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

# Known compromised npm packages
COMPROMISED_NPM_PACKAGES=(
    "@aifabrix/miso-client"
    "@iflow-mcp/watercrawl-watercrawl-mcp"
)

# Known malicious VS Code extension IDs
MALICIOUS_EXTENSIONS=(
    "angular-studio.ng-angular-extension"
    "gvotcha.claude-code-extension"
    "mswincx.antigravity-cockpit"
    "turbobase.sql-turbo-tool"
    "quartz.quartz-markdown-editor"
)

# GlassWorm marker variable found in payloads
MARKER_VARIABLE="lzcdrtfxyqiplpd"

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
            echo "Scans for GlassWorm supply chain attack indicators."
            echo ""
            echo "Options:"
            echo "  --scan-path PATH    Directory to scan (default: \$HOME)"
            echo "  --quick             Quick scan (skips deep Unicode scanning)"
            echo "  --format FORMAT     Output format: text (default) or json"
            echo "  --help, -h          Show this help message"
            exit 0
            ;;
        *)
            echo "Unknown option: $1"
            exit 1
            ;;
    esac
done

step_msg "========================================"
step_msg "${BLUE}GlassWorm Detection Scanner${NC}"
step_msg "========================================"
step_msg "Scan path: $SCAN_PATH"
step_msg "Scan started: $(date)"
step_msg ""

# --------------------------------------------------------------------------
# [1/7] Scan for invisible Unicode payloads (PUA characters)
# --------------------------------------------------------------------------
step_msg "${BLUE}[1/7] Scanning for invisible Unicode payloads...${NC}"

# GlassWorm uses two Unicode ranges for encoding:
#   - Variation Selectors: U+FE00-U+FE0F (encoded as UTF-8: \xef\xb8\x80 - \xef\xb8\x8f)
#   - Variation Selectors Supplement: U+E0100-U+E01EF (UTF-8: \xf3\xa0\x84\x80 - \xf3\xa0\x87\xaf)
# These characters are invisible in all editors and terminals.

unicode_hits=0

if $QUICK_MODE; then
    step_msg "  ${YELLOW}(Quick mode - scanning node_modules JS files only)${NC}"
    UNICODE_SCAN_DIRS=("$SCAN_PATH/node_modules")
else
    step_msg "  ${YELLOW}(Full scan - checking all JS/TS files, may take several minutes)${NC}"
    UNICODE_SCAN_DIRS=("$SCAN_PATH")
fi

for scan_dir in "${UNICODE_SCAN_DIRS[@]}"; do
    if [[ -d "$scan_dir" ]]; then
        # Search for Variation Selector characters (U+FE00-U+FE0F) in JS/TS files
        # These are the UTF-8 byte sequences \xef\xb8\x80 through \xef\xb8\x8f
        count=$(
            set +o pipefail
            grep -rlP '[\x{FE00}-\x{FE0F}]' "$scan_dir" --include="*.js" --include="*.ts" --include="*.mjs" --include="*.cjs" 2>/dev/null | \
                grep -v "node_modules/.package-lock.json" | wc -l | tr -d '[:space:]'
        ) || true
        count=${count:-0}

        if [[ -n "$count" && "$count" -gt 0 ]] 2>/dev/null; then
            files=$(
                set +o pipefail
                grep -rlP '[\x{FE00}-\x{FE0F}]' "$scan_dir" --include="*.js" --include="*.ts" --include="*.mjs" --include="*.cjs" 2>/dev/null | \
                    grep -v "node_modules/.package-lock.json" | head -10
            ) || true
            finding "critical" "Found $count files with invisible Unicode (Variation Selectors) in $scan_dir" $files
            unicode_hits=$((unicode_hits + count))
        fi

        # Search for Variation Selectors Supplement (U+E0100-U+E01EF)
        count=$(
            set +o pipefail
            grep -rlP '[\x{E0100}-\x{E01EF}]' "$scan_dir" --include="*.js" --include="*.ts" --include="*.mjs" --include="*.cjs" 2>/dev/null | \
                grep -v "node_modules/.package-lock.json" | wc -l | tr -d '[:space:]'
        ) || true
        count=${count:-0}

        if [[ -n "$count" && "$count" -gt 0 ]] 2>/dev/null; then
            files=$(
                set +o pipefail
                grep -rlP '[\x{E0100}-\x{E01EF}]' "$scan_dir" --include="*.js" --include="*.ts" --include="*.mjs" --include="*.cjs" 2>/dev/null | \
                    grep -v "node_modules/.package-lock.json" | head -10
            ) || true
            finding "critical" "Found $count files with invisible Unicode (VS Supplement) in $scan_dir" $files
            unicode_hits=$((unicode_hits + count))
        fi
    fi
done

# Also check for the decode pattern used by GlassWorm
for scan_dir in "${UNICODE_SCAN_DIRS[@]}"; do
    if [[ -d "$scan_dir" ]]; then
        # GlassWorm decode pattern: w >= 0xFE00 && w <= 0xFE0F
        count=$(
            set +o pipefail
            grep -rlE '0xFE00.*0xFE0F|0xE0100.*0xE01EF' "$scan_dir" --include="*.js" --include="*.ts" 2>/dev/null | wc -l | tr -d '[:space:]'
        ) || true
        count=${count:-0}
        if [[ -n "$count" && "$count" -gt 0 ]] 2>/dev/null; then
            files=$(
                set +o pipefail
                grep -rlE '0xFE00.*0xFE0F|0xE0100.*0xE01EF' "$scan_dir" --include="*.js" --include="*.ts" 2>/dev/null | head -10
            ) || true
            finding "critical" "Found GlassWorm Unicode decoder pattern in $count files" $files
            unicode_hits=$((unicode_hits + count))
        fi
    fi
done

if [[ $unicode_hits -eq 0 ]]; then
    step_ok "No invisible Unicode payloads found"
fi

# --------------------------------------------------------------------------
# [2/7] Check for known compromised npm packages
# --------------------------------------------------------------------------
step_msg "\n${BLUE}[2/7] Checking for known compromised npm packages...${NC}"
compromised_found=0

for pkg in "${COMPROMISED_NPM_PACKAGES[@]}"; do
    pkg_dir="$SCAN_PATH/node_modules/$pkg"
    if [[ -d "$pkg_dir" ]]; then
        finding "critical" "Found compromised GlassWorm package: $pkg" "Location: $pkg_dir"
        compromised_found=$((compromised_found + 1))
    fi
done

# Check lockfiles too
for lockfile in "package-lock.json" "yarn.lock" "pnpm-lock.yaml"; do
    if [[ -f "$SCAN_PATH/$lockfile" ]]; then
        for pkg in "${COMPROMISED_NPM_PACKAGES[@]}"; do
            if grep -q "$pkg" "$SCAN_PATH/$lockfile" 2>/dev/null; then
                finding "warning" "Lockfile $lockfile references compromised package $pkg"
            fi
        done
    fi
done

if [[ $compromised_found -eq 0 && $_WARNINGS -eq 0 ]]; then
    step_ok "No known compromised GlassWorm packages found"
fi

# --------------------------------------------------------------------------
# [3/7] Check for malicious VS Code extensions
# --------------------------------------------------------------------------
step_msg "\n${BLUE}[3/7] Checking for malicious VS Code extensions...${NC}"
ext_found=0

# Check VS Code extensions directories
VSCODE_EXT_DIRS=(
    "$HOME/.vscode/extensions"
    "$HOME/.vscode-server/extensions"
    "$HOME/.vscode-insiders/extensions"
)

for ext_dir in "${VSCODE_EXT_DIRS[@]}"; do
    if [[ -d "$ext_dir" ]]; then
        for ext_id in "${MALICIOUS_EXTENSIONS[@]}"; do
            # Extension dirs are formatted as publisher.name-version
            ext_prefix="${ext_id}"
            matches=$(find "$ext_dir" -maxdepth 1 -type d -name "${ext_prefix}*" 2>/dev/null || true)
            if [[ -n "$matches" ]]; then
                finding "critical" "Found malicious VS Code extension: $ext_id" "Location: $matches"
                ext_found=$((ext_found + 1))
            fi
        done
    fi
done

# Check via code CLI if available
if command -v code &> /dev/null; then
    installed_exts=$(code --list-extensions 2>/dev/null || true)
    for ext_id in "${MALICIOUS_EXTENSIONS[@]}"; do
        if echo "$installed_exts" | grep -qi "$ext_id" 2>/dev/null; then
            finding "critical" "Malicious extension installed (via CLI): $ext_id" \
                "Uninstall with: code --uninstall-extension $ext_id"
            ext_found=$((ext_found + 1))
        fi
    done
fi

if [[ $ext_found -eq 0 ]]; then
    step_ok "No known malicious VS Code extensions found"
fi

# --------------------------------------------------------------------------
# [4/7] Scan for GlassWorm marker variable and persistence
# --------------------------------------------------------------------------
step_msg "\n${BLUE}[4/7] Checking for GlassWorm markers and persistence...${NC}"
markers_found=0

# Check for the marker variable
if $QUICK_MODE; then
    MARKER_SCAN_DIRS=("$SCAN_PATH/node_modules")
else
    MARKER_SCAN_DIRS=("$SCAN_PATH")
fi

for scan_dir in "${MARKER_SCAN_DIRS[@]}"; do
    if [[ -d "$scan_dir" ]]; then
        count=$(
            set +o pipefail
            grep -rl "$MARKER_VARIABLE" "$scan_dir" --include="*.js" --include="*.ts" 2>/dev/null | wc -l | tr -d '[:space:]'
        ) || true
        count=${count:-0}
        if [[ -n "$count" && "$count" -gt 0 ]] 2>/dev/null; then
            files=$(
                set +o pipefail
                grep -rl "$MARKER_VARIABLE" "$scan_dir" --include="*.js" --include="*.ts" 2>/dev/null | head -10
            ) || true
            finding "critical" "Found GlassWorm marker variable ($MARKER_VARIABLE) in $count files" $files
            markers_found=$((markers_found + 1))
        fi
    fi
done

# Check for persistence file
if [[ -f "$HOME/init.json" ]]; then
    finding "critical" "Found GlassWorm persistence file: ~/init.json" \
        "$(ls -la "$HOME/init.json" 2>/dev/null || true)"
    markers_found=$((markers_found + 1))
fi

# Check for unexpected Node.js installations in home directory
for node_path in "$HOME/node" "$HOME/.node" "$HOME/.nodejs"; do
    if [[ -d "$node_path" ]] || [[ -f "$node_path" ]]; then
        finding "warning" "Unexpected Node.js installation found: $node_path" \
            "GlassWorm downloads Node.js runtime for its RAT payload"
        markers_found=$((markers_found + 1))
    fi
done

if [[ $markers_found -eq 0 ]]; then
    step_ok "No GlassWorm markers or persistence found"
fi

# --------------------------------------------------------------------------
# [5/7] Check for Solana blockchain C2 indicators
# --------------------------------------------------------------------------
step_msg "\n${BLUE}[5/7] Checking for Solana blockchain C2 indicators...${NC}"
solana_hits=0

# Scan for Solana RPC endpoints and API calls in JS files
SOLANA_PATTERNS='solana-web3\.js|@solana/web3|api\.mainnet-beta\.solana\.com|solana\.com/rpc|getSignaturesForAddress|getParsedTransaction'

for scan_dir in "${MARKER_SCAN_DIRS[@]}"; do
    if [[ -d "$scan_dir" ]]; then
        # Look for Solana SDK usage in non-crypto projects (suspicious in normal npm projects)
        count=$(
            set +o pipefail
            grep -rlE "$SOLANA_PATTERNS" "$scan_dir" --include="*.js" --include="*.ts" 2>/dev/null | \
                grep -v "node_modules/@solana" | grep -v "node_modules/solana" | wc -l | tr -d '[:space:]'
        ) || true
        count=${count:-0}
        if [[ -n "$count" && "$count" -gt 0 ]] 2>/dev/null; then
            files=$(
                set +o pipefail
                grep -rlE "$SOLANA_PATTERNS" "$scan_dir" --include="*.js" --include="*.ts" 2>/dev/null | \
                    grep -v "node_modules/@solana" | grep -v "node_modules/solana" | head -10
            ) || true
            finding "warning" "Found Solana blockchain references in $count non-Solana files" \
                "GlassWorm uses Solana transaction memos as a dead-drop C2" $files
            solana_hits=$((solana_hits + count))
        fi
    fi
done

# Check for active Solana network connections
if command -v ss &> /dev/null; then
    solana_conns=$(ss -tunap 2>/dev/null | grep -E "node|python" | grep ESTAB | grep -i "solana" || true)
    if [[ -n "$solana_conns" ]]; then
        finding "critical" "Active network connections to Solana infrastructure detected" \
            "$solana_conns"
        solana_hits=$((solana_hits + 1))
    fi
fi

if [[ $solana_hits -eq 0 ]]; then
    step_ok "No Solana C2 indicators found"
fi

# --------------------------------------------------------------------------
# [6/7] Check for Google Calendar fallback C2
# --------------------------------------------------------------------------
step_msg "\n${BLUE}[6/7] Checking for Google Calendar fallback C2...${NC}"
gcal_hits=0

# GlassWorm uses public Google Calendar events as C2 fallback
GCAL_PATTERNS='calendar\.google\.com.*outputMode|googleapis\.com/calendar|calendar-json\.googleapis'

for scan_dir in "${MARKER_SCAN_DIRS[@]}"; do
    if [[ -d "$scan_dir" ]]; then
        count=$(
            set +o pipefail
            grep -rlE "$GCAL_PATTERNS" "$scan_dir" --include="*.js" --include="*.ts" 2>/dev/null | wc -l | tr -d '[:space:]'
        ) || true
        count=${count:-0}
        if [[ -n "$count" && "$count" -gt 0 ]] 2>/dev/null; then
            files=$(
                set +o pipefail
                grep -rlE "$GCAL_PATTERNS" "$scan_dir" --include="*.js" --include="*.ts" 2>/dev/null | head -10
            ) || true
            finding "warning" "Found Google Calendar API references in $count files" \
                "GlassWorm uses Google Calendar as C2 fallback" $files
            gcal_hits=$((gcal_hits + count))
        fi
    fi
done

if [[ $gcal_hits -eq 0 ]]; then
    step_ok "No Google Calendar C2 indicators found"
fi

# --------------------------------------------------------------------------
# [7/7] Check for eval+Buffer decode patterns
# --------------------------------------------------------------------------
step_msg "\n${BLUE}[7/7] Checking for suspicious eval/decode patterns...${NC}"
eval_hits=0

# GlassWorm decodes payloads with: eval(Buffer.from(...).toString('utf-8'))
EVAL_PATTERNS='eval\s*\(\s*Buffer\.from|eval\s*\(\s*atob|eval\s*\(.*toString\s*\(\s*['"'"'"]\s*utf'

for scan_dir in "${MARKER_SCAN_DIRS[@]}"; do
    if [[ -d "$scan_dir" ]]; then
        count=$(
            set +o pipefail
            grep -rlE "$EVAL_PATTERNS" "$scan_dir" --include="*.js" --include="*.ts" 2>/dev/null | wc -l | tr -d '[:space:]'
        ) || true
        count=${count:-0}
        if [[ -n "$count" && "$count" -gt 0 ]] 2>/dev/null; then
            files=$(
                set +o pipefail
                grep -rlE "$EVAL_PATTERNS" "$scan_dir" --include="*.js" --include="*.ts" 2>/dev/null | head -10
            ) || true
            finding "critical" "Found eval+Buffer decode pattern in $count files" \
                "This pattern is used by GlassWorm to decode invisible Unicode payloads" $files
            eval_hits=$((eval_hits + count))
        fi
    fi
done

if [[ $eval_hits -eq 0 ]]; then
    step_ok "No suspicious eval/decode patterns found"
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

# Get status for text output
_exit_code=0
if [[ $_CRITICAL -gt 0 ]]; then
    _exit_code=2
elif [[ $_WARNINGS -gt 0 ]]; then
    _exit_code=1
fi

if [[ "$OUTPUT_FORMAT" == "text" ]]; then
    if [[ $_CRITICAL -gt 0 ]]; then
        echo -e "${RED}CRITICAL: $_CRITICAL confirmed GlassWorm indicators found!${NC}"
        echo ""
        echo "IMMEDIATE ACTIONS REQUIRED:"
        echo "  1. Disconnect from network immediately"
        echo "  2. Uninstall malicious VS Code extensions:"
        echo "     code --uninstall-extension <extension-id>"
        echo "  3. Remove persistence files:"
        echo "     rm -f ~/init.json"
        echo "  4. Check for unauthorized Chrome extensions"
        echo "     (GlassWorm installs a keylogging Chrome extension)"
        echo "  5. Revoke ALL tokens and credentials:"
        echo "     - npm tokens: npm token list && npm token revoke <id>"
        echo "     - GitHub PATs: https://github.com/settings/tokens"
        echo "     - SSH keys: check ~/.ssh/ for unauthorized keys"
        echo "     - Cloud provider credentials"
        echo "  6. Check crypto wallets for unauthorized transactions"
        echo "  7. Scan all installed VS Code extensions for invisible Unicode:"
        echo "     grep -rP '[\x{FE00}-\x{FE0F}]' ~/.vscode/extensions/"
        echo ""
        echo "NOTE: GlassWorm uses Solana blockchain for C2 and Google Calendar"
        echo "as fallback. Traditional domain blocking will NOT stop it."
        echo ""
    elif [[ $_WARNINGS -gt 0 ]]; then
        echo -e "${YELLOW}WARNING: $_WARNINGS suspicious items found${NC}"
        echo "Manual investigation recommended."
    else
        echo -e "${GREEN}All clean - no GlassWorm indicators detected${NC}"
        echo ""
        echo "TIP: Also run ./detect-shai-hulud.sh and ./detect-canisterworm.sh"
    fi
fi

# Output JSON if requested (this also sets the exit code)
output_results "detect-glassworm" "$SCAN_PATH" || _exit_code=$?

exit $_exit_code
