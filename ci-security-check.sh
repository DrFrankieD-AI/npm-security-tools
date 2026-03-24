#!/bin/bash
# ==========================================================================
# CI/CD Security Check for npm Projects
# ==========================================================================
# Run this script in CI/CD pipelines to detect potential supply chain
# compromises before deployment.
#
# Usage: ./ci-security-check.sh [--format json|text] [project-dir]
#
# Exit codes:
#   0 - All checks passed
#   1 - Warnings found
#   2 - Critical issues found
# ==========================================================================

set -euo pipefail

# Source shared output library
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
source "$SCRIPT_DIR/lib/output.sh"

# Parse --format flag first, then re-set remaining args
eval "$(parse_format_flag "$@")"

PROJECT_DIR="${1:-.}"

step_msg "========================================"
step_msg "${BLUE}CI/CD npm Security Check${NC}"
step_msg "========================================"
step_msg "Project: $PROJECT_DIR"
step_msg "Date: $(date)"
step_msg ""

cd "$PROJECT_DIR"

# --------------------------------------------------------------------------
# 1. Check for lockfile
# --------------------------------------------------------------------------
step_msg "${BLUE}[1/10] Checking for lockfile...${NC}"
if [[ -f "package-lock.json" ]]; then
    step_ok "package-lock.json found"
elif [[ -f "yarn.lock" ]]; then
    step_ok "yarn.lock found"
elif [[ -f "pnpm-lock.yaml" ]]; then
    step_ok "pnpm-lock.yaml found"
else
    finding "critical" "No lockfile found - dependencies not pinned!"
fi

# --------------------------------------------------------------------------
# 2. Check lockfile for integrity
# --------------------------------------------------------------------------
step_msg "\n${BLUE}[2/10] Verifying lockfile integrity...${NC}"
if [[ -f "package-lock.json" ]]; then
    suspicious_urls=$(grep -E '"resolved":\s*"https?://' package-lock.json | \
        grep -vE 'registry\.npmjs\.org|registry\.yarnpkg\.com|npm\.pkg\.github\.com' | \
        head -5 || true)

    if [[ -n "$suspicious_urls" ]]; then
        finding "warning" "Found non-standard registry URLs in lockfile" "$suspicious_urls"
    else
        step_ok "All packages from standard registries"
    fi
fi

# --------------------------------------------------------------------------
# 3. Check for suspicious preinstall/postinstall scripts
# --------------------------------------------------------------------------
step_msg "\n${BLUE}[3/10] Checking for suspicious lifecycle scripts...${NC}"

MALICIOUS_PATTERNS='curl\s+.*\|.*sh|wget\s+.*\|.*sh|eval\s*\(|base64\s+-d|/dev/tcp|nc\s+-e|bash\s+-i|python.*-c|systemctl|\.service'

suspicious_scripts=$(find node_modules -name "package.json" -exec \
    grep -l -E '"(preinstall|postinstall|preuninstall|postuninstall)"' {} \; 2>/dev/null | head -20 || true)

if [[ -n "$suspicious_scripts" ]]; then
    step_msg "  ${YELLOW}! Found packages with lifecycle scripts:${NC}"
    for pkg in $suspicious_scripts; do
        pkg_name=$(dirname "$pkg" | sed 's|node_modules/||')
        if grep -qE "$MALICIOUS_PATTERNS" "$pkg" 2>/dev/null; then
            finding "critical" "$pkg_name contains suspicious lifecycle script patterns"
        else
            step_msg "    ${YELLOW}? $pkg_name has lifecycle scripts${NC}"
        fi
    done
else
    step_ok "No suspicious lifecycle scripts found"
fi

# --------------------------------------------------------------------------
# 4. Check for Shai-Hulud specific IOCs
# --------------------------------------------------------------------------
step_msg "\n${BLUE}[4/10] Checking for Shai-Hulud 2.0 indicators...${NC}"

hulud_files=$(find node_modules -type f \( -name "setup_bun.js" -o -name "bun_environment.js" \) 2>/dev/null || true)

if [[ -n "$hulud_files" ]]; then
    finding "critical" "Shai-Hulud malware files detected!" $hulud_files
else
    step_ok "No Shai-Hulud indicators found"
fi

# --------------------------------------------------------------------------
# 5. Check for CanisterWorm IOCs
# --------------------------------------------------------------------------
step_msg "\n${BLUE}[5/10] Checking for CanisterWorm indicators...${NC}"

CANISTERWORM_SCOPES=("@EmilGroup" "@opengov")
CANISTERWORM_PACKAGES=("@teale.io/eslint-config" "@airtm/uuid-base32" "@pypestream/floating-ui-dom")
MALICIOUS_CANISTERS=("tdtqy-oyaaa-aaaae-af2dq-cai")

canister_issues=0

for scope in "${CANISTERWORM_SCOPES[@]}"; do
    if [[ -d "node_modules/$scope" ]]; then
        pkgs=$(ls "node_modules/$scope" 2>/dev/null | tr '\n' ', ' || true)
        finding "critical" "Found compromised scope: $scope" "Packages: $pkgs"
        canister_issues=$((canister_issues + 1))
    fi
done

for pkg in "${CANISTERWORM_PACKAGES[@]}"; do
    if [[ -d "node_modules/$pkg" ]]; then
        finding "critical" "Found compromised package: $pkg"
        canister_issues=$((canister_issues + 1))
    fi
done

for canister_id in "${MALICIOUS_CANISTERS[@]}"; do
    canister_refs=$(grep -rl "$canister_id" node_modules/ 2>/dev/null | head -5 || true)
    if [[ -n "$canister_refs" ]]; then
        finding "critical" "Found ICP canister C2 reference ($canister_id)" $canister_refs
        canister_issues=$((canister_issues + 1))
    fi
done

icp_refs=$(grep -rlE "ic0\.app|icp0\.io|raw\.icp0\.io" node_modules/ 2>/dev/null | head -5 || true)
if [[ -n "$icp_refs" ]]; then
    finding "warning" "Found ICP infrastructure references (review manually)" $icp_refs
fi

if [[ $canister_issues -eq 0 ]] && [[ -z "$icp_refs" ]]; then
    step_ok "No CanisterWorm indicators found"
fi

# --------------------------------------------------------------------------
# 6. Check for GlassWorm IOCs (invisible Unicode payloads)
# --------------------------------------------------------------------------
step_msg "\n${BLUE}[6/10] Checking for GlassWorm indicators...${NC}"

GLASSWORM_PACKAGES=("@aifabrix/miso-client" "@iflow-mcp/watercrawl-watercrawl-mcp")
GLASSWORM_MARKER="lzcdrtfxyqiplpd"

glassworm_issues=0

# Check for known compromised packages
for pkg in "${GLASSWORM_PACKAGES[@]}"; do
    if [[ -d "node_modules/$pkg" ]]; then
        finding "critical" "Found compromised GlassWorm package: $pkg"
        glassworm_issues=$((glassworm_issues + 1))
    fi
done

# Check for invisible Unicode (PUA characters) in JS files
unicode_count=$(
    set +o pipefail
    grep -rlP '[\x{FE00}-\x{FE0F}]|[\x{E0100}-\x{E01EF}]' node_modules/ --include="*.js" --include="*.ts" 2>/dev/null | wc -l | tr -d '[:space:]'
) || true
unicode_count=${unicode_count:-0}
if [[ -n "$unicode_count" && "$unicode_count" -gt 0 ]] 2>/dev/null; then
    files=$(
        set +o pipefail
        grep -rlP '[\x{FE00}-\x{FE0F}]|[\x{E0100}-\x{E01EF}]' node_modules/ --include="*.js" --include="*.ts" 2>/dev/null | head -5
    ) || true
    finding "critical" "Found $unicode_count files with invisible Unicode payloads" $files
    glassworm_issues=$((glassworm_issues + 1))
fi

# Check for GlassWorm marker variable
marker_count=$(grep -rl "$GLASSWORM_MARKER" node_modules/ --include="*.js" --include="*.ts" 2>/dev/null | wc -l | tr -d '[:space:]' || echo "0")
marker_count=${marker_count:-0}
if [[ -n "$marker_count" && "$marker_count" -gt 0 ]] 2>/dev/null; then
    finding "critical" "Found GlassWorm marker variable in $marker_count files"
    glassworm_issues=$((glassworm_issues + 1))
fi

if [[ $glassworm_issues -eq 0 ]]; then
    step_ok "No GlassWorm indicators found"
fi

# --------------------------------------------------------------------------
# 7. Run npm audit
# --------------------------------------------------------------------------
step_msg "\n${BLUE}[7/10] Running npm audit...${NC}"

if command -v npm &>/dev/null; then
    audit_output=$(npm audit --json 2>/dev/null || true)

    if [[ -n "$audit_output" ]]; then
        critical_count=$(echo "$audit_output" | jq -r '.metadata.vulnerabilities.critical // 0' 2>/dev/null || echo "0")
        high_count=$(echo "$audit_output" | jq -r '.metadata.vulnerabilities.high // 0' 2>/dev/null || echo "0")

        if [[ "$critical_count" -gt 0 ]]; then
            finding "critical" "Found $critical_count critical vulnerabilities (npm audit)"
        fi

        if [[ "$high_count" -gt 0 ]]; then
            finding "warning" "Found $high_count high vulnerabilities (npm audit)"
        fi

        if [[ "$critical_count" -eq 0 && "$high_count" -eq 0 ]]; then
            step_ok "No critical or high vulnerabilities"
        fi
    fi
else
    step_msg "  ${YELLOW}! npm not available, skipping audit${NC}"
fi

# --------------------------------------------------------------------------
# 8. Check for typosquatting indicators
# --------------------------------------------------------------------------
step_msg "\n${BLUE}[8/10] Checking for potential typosquatting...${NC}"

declare -A TYPOSQUATS=(
    ["lodash"]="loadash|l0dash|lodas"
    ["express"]="expres|expresss|exppress"
    ["request"]="reqeust|requets|requet"
    ["moment"]="momnet|momeent|monent"
    ["axios"]="axois|axio|axioss"
    ["react"]="raect|reacr|reactt"
)

typosquat_found=0
if [[ -f "package-lock.json" ]]; then
    for legit in "${!TYPOSQUATS[@]}"; do
        pattern="${TYPOSQUATS[$legit]}"
        matches=$(grep -oE "\"($pattern)\"" package-lock.json 2>/dev/null || true)
        if [[ -n "$matches" ]]; then
            finding "critical" "Potential typosquat detected: $matches (legitimate: $legit)"
            typosquat_found=$((typosquat_found + 1))
        fi
    done
fi

if [[ $typosquat_found -eq 0 ]]; then
    step_ok "No obvious typosquatting detected"
fi

# --------------------------------------------------------------------------
# 9. Check package.json for suspicious dependencies
# --------------------------------------------------------------------------
step_msg "\n${BLUE}[9/10] Checking package.json...${NC}"

if [[ -f "package.json" ]]; then
    git_deps=$(grep -E '"git\+|"git://|"github:' package.json 2>/dev/null | wc -l | tr -d '[:space:]')
    git_deps=${git_deps:-0}

    if [[ "$git_deps" -gt 0 ]]; then
        finding "warning" "Found $git_deps git-based dependencies (verify these manually)"
    else
        step_ok "No git-based dependencies"
    fi

    file_deps=$(grep -E '"file:' package.json 2>/dev/null | wc -l | tr -d '[:space:]')
    file_deps=${file_deps:-0}
    if [[ "$file_deps" -gt 0 ]]; then
        finding "info" "Found $file_deps local file dependencies"
    fi
else
    finding "critical" "No package.json found"
fi

# --------------------------------------------------------------------------
# 10. Check node_modules size anomalies
# --------------------------------------------------------------------------
step_msg "\n${BLUE}[10/10] Checking for size anomalies...${NC}"

if [[ -d "node_modules" ]]; then
    large_packages=$(find node_modules -maxdepth 2 -type d -exec du -sm {} \; 2>/dev/null | \
        awk '$1 > 50 {print $2 " (" $1 "MB)"}' | head -5 || true)

    if [[ -n "$large_packages" ]]; then
        finding "warning" "Found unusually large packages" $large_packages
    else
        step_ok "No size anomalies detected"
    fi
else
    step_msg "  ${YELLOW}! node_modules not found (run npm ci first)${NC}"
fi

# --------------------------------------------------------------------------
# Summary
# --------------------------------------------------------------------------
step_msg ""
step_msg "========================================"
step_msg "SECURITY CHECK SUMMARY"
step_msg "========================================"
step_msg "Critical issues: $_CRITICAL"
step_msg "Warnings: $_WARNINGS"
step_msg ""

_exit_code=0
if [[ $_CRITICAL -gt 0 ]]; then
    _exit_code=2
elif [[ $_WARNINGS -gt 0 ]]; then
    _exit_code=1
fi

if [[ "$OUTPUT_FORMAT" == "text" ]]; then
    if [[ $_CRITICAL -gt 0 ]]; then
        echo -e "${RED}FAILED - Critical security issues found!${NC}"
        echo "Do NOT deploy this build."
    elif [[ $_WARNINGS -gt 0 ]]; then
        echo -e "${YELLOW}PASSED WITH WARNINGS${NC}"
        echo "Review warnings before deploying."
    else
        echo -e "${GREEN}PASSED - No security issues detected${NC}"
    fi
fi

output_results "ci-security-check" "$PROJECT_DIR" || _exit_code=$?

exit $_exit_code
