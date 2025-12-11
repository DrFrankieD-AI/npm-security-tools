#!/bin/bash
# ==========================================================================
# CI/CD Security Check for npm Projects
# ==========================================================================
# Run this script in CI/CD pipelines to detect potential supply chain
# compromises before deployment.
#
# Usage: ./ci-security-check.sh [project-dir]
#
# Exit codes:
#   0 - All checks passed
#   1 - Warnings found
#   2 - Critical issues found
# ==========================================================================

set -euo pipefail

RED='\033[0;31m'
YELLOW='\033[1;33m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
NC='\033[0m'

PROJECT_DIR="${1:-.}"
CRITICAL=0
WARNINGS=0

echo "========================================"
echo -e "${BLUE}CI/CD npm Security Check${NC}"
echo "========================================"
echo "Project: $PROJECT_DIR"
echo "Date: $(date)"
echo ""

cd "$PROJECT_DIR"

# --------------------------------------------------------------------------
# 1. Check for lockfile
# --------------------------------------------------------------------------
echo -e "${BLUE}[1/8] Checking for lockfile...${NC}"
if [[ -f "package-lock.json" ]]; then
    echo -e "  ${GREEN}✓ package-lock.json found${NC}"
elif [[ -f "yarn.lock" ]]; then
    echo -e "  ${GREEN}✓ yarn.lock found${NC}"
elif [[ -f "pnpm-lock.yaml" ]]; then
    echo -e "  ${GREEN}✓ pnpm-lock.yaml found${NC}"
else
    echo -e "  ${RED}✗ No lockfile found - dependencies not pinned!${NC}"
    CRITICAL=$((CRITICAL + 1))
fi

# --------------------------------------------------------------------------
# 2. Check lockfile for integrity
# --------------------------------------------------------------------------
echo -e "\n${BLUE}[2/8] Verifying lockfile integrity...${NC}"
if [[ -f "package-lock.json" ]]; then
    # Check for resolved URLs pointing to non-registry locations
    suspicious_urls=$(grep -E '"resolved":\s*"https?://' package-lock.json | \
        grep -vE 'registry\.npmjs\.org|registry\.yarnpkg\.com|npm\.pkg\.github\.com' | \
        head -5 || true)

    if [[ -n "$suspicious_urls" ]]; then
        echo -e "  ${YELLOW}! Found non-standard registry URLs:${NC}"
        echo "$suspicious_urls" | sed 's/^/    /'
        WARNINGS=$((WARNINGS + 1))
    else
        echo -e "  ${GREEN}✓ All packages from standard registries${NC}"
    fi
fi

# --------------------------------------------------------------------------
# 3. Check for suspicious preinstall/postinstall scripts
# --------------------------------------------------------------------------
echo -e "\n${BLUE}[3/8] Checking for suspicious lifecycle scripts...${NC}"

# Patterns commonly used by malware
MALICIOUS_PATTERNS='curl\s+.*\|.*sh|wget\s+.*\|.*sh|eval\s*\(|base64\s+-d|/dev/tcp|nc\s+-e|bash\s+-i'

suspicious_scripts=$(find node_modules -name "package.json" -exec \
    grep -l -E '"(preinstall|postinstall|preuninstall|postuninstall)"' {} \; 2>/dev/null | head -20 || true)

if [[ -n "$suspicious_scripts" ]]; then
    echo -e "  ${YELLOW}! Found packages with lifecycle scripts:${NC}"

    for pkg in $suspicious_scripts; do
        pkg_name=$(dirname "$pkg" | sed 's|node_modules/||')
        scripts=$(grep -oE '"(preinstall|postinstall)"\s*:\s*"[^"]*"' "$pkg" 2>/dev/null || true)

        # Check for malicious patterns
        if grep -qE "$MALICIOUS_PATTERNS" "$pkg" 2>/dev/null; then
            echo -e "    ${RED}✗ CRITICAL: $pkg_name contains suspicious patterns${NC}"
            CRITICAL=$((CRITICAL + 1))
        else
            echo -e "    ${YELLOW}? $pkg_name has lifecycle scripts${NC}"
        fi
    done
else
    echo -e "  ${GREEN}✓ No suspicious lifecycle scripts found${NC}"
fi

# --------------------------------------------------------------------------
# 4. Check for Shai-Hulud specific IOCs
# --------------------------------------------------------------------------
echo -e "\n${BLUE}[4/8] Checking for Shai-Hulud 2.0 indicators...${NC}"

hulud_files=$(find node_modules -type f \( -name "setup_bun.js" -o -name "bun_environment.js" \) 2>/dev/null || true)

if [[ -n "$hulud_files" ]]; then
    echo -e "  ${RED}✗ CRITICAL: Shai-Hulud malware files detected!${NC}"
    echo "$hulud_files" | sed 's/^/    /'
    CRITICAL=$((CRITICAL + 1))
else
    echo -e "  ${GREEN}✓ No Shai-Hulud indicators found${NC}"
fi

# --------------------------------------------------------------------------
# 5. Run npm audit
# --------------------------------------------------------------------------
echo -e "\n${BLUE}[5/8] Running npm audit...${NC}"

if command -v npm &>/dev/null; then
    audit_output=$(npm audit --json 2>/dev/null || true)

    if [[ -n "$audit_output" ]]; then
        critical_count=$(echo "$audit_output" | jq -r '.metadata.vulnerabilities.critical // 0' 2>/dev/null || echo "0")
        high_count=$(echo "$audit_output" | jq -r '.metadata.vulnerabilities.high // 0' 2>/dev/null || echo "0")

        if [[ "$critical_count" -gt 0 ]]; then
            echo -e "  ${RED}✗ Found $critical_count critical vulnerabilities${NC}"
            CRITICAL=$((CRITICAL + critical_count))
        fi

        if [[ "$high_count" -gt 0 ]]; then
            echo -e "  ${YELLOW}! Found $high_count high vulnerabilities${NC}"
            WARNINGS=$((WARNINGS + high_count))
        fi

        if [[ "$critical_count" -eq 0 && "$high_count" -eq 0 ]]; then
            echo -e "  ${GREEN}✓ No critical or high vulnerabilities${NC}"
        fi
    fi
else
    echo -e "  ${YELLOW}! npm not available, skipping audit${NC}"
fi

# --------------------------------------------------------------------------
# 6. Check for typosquatting indicators
# --------------------------------------------------------------------------
echo -e "\n${BLUE}[6/8] Checking for potential typosquatting...${NC}"

# Common legitimate packages and their typosquat variants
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
            echo -e "  ${RED}✗ Potential typosquat detected: $matches (legitimate: $legit)${NC}"
            typosquat_found=$((typosquat_found + 1))
        fi
    done
fi

if [[ $typosquat_found -eq 0 ]]; then
    echo -e "  ${GREEN}✓ No obvious typosquatting detected${NC}"
else
    CRITICAL=$((CRITICAL + typosquat_found))
fi

# --------------------------------------------------------------------------
# 7. Check package.json for suspicious dependencies
# --------------------------------------------------------------------------
echo -e "\n${BLUE}[7/8] Checking package.json...${NC}"

if [[ -f "package.json" ]]; then
    # Check for git dependencies (could be compromised)
    git_deps=$(grep -E '"git\+|"git://|"github:' package.json 2>/dev/null | wc -l | tr -d '[:space:]')
    git_deps=${git_deps:-0}

    if [[ "$git_deps" -gt 0 ]]; then
        echo -e "  ${YELLOW}! Found $git_deps git-based dependencies (verify these manually)${NC}"
        WARNINGS=$((WARNINGS + 1))
    else
        echo -e "  ${GREEN}✓ No git-based dependencies${NC}"
    fi

    # Check for file: dependencies
    file_deps=$(grep -E '"file:' package.json 2>/dev/null | wc -l | tr -d '[:space:]')
    file_deps=${file_deps:-0}

    if [[ "$file_deps" -gt 0 ]]; then
        echo -e "  ${YELLOW}! Found $file_deps local file dependencies${NC}"
    fi
else
    echo -e "  ${RED}✗ No package.json found${NC}"
    CRITICAL=$((CRITICAL + 1))
fi

# --------------------------------------------------------------------------
# 8. Check node_modules size anomalies
# --------------------------------------------------------------------------
echo -e "\n${BLUE}[8/8] Checking for size anomalies...${NC}"

if [[ -d "node_modules" ]]; then
    # Find unusually large packages (>50MB) that might contain embedded malware
    large_packages=$(find node_modules -maxdepth 2 -type d -exec du -sm {} \; 2>/dev/null | \
        awk '$1 > 50 {print $2 " (" $1 "MB)"}' | head -5 || true)

    if [[ -n "$large_packages" ]]; then
        echo -e "  ${YELLOW}! Found unusually large packages:${NC}"
        echo "$large_packages" | sed 's/^/    /'
        WARNINGS=$((WARNINGS + 1))
    else
        echo -e "  ${GREEN}✓ No size anomalies detected${NC}"
    fi
else
    echo -e "  ${YELLOW}! node_modules not found (run npm ci first)${NC}"
fi

# --------------------------------------------------------------------------
# Summary
# --------------------------------------------------------------------------
echo ""
echo "========================================"
echo "SECURITY CHECK SUMMARY"
echo "========================================"
echo "Critical issues: $CRITICAL"
echo "Warnings: $WARNINGS"
echo ""

if [[ $CRITICAL -gt 0 ]]; then
    echo -e "${RED}✗ FAILED - Critical security issues found!${NC}"
    echo "Do NOT deploy this build."
    exit 2
elif [[ $WARNINGS -gt 0 ]]; then
    echo -e "${YELLOW}⚠ PASSED WITH WARNINGS${NC}"
    echo "Review warnings before deploying."
    exit 1
else
    echo -e "${GREEN}✓ PASSED - No security issues detected${NC}"
    exit 0
fi
