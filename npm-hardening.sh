#!/bin/bash
# ==========================================================================
# npm Hardening Script
# ==========================================================================
# Applies security hardening to npm configuration to mitigate supply chain
# attacks like Shai-Hulud 2.0.
#
# Usage: ./npm-hardening.sh [--apply]
#
# Without --apply, shows what would be changed (dry run)
# ==========================================================================

set -euo pipefail

RED='\033[0;31m'
YELLOW='\033[1;33m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
NC='\033[0m'

DRY_RUN=true

if [[ "${1:-}" == "--apply" ]]; then
    DRY_RUN=false
fi

echo "========================================"
echo -e "${BLUE}npm Security Hardening${NC}"
echo "========================================"
if $DRY_RUN; then
    echo -e "${YELLOW}DRY RUN MODE - no changes will be made${NC}"
    echo "Run with --apply to make changes"
fi
echo ""

# --------------------------------------------------------------------------
# 1. Disable lifecycle scripts by default
# --------------------------------------------------------------------------
echo -e "${BLUE}[1/5] Checking ignore-scripts setting...${NC}"
current_ignore=$(npm config get ignore-scripts 2>/dev/null || echo "undefined")

if [[ "$current_ignore" == "true" ]]; then
    echo -e "  ${GREEN}✓ ignore-scripts is already enabled${NC}"
else
    echo -e "  ${YELLOW}! ignore-scripts is: $current_ignore${NC}"
    if $DRY_RUN; then
        echo "  Would run: npm config set ignore-scripts true"
    else
        npm config set ignore-scripts true
        echo -e "  ${GREEN}✓ Set ignore-scripts=true${NC}"
    fi
fi

# --------------------------------------------------------------------------
# 2. Enforce strict SSL
# --------------------------------------------------------------------------
echo -e "\n${BLUE}[2/5] Checking strict-ssl setting...${NC}"
current_ssl=$(npm config get strict-ssl 2>/dev/null || echo "undefined")

if [[ "$current_ssl" == "true" ]]; then
    echo -e "  ${GREEN}✓ strict-ssl is already enabled${NC}"
else
    echo -e "  ${YELLOW}! strict-ssl is: $current_ssl${NC}"
    if $DRY_RUN; then
        echo "  Would run: npm config set strict-ssl true"
    else
        npm config set strict-ssl true
        echo -e "  ${GREEN}✓ Set strict-ssl=true${NC}"
    fi
fi

# --------------------------------------------------------------------------
# 3. Set audit level
# --------------------------------------------------------------------------
echo -e "\n${BLUE}[3/5] Checking audit-level setting...${NC}"
current_audit=$(npm config get audit-level 2>/dev/null || echo "undefined")

if [[ "$current_audit" == "moderate" || "$current_audit" == "low" ]]; then
    echo -e "  ${GREEN}✓ audit-level is set to: $current_audit${NC}"
else
    echo -e "  ${YELLOW}! audit-level is: $current_audit${NC}"
    if $DRY_RUN; then
        echo "  Would run: npm config set audit-level moderate"
    else
        npm config set audit-level moderate
        echo -e "  ${GREEN}✓ Set audit-level=moderate${NC}"
    fi
fi

# --------------------------------------------------------------------------
# 4. Enable package-lock
# --------------------------------------------------------------------------
echo -e "\n${BLUE}[4/5] Checking package-lock setting...${NC}"
current_lock=$(npm config get package-lock 2>/dev/null || echo "undefined")

if [[ "$current_lock" == "true" ]]; then
    echo -e "  ${GREEN}✓ package-lock is already enabled${NC}"
else
    echo -e "  ${YELLOW}! package-lock is: $current_lock${NC}"
    if $DRY_RUN; then
        echo "  Would run: npm config set package-lock true"
    else
        npm config set package-lock true
        echo -e "  ${GREEN}✓ Set package-lock=true${NC}"
    fi
fi

# --------------------------------------------------------------------------
# 5. Check for .npmrc in home directory
# --------------------------------------------------------------------------
echo -e "\n${BLUE}[5/5] Checking .npmrc configuration...${NC}"
NPMRC="$HOME/.npmrc"

if [[ -f "$NPMRC" ]]; then
    echo -e "  ${GREEN}✓ .npmrc exists at $NPMRC${NC}"
    echo "  Current settings:"
    sed 's/^/    /' "$NPMRC"
else
    echo -e "  ${YELLOW}! No .npmrc found${NC}"
fi

# --------------------------------------------------------------------------
# Summary
# --------------------------------------------------------------------------
echo ""
echo "========================================"
echo "HARDENING SUMMARY"
echo "========================================"

if $DRY_RUN; then
    echo -e "${YELLOW}This was a dry run. Run with --apply to make changes.${NC}"
else
    echo -e "${GREEN}Hardening applied successfully.${NC}"
fi

echo ""
echo "Recommended workflow with ignore-scripts enabled:"
echo "  1. npm ci --ignore-scripts    # Install deps without running scripts"
echo "  2. npm audit                  # Check for vulnerabilities"
echo "  3. Review any preinstall/postinstall scripts manually"
echo "  4. npm rebuild                # Run scripts after review"
echo ""
