#!/bin/bash
# ==========================================================================
# npm Hardening Script
# ==========================================================================
# Applies security hardening to npm configuration to mitigate supply chain
# attacks like Shai-Hulud 2.0 and CanisterWorm.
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
echo -e "${BLUE}[1/8] Checking ignore-scripts setting...${NC}"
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
echo -e "\n${BLUE}[2/8] Checking strict-ssl setting...${NC}"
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
echo -e "\n${BLUE}[3/8] Checking audit-level setting...${NC}"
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
echo -e "\n${BLUE}[4/8] Checking package-lock setting...${NC}"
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
echo -e "\n${BLUE}[5/8] Checking .npmrc configuration...${NC}"
NPMRC="$HOME/.npmrc"

if [[ -f "$NPMRC" ]]; then
    echo -e "  ${GREEN}✓ .npmrc exists at $NPMRC${NC}"
    echo "  Current settings:"
    sed 's/^/    /' "$NPMRC"
else
    echo -e "  ${YELLOW}! No .npmrc found${NC}"
fi

# --------------------------------------------------------------------------
# 6. Check npm token security (CanisterWorm mitigation)
# --------------------------------------------------------------------------
echo -e "\n${BLUE}[6/8] Checking npm token security...${NC}"

if command -v npm &> /dev/null; then
    # Check for tokens that may be overly permissioned
    token_output=$(npm token list 2>/dev/null || true)
    if [[ -n "$token_output" ]] && echo "$token_output" | grep -q "token"; then
        token_count=$(echo "$token_output" | grep -c "token" || echo "0")
        token_count=$(echo "$token_count" | tr -d '[:space:]')
        echo -e "  ${YELLOW}! Found $token_count npm token(s)${NC}"
        echo "  CanisterWorm harvests npm tokens for self-propagation."
        echo "  Review tokens: npm token list"
        echo "  Recommendations:"
        echo "    - Use read-only tokens where possible"
        echo "    - Use automation tokens with IP restrictions for CI/CD"
        echo "    - Revoke unused tokens: npm token revoke <id>"
    else
        echo -e "  ${GREEN}✓ No npm tokens found (or not logged in)${NC}"
    fi

    # Check if .npmrc exposes tokens in plaintext
    if [[ -f "$HOME/.npmrc" ]]; then
        plaintext_tokens=$(grep -c "_authToken=" "$HOME/.npmrc" 2>/dev/null || echo "0")
        plaintext_tokens=$(echo "$plaintext_tokens" | tr -d '[:space:]')
        if [[ "$plaintext_tokens" -gt 0 ]]; then
            echo -e "  ${YELLOW}! .npmrc contains $plaintext_tokens plaintext auth token(s)${NC}"
            echo "  Consider using environment variables instead:"
            echo "    //registry.npmjs.org/:_authToken=\${NPM_TOKEN}"
        fi
    fi
else
    echo -e "  ${YELLOW}SKIPPED: npm not installed${NC}"
fi

# --------------------------------------------------------------------------
# 7. Check 2FA / auth-type setting
# --------------------------------------------------------------------------
echo -e "\n${BLUE}[7/8] Checking 2FA and authentication settings...${NC}"

if command -v npm &> /dev/null; then
    # npm >= 9 uses auth-type
    auth_type=$(npm config get auth-type 2>/dev/null || echo "undefined")
    if [[ "$auth_type" == "web" ]]; then
        echo -e "  ${GREEN}✓ auth-type is set to web (supports 2FA)${NC}"
    else
        echo -e "  ${YELLOW}! auth-type is: $auth_type${NC}"
        echo "  Recommendation: Enable 2FA on your npm account at https://www.npmjs.com/settings/~/tfa"
    fi

    # Check for provenance signing support
    echo "  Provenance signing:"
    echo "    Use --provenance flag when publishing to establish build origin"
    echo "    npm publish --provenance"
else
    echo -e "  ${YELLOW}SKIPPED: npm not installed${NC}"
fi

# --------------------------------------------------------------------------
# 8. Check for exposed credentials in project files
# --------------------------------------------------------------------------
echo -e "\n${BLUE}[8/8] Checking for credential exposure risks...${NC}"

exposed=0
# Check for .npmrc files that might be committed to git
if [[ -f ".npmrc" ]] && [[ -d ".git" ]]; then
    if ! grep -q "^\.npmrc$" .gitignore 2>/dev/null; then
        if grep -q "_authToken" ".npmrc" 2>/dev/null; then
            echo -e "  ${RED}! .npmrc with auth tokens is NOT in .gitignore${NC}"
            if $DRY_RUN; then
                echo "  Would add .npmrc to .gitignore"
            else
                echo ".npmrc" >> .gitignore
                echo -e "  ${GREEN}✓ Added .npmrc to .gitignore${NC}"
            fi
            exposed=$((exposed + 1))
        fi
    else
        echo -e "  ${GREEN}✓ .npmrc is in .gitignore${NC}"
    fi
fi

# Check for .env files with npm tokens
for envfile in ".env" ".env.local" ".env.production"; do
    if [[ -f "$envfile" ]]; then
        if grep -qiE "npm_token|npm_auth|_authToken" "$envfile" 2>/dev/null; then
            echo -e "  ${YELLOW}! $envfile contains npm credentials${NC}"
            if ! grep -q "^${envfile}$" .gitignore 2>/dev/null; then
                echo -e "  ${RED}! $envfile is NOT in .gitignore${NC}"
                exposed=$((exposed + 1))
            fi
        fi
    fi
done

if [[ $exposed -eq 0 ]]; then
    echo -e "  ${GREEN}✓ No credential exposure risks found${NC}"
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
echo "Additional CanisterWorm-specific recommendations:"
echo "  - Enable 2FA on your npm account"
echo "  - Use scoped, read-only tokens where possible"
echo "  - Use automation tokens with IP restrictions for CI/CD"
echo "  - Publish with --provenance for build attestation"
echo "  - Regularly audit tokens: npm token list"
echo ""
