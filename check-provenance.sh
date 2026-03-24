#!/bin/bash
# ==========================================================================
# Package Provenance Verification
# ==========================================================================
# Wraps npm audit signatures with human-readable output, CI-friendly exit
# codes, and reporting on what percentage of dependencies have provenance
# attestations (SLSA Build Level 2 via Sigstore).
#
# Packages with provenance have a verified link to their source repo and
# build system, making supply chain attacks harder to execute undetected.
#
# Usage: ./check-provenance.sh [--format json|text] [project-dir]
#
# Exit codes:
#   0 - All verified packages have valid signatures
#   1 - Some packages lack provenance (informational)
#   2 - Invalid signatures detected (critical)
# ==========================================================================

set -euo pipefail

# Source shared output library
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
source "$SCRIPT_DIR/lib/output.sh"

# Parse --format flag first, then re-set remaining args
eval "$(parse_format_flag "$@")"

PROJECT_DIR="${1:-.}"

step_msg "========================================"
step_msg "${BLUE}Package Provenance Verification${NC}"
step_msg "========================================"
step_msg "Project: $PROJECT_DIR"
step_msg "Date: $(date)"
step_msg ""

if ! command -v npm &>/dev/null; then
    step_msg "${RED}Error: npm is required${NC}"
    exit 2
fi

cd "$PROJECT_DIR"

if [[ ! -f "package.json" ]]; then
    step_msg "${RED}Error: No package.json found${NC}"
    exit 2
fi

if [[ ! -d "node_modules" ]]; then
    step_msg "${RED}Error: node_modules not found (run npm ci first)${NC}"
    exit 2
fi

# --------------------------------------------------------------------------
# 1. Check npm version supports audit signatures
# --------------------------------------------------------------------------
step_msg "${BLUE}[1/3] Checking npm version...${NC}"

npm_version=$(npm --version 2>/dev/null || echo "0.0.0")
npm_major=$(echo "$npm_version" | cut -d. -f1)

if [[ "$npm_major" -lt 9 ]]; then
    step_msg "  ${YELLOW}npm $npm_version detected. Provenance features require npm >= 9.${NC}"
    step_msg "  Upgrade with: npm install -g npm@latest"
    finding "warning" "npm $npm_version does not fully support provenance verification" \
        "Upgrade to npm >= 9 for full support"
else
    step_ok "npm $npm_version (provenance supported)"
fi

# --------------------------------------------------------------------------
# 2. Run npm audit signatures
# --------------------------------------------------------------------------
step_msg "\n${BLUE}[2/3] Verifying package signatures...${NC}"

audit_output=$(npm audit signatures 2>&1) || true
audit_exit=$?

# Parse the output for counts
verified_count=$(echo "$audit_output" | grep -oP '\d+(?= packages have verified)' || echo "0")
verified_count=$(echo "$verified_count" | tr -d '[:space:]')
verified_count=${verified_count:-0}

unverified_count=$(echo "$audit_output" | grep -oP '\d+(?= packages have missing)' || echo "0")
unverified_count=$(echo "$unverified_count" | tr -d '[:space:]')
unverified_count=${unverified_count:-0}

invalid_count=$(echo "$audit_output" | grep -oP '\d+(?= packages have invalid)' || echo "0")
invalid_count=$(echo "$invalid_count" | tr -d '[:space:]')
invalid_count=${invalid_count:-0}

# Also check for the alternate output format
if [[ "$verified_count" -eq 0 && "$unverified_count" -eq 0 ]]; then
    verified_count=$(echo "$audit_output" | grep -oP '\d+(?= package.*verified registry signature)' || echo "0")
    verified_count=$(echo "$verified_count" | tr -d '[:space:]')
    verified_count=${verified_count:-0}

    unverified_count=$(echo "$audit_output" | grep -oP '\d+(?= package.*missing registry signature)' || echo "0")
    unverified_count=$(echo "$unverified_count" | tr -d '[:space:]')
    unverified_count=${unverified_count:-0}

    invalid_count=$(echo "$audit_output" | grep -oP '\d+(?= package.*invalid)' || echo "0")
    invalid_count=$(echo "$invalid_count" | tr -d '[:space:]')
    invalid_count=${invalid_count:-0}
fi

total_count=$((verified_count + unverified_count + invalid_count))

if [[ $total_count -gt 0 ]]; then
    verified_pct=$((verified_count * 100 / total_count))
else
    verified_pct=0
fi

step_msg "  Verified:   $verified_count packages"
step_msg "  Unverified: $unverified_count packages"
step_msg "  Invalid:    $invalid_count packages"

if [[ $total_count -gt 0 ]]; then
    step_msg "  Coverage:   ${verified_pct}% of packages have valid signatures"
fi

if [[ $invalid_count -gt 0 ]]; then
    finding "critical" "$invalid_count packages have INVALID signatures" \
        "This could indicate package tampering!" \
        "Run 'npm audit signatures' for details"
fi

if [[ $unverified_count -gt 0 ]]; then
    finding "info" "$unverified_count packages lack registry signatures" \
        "Coverage: ${verified_pct}% verified"
fi

# --------------------------------------------------------------------------
# 3. Check for provenance attestations
# --------------------------------------------------------------------------
step_msg "\n${BLUE}[3/3] Checking provenance attestations...${NC}"

provenance_count=0
no_provenance_count=0
checked=0

# Sample up to 50 packages for provenance checking (full check would be slow)
pkg_list=$(ls node_modules/ 2>/dev/null | grep -v '^\.' | head -50)

for pkg_name in $pkg_list; do
    # Skip scoped packages at top level (they're directories)
    if [[ "$pkg_name" == @* ]]; then
        # Check scoped packages
        if [[ -d "node_modules/$pkg_name" ]]; then
            for sub_pkg in $(ls "node_modules/$pkg_name" 2>/dev/null | head -10); do
                pkg_full="$pkg_name/$sub_pkg"
                if [[ -f "node_modules/$pkg_full/package.json" ]]; then
                    version=$(node -e "console.log(require('./node_modules/$pkg_full/package.json').version)" 2>/dev/null || true)
                    if [[ -n "$version" ]]; then
                        # Check if this package has attestations
                        attestation=$(npm view "$pkg_full@$version" attestations 2>/dev/null || true)
                        checked=$((checked + 1))
                        if [[ -n "$attestation" ]] && [[ "$attestation" != "undefined" ]]; then
                            provenance_count=$((provenance_count + 1))
                        else
                            no_provenance_count=$((no_provenance_count + 1))
                        fi
                    fi
                fi
            done
        fi
        continue
    fi

    if [[ ! -f "node_modules/$pkg_name/package.json" ]]; then continue; fi

    version=$(node -e "console.log(require('./node_modules/$pkg_name/package.json').version)" 2>/dev/null || true)
    if [[ -z "$version" ]]; then continue; fi

    attestation=$(npm view "$pkg_name@$version" attestations 2>/dev/null || true)
    checked=$((checked + 1))
    if [[ -n "$attestation" ]] && [[ "$attestation" != "undefined" ]]; then
        provenance_count=$((provenance_count + 1))
    else
        no_provenance_count=$((no_provenance_count + 1))
    fi
done

if [[ $checked -gt 0 ]]; then
    prov_pct=$((provenance_count * 100 / checked))
    step_msg "  Checked: $checked packages"
    step_msg "  With provenance: $provenance_count (${prov_pct}%)"
    step_msg "  Without provenance: $no_provenance_count"

    if [[ $prov_pct -lt 25 ]]; then
        finding "info" "Low provenance coverage: ${prov_pct}% of sampled packages" \
            "Consider preferring packages that publish with --provenance"
    fi
else
    step_msg "  ${YELLOW}No packages checked (empty node_modules?)${NC}"
fi

# --------------------------------------------------------------------------
# Summary
# --------------------------------------------------------------------------
step_msg ""
step_msg "========================================"
step_msg "PROVENANCE SUMMARY"
step_msg "========================================"

_exit_code=0
if [[ $_CRITICAL -gt 0 ]]; then
    _exit_code=2
elif [[ $_WARNINGS -gt 0 ]]; then
    _exit_code=1
fi

if [[ "$OUTPUT_FORMAT" == "text" ]]; then
    if [[ $invalid_count -gt 0 ]]; then
        echo -e "${RED}CRITICAL: $invalid_count packages have invalid signatures!${NC}"
        echo "This may indicate package tampering. Investigate immediately."
    elif [[ $total_count -gt 0 ]]; then
        echo -e "${GREEN}Signature coverage: ${verified_pct}%${NC} ($verified_count/$total_count)"
        if [[ $checked -gt 0 ]]; then
            echo -e "Provenance coverage: ${prov_pct}% of sampled packages"
        fi
    fi
    echo ""
    echo "Improve supply chain security:"
    echo "  - Publish your packages with: npm publish --provenance"
    echo "  - Prefer dependencies that have provenance attestations"
    echo "  - Use trusted publishing: https://docs.npmjs.com/trusted-publishers"
fi

output_results "check-provenance" "$PROJECT_DIR" || _exit_code=$?

exit $_exit_code
