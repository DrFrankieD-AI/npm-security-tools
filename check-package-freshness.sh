#!/bin/bash
# ==========================================================================
# Package Freshness Checker
# ==========================================================================
# Flags dependencies with versions published within a configurable time
# window. Newly published versions are higher risk for supply chain attacks
# since malicious packages are often caught and removed within 24-72 hours.
#
# Equivalent to pnpm's minimumReleaseAge setting, but for npm users.
#
# Usage: ./check-package-freshness.sh [--min-age HOURS] [--format json|text] [project-dir]
#
# Exit codes:
#   0 - All dependencies are older than minimum age
#   1 - Some dependencies are newer than minimum age (review recommended)
#   2 - Error occurred
# ==========================================================================

set -euo pipefail

# Source shared output library
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
source "$SCRIPT_DIR/lib/output.sh"

# Parse --format flag first, then re-set remaining args
eval "$(parse_format_flag "$@")"

# Defaults
MIN_AGE_HOURS=72
PROJECT_DIR="."

# Parse arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        --min-age)
            MIN_AGE_HOURS="$2"
            shift 2
            ;;
        --help|-h)
            echo "Usage: $0 [OPTIONS] [project-dir]"
            echo ""
            echo "Check if installed dependencies were recently published."
            echo ""
            echo "Options:"
            echo "  --min-age HOURS   Minimum age in hours (default: 72)"
            echo "  --format FORMAT   Output format: text (default) or json"
            echo "  --help, -h        Show this help message"
            echo ""
            echo "Examples:"
            echo "  $0                        # Check current dir, 72h threshold"
            echo "  $0 --min-age 24 ./myapp   # 24h threshold on ./myapp"
            exit 0
            ;;
        *)
            PROJECT_DIR="$1"
            shift
            ;;
    esac
done

step_msg "========================================"
step_msg "${BLUE}Package Freshness Checker${NC}"
step_msg "========================================"
step_msg "Project: $PROJECT_DIR"
step_msg "Minimum age: ${MIN_AGE_HOURS} hours"
step_msg "Date: $(date)"
step_msg ""

if ! command -v npm &>/dev/null; then
    step_msg "${RED}Error: npm is required for freshness checking${NC}"
    exit 2
fi

cd "$PROJECT_DIR"

if [[ ! -f "package.json" ]]; then
    step_msg "${RED}Error: No package.json found in $PROJECT_DIR${NC}"
    exit 2
fi

# Get current timestamp
NOW=$(date +%s)
MIN_AGE_SECONDS=$((MIN_AGE_HOURS * 3600))

step_msg "${BLUE}Checking package publish dates...${NC}"
step_msg ""

fresh_count=0
checked_count=0
skipped_count=0

# Extract dependency names from package.json (dependencies + devDependencies)
deps=$(node -e "
const pkg = require('./package.json');
const all = {
  ...((pkg.dependencies) || {}),
  ...((pkg.devDependencies) || {})
};
for (const [name, version] of Object.entries(all)) {
  console.log(name + ' ' + version);
}
" 2>/dev/null || true)

if [[ -z "$deps" ]]; then
    step_msg "${YELLOW}No dependencies found in package.json${NC}"
    output_results "check-package-freshness" "$PROJECT_DIR" || true
    exit 0
fi

total_deps=$(echo "$deps" | wc -l | tr -d '[:space:]')
step_msg "Checking $total_deps dependencies...\n"

while IFS=' ' read -r pkg_name pkg_version; do
    if [[ -z "$pkg_name" ]]; then continue; fi

    checked_count=$((checked_count + 1))

    # Resolve the actual installed version from lockfile or node_modules
    installed_version=""
    if [[ -d "node_modules/$pkg_name" ]] && [[ -f "node_modules/$pkg_name/package.json" ]]; then
        installed_version=$(node -e "console.log(require('./node_modules/$pkg_name/package.json').version)" 2>/dev/null || true)
    fi

    if [[ -z "$installed_version" ]]; then
        # Fall back to resolving version spec
        installed_version=$(echo "$pkg_version" | sed 's/^[\^~>=<]*//')
    fi

    # Query npm registry for publish time of this version
    publish_time=$(npm view "$pkg_name@$installed_version" time --json 2>/dev/null | \
        node -e "
            let d='';
            process.stdin.on('data',c=>d+=c);
            process.stdin.on('end',()=>{
                try {
                    const t=JSON.parse(d);
                    // npm view time returns an object with version keys
                    // or a single string for a specific version
                    if (typeof t === 'string') {
                        console.log(t);
                    } else if (t['$installed_version']) {
                        console.log(t['$installed_version']);
                    } else {
                        console.log('');
                    }
                } catch(e) { console.log(''); }
            });
        " 2>/dev/null || true)

    if [[ -z "$publish_time" ]]; then
        skipped_count=$((skipped_count + 1))
        continue
    fi

    # Convert publish time to epoch
    publish_epoch=$(date -d "$publish_time" +%s 2>/dev/null || date -j -f "%Y-%m-%dT%H:%M:%S" "$publish_time" +%s 2>/dev/null || echo "0")

    if [[ "$publish_epoch" -eq 0 ]]; then
        skipped_count=$((skipped_count + 1))
        continue
    fi

    age_seconds=$((NOW - publish_epoch))
    age_hours=$((age_seconds / 3600))

    if [[ $age_seconds -lt $MIN_AGE_SECONDS ]]; then
        age_display="${age_hours}h ago"
        if [[ $age_hours -lt 1 ]]; then
            age_display="$((age_seconds / 60))m ago"
        fi

        finding "warning" "$pkg_name@$installed_version published $age_display" \
            "Published: $publish_time" \
            "Age: ${age_hours} hours (threshold: ${MIN_AGE_HOURS}h)"
        fresh_count=$((fresh_count + 1))
    fi
done <<< "$deps"

step_msg ""
step_msg "========================================"
step_msg "FRESHNESS CHECK SUMMARY"
step_msg "========================================"
step_msg "Checked: $checked_count packages"
step_msg "Skipped: $skipped_count packages (unable to query)"
step_msg "Fresh (< ${MIN_AGE_HOURS}h): $fresh_count packages"
step_msg ""

_exit_code=0
if [[ $_CRITICAL -gt 0 ]]; then
    _exit_code=2
elif [[ $_WARNINGS -gt 0 ]]; then
    _exit_code=1
fi

if [[ "$OUTPUT_FORMAT" == "text" ]]; then
    if [[ $fresh_count -gt 0 ]]; then
        echo -e "${YELLOW}WARNING: $fresh_count package(s) published within the last ${MIN_AGE_HOURS} hours${NC}"
        echo ""
        echo "Recently published packages are higher risk for supply chain attacks."
        echo "Recommendations:"
        echo "  - Review changelogs for these packages"
        echo "  - Check if the publisher is the expected maintainer"
        echo "  - Consider pinning to the previous version until the new version ages"
        echo "  - Run: npm audit signatures (if available)"
    else
        echo -e "${GREEN}All dependencies are older than ${MIN_AGE_HOURS} hours${NC}"
    fi
fi

output_results "check-package-freshness" "$PROJECT_DIR" || _exit_code=$?

exit $_exit_code
