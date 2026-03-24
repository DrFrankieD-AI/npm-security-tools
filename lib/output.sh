#!/bin/bash
# ==========================================================================
# Shared output library for npm-security-tools
# ==========================================================================
# Provides structured output (text/json) for all detection scripts.
# Source this file at the top of each script.
#
# Usage:
#   source "$(dirname "$0")/lib/output.sh"
#   parse_format_args "$@"  # handles --format json|text
#   ...
#   finding "critical" "Malware detected" "Found setup_bun.js in /home/user"
#   ...
#   output_results "detect-shai-hulud" "$SCAN_PATH"
# ==========================================================================

# Colors for output
RED='\033[0;31m'
YELLOW='\033[1;33m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Output format: text (default) or json
OUTPUT_FORMAT="text"

# Findings storage
_FINDINGS_FILE=$(mktemp /tmp/nst-findings-XXXXXX)
_FINDING_COUNT=0
_CRITICAL=0
_WARNINGS=0

_output_cleanup() {
    rm -f "$_FINDINGS_FILE" 2>/dev/null || true
}
trap _output_cleanup EXIT

# Parse --format argument from the arg list and set OUTPUT_FORMAT.
# Usage: eval "$(parse_format_flag "$@")"
# This outputs shell commands to eval, avoiding subshell variable scope issues.
parse_format_flag() {
    local format="text"
    local new_args=()
    while [[ $# -gt 0 ]]; do
        case $1 in
            --format)
                if [[ -n "${2:-}" ]]; then
                    format="$2"
                    shift 2
                else
                    echo "echo 'Error: --format requires an argument (text|json)' >&2; exit 1"
                    return
                fi
                ;;
            *)
                new_args+=("$1")
                shift
                ;;
        esac
    done
    echo "OUTPUT_FORMAT='$format'"
    if [[ ${#new_args[@]} -gt 0 ]]; then
        echo "set -- $(printf '%q ' "${new_args[@]}")"
    else
        echo "set --"
    fi
}

# Record a finding
# Usage: finding "critical|warning|info" "Short title" "Detail message" ["extra detail 1" ...]
finding() {
    local severity="$1"
    local title="$2"
    shift 2
    local details=("$@")

    # Update counters
    case "$severity" in
        critical) _CRITICAL=$((_CRITICAL + 1)) ;;
        warning)  _WARNINGS=$((_WARNINGS + 1)) ;;
    esac
    _FINDING_COUNT=$((_FINDING_COUNT + 1))

    # Escape strings for JSON
    local json_title
    json_title=$(echo "$title" | sed 's/\\/\\\\/g; s/"/\\"/g; s/\t/\\t/g')

    # Build details JSON array
    local json_details="["
    local first=true
    for d in "${details[@]}"; do
        local escaped
        escaped=$(echo "$d" | sed 's/\\/\\\\/g; s/"/\\"/g; s/\t/\\t/g')
        if $first; then
            json_details="$json_details\"$escaped\""
            first=false
        else
            json_details="$json_details,\"$escaped\""
        fi
    done
    json_details="$json_details]"

    echo "{\"severity\":\"$severity\",\"title\":\"$json_title\",\"details\":$json_details}" >> "$_FINDINGS_FILE"

    # Also print to terminal if text mode
    if [[ "$OUTPUT_FORMAT" == "text" ]]; then
        case "$severity" in
            critical)
                echo -e "  ${RED}CRITICAL: $title${NC}"
                ;;
            warning)
                echo -e "  ${YELLOW}WARNING: $title${NC}"
                ;;
            info)
                echo -e "  ${YELLOW}INFO: $title${NC}"
                ;;
        esac
        for d in "${details[@]}"; do
            echo "    $d"
        done
    fi
}

# Print a status line (only in text mode)
step_msg() {
    if [[ "$OUTPUT_FORMAT" == "text" ]]; then
        echo -e "$@"
    fi
}

# Print an OK line (only in text mode)
step_ok() {
    if [[ "$OUTPUT_FORMAT" == "text" ]]; then
        echo -e "  ${GREEN}OK: $1${NC}"
    fi
}

# Output final results
# Usage: output_results "scanner-name" "/scan/path"
output_results() {
    local scanner="$1"
    local scan_path="$2"
    local timestamp
    timestamp=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

    local status="clean"
    local exit_code=0
    if [[ $_CRITICAL -gt 0 ]]; then
        status="critical"
        exit_code=2
    elif [[ $_WARNINGS -gt 0 ]]; then
        status="warning"
        exit_code=1
    fi

    if [[ "$OUTPUT_FORMAT" == "json" ]]; then
        # Build findings array
        local findings="["
        local first=true
        while IFS= read -r line; do
            if $first; then
                findings="$findings$line"
                first=false
            else
                findings="$findings,$line"
            fi
        done < "$_FINDINGS_FILE"
        findings="$findings]"

        # Escape scan_path
        local escaped_path
        escaped_path=$(echo "$scan_path" | sed 's/\\/\\\\/g; s/"/\\"/g')

        cat <<ENDJSON
{
  "scanner": "$scanner",
  "version": "1.1.0",
  "timestamp": "$timestamp",
  "scan_path": "$escaped_path",
  "status": "$status",
  "summary": {
    "critical": $_CRITICAL,
    "warnings": $_WARNINGS,
    "total_findings": $_FINDING_COUNT
  },
  "findings": $findings
}
ENDJSON
    fi

    return $exit_code
}
