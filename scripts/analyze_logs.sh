#!/usr/bin/env bash
#
# analyze_logs.sh
#
# Parses an Apache (Combined/Common Log Format) access.log and reports:
#   - Total request count
#   - Top N requesting IP addresses
#   - Top N requested files/paths
#
# Usage:
#   ./analyze_logs.sh /path/to/access.log [TOP_N]
#
# Example:
#   ./analyze_logs.sh /var/log/apache2/access.log 10

set -euo pipefail

LOG_FILE="${1:-}"
TOP_N="${2:-10}"

if [[ -z "$LOG_FILE" ]]; then
    echo "Usage: $0 <path-to-access.log> [top_n]" >&2
    exit 1
fi

if [[ ! -r "$LOG_FILE" ]]; then
    echo "Error: cannot read '$LOG_FILE' (check the path and your permissions)." >&2
    exit 1
fi

TOTAL_REQUESTS=$(wc -l < "$LOG_FILE" | tr -d ' ')

echo "=== Apache Log Analysis Report ==="
echo "Log file: $LOG_FILE"
echo "Total requests: $TOTAL_REQUESTS"
echo

echo "--- Top $TOP_N IP Addresses ---"
# Field 1 of Combined/Common Log Format is the client IP
awk '{print $1}' "$LOG_FILE" \
    | sort \
    | uniq -c \
    | sort -rn \
    | head -n "$TOP_N"
echo

echo "--- Top $TOP_N Requested Files/Paths ---"
# The request line looks like: "GET /path/to/file HTTP/1.1"
# awk extracts the field right after the opening quote (the HTTP method+path+protocol block),
# then we pull out just the path (2nd field of that block).
awk -F'"' '{print $2}' "$LOG_FILE" \
    | awk '{print $2}' \
    | sort \
    | uniq -c \
    | sort -rn \
    | head -n "$TOP_N"
echo

echo "=== End of Report ==="
