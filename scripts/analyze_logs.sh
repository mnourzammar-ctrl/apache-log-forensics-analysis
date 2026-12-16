#!/usr/bin/env bash
#
# analyze_logs.sh - Quick triage report for Apache access logs
#
# Parses an Apache access log (Common or Combined Log Format) and prints:
#   1. Overview: total requests, unique client IPs, first and last timestamp
#   2. Top client IPs and top requested paths
#   3. HTTP status code distribution
#   4. Possible brute force: IPs with many 401/403 responses
#   5. Possible enumeration: IPs with many 404 responses
#   6. Suspicious request patterns (SQL injection, path traversal, XSS)
#
# Rotated, compressed logs (*.gz) are read with zcat automatically.
#
# Usage:
#   ./analyze_logs.sh <access.log | access.log.N.gz> [TOP_N] [THRESHOLD]
#
#   TOP_N      number of rows in "top" lists            (default: 10)
#   THRESHOLD  minimum 401/403 or 404 hits to flag an IP (default: 5)
#
# Example:
#   ./analyze_logs.sh sample-logs/access-bruteforce-demo.log 5 3

set -uo pipefail

LOG_FILE="${1:-}"
TOP_N="${2:-10}"
THRESHOLD="${3:-5}"

usage() {
    echo "Usage: $0 <access.log | access.log.N.gz> [TOP_N] [THRESHOLD]" >&2
    exit 1
}

[[ -z "$LOG_FILE" ]] && usage

if [[ ! -r "$LOG_FILE" ]]; then
    echo "Error: cannot read '$LOG_FILE' (check the path and your permissions)." >&2
    exit 1
fi

if ! [[ "$TOP_N" =~ ^[0-9]+$ && "$THRESHOLD" =~ ^[0-9]+$ ]]; then
    echo "Error: TOP_N and THRESHOLD must be positive integers." >&2
    exit 1
fi

# Read plain or gzip-compressed logs the same way
read_log() {
    if [[ "$LOG_FILE" == *.gz ]]; then
        zcat -- "$LOG_FILE"
    else
        cat -- "$LOG_FILE"
    fi
}

# Count, sort and keep the top N lines.
# awk is used instead of head so the pipeline never breaks with SIGPIPE.
top_n() {
    sort | uniq -c | sort -rn | awk -v n="$TOP_N" 'NR <= n'
}

section() {
    echo
    echo "--- $1 ---"
}

# Field helpers for the Combined Log Format:
#   IP - user [time] "METHOD /path HTTP/x" STATUS SIZE "referer" "user-agent"
# Splitting on double quotes: $1 = IP and time, $2 = request line, $3 = status and size
ips()      { read_log | awk '{print $1}'; }
paths()    { read_log | awk -F'"' '{split($2, r, " "); print r[2]}'; }
statuses() { read_log | awk -F'"' '{split($3, s, " "); print s[1]}'; }

TOTAL=$(read_log | wc -l | tr -d ' ')
UNIQUE_IPS=$(ips | sort -u | wc -l | tr -d ' ')
FIRST_SEEN=$(read_log | awk -F'[][]' 'NR == 1 {print $2}')
LAST_SEEN=$(read_log | awk -F'[][]' '{t = $2} END {print t}')

echo "=== Apache Access Log Triage Report ==="
echo "Log file:        $LOG_FILE"
echo "Total requests:  $TOTAL"
echo "Unique IPs:      $UNIQUE_IPS"
echo "First entry:     ${FIRST_SEEN:-n/a}"
echo "Last entry:      ${LAST_SEEN:-n/a}"

section "Top $TOP_N client IPs"
ips | top_n

section "Top $TOP_N requested paths"
paths | top_n

section "HTTP status codes"
statuses | top_n

section "Possible brute force (IPs with >= $THRESHOLD responses of 401/403)"
BRUTE=$(read_log | awk -F'"' -v t="$THRESHOLD" '
    { split($1, a, " "); split($3, s, " ") }
    s[1] == 401 || s[1] == 403 { count[a[1]]++ }
    END { for (ip in count) if (count[ip] >= t) printf "%7d  %s\n", count[ip], ip }' | sort -rn)
echo "${BRUTE:-None found}"

section "Possible enumeration (IPs with >= $THRESHOLD responses of 404)"
ENUM=$(read_log | awk -F'"' -v t="$THRESHOLD" '
    { split($1, a, " "); split($3, s, " ") }
    s[1] == 404 { count[a[1]]++ }
    END { for (ip in count) if (count[ip] >= t) printf "%7d  %s\n", count[ip], ip }' | sort -rn)
echo "${ENUM:-None found}"

section "Suspicious request patterns (SQLi, path traversal, XSS)"
SUSPICIOUS=$(read_log | grep -iE "union(\s|%20|\+)+select|' *or *'?1'? *= *'?1|\.\./|%2e%2e|<script|%3cscript" || true)
if [[ -n "$SUSPICIOUS" ]]; then
    echo "$SUSPICIOUS"
else
    echo "None found"
fi

echo
echo "=== End of report ==="
echo "Note: these are leads for investigation, not proof of an attack."
