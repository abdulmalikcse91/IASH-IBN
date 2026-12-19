#!/usr/bin/env bash
# Common helper functions for repeatable Phase 9 attack traffic scripts.
# These scripts are intended to be executed from inside Mininet hosts, for example:
#   mininet> h6 bash attacks/run_icmp_flood.sh

set -u

LOG_FILE="${LOG_FILE:-results/logs/attack_log.csv}"

ensure_attack_log() {
    mkdir -p "$(dirname "$LOG_FILE")"

    if [ ! -f "$LOG_FILE" ]; then
        echo "timestamp,attack_type,source_host,source_ip,target_host,target_ip,target_port,start_time,end_time,notes" > "$LOG_FILE"
    fi
}

get_source_ip() {
    ip -4 addr show | awk '/inet / && $2 !~ /^127\./ {split($2,a,"/"); print a[1]; exit}'
}

csv_escape() {
    local value="${1:-}"
    value="${value//\"/\"\"}"
    printf '"%s"' "$value"
}

append_attack_log() {
    local attack_type="$1"
    local source_host="$2"
    local source_ip="$3"
    local target_host="$4"
    local target_ip="$5"
    local target_port="$6"
    local start_time="$7"
    local end_time="$8"
    local notes="$9"
    local timestamp

    timestamp="$(date -Iseconds)"

    {
        printf "%s," "$timestamp"
        csv_escape "$attack_type"; printf ","
        csv_escape "$source_host"; printf ","
        csv_escape "$source_ip"; printf ","
        csv_escape "$target_host"; printf ","
        csv_escape "$target_ip"; printf ","
        csv_escape "$target_port"; printf ","
        csv_escape "$start_time"; printf ","
        csv_escape "$end_time"; printf ","
        csv_escape "$notes"
        printf "\n"
    } >> "$LOG_FILE"
}

require_tool() {
    local tool="$1"
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "[ERROR] Required tool not found: $tool"
        echo "[HINT] Install it with: sudo apt install -y hping3 nmap netcat-openbsd"
        exit 1
    fi
}

run_with_timeout() {
    local duration="$1"
    shift

    if command -v timeout >/dev/null 2>&1; then
        timeout "$duration" "$@"
    else
        "$@"
    fi
}
