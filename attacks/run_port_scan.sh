#!/usr/bin/env bash
# Phase 9: Port scan attack
# Expected Mininet usage:
#   mininet> h6 bash attacks/run_port_scan.sh
#
# Optional overrides:
#   TARGET_IP=10.0.2.10 PORT_RANGE=1-1000 h6 bash attacks/run_port_scan.sh

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/common_attack_utils.sh"

ATTACK_TYPE="PORT_SCAN"
SOURCE_HOST="${SOURCE_HOST:-h6}"
SOURCE_IP="${SOURCE_IP:-$(get_source_ip)}"
TARGET_HOST="${TARGET_HOST:-h3}"
TARGET_IP="${TARGET_IP:-10.0.2.10}"
PORT_RANGE="${PORT_RANGE:-1-1000}"
TARGET_PORT="$PORT_RANGE"

require_tool nmap
ensure_attack_log

START_TIME="$(date -Iseconds)"
echo "[PHASE 9] Starting $ATTACK_TYPE from $SOURCE_HOST($SOURCE_IP) to $TARGET_HOST($TARGET_IP), ports $PORT_RANGE"

set +e
nmap -p "$PORT_RANGE" "$TARGET_IP"
STATUS=$?
set -e

END_TIME="$(date -Iseconds)"
NOTES="Command: nmap -p $PORT_RANGE $TARGET_IP; exit_status=$STATUS"
append_attack_log "$ATTACK_TYPE" "$SOURCE_HOST" "$SOURCE_IP" "$TARGET_HOST" "$TARGET_IP" "$TARGET_PORT" "$START_TIME" "$END_TIME" "$NOTES"

echo "[PHASE 9] Completed $ATTACK_TYPE. Logged to $LOG_FILE"
