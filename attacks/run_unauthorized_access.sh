#!/usr/bin/env bash
# Phase 9: Unauthorized SSH access attempt
# Expected Mininet usage:
#   mininet> h5 bash attacks/run_unauthorized_access.sh
#   mininet> h6 bash attacks/run_unauthorized_access.sh
#
# Optional overrides:
#   SOURCE_HOST=h6 TARGET_IP=10.0.2.20 TARGET_PORT=22 h6 bash attacks/run_unauthorized_access.sh

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/common_attack_utils.sh"

ATTACK_TYPE="UNAUTHORIZED_SSH_ACCESS"
SOURCE_HOST="${SOURCE_HOST:-h5}"
SOURCE_IP="${SOURCE_IP:-$(get_source_ip)}"
TARGET_HOST="${TARGET_HOST:-h4}"
TARGET_IP="${TARGET_IP:-10.0.2.20}"
TARGET_PORT="${TARGET_PORT:-22}"
TIMEOUT_SECONDS="${TIMEOUT_SECONDS:-5}"

ensure_attack_log

if command -v nc >/dev/null 2>&1; then
    ACCESS_TOOL="nc"
elif command -v netcat >/dev/null 2>&1; then
    ACCESS_TOOL="netcat"
else
    echo "[ERROR] Required tool not found: nc/netcat"
    echo "[HINT] Install it with: sudo apt install -y netcat-openbsd"
    exit 1
fi

START_TIME="$(date -Iseconds)"
echo "[PHASE 9] Starting $ATTACK_TYPE from $SOURCE_HOST($SOURCE_IP) to $TARGET_HOST($TARGET_IP:$TARGET_PORT)"

set +e
"$ACCESS_TOOL" -zv -w "$TIMEOUT_SECONDS" "$TARGET_IP" "$TARGET_PORT"
STATUS=$?
set -e

END_TIME="$(date -Iseconds)"
NOTES="Command: $ACCESS_TOOL -zv -w $TIMEOUT_SECONDS $TARGET_IP $TARGET_PORT; exit_status=$STATUS"
append_attack_log "$ATTACK_TYPE" "$SOURCE_HOST" "$SOURCE_IP" "$TARGET_HOST" "$TARGET_IP" "$TARGET_PORT" "$START_TIME" "$END_TIME" "$NOTES"

echo "[PHASE 9] Completed $ATTACK_TYPE. Logged to $LOG_FILE"
