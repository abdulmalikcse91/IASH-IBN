#!/usr/bin/env bash
# Parts 2 and 3: live campaigns, exactly as REVISION_TASK.md prescribes. Run by the user as root:
#   (check2: the 8-run validation with the instrumentation is finished and preserved; the stage now refuses to run)
#   sudo -E bash results/revision/part23_repro/run_part23.sh peers     # 80 runs  -> results/revision/campaign_peers.jsonl
#   (confirm: 200 runs, finished and protected; the stage now refuses to run)
# Supplementary classifier-only runs (approved 2026-12-16), mode ml_only_verified, K = 1 vs K = 3 paired:
#   sudo -E bash results/revision/part23_repro/run_part23.sh mlonly8     # 70 runs -> results/revision/campaign_mlonly_8sw.jsonl
#   sudo -E bash results/revision/part23_repro/run_part23.sh mlonly100   # 28 runs -> results/revision/campaign_mlonly_100sw.jsonl
# (stages "check" and "check2" were the 8-run checks before and with the instrumentation; their files are preserved and not re-run)
# Nothing here changes a setting: K, rollback sharing, seeds, sizes and run counts are fixed in revision/campaign.py.
# Every stage, both arms alike, runs with the measurement-only instrumentation of testbed.py (IASH_GT2, IASH_RUNLOG_DIR).
# campaign.py appends one line per run and skips finished runs, so a stage can be restarted with the same command;
# a crashed run leaves an "error" line (kept) and is attempted again.
set -Eeuo pipefail
STAGE=${1:?mlonly8|mlonly100}
ROOT=/home/lamim/Research/IBN-SDN-Project-main
REPRO=$ROOT/results/revision/part23_repro
OWNER=${SUDO_UID:-1000}:${SUDO_GID:-1000}
export IASH_PY=$ROOT/.venv/bin/python
M=$(readlink -f "$ROOT/results/revision/live_xgboost.joblib")
cd "$ROOT"
[ "$(id -u)" -eq 0 ] || { echo "run with sudo -E"; exit 1; }
[ -x "$IASH_PY" ] && [ -x "$ROOT/.venv/bin/ryu-manager" ] || { echo "controller environment missing"; exit 1; }
unset IASH_ML_CONFIRM IASH_SHARE_ROLLBACK              # campaign.py sets both per arm
unset IASH_REPS                                        # full campaigns only
case $STAGE in
  check2)  echo "check2 is finished and preserved; not re-run"; exit 1 ;;
  peers)   echo "peers is finished (80 runs) and protected; not re-run"; exit 1 ;;
  confirm) echo "confirm is finished (200 runs) and protected; not re-run"; exit 1 ;;
  mlonly8)   OUT=$ROOT/results/revision/campaign_mlonly_8sw.jsonl;   WHAT=mlonly8;   NSW=8;   NRUNS=70 ;;
  mlonly100) OUT=$ROOT/results/revision/campaign_mlonly_100sw.jsonl; WHAT=mlonly100; NSW=100; NRUNS=28 ;;
  *) echo "unknown stage (mlonly8 or mlonly100)"; exit 1 ;;
esac
RUN_ID=$(date +%Y%m%dT%H%M%S)_$STAGE; L=$REPRO/logs; mkdir -p "$L"; ST=$REPRO/status.tsv
[ -e "$ST" ] || printf 'time\tstage\trun_id\tevent\tdetail\n' > "$ST"
rec() { printf '%s\t%s\t%s\t%s\t%s\n' "$(date -Is)" "$STAGE" "$RUN_ID" "$1" "$2" >> "$ST"; echo "=== $1 $2"; }
export IASH_GT2=1 IASH_RUNLOG_DIR=$L/${RUN_ID}_runlogs; mkdir -p "$IASH_RUNLOG_DIR"

# earlier campaign results and the first check must stay byte-identical; the instrumented scripts are recorded
sha256sum --quiet -c "$REPRO/sha256_existing_before.txt"
sha256sum --quiet -c "$REPRO/sha256_check1_preserved.txt"
sha256sum --quiet -c "$REPRO/sha256_check2_preserved.txt"
sha256sum --quiet -c "$REPRO/sha256_protected_part1.txt"          # Part 1 results and evidence
sha256sum --quiet -c "$REPRO/sha256_protected_part3.txt"          # Part 3 results, logs, analysis, report
sha256sum --quiet -c "$REPRO/sha256_part2_results.txt"            # Part 2 confirm campaign, logs, analysis, report
sha256sum --quiet -c "$REPRO/sha256_part2_audit.txt"              # K = 3 audit, offline tests, replay, corrected latency, Part 4 assessment
sha256sum revision/testbed.py revision/campaign.py revision/iash_controller.py revision/host_tools.py revision/cleanup.sh \
  revision/fixes_ext.py revision/compare_fixes.py "$REPRO/validate_mlonly.py" "$M" > "$L/${RUN_ID}_sha256_scripts.txt"
lines0=$( [ -e "$OUT" ] && wc -l < "$OUT" || echo 0 )
rec start "output=$OUT existing_lines=$lines0 model=$M python=$(python3 -V 2>&1) ryu_python=$($IASH_PY -V 2>&1) IASH_GT2=1 runlogs=$IASH_RUNLOG_DIR"

set +e
systemd-inhibit --what=sleep:idle --who=iash-part23 --why="JNSM Parts 2-3 campaigns" \
  /usr/bin/time -v python3 revision/campaign.py "$WHAT" "$OUT" "$M" > "$L/$RUN_ID.log" 2>&1
rc=$?
set -e
cp -r /tmp/iash "$L/${RUN_ID}_iash_tmp" 2>/dev/null || true      # full logs of the last testbed, topology, policy
# testbed left behind? (cleanup.sh ran at the last close)
left_br=$(ovs-vsctl --timeout=10 list-br | grep -cE '^s[0-9]+$' || true)
left_if=$(ip -o link show | grep -cE 's[0-9]+-eth[0-9]+' || true)
left_pr=$(pgrep -c -x hping3 || true)/$(pgrep -c -x iperf3 || true)/$(ps ax -o args | grep -c '^bash.*mininet:' || true)
rec leftovers "bridges=$left_br links=$left_if hping3/iperf3/mininet_shells=$left_pr all_bridges=[$(ovs-vsctl --timeout=10 list-br | paste -sd, -)]"
lines1=$( [ -e "$OUT" ] && wc -l < "$OUT" || echo 0 )
errs=0; [ -e "$OUT" ] && errs=$(grep -c '"error"' "$OUT" || true)
rec end "exit=$rc lines_added=$((lines1 - lines0)) error_lines_total=$errs"
if [ "$lines1" -gt "$lines0" ]; then
  if python3 "$REPRO/validate_stage.py" "$OUT" $((lines0 + 1)) "$IASH_RUNLOG_DIR" > "$L/${RUN_ID}_validate.log" 2>&1
  then rec instrumentation_check "PASS ($(head -1 "$L/${RUN_ID}_validate.log"))"
  else rec instrumentation_check "FAIL (see $L/${RUN_ID}_validate.log)"; rc=1; fi
  if python3 "$REPRO/validate_mlonly.py" "$OUT" "$NSW" "$NRUNS" > "$L/${RUN_ID}_validate_mlonly.log" 2>&1
  then rec mlonly_check "PASS ($(head -1 "$L/${RUN_ID}_validate_mlonly.log"))"
  else rec mlonly_check "FAIL (see $L/${RUN_ID}_validate_mlonly.log)"; rc=1; fi
fi
if sha256sum --quiet -c "$REPRO/sha256_existing_before.txt" && sha256sum --quiet -c "$REPRO/sha256_check1_preserved.txt" \
   && sha256sum --quiet -c "$REPRO/sha256_check2_preserved.txt" \
   && sha256sum --quiet -c "$REPRO/sha256_protected_part1.txt" && sha256sum --quiet -c "$REPRO/sha256_protected_part3.txt" \
   && sha256sum --quiet -c "$REPRO/sha256_part2_results.txt" && sha256sum --quiet -c "$REPRO/sha256_part2_audit.txt"
then rec earlier_results_unchanged OK; else rec earlier_results_unchanged CHANGED; rc=1; fi
chown -R "$OWNER" "$REPRO" "$OUT" 2>/dev/null || true
exit $rc
