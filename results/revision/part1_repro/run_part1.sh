#!/usr/bin/env bash
# Part 1 pipeline, run exactly as REVISION_TASK.md prescribes:
# default rows, --max-mb 200, fixed seeds/folds/models, datasets run one after the other.
#
# Failure handling
#  - Sampling, moving and checksumming stop the pipeline on any error (set -e).
#  - Each launch writes into its own logs/<RUN_ID>/ folder; earlier logs are never overwritten.
#  - Every detector run records its exit status and a completeness check in logs/<RUN_ID>/status.tsv.
#  - A detector result counts as COMPLETE only if exit status is 0 AND the JSON passes
#    validate_detector_json.py. Otherwise the JSON is moved to attempts/<RUN_ID>/ with the
#    suffix .INCOMPLETE, so no failed or partial result stays under its normal name.
#  - If a detector JSON already exists when a run starts, it is moved to attempts/<RUN_ID>/
#    (never deleted) before the run.
#  - Existing samples are reused only if they match sha256_samples.txt; partial samples abort.
set -Eeuo pipefail
ROOT=/home/lamim/Research/IBN-SDN-Project-main
PY=$ROOT/.venv-revision-detector/bin/python
REPRO=$ROOT/results/revision/part1_repro
RUN_ID=$(date +%Y%m%dT%H%M%S)
L=$REPRO/logs/$RUN_ID
A=$REPRO/attempts/$RUN_ID
D=/home/lamim/Research/JNSM_RAW_DATASETS
ST=$L/status.tsv
cd "$ROOT"
mkdir -p "$L" datasets/public
[ -e "$ST" ] && { echo "status file exists: $ST"; exit 1; }
printf 'time\tstep\texit_status\tresult\n' > "$ST"
trap 'rc=$?; printf "%s\t%s\t%s\t%s\n" "$(date -Is)" "pipeline" "$rc" "ABORTED at line $LINENO: $BASH_COMMAND" >> "$ST"; echo "ABORTED rc=$rc line $LINENO"' ERR
rec() { printf '%s\t%s\t%s\t%s\n' "$(date -Is)" "$1" "$2" "$3" >> "$ST"; echo "=== $(date -Is) $1 exit=$2 $3"; }

# 0. baseline checksums must exist and be complete before anything runs
for f in sha256_raw_datasets_before.txt sha256_existing_results_before.txt sha256_scripts_before.txt sha256_manuscript_before.txt pip_freeze_before.txt environment_before.txt; do
  [ -s "$REPRO/$f" ] || { echo "baseline file missing or empty: $f"; false; }
done
[ "$(wc -l < "$REPRO/sha256_raw_datasets_before.txt")" -eq 26 ] || { echo "expected 26 raw CSV checksums"; false; }
( cd "$ROOT" && sha256sum --quiet -c "$REPRO/sha256_scripts_before.txt" ) || { echo "scripts changed since baseline"; false; }
rec baseline_check 0 OK

# 1. samples
S=(datasets/public/public_sample_cicddos2019.csv.xz datasets/public/public_sample_cicddos2019_counts.csv
   datasets/public/public_sample_cicids2017.csv.xz datasets/public/public_sample_cicids2017_counts.csv)
present=0; for f in "${S[@]}"; do [ -e "$f" ] && present=$((present+1)); done
if [ "$present" -eq 4 ] && [ -s "$REPRO/sha256_samples.txt" ] && sha256sum --quiet -c "$REPRO/sha256_samples.txt"; then
  rec samples 0 "REUSED existing samples, checksums verified"
elif [ "$present" -ne 0 ]; then
  echo "partial or unverified samples present in datasets/public; refusing to continue"; false
else
  for f in revision/public_sample_cicddos2019.csv.xz revision/public_sample_cicids2017.csv.xz; do
    [ -e "$f" ] && { echo "leftover sample in revision/: $f"; false; }
  done
  /usr/bin/time -v "$PY" revision/make_public_sample.py "$D/CICDDoS2019/01-12" "$D/CICDDoS2019/03-11" --name cicddos2019 --max-mb 200 > "$L/make_sample_cicddos2019.log" 2>&1
  grep -q '^Done:' "$L/make_sample_cicddos2019.log"
  rec sample_cicddos2019 0 OK
  /usr/bin/time -v "$PY" revision/make_public_sample.py "$D/CICIDS2017/MachineLearningCVE" --name cicids2017 --max-mb 200 > "$L/make_sample_cicids2017.log" 2>&1
  grep -q '^Done:' "$L/make_sample_cicids2017.log"
  rec sample_cicids2017 0 OK
  for n in cicddos2019 cicids2017; do
    mv -n "revision/public_sample_${n}.csv.xz" "revision/public_sample_${n}_counts.csv" datasets/public/
    [ -s "datasets/public/public_sample_${n}.csv.xz" ] && [ -s "datasets/public/public_sample_${n}_counts.csv" ]
    [ ! -e "revision/public_sample_${n}.csv.xz" ]
  done
  sha256sum "${S[@]}" > "$REPRO/sha256_samples.txt"
  sha256sum --quiet -c "$REPRO/sha256_samples.txt"
  rec move_and_checksum 0 OK
fi
cp -n datasets/public/public_sample_*_counts.csv "$REPRO/" || true
xz -t datasets/public/public_sample_cicddos2019.csv.xz datasets/public/public_sample_cicids2017.csv.xz
rec xz_integrity 0 OK

# 2. detector runs: a failure is recorded, never hidden; the next dataset still runs
trap - ERR
set +e
overall=0
for n in cicddos2019 cicids2017; do
  J=results/revision/detector_sample_${n}.json
  if [ -e "$J" ]; then mkdir -p "$A"; mv -n "$J" "$A/" && rec "preserve_previous_$n" 0 "moved to $A"; fi
  [ -e "$J" ] && { rec "detector_$n" 1 "FAILED: could not move previous result"; overall=1; continue; }
  echo "=== $(date -Is) START detector_$n"
  PYTHONUNBUFFERED=1 /usr/bin/time -v "$PY" revision/detector_study.py sample results/revision "datasets/public/public_sample_${n}.csv.xz" "$n" > "$L/detector_${n}.log" 2>&1
  rc=$?
  if [ "$rc" -eq 0 ] && "$PY" "$REPRO/validate_detector_json.py" "$J" "$n" > "$L/validate_${n}.log" 2>&1; then
    sha256sum "$J" > "$REPRO/sha256_detector_sample_${n}.txt"
    rec "detector_$n" "$rc" COMPLETE
  else
    [ "$rc" -eq 0 ] || "$PY" "$REPRO/validate_detector_json.py" "$J" "$n" > "$L/validate_${n}.log" 2>&1
    if [ -e "$J" ]; then mkdir -p "$A"; mv -n "$J" "$A/detector_sample_${n}.json.INCOMPLETE"; fi
    rec "detector_$n" "$rc" "FAILED_OR_INCOMPLETE (see $L/detector_${n}.log, $L/validate_${n}.log)"
    overall=1
  fi
done

# 3. state after: raw data, earlier results and manuscript must be unchanged
bash "$REPRO/record_state.sh" "after_$RUN_ID" > "$L/record_after.log" 2>&1
chk() { # name, dir, checksum file: verifies every file listed in the baseline
  if ( cd "$2" && sha256sum --quiet -c "$3" ) > "$L/verify_$1.log" 2>&1; then rec "unchanged_$1" 0 OK
  else rec "unchanged_$1" 1 "CHANGED (see $L/verify_$1.log)"; overall=1; fi
}
chk raw_datasets "$D" "$REPRO/sha256_raw_datasets_before.txt"
chk existing_results "$ROOT" "$REPRO/sha256_existing_results_before.txt"
chk manuscript "$ROOT" "$REPRO/sha256_manuscript_before.txt"
rec pipeline "$overall" "$([ $overall -eq 0 ] && echo ALL_COMPLETE || echo SEE_FAILURES)"
exit $overall
