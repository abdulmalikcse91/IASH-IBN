#!/usr/bin/env bash
set -euo pipefail

REPETITIONS="${1:-10}"
ENABLE_ML="${ENABLE_ML:-0}"

cd "$(dirname "$0")/.."

mkdir -p results/phase18

echo "========================================"
echo "Phase 18: Run Four Main Experiment Scenarios"
echo "Repetitions per attack per scenario: ${REPETITIONS}"
echo "Attack types: 7"
echo "Expected total runs: $((7 * 4 * REPETITIONS))"
echo "Output folder: results/phase18/"
echo "========================================"

ML_FLAG=""
if [[ "${ENABLE_ML}" == "1" ]]; then
  ML_FLAG="--enable-ml"
  echo "Hybrid detector ML mode: enabled"
else
  echo "Hybrid detector ML mode: disabled for reproducibility"
fi

python3 experiments/exp01_normal.py --repetitions "${REPETITIONS}" --reset ${ML_FLAG}
python3 experiments/exp02_attack_no_defense.py --repetitions "${REPETITIONS}" ${ML_FLAG}
python3 experiments/exp03_detection_only.py --repetitions "${REPETITIONS}" ${ML_FLAG}
python3 experiments/exp04_full_defense.py --repetitions "${REPETITIONS}" ${ML_FLAG}

echo "========================================"
echo "Phase 18 complete"
echo "Run log: results/phase18/scenario_runs.csv"
echo "Summary: results/phase18/phase18_summary.csv"
echo "Metadata: results/phase18/phase18_metadata.json"
echo "========================================"

python3 - <<'PY'
import csv
from pathlib import Path

run_log = Path("results/phase18/scenario_runs.csv")
summary_log = Path("results/phase18/phase18_summary.csv")

if run_log.exists():
    with run_log.open(newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    print(f"Total recorded runs: {len(rows)}")

if summary_log.exists():
    print("\nSummary preview:")
    with summary_log.open(newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    for row in rows[:12]:
        print(
            row["scenario_id"],
            row["attack_type"],
            "runs=", row["runs"],
            "detection_rate=", row["detection_rate"],
            "restoration_rate=", row["intent_restoration_rate"],
            "residual_risk=", row["mean_residual_risk_score"],
        )
PY
