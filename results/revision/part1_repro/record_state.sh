#!/usr/bin/env bash
# Records the environment and SHA-256 checksums for Part 1.
# usage: record_state.sh <tag>   (tag = before | after)
set -euo pipefail
TAG=${1:?tag}
ROOT=/home/lamim/Research/IBN-SDN-Project-main
OUT=$ROOT/results/revision/part1_repro
PY=$ROOT/.venv-revision-detector/bin/python
RAW=/home/lamim/Research/JNSM_RAW_DATASETS
cd "$ROOT"
{
  echo "date: $(date -Is)"
  echo "git_head: $(git rev-parse HEAD)"
  echo "git_branch: $(git rev-parse --abbrev-ref HEAD)"
  echo "python: $($PY -VV)"
  echo "kernel: $(uname -a)"
  echo "--- lscpu"; lscpu | grep -E 'Model name|^CPU\(s\)|Thread|Core|Socket'
  echo "--- memory"; free -b
  echo "--- gpu"; nvidia-smi --query-gpu=name,driver_version,memory.total --format=csv || true
  echo "--- disk"; df -h "$ROOT"
} > "$OUT/environment_$TAG.txt"
$PY -m pip freeze > "$OUT/pip_freeze_$TAG.txt"
( cd "$RAW" && find CICDDoS2019 CICIDS2017 -type f -name '*.csv' -print0 | sort -z | xargs -0 sha256sum ) > "$OUT/sha256_raw_datasets_$TAG.txt"
( cd "$RAW" && find CICDDoS2019 CICIDS2017 -type f -name '*.csv' -print0 | sort -z | xargs -0 stat -c '%n %s %Y' ) > "$OUT/raw_datasets_size_mtime_$TAG.txt"
sha256sum results/revision/*.json results/revision/*.jsonl results/revision/*.npy results/revision/*.joblib > "$OUT/sha256_existing_results_$TAG.txt"
sha256sum revision/*.py revision/*.txt revision/*.sh revision/*.yaml REVISION_TASK.md benchmarks/run_cicddos2019_benchmark.py > "$OUT/sha256_scripts_$TAG.txt"
sha256sum paper_revision/*.tex > "$OUT/sha256_manuscript_$TAG.txt"
echo "recorded $TAG"
