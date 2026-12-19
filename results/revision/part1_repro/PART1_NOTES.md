# Part 1: CICDDoS2019 and CICIDS2017 re-test: execution notes

Branch `revision-final`, base commit `fdf0a53`. Python 3.10 environment `.venv-revision-detector`
(versions in `pip_freeze_before.txt`, matching `revision/requirements_detector.txt`).
Pipeline: `run_part1.sh`; run status per step: `logs/<RUN_ID>/status.tsv`.

## 1. Leakage in the submitted benchmark (confirmed before any run)

* All 18 original CICDDoS2019 CSVs (11 in 01-12, 7 in 03-11) share one 88-column header,
  whose first column is `Unnamed: 0` (the row index of the original export).
* `benchmarks/run_cicddos2019_benchmark.py` drops `Flow ID, Source IP, Destination IP, Timestamp,
  SimillarHTTP, Label`. Applying this list plus its numeric coercion leaves **82 columns, and
  `Unnamed: 0` is the first of them**. It was a training feature in the submitted result.
* The summary (`results/phase13/cicddos2019_public_benchmark_summary.txt`) reports 180,000 rows from
  18 files = 10,000 per file. The loader reads 100,000-row chunks and samples `max_rows_per_file`
  rows from the first chunk only, so every file contributed rows from its first 100,000 lines.
  No duplicate removal, one random 80/20 split; 2,701 benign of 180,000.

## 2. Data used now

Raw data (unchanged, SHA-256 in `sha256_raw_datasets_before.txt`, re-verified after the run):
`/home/lamim/Research/JNSM_RAW_DATASETS/CICDDoS2019/{01-12,03-11}`, `.../CICIDS2017/MachineLearningCVE`.
The paths in `results/phase13/*summary.txt` (`/mnt/c/Users/lumiy/...`) have moved; the user gave these.

Samples: `revision/make_public_sample.py`, default row numbers (40,000 benign + 40,000 attack),
`--max-mb 200`, seed 42, whole-file uniform sampling. Both compressed files are far below the limit
(5.1 MB and 5.9 MB), so no rows were cut. Files in `datasets/public/` (not committed), checksums in
`sha256_samples.txt`. Independent recount: `dataset_stats_<name>.json` (script `sample_stats.py`);
the sampler's counts files agree with the rows in the samples for every file and label.

## 3. Audit of the evaluation code (`revision/detector_study.py sample`)

* Train/test separation: imputer, scaler and one-hot encoder are fitted inside `fit_predict` on the
  training fold only. StratifiedKFold(5, shuffle, random_state=42). Deep models: early stopping on a
  12 % random part of the training fold, never on the test fold.
* Features: `submitted` = all numeric columns incl. `Unnamed: 0`; `clean` = without `Unnamed: 0`;
  `strict` = clean without `Source Port, Destination Port, Src Port, Dst Port, Inbound`.
  The sampler's metadata (`addr_group, file_row, source_file`) and the label are never features.
* Duplicates: rows identical in all clean features *and* the label are removed before any split.
* The GPU is disabled by the script (`CUDA_VISIBLE_DEVICES=""`, tensorflow-cpu); kept as fixed.

## 4. Limitations (documented, not changed: the protocol is fixed)

1. **Address-pair overlap.** Folds are stratified, not grouped by `addr_group`. In the CICDDoS2019
   sample, 80,000 rows come from 3,692 source/destination pairs; the largest pair holds 19,995 rows
   and 75,146 rows lie in pairs with ≥5 rows; **no pair contains both classes**. The same pair thus
   appears in training and test folds, and a model can learn pair-specific traffic. The five-fold
   scores are therefore an upper bound for unseen hosts; the cross-day test is the stronger check.
   CICIDS2017 (MachineLearningCVE) has no IP columns, so the overlap cannot be measured or grouped.
2. **Whole-sample feature filtering.** Columns that are entirely missing, and after de-duplication
   columns with a single value, are dropped using the whole sample before the folds are formed.
   This uses no labels. CICDDoS2019: 12 constant columns dropped (69 features in `cv`);
   CICIDS2017: 8 dropped (70 features in `cv`). No all-missing columns in either.
3. **Duplicate handling.** Duplicates are defined on the clean features. Rows that differ only in
   ports/`Inbound` stay in, and can fall into different folds: 30,129 such rows in CICDDoS2019 and
   6,129 in CICIDS2017 remain after de-duplication (counted with the label). Removed duplicates:
   CICDDoS2019 881 (879 benign, 2 attack); CICIDS2017 5,201 (590 benign, 4,611 attack).
   No clean feature vector carries both labels in CICDDoS2019; one does in CICIDS2017 (kept twice, once per label).
4. CICIDS2017 has no `Unnamed: 0` column, so `submitted` equals `clean` and there is no `index_only` row.
5. The index-only audit measures the index in *this* uniform sample. The submitted run drew rows from
   the first 100,000 lines of each file, a different distribution of index values. How much the index
   contributed in the submitted run itself was not measured here, so a weak index-only score in this
   sample does not show that the index was harmless there.
