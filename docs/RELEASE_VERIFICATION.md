# Release verification

- All four ZIPs used in the assembly passed ZIP CRC checks.
- All 1100 file hashes listed by the Claude Code handoff matched its archived bytes.
- All 1096 copied file paths matched their source bytes, including the ten independently uploaded result files.
- Python scripts: 87 parsed successfully (syntax check only; no research code executed).
- JSON documents: 101 valid; JSONL files: 13 parsed successfully.
- Final paired campaign records: confirmation 200; classifier-only 8 switches 70; classifier-only 100 switches 28; shared controller rollback 80. Total 378 records.
- Largest file: `results/revision/live_flows.jsonl`, 20.49 MiB. No individual file exceeds 100 MiB.
- A basic scan of textual source and records for common token formats, embedded URL credentials, private-key headers and literal password assignments found no matches; this is not a formal security audit.
- No live network experiments, model training or end-to-end reproduction were performed during packaging.
- Historic manifests may name files from earlier code snapshots or source files not provided. See HISTORICAL_CHECKSUM_AUDIT.tsv: {'not_in_snapshot': 28, 'match': 980, 'external_or_original_working_directory': 52, 'different_version': 6} across historical manifest entries; counts include repeats.

## Missing targets in archived project-relative checksum manifests
- `REVISION_TASK.md`
- `datasets/public/public_sample_cicddos2019.csv.xz`
- `datasets/public/public_sample_cicids2017.csv.xz`
- `paper_revision/REVISION_PLAN.md`
- `paper_revision/Response_to_Reviewers.tex`
- `paper_revision/manuscript.tex`
- `paper_revision/mark.tex`
- `results/revision/live_xgboost.joblib`
- `results/revision/part23_repro/__pycache__/validate_stage.cpython-314.pyc`
- `results/revision/part23_repro/analyse_confirm.py`
- `results/revision/part23_repro/analyse_mlonly.py`
- `results/revision/part23_repro/analyse_peers.py`
- `results/revision/part23_repro/check2_peers.jsonl`
- `results/revision/part23_repro/check_peers.jsonl`
- `results/revision/part23_repro/compare_fixes_output.txt`
- `results/revision/part23_repro/fixes_ext_peers.json`
- `results/revision/part23_repro/fixes_latency_corrected.json`
- `results/revision/part4/PART4_ASSESSMENT.md`
- `results/revision/part4/PART4_FINAL.md`

## Targets that differ from at least one historical checksum
- `revision/campaign.py`
- `revision/iash_controller.py`
- `revision/testbed.py`

The differences above may reflect intentional revisions, not corruption; no older checksum was changed. The new top-level SHA256SUMS.txt inventories the exact assembled version. Keep the original archives independently.


## Final artifact recovery update

All 11 previously missing experimental artifacts have been recovered and verified against their original historical SHA-256 checksums. This includes both benchmark samples, the deployed XGBoost model, three analysis scripts and five supporting records. This update supersedes earlier missing-artifact statements. Full raw benchmark datasets remain external. No new experiments were performed. Dataset redistribution permissions must be checked before publishing.
