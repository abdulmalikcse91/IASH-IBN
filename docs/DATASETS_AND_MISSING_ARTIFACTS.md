# Dataset access and missing artifacts

CICIDS2017 and CICDDoS2019 are external public benchmark datasets from the Canadian Institute for Cybersecurity (UNB). Obtain them from the original provider and respect its usage terms. The original project documents dataset layout in datasets/public/README.md. The final sample generation code is revision/make_public_sample.py, and its recorded inputs, sample statistics and expected hashes are under results/revision/part1_repro/.

Not present in the supplied archives:
- Original raw CICIDS2017 and CICDDoS2019 CSV files.
- Exact public_sample_cicddos2019.csv.xz and public_sample_cicids2017.csv.xz, expected at datasets/public/. Their row-count CSVs and original checksums ARE included. 
- results/revision/live_xgboost.joblib, the originally deployed live-flow model (original checksum recorded in historical manifests).
- results/revision/part23_repro/analyse_confirm.py, analyse_peers.py, analyse_mlonly.py and some check-stage intermediate records (see verification inventory).
- Original large earlier development archive results/jnsm_revision/ (reported as 1.7 GB in the handoff); not required to inspect the selected original run evidence but not available here.
- Original Git history and working environments, deliberately not imported.

The two sampled CSVs and the deployed model must be restored from the author's original machine if exact replay is required. Use the existing SHA-256 manifests to confirm identity. Do not overwrite stored results with newly generated numbers. Large or license-restricted data should be distributed through an approved external repository or provider link, not blindly committed.

The original archive includes several original trained models and the synthetic dataset generator; those are retained. The small supplied model artifacts do not substitute for the missing deployed model.

This snapshot excludes manuscript source/PDF, formal reviewer comments, response letter, revision approval correspondence and Part 4 text-drafting notes. The underlying Part 4 experiment evidence (detector_adversarial.json and experimental code) is included. No artificial placeholders or fabricated files have been created.


## Final artifact recovery update

All 11 previously missing experimental artifacts have been recovered and verified against their original historical SHA-256 checksums. This includes both benchmark samples, the deployed XGBoost model, three analysis scripts and five supporting records. This update supersedes earlier missing-artifact statements. Full raw benchmark datasets remain external. No new experiments were performed. Dataset redistribution permissions must be checked before publishing.
