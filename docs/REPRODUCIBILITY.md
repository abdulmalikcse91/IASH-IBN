# Reproducibility guide

## Distinguish the experiment generations
- Testbed A: original project, original model and experiment protocols, with results in the phase directories.
- Testbed B: first manuscript revision, archived raw records and analysis under results/revision.
- Testbed C: final controller improvements and supplementary classifier-only measurements. The four campaigns have 200, 70, 28 and 80 records respectively (378 total, 189 pairs).

Use the latest supplied source in revision/. The source archive dated 17 December 2026 identifies revision-final commit 84727a8 as its base, with some uncommitted files in its index. Three files (campaign.py, testbed.py, iash_controller.py) differ from the earlier code ZIP; the handoff also contains fixes_ext.py. The earlier source is kept separately in archive/earlier_revision_code. Do not substitute it for the final code.

## Environment
The original environment is documented in docs/phase1_environment_setup.md and the recorded Testbed A environment files. The revision environment and requirements are documented in revision/README.md, revision/requirements_controller.txt, revision/requirements_detector.txt and results/revision/part1_repro/environment*.txt and pip_freeze*.txt. The controller uses Ryu 4.34, OpenFlow 1.3, Mininet and Open vSwitch. The controller and detector use separate Python environments. Follow the recorded dependency versions; the original and final requirements are not interchangeable.

The archived shell launchers retain the original absolute paths, and the archived campaign/test scripts can expect files not supplied. Treat them as provenance and adapt paths only in a separate working copy. Never run them as-is on a production machine. The existing raw records should be treated as immutable.

## Offline inspection
From the repository root, verify supplied files with:

    sha256sum -c SHA256SUMS.txt

The checksum inventory covers the assembled content excluding the checksum file itself. Historical checksums are preserved unmodified, but some reference omitted source files, original path names, or earlier revisions. The release verification report identifies missing artifacts and hash differences. Do not assume all historical manifests will verify in this reconstructed snapshot.

The raw and derived JSON/JSONL results are readable independently of the missing fitted model or public CSV samples. The archived statistical scripts in results/revision/part23_repro can be used for appropriate independent checks in a separate copy; consult each script's usage header. Any new analysis output should be written to a distinct path rather than overwriting the archived evidence.

## Full replay
Regenerating the exact sampled detector input requires the raw datasets and exact published sample checksums. Replaying the original deployed model requires the original live_xgboost.joblib. A newly fitted model is a new artifact, not automatically the same deployed model. The original analysis scripts analyse_confirm.py, analyse_peers.py and analyse_mlonly.py are not included in the supplied archives. Obtain these and remaining missing artifacts before claiming complete computational reproduction. Follow the installed versions and paths in the original technical records; no end-to-end execution has been validated during packaging.

See DATASETS_AND_MISSING_ARTIFACTS.md for the required files and RESULTS_INDEX.md for the locations of the recorded outcomes.


## Final artifact recovery update

All 11 previously missing experimental artifacts have been recovered and verified against their original historical SHA-256 checksums. This includes both benchmark samples, the deployed XGBoost model, three analysis scripts and five supporting records. This update supersedes earlier missing-artifact statements. Full raw benchmark datasets remain external. No new experiments were performed. Dataset redistribution permissions must be checked before publishing.
