# IASH-IBN: Intent-Aware Self-Healing Security for Software-Defined Networks

Research implementation and archived experimental evidence for the IASH-IBN framework. The framework integrates intent translation, hybrid threat detection, adaptive mitigation, assurance verification and recovery in an SDN environment.

**Release status:** prepared as a private repository snapshot from the supplied project and revision archives. Author approval, licensing and release checks are pending. It is not yet a public repository. This is not a byte-for-byte image of the entire laboratory computer or the original Git history.

## Project layout

| Path | Content |
| --- | --- |
| `controller/`, `detection/`, `intent/`, `topology/`, `experiments/` | Original framework and experiments |
| `benchmarks/`, `datasets/`, `models/` | Original training and benchmarking code, dataset documentation and supplied original model artifacts |
| `revision/` | Latest supplied controller, testbed, intent translator, campaign, classifier and analysis code |
| `results/phase*/` | Original experiments, including the original benchmark and scalability evidence |
| `results/revision/` | Archived first-revision and final-revision records, derived analysis, checksums and scripts |
| `results/revision/part1_repro/` | Public-dataset analysis, sample counts, environment and cross-day scripts |
| `results/revision/part23_repro/` | Confirmation, controller coordination, classifier-only study, statistical analysis and run logs |
| `results/publication_figures/` | Supplied manuscript figure assets, not newly regenerated |
| `archive/earlier_revision_code/` | Earlier source snapshot for provenance; not the active implementation |
| `docs/` | Original documentation and release guidance |

## Start here

- [Reproducibility](docs/REPRODUCIBILITY.md)
- [Dataset access and missing artifacts](docs/DATASETS_AND_MISSING_ARTIFACTS.md)
- [Results index](docs/RESULTS_INDEX.md)
- [Release verification](docs/RELEASE_VERIFICATION.md)
- [GitHub setup](docs/GITHUB_UPLOAD.md)
- [Source provenance](docs/SOURCE_PROVENANCE.tsv)

The original and revised testbeds and detector protocols must not be pooled indiscriminately. Original results are archived as historical evidence; use the corrected final detector and paired statistical analyses for revised manuscript claims.

All Mininet experiments are intended for an isolated, authorized, disposable emulation environment. Do not run cleanup or traffic scripts on production hosts. Some archived scripts contain original local paths or require missing artifacts; read the reproducibility notes before running them. No live campaign has been rerun to construct this package.

No license has been selected on behalf of the authors. Check redistribution rights for any third-party code, models and records before making the repository public.


## Final artifact recovery update

All 11 previously missing experimental artifacts have been recovered and verified against their original historical SHA-256 checksums. This includes both benchmark samples, the deployed XGBoost model, three analysis scripts and five supporting records. This update supersedes earlier missing-artifact statements. Full raw benchmark datasets remain external. No new experiments were performed. Dataset redistribution permissions must be checked before publishing.
