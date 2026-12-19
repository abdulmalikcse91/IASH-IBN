# Revision package

Code for the experiments that were added to the revised manuscript.

| File | Purpose |
|---|---|
| `intent_translator.py` | Intent schema, parser, compiler, priorities, conflict analysis, signature and invariant checks (Section 4.2.1) |
| `mitigation_policy.py` | Severity, initial action `R(.)` and escalation rule (Section 4.2.3) |
| `assurance.py` | Assurance predicate, residual risk and thresholds (Section 4.2.4) |
| `iash_controller.py` | Ryu controller with the closed loop |
| `testbed.py`, `host_tools.py`, `cleanup.sh` | Mininet testbed, traffic and attack generators, one run of the loop, independent ground truth |
| `campaign.py` | Live campaigns: `main`, `partial`, `faults`, `scale`, `load`, `multi`, `noml` (control with the classifier off), `confirm` and `peers` (the two controller fixes with paired controls), `push` |
| `collect_dataset.py` | Records the labelled live-flow dataset |
| `detector_study.py` | `synthetic`, `live`, `public`, `adversarial`, `train_live` (model for the campaigns), `deployed_check`, `sample` (re-test of a public dataset) |
| `make_public_sample.py` | Draws a small random sample of CICDDoS2019 or CICIDS2017 from the full files |
| `compare_fixes.py` | Compares the campaigns `confirm` and `peers` with their paired controls |
| `translator_bench.py` | Translator test suite and timing |
| `analyse.py` | Turns the raw logs into `results/revision/summary.json` |
| `make_figures.py` | Draws the new figures from the results: `make_figures.py <results> <outdir>` |

## Requirements
Ubuntu 22.04 or 24.04, root, Open vSwitch, Mininet 2.3.0, `iperf3 hping3 nmap tcpdump ethtool`, Python 3.10 for Ryu 4.34.

Ryu 4.34 imports a name that newer `eventlet` versions removed. Either install `eventlet==0.30.2`, or change the import in
`ryu/app/wsgi.py` to `import eventlet.wsgi; ALREADY_HANDLED = getattr(eventlet.wsgi, "ALREADY_HANDLED", [])`.

## Run
```
export IASH_PY=/path/to/venv/bin/python        # environment that contains ryu
sudo -E python3 collect_dataset.py ../results/revision/live_flows.jsonl 104
python3 detector_study.py train_live ../results/revision
sudo -E python3 campaign.py main ../results/revision/campaign_main.jsonl "$(readlink -f ../results/revision/live_xgboost.joblib)"
python3 analyse.py ../results/revision
python3 make_figures.py ../results/revision figures
python3 detector_study.py public ../results/revision CICIDS2017_sample.csv
```
`campaign.py` skips runs that are already in the output file, so it can be restarted.
`cleanup.sh` removes bridges named `s<number>` and kills `iperf3`, `hping3` and Mininet shells. Do not run it on a host that uses these for other work.

The file `CICIDS2017_sample.csv` is the subset published by the Western University OC2 Lab (repository `Western-OC2-Lab/Intrusion-Detection-System-Using-Machine-Learning`). It is not included here.
The deep models need TensorFlow 2. Set `IASH_REPS=1` before a campaign for a short check with one repetition per condition.

## Two later fixes, off by default
`IASH_ML_CONFIRM=3`: an ML-only verdict acts after three positive polls in a row. `IASH_SHARE_ROLLBACK=1`: controllers share the withdrawal of a rule.
With the defaults (`1` and `0`) the controller behaves as in the campaigns `main` to `noml`.
