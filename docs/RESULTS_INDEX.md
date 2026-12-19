# Experimental results index

| Study | Archived evidence |
|---|---|
| Original benchmark and training | results/phase13/, results/phase14/, datasets/, models/ |
| Original assurance, detection, mitigation, and recovery | results/phase18/ |
| Scale, ablation, unknown source | results/phase20_empirical/, results/phase21_ablation/, results/phase22_unknown_source/ |
| First manuscript revision campaigns | results/revision/campaign_main.jsonl, campaign_faults.jsonl, campaign_scale.jsonl, campaign_load.jsonl, campaign_multi.jsonl, campaign_noml.jsonl, campaign_partial.jsonl, campaign_push.jsonl |
| Recorded live flows | results/revision/live_flows.jsonl |
| Final public dataset benchmark | results/revision/detector_sample_cicddos2019.json, detector_sample_cicids2017.json; part1_repro/ |
| Cross-day breakdown and strict-feature sensitivity | results/revision/crossday_by_type.json, crossday_strict_train0311.json; part1_repro/ |
| Hybrid confirmation (K = 1 vs K = 3) | results/revision/campaign_confirm.jsonl; part23_repro/confirm_analysis.json and PART2_RESULTS.md |
| Multi-controller shared withdrawal | results/revision/campaign_peers.jsonl; part23_repro/peers_analysis.json and PART3_RESULTS.md |
| Supplementary classifier-only comparison | results/revision/campaign_mlonly_8sw.jsonl, campaign_mlonly_100sw.jsonl; part23_repro/mlonly_analysis.json and SUPPLEMENTARY_MLONLY_RESULTS.md |
| Paired intervals, order tests and corrected latency | results/revision/part23_repro/paired_risk_differences*, order_binary_tests*, fixes_latency_corrected* |
| Adversarial evaluation (offline) | results/revision/detector_adversarial.json and revision/detector_study.py |
| Reports and correction definitions | results/revision/REPORT_CORRECTIONS.md and the original reports in results/revision/part1_repro/ and part23_repro/ |
| Supplied publication figures | results/publication_figures/ |

The original results have been preserved, not silently replaced. The report corrections and final statistical outputs take precedence over earlier unpaired intervals or preliminary wording. Interpret the classifier-only campaign separately from the hybrid and peer-controller protocols. The supplied archive of experiment logs records original local paths and environment information; review these before any public release.
