# Part 2 results: classifier confirmation K = 3 against K = 1 (confirm campaign, 200 runs)

Status: **for the author's review; not yet in the manuscript.** Every number below comes from
`results/revision/campaign_confirm.jsonl` (200 lines). The tables are produced by `render_confirm_tables.py` from
`confirm_analysis.json` (written by `analyse_confirm.py`) and from `results/revision/fixes.json` (written by the prescribed
`revision/compare_fixes.py`). No number was typed by hand.

## 1. Campaign and integrity

| item | value | source |
|---|---|---|
| run identifier | `20261216T005003_confirm`, 00:50:03 to 01:35:33 (+06:00), wall clock 45 min 30 s, exit 0 | `status.tsv`, `logs/20261216T005003_confirm.log` |
| lines / error lines / unique configurations | 200 / 0 / 200; every run on its first attempt | `confirm_analysis.json` |
| matched pairs (switches, attack, rep) with K = 1 and K = 3 | 100 of 100 (8 switches 34, 50: 22, 75: 22, 100: 22) | same |
| per attack | udp_flood 40 pairs (10 per size); the six others 10 pairs each (4 at 8 switches, 2 at each larger size) | same |
| settings identical across arms | mode `full`, 1 controller, `IASH_SHARE_ROLLBACK=0`, no fault, no extra flows, same seed in each pair; only `IASH_ML_CONFIRM` differs | records, `campaign.py` |
| instrumentation | `IASH_GT2=1` in both arms; 200 per-run controller-log folders, 16 testbed folders; validation PASS | `logs/…_validate.log` |
| leftovers after the stage | 0 bridges, 0 links, 0 hping3/iperf3/Mininet shells | `status.tsv` |
| scripts used | checksums at launch equal to the committed files (testbed, campaign, controller, host tools, cleanup, fixes_ext, compare_fixes, model) | `logs/…_sha256_scripts.txt` |
| earlier results | `sha256_existing_before` (11 files), `check1` (11), `check2` (56), `protected_part1` (42), `protected_part3` (365): all OK before and after the stage and again during this analysis | launcher, re-run |

**Checked against the controller logs.** Each of the 200 records names its own log folder. Every folder:
- holds exactly one controller log;
- is labelled with the run's own size, K, attack and repetition;
- contains the `/reset` of that run and the incident polling;
- answered every HTTP request with status 200;
- contains no traceback, `ERROR` or exception.

Apart from HTTP access lines the logs contain only the Eventlet deprecation and RLock warnings printed when a controller starts. These logs record HTTP traffic only, not verdicts. The verdicts are therefore taken from the
incident lists that the controller returned (`_inc` in each record). The record field `detect_ms` equals the first
attacker incident in `_inc` in all 200 runs.

**`fixes.json` checked independently.** `verify_fixes.py` recomputes it from the raw files with separately written code.
- All 300 values agree: counts, means, medians, maxima, Fisher and Mann-Whitney p-values.
- Its `peers` part is identical to the copy made before this campaign.
- Output: `verify_fixes_output.txt`; the run of the prescribed script is in `compare_fixes_output.txt`.

## 2. Main findings (pooled 100 pairs; per size and per attack in the tables)

1. **False mitigation disappeared with K = 3.**
   - A legitimate host was restricted in 32/100 runs with K = 1 and 0/100 with K = 3.
   - Risk difference −0.320 [−0.417, −0.229]; 32 discordant pairs, all in favour of K = 3; exact McNemar p < 0.0001.
   - Whole-host blocks: 15 → 0.
   - Classifier mitigation of a legitimate host:
     - before the attack began (premature): 22 → 0;
     - at or after t0: 13 → 0.
   - Rules on a legitimate host still present after the run: 18 → 0.
   - Per size, runs with a restricted legitimate host, K = 1 → K = 3:

     | switches | K = 1 → K = 3 | McNemar p |
     |---|---|---|
     | 8 | 1/34 → 0/34 | 1.000 |
     | 50 | 10/22 → 0/22 | 0.0020 |
     | 75 | 13/22 → 0/22 | 0.0002 |
     | 100 | 8/22 → 0/22 | 0.0078 |

2. **Complete service restoration improved.**
   - All legitimate hosts reachable after the run: 82/100 → 100/100 (McNemar p < 0.0001).
   - The existing ground truth `restored` was 100/100 in both arms. It does not see collateral rules, so the two metrics are reported separately.
3. **Attack handling unchanged.**
   - Detected: 99 → 100. Contained: 100 → 100. c1/c2 service during the attack window: 100 → 100.
   - No false closure and no escalation in either arm.
4. **Legitimate traffic.**
   - c1 ping loss: 5.29 ± 15.08 % → 0.00 % (paired p 0.0005).
   - c2 iperf: 90.96 ± 18.00 → 94.85 ± 0.70 Mbit/s (n 98/100, p < 0.0001).
   - Every K = 1 run that lost c1 pings or had reduced c2 throughput had a classifier mitigation of c1 or c2 (16 runs). The worst throughputs were 1.8, 3.0, 4.7 and 7.6 Mbit/s, all caused by a rate limit on c2.
5. **Recovery was faster on average.**
   - K = 1: 2.488 ± 1.989 s (n 99). K = 3: 1.767 ± 0.698 s (n 100).
   - Paired difference −0.716 s [−1.096, −0.337], Hodges-Lehmann −0.200 s, r = −0.28, Wilcoxon p 0.017.
   - Significant at 100 switches (−1.592 s, p 0.0093). Not significant at 50 or 75 switches.
   - At 8 switches: +0.124 s, p 0.53.
6. **Controller cost fell slightly.**
   - CPU: 7.99 → 7.11 % of one core (−0.88 [−1.27, −0.50], p < 0.0001).
   - Memory: 367.91 → 367.71 MiB. The paired mean difference is −0.20 [−0.48, +0.09] MiB (Wilcoxon p 0.0003), which is within run-to-run noise in practical terms.

## 3. Degradation introduced by K = 3

1. **Detection latency rose.**
   - 713.0 ± 413.6 ms (n 97) → 900.3 ± 351.4 ms (n 100).
   - Paired +194.9 ms [+105.5, +284.4], Hodges-Lehmann +180.2 ms, r = +0.45, p 0.0001.
   - Per size:

     | switches | paired change | p |
     |---|---|---|
     | 8 | +175.7 ms | 0.062 |
     | 50 | +107.4 ms | 0.157 |
     | 75 | +178.5 ms | 0.085 |
     | 100 | +322.9 ms | 0.0047 |

   - Per attack: largest for syn_flood (+567 ms, p 0.0039) and icmp_flood (+470 ms, p 0.020).
   - Most of the increase comes from 14 pairs in which the classifier detected the attacker first with K = 1. With K = 3 a rule detector found it instead: +836 ms (median +878 ms, p 0.0001).
   - In the 83 pairs whose K = 1 first detector was already a rule or policy detector: +86.8 ms (median +15.4 ms, p 0.037).
2. **With K = 3 the classifier never acted in this campaign.**
   - There were 0 `ml_anomaly` incidents in the 100 K = 3 runs, against the attacker or anyone else.
   - With K = 1 there were 61: 16 against the attacker and 45 against legitimate hosts.
   - So the removal of false mitigation coincides with the removal of every classifier verdict.
   - All 100 attacks were still caught, because every attack here also triggers a rule or policy detector.
   - The campaign therefore does not show that K = 3 keeps the classifier's ability to catch an attack that only the classifier sees.
   - The prescribed expectation that classifier-only detections "come about two polls later" could not be measured: no classifier-only detection occurred with K = 3.
3. **Switch CPU rose slightly.**
   - ovs-vswitchd CPU: 75.2 → 78.3 % (+3.1 [+1.2, +5.0], p 0.0003); significant at 75 and 100 switches.
   - A plausible reason, not tested here: legitimate traffic that K = 1 blocked keeps flowing through the switch with K = 3.
4. **No degradation** in restoration, containment, detection rate, detection-to-mitigation time (28.0 → 27.4 ms, p 0.55), packet-in rate or incidents per run.

## 4. Prescribed cost check (REVISION_TASK.md: `detect_ms` and `restored` at 8 switches and per attack in `fixes.json`)

- **`restored` is unchanged everywhere:** 34/34 → 34/34 at 8 switches, and 10/10 (udp_flood 40/40) → the same per attack.
- **Detection means in `fixes.json` at 8 switches:** 724 ms (n 33) → 915 ms (n 34).

**Note on `fixes.json`.**
- `compare_fixes.py` averages `detect_ms` without excluding negative values. Two K = 1 runs have a detection time before t0:
  - 50 switches, port_scan, rep 2: −1039.7 ms. The classifier flagged the attacker's address before the scan began.
  - 8 switches, intent_policy_violation, rep 6: −21.4 ms. The policy-drift detector fired 21 ms before the recorded t0.
- This lowers its K = 1 means:

  | group | `fixes.json` | negatives excluded (`analyse_confirm.py`) |
  |---|---|---|
  | 8 switches | 724 ms (n 33) | 746.8 ms (n 32) |
  | 50 switches | 730 ms (n 22) | 813.9 ms (n 21) |
  | port_scan | 382 ms (n 10) | 539.4 ms (n 9) |
  | intent_policy_violation | 311 ms (n 9) | 352.6 ms (n 8) |

- The script was not changed. Both versions are reported. The tables in this file use the version without negative values and count the negatives separately.

## 5. Unusual runs, all retained

- **8 switches, intent_policy_violation, rep 7, K = 1.**
  - The policy drift was never raised as its own incident.
  - The classifier flagged c2 (iperf, 55 ms before t0) and applied `rate_limit`, `restore_policy`, `drop_flow`. That `restore_policy` repaired the drift.
  - `gt_recovered` is false and `declared` is `none`. `compare_fixes.py` and this analysis both count the run as restored. That is the existing correction for policy runs with no attacker incident, no foreign rule, and service and containment intact.
  - The run has no detection time and no recovery time. It is the one "not detected" run of K = 1, and it also has no iperf value.
- **8 switches, repetition, rep 7, K = 1.** The iperf throughput is missing. No legitimate host was mitigated, and all three hosts were reachable afterwards. The testbed stores `None` when the iperf result cannot be read within 6 s, but it does not record the reason.

**Missing measurements against unsuccessful outcomes.** Apart from these two runs, every measurement exists in all 200 runs. The effective n is stated in every cell.
- Detection-latency n with K = 1 is 97:
  - 1 run not detected (the run above);
  - 2 runs with a detection before t0, counted separately in the "detection time before t0" row.
- Recovery n with K = 1 is 99: the run above, which was never declared recovered.

## 6. Comparison with the earlier campaign

REVISION_TASK.md reports 17 of 22 restricted runs at 100 switches in the earlier campaign on Testbed B. Here K = 1 gave 8 of 22.
- This campaign ran on a different machine: 12 CPUs, Ubuntu 26.04, Open vSwitch 3.7.1.
- Following the reporting rule, only K = 1 and K = 3 from this campaign are compared. Times are not mixed with Testbed B.
- The earlier tables keep their numbers.

## 7. Statistical methods
- **Pairing.** A pair is the K = 1 and K = 3 runs with the same switches, attack and repetition. Both use the same seed: rep · 1000 + len(attack).
- **Binary outcomes:**
  - counts with Wilson 95 % intervals;
  - risk difference K3 − K1 with Newcombe hybrid-score 95 % CI;
  - exact McNemar test on discordant pairs;
  - Fisher exact test for comparison with `fixes.json`.
- **Continuous outcomes:**
  - mean ± SD with t-based 95 % CI and n per arm;
  - on pairs with both values: paired mean difference with t-based 95 % CI, Hodges-Lehmann estimate, matched-pairs rank-biserial correlation r (effect size), and two-sided Wilcoxon signed-rank p.
- **Multiplicity.** No correction for multiple comparisons was applied. The per-attack and per-size tests are descriptive.
- **Small subgroups.** With 4 or 10 pairs the smallest attainable McNemar p is 0.125 or 0.002.

## 8. Files
- **Raw data:** `results/revision/campaign_confirm.jsonl`.
- **Logs:** `logs/20261216T005003_confirm*` (stage log, per-run and per-testbed controller logs, temporary files, validation, script checksums).
- **Analysis:** `analyse_confirm.py` → `confirm_analysis.json`; `render_confirm_tables.py` (tables below).
- **`fixes.json` and its checks:** `results/revision/fixes.json` (prescribed script), `compare_fixes_output.txt`, `verify_fixes.py` → `verify_fixes_output.txt`.
- **Checksums:** `sha256_part2_results.txt`.

# Tables
Runs: 200 lines, 0 error lines, 200 unique configurations, attempts {'1': 200, '2': 0}; pairs (switches, attack, rep) with both K: 100 of 100; pairs per size {'8': 34, '50': 22, '75': 22, '100': 22}.

### 8 switches (34 pairs)

**False mitigation, restoration, detection**

| outcome | K = 1 (control) | K = 3 | risk difference K3 − K1 [95 % CI] | discordant pairs only K1 / only K3 | exact McNemar p | Fisher p |
|---|---|---|---|---|---|---|
| legitimate host restricted (compare_fixes) | 1/34 [0.01, 0.15] | 0/34 [0.00, 0.10] | -0.029 [-0.149, +0.075] | 1 / 0 | 1.000 | 1.000 |
| legitimate host blocked as a whole | 0/34 [0.00, 0.10] | 0/34 [0.00, 0.10] | +0.000 [-0.102, +0.102] | 0 / 0 | 1.000 | 1.000 |
| classifier mitigation of a legitimate host before t0 | 1/34 [0.01, 0.15] | 0/34 [0.00, 0.10] | -0.029 [-0.149, +0.075] | 1 / 0 | 1.000 | 1.000 |
| classifier mitigation of a legitimate host at/after t0 | 0/34 [0.00, 0.10] | 0/34 [0.00, 0.10] | +0.000 [-0.102, +0.102] | 0 / 0 | 1.000 | 1.000 |
| rule on a legitimate host left after the run | 1/34 [0.01, 0.15] | 0/34 [0.00, 0.10] | -0.029 [-0.149, +0.075] | 1 / 0 | 1.000 | 1.000 |
| all legitimate hosts restored (post-run) | 33/34 [0.85, 0.99] | 34/34 [0.90, 1.00] | +0.029 [-0.075, +0.149] | 0 / 1 | 1.000 | 1.000 |
| restored (existing ground truth) | 34/34 [0.90, 1.00] | 34/34 [0.90, 1.00] | +0.000 [-0.102, +0.102] | 0 / 0 | 1.000 | 1.000 |
| attacker detected | 33/34 [0.85, 0.99] | 34/34 [0.90, 1.00] | +0.029 [-0.075, +0.149] | 0 / 1 | 1.000 | 1.000 |
| attacker first detected by the classifier | 4/34 [0.05, 0.27] | 0/34 [0.00, 0.10] | -0.118 [-0.266, +0.006] | 4 / 0 | 0.125 | 0.114 |
| attack contained | 34/34 [0.90, 1.00] | 34/34 [0.90, 1.00] | +0.000 [-0.102, +0.102] | 0 / 0 | 1.000 | 1.000 |
| c1/c2 service during attack window | 34/34 [0.90, 1.00] | 34/34 [0.90, 1.00] | +0.000 [-0.102, +0.102] | 0 / 0 | 1.000 | 1.000 |
| declared recovered but not restored | 0/34 [0.00, 0.10] | 0/34 [0.00, 0.10] | +0.000 [-0.102, +0.102] | 0 / 0 | 1.000 | 1.000 |
| escalated to the administrator | 0/34 [0.00, 0.10] | 0/34 [0.00, 0.10] | +0.000 [-0.102, +0.102] | 0 / 0 | 1.000 | 1.000 |
| detection time before t0 (excluded from latency) | 1/34 [0.01, 0.15] | 0/34 [0.00, 0.10] | -0.029 [-0.149, +0.075] | 1 / 0 | 1.000 | 1.000 |

**Times**

| measure | K = 1: mean ± SD [95 % CI] (n) | K = 3: mean ± SD [95 % CI] (n) | pairs | paired mean difference K3 − K1 [95 % CI] | Hodges-Lehmann | rank-biserial r | Wilcoxon p |
|---|---|---|---|---|---|---|---|
| detection latency (ms), ≥ 0 | 746.8 ± 433.7 [590.4, 903.1] (n = 32) | 914.6 ± 323.1 [801.8, 1027.3] (n = 34) | 32 | +175.7 [+6.2, +345.2] | +22.7 | +0.38 | 0.062 |
| detection → mitigation confirmed (ms) | 11.1 ± 5.1 [9.3, 12.9] (n = 33) | 11.2 ± 5.6 [9.3, 13.2] (n = 34) | 33 | -0.1 [-1.7, +1.5] | -0.2 | -0.07 | 0.751 |
| recovery time t0 → recovered (s) | 1.606 ± 0.763 [1.335, 1.877] (n = 33) | 1.719 ± 0.582 [1.516, 1.922] (n = 34) | 33 | +0.124 [-0.027, +0.274] | +0.013 | +0.13 | 0.525 |

**Legitimate traffic**

| measure | K = 1: mean ± SD [95 % CI] (n) | K = 3: mean ± SD [95 % CI] (n) | pairs | paired mean difference K3 − K1 [95 % CI] | Hodges-Lehmann | rank-biserial r | Wilcoxon p |
|---|---|---|---|---|---|---|---|
| ping loss c1 (%) | 0.00 ± 0.00 [0.00, 0.00] (n = 34) | 0.00 ± 0.00 [0.00, 0.00] (n = 34) | 34 | +0.00 [+0.00, +0.00] | +0.00 | +0.00 | — |
| iperf c2 (Mbit/s) | 95.51 ± 0.11 [95.47, 95.55] (n = 32) | 95.57 ± 0.10 [95.53, 95.60] (n = 34) | 32 | +0.06 [+0.00, +0.11] | +0.08 | +0.32 | 0.119 |
| ping RTT c1 (ms) | 0.97 ± 0.15 [0.92, 1.02] (n = 34) | 1.17 ± 0.18 [1.11, 1.23] (n = 34) | 34 | +0.20 [+0.12, +0.28] | +0.21 | +0.74 | < 0.0001 |
| legitimate hosts mitigated per run | 0.03 ± 0.17 [-0.03, 0.09] (n = 34) | 0.00 ± 0.00 [0.00, 0.00] (n = 34) | 34 | -0.03 [-0.09, +0.03] | +0.00 | -1.00 | 1.000 |
| switches with rules on legitimate hosts (post-run) | 0.24 ± 1.37 [-0.24, 0.71] (n = 34) | 0.00 ± 0.00 [0.00, 0.00] (n = 34) | 34 | -0.24 [-0.71, +0.24] | +0.00 | -1.00 | 1.000 |

**Controller and switch overhead**

| measure | K = 1: mean ± SD [95 % CI] (n) | K = 3: mean ± SD [95 % CI] (n) | pairs | paired mean difference K3 − K1 [95 % CI] | Hodges-Lehmann | rank-biserial r | Wilcoxon p |
|---|---|---|---|---|---|---|---|
| controller CPU (% of one core) | 4.86 ± 1.87 [4.21, 5.52] (n = 34) | 4.81 ± 1.90 [4.15, 5.47] (n = 34) | 34 | -0.05 [-0.22, +0.11] | -0.00 | -0.08 | 0.698 |
| controller memory RSS (MiB) | 366.82 ± 0.46 [366.66, 366.98] (n = 34) | 366.26 ± 0.49 [366.09, 366.43] (n = 34) | 34 | -0.56 [-0.65, -0.47] | -0.56 | -1.00 | < 0.0001 |
| ovs-vswitchd CPU (%) | 63.8 ± 16.7 [58.0, 69.6] (n = 34) | 66.7 ± 8.9 [63.6, 69.9] (n = 34) | 34 | +2.9 [-1.3, +7.2] | +0.0 | +0.16 | 0.463 |
| packet-in rate (/s) | 10.1 ± 8.0 [7.3, 12.9] (n = 34) | 9.3 ± 7.3 [6.7, 11.8] (n = 34) | 34 | -0.8 [-1.6, -0.1] | -0.7 | -0.54 | 0.0055 |
| incidents per run | 1.35 ± 1.01 [1.00, 1.71] (n = 34) | 1.41 ± 0.99 [1.07, 1.76] (n = 34) | 34 | +0.06 [-0.02, +0.14] | +0.00 | +1.00 | 0.500 |

First detector of the attacker: K = 1 {'None': 1, 'icmp_flood': 1, 'ml_anomaly': 4, 'policy_drift': 3, 'port_scan': 4, 'syn_flood': 3, 'udp_flood': 10, 'unauthorized_access': 8}; K = 3 {'icmp_flood': 4, 'policy_drift': 4, 'port_scan': 4, 'syn_flood': 4, 'udp_flood': 10, 'unauthorized_access': 8}.

### 50 switches (22 pairs)

**False mitigation, restoration, detection**

| outcome | K = 1 (control) | K = 3 | risk difference K3 − K1 [95 % CI] | discordant pairs only K1 / only K3 | exact McNemar p | Fisher p |
|---|---|---|---|---|---|---|
| legitimate host restricted (compare_fixes) | 10/22 [0.27, 0.65] | 0/22 [0.00, 0.15] | -0.455 [-0.653, -0.217] | 10 / 0 | 0.0020 | 0.0005 |
| legitimate host blocked as a whole | 3/22 [0.05, 0.33] | 0/22 [0.00, 0.15] | -0.136 [-0.333, +0.037] | 3 / 0 | 0.250 | 0.233 |
| classifier mitigation of a legitimate host before t0 | 8/22 [0.20, 0.57] | 0/22 [0.00, 0.15] | -0.364 [-0.570, -0.141] | 8 / 0 | 0.0078 | 0.0036 |
| classifier mitigation of a legitimate host at/after t0 | 2/22 [0.03, 0.28] | 0/22 [0.00, 0.15] | -0.091 [-0.278, +0.072] | 2 / 0 | 0.500 | 0.488 |
| rule on a legitimate host left after the run | 9/22 [0.23, 0.61] | 0/22 [0.00, 0.15] | -0.409 [-0.613, -0.178] | 9 / 0 | 0.0039 | 0.0014 |
| all legitimate hosts restored (post-run) | 13/22 [0.39, 0.77] | 22/22 [0.85, 1.00] | +0.409 [+0.178, +0.613] | 0 / 9 | 0.0039 | 0.0014 |
| restored (existing ground truth) | 22/22 [0.85, 1.00] | 22/22 [0.85, 1.00] | +0.000 [-0.149, +0.149] | 0 / 0 | 1.000 | 1.000 |
| attacker detected | 22/22 [0.85, 1.00] | 22/22 [0.85, 1.00] | +0.000 [-0.149, +0.149] | 0 / 0 | 1.000 | 1.000 |
| attacker first detected by the classifier | 2/22 [0.03, 0.28] | 0/22 [0.00, 0.15] | -0.091 [-0.278, +0.072] | 2 / 0 | 0.500 | 0.488 |
| attack contained | 22/22 [0.85, 1.00] | 22/22 [0.85, 1.00] | +0.000 [-0.149, +0.149] | 0 / 0 | 1.000 | 1.000 |
| c1/c2 service during attack window | 22/22 [0.85, 1.00] | 22/22 [0.85, 1.00] | +0.000 [-0.149, +0.149] | 0 / 0 | 1.000 | 1.000 |
| declared recovered but not restored | 0/22 [0.00, 0.15] | 0/22 [0.00, 0.15] | +0.000 [-0.149, +0.149] | 0 / 0 | 1.000 | 1.000 |
| escalated to the administrator | 0/22 [0.00, 0.15] | 0/22 [0.00, 0.15] | +0.000 [-0.149, +0.149] | 0 / 0 | 1.000 | 1.000 |
| detection time before t0 (excluded from latency) | 1/22 [0.01, 0.22] | 0/22 [0.00, 0.15] | -0.045 [-0.218, +0.108] | 1 / 0 | 1.000 | 1.000 |

**Times**

| measure | K = 1: mean ± SD [95 % CI] (n) | K = 3: mean ± SD [95 % CI] (n) | pairs | paired mean difference K3 − K1 [95 % CI] | Hodges-Lehmann | rank-biserial r | Wilcoxon p |
|---|---|---|---|---|---|---|---|
| detection latency (ms), ≥ 0 | 813.9 ± 401.0 [631.4, 996.4] (n = 21) | 896.8 ± 321.5 [754.2, 1039.4] (n = 22) | 21 | +107.4 [-73.3, +288.1] | +82.0 | +0.36 | 0.157 |
| detection → mitigation confirmed (ms) | 23.0 ± 10.8 [18.2, 27.8] (n = 22) | 26.5 ± 9.9 [22.1, 30.9] (n = 22) | 22 | +3.5 [-1.4, +8.4] | +4.0 | +0.38 | 0.121 |
| recovery time t0 → recovered (s) | 2.631 ± 2.061 [1.717, 3.545] (n = 22) | 1.732 ± 0.709 [1.418, 2.046] (n = 22) | 22 | -0.899 [-1.758, -0.041] | -0.290 | -0.35 | 0.156 |

**Legitimate traffic**

| measure | K = 1: mean ± SD [95 % CI] (n) | K = 3: mean ± SD [95 % CI] (n) | pairs | paired mean difference K3 − K1 [95 % CI] | Hodges-Lehmann | rank-biserial r | Wilcoxon p |
|---|---|---|---|---|---|---|---|
| ping loss c1 (%) | 4.04 ± 13.08 [-1.76, 9.84] (n = 22) | 0.00 ± 0.00 [0.00, 0.00] (n = 22) | 22 | -4.04 [-9.84, +1.76] | +0.00 | -1.00 | 0.500 |
| iperf c2 (Mbit/s) | 90.77 ± 19.87 [81.97, 99.58] (n = 22) | 95.06 ± 0.10 [95.02, 95.10] (n = 22) | 22 | +4.28 [-4.53, +13.10] | +0.06 | +0.32 | 0.198 |
| ping RTT c1 (ms) | 9.40 ± 0.74 [9.07, 9.73] (n = 22) | 8.32 ± 0.72 [8.00, 8.64] (n = 22) | 22 | -1.08 [-1.59, -0.58] | -1.10 | -0.78 | 0.0007 |
| legitimate hosts mitigated per run | 0.64 ± 0.79 [0.29, 0.99] (n = 22) | 0.00 ± 0.00 [0.00, 0.00] (n = 22) | 22 | -0.64 [-0.99, -0.29] | -0.50 | -1.00 | 0.0020 |
| switches with rules on legitimate hosts (post-run) | 9.32 ± 19.63 [0.61, 18.02] (n = 22) | 0.00 ± 0.00 [0.00, 0.00] (n = 22) | 22 | -9.32 [-18.02, -0.61] | -0.50 | -1.00 | 0.0039 |

**Controller and switch overhead**

| measure | K = 1: mean ± SD [95 % CI] (n) | K = 3: mean ± SD [95 % CI] (n) | pairs | paired mean difference K3 − K1 [95 % CI] | Hodges-Lehmann | rank-biserial r | Wilcoxon p |
|---|---|---|---|---|---|---|---|
| controller CPU (% of one core) | 8.10 ± 2.84 [6.83, 9.36] (n = 22) | 7.04 ± 1.53 [6.36, 7.72] (n = 22) | 22 | -1.05 [-1.93, -0.18] | -0.70 | -0.72 | 0.0062 |
| controller memory RSS (MiB) | 367.14 ± 1.78 [366.35, 367.93] (n = 22) | 366.97 ± 1.10 [366.49, 367.46] (n = 22) | 22 | -0.17 [-0.68, +0.35] | +0.11 | +0.13 | 0.591 |
| ovs-vswitchd CPU (%) | 76.8 ± 13.9 [70.7, 83.0] (n = 22) | 78.9 ± 9.1 [74.9, 82.9] (n = 22) | 22 | +2.1 [-0.9, +5.0] | +0.4 | +0.37 | 0.127 |
| packet-in rate (/s) | 11.0 ± 11.1 [6.1, 16.0] (n = 22) | 11.0 ± 9.6 [6.7, 15.3] (n = 22) | 22 | -0.1 [-3.6, +3.4] | +1.0 | +0.38 | 0.129 |
| incidents per run | 1.36 ± 0.90 [0.96, 1.76] (n = 22) | 1.32 ± 0.89 [0.92, 1.71] (n = 22) | 22 | -0.05 [-0.21, +0.12] | +0.00 | -0.33 | 1.000 |

First detector of the attacker: K = 1 {'icmp_flood': 2, 'ml_anomaly': 2, 'policy_drift': 2, 'port_scan': 1, 'syn_flood': 1, 'udp_flood': 10, 'unauthorized_access': 4}; K = 3 {'icmp_flood': 2, 'policy_drift': 2, 'port_scan': 2, 'syn_flood': 2, 'udp_flood': 10, 'unauthorized_access': 4}.

### 75 switches (22 pairs)

**False mitigation, restoration, detection**

| outcome | K = 1 (control) | K = 3 | risk difference K3 − K1 [95 % CI] | discordant pairs only K1 / only K3 | exact McNemar p | Fisher p |
|---|---|---|---|---|---|---|
| legitimate host restricted (compare_fixes) | 13/22 [0.39, 0.77] | 0/22 [0.00, 0.15] | -0.591 [-0.767, -0.339] | 13 / 0 | 0.0002 | < 0.0001 |
| legitimate host blocked as a whole | 6/22 [0.13, 0.48] | 0/22 [0.00, 0.15] | -0.273 [-0.482, -0.068] | 6 / 0 | 0.031 | 0.021 |
| classifier mitigation of a legitimate host before t0 | 7/22 [0.16, 0.53] | 0/22 [0.00, 0.15] | -0.318 [-0.527, -0.104] | 7 / 0 | 0.016 | 0.0089 |
| classifier mitigation of a legitimate host at/after t0 | 7/22 [0.16, 0.53] | 0/22 [0.00, 0.15] | -0.318 [-0.527, -0.104] | 7 / 0 | 0.016 | 0.0089 |
| rule on a legitimate host left after the run | 7/22 [0.16, 0.53] | 0/22 [0.00, 0.15] | -0.318 [-0.527, -0.104] | 7 / 0 | 0.016 | 0.0089 |
| all legitimate hosts restored (post-run) | 15/22 [0.47, 0.84] | 22/22 [0.85, 1.00] | +0.318 [+0.104, +0.527] | 0 / 7 | 0.016 | 0.0089 |
| restored (existing ground truth) | 22/22 [0.85, 1.00] | 22/22 [0.85, 1.00] | +0.000 [-0.149, +0.149] | 0 / 0 | 1.000 | 1.000 |
| attacker detected | 22/22 [0.85, 1.00] | 22/22 [0.85, 1.00] | +0.000 [-0.149, +0.149] | 0 / 0 | 1.000 | 1.000 |
| attacker first detected by the classifier | 3/22 [0.05, 0.33] | 0/22 [0.00, 0.15] | -0.136 [-0.333, +0.037] | 3 / 0 | 0.250 | 0.233 |
| attack contained | 22/22 [0.85, 1.00] | 22/22 [0.85, 1.00] | +0.000 [-0.149, +0.149] | 0 / 0 | 1.000 | 1.000 |
| c1/c2 service during attack window | 22/22 [0.85, 1.00] | 22/22 [0.85, 1.00] | +0.000 [-0.149, +0.149] | 0 / 0 | 1.000 | 1.000 |
| declared recovered but not restored | 0/22 [0.00, 0.15] | 0/22 [0.00, 0.15] | +0.000 [-0.149, +0.149] | 0 / 0 | 1.000 | 1.000 |
| escalated to the administrator | 0/22 [0.00, 0.15] | 0/22 [0.00, 0.15] | +0.000 [-0.149, +0.149] | 0 / 0 | 1.000 | 1.000 |
| detection time before t0 (excluded from latency) | 0/22 [0.00, 0.15] | 0/22 [0.00, 0.15] | +0.000 [-0.149, +0.149] | 0 / 0 | 1.000 | 1.000 |

**Times**

| measure | K = 1: mean ± SD [95 % CI] (n) | K = 3: mean ± SD [95 % CI] (n) | pairs | paired mean difference K3 − K1 [95 % CI] | Hodges-Lehmann | rank-biserial r | Wilcoxon p |
|---|---|---|---|---|---|---|---|
| detection latency (ms), ≥ 0 | 727.4 ± 434.2 [534.9, 919.9] (n = 22) | 905.8 ± 373.8 [740.1, 1071.6] (n = 22) | 22 | +178.5 [-23.9, +380.9] | +162.2 | +0.42 | 0.085 |
| detection → mitigation confirmed (ms) | 44.2 ± 9.4 [40.0, 48.4] (n = 22) | 49.8 ± 23.1 [39.6, 60.0] (n = 22) | 22 | +5.6 [-4.6, +15.8] | +1.3 | +0.19 | 0.463 |
| recovery time t0 → recovered (s) | 2.839 ± 1.925 [1.985, 3.692] (n = 22) | 1.921 ± 0.841 [1.548, 2.294] (n = 22) | 22 | -0.918 [-1.717, -0.118] | -0.701 | -0.42 | 0.085 |

**Legitimate traffic**

| measure | K = 1: mean ± SD [95 % CI] (n) | K = 3: mean ± SD [95 % CI] (n) | pairs | paired mean difference K3 − K1 [95 % CI] | Hodges-Lehmann | rank-biserial r | Wilcoxon p |
|---|---|---|---|---|---|---|---|
| ping loss c1 (%) | 8.28 ± 17.47 [0.54, 16.03] (n = 22) | 0.00 ± 0.00 [0.00, 0.00] (n = 22) | 22 | -8.28 [-16.03, -0.54] | +0.00 | -1.00 | 0.062 |
| iperf c2 (Mbit/s) | 85.86 ± 25.84 [74.40, 97.31] (n = 22) | 94.44 ± 0.30 [94.31, 94.57] (n = 22) | 22 | +8.58 [-2.91, +20.07] | +0.29 | +0.66 | 0.0053 |
| ping RTT c1 (ms) | 12.99 ± 1.45 [12.35, 13.63] (n = 22) | 13.56 ± 0.70 [13.25, 13.87] (n = 22) | 22 | +0.57 [-0.12, +1.25] | +0.41 | +0.26 | 0.290 |
| legitimate hosts mitigated per run | 0.73 ± 0.70 [0.42, 1.04] (n = 22) | 0.00 ± 0.00 [0.00, 0.00] (n = 22) | 22 | -0.73 [-1.04, -0.42] | -0.50 | -1.00 | 0.0002 |
| switches with rules on legitimate hosts (post-run) | 7.05 ± 22.00 [-2.71, 16.80] (n = 22) | 0.00 ± 0.00 [0.00, 0.00] (n = 22) | 22 | -7.05 [-16.80, +2.71] | -0.50 | -1.00 | 0.016 |

**Controller and switch overhead**

| measure | K = 1: mean ± SD [95 % CI] (n) | K = 3: mean ± SD [95 % CI] (n) | pairs | paired mean difference K3 − K1 [95 % CI] | Hodges-Lehmann | rank-biserial r | Wilcoxon p |
|---|---|---|---|---|---|---|---|
| controller CPU (% of one core) | 9.76 ± 2.20 [8.78, 10.73] (n = 22) | 8.74 ± 3.33 [7.27, 10.22] (n = 22) | 22 | -1.02 [-1.96, -0.08] | -1.10 | -0.57 | 0.024 |
| controller memory RSS (MiB) | 368.34 ± 1.02 [367.89, 368.79] (n = 22) | 369.71 ± 2.88 [368.43, 370.98] (n = 22) | 22 | +1.37 [+0.53, +2.21] | +1.50 | +0.38 | 0.114 |
| ovs-vswitchd CPU (%) | 80.2 ± 14.6 [73.7, 86.7] (n = 22) | 84.7 ± 9.4 [80.5, 88.9] (n = 22) | 22 | +4.5 [+0.0, +8.9] | +1.4 | +0.55 | 0.025 |
| packet-in rate (/s) | 12.5 ± 12.5 [7.0, 18.0] (n = 22) | 9.4 ± 9.2 [5.4, 13.5] (n = 22) | 22 | -3.1 [-9.6, +3.5] | -0.7 | -0.15 | 0.545 |
| incidents per run | 1.36 ± 0.90 [0.96, 1.76] (n = 22) | 1.45 ± 1.06 [0.99, 1.92] (n = 22) | 22 | +0.09 [-0.21, +0.39] | +0.00 | +0.33 | 1.000 |

First detector of the attacker: K = 1 {'icmp_flood': 1, 'ml_anomaly': 3, 'policy_drift': 2, 'port_scan': 2, 'syn_flood': 1, 'udp_flood': 9, 'unauthorized_access': 4}; K = 3 {'icmp_flood': 2, 'policy_drift': 2, 'port_scan': 1, 'syn_flood': 2, 'udp_flood': 10, 'unauthorized_access': 5}.

### 100 switches (22 pairs)

**False mitigation, restoration, detection**

| outcome | K = 1 (control) | K = 3 | risk difference K3 − K1 [95 % CI] | discordant pairs only K1 / only K3 | exact McNemar p | Fisher p |
|---|---|---|---|---|---|---|
| legitimate host restricted (compare_fixes) | 8/22 [0.20, 0.57] | 0/22 [0.00, 0.15] | -0.364 [-0.570, -0.141] | 8 / 0 | 0.0078 | 0.0036 |
| legitimate host blocked as a whole | 6/22 [0.13, 0.48] | 0/22 [0.00, 0.15] | -0.273 [-0.482, -0.068] | 6 / 0 | 0.031 | 0.021 |
| classifier mitigation of a legitimate host before t0 | 6/22 [0.13, 0.48] | 0/22 [0.00, 0.15] | -0.273 [-0.482, -0.068] | 6 / 0 | 0.031 | 0.021 |
| classifier mitigation of a legitimate host at/after t0 | 4/22 [0.07, 0.39] | 0/22 [0.00, 0.15] | -0.182 [-0.385, +0.002] | 4 / 0 | 0.125 | 0.108 |
| rule on a legitimate host left after the run | 1/22 [0.01, 0.22] | 0/22 [0.00, 0.15] | -0.045 [-0.218, +0.108] | 1 / 0 | 1.000 | 1.000 |
| all legitimate hosts restored (post-run) | 21/22 [0.78, 0.99] | 22/22 [0.85, 1.00] | +0.045 [-0.108, +0.218] | 0 / 1 | 1.000 | 1.000 |
| restored (existing ground truth) | 22/22 [0.85, 1.00] | 22/22 [0.85, 1.00] | +0.000 [-0.149, +0.149] | 0 / 0 | 1.000 | 1.000 |
| attacker detected | 22/22 [0.85, 1.00] | 22/22 [0.85, 1.00] | +0.000 [-0.149, +0.149] | 0 / 0 | 1.000 | 1.000 |
| attacker first detected by the classifier | 6/22 [0.13, 0.48] | 0/22 [0.00, 0.15] | -0.273 [-0.482, -0.068] | 6 / 0 | 0.031 | 0.021 |
| attack contained | 22/22 [0.85, 1.00] | 22/22 [0.85, 1.00] | +0.000 [-0.149, +0.149] | 0 / 0 | 1.000 | 1.000 |
| c1/c2 service during attack window | 22/22 [0.85, 1.00] | 22/22 [0.85, 1.00] | +0.000 [-0.149, +0.149] | 0 / 0 | 1.000 | 1.000 |
| declared recovered but not restored | 0/22 [0.00, 0.15] | 0/22 [0.00, 0.15] | +0.000 [-0.149, +0.149] | 0 / 0 | 1.000 | 1.000 |
| escalated to the administrator | 0/22 [0.00, 0.15] | 0/22 [0.00, 0.15] | +0.000 [-0.149, +0.149] | 0 / 0 | 1.000 | 1.000 |
| detection time before t0 (excluded from latency) | 0/22 [0.00, 0.15] | 0/22 [0.00, 0.15] | +0.000 [-0.149, +0.149] | 0 / 0 | 1.000 | 1.000 |

**Times**

| measure | K = 1: mean ± SD [95 % CI] (n) | K = 3: mean ± SD [95 % CI] (n) | pairs | paired mean difference K3 − K1 [95 % CI] | Hodges-Lehmann | rank-biserial r | Wilcoxon p |
|---|---|---|---|---|---|---|---|
| detection latency (ms), ≥ 0 | 553.2 ± 352.1 [397.0, 709.3] (n = 22) | 876.0 ± 417.2 [691.1, 1061.0] (n = 22) | 22 | +322.9 [+129.4, +516.3] | +330.3 | +0.67 | 0.0047 |
| detection → mitigation confirmed (ms) | 42.3 ± 25.3 [31.1, 53.6] (n = 22) | 30.8 ± 11.8 [25.6, 36.0] (n = 22) | 22 | -11.5 [-24.3, +1.2] | -3.9 | -0.22 | 0.388 |
| recovery time t0 → recovered (s) | 3.315 ± 2.745 [2.098, 4.532] (n = 22) | 1.723 ± 0.725 [1.401, 2.044] (n = 22) | 22 | -1.592 [-2.819, -0.365] | -0.954 | -0.62 | 0.0093 |

**Legitimate traffic**

| measure | K = 1: mean ± SD [95 % CI] (n) | K = 3: mean ± SD [95 % CI] (n) | pairs | paired mean difference K3 − K1 [95 % CI] | Hodges-Lehmann | rank-biserial r | Wilcoxon p |
|---|---|---|---|---|---|---|---|
| ping loss c1 (%) | 11.72 ± 22.27 [1.84, 21.59] (n = 22) | 0.00 ± 0.00 [0.00, 0.00] (n = 22) | 22 | -11.72 [-21.59, -1.84] | +0.00 | -1.00 | 0.062 |
| iperf c2 (Mbit/s) | 89.61 ± 19.34 [81.04, 98.19] (n = 22) | 93.95 ± 0.53 [93.72, 94.19] (n = 22) | 22 | +4.34 [-4.10, +12.79] | +0.34 | +0.64 | 0.0066 |
| ping RTT c1 (ms) | 16.64 ± 1.45 [15.99, 17.28] (n = 22) | 15.46 ± 0.65 [15.18, 15.75] (n = 22) | 22 | -1.18 [-1.85, -0.50] | -1.20 | -0.72 | 0.0022 |
| legitimate hosts mitigated per run | 0.50 ± 0.74 [0.17, 0.83] (n = 22) | 0.00 ± 0.00 [0.00, 0.00] (n = 22) | 22 | -0.50 [-0.83, -0.17] | -0.50 | -1.00 | 0.0078 |
| switches with rules on legitimate hosts (post-run) | 4.55 ± 21.32 [-4.91, 14.00] (n = 22) | 0.00 ± 0.00 [0.00, 0.00] (n = 22) | 22 | -4.55 [-14.00, +4.91] | +0.00 | -1.00 | 1.000 |

**Controller and switch overhead**

| measure | K = 1: mean ± SD [95 % CI] (n) | K = 3: mean ± SD [95 % CI] (n) | pairs | paired mean difference K3 − K1 [95 % CI] | Hodges-Lehmann | rank-biserial r | Wilcoxon p |
|---|---|---|---|---|---|---|---|
| controller CPU (% of one core) | 10.95 ± 3.21 [9.53, 12.38] (n = 22) | 9.09 ± 1.90 [8.24, 9.93] (n = 22) | 22 | -1.87 [-3.00, -0.74] | -1.65 | -0.73 | 0.0033 |
| controller memory RSS (MiB) | 369.92 ± 1.80 [369.12, 370.72] (n = 22) | 368.68 ± 1.01 [368.23, 369.13] (n = 22) | 22 | -1.24 [-1.64, -0.84] | -1.24 | -1.00 | < 0.0001 |
| ovs-vswitchd CPU (%) | 86.3 ± 14.4 [79.9, 92.7] (n = 22) | 89.4 ± 9.5 [85.2, 93.6] (n = 22) | 22 | +3.0 [+0.2, +5.9] | +0.7 | +0.60 | 0.016 |
| packet-in rate (/s) | 8.5 ± 7.0 [5.4, 11.6] (n = 22) | 9.4 ± 11.3 [4.3, 14.4] (n = 22) | 22 | +0.9 [-2.0, +3.8] | +0.7 | +0.37 | 0.137 |
| incidents per run | 1.45 ± 0.91 [1.05, 1.86] (n = 22) | 1.27 ± 0.88 [0.88, 1.66] (n = 22) | 22 | -0.18 [-0.36, -0.01] | +0.00 | -1.00 | 0.125 |

First detector of the attacker: K = 1 {'icmp_flood': 1, 'ml_anomaly': 6, 'policy_drift': 2, 'port_scan': 2, 'syn_flood': 1, 'udp_flood': 6, 'unauthorized_access': 4}; K = 3 {'icmp_flood': 2, 'policy_drift': 2, 'port_scan': 2, 'syn_flood': 2, 'udp_flood': 10, 'unauthorized_access': 4}.

### All sizes and attacks pooled (100 pairs)

**False mitigation, restoration, detection**

| outcome | K = 1 (control) | K = 3 | risk difference K3 − K1 [95 % CI] | discordant pairs only K1 / only K3 | exact McNemar p | Fisher p |
|---|---|---|---|---|---|---|
| legitimate host restricted (compare_fixes) | 32/100 [0.24, 0.42] | 0/100 [0.00, 0.04] | -0.320 [-0.417, -0.229] | 32 / 0 | < 0.0001 | < 0.0001 |
| legitimate host blocked as a whole | 15/100 [0.09, 0.23] | 0/100 [0.00, 0.04] | -0.150 [-0.233, -0.082] | 15 / 0 | < 0.0001 | < 0.0001 |
| classifier mitigation of a legitimate host before t0 | 22/100 [0.15, 0.31] | 0/100 [0.00, 0.04] | -0.220 [-0.311, -0.141] | 22 / 0 | < 0.0001 | < 0.0001 |
| classifier mitigation of a legitimate host at/after t0 | 13/100 [0.08, 0.21] | 0/100 [0.00, 0.04] | -0.130 [-0.210, -0.066] | 13 / 0 | 0.0002 | 0.0002 |
| rule on a legitimate host left after the run | 18/100 [0.12, 0.27] | 0/100 [0.00, 0.04] | -0.180 [-0.267, -0.107] | 18 / 0 | < 0.0001 | < 0.0001 |
| all legitimate hosts restored (post-run) | 82/100 [0.73, 0.88] | 100/100 [0.96, 1.00] | +0.180 [+0.107, +0.267] | 0 / 18 | < 0.0001 | < 0.0001 |
| restored (existing ground truth) | 100/100 [0.96, 1.00] | 100/100 [0.96, 1.00] | +0.000 [-0.037, +0.037] | 0 / 0 | 1.000 | 1.000 |
| attacker detected | 99/100 [0.95, 1.00] | 100/100 [0.96, 1.00] | +0.010 [-0.028, +0.054] | 0 / 1 | 1.000 | 1.000 |
| attacker first detected by the classifier | 15/100 [0.09, 0.23] | 0/100 [0.00, 0.04] | -0.150 [-0.233, -0.082] | 15 / 0 | < 0.0001 | < 0.0001 |
| attack contained | 100/100 [0.96, 1.00] | 100/100 [0.96, 1.00] | +0.000 [-0.037, +0.037] | 0 / 0 | 1.000 | 1.000 |
| c1/c2 service during attack window | 100/100 [0.96, 1.00] | 100/100 [0.96, 1.00] | +0.000 [-0.037, +0.037] | 0 / 0 | 1.000 | 1.000 |
| declared recovered but not restored | 0/100 [0.00, 0.04] | 0/100 [0.00, 0.04] | +0.000 [-0.037, +0.037] | 0 / 0 | 1.000 | 1.000 |
| escalated to the administrator | 0/100 [0.00, 0.04] | 0/100 [0.00, 0.04] | +0.000 [-0.037, +0.037] | 0 / 0 | 1.000 | 1.000 |
| detection time before t0 (excluded from latency) | 2/100 [0.01, 0.07] | 0/100 [0.00, 0.04] | -0.020 [-0.070, +0.020] | 2 / 0 | 0.500 | 0.497 |

**Times**

| measure | K = 1: mean ± SD [95 % CI] (n) | K = 3: mean ± SD [95 % CI] (n) | pairs | paired mean difference K3 − K1 [95 % CI] | Hodges-Lehmann | rank-biserial r | Wilcoxon p |
|---|---|---|---|---|---|---|---|
| detection latency (ms), ≥ 0 | 713.0 ± 413.6 [629.6, 796.4] (n = 97) | 900.3 ± 351.4 [830.5, 970.0] (n = 100) | 97 | +194.9 [+105.5, +284.4] | +180.2 | +0.45 | 0.0001 |
| detection → mitigation confirmed (ms) | 28.0 ± 19.9 [24.1, 32.0] (n = 99) | 27.4 ± 19.4 [23.5, 31.2] (n = 100) | 99 | -0.6 [-4.4, +3.2] | +0.5 | +0.07 | 0.546 |
| recovery time t0 → recovered (s) | 2.488 ± 1.989 [2.091, 2.884] (n = 99) | 1.767 ± 0.698 [1.628, 1.906] (n = 100) | 99 | -0.716 [-1.096, -0.337] | -0.200 | -0.28 | 0.017 |

**Legitimate traffic**

| measure | K = 1: mean ± SD [95 % CI] (n) | K = 3: mean ± SD [95 % CI] (n) | pairs | paired mean difference K3 − K1 [95 % CI] | Hodges-Lehmann | rank-biserial r | Wilcoxon p |
|---|---|---|---|---|---|---|---|
| ping loss c1 (%) | 5.29 ± 15.08 [2.30, 8.28] (n = 100) | 0.00 ± 0.00 [0.00, 0.00] (n = 100) | 100 | -5.29 [-8.28, -2.30] | +0.00 | -1.00 | 0.0005 |
| iperf c2 (Mbit/s) | 90.96 ± 18.00 [87.35, 94.57] (n = 98) | 94.85 ± 0.70 [94.71, 94.99] (n = 100) | 98 | +3.88 [+0.30, +7.47] | +0.14 | +0.53 | < 0.0001 |
| ping RTT c1 (ms) | 8.92 ± 6.30 [7.67, 10.17] (n = 100) | 8.61 ± 5.93 [7.44, 9.79] (n = 100) | 100 | -0.30 [-0.57, -0.03] | -0.23 | -0.22 | 0.060 |
| legitimate hosts mitigated per run | 0.42 ± 0.67 [0.29, 0.55] (n = 100) | 0.00 ± 0.00 [0.00, 0.00] (n = 100) | 100 | -0.42 [-0.55, -0.29] | -0.50 | -1.00 | < 0.0001 |
| switches with rules on legitimate hosts (post-run) | 4.68 ± 17.15 [1.28, 8.08] (n = 100) | 0.00 ± 0.00 [0.00, 0.00] (n = 100) | 100 | -4.68 [-8.08, -1.28] | +0.00 | -1.00 | 0.0001 |

**Controller and switch overhead**

| measure | K = 1: mean ± SD [95 % CI] (n) | K = 3: mean ± SD [95 % CI] (n) | pairs | paired mean difference K3 − K1 [95 % CI] | Hodges-Lehmann | rank-biserial r | Wilcoxon p |
|---|---|---|---|---|---|---|---|
| controller CPU (% of one core) | 7.99 ± 3.48 [7.30, 8.68] (n = 100) | 7.11 ± 2.84 [6.54, 7.67] (n = 100) | 100 | -0.88 [-1.27, -0.50] | -0.55 | -0.55 | < 0.0001 |
| controller memory RSS (MiB) | 367.91 ± 1.77 [367.56, 368.26] (n = 100) | 367.71 ± 2.06 [367.30, 368.12] (n = 100) | 100 | -0.20 [-0.48, +0.09] | -0.38 | -0.42 | 0.0003 |
| ovs-vswitchd CPU (%) | 75.2 ± 17.4 [71.8, 78.7] (n = 100) | 78.3 ± 12.8 [75.8, 80.9] (n = 100) | 100 | +3.1 [+1.2, +5.0] | +0.4 | +0.43 | 0.0003 |
| packet-in rate (/s) | 10.5 ± 9.6 [8.6, 12.4] (n = 100) | 9.7 ± 9.1 [7.9, 11.5] (n = 100) | 100 | -0.8 [-2.5, +0.9] | -0.0 | -0.02 | 0.866 |
| incidents per run | 1.38 ± 0.93 [1.20, 1.56] (n = 100) | 1.37 ± 0.95 [1.18, 1.56] (n = 100) | 100 | -0.01 [-0.10, +0.08] | +0.00 | -0.17 | 0.795 |

First detector of the attacker: K = 1 {'None': 1, 'icmp_flood': 5, 'ml_anomaly': 15, 'policy_drift': 9, 'port_scan': 9, 'syn_flood': 6, 'udp_flood': 35, 'unauthorized_access': 20}; K = 3 {'icmp_flood': 10, 'policy_drift': 10, 'port_scan': 9, 'syn_flood': 10, 'udp_flood': 40, 'unauthorized_access': 21}.

## Per attack category (all sizes; udp_flood 40 pairs, the others 10 pairs: 4 at 8 switches, 2 each at 50, 75, 100)

| attack | pairs | legit. restricted K1 → K3 (McNemar p) | legit. blocked K1 → K3 | all legit. restored K1 → K3 (p) | restored K1 → K3 | attacker first by classifier K1 → K3 | detection ms K1 → K3 (n; paired Δ, r, p) | recovery s K1 → K3 (n; paired Δ, r, p) | iperf Mbit/s K1 → K3 (p) |
|---|---|---|---|---|---|---|---|---|---|
| udp_flood | 40 | 11/40 → 0/40 (0.0010) | 5/40 → 0/40 | 34/40 → 40/40 (0.031) | 40/40 → 40/40 | 5/40 → 0/40 | 980 → 1042 (40/40; +61, r = +0.16, p = 0.397) | 2.30 → 1.69 (40/40; -0.61, r = -0.56, p = 0.0017) | 94.68 → 94.76 (0.084) |
| icmp_flood | 10 | 5/10 → 0/10 (0.062) | 3/10 → 0/10 | 6/10 → 10/10 (0.125) | 10/10 → 10/10 | 5/10 → 0/10 | 629 → 1099 (10/10; +470, r = +0.82, p = 0.020) | 2.87 → 1.69 (10/10; -1.18, r = -0.49, p = 0.193) | 94.79 → 95.08 (0.014) |
| syn_flood | 10 | 3/10 → 0/10 (0.250) | 2/10 → 0/10 | 8/10 → 10/10 (0.500) | 10/10 → 10/10 | 4/10 → 0/10 | 637 → 1204 (10/10; +567, r = +0.96, p = 0.0039) | 1.91 → 1.80 (10/10; -0.11, r = +0.24, p = 0.557) | 94.89 → 94.98 (0.322) |
| port_scan | 10 | 3/10 → 0/10 (0.250) | 2/10 → 0/10 | 9/10 → 10/10 (1.000) | 10/10 → 10/10 | 1/10 → 0/10 | 539 → 553 (9/10; +32, r = +0.07, p = 0.910) | 1.63 → 1.40 (10/10; -0.24, r = +0.09, p = 0.846) | 94.80 → 94.81 (0.922) |
| unauthorized_access | 10 | 3/10 → 0/10 (0.250) | 1/10 → 0/10 | 8/10 → 10/10 (0.500) | 10/10 → 10/10 | 0/10 → 0/10 | 550 → 639 (10/10; +88, r = +0.16, p = 0.695) | 1.94 → 1.23 (10/10; -0.71, r = -0.20, p = 0.625) | 77.20 → 94.98 (0.084) |
| intent_policy_violation | 10 | 3/10 → 0/10 (0.250) | 2/10 → 0/10 | 9/10 → 10/10 (1.000) | 10/10 → 10/10 | 0/10 → 0/10 | 353 → 655 (8/10; +269, r = +0.56, p = 0.195) | 2.88 → 1.25 (9/10; -1.65, r = +0.24, p = 0.570) | 93.78 → 94.72 (0.020) |
| repetition | 10 | 4/10 → 0/10 (0.125) | 0/10 → 0/10 | 8/10 → 10/10 (0.500) | 10/10 → 10/10 | 0/10 → 0/10 | 411 → 686 (10/10; +275, r = +0.67, p = 0.064) | 4.50 → 3.55 (10/10; -0.95, r = -0.78, p = 0.027) | 73.96 → 94.89 (0.0039) |

## 8 switches per attack category (the cost check prescribed in REVISION_TASK.md: detect_ms and restored)

| attack | pairs | restored K1 → K3 | detection ms K1: mean ± SD (n) | K3: mean ± SD (n) | paired Δ K3 − K1 [95 % CI] | Wilcoxon p | first detector K1 / K3 |
|---|---|---|---|---|---|---|---|
| udp_flood | 10 | 10/10 → 10/10 | 1047 ± 324 (10) | 958 ± 370 (10) | -89 [-316, +137] | 0.492 | {'udp_flood': 10} / {'udp_flood': 10} |
| icmp_flood | 4 | 4/4 → 4/4 | 450 ± 640 (4) | 1133 ± 39 (4) | +683 [-393, +1758] | 0.250 | {'icmp_flood': 1, 'ml_anomaly': 3} / {'icmp_flood': 4} |
| syn_flood | 4 | 4/4 → 4/4 | 889 ± 527 (4) | 1342 ± 10 (4) | +453 [-393, +1298] | 0.250 | {'ml_anomaly': 1, 'syn_flood': 3} / {'syn_flood': 4} |
| port_scan | 4 | 4/4 → 4/4 | 629 ± 87 (4) | 613 ± 29 (4) | -16 [-148, +116] | 0.875 | {'port_scan': 4} / {'port_scan': 4} |
| unauthorized_access | 4 | 4/4 → 4/4 | 779 ± 91 (4) | 732 ± 44 (4) | -47 [-198, +104] | 0.625 | {'unauthorized_access': 4} / {'unauthorized_access': 4} |
| intent_policy_violation | 4 | 4/4 → 4/4 | 453 ± 500 (2) | 822 ± 53 (4) | +404 [-4562, +5371] | 0.500 | {'None': 1, 'policy_drift': 3} / {'policy_drift': 4} |
| repetition | 4 | 4/4 → 4/4 | 382 ± 376 (4) | 737 ± 446 (4) | +355 [-448, +1158] | 0.375 | {'unauthorized_access': 4} / {'unauthorized_access': 4} |

## fixes.json (prescribed `compare_fixes.py`; verified value by value by `verify_fixes.py`)

| group | before (K = 1): restored, legit. restricted, blocked, false closures | after (K = 3) | recovery mean s before → after (n) | detect mean ms before → after (n) | ping loss mean % before → after | Fisher p (outcome) |
|---|---|---|---|---|---|---|
| size = 100 | 22/22, 8, 6, 0 | 22/22, 0, 0, 0 | 3.31 (22) → 1.72 (22) | 553 (22) → 876 (22) | 11.7 → 0.0 | 0.0036 (legit_restricted) |
| size = 50 | 22/22, 10, 3, 0 | 22/22, 0, 0, 0 | 2.63 (22) → 1.73 (22) | 730 (22) → 897 (22) | 4.0 → 0.0 | 0.0005 (legit_restricted) |
| size = 75 | 22/22, 13, 6, 0 | 22/22, 0, 0, 0 | 2.84 (22) → 1.92 (22) | 727 (22) → 906 (22) | 8.3 → 0.0 | < 0.0001 (legit_restricted) |
| size = 8 | 34/34, 1, 0, 0 | 34/34, 0, 0, 0 | 1.61 (33) → 1.72 (34) | 724 (33) → 915 (34) | 0.0 → 0.0 | 1.000 (legit_restricted) |
| attack = icmp_flood | 10/10, 5, 3, 0 | 10/10, 0, 0, 0 | 2.87 (10) → 1.69 (10) | 629 (10) → 1099 (10) | 13.8 → 0.0 | 1.000 (restored) |
| attack = intent_policy_violation | 10/10, 3, 2, 0 | 10/10, 0, 0, 0 | 2.88 (9) → 1.25 (10) | 311 (9) → 655 (10) | 5.6 → 0.0 | 1.000 (restored) |
| attack = port_scan | 10/10, 3, 2, 0 | 10/10, 0, 0, 0 | 1.63 (10) → 1.40 (10) | 382 (10) → 553 (10) | 5.1 → 0.0 | 1.000 (restored) |
| attack = repetition | 10/10, 4, 0, 0 | 10/10, 0, 0, 0 | 4.50 (10) → 3.55 (10) | 411 (10) → 686 (10) | 0.0 → 0.0 | 1.000 (restored) |
| attack = syn_flood | 10/10, 3, 2, 0 | 10/10, 0, 0, 0 | 1.91 (10) → 1.80 (10) | 637 (10) → 1204 (10) | 9.1 → 0.0 | 1.000 (restored) |
| attack = udp_flood | 40/40, 11, 5, 0 | 40/40, 0, 0, 0 | 2.30 (40) → 1.69 (40) | 980 (40) → 1042 (40) | 3.3 → 0.0 | 1.000 (restored) |
| attack = unauthorized_access | 10/10, 3, 1, 0 | 10/10, 0, 0, 0 | 1.94 (10) → 1.23 (10) | 550 (10) → 639 (10) | 6.0 → 0.0 | 1.000 (restored) |
