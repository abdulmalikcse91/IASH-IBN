# Supplementary classifier-only campaigns: results (K = 1 against K = 3, mode `ml_only_verified`)

Status: **for the author's review; not yet in the manuscript.**
- Design, outcomes and analysis were fixed in `SUPPLEMENTARY_MLONLY_PLAN.md` (commits 177cbc2 and 3982b7f) before any run.
- Every number comes from `results/revision/campaign_mlonly_8sw.jsonl` (70 lines) and `campaign_mlonly_100sw.jsonl` (28 lines), through `analyse_mlonly.py` → `mlonly_analysis.json` → `render_mlonly_tables.py`.
- No number was typed by hand. No run was repeated or dropped.

## 1. Execution and integrity

| item | mlonly8 | mlonly100 |
|---|---|---|
| run identifier, wall clock | `20261216T021148_mlonly8`, 12 min 59 s, exit 0 | `20261216T022447_mlonly100`, 9 min 21 s, exit 0 |
| lines / error lines / unique / first attempt | 70 / 0 / 70 / 70 | 28 / 0 / 28 / 28 |
| pairs (attack, rep) with K = 1 and K = 3 | 35 of 35 (K1 first in 18, K3 first in 17) | 14 of 14 (7 / 7) |
| mode in every record | `ml_only_verified` | `ml_only_verified` |
| `validate_stage.py`, `validate_mlonly.py` (launcher, and re-run for this report) | PASS, PASS; 70 per-run log folders, 7 testbed folders | PASS, PASS; 28 per-run log folders, 3 testbed folders |
| traffic-rule incidents (icmp/syn/udp flood, port scan, unauthorized access) in the live records | 0 | 0 |
| leftovers after the stage | 0 bridges, 0 links, 0 processes | same |
| scripts used | checksums at launch = committed files (controller, testbed, campaign, host tools, cleanup, validators, model) | same |

**Per-run checks of all 98 runs.**
- Each record's log folder holds one controller log with its own label and the run's `/reset`.
- Every HTTP request was answered 200, and there is no traceback, `ERROR` or exception.
- The record field `detect_ms` equals the first attacker or drift incident in `_inc` in every run.

**Earlier evidence.** The launcher found all protection manifests unchanged before and after both stages: original campaigns, pilot 1, pilot 2, Part 1, Part 3, Part 2 results, and the Part 2 audit including the replay. They were all verified again for this report.

## 2. Main findings

1. **The classifier alone detected every attack that has attack traffic of its own, with both K.**
   - 8 switches: 30/30; 100 switches: 12/12 (icmp, syn and udp floods, port scan, unauthorized access, repetition).
   - No attack of these six kinds was missed with either K.
   - So K = 3 did not reduce classifier detection success here. The replay had predicted losses with K = 3 for port scans, repetition and UDP floods; they did not occur in the live runs (section 5).
2. **Intent policy violation was never detected by the classifier**, with either K (0/7 and 0/7).
   - The policy-drift check detected it: 8 switches 4/5 → 5/5; 100 switches 2/2 → 2/2.
   - One K = 1 run at 8 switches (rep 2) had no incident at all. That is the only missed attack: 1/49 → 0/49.
   - The drift check detected the rogue rules 69–959 ms after t0 (where not negative) and repaired them, so the classifier was never needed. The classifier's ability to detect this attack on its own was therefore not measured live.
3. **False mitigation disappeared with K = 3:**
   - 8 switches: 2/35 → 0/35;
   - 100 switches: 7/14 → 0/14 (risk difference −0.500 [−0.732, −0.183], McNemar p 0.016);
   - pooled: 9/49 → 0/49 (p 0.0039). All nine K = 1 cases were premature classifier mitigation before t0.
   - All legitimate hosts reachable after the run: 45/49 → 49/49.
   - c1 ping loss: 15.87 % → 0.00 % at 100 switches (p 0.031).
4. **Detection is much slower with K = 3, more than the two polls expected.**
   - Classifier detection latency:

     | switches | K = 1 | K = 3 | paired difference |
     |---|---|---|---|
     | 8 | 783 ± 560 ms (n 30) | 4559 ± 2170 ms (n 30) | +3776 ms |
     | 100 | 745 ± 284 ms (n 12) | 4165 ± 1989 ms (n 12) | +3420 ms |

   - Pooled: +3674 ms [+2968, +4380], r = +1.00, Wilcoxon p < 0.0001.
   - Per attack (paired means, both sizes): about +1.9 to +2.3 s for syn flood and unauthorized access; +2.1 to +3.9 s for icmp and udp floods; +4.5 to +5.0 s for port scans; about +7.0 to +7.5 s for repetition.
   - The replay had predicted a delay of two polls (about 2 s) for flows that stay positive. The live delays match that for syn flood, unauthorized access and, at 100 switches, the icmp and udp floods. They are larger for the icmp and udp floods at 8 switches (+2.9 and +3.9 s), port scans and repetition.
   - The data do not show why. Per-poll classifier scores are not logged, so whether positive polls were interrupted, or the scored flows changed, cannot be checked.
5. **Containment and recovery got worse with K = 3 at 8 switches.**
   - Two repetition runs (reps 4 and 5) were not contained, not restored and still open at the end of the run. The classifier acted only after 9.7 s and 6.5 s.
   - Contained / restored: 35/35 → 33/35 (McNemar p 0.50, not significant with 2 discordant pairs).
   - Recovery time: 2.22 ± 1.11 s (n 34) → 5.38 ± 3.65 s (n 33), paired +3.39 s, p < 0.0001.
   - At 100 switches: 4.02 → 5.80 s, p 0.15.
6. **Overhead rose with K = 3, mainly where the attack stays unmitigated longer.**
   - K = 3 port scans ran about 4.3–6.0 s before mitigation, at 89–115 packet-ins/s and 56–66 % controller CPU (K = 1: 9–41 packet-ins/s, 6–28 %).
   - Mean controller CPU: 8 switches 5.44 → 12.19 % (p 0.030); 100 switches 13.81 → 17.33 % (p 0.24).
   - Controller memory: +12.3 MiB (8 switches) and +23.6 MiB (100 switches), both p < 0.01.
   - The memory difference depends on execution order (8 switches: +7.4 MiB when K = 1 ran first, +17.6 MiB when K = 3 ran first, Mann-Whitney p < 0.0001). It should be read as a process-level high-water mark, not as a per-run cost (section 4).
   - c1 RTT also rose: 0.99 → 1.21 ms at 8 switches, 16.7 → 20.2 ms at 100 switches.

## 3. Trade-off in one sentence

In classifier-only operation, K = 3 removed every false mitigation and still detected every attack that the classifier
alone can see. The price was 1.9–7.5 s later detection, slower recovery, two uncontained repetition attacks out of five
at 8 switches, and higher controller load during the longer unmitigated period.

## 4. Execution order (counterbalanced)

**No order effect on the K comparison.**
- For classifier latency, detection latency, recovery, controller CPU, ovs CPU and throughput, the paired K3 − K1 difference does not depend on which arm ran first (Mann-Whitney p 0.08–1.00).
- Binary outcomes are the same in both order groups.

**Exception: controller memory at 8 switches** (p < 0.0001). The RSS values grow with the number and kind of earlier runs in the same controller process. Each block of runs shares one testbed, and the K = 3 port scans raise the process's peak memory, which stays raised for later runs. Memory is therefore reported, but its K difference is not interpreted as a per-run cost.

**The completed 200-run confirm campaign was not counterbalanced** (K = 1 first in all 100 pairs). Its K effects on time-dependent measures cannot be separated from order. That limitation stands.

## 5. Comparison with the replay and with the 200-run hybrid campaign (descriptive)

**Against the replay.**
- The replay had both arms nearly free of classifier false positives on legitimate flows with K = 3 (40 → 1 runs out of fold). The live runs agree: 9 → 0.
- The replay predicted lower classifier-alone detection with K = 3:
  - port scan: 18 → 5 of 18 runs;
  - repetition: 18 → 15;
  - udp flood: 15 → 12 out of fold.
- Live, all were detected (7/7 each). Likely reason: in a live run the attack continues for up to 20 s, until some flow reaches three positive polls. The recorded runs were shorter collections, about 9 polls.
- For intent policy violation the replay says the classifier would catch the flows (17/17). Live, the drift check acted first in every run.

**Against the hybrid `full` campaign (Part 2, 8 and 100 switches).**
- False mitigation with K = 1 was similar: 1/34 and 8/22 there; 2/35 and 7/14 here. It fell to 0 with K = 3 in both campaigns.
- In the hybrid campaign the rule detectors hid the K = 3 delay: first detection 747 → 915 ms at 8 switches. Here it was 758 → 3944 ms.
- Recovery with K = 3: hybrid 1.72 s at both sizes; classifier-only 5.38 and 5.80 s.
- So K = 3 costs little while the rule detectors cover the attack, and a lot when the classifier is the only traffic detector.

**Earlier `partial` campaign** (`ml_only`, verification off, K = 1, 8 switches, context only): 35/35 detected, 30/35 by the classifier, 0/35 legitimate host restricted.

## 6. Negative findings and limitations (complete list)

**Negative findings**
1. **K = 3 delays classifier detection by 1.9–7.5 s per attack type**, which is more than the two polls predicted. The cause is not measurable from the stored data, because per-poll scores are not logged.
2. **Two repetition runs at 8 switches were not contained with K = 3**: 2 of 5; 0 of 2 at 100 switches.
3. **Recovery is slower and controller CPU higher with K = 3.** The CPU rise is concentrated in port scans.
4. **The classifier never detected intent policy violation.** The drift check did. Classifier detection of that scenario is not evaluated.

**Data issues**
5. **One K = 1 run is counted as missed** (8 switches, intent policy violation, rep 2): no incident, declared `none`. It is counted as restored by the existing correction for policy runs without attacker incident and with no foreign rule left. It has no detection or recovery time and no iperf value.
6. **Two drift detections were stamped before t0** (−21.5 ms: 8 switches, rep 4, K = 1; −39.7 ms: 100 switches, rep 1, K = 3). They are excluded from latency means and counted in the "before t0" row.
7. **Other missing values:**
   - iperf throughput in 8 switches, repetition, rep 2, K = 1 (no legitimate host mitigated; the cause is not recorded by the testbed);
   - recovery time in the two open K = 3 repetition runs. These are failures, not missing data.

**Design limitations**
8. **Small samples.** 5 pairs per attack at 8 switches and 2 at 100 switches. The smallest attainable Wilcoxon p is 0.0625 and 0.50, so per-attack tests are descriptive. No multiplicity correction was applied.
9. **Pooling.** The 8- and 100-switch campaigns differ in repetitions (5 vs 2). The pooled table is descriptive.
10. **Mode scope.** `ml_only_verified` was added for these runs. Its equivalence to `full` apart from the rule detectors was verified offline (`test_ml_only_verified.py`, 49/49), not by a separate live test.
11. **Controller memory is confounded** by process reuse and run order (section 4).

## 7. Files
- **Raw data:** `results/revision/campaign_mlonly_8sw.jsonl`, `results/revision/campaign_mlonly_100sw.jsonl`.
- **Logs:** `logs/20261216T021148_mlonly8*` and `logs/20261216T022447_mlonly100*` (stage log, per-run and testbed controller logs, temporary files, both validations, script checksums).
- **Analysis:** `analyse_mlonly.py` → `mlonly_analysis.json`; `render_mlonly_tables.py`.
- **Checksums:** `sha256_mlonly_results.txt`.

# Tables
| file | lines | error lines | unique runs | first attempt | mode | K | switches |
|---|---|---|---|---|---|---|---|
| `campaign_mlonly_8sw.jsonl` | 70 | 0 | 70 | 70 | ml_only_verified | [1, 3] | [8] |
| `campaign_mlonly_100sw.jsonl` | 28 | 0 | 28 | 28 | ml_only_verified | [1, 3] | [100] |

Pairs with both K: 49 of 49.

### 8 switches (35 pairs)

**Detection, containment, restoration, false mitigation**

| outcome | K = 1 (control) [95 % CI] | K = 3 [95 % CI] | risk difference K3 − K1 [95 % CI] | discordant pairs only K1 / only K3 | exact McNemar p |
|---|---|---|---|---|---|
| attack detected (any detector) | 34/35 [0.85, 0.99] | 35/35 [0.90, 1.00] | +0.029 [-0.073, +0.145] | 0 / 1 | 1.000 |
| attack detected by the classifier (ml_anomaly) | 30/35 [0.71, 0.94] | 30/35 [0.71, 0.94] | +0.000 [-0.171, +0.171] | 0 / 0 | 1.000 |
| policy drift detected (not a classifier success) | 4/35 [0.05, 0.26] | 5/35 [0.06, 0.29] | +0.029 [-0.137, +0.194] | 0 / 1 | 1.000 |
| missed (no incident) | 1/35 [0.01, 0.15] | 0/35 [0.00, 0.10] | -0.029 [-0.145, +0.073] | 1 / 0 | 1.000 |
| detection stamped before t0 (excluded from latency) | 1/35 [0.01, 0.15] | 0/35 [0.00, 0.10] | -0.029 [-0.145, +0.073] | 1 / 0 | 1.000 |
| attack contained | 35/35 [0.90, 1.00] | 33/35 [0.81, 0.98] | -0.057 [-0.186, +0.050] | 2 / 0 | 0.500 |
| restored (existing ground truth) | 35/35 [0.90, 1.00] | 33/35 [0.81, 0.98] | -0.057 [-0.186, +0.050] | 2 / 0 | 0.500 |
| declared recovered but not restored | 0/35 [0.00, 0.10] | 0/35 [0.00, 0.10] | +0.000 [-0.099, +0.099] | 0 / 0 | 1.000 |
| escalated | 0/35 [0.00, 0.10] | 0/35 [0.00, 0.10] | +0.000 [-0.099, +0.099] | 0 / 0 | 1.000 |
| c1/c2 service during attack window | 35/35 [0.90, 1.00] | 35/35 [0.90, 1.00] | +0.000 [-0.099, +0.099] | 0 / 0 | 1.000 |
| legitimate host restricted | 2/35 [0.02, 0.19] | 0/35 [0.00, 0.10] | -0.057 [-0.186, +0.050] | 2 / 0 | 0.500 |
| legitimate host blocked as a whole | 1/35 [0.01, 0.15] | 0/35 [0.00, 0.10] | -0.029 [-0.145, +0.073] | 1 / 0 | 1.000 |
| classifier mitigation of a legitimate host before t0 | 2/35 [0.02, 0.19] | 0/35 [0.00, 0.10] | -0.057 [-0.186, +0.050] | 2 / 0 | 0.500 |
| classifier mitigation of a legitimate host at/after t0 | 0/35 [0.00, 0.10] | 0/35 [0.00, 0.10] | +0.000 [-0.099, +0.099] | 0 / 0 | 1.000 |
| rule on a legitimate host left after the run | 1/35 [0.01, 0.15] | 0/35 [0.00, 0.10] | -0.029 [-0.145, +0.073] | 1 / 0 | 1.000 |
| all legitimate hosts restored (post-run) | 34/35 [0.85, 0.99] | 35/35 [0.90, 1.00] | +0.029 [-0.073, +0.145] | 0 / 1 | 1.000 |

**Times**

| measure | K = 1: mean ± SD [95 % CI] (n) | K = 3: mean ± SD [95 % CI] (n) | pairs | paired difference K3 − K1 [95 % CI] | Hodges-Lehmann | rank-biserial r | Wilcoxon p |
|---|---|---|---|---|---|---|---|
| classifier detection latency (ms), ≥ 0 | 783 ± 560 [574, 993] (n = 30) | 4559 ± 2170 [3749, 5370] (n = 30) | 30 | +3776 [+2884, +4668] | +3581 | +1.00 | < 0.0001 |
| policy-drift detection latency (ms), ≥ 0 | 500 ± 445 [-607, 1606] (n = 3) | 254 ± 207 [-3, 510] (n = 5) | 3 | -318 [-1615, +980] | -328 | -0.67 | 0.500 |
| first detection, any detector (ms), ≥ 0 | 758 ± 551 [562, 953] (n = 33) | 3944 ± 2522 [3078, 4811] (n = 35) | 33 | +3404 [+2492, +4316] | +3239 | +0.98 | < 0.0001 |
| detection → mitigation confirmed (ms) | 12.3 ± 10.4 [8.7, 15.9] (n = 34) | 18.0 ± 22.5 [10.3, 25.8] (n = 35) | 34 | +5.7 [+0.1, +11.3] | +1.4 | +0.22 | 0.278 |
| recovery time (s) | 2.22 ± 1.11 [1.83, 2.60] (n = 34) | 5.38 ± 3.65 [4.09, 6.68] (n = 33) | 32 | +3.38 [+2.33, +4.44] | +3.31 | +0.95 | < 0.0001 |

**Legitimate traffic**

| measure | K = 1: mean ± SD [95 % CI] (n) | K = 3: mean ± SD [95 % CI] (n) | pairs | paired difference K3 − K1 [95 % CI] | Hodges-Lehmann | rank-biserial r | Wilcoxon p |
|---|---|---|---|---|---|---|---|
| ping loss c1 (%) | 1.27 ± 7.51 [-1.31, 3.85] (n = 35) | 0.00 ± 0.00 [0.00, 0.00] (n = 35) | 35 | -1.27 [-3.85, +1.31] | +0.00 | -1.00 | 1.000 |
| iperf c2 (Mbit/s) | 95.47 ± 0.11 [95.44, 95.51] (n = 33) | 95.48 ± 0.19 [95.41, 95.54] (n = 35) | 33 | +0.02 [-0.03, +0.07] | +0.02 | +0.20 | 0.321 |
| ping RTT c1 (ms) | 0.99 ± 0.26 [0.90, 1.08] (n = 35) | 1.21 ± 0.20 [1.14, 1.28] (n = 35) | 35 | +0.22 [+0.14, +0.30] | +0.23 | +0.80 | < 0.0001 |
| legitimate hosts mitigated per run | 0.06 ± 0.24 [-0.02, 0.14] (n = 35) | 0.00 ± 0.00 [0.00, 0.00] (n = 35) | 35 | -0.06 [-0.14, +0.02] | +0.00 | -1.00 | 0.500 |
| switches with rules on legitimate hosts (post-run) | 0.23 ± 1.35 [-0.24, 0.69] (n = 35) | 0.00 ± 0.00 [0.00, 0.00] (n = 35) | 35 | -0.23 [-0.69, +0.24] | +0.00 | -1.00 | 1.000 |

**Overhead**

| measure | K = 1: mean ± SD [95 % CI] (n) | K = 3: mean ± SD [95 % CI] (n) | pairs | paired difference K3 − K1 [95 % CI] | Hodges-Lehmann | rank-biserial r | Wilcoxon p |
|---|---|---|---|---|---|---|---|
| controller CPU (% of one core) | 5.44 ± 3.46 [4.25, 6.63] (n = 35) | 12.19 ± 19.44 [5.51, 18.87] (n = 35) | 35 | +6.75 [+1.02, +12.49] | +0.30 | +0.44 | 0.030 |
| controller memory RSS (MiB) | 367.63 ± 0.83 [367.34, 367.91] (n = 35) | 379.95 ± 8.15 [377.15, 382.75] (n = 35) | 35 | +12.33 [+9.51, +15.15] | +15.87 | +0.86 | < 0.0001 |
| ovs-vswitchd CPU (%) | 63.0 ± 16.9 [57.2, 68.8] (n = 35) | 65.1 ± 11.5 [61.1, 69.0] (n = 35) | 35 | +2.0 [-2.1, +6.2] | +0.0 | +0.01 | 0.945 |
| packet-in rate (/s) | 9.6 ± 9.0 [6.5, 12.6] (n = 35) | 21.4 ± 36.5 [8.9, 34.0] (n = 35) | 35 | +11.9 [+1.6, +22.2] | +1.3 | +0.35 | 0.070 |
| incidents per run | 2.00 ± 1.41 [1.51, 2.49] (n = 35) | 1.94 ± 1.26 [1.51, 2.38] (n = 35) | 35 | -0.06 [-0.17, +0.06] | +0.00 | -0.50 | 0.625 |

First detector: K = 1 {'None': 1, 'ml_anomaly': 30, 'policy_drift': 4}; K = 3 {'ml_anomaly': 30, 'policy_drift': 5}.

### 100 switches (14 pairs)

**Detection, containment, restoration, false mitigation**

| outcome | K = 1 (control) [95 % CI] | K = 3 [95 % CI] | risk difference K3 − K1 [95 % CI] | discordant pairs only K1 / only K3 | exact McNemar p |
|---|---|---|---|---|---|
| attack detected (any detector) | 14/14 [0.78, 1.00] | 14/14 [0.78, 1.00] | +0.000 [-0.215, +0.215] | 0 / 0 | 1.000 |
| attack detected by the classifier (ml_anomaly) | 12/14 [0.60, 0.96] | 12/14 [0.60, 0.96] | +0.000 [-0.276, +0.276] | 0 / 0 | 1.000 |
| policy drift detected (not a classifier success) | 2/14 [0.04, 0.40] | 2/14 [0.04, 0.40] | +0.000 [-0.276, +0.276] | 0 / 0 | 1.000 |
| missed (no incident) | 0/14 [0.00, 0.22] | 0/14 [0.00, 0.22] | +0.000 [-0.215, +0.215] | 0 / 0 | 1.000 |
| detection stamped before t0 (excluded from latency) | 0/14 [0.00, 0.22] | 1/14 [0.01, 0.31] | +0.071 [-0.152, +0.315] | 0 / 1 | 1.000 |
| attack contained | 14/14 [0.78, 1.00] | 14/14 [0.78, 1.00] | +0.000 [-0.215, +0.215] | 0 / 0 | 1.000 |
| restored (existing ground truth) | 14/14 [0.78, 1.00] | 14/14 [0.78, 1.00] | +0.000 [-0.215, +0.215] | 0 / 0 | 1.000 |
| declared recovered but not restored | 0/14 [0.00, 0.22] | 0/14 [0.00, 0.22] | +0.000 [-0.215, +0.215] | 0 / 0 | 1.000 |
| escalated | 0/14 [0.00, 0.22] | 0/14 [0.00, 0.22] | +0.000 [-0.215, +0.215] | 0 / 0 | 1.000 |
| c1/c2 service during attack window | 14/14 [0.78, 1.00] | 14/14 [0.78, 1.00] | +0.000 [-0.215, +0.215] | 0 / 0 | 1.000 |
| legitimate host restricted | 7/14 [0.27, 0.73] | 0/14 [0.00, 0.22] | -0.500 [-0.732, -0.183] | 7 / 0 | 0.016 |
| legitimate host blocked as a whole | 5/14 [0.16, 0.61] | 0/14 [0.00, 0.22] | -0.357 [-0.612, -0.068] | 5 / 0 | 0.062 |
| classifier mitigation of a legitimate host before t0 | 7/14 [0.27, 0.73] | 0/14 [0.00, 0.22] | -0.500 [-0.732, -0.183] | 7 / 0 | 0.016 |
| classifier mitigation of a legitimate host at/after t0 | 1/14 [0.01, 0.31] | 0/14 [0.00, 0.22] | -0.071 [-0.315, +0.152] | 1 / 0 | 1.000 |
| rule on a legitimate host left after the run | 3/14 [0.08, 0.48] | 0/14 [0.00, 0.22] | -0.214 [-0.476, +0.042] | 3 / 0 | 0.250 |
| all legitimate hosts restored (post-run) | 11/14 [0.52, 0.92] | 14/14 [0.78, 1.00] | +0.214 [-0.042, +0.476] | 0 / 3 | 0.250 |

**Times**

| measure | K = 1: mean ± SD [95 % CI] (n) | K = 3: mean ± SD [95 % CI] (n) | pairs | paired difference K3 − K1 [95 % CI] | Hodges-Lehmann | rank-biserial r | Wilcoxon p |
|---|---|---|---|---|---|---|---|
| classifier detection latency (ms), ≥ 0 | 745 ± 284 [565, 926] (n = 12) | 4165 ± 1989 [2901, 5429] (n = 12) | 12 | +3420 [+2150, +4690] | +3346 | +1.00 | 0.0005 |
| policy-drift detection latency (ms), ≥ 0 | 628 ± 201 [-1178, 2433] (n = 2) | 721 (n = 1) | 1 | +236 | +236 | +1.00 | 1.000 |
| first detection, any detector (ms), ≥ 0 | 728 ± 270 [572, 884] (n = 14) | 3900 ± 2130 [2613, 5188] (n = 13) | 13 | +3175 [+1901, +4449] | +2560 | +1.00 | 0.0002 |
| detection → mitigation confirmed (ms) | 42.2 ± 22.7 [29.1, 55.3] (n = 14) | 55.5 ± 46.3 [28.8, 82.2] (n = 14) | 14 | +13.3 [-11.0, +37.6] | +8.0 | +0.28 | 0.391 |
| recovery time (s) | 4.02 ± 2.33 [2.67, 5.37] (n = 14) | 5.80 ± 4.04 [3.47, 8.13] (n = 14) | 14 | +1.78 [-0.36, +3.92] | +2.03 | +0.45 | 0.153 |

**Legitimate traffic**

| measure | K = 1: mean ± SD [95 % CI] (n) | K = 3: mean ± SD [95 % CI] (n) | pairs | paired difference K3 − K1 [95 % CI] | Hodges-Lehmann | rank-biserial r | Wilcoxon p |
|---|---|---|---|---|---|---|---|
| ping loss c1 (%) | 15.87 ± 20.95 [3.78, 27.97] (n = 14) | 0.00 ± 0.00 [0.00, 0.00] (n = 14) | 14 | -15.87 [-27.97, -3.78] | -17.78 | -1.00 | 0.031 |
| iperf c2 (Mbit/s) | 93.99 ± 0.44 [93.74, 94.24] (n = 14) | 93.98 ± 0.63 [93.62, 94.35] (n = 14) | 14 | -0.01 [-0.41, +0.40] | +0.04 | +0.07 | 0.855 |
| ping RTT c1 (ms) | 16.73 ± 2.62 [15.22, 18.24] (n = 14) | 20.20 ± 4.65 [17.51, 22.88] (n = 14) | 14 | +3.47 [+0.60, +6.34] | +2.55 | +0.62 | 0.042 |
| legitimate hosts mitigated per run | 0.71 ± 0.91 [0.19, 1.24] (n = 14) | 0.00 ± 0.00 [0.00, 0.00] (n = 14) | 14 | -0.71 [-1.24, -0.19] | -0.50 | -1.00 | 0.016 |
| switches with rules on legitimate hosts (post-run) | 14.36 ± 36.28 [-6.59, 35.31] (n = 14) | 0.00 ± 0.00 [0.00, 0.00] (n = 14) | 14 | -14.36 [-35.31, +6.59] | +0.00 | -1.00 | 0.250 |

**Overhead**

| measure | K = 1: mean ± SD [95 % CI] (n) | K = 3: mean ± SD [95 % CI] (n) | pairs | paired difference K3 − K1 [95 % CI] | Hodges-Lehmann | rank-biserial r | Wilcoxon p |
|---|---|---|---|---|---|---|---|
| controller CPU (% of one core) | 13.81 ± 6.49 [10.07, 17.56] (n = 14) | 17.33 ± 20.28 [5.62, 29.04] (n = 14) | 14 | +3.51 [-4.90, +11.93] | -0.90 | -0.37 | 0.241 |
| controller memory RSS (MiB) | 371.48 ± 2.39 [370.10, 372.86] (n = 14) | 395.07 ± 14.52 [386.69, 403.45] (n = 14) | 14 | +23.59 [+15.76, +31.42] | +28.83 | +0.89 | 0.0035 |
| ovs-vswitchd CPU (%) | 82.5 ± 13.0 [75.0, 90.0] (n = 14) | 86.7 ± 14.1 [78.5, 94.8] (n = 14) | 14 | +4.2 [-0.8, +9.1] | +1.2 | +0.54 | 0.094 |
| packet-in rate (/s) | 13.8 ± 10.7 [7.7, 20.0] (n = 14) | 19.1 ± 30.7 [1.4, 36.9] (n = 14) | 14 | +5.3 [-10.5, +21.1] | -0.0 | -0.01 | 1.000 |
| incidents per run | 2.07 ± 1.49 [1.21, 2.93] (n = 14) | 1.93 ± 1.27 [1.20, 2.66] (n = 14) | 14 | -0.14 [-0.35, +0.07] | +0.00 | -1.00 | 0.500 |

First detector: K = 1 {'ml_anomaly': 12, 'policy_drift': 2}; K = 3 {'ml_anomaly': 12, 'policy_drift': 2}.

### Both sizes pooled (49 pairs; descriptive pooling of two designs)

**Detection, containment, restoration, false mitigation**

| outcome | K = 1 (control) [95 % CI] | K = 3 [95 % CI] | risk difference K3 − K1 [95 % CI] | discordant pairs only K1 / only K3 | exact McNemar p |
|---|---|---|---|---|---|
| attack detected (any detector) | 48/49 [0.89, 1.00] | 49/49 [0.93, 1.00] | +0.020 [-0.054, +0.107] | 0 / 1 | 1.000 |
| attack detected by the classifier (ml_anomaly) | 42/49 [0.73, 0.93] | 42/49 [0.73, 0.93] | +0.000 [-0.143, +0.143] | 0 / 0 | 1.000 |
| policy drift detected (not a classifier success) | 6/49 [0.06, 0.24] | 7/49 [0.07, 0.27] | +0.020 [-0.119, +0.160] | 0 / 1 | 1.000 |
| missed (no incident) | 1/49 [0.00, 0.11] | 0/49 [0.00, 0.07] | -0.020 [-0.107, +0.054] | 1 / 0 | 1.000 |
| detection stamped before t0 (excluded from latency) | 1/49 [0.00, 0.11] | 1/49 [0.00, 0.11] | +0.000 [-0.088, +0.088] | 1 / 1 | 1.000 |
| attack contained | 49/49 [0.93, 1.00] | 47/49 [0.86, 0.99] | -0.041 [-0.137, +0.038] | 2 / 0 | 0.500 |
| restored (existing ground truth) | 49/49 [0.93, 1.00] | 47/49 [0.86, 0.99] | -0.041 [-0.137, +0.038] | 2 / 0 | 0.500 |
| declared recovered but not restored | 0/49 [0.00, 0.07] | 0/49 [0.00, 0.07] | +0.000 [-0.073, +0.073] | 0 / 0 | 1.000 |
| escalated | 0/49 [0.00, 0.07] | 0/49 [0.00, 0.07] | +0.000 [-0.073, +0.073] | 0 / 0 | 1.000 |
| c1/c2 service during attack window | 49/49 [0.93, 1.00] | 49/49 [0.93, 1.00] | +0.000 [-0.073, +0.073] | 0 / 0 | 1.000 |
| legitimate host restricted | 9/49 [0.10, 0.31] | 0/49 [0.00, 0.07] | -0.184 [-0.314, -0.073] | 9 / 0 | 0.0039 |
| legitimate host blocked as a whole | 6/49 [0.06, 0.24] | 0/49 [0.00, 0.07] | -0.122 [-0.242, -0.025] | 6 / 0 | 0.031 |
| classifier mitigation of a legitimate host before t0 | 9/49 [0.10, 0.31] | 0/49 [0.00, 0.07] | -0.184 [-0.314, -0.073] | 9 / 0 | 0.0039 |
| classifier mitigation of a legitimate host at/after t0 | 1/49 [0.00, 0.11] | 0/49 [0.00, 0.07] | -0.020 [-0.107, +0.054] | 1 / 0 | 1.000 |
| rule on a legitimate host left after the run | 4/49 [0.03, 0.19] | 0/49 [0.00, 0.07] | -0.082 [-0.192, +0.006] | 4 / 0 | 0.125 |
| all legitimate hosts restored (post-run) | 45/49 [0.81, 0.97] | 49/49 [0.93, 1.00] | +0.082 [-0.006, +0.192] | 0 / 4 | 0.125 |

**Times**

| measure | K = 1: mean ± SD [95 % CI] (n) | K = 3: mean ± SD [95 % CI] (n) | pairs | paired difference K3 − K1 [95 % CI] | Hodges-Lehmann | rank-biserial r | Wilcoxon p |
|---|---|---|---|---|---|---|---|
| classifier detection latency (ms), ≥ 0 | 772 ± 494 [619, 926] (n = 42) | 4447 ± 2104 [3791, 5102] (n = 42) | 42 | +3674 [+2968, +4380] | +3488 | +1.00 | < 0.0001 |
| policy-drift detection latency (ms), ≥ 0 | 551 ± 338 [131, 970] (n = 5) | 332 ± 266 [53, 611] (n = 6) | 4 | -179 [-988, +630] | -179 | -0.40 | 0.625 |
| first detection, any detector (ms), ≥ 0 | 749 ± 482 [607, 890] (n = 47) | 3932 ± 2400 [3236, 4629] (n = 48) | 46 | +3339 [+2618, +4061] | +3223 | +0.99 | < 0.0001 |
| detection → mitigation confirmed (ms) | 21.0 ± 20.2 [15.1, 26.9] (n = 48) | 28.7 ± 35.1 [18.7, 38.8] (n = 49) | 48 | +7.9 [+0.3, +15.5] | +3.1 | +0.23 | 0.172 |
| recovery time (s) | 2.74 ± 1.75 [2.24, 3.25] (n = 48) | 5.51 ± 3.73 [4.41, 6.60] (n = 47) | 46 | +2.90 [+1.94, +3.86] | +2.77 | +0.80 | < 0.0001 |

**Legitimate traffic**

| measure | K = 1: mean ± SD [95 % CI] (n) | K = 3: mean ± SD [95 % CI] (n) | pairs | paired difference K3 − K1 [95 % CI] | Hodges-Lehmann | rank-biserial r | Wilcoxon p |
|---|---|---|---|---|---|---|---|
| ping loss c1 (%) | 5.44 ± 14.26 [1.35, 9.54] (n = 49) | 0.00 ± 0.00 [0.00, 0.00] (n = 49) | 49 | -5.44 [-9.54, -1.35] | +0.00 | -1.00 | 0.016 |
| iperf c2 (Mbit/s) | 95.03 ± 0.73 [94.82, 95.25] (n = 47) | 95.05 ± 0.77 [94.83, 95.27] (n = 49) | 47 | +0.01 [-0.10, +0.13] | +0.02 | +0.12 | 0.472 |
| ping RTT c1 (ms) | 5.48 ± 7.32 [3.38, 7.59] (n = 49) | 6.63 ± 9.00 [4.05, 9.22] (n = 49) | 49 | +1.15 [+0.29, +2.01] | +0.28 | +0.66 | < 0.0001 |
| legitimate hosts mitigated per run | 0.24 ± 0.60 [0.07, 0.42] (n = 49) | 0.00 ± 0.00 [0.00, 0.00] (n = 49) | 49 | -0.24 [-0.42, -0.07] | +0.00 | -1.00 | 0.0039 |
| switches with rules on legitimate hosts (post-run) | 4.27 ± 19.99 [-1.48, 10.01] (n = 49) | 0.00 ± 0.00 [0.00, 0.00] (n = 49) | 49 | -4.27 [-10.01, +1.48] | +0.00 | -1.00 | 0.125 |

**Overhead**

| measure | K = 1: mean ± SD [95 % CI] (n) | K = 3: mean ± SD [95 % CI] (n) | pairs | paired difference K3 − K1 [95 % CI] | Hodges-Lehmann | rank-biserial r | Wilcoxon p |
|---|---|---|---|---|---|---|---|
| controller CPU (% of one core) | 7.83 ± 5.88 [6.14, 9.52] (n = 49) | 13.66 ± 19.61 [8.03, 19.29] (n = 49) | 49 | +5.83 [+1.22, +10.43] | +0.10 | +0.12 | 0.471 |
| controller memory RSS (MiB) | 368.73 ± 2.26 [368.08, 369.38] (n = 49) | 384.27 ± 12.32 [380.74, 387.81] (n = 49) | 49 | +15.54 [+12.35, +18.74] | +16.53 | +0.87 | < 0.0001 |
| ovs-vswitchd CPU (%) | 68.6 ± 18.1 [63.4, 73.8] (n = 49) | 71.2 ± 15.7 [66.7, 75.7] (n = 49) | 49 | +2.6 [-0.6, +5.8] | +0.2 | +0.17 | 0.297 |
| packet-in rate (/s) | 10.8 ± 9.6 [8.0, 13.5] (n = 49) | 20.8 ± 34.7 [10.8, 30.7] (n = 49) | 49 | +10.0 [+1.7, +18.4] | +0.9 | +0.22 | 0.178 |
| incidents per run | 2.02 ± 1.42 [1.61, 2.43] (n = 49) | 1.94 ± 1.25 [1.58, 2.30] (n = 49) | 49 | -0.08 [-0.18, +0.02] | +0.00 | -0.67 | 0.219 |

First detector: K = 1 {'None': 1, 'ml_anomaly': 42, 'policy_drift': 6}; K = 3 {'ml_anomaly': 42, 'policy_drift': 7}.

## Per attack and size

| switches | attack | pairs | classifier detected K1 → K3 | drift detected K1 → K3 | missed K1 → K3 | contained K1 → K3 | classifier latency ms K1 → K3 (n) | paired Δ ms [95 % CI] | Wilcoxon p | recovery s K1 → K3 (n) | legit. restricted K1 → K3 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 8 | udp_flood | 5 | 5/5 → 5/5 | 0/5 → 0/5 | 0/5 → 0/5 | 5/5 → 5/5 | 1500 → 5373 (5/5) | +3872 [+496, +7248] | 0.062 | 2.90 → 6.65 (5/5) | 0/5 → 0/5 |
| 8 | icmp_flood | 5 | 5/5 → 5/5 | 0/5 → 0/5 | 0/5 → 0/5 | 5/5 → 5/5 | 902 → 3803 (5/5) | +2902 [+1982, +3822] | 0.062 | 1.68 → 4.35 (5/5) | 0/5 → 0/5 |
| 8 | syn_flood | 5 | 5/5 → 5/5 | 0/5 → 0/5 | 0/5 → 0/5 | 5/5 → 5/5 | 673 → 2585 (5/5) | +1913 [+1108, +2717] | 0.062 | 1.82 → 3.14 (5/5) | 1/5 → 0/5 |
| 8 | port_scan | 5 | 5/5 → 5/5 | 0/5 → 0/5 | 0/5 → 0/5 | 5/5 → 5/5 | 540 → 5042 (5/5) | +4502 [+4061, +4943] | 0.062 | 2.86 → 10.53 (5/5) | 0/5 → 0/5 |
| 8 | unauthorized_access | 5 | 5/5 → 5/5 | 0/5 → 0/5 | 0/5 → 0/5 | 5/5 → 5/5 | 798 → 2726 (5/5) | +1928 [+260, +3596] | 0.062 | 1.34 → 3.27 (5/5) | 0/5 → 0/5 |
| 8 | intent_policy_violation | 5 | 0/5 → 0/5 | 4/5 → 5/5 | 1/5 → 0/5 | 5/5 → 5/5 | — → — (0/0) | — | — | 1.05 → 0.83 (4/5) | 1/5 → 0/5 |
| 8 | repetition | 5 | 5/5 → 5/5 | 0/5 → 0/5 | 0/5 → 0/5 | 5/5 → 3/5 | 288 → 7827 (5/5) | +7539 [+5339, +9740] | 0.062 | 3.66 → 11.26 (5/3) | 0/5 → 0/5 |
| 100 | udp_flood | 2 | 2/2 → 2/2 | 0/2 → 0/2 | 0/2 → 0/2 | 2/2 → 2/2 | 1167 → 3309 (2/2) | +2142 [-3167, +7451] | 0.500 | 3.51 → 6.01 (2/2) | 0/2 → 0/2 |
| 100 | icmp_flood | 2 | 2/2 → 2/2 | 0/2 → 0/2 | 0/2 → 0/2 | 2/2 → 2/2 | 490 → 2616 (2/2) | +2126 [+188, +4064] | 0.500 | 1.09 → 3.25 (2/2) | 0/2 → 0/2 |
| 100 | syn_flood | 2 | 2/2 → 2/2 | 0/2 → 0/2 | 0/2 → 0/2 | 2/2 → 2/2 | 657 → 2652 (2/2) | +1995 [+1725, +2264] | 0.500 | 2.75 → 3.28 (2/2) | 1/2 → 0/2 |
| 100 | port_scan | 2 | 2/2 → 2/2 | 0/2 → 0/2 | 0/2 → 0/2 | 2/2 → 2/2 | 801 → 5774 (2/2) | +4974 [+1458, +8489] | 0.500 | 5.65 → 11.65 (2/2) | 2/2 → 0/2 |
| 100 | unauthorized_access | 2 | 2/2 → 2/2 | 0/2 → 0/2 | 0/2 → 0/2 | 2/2 → 2/2 | 705 → 3008 (2/2) | +2303 [+653, +3953] | 0.500 | 3.88 → 3.64 (2/2) | 1/2 → 0/2 |
| 100 | intent_policy_violation | 2 | 0/2 → 0/2 | 2/2 → 2/2 | 0/2 → 0/2 | 2/2 → 2/2 | — → — (0/0) | — | — | 5.31 → 1.27 (2/2) | 2/2 → 0/2 |
| 100 | repetition | 2 | 2/2 → 2/2 | 0/2 → 0/2 | 0/2 → 0/2 | 2/2 → 2/2 | 650 → 7631 (2/2) | +6980 [+6538, +7423] | 0.500 | 5.95 → 11.52 (2/2) | 1/2 → 0/2 |

## Execution order (counterbalanced ABBA)

| switches | measure | paired Δ K3 − K1 when K1 ran first: mean (n) | when K3 ran first: mean (n) | Mann-Whitney p | K1 runs first / second position: mean | K3 runs first / second: mean |
|---|---|---|---|---|---|---|
| 8 | classifier_ms | +3903 (16) | +3631 (14) | 0.575 | 781 / 786 | 4417 / 4684 |
| 8 | detect_ms | +3404 (18) | +3404 (15) | 0.814 | 774 / 738 | 3697 / 4178 |
| 8 | recovery_s | +3.72 (18) | +2.96 (14) | 0.482 | 2.35 / 2.08 | 4.57 / 6.06 |
| 8 | ctl_cpu | +8.26 (18) | +5.16 (17) | 0.530 | 5.22 / 5.67 | 10.83 / 13.48 |
| 8 | ctl_mem_mb | +7.36 (18) | +17.58 (17) | < 0.0001 | 368.01 / 367.22 | 384.80 / 375.38 |
| 8 | ovs_cpu | -1.3 (18) | +5.5 (17) | 0.151 | 66.8 / 59.1 | 64.5 / 65.5 |
| 8 | throughput_mbps | -0.02 (18) | +0.07 (15) | 0.080 | 95.50 / 95.44 | 95.47 / 95.48 |
| 100 | classifier_ms | +3534 (6) | +3306 (6) | 0.699 | 733 / 757 | 4063 / 4268 |
| 100 | detect_ms | +3534 (6) | +2867 (7) | 0.445 | 739 / 718 | 3585 / 4268 |
| 100 | recovery_s | +1.96 (7) | +1.60 (7) | 1.000 | 3.95 / 4.10 | 5.70 / 5.91 |
| 100 | ctl_cpu | +3.59 (7) | +3.44 (7) | 1.000 | 14.04 / 13.59 | 17.03 / 17.63 |
| 100 | ctl_mem_mb | +16.66 (7) | +30.52 (7) | 0.306 | 371.95 / 371.01 | 401.53 / 388.61 |
| 100 | ovs_cpu | +4.6 (7) | +3.7 (7) | 0.805 | 82.2 / 82.8 | 86.5 / 86.8 |
| 100 | throughput_mbps | -0.31 (7) | +0.30 (7) | 0.165 | 94.24 / 93.74 | 94.04 / 93.92 |

| switches | outcome | pairs K1 first: K1, K3 (n) | pairs K3 first: K1, K3 (n) |
|---|---|---|---|
| 8 | detected_classifier | 16, 16 (18) | 14, 14 (17) |
| 8 | missed | 0, 0 (18) | 1, 0 (17) |
| 8 | restored | 18, 18 (18) | 17, 15 (17) |
| 8 | legit_restricted | 1, 0 (18) | 1, 0 (17) |
| 8 | all_legit | 18, 18 (18) | 16, 17 (17) |
| 100 | detected_classifier | 6, 6 (7) | 6, 6 (7) |
| 100 | missed | 0, 0 (7) | 0, 0 (7) |
| 100 | restored | 7, 7 (7) | 7, 7 (7) |
| 100 | legit_restricted | 4, 0 (7) | 3, 0 (7) |
| 100 | all_legit | 5, 7 (7) | 6, 7 (7) |

## Comparison with the replay and with the 200-run hybrid campaign (descriptive; different designs, not pooled or tested)

| attack | replay, classifier alone, attacker caught per run, out-of-fold K1 → K3 (deployed in-sample) | live classifier-only: classifier detected K1 → K3 (8 + 100 switches) | live classifier-only: contained K1 → K3 |
|---|---|---|---|
| udp_flood | 15/18 → 12/18 (18/18 → 17/18) | 7/7 → 7/7 | 7/7 → 7/7 |
| icmp_flood | 18/18 → 18/18 (18/18 → 18/18) | 7/7 → 7/7 | 7/7 → 7/7 |
| syn_flood | 18/18 → 18/18 (18/18 → 18/18) | 7/7 → 7/7 | 7/7 → 7/7 |
| port_scan | 18/18 → 5/18 (18/18 → 5/18) | 7/7 → 7/7 | 7/7 → 7/7 |
| unauthorized_access | 18/18 → 18/18 (18/18 → 18/18) | 7/7 → 7/7 | 7/7 → 7/7 |
| intent_policy_violation | 17/17 → 17/17 (17/17 → 17/17) | 0/7 → 0/7 | 7/7 → 7/7 |
| repetition | 18/18 → 15/18 (18/18 → 15/18) | 7/7 → 7/7 | 7/7 → 5/7 |

Replay, runs with a legitimate flow triggered: out-of-fold 40/144 → 1/144; deployed 30/144 → 0/144.

| switches | measure | hybrid `full` (confirm, Part 2) K1 → K3 | classifier-only (`ml_only_verified`) K1 → K3 |
|---|---|---|---|
| 8 | legitimate host restricted | 1/34 → 0/34 | 2/35 → 0/35 |
| 8 | all legitimate hosts restored | 33/34 → 34/34 | 34/35 → 35/35 |
| 8 | restored | 34/34 → 34/34 | 35/35 → 33/35 |
| 8 | contained | 34/34 → 34/34 | 35/35 → 33/35 |
| 8 | first detection ms (≥ 0) | 747 (n 32) → 915 (n 34) | 758 (n 33) → 3944 (n 35) |
| 8 | recovery s | 1.61 (n 33) → 1.72 (n 34) | 2.22 (n 34) → 5.38 (n 33) |
| 8 | controller CPU % | 4.86 (n 34) → 4.81 (n 34) | 5.44 (n 35) → 12.19 (n 35) |
| 8 | controller memory MiB | 366.8 (n 34) → 366.3 (n 34) | 367.6 (n 35) → 380.0 (n 35) |
| 100 | legitimate host restricted | 8/22 → 0/22 | 7/14 → 0/14 |
| 100 | all legitimate hosts restored | 21/22 → 22/22 | 11/14 → 14/14 |
| 100 | restored | 22/22 → 22/22 | 14/14 → 14/14 |
| 100 | contained | 22/22 → 22/22 | 14/14 → 14/14 |
| 100 | first detection ms (≥ 0) | 553 (n 22) → 876 (n 22) | 728 (n 14) → 3900 (n 13) |
| 100 | recovery s | 3.31 (n 22) → 1.72 (n 22) | 4.02 (n 14) → 5.80 (n 14) |
| 100 | controller CPU % | 10.95 (n 22) → 9.09 (n 22) | 13.81 (n 14) → 17.33 (n 14) |
| 100 | controller memory MiB | 369.9 (n 22) → 368.7 (n 22) | 371.5 (n 14) → 395.1 (n 14) |

Earlier `partial` campaign, mode `ml_only` (verification off), K = 1, 8 switches: 35 runs; attack detected (any) 35/35, by the classifier 30/35, legitimate host restricted 0/35. Different mode; context only.
