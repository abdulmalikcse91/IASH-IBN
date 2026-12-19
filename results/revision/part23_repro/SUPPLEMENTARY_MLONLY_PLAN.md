# Supplementary classifier-only campaigns: design, fixed before any run (approved 2026-12-16)

**Purpose.** The 200-run confirm campaign could not show what K = 3 does to the classifier itself, because the rule
detectors always acted first (`ML_CONFIRM_AUDIT.md`). These runs switch the traffic-rule detectors off. The classifier
is then the only traffic detector, and K = 1 is compared with K = 3 on matched traffic.

## Design

| item | mlonly8 | mlonly100 |
|---|---|---|
| switches / controllers | 8 / 1 | 100 / 1 |
| attacks | all 7 (icmp, syn, udp flood, port scan, unauthorized access, intent policy violation, repetition) | same |
| repetitions | 1–5 | 1–2 |
| arms | K = 1 (control) and K = 3, every (attack, rep) in both | same |
| runs | 70 (35 pairs) | 28 (14 pairs) |
| order (counterbalanced, ABBA) | rep 1 K1→K3, rep 2 K3→K1, rep 3 K1→K3, rep 4 K3→K1, rep 5 split by attack: icmp, syn, udp, port scan K1→K3; unauthorized access, intent violation, repetition K3→K1. K1 first in 18 pairs, K3 first in 17; mean run position 34.4 vs 34.6 | rep 1 K1→K3, rep 2 K3→K1. 7 / 7 pairs; mean position 13.5 vs 13.5 |
| output | `results/revision/campaign_mlonly_8sw.jsonl` (new) | `results/revision/campaign_mlonly_100sw.jsonl` (new) |

**Settings common to both stages.**
- Mode `ml_only_verified`, rollback sharing 0, the deployed model `live_xgboost.joblib`.
- Traffic seed rep · 1000 + len(attack), identical in both arms. Rates, tmin and tmax are the testbed defaults, as in every earlier stage.
- Same instrumentation (`IASH_GT2=1`, per-run controller logs).
- The launcher checks all protection manifests before and after a stage.

**Mode `ml_only_verified`.** This is the `full` mode with only the traffic-rule detectors switched off: flood thresholds,
port scan and unauthorized access.
- The classifier, the K rule, the policy-drift check, verification, rollback and escalation run as in `full`.
- The earlier `ml_only` mode, which also skips verification, is unchanged and not used.
- Verified offline by `test_ml_only_verified.py` (49/49):
  - every mode comparison in the controller and testbed was evaluated for every mode;
  - the rule detectors are silent and the classifier, drift check and verification are active;
  - all existing modes are unchanged.
- `test_ml_confirm.py` still passes 22/22 on the changed controller.
- All nine existing stages of `campaign.py` enumerate exactly the same runs as before.

**Live check after each stage.** `validate_mlonly.py` checks every run line:
- mode `ml_only_verified`;
- the expected size;
- K ∈ {1, 3};
- no incident of a traffic-rule type (proof that those detectors were off);
- every (attack, rep) present with both K.

The existing `validate_stage.py` also runs.

**Execution order (corrected before any run, 2026-12-16).** The first prepared order (commit 177cbc2) ran K = 1 before
K = 3 in every block, so all 49 pairs had K = 1 first. It was changed to the counterbalanced order above; only the order
of these two stages changed. The completed confirm campaign used the prescribed order, with K = 1 first in all 100 pairs
(mean run position 91.9 vs 107.1). That remains a limitation of Part 2 and will be stated: a time or drift effect is not
separated from K there. The supplementary runs control it, and the analysis will also report each outcome by
which arm ran first.

## Outcomes and analysis, fixed now

Paired by (attack, rep) within each size, with the same methods as PART2_RESULTS.md:
- Wilson intervals, Newcombe risk difference and exact McNemar for binary outcomes;
- mean ± SD with t-based 95 % CI and n, paired difference, Hodges-Lehmann, rank-biserial r and Wilcoxon for continuous ones.

Reported per size and per attack, with all runs, error lines and missing values shown.

1. **Detection success.**
   - Attacker detected by the classifier: first attacker incident of type `ml_anomaly`.
   - Detection by the policy-drift check is reported separately, for intent_policy_violation, and is never counted as a classifier success.
2. **Missed attacks.** No incident against the attacker during the run.
3. **False mitigation:**
   - legitimate host restricted or blocked (as `compare_fixes.py`);
   - classifier mitigation of a legitimate host before t0 and at or after t0 (as `fixes_ext.py`);
   - rules on legitimate hosts after the run.
4. **Detection latency.** Only values ≥ 0. Negative values (detection stamped before t0) are excluded from means, counted and listed run by run.
5. **Recovery.**
   - `restored` (existing ground truth), all legitimate hosts restored (post-run), declared state (recovered, escalated, open, none) and false closures.
   - Recovery time with n; runs that never recovered are failures, not missing data.
6. **Legitimate traffic.** c1 ping loss and RTT, c2 iperf throughput.
7. **Controller overhead.** Controller CPU and memory, ovs-vswitchd CPU, packet-in rate.

Descriptive context only, not pooled and not tested against these runs: the earlier `partial` campaign's `ml_only` K = 1
runs at 8 switches, whose mode skips verification.

## Reporting rules (from the approval)
- Detection latency in the manuscript uses corrected values (≥ 0 only). The original calculations, the excluded records and the explanation stay in the reproducibility evidence (`fixes.json`, `fixes_latency_corrected.*`).
- The recognition time of an injected wrong block (Part 3) is not attack detection latency and is not reported as such.
- Negative findings and trade-offs are reported in full.
