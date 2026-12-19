# Corrections and definitions for the Part 2, Part 3 and supplementary reports

Status: written 2026-12-17 after the author approved the results for revision planning. The reports named here are
write-protected evidence (`sha256_part2_results.txt`, `sha256_protected_part3.txt`, `sha256_mlonly_results.txt`) and
are **not edited**. This file corrects their wording and is the reference for the manuscript. No experiment was run, and
no number in the earlier files changes. The new numbers below come from three new scripts that read the existing records:

| new file | reads | content |
|---|---|---|
| `part23_repro/paired_risk_differences.py` → `.json`, `_table.md` | `confirm_analysis.json`, `mlonly_analysis.json`, `campaign_peers.jsonl` | paired 95 % CIs for every binary risk difference, next to the earlier unpaired ones; coverage simulation |
| `part23_repro/order_binary_tests.py` → `.json`, `_table.md` | `mlonly_analysis.json` | exact test of execution order for the binary outcomes of the supplementary campaigns |

Run with `.venv/bin/python -I` (scipy 1.15.3, numpy 2.0.2).

---

## C1. Runs counted as "missed" or "not detected": they had a classifier incident against a legitimate host

**Earlier wording, now wrong:**
- `SUPPLEMENTARY_MLONLY_RESULTS.md`, finding 2 (line 36): "had no incident at all".
- Limitation 5 (line 112): "no incident".
- Table row label "missed (no incident)" (lines 147, 202, 257).

**Earlier wording, incomplete:** `PART2_RESULTS.md` §5 describes the analogous K = 1 run correctly, but §2 and the tables
count it as "not detected" without that qualification.

**Correct description.** Exactly two non-peers runs have no attacker incident and no policy-drift incident. Both are
the intent policy violation at 8 switches with K = 1. In the peers campaign, the wrong-block runs have no attack
traffic by design and are not part of this.

| field (raw record) | confirm, rep 7, K = 1 (`campaign_confirm.jsonl`) | classifier-only, rep 2, K = 1 (`campaign_mlonly_8sw.jsonl`) |
|---|---|---|
| mode | `full` | `ml_only_verified` |
| incidents on the attacker or `*` (`n_incidents`) | 0 | 0 |
| other incidents (`false_incidents`) | 1 | 1 |
| that incident | `ml_anomaly`, src 10.0.1.12 (**c2, legitimate**) → 10.0.9.100 tcp/5201 (c2's iperf flow) | same |
| raised before t0 | 54.6 ms | 48.2 ms |
| classifier probability | 0.520 | 0.553 |
| actions | `rate_limit` → `restore_policy` → `drop_flow`, status RECOVERED | same |
| `foreign` at the end | 0 (the `restore_policy` of the c2 incident repaired the rogue policy rules) | 0 |
| `gt2_legit_rule_switches` | {10.0.1.12: 8}: c2's `drop_flow` rule still on all 8 switches | same |
| `gt2_reach` (TCP/80) | c1, c2, g1 all reachable | same |
| `gt2_all_legit_ok` / `gt2_target_client_ok` | False / True | False / True |
| `gt_recovered`, `declared` | False, `none` | False, `none` |
| `throughput_mbps` | None | None |
| `detect_ms`, `recovery_ms` | None, None | None, None |

**Correct statement for reports and manuscript:**

> In one K = 1 run of each campaign (8 switches, intent policy violation) no incident was raised against the attacker or for the policy drift. The only incident was a classifier verdict against the legitimate host c2 (its iperf flow, about 50 ms before the attack started). The `restore_policy` step of that incident removed the rogue policy rules as a side effect. Its `drop_flow` rule on c2 stayed on all 8 switches until the end of the run.

**How these runs are counted (unchanged):**
- **Policy violation detected:** no.
- **Restored:** yes, by the existing correction in `compare_fixes.py` (policy runs without attacker incident, no foreign rule left, service and containment intact). The run's own ground truth `gt_recovered` is False.
- **Legitimate host restricted:** yes.
- **All legitimate hosts restored:** no.
- **Detection time, recovery time:** none.
- **Iperf throughput:** missing. This is consistent with c2's tcp/5201 flow being dropped, but the testbed does not record why the iperf result could not be read.

**Label to use** instead of "missed (no incident)": "policy violation not detected (no attacker or drift incident)".

---

## C2. Risk-difference intervals: the earlier intervals are unpaired; paired intervals added

**Earlier wording:** "risk difference K3 − K1 with Newcombe hybrid-score 95 % CI".

- **Where:** `PART2_RESULTS.md` (line 151 and the tables), `SUPPLEMENTARY_MLONLY_RESULTS.md` (tables in §§5–7) and `confirm_analysis.json` / `mlonly_analysis.json` (`risk_diff_ci95`).
- **What it is:** Newcombe's square-and-add interval for two **independent** proportions (Newcombe 1998, *Stat Med* 17:873, method 10). The arms are paired: same seed, size, attack and repetition. The exact McNemar tests in the same tables are paired and correct.

**Now:** `paired_risk_differences.py` gives the paired interval of Newcombe (1998, *Stat Med* 17:2635, method 10 for paired data). It follows the description in Fagerland, Lydersen and Laake (2014, *Stat Med* 33:2850).
- Each arm uses its Wilson limits.
- The correlation term is φ = (ad − bc)/√((a+b)(c+d)(a+c)(b+d)), set to 0 when a margin is zero.
- No continuity correction.

**Checks:**
- The recomputed unpaired intervals equal the stored `risk_diff_ci95` (checked for the pooled confirm outcome).
- When one arm has no events (e.g. K = 3 restricted 0/100), φ = 0, and the paired and unpaired intervals are identical.
- **Coverage simulation** (4,000 tables per setting, nominal 0.95): 0.926–0.985. The minimum, 0.926, occurred at n = 22, p = 0.4 in both arms and latent correlation 0.5. The paired interval can therefore be slightly liberal in small samples with strongly correlated arms.

**Main paired intervals for the manuscript** (all from `paired_risk_differences.json`):

| comparison | control → treated | difference | paired 95 % CI | unpaired 95 % CI (earlier) | exact McNemar p |
|---|---|---|---|---|---|
| hybrid, all sizes, legitimate host restricted | 32/100 → 0/100 | −0.320 | [−0.417, −0.229] | same | 4.7 × 10⁻¹⁰ |
| hybrid, all sizes, all legitimate hosts restored | 82/100 → 100/100 | +0.180 | [+0.107, +0.267] | same | 7.6 × 10⁻⁶ |
| hybrid, 100 switches, legitimate host restricted | 8/22 → 0/22 | −0.364 | [−0.570, −0.141] | same | 0.0078 |
| classifier-only, all sizes, legitimate host restricted | 9/49 → 0/49 | −0.184 | [−0.314, −0.073] | same | 0.0039 |
| classifier-only, 100 switches, legitimate host restricted | 7/14 → 0/14 | −0.500 | [−0.732, −0.183] | same | 0.016 |
| classifier-only, all sizes, attacker detected by the classifier | 42/49 → 42/49 | 0.000 | [−0.052, +0.052] | [−0.143, +0.143] | 1 |
| classifier-only, all sizes, contained | 49/49 → 47/49 | −0.041 | [−0.137, +0.038] | same | 0.50 |
| classifier-only, all sizes, all legitimate hosts restored | 45/49 → 49/49 | +0.082 | [−0.006, +0.192] | same | 0.125 |
| peers, wrong block, 2 controllers, restored | 0/10 → 10/10 | +1.000 | [+0.608, +1.000] | same | 0.0020 |
| peers, wrong block, 4 controllers, restored | 0/10 → 10/10 | +1.000 | [+0.608, +1.000] | same | 0.0020 |
| peers, wrong block, 2 controllers, all legitimate hosts restored | 0/10 → 8/10 | +0.800 | [+0.384, +0.943] | same | 0.0078 |
| peers, wrong block, 4 controllers, all legitimate hosts restored | 0/10 → 9/10 | +0.900 | [+0.488, +0.982] | same | 0.0039 |

**Rule for the manuscript:** risk differences of paired arms are given with the paired interval and labelled "paired 95 % CI". Where the earlier reports are quoted, their intervals are called unpaired.

---

## C3. Execution order: "no order effect" is replaced by "no statistically significant difference detected"

**Earlier wording, now wrong** (`SUPPLEMENTARY_MLONLY_RESULTS.md` §4):
- "**No order effect on the K comparison.**"
- "Binary outcomes are the same in both order groups."

**Correct wording:**
- **Continuous measures.** The paired difference K3 − K1 was compared between pairs in which K = 1 ran first and pairs in which K = 3 ran first (Mann-Whitney). No statistically significant difference was detected:
  - classifier latency, detection latency, recovery time, controller CPU, OVS CPU and throughput at 8 and 100 switches: p 0.080–1.00;
  - controller memory at 100 switches: p 0.31.
  - **Exception:** controller memory at 8 switches (p < 0.0001). It is not interpreted as a per-run cost.
- **Binary outcomes** (`order_binary_tests.py`, Fisher's exact test on discordant pairs by order group). No statistically significant difference was detected (all p ≥ 0.229), but the outcomes are **not** identical in the two order groups. At 8 switches all three changes in containment and detection fall in pairs where K = 3 ran first:
  - the two open K = 3 runs (repetition, reps 4 and 5; contained and restored 17 → 15 of 17 vs 18 → 18 of 18; p 0.229);
  - the K = 1 run without policy detection (rep 2; p 0.486).
- **Power.** There are 17–18 pairs per order group at 8 switches and 7 at 100 switches, so these tests have little power. Absence of significance does not show absence of an order effect.

**Wording for the manuscript:** "With the order of K = 1 and K = 3 counterbalanced across repetition blocks, we detected no statistically significant difference in the K effect between the two orders (Mann-Whitney and Fisher, all p ≥ 0.08, except controller memory). The groups are small, so an order effect cannot be excluded."

**Unchanged.** The confirm campaign (Part 2) ran K = 1 first in all 100 pairs, so its K effects on time-dependent measures cannot be separated from order.

---

## C4. Definition of "all legitimate hosts restored" and the related outcomes

These are the definitions that the improved and supplementary protocols measured (`revision/testbed.py`, `revision/fixes_ext.py`). The manuscript and letter must use these definitions and not broader words such as "all services".

**Restored** (`gt_recovered`, existing ground truth, `testbed.py:236–260`). Measured once, about 1 s after the controller's verdict window. Three conditions must all hold:
1. **contained:** the attacker's packet rate at the server is ≤ the tolerated limit (0 for block-type actions; `RATE_LIMIT_PPS × LIMIT_SLACK` for a rate limit);
2. **service:** TCP/80 requests from **c1 and c2** to the server (10.0.9.100) both succeed, each with one immediate retry;
3. **intended rules:** the intended mitigation rules are present on the targeted switches, read with `ovs-ofctl` (`Pr = 0`).

Intent policy runs without an attacker incident are counted as restored by the existing `compare_fixes.py` correction (C1).

**All legitimate hosts restored** (`gt2_all_legit_ok`, `testbed.py:286–321`). Measured after every other measurement of the run. Both conditions must hold:
- **(a) reachability:** one TCP/80 request with one immediate retry succeeds from each of **c1, c2 and g1** to the server. A probe error counts as not reachable.
- **(b) no residual rule:** no rule with the mitigation cookie (`0x1a50f000/0xfffff000`) on any switch names a non-attacker host as its source. The source is `nw_src`, or for host isolation, the host behind `in_port`.

**Target client restored** (`gt2_target_client_ok`): c1 reachable as in (a), and no mitigation rule names c1.

**A rule still names a legitimate host** (`legit_rule_left`): condition (b) fails.

**What these outcomes do not cover:**
- **Background hosts** (one-way UDP/5001) are covered by (b) only, not by a probe.
- **Other services** (TCP 443, 8080, iperf on 5201, ICMP) are not probed by (a). Ping loss and iperf throughput are measured separately during the run and reported as traffic measures, not as restoration.
- **Service quality** (throughput, latency) after the run is not part of the definition.
- **Rules without the mitigation cookie** (e.g. foreign rules) are not part of (b). They are covered by the controller's `foreign` count and `Pr`.
- **Timing:** the outcomes are measured once, at the end of the run, so a restriction that started and ended within the run is not counted. That is what "legitimate host restricted" (`legit_restricted`: any classifier mitigation of a non-attacker source) and "blocked" capture.

**Original protocol.** The original campaigns (Testbed B) had no `IASH_GT2` instrumentation. Their "service preserved" is condition 2 only (c1 and c2, TCP/80). It must not be described as "all legitimate hosts".

**Wording for the manuscript:** "A run counts as having restored all legitimate hosts if, after the run, TCP requests from the three legitimate clients to the server succeeded and no mitigation rule on any switch named a legitimate host. Other services and background hosts were not probed."

---

## C5. Three protocols, kept apart

| protocol | campaigns (files) | machine | controller settings | reported in |
|---|---|---|---|---|
| **Original** (submitted revision) | `campaign_*.jsonl` before Part 2 (ablation 350, faults 140, scale 189 + 22, load 64, …) | Testbed B: Ubuntu 24.04 VM, 2 vCPU, 8 GB, OVS 3.3.9 | K = 1, independent withdrawal, no GT2 instrumentation | Tables 17, 18, 20, 23–25 (unchanged) |
| **Improved** (Parts 2 and 3) | `campaign_confirm.jsonl` (200), `campaign_peers.jsonl` (80) | this machine ("Testbed C": bare metal, Intel i5-11400H, 6 cores / 12 threads, 32 GB, Ubuntu 26.04.1, kernel 7.0, OVS 3.7.1 userspace datapath, Mininet 2.3.0, Ryu 4.34, Python 3.10.22 for controllers) | K = 1 vs K = 3; share 0 vs 1; GT2 instrumentation | new table(s) in §6.11.2 and §6.11.3 |
| **Supplementary** | `campaign_mlonly_8sw.jsonl` (70), `campaign_mlonly_100sw.jsonl` (28) | Testbed C | `ml_only_verified`: rule detectors off, drift check, verification, rollback and escalation on; K = 1 vs K = 3 counterbalanced; GT2 instrumentation | new paragraph or table in §6.11.2 |

**Rules for the text:**
- Times and CPU from different testbeds are not compared.
- Counts from Testbed B and Testbed C are shown side by side only with the testbed named.
- The classifier-only mode `ml_only_verified` is not the `ml_only` ablation configuration of Table 17, which skips verification.

---

## C6. Items carried into the manuscript unchanged in substance

These are listed so that no qualification is lost when the text is shortened:
- **Corrected detection latency.** Only `detect_ms ≥ 0` is included, and the excluded runs are named:
  - confirm: 50 sw port scan rep 2 K1 (−1039.7 ms), 8 sw intent rep 6 K1 (−21.4 ms);
  - classifier-only: 8 sw intent rep 4 K1 (−21.5 ms), 100 sw intent rep 1 K3 (−39.7 ms).
- **Effective n with every mean.** For example, confirm detection latency is 713.0 ms with n 97 for K = 1 and 900.3 ms with n 100 for K = 3.
- **Containment failures.** Two K = 3 classifier-only repetition runs at 8 switches were still open at the end (detected at 9.7 s and 6.5 s). These are not "missed" detections and not false closures.
- **Missing measurements:**
  - iperf: 8 sw repetition rep 2 K1 (classifier-only) and 8 sw repetition rep 7 K1 (confirm), plus the two C1 runs;
  - recovery time: the two open runs and the two C1 runs.
- **Injected wrong-block recognition time** in the peers campaign (≈0.5 ms) is not attack detection latency.
- **Cost of K = 3 (classifier-only):**
  - classifier latency +3674 ms [+2968, +4380];
  - longer recovery at 8 switches;
  - higher controller CPU in port scans.
- **Order limitation** of the confirm campaign (K = 1 first in all pairs).
