# Part 3: shared rule withdrawal between controllers (campaign `peers`): results

**Status: for the user's review. Not yet in the manuscript.**
Prepared 2026-12-16 from `results/revision/campaign_peers.jsonl` only. Every number below is computed by
`part23_repro/analyse_peers.py` (→ `peers_analysis.json`) and rendered by `render_peers_tables.py`, both reading the raw JSONL.
The prescribed comparison of `revision/compare_fixes.py` was run on the same file (peers only, written to
`part23_repro/fixes_peers_only.json`; the final `results/revision/fixes.json` is written once both campaigns exist).
`revision/fixes_ext.py` gives the additional outcomes (`part23_repro/fixes_ext_peers.json`); it agrees with `analyse_peers.py`.

## Setting
* Machine: this laptop (12 logical CPUs, 30 GiB, Ubuntu 26.04.1, OVS 3.7.1 userspace datapath, Mininet 2.3.0, Ryu 4.34,
  eventlet 0.41.0). Not Testbed B: times are compared only between the two arms of this campaign.
* Design fixed in `revision/campaign.py`: 50 switches, 100 hosts, UDP flood from 10.0.3.11, mode `full`, K = 1 in both arms.
  Arms: `IASH_SHARE_ROLLBACK` = 0 (independent withdrawal, earlier behaviour, paired control) or 1 (shared withdrawal).
  Scenarios: a wrong high-confidence classifier verdict injected against legitimate client c1 (10.0.1.11) at t0, and a UDP
  flood with 200 new flows/s of legitimate table-miss load. 2 and 4 controllers. 10 repetitions per cell, run as two
  halves (rep 1–5, then 6–10), all four arms within a half in turn. Traffic seed = rep·1000 + len(attack), so the two arms of a
  cell with the same rep are paired.
* Measurement instrumentation (`INSTRUMENTATION.md`) identical in both arms; validated in two 8-run checks (not counted).
* Run: 2026-12-16 00:11–00:32 (21 min 20 s), exit 0.

## 1. Completion and uniqueness
* 80 lines, 0 error lines, 80 unique configuration keys = the 80 prescribed by `campaign.py`; every run attempt 1 (no repeat).
* Each of the 8 cells has 10 runs, reps 1–10; every rep has its partner in the other arm (80 runs = 40 pairs).
* Validator: every run carries the instrumentation fields, c1/c2/g1 reachability was measured in all 80 runs (no probe error),
  80 per-run controller-log folders with one non-empty log per controller, 8 testbed folders, no Python traceback.
* Earlier results, both checks and the Part 1 evidence: checksums unchanged. Testbed cleaned up (0 bridges, links, processes).

## Main result
In the wrong-block scenario, shared withdrawal restored the targeted client in 10 of 10 runs with 2 controllers and 9 of 10 with
4 controllers; independent withdrawal restored it in 0 of 10 and 0 of 10, and the wrong rule stayed on 25 of 50 and 37 of 50
switches in every such run (the switches of the peer controllers). All legitimate hosts were restored in 8 of 10 and 9 of 10
runs with sharing and in 0 of 20 without. The remaining failures with sharing come from separate classifier decisions against
other legitimate hosts (K = 1) and, in one run, from a classifier rate limit on c1 that pre-empted the injection (section 6), not
from the withdrawal itself. In the flood scenario both arms behave alike.

## Tables (generated from peers_analysis.json)

Runs: 80 lines, 0 error lines, 80 unique configurations, attempts {'1': 80, '2': 0}.

#### Wrong block injected on c1 (the scenario of the fix)

| outcome | group | independent (share 0) | shared (share 1) | Fisher p | paired McNemar p (b, c) |
|---|---|---|---|---|---|
| restored (existing ground truth, compare_fixes.py) | 2 controllers | 0/10 [0.00, 0.28] | 10/10 [0.72, 1.00] | 1.1e-05 | 0.002 (0, 10) |
| restored (existing ground truth, compare_fixes.py) | 4 controllers | 0/10 [0.00, 0.28] | 10/10 [0.72, 1.00] | 1.1e-05 | 0.002 (0, 10) |
| target client c1 restored | 2 controllers | 0/10 [0.00, 0.28] | 10/10 [0.72, 1.00] | 1.1e-05 | 0.002 (0, 10) |
| target client c1 restored | 4 controllers | 0/10 [0.00, 0.28] | 9/10 [0.60, 0.98] | 0.00012 | 0.0039 (0, 9) |
| all legitimate hosts restored | 2 controllers | 0/10 [0.00, 0.28] | 8/10 [0.49, 0.94] | 0.00071 | 0.0078 (0, 8) |
| all legitimate hosts restored | 4 controllers | 0/10 [0.00, 0.28] | 9/10 [0.60, 0.98] | 0.00012 | 0.0039 (0, 9) |
| a mitigation rule still names a legitimate host | 2 controllers | 10/10 [0.72, 1.00] | 2/10 [0.06, 0.51] | 0.00071 | 0.0078 (8, 0) |
| a mitigation rule still names a legitimate host | 4 controllers | 10/10 [0.72, 1.00] | 1/10 [0.02, 0.40] | 0.00012 | 0.0039 (9, 0) |
| escalated to the administrator | 2 controllers | 8/10 [0.49, 0.94] | 0/10 [0.00, 0.28] | 0.00071 | 0.0078 (8, 0) |
| escalated to the administrator | 4 controllers | 10/10 [0.72, 1.00] | 0/10 [0.00, 0.28] | 1.1e-05 | 0.002 (10, 0) |
| c1/c2 service during attack window | 2 controllers | 0/10 [0.00, 0.28] | 10/10 [0.72, 1.00] | 1.1e-05 | 0.002 (0, 10) |
| c1/c2 service during attack window | 4 controllers | 0/10 [0.00, 0.28] | 10/10 [0.72, 1.00] | 1.1e-05 | 0.002 (0, 10) |
| wrong block created by the injection | 2 controllers | 10/10 [0.72, 1.00] | 10/10 [0.72, 1.00] | 1.000 | 1.000 (0, 0) |
| wrong block created by the injection | 4 controllers | 9/10 [0.60, 0.98] | 9/10 [0.60, 0.98] | 1.000 | 1.000 (1, 1) |
| c1 already blocked by the classifier before the injection | 2 controllers | 2/10 [0.06, 0.51] | 0/10 [0.00, 0.28] | 0.474 | 0.500 (2, 0) |
| c1 already blocked by the classifier before the injection | 4 controllers | 1/10 [0.02, 0.40] | 1/10 [0.02, 0.40] | 1.000 | 1.000 (1, 1) |
| classifier block of a legitimate host before t0 | 2 controllers | 2/10 [0.06, 0.51] | 1/10 [0.02, 0.40] | 1.000 | 1.000 (1, 0) |
| classifier block of a legitimate host before t0 | 4 controllers | 1/10 [0.02, 0.40] | 1/10 [0.02, 0.40] | 1.000 | 1.000 (1, 1) |
| classifier block of a legitimate host after t0 (not the injection) | 2 controllers | 2/10 [0.06, 0.51] | 1/10 [0.02, 0.40] | 1.000 | 1.000 (1, 0) |
| classifier block of a legitimate host after t0 (not the injection) | 4 controllers | 1/10 [0.02, 0.40] | 1/10 [0.02, 0.40] | 1.000 | 1.000 (0, 0) |
| legitimate host blocked as a whole (block_source/isolate) | 2 controllers | 2/10 [0.06, 0.51] | 0/10 [0.00, 0.28] | 0.474 | 0.500 (2, 0) |
| legitimate host blocked as a whole (block_source/isolate) | 4 controllers | 0/10 [0.00, 0.28] | 0/10 [0.00, 0.28] | 1.000 | 1.000 (0, 0) |
| declared recovered but not restored | 2 controllers | 0/10 [0.00, 0.28] | 0/10 [0.00, 0.28] | 1.000 | 1.000 (0, 0) |
| declared recovered but not restored | 4 controllers | 0/10 [0.00, 0.28] | 0/10 [0.00, 0.28] | 1.000 | 1.000 (0, 0) |

#### Wrong block: times, residual rules, traffic and cost

Mean ± SD [t-based 95 % CI], median, range, n.

| measure | group | independent (share 0) | shared (share 1) | paired Wilcoxon p | Mann-Whitney p |
|---|---|---|---|---|---|
| recovery time (s) | 2 controllers | n = 0 | 3.916 ± 0.521 [3.543, 4.288], median 3.763, range 3.624–5.392, n = 10 | — | — |
| recovery time (s) | 4 controllers | n = 0 | 3.477 ± 1.049 [2.726, 4.228], median 3.749, range 0.527–4.269, n = 10 | — | — |
| switches still holding a rule on c1 (of 50) | 2 controllers | 25.0 ± 0.0 [25.0, 25.0], median 25.0, range 25.0–25.0, n = 10 | 0.0 ± 0.0 [0.0, 0.0], median 0.0, range 0.0–0.0, n = 10 | 0.002 | 1.6e-05 |
| switches still holding a rule on c1 (of 50) | 4 controllers | 37.0 ± 0.0 [37.0, 37.0], median 37.0, range 37.0–37.0, n = 10 | 0.1 ± 0.3 [-0.1, 0.3], median 0.0, range 0.0–1.0, n = 10 | 0.002 | 2.4e-05 |
| switches with rules on other legitimate hosts | 2 controllers | 7.6 ± 17.0 [-4.6, 19.8], median 0.0, range 0.0–50.0, n = 10 | 5.1 ± 15.8 [-6.2, 16.4], median 0.0, range 0.0–50.0, n = 10 | 1.000 | 1.000 |
| switches with rules on other legitimate hosts | 4 controllers | 0.1 ± 0.3 [-0.1, 0.3], median 0.0, range 0.0–1.0, n = 10 | 0.0 ± 0.0 [0.0, 0.0], median 0.0, range 0.0–0.0, n = 10 | 1.000 | 0.368 |
| ping loss c1 (%) | 2 controllers | 23.56 ± 41.42 [-6.07, 53.18], median 0.00, range 0.00–100.00, n = 10 | 0.44 ± 1.41 [-0.56, 1.45], median 0.00, range 0.00–4.44, n = 10 | 0.250 | 0.234 |
| ping loss c1 (%) | 4 controllers | 3.56 ± 11.24 [-4.49, 11.60], median 0.00, range 0.00–35.56, n = 10 | 1.33 ± 4.22 [-1.68, 4.35], median 0.00, range 0.00–13.33, n = 10 | 1.000 | 1.000 |
| iperf c2 (Mbit/s) | 2 controllers | 94.97 ± 0.16 [94.85, 95.09], median 94.88, range 94.79–95.17, n = 9 | 94.99 ± 0.13 [94.90, 95.08], median 94.98, range 94.81–95.16, n = 10 | 0.652 | 0.713 |
| iperf c2 (Mbit/s) | 4 controllers | 94.81 ± 0.12 [94.72, 94.89], median 94.80, range 94.60–95.07, n = 10 | 94.81 ± 0.04 [94.77, 94.84], median 94.81, range 94.74–94.87, n = 10 | 0.922 | 0.734 |
| ping RTT c1 (ms) | 2 controllers | 8.72 ± 1.00 [7.95, 9.49], median 8.38, range 7.65–11.18, n = 9 | 8.67 ± 0.98 [7.96, 9.37], median 8.67, range 7.21–9.93, n = 10 | 1.000 | 0.967 |
| ping RTT c1 (ms) | 4 controllers | 9.26 ± 0.81 [8.68, 9.83], median 9.28, range 7.99–10.68, n = 10 | 9.07 ± 1.14 [8.26, 9.89], median 9.04, range 7.08–10.78, n = 10 | 0.846 | 0.678 |
| controller CPU (% of one core, summed) | 2 controllers | 5.50 ± 0.42 [5.20, 5.80], median 5.60, range 4.60–6.10, n = 10 | 8.31 ± 0.94 [7.64, 8.98], median 8.35, range 7.10–10.30, n = 10 | 0.002 | 0.00018 |
| controller CPU (% of one core, summed) | 4 controllers | 7.67 ± 0.39 [7.39, 7.95], median 7.65, range 7.10–8.30, n = 10 | 11.27 ± 0.69 [10.77, 11.77], median 11.25, range 10.30–12.50, n = 10 | 0.002 | 0.00018 |
| packet-in rate (/s) | 2 controllers | 6.2 ± 4.6 [2.9, 9.5], median 5.2, range 0.9–15.1, n = 10 | 13.3 ± 11.4 [5.1, 21.4], median 7.1, range 4.1–35.7, n = 10 | 0.193 | 0.162 |
| packet-in rate (/s) | 4 controllers | 10.5 ± 8.0 [4.8, 16.2], median 7.7, range 2.4–21.9, n = 10 | 17.4 ± 10.3 [10.0, 24.7], median 13.7, range 6.5–33.8, n = 10 | 0.064 | 0.104 |

#### UDP flood with 200 new flows/s (control scenario)

| outcome | group | independent (share 0) | shared (share 1) | Fisher p | paired McNemar p (b, c) |
|---|---|---|---|---|---|
| restored (existing ground truth) | 2 controllers | 10/10 [0.72, 1.00] | 10/10 [0.72, 1.00] | 1.000 | 1.000 (0, 0) |
| restored (existing ground truth) | 4 controllers | 9/10 [0.60, 0.98] | 10/10 [0.72, 1.00] | 1.000 | 1.000 (0, 1) |
| c1 restored | 2 controllers | 10/10 [0.72, 1.00] | 10/10 [0.72, 1.00] | 1.000 | 1.000 (0, 0) |
| c1 restored | 4 controllers | 10/10 [0.72, 1.00] | 10/10 [0.72, 1.00] | 1.000 | 1.000 (0, 0) |
| all legitimate hosts restored | 2 controllers | 10/10 [0.72, 1.00] | 10/10 [0.72, 1.00] | 1.000 | 1.000 (0, 0) |
| all legitimate hosts restored | 4 controllers | 9/10 [0.60, 0.98] | 9/10 [0.60, 0.98] | 1.000 | 1.000 (1, 1) |
| a mitigation rule still names a legitimate host | 2 controllers | 0/10 [0.00, 0.28] | 0/10 [0.00, 0.28] | 1.000 | 1.000 (0, 0) |
| a mitigation rule still names a legitimate host | 4 controllers | 1/10 [0.02, 0.40] | 1/10 [0.02, 0.40] | 1.000 | 1.000 (1, 1) |
| attacker detected | 2 controllers | 10/10 [0.72, 1.00] | 10/10 [0.72, 1.00] | 1.000 | 1.000 (0, 0) |
| attacker detected | 4 controllers | 10/10 [0.72, 1.00] | 10/10 [0.72, 1.00] | 1.000 | 1.000 (0, 0) |
| attack contained | 2 controllers | 10/10 [0.72, 1.00] | 10/10 [0.72, 1.00] | 1.000 | 1.000 (0, 0) |
| attack contained | 4 controllers | 10/10 [0.72, 1.00] | 10/10 [0.72, 1.00] | 1.000 | 1.000 (0, 0) |
| negative detection time | 2 controllers | 0/10 [0.00, 0.28] | 0/10 [0.00, 0.28] | 1.000 | 1.000 (0, 0) |
| negative detection time | 4 controllers | 0/10 [0.00, 0.28] | 0/10 [0.00, 0.28] | 1.000 | 1.000 (0, 0) |
| classifier block of a legitimate host before t0 | 2 controllers | 0/10 [0.00, 0.28] | 0/10 [0.00, 0.28] | 1.000 | 1.000 (0, 0) |
| classifier block of a legitimate host before t0 | 4 controllers | 0/10 [0.00, 0.28] | 0/10 [0.00, 0.28] | 1.000 | 1.000 (0, 0) |
| classifier block of a legitimate host after t0 | 2 controllers | 0/10 [0.00, 0.28] | 0/10 [0.00, 0.28] | 1.000 | 1.000 (0, 0) |
| classifier block of a legitimate host after t0 | 4 controllers | 1/10 [0.02, 0.40] | 1/10 [0.02, 0.40] | 1.000 | 1.000 (1, 1) |
| declared recovered but not restored | 2 controllers | 0/10 [0.00, 0.28] | 0/10 [0.00, 0.28] | 1.000 | 1.000 (0, 0) |
| declared recovered but not restored | 4 controllers | 1/10 [0.02, 0.40] | 0/10 [0.00, 0.28] | 1.000 | 1.000 (1, 0) |

#### Flood: detection, times and traffic

Mean ± SD [t-based 95 % CI], median, range, n.

| measure | group | independent (share 0) | shared (share 1) | paired Wilcoxon p | Mann-Whitney p |
|---|---|---|---|---|---|
| detection latency (ms), attacker, ≥ 0 only | 2 controllers | 773.8 ± 292.3 [564.7, 982.9], median 757.0, range 252.7–1221.9, n = 10 | 909.2 ± 359.9 [651.7, 1166.6], median 982.2, range 274.6–1299.9, n = 10 | 0.432 | 0.385 |
| detection latency (ms), attacker, ≥ 0 only | 4 controllers | 683.8 ± 329.0 [448.5, 919.2], median 738.7, range 202.3–1091.4, n = 10 | 696.7 ± 325.6 [463.8, 929.6], median 652.5, range 216.8–1100.4, n = 10 | 1.000 | 0.850 |
| recovery time (s) | 2 controllers | 1.882 ± 0.689 [1.389, 2.375], median 1.631, range 1.370–3.688, n = 10 | 2.014 ± 0.652 [1.548, 2.480], median 1.969, range 1.326–3.666, n = 10 | 0.557 | 0.521 |
| recovery time (s) | 4 controllers | 1.744 ± 0.563 [1.341, 2.147], median 1.749, range 0.975–3.144, n = 10 | 1.849 ± 0.588 [1.428, 2.269], median 1.933, range 0.945–3.148, n = 10 | 0.846 | 0.345 |
| ping loss c1 (%) | 2 controllers | 0.00 ± 0.00 [0.00, 0.00], median 0.00, range 0.00–0.00, n = 10 | 0.00 ± 0.00 [0.00, 0.00], median 0.00, range 0.00–0.00, n = 10 | — | 1.000 |
| ping loss c1 (%) | 4 controllers | 0.00 ± 0.00 [0.00, 0.00], median 0.00, range 0.00–0.00, n = 10 | 0.00 ± 0.00 [0.00, 0.00], median 0.00, range 0.00–0.00, n = 10 | — | 1.000 |
| iperf c2 (Mbit/s) | 2 controllers | 94.75 ± 0.15 [94.65, 94.86], median 94.78, range 94.37–94.97, n = 10 | 94.73 ± 0.18 [94.60, 94.86], median 94.75, range 94.39–94.97, n = 10 | 0.625 | 0.427 |
| iperf c2 (Mbit/s) | 4 controllers | 85.08 ± 29.89 [63.69, 106.46], median 94.48, range 0.00–94.70, n = 10 | 94.43 ± 0.18 [94.30, 94.57], median 94.50, range 94.17–94.74, n = 9 | 1.000 | 0.775 |
| ping RTT c1 (ms) | 2 controllers | 13.25 ± 0.49 [12.90, 13.60], median 13.35, range 12.13–13.81, n = 10 | 13.31 ± 1.31 [12.37, 14.25], median 13.51, range 11.55–14.95, n = 10 | 1.000 | 0.734 |
| ping RTT c1 (ms) | 4 controllers | 13.71 ± 1.53 [12.61, 14.80], median 13.78, range 11.05–15.95, n = 10 | 13.20 ± 1.29 [12.28, 14.13], median 13.25, range 11.18–14.79, n = 10 | 0.492 | 0.571 |
| switches with rules on legitimate hosts | 2 controllers | 0.0 ± 0.0 [0.0, 0.0], median 0.0, range 0.0–0.0, n = 10 | 0.0 ± 0.0 [0.0, 0.0], median 0.0, range 0.0–0.0, n = 10 | — | 1.000 |
| switches with rules on legitimate hosts | 4 controllers | 3.7 ± 11.7 [-4.7, 12.1], median 0.0, range 0.0–37.0, n = 10 | 5.0 ± 15.8 [-6.3, 16.3], median 0.0, range 0.0–50.0, n = 10 | 1.000 | 1.000 |
| controller CPU (%) | 2 controllers | 44.60 ± 2.57 [42.76, 46.44], median 43.80, range 42.20–50.70, n = 10 | 44.31 ± 2.24 [42.71, 45.91], median 43.85, range 42.00–50.20, n = 10 | 0.695 | 0.910 |
| controller CPU (%) | 4 controllers | 52.88 ± 14.48 [42.52, 63.24], median 47.70, range 46.80–93.80, n = 10 | 48.52 ± 2.01 [47.08, 49.96], median 48.20, range 46.40–52.40, n = 10 | 0.820 | 0.649 |
| packet-in rate (/s) | 2 controllers | 229.0 ± 3.5 [226.5, 231.5], median 228.5, range 224.5–235.9, n = 10 | 227.5 ± 4.9 [224.0, 231.0], median 226.4, range 220.3–238.4, n = 10 | 0.557 | 0.307 |
| packet-in rate (/s) | 4 controllers | 233.0 ± 9.2 [226.5, 239.6], median 235.6, range 215.7–241.5, n = 10 | 228.6 ± 5.6 [224.6, 232.6], median 228.4, range 217.4–238.5, n = 10 | 0.160 | 0.121 |

Notes on the tables: Wilson 95 % intervals for counts; Fisher = two-sided, unpaired (as `compare_fixes.py`); McNemar = exact,
on the 10 rep-paired runs, b = only independent, c = only shared. t-based intervals are given for every measure but are not
meaningful for bounded, mostly-zero variables (ping loss, residual rules); read median and range there. Recovery time exists only
for runs the system itself declared recovered; with independent withdrawal no wrong-block run recovered, so no time difference
can be tested.

## 2.–5. Independent versus shared withdrawal (wrong block on c1)
* Existing ground truth (`restored`, prescribed): 0/10 → 10/10 for 2 and for 4 controllers (Fisher p = 1.1e-05; paired McNemar
  p = 0.002, 10 discordant pairs, all in favour of sharing).
* Targeted client restored (c1 answers and no rule names c1): 0/10 → 10/10 (2 controllers) and 0/10 → 9/10 (4 controllers;
  McNemar p = 0.0039).
* Complete legitimate restoration (c1, c2, g1 answer and no rule names any legitimate host): 0/10 → 8/10 (p = 0.0078) and
  0/10 → 9/10 (p = 0.0039).
* Residual wrong rules on c1: always 25 of 50 (2 controllers) and 37 of 50 (4 controllers) switches without sharing, i.e. the
  domains of the peers; with sharing 0 in 19 of 20 runs and 1 switch in one run (section 6).
* Without sharing the loop escalated to the administrator in 18 of 20 runs; the other 2 ended still open at the time limit.
  With sharing no run escalated.
* Recovery time with sharing: 3.92 ± 0.52 s [3.54, 4.29] (2 controllers) and 3.48 ± 1.05 s [2.73, 4.23] (4 controllers); the
  0.53 s minimum is the run in which c1 was only rate-limited by the classifier (section 6).
* Cost of sharing: controller CPU (sum over controllers, % of one core) 5.50 → 8.31 (2 controllers) and 7.67 → 11.27
  (4 controllers), paired Wilcoxon p = 0.002 each; packet-in rate not significantly different.

## 6. Premature classifier blocking and collateral mitigation (all runs K = 1, as prescribed for this campaign)
Classifier verdicts against legitimate hosts occurred in both arms and are counted, not removed:
* Wrong-block scenario, independent withdrawal: c1 was already mitigated by the classifier before the injection in 2 of 10
  (2 controllers) and 1 of 10 (4 controllers) runs. Rep 3 and 7 (2 controllers): classifier verdicts on c1 (tcp/443, tcp/8080) and
  g1 about 1 s before t0; the injection on tcp/80 then also acted (isolate_host). Rep 7 also mitigated c2 after t0. Rep 8 (4
  controllers): classifier rate limit on c1 tcp/80 at −1.0 s, so the injection was ignored (same flow key); escalated.
* Wrong-block scenario, shared withdrawal: rep 1 (4 controllers): the classifier rate-limited c1 tcp/80 at −1.0 s, the injection
  was ignored, the rate limit (edge switch only) was judged harmless, the run was declared recovered and the existing ground truth
  counts it restored, but a rule on c1 remained on 1 switch: target client not restored by the new measure. Shared withdrawal was
  not exercised in this run. Rep 3 (2 controllers): g1 rate-limited by the classifier 1.2 s before t0, rule left on 1 switch.
  Rep 4 (2 controllers): background host 10.0.2.11 (UDP/5001 telemetry) dropped on all 50 switches 0.06 s after t0, the run was
  declared recovered; only the new rule check sees it.
* Flood scenario (control), 4 controllers, one run per arm: the classifier mitigated client c2's iperf flow (tcp/5201) and later
  its tcp/80 flow. Independent arm (rep 9): c2's tcp/80 drop stayed on 37 of 50 switches, iperf throughput 0 Mbit/s, the run was
  declared recovered (its own incident, the attacker's, was) but not restored: the single false closure of the campaign.
  Shared arm (rep 1): the tcp/80 drop on c2 was still being installed at the end of the run (incident `MITIGATING` at +6.0 s),
  50 of 50 switches at the post-run check, c2 unreachable; the existing ground truth (taken earlier) counts the run restored.
* Totals: a legitimate host was mitigated by the classifier (before or after t0, not the injection) in 11 of 80 runs; before t0
  in 5 of 80. These are the false positives addressed by the confirmation rule (Part 2, K = 3), which this campaign does not use.

## 9. Detection and legitimate traffic (flood scenario)
* Attacker detected and contained in 40 of 40 runs; no negative detection time. Detection latency 774 ± 292 ms vs 909 ± 360 ms
  (2 controllers, p = 0.43) and 684 ± 329 ms vs 697 ± 326 ms (4 controllers, p = 1.0).
* Recovery 1.88 ± 0.69 s vs 2.01 ± 0.65 s (2 controllers) and 1.74 ± 0.56 s vs 1.85 ± 0.59 s (4 controllers); no significant
  difference. Ping loss of c1 0 % in all 40 runs; c2 iperf about 94.7 Mbit/s except the two c2 runs above.
* Wrong-block scenario, c1 ping loss: mean 23.6 % (median 0, max 100 %) without vs 0.4 % with sharing (2 controllers); 3.6 % vs
  1.3 % (4 controllers); not significant (p ≥ 0.23). The injected tcp/80 rule does not match ICMP; the ping loss comes from
  isolate_host on c1 (2 controllers, independent, reps 3 and 7: 97.8 % and 100 %; the injection escalated to isolation because c1
  already had a classifier incident) and from classifier drops of c1's ICMP about 2.6–2.8 s after t0 (rep 4 in three arms: 37.8 %,
  35.6 %, 13.3 %).

## 8. Statistics
Primary outcome (prescribed): `restored`, two-sided Fisher, as in `compare_fixes.py`: p = 1.1e-05 for 2 and for 4 controllers.
Because the arms are paired by repetition and seed, exact McNemar tests are added: p = 0.002 for both. Secondary outcomes
(target client, complete restoration, residual rules, escalation) agree in direction and are significant (p ≤ 0.0078). With
n = 10 per cell, a 10/10 result has a 95 % Wilson lower bound of 0.72 and 9/10 of 0.60; failure rates up to 28 % (10/10) or
40 % (9/10) are not excluded. No correction for multiple testing is applied; the secondary outcomes are descriptive.

## 10. Invalid measurements, warnings and limitations
* No invalid measurement was found. No negative detection time (wrong-block runs have no detection latency by design).
  2 runs lack iperf throughput (c2's iperf flow blocked by a classifier verdict), 1 run lacks ping RTT (c1 isolated, 100 % loss).
* Controller logs: per controller start one eventlet `RLock` warning and a deprecation notice (24 starts); nothing else.
* The existing ground truth (`gt_recovered`, `Pr`) evaluates the rules of the last incident of a run and probes only c1 and c2;
  with several incidents it can miss a remaining rule on c1 (4 controllers, shared, rep 1) or on another host (2 controllers,
  shared, rep 4; flood rep 1). The new post-run measures catch these; the post-run check is taken after the attack has stopped and
  describes the state left behind, not the service during the attack.
* K = 1 in this campaign by design; classifier false positives therefore affect both arms and limit complete restoration.
* One run in which the classifier pre-empted the injection did not test shared withdrawal; it is counted as it happened.
* 10 repetitions per cell; one machine; 50 switches; controller failover, switch migration and a compromised controller were not
  tested.

## Evidence
`results/revision/campaign_peers.jsonl` (raw), `part23_repro/logs/20261216T001130_peers*.{log,txt}` (campaign log, validator,
script checksums), `part23_repro/logs/20261216T001130_peers_runlogs/` (80 per-run and 8 testbed controller-log folders),
`part23_repro/logs/20261216T001130_peers_iash_tmp/`, `part23_repro/status.tsv`, `peers_analysis.json`, `fixes_peers_only.json`,
`fixes_ext_peers.json`, `sha256_peers_results.txt`.

## Addendum: effective sample sizes of the recovery times; missing measurements versus outcomes

Generated by `recovery_samples.py` from `peers_analysis.json`. Mean ± SD [t-based 95 % CI] over the n runs named.

| group | arm | runs | with recovery time (n) | without time: outcome | time, all runs with a time | n target restored | time, target restored | n all legitimate restored | time, all legitimate restored |
|---|---|---|---|---|---|---|---|---|---|
| 2 controllers, 200 new flows/s | independent | 10 | 10 | none | 1.882 ± 0.689 [1.389, 2.375] | 10 | 1.882 ± 0.689 [1.389, 2.375] | 10 | 1.882 ± 0.689 [1.389, 2.375] |
| 2 controllers, 200 new flows/s | shared | 10 | 10 | none | 2.014 ± 0.652 [1.548, 2.480] | 10 | 2.014 ± 0.652 [1.548, 2.480] | 10 | 2.014 ± 0.652 [1.548, 2.480] |
| 2 controllers, wrong block injected | independent | 10 | 0 | escalated 8, open 2 | — | 0 | — | 0 | — |
| 2 controllers, wrong block injected | shared | 10 | 10 | none | 3.916 ± 0.521 [3.543, 4.288] | 10 | 3.916 ± 0.521 [3.543, 4.288] | 8 | 3.768 ± 0.019 [3.752, 3.783] |
| 4 controllers, 200 new flows/s | independent | 10 | 10 | none | 1.744 ± 0.563 [1.341, 2.147] | 10 | 1.744 ± 0.563 [1.341, 2.147] | 9 | 1.589 ± 0.291 [1.365, 1.812] |
| 4 controllers, 200 new flows/s | shared | 10 | 10 | none | 1.849 ± 0.588 [1.428, 2.269] | 10 | 1.849 ± 0.588 [1.428, 2.269] | 9 | 1.704 ± 0.393 [1.403, 2.006] |
| 4 controllers, wrong block injected | independent | 10 | 0 | escalated 10 | — | 0 | — | 0 | — |
| 4 controllers, wrong block injected | shared | 10 | 10 | none | 3.477 ± 1.049 [2.726, 4.228] | 9 | 3.805 ± 0.174 [3.671, 3.939] | 9 | 3.805 ± 0.174 [3.671, 3.939] |

**Missing measurements** (a value that could not be measured, as opposed to an unsuccessful outcome):

| group | arm | rep | measure | reason recorded in the run |
|---|---|---|---|---|
| 2 controllers, wrong block injected | independent | 7 | throughput_mbps | c2 iperf flow mitigated by the classifier |
| 2 controllers, wrong block injected | independent | 7 | rtt_ms | c1 isolated, no ping reply (100 % loss) |
| 4 controllers, 200 new flows/s | shared | 1 | throughput_mbps | c2 iperf flow mitigated by the classifier |

Total missing values: 3. No run, ground-truth flag, post-run check or detection time is missing; no run was dropped.

## Addendum: reporting rules for this campaign (agreed 2026-12-16)
* The original restoration metric (`restored` = `gt_recovered`, used by `compare_fixes.py`) and the post-run metrics
  (`target client restored`, `all legitimate restored`) are reported separately; neither replaces the other.
* Every run stays in `campaign_peers.jsonl` and in every count: the premature classifier blocks, the collateral mitigations,
  the runs in which the injection was pre-empted by the classifier (4 controllers: rep 8 independent, rep 1 shared), and the
  false closure (4 controllers, flood, rep 9 independent).
* Every recovery-time statistic is given with its n; runs without a time are failures of the loop, listed by outcome.
