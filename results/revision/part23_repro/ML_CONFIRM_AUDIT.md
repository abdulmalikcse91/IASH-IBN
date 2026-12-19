# Why K = 3 produced no classifier verdict: audit, offline tests, offline replay, corrected latency (2026-12-16)

No live experiment was run for this audit. The completed 200-run campaign, `fixes.json` and all earlier evidence are
unchanged (section 7). Files:

| file | what it is |
|---|---|
| `test_ml_confirm.py` → `test_ml_confirm_output.txt` | deterministic offline test of the confirmation logic on the real controller class (22/22 pass) |
| `replay_live_flows.py` → `replay_live_flows.json` | offline replay of the 144 recorded live runs through the K-in-a-row rule |
| `fixes_latency_corrected.py` → `fixes_latency_corrected.json`, `fixes_latency_corrected_table.md` | latency without negative values, next to the unchanged `fixes.json` |

## 1. Code audit (`revision/iash_controller.py`)

| item | finding | lines |
|---|---|---|
| polling interval | one flow-statistics request per switch per cycle; cycle = max(1.0 s, processing time + 0.2 s), so polls are ≥ 1 s apart | 209–216 |
| which flows are scored | flows to a protected destination (the server), at their ingress switch only, and only in polls in which the flow has new packets | 244–252, 272 |
| flow identity | counter key = (switch, source, destination, protocol, destination port); source ports are aggregated. Every scanned port is therefore its own flow | 237, 294 |
| score threshold | positive if the classifier probability ≥ 0.5 (same threshold for K = 1 and K = 3) | 294–295 |
| counting | positive poll: counter + 1; negative poll: counter = 0; poll without new packets: no change (neither counts nor resets); no time limit between counted polls | 252, 294 |
| verdict | `ml_anomaly` only if no rule hit in that poll, p ≥ 0.5 and counter ≥ K | 295 |
| rule pre-emption | rule and policy hits take precedence in the same poll; once a rule mitigation covers the source or flow, `_incident` drops later verdicts on it, and the mitigated flow stops producing new packets on the forwarding entry, so its counter stops | 285–296, 319–326 |
| resets | all counters are cleared by `/reset` at the start of every run | 83–93 |
| expression precedence | `self.ml_run.get(k, 0) + 1 if pm >= 0.5 else 0` parses as `(get + 1) if … else 0` (intended) | 294 |

No defect was found. Two properties matter for the result: (a) with polls ≥ 1 s apart, K = 3 positive polls span at
least 2 s after the flow's first scored poll; (b) per-port flow identity means that a port scan rarely gives the same
flow three polls.

## 2. Deterministic offline test (`test_ml_confirm.py`, 22/22 pass)

The real controller class is used. Only the OpenFlow transport, the clock and the classifier are replaced:
- flow-statistics replies are built by hand and fed to the real `_stats` handler;
- the classifier returns a scripted probability per poll.

The rate computation, the idle-poll skip, the destination filter, the rule detectors, the counter, `_incident` and
`_enqueue` all run unchanged. Verified behaviour:

**Triggering**
- K = 1 triggers on the first positive poll.
- K = 3 triggers on the third positive poll in a row.
- Two positive polls alone do not trigger.
- A negative poll resets the counter: positive, positive, negative, then three positives triggers at poll 6.
- Alternating positive and negative polls never trigger.
- A general K works: K = 5 triggers on the fifth.

**Threshold and idle polls**
- A probability of 0.5 counts as positive; 0.4999 does not.
- An idle poll neither counts nor resets the counter.

**From verdict to mitigation**
- A K = 3 verdict creates an `ml_anomaly` incident for c1, carrying the classifier probability.
- The incident has status MITIGATING and its action is placed in the mitigation queue.

**Flow identity and resets**
- The counter key is (switch, source, destination, protocol, port).
- Positives that alternate between two active flows of one source do not add up.
- Two flows that are each positive three times give one verdict each.
- `reset()` clears the counters.

**Pre-emption and ml_only mode**
- A UDP flood is caught by the rule detector at poll 1 with K = 1 and with K = 3, and no `ml_anomaly` is raised.
- In `ml_only` mode with K = 3, an attacker flow with no rule hit gets a classifier verdict on poll 3.

**Transient positives and model input**
- A single positive poll at flow start triggers with K = 1 and is ignored with K = 3.
- The model receives the 18 deployed feature columns in order.

**Correction to the test itself.** The first version had one failing case: "flow identity, interleaved". The test was
wrong, not the controller. In that version the tcp/80 flow sent no packets in poll 3, so the controller correctly
skipped the poll, and the flow still had three positive polls of its own. The case was re-specified so that both flows
are active in every poll, and a second flow-identity case was added. Both versions are described in the script.

## 3. Why the classifier never acted with K = 3 in the confirm campaign (evidence from the 200 records)

1. **Legitimate hosts: the K = 1 classifier verdicts were transient single-poll positives.**
   - With K = 1 there were 45 classifier incidents against legitimate hosts in 100 runs:
     - c1 tcp/443: 11; c1 tcp/8080: 9; c1 tcp/80: 8;
     - g1 tcp/80: 9;
     - c2 tcp/5201: 5; c2 tcp/80: 3.
   - Their probabilities lay between 0.503 and 0.961 (median 0.607), barely above the 0.5 threshold.
   - 27 of them occurred 0.89–1.49 s before t0, i.e. when the legitimate traffic started; 3 more fell between −0.6 s and t0, and 15 after t0.
   - The offline replay (section 4) shows that such positives almost never last three polls in a row.
2. **The attacker: a rule or policy detector always fired first.**
   - With K = 3 the attacker was first detected at most 1544 ms after t0 (90th percentile 1356 ms; all 100 runs by a rule or policy detector).
   - A K = 3 classifier verdict needs three positive polls ≥ 1 s apart, so it comes no earlier than about 2 s after the flow's first scored poll.
   - By then the rule mitigation covered the attacker, and later classifier verdicts on it were discarded (pre-emption).
   - With K = 1 the classifier was first in 15 attacker cases, at 85–548 ms after t0 for the floods, before the rule detectors. That is exactly what K = 3 removes.

So zero classifier verdicts with K = 3 is the expected result of correct code in this campaign's conditions. It does not
indicate a defect. It also means the campaign cannot measure the classifier's own contribution under K = 3.

## 4. Can the recorded traffic support a classifier-only evaluation? Offline replay of `live_flows.jsonl`

**The data.**
- `live_flows.jsonl` holds 46,678 rows from 144 runs, recorded by the controller itself in collect mode: 8 switches, no mitigation.
- One row is written per flow per poll with new packets, with the 18 features the model reads.
- This is exactly the sequence the counter sees.
- The replay keeps the 33,352 rows towards the server (the scored population) and replays each flow in time order through the K rule.

**Two ways of scoring the rows.**
- **Deployed model.** This is in-sample and optimistic: the deployed model was trained on all of `live_flows.jsonl`.
- **Out of fold, the independent estimate.** The same training recipe (`detector_study.py train_live`) is refitted with 5-fold GroupKFold by run, so every row is scored by a model that never saw its run.

**Flows triggered by the classifier alone, out-of-fold** (deployed in-sample in brackets)

| label | flows | median polls per flow | flows with ≥ 3 polls | K = 1 triggered | K = 3 triggered | trigger poll median K1 → K3 |
|---|---|---|---|---|---|---|
| normal (legitimate) | 4279 | 5 | 3062 | 937, 21.9 % (33, 0.8 %) | 1, 0.02 % (0) | 1 → 7 |
| udp_flood | 29 | 9 | 29 | 26, 89.7 % (29) | 21, 72.4 % (28) | 2 → 4 |
| icmp_flood | 18 | 9 | 18 | 18 (18) | 18 (18) | 1 → 3 |
| syn_flood | 18 | 9 | 18 | 18 (18) | 18 (18) | 1 → 3 |
| port_scan | 4534 | 1 | 1547 | 4531, 99.9 % (4534) | 1416, 31.2 % (1547) | 1 → 3 |
| unauthorized_access | 18 | 9 | 18 | 18 (18) | 18 (18) | 1 → 3 |
| intent_policy_violation | 17 | 9 | 17 | 17 (17) | 17 (17) | 1 → 3 |
| repetition | 413 | 2 | 171 | 412, 99.8 % (413) | 170, 41.2 % (171) | 1 → 3 |

**Per run, out-of-fold** (deployed in brackets)
- Runs in which the attacker would be caught by the classifier alone: K = 1 122/125 (125); K = 3 103/125 (108).
- The losses with K = 3:
  - port_scan: 18/18 → 5/18 (5/18);
  - udp_flood: 15/18 → 12/18 (17/18 → 17/18);
  - repetition: 18/18 → 15/18 (15/18).
- Runs with a legitimate flow triggered: K = 1 40/144 (30/144); K = 3 1/144 (0/144).

**Reading.**
- In this traffic K = 3 removes nearly all classifier false positives on legitimate flows: out of fold, 40 → 1 runs.
- That matches the live result of 32 → 0 runs with a restricted legitimate host.
- The cost is a delay of two polls for flows that stay positive.
- Where an attack is spread over many short flows, the classifier alone loses part of its detections: port scans (one flow per port) and repetition.
- In the confirm campaign that loss was hidden because the rule detectors caught every such attack.
- **Answer to item 5:** the recorded traffic supports an offline classifier-only estimate, as above.

**Limits of this estimate.**
- 8 switches only.
- Collect mode, so the traffic is not changed by mitigation.
- Poll timing is the recorded one; the 1-s spacing is not re-simulated.
- The out-of-fold models are refits of the deployed recipe, not the deployed file itself.
- The deployed-model figures are in-sample.
- It cannot replace a live test of the full loop under K = 3.

## 5. Proposed supplementary live experiment (not implemented, not run; needs your approval)

**Purpose.** Measure what K = 3 does when the classifier is the only traffic detector. The completed `partial` campaign
already holds the matching live classifier-only data for K = 1 at 8 switches: 35 `ml_only` runs, with every attack
detected and no legitimate host restricted. It has no K = 3 counterpart.

**Design (proposal).**
- **New stage `mlonly_confirm`.** It would be added to `campaign.py` without changing any existing stage, with a new output file `results/revision/campaign_mlonly_confirm.jsonl`.
- **Runs:** `IASH_MODE=ml_only`, 8 switches, 1 controller, 7 attacks × reps 1–5, K = 1 and K = 3 paired. That makes 70 runs, about 15 min.
- **Settings.** All other settings are as in `partial` and `confirm`: same seeds, same thresholds, `IASH_SHARE_ROLLBACK=0`, the same instrumentation (`IASH_GT2`, per-run logs), and the same protection checks in the launcher.
- **Optional extension.** The same at 100 switches with reps 1–2 (28 runs), where the confirm campaign showed the most false mitigation.
- **Primary outcomes:**
  - attacker detected by the classifier (`ml_anomaly`) per attack;
  - detection latency (expected about +2 s with K = 3);
  - legitimate host restricted or blocked;
  - all legitimate hosts restored.
- **Caveat.** In `ml_only` the policy-drift detector stays active, so intent_policy_violation can still be caught by it. Classifier-specific detection would be reported separately.

The design is fixed before any result is seen, and nothing is launched until you approve it.

## 6. Detection latency: original (`fixes.json`, unchanged) and corrected (negative values excluded)

`compare_fixes.py` averages `detect_ms` including values below 0. The corrected statistics count only detect_ms ≥ 0
and list each excluded run.
- **Changed confirm groups:**

  | group | original (`fixes.json`) | corrected |
  |---|---|---|
  | 8 switches, K = 1 | 723.5 ms (n 33) | 746.8 ± 433.7 ms (n 32) |
  | 50 switches, K = 1 | 729.7 ms (n 22) | 813.9 ± 401.0 ms (n 21) |
  | port_scan, K = 1 | 381.5 ms (n 10) | 539.4 ± 140.8 ms (n 9) |
  | intent_policy_violation, K = 1 | 311.0 ms (n 9) | 352.6 ± 281.9 ms (n 8) |

- **Unchanged:** every K = 3 value and every other group.
- **The peers section of `fixes.json` has the same issue:**
  - In the wrong-block groups the "detection" is that of the injected fault, about 0.5 ms after injection.
  - The negative values (−1241 to −972 ms) are runs in which the classifier blocked c1 before t0.
  - The original means there are negative (−207.7, −123.7, −100.6, −99.7 ms) and are not latencies.
  - Corrected: 0.5–0.6 ms (n 8, 9, 9 and 9).
- The full table is in `fixes_latency_corrected_table.md`. Every original value it lists was cross-checked against the record count.

## 7. Integrity
Checked again after this work, all OK:
- `sha256_existing_before`, `check1`, `check2`;
- `protected_part1` (42 files), `protected_part3` (365 files), `part2_results` (254 files).

`fixes.json` is byte-identical to the version committed in `ee427f9`.
