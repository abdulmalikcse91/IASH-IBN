# Measurement instrumentation added after the first 8-run check (2026-12-15)

Why: the first check (`CHECK_REVIEW.md`) showed (1) the wrong block on c1 can come from the classifier before the
scenario starts, so the injection is ignored and `detect_ms` becomes negative; (2) the ground truth probes only c1 and
c2, so a classifier block of guest host g1 stayed unseen and the run counted as restored; (3) controller logs of all but
the last testbed were overwritten.

## Principles
* Measurement only. Nothing new is sent to the controllers or the assurance loop; no threshold, K, rollback setting,
  network size, controller count, seed, scenario or run count changes. `campaign.py`, `iash_controller.py`,
  `host_tools.py`, `cleanup.sh`, `compare_fixes.py` are unchanged.
* `revision/testbed.py`: 76 lines added, none changed or removed. All additions are switched on by environment
  variables; unset, the code behaves and writes exactly as in the earlier campaigns.
* Identical in both arms: the launcher exports `IASH_GT2=1` and `IASH_RUNLOG_DIR` for every stage; the arms differ only
  in the variable `campaign.py` sets (`IASH_SHARE_ROLLBACK` or `IASH_ML_CONFIRM`).
* The new measurements run after every existing measurement of a run is complete (after the ground-truth window, the
  incident snapshot, ping/iperf and the clean-up of traffic generators). The next run starts with `/reset`, which deletes
  all flow entries, so the extra requests cannot carry over.

## What is recorded per run (new JSON fields)
| field | meaning |
|---|---|
| `t_inject` | time of the `/inject_fp` call (wrong-block scenario) |
| `gt2_legit_rule_switches` | {source IP: number of switches} for mitigation rules (cookie `0x1a50fxxx`) naming a non-attacker source, read from every switch with `ovs-ofctl --no-names dump-flows`; isolation rules are mapped to the host by switch and in_port |
| `gt2_rules_attacker_switches`, `gt2_rule_lines` | the same for the attacker; total mitigation entries |
| `gt2_reach` | c1, c2, g1: does a TCP/80 request to the server succeed (same tool and one-retry rule as the existing probes); probe errors are recorded and count as failure |
| `gt2_target_client_ok` | c1 reachable and no mitigation rule names c1 |
| `gt2_all_legit_ok` | c1, c2, g1 reachable and no mitigation rule names any legitimate source |
| `gt2_ms` | duration of this measurement |
| `ctl_log_dir` | folder with the controller log lines written during this run (`<runlogs>/<time>_<seq>_run_<n>sw_<c>c_K<k>_share<s>_...`) |

Background hosts send only one-way UDP/5001 (allowed by the intent), so no request/response test exists for them; they
are covered by the rule check. Full controller logs of every testbed are copied before the next testbed overwrites them
(`*_previous_testbed`), and the last one by the launcher (`*_iash_tmp`).

## Outcomes derived (`revision/fixes_ext.py` -> `fixes_ext.json`; `compare_fixes.py` and `fixes.json` stay as prescribed)
* `restored`: the existing ground truth `gt_recovered`, unchanged.
* `target_client_restored` and `all_legit_restored`: from the fields above, kept apart.
* `legit_rule_left`: a legitimate source still named by a mitigation rule.
* `premature_ml_block`: a classifier incident with a mitigation against a legitimate source detected before t0.
* `ml_block_legit_after_t0`: the same at or after t0, excluding the injected verdict.
* `wrong_block_injected` and `wrong_block_by_classifier`: which one blocked c1 in the wrong-block scenario. The injected
  verdict is recognised by its fixed values (type ml_anomaly, confidence and P = 0.99, rate 0, src c1, not before t_inject).
* Detection latency only for incidents against the attacker detected at or after t0; negative values are counted, never
  averaged. No detection latency is reported for the wrong-block scenario.
* Affected runs are never dropped; every outcome is counted per arm with Wilson 95 % intervals and Fisher p-values.

Applied to the first check, `fixes_ext.py` classifies run 5 as `wrong_block_by_classifier` and runs 5 and 7 as
`premature_ml_block` (g1 in run 7 was blocked 0.028 s before t0). That check has no IASH_GT2 fields.

## Verification per stage (launcher)
`validate_stage.py`: every run line of the stage has the new fields, the reachability of c1, c2 and g1 was measured, the
run's log folder holds one non-empty log per controller, and no controller log has a Python traceback; the stage fails
otherwise. It rejects the first check (no instrumentation), as intended. Earlier results and the first check
(`sha256_check1_preserved.txt`) are re-verified before and after every stage.

## Correction after check 2 (2026-12-16): labelling of testbed log folders (logging only)
Check 2 showed that a testbed log folder copied every `ryu*.log` in /tmp/iash, so after a 4-controller testbed the folders
of later 2-controller testbeds also held stale `ryu2.log`/`ryu3.log`. `keep_logs` now copies only `ryu0..ryu{n-1}.log` of
the testbed being replaced, and only if written since that testbed started (`_last`, set just before its controllers
start). Before the first testbed of a process the owner is unknown: all logs are copied to a folder named
`from_before_this_process`. The per-run folders, the measurements and the experiment are unchanged.
Offline test without root (fake logs, scratch folder): stale logs of a 4-controller testbed -> `from_before_this_process`
with 4 logs; a following 2-controller testbed -> 2 logs only, with its own content; a 4-controller testbed -> 4 logs; a
testbed that wrote nothing since its start -> nothing copied; logging unset -> nothing done. All passed.
`validate_stage.py` counts both folder kinds. The check-2 folders keep the old labelling (preserved as recorded,
checksums in `sha256_check2_preserved.txt`); the launcher now verifies them before and after every stage.
