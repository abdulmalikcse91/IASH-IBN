# Review of the validation check (check2, instrumented), 2026-12-16. Not for publication, not counted.

Source: `check2_peers.jsonl` (8 lines, 0 errors, all attempt 1), `logs/20261215T235710_check2.log` (exit 0, 3 min 20 s),
`logs/20261215T235710_check2_validate.log` (PASS), `logs/20261215T235710_check2_runlogs/`, `status.tsv`.
Same 8 configurations as the first check: 50 switches, UDP flood, rep 1, K = 1. Scripts used = scripts on disk (checksums).

## Per run (check 1 -> check 2)
| ctl | share | scenario | restored (existing GT) | target client restored | all legitimate restored | wrong rules left (switches) | premature classifier block | recovery s | detection ms |
|---|---|---|---|---|---|---|---|---|---|
| 2 | 0 | wrong block | 0 -> 0 | — -> no | — -> no | — -> c1: 25 of 50 | 0 -> 0 | — / — | n/a |
| 2 | 1 | wrong block | 1 -> 1 | — -> yes | — -> yes | — -> 0 | 0 -> 0 | 3.77 / 3.76 | n/a |
| 4 | 0 | wrong block | 0 -> 0 | — -> no | — -> no | — -> c1: 37 of 50 | 1 -> 0 | — / — | n/a (check 1: −994 invalid) |
| 4 | 1 | wrong block | 1 -> 1 | — -> yes | — -> yes | — -> 0 | 1 (g1) -> 0 | 7.18 / 3.75 | n/a |
| 2 | 0 | 200 new flows/s | 1 -> 1 | — -> yes | — -> yes | — -> 0 | 0 -> 0 | 1.84 / 1.88 | 952 / 955 |
| 2 | 1 | 200 new flows/s | 1 -> 1 | — -> yes | — -> yes | — -> 0 | 0 -> 0 | 1.43 / 2.09 | 573 / 573 |
| 4 | 0 | 200 new flows/s | 1 -> 1 | — -> yes | — -> yes | — -> 0 | 0 -> 0 | 1.80 / 1.71 | 907 / 902 |
| 4 | 1 | 200 new flows/s | 1 -> 1 | — -> yes | — -> yes | — -> 0 | 0 -> 0 | 2.10 / 1.92 | 1220 / 372 |

Check 2, wrong block: injected in 4 of 4 runs, by the classifier in 0 of 4. In the 200-flows/s runs the attacker's rule was
present on 50 of 50 switches and no legitimate source was named by any rule.

## Verification of the instrumentation
* Independent agreement: the new rule check found c1 on 25 of 50 and 37 of 50 switches, exactly the existing ground-truth
  shares Pr = 0.50 and 0.74 (computed by a different function from the same switches). Reachability of c1 failed in exactly
  those two runs and succeeded in all others; c2 and g1 were reachable in all 8.
* Both arms identical: all 8 lines carry the same new fields; launcher exported IASH_GT2=1 and the log folder for the whole
  stage; the arms differ only in IASH_SHARE_ROLLBACK.
* Cost: the extra check took 0.21–0.23 s, and 2.2 s when c1 was blocked (probe timeout and one retry), after the run.
* Logs: 8 of 8 per-run folders, each with one non-empty log per controller (152–252 lines); 4 testbed folders; no Python
  traceback; per controller start one eventlet `RLock` warning and one eventlet deprecation notice (16 each in total).
* Not exercised live in check 2: no classifier block of a legitimate host occurred (it did in 2 of 8 runs of check 1), so the
  premature-block and g1 paths were validated on the check-1 data (`fixes_ext.py`) and by the offline parser test only.
* Labelling flaw (logging only): a testbed folder copies every `ryu*.log` in /tmp/iash, so after a 4-controller testbed the
  folders of later 2-controller testbeds also hold stale `ryu2.log`/`ryu3.log` (e.g. folder 0004: mtime 23:46:38, from check 1).
  They are identifiable by modification time (preserved by the copy). Per-run folders are not affected.
