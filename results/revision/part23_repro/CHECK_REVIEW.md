# Review of the 8-run check (IASH_REPS=1 peers), 2026-12-15. Not for publication, not counted.

Source: `check_peers.jsonl` (8 lines, 0 error lines, all `attempt = 1`), `logs/20261215T234326_check.log`
(exit 0, 3 min 19 s), `status.tsv`, `logs/20261215T234326_check_iash_tmp/` (controller logs of the last testbed only).
All runs: 50 switches, 100 hosts, UDP flood from 10.0.3.11, rep 1, `ml_confirm = 1`.

| # | ctl | share | scenario | declared | restored (ground truth) | client service | Pr | recovery s | ping loss % | incidents |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | 2 | 0 | wrong block on c1 | escalated | no | no | 0.50 | — | 0.0 | c1: drop_flow → rollback, escalated |
| 2 | 2 | 0 | 200 new flows/s | recovered | yes | yes | 0 | 1.84 | 0.0 | attacker: block_source |
| 3 | 2 | 1 | wrong block on c1 | recovered | yes | yes | 0 | 3.77 | 0.0 | c1: drop_flow → rollback, recovered |
| 4 | 2 | 1 | 200 new flows/s | recovered | yes | yes | 0 | 1.43 | 0.0 | attacker: block_source |
| 5 | 4 | 0 | wrong block on c1 | escalated | no | no | 0.74 | — | 0.0 | c1: drop_flow → rollback, escalated |
| 6 | 4 | 0 | 200 new flows/s | recovered | yes | yes | 0 | 1.80 | 0.0 | attacker: block_source |
| 7 | 4 | 1 | wrong block on c1 | recovered | yes | yes | 0 | 7.18 | 0.0 | c1: drop_flow → reinstall:rollback; g1 (10.0.3.12): drop_flow by the classifier |
| 8 | 4 | 1 | 200 new flows/s | recovered | yes | yes | 0 | 2.10 | 0.0 | attacker: block_source |

All 8 runs: 50 of 50 switches up, 0 foreign rules, 0 false incidents.

## Findings
1. Behaviour as intended. With sharing off, the rollback by the owning controller did not remove the copies installed by its peers
   (Pr 0.50 and 0.74 = share of switches still holding the wrong rule) and the run escalated. With sharing on, the wrong rule was
   withdrawn everywhere and the client service returned.
2. Run 5: the wrong block came from the classifier, not from the injection. With K = 1 it flagged c1's tcp/80 flow (P = 0.718)
   0.99 s before t0, so the later `/inject_fp` call was ignored (incident key already active). The scenario is the same (c1 wrongly
   blocked); `detect_ms` = −994 ms. In the wrong-block arm `detect_ms` is not a detection latency and must not be reported as one.
3. Run 7: the classifier also dropped a legitimate flow of guest host g1 (10.0.3.12, P = 0.624). The run is declared recovered and
   counts as restored, because the ground truth probes only clients c1 and c2. compare_fixes counts the run as "legit restricted"
   anyway (c1). The peers campaign runs with K = 1 by design.
4. Controller logs: one warning per controller start, `1 RLock(s) were not greened` (eventlet); no traceback or error otherwise.
   Only the last testbed's logs survived the check; the launcher now keeps a copy per testbed (logging only).
5. Clean-up: no hping3, iperf3 or Mininet shells left, no `s<N>-eth<N>` links. OVS bridges need root to list; the launcher now
   records them after each stage. `/tmp/iash` keeps root-owned files of the last testbed (harmless, overwritten by the next run).
6. Earlier results: 11 of 11 checksums unchanged (launcher, and again afterwards). `campaign_peers.jsonl` and
   `campaign_confirm.jsonl` do not exist; the check is only in this folder.
