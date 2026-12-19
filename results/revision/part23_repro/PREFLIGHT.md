# Parts 2 and 3: preflight report (2026-12-15, before any campaign run)

Only read-only, unprivileged checks were made. Nothing was installed, stopped or run as root.

## Repository
* Branch `revision-final`, HEAD `c31d8fe` (Part 1), clean except this folder. Not pushed.
* `campaign_confirm.jsonl`, `campaign_peers.jsonl`, `fixes.json` do not exist yet.
* Earlier campaigns, `campaign_policy.json`, `live_flows.jsonl`, `live_xgboost.joblib`: checksums in
  `sha256_existing_before.txt`, identical to the Part 1 baseline (11 of 11).

## Environment
| Item | Found | Required | Status |
|---|---|---|---|
| OS | Ubuntu 26.04.1 LTS, kernel 7.0 | Ubuntu 22.04/24.04 | untested OS; the 8-run check is the test |
| Open vSwitch | 3.7.1, ovsdb-server and ovs-vswitchd active, `openvswitch` module loaded | OVS | OK; bridge list and `netdev` datapath need root to inspect |
| Mininet | 2.3.0 (system Python 3.14, dist-packages) | 2.3.0 | OK, imports under Python 3.14 |
| Tools | iperf3 hping3 nmap tcpdump ethtool tc arp ping | same | all present |
| `campaign.py`/`testbed.py`/`host_tools.py` | run by root's `python3` = 3.14.4; compile and import (mininet, psutil 7.1.0) | `python3` | OK |
| Controller env | `.venv` (Python 3.10.22): ryu 4.34, eventlet **0.41.0**, numpy 2.0.2, pandas 2.2.2, scikit-learn 1.6.1, xgboost 3.2.0, scipy 1.15.3, joblib 1.5.3, PyYAML 6.0.4, psutil 7.2.2, setuptools 57.5.0 | requirements_controller.txt: eventlet 0.41.4, rest equal | ML versions equal; eventlet patch-level differs (0.41.0 vs 0.41.4) |
| Ryu import fix | `ryu/app/wsgi.py` uses `getattr(eventlet.wsgi, 'ALREADY_HANDLED', None)`; `import ryu.app.wsgi` works; `ryu-manager 4.34` | README fix | OK (default `None` instead of `[]`; only the websocket path uses it, the controller uses REST) |
| Model | `live_xgboost.joblib` loads in `.venv` with warnings as errors: no version warning; pipeline `p`,`m`; predicts recorded live flows (accuracy 0.9995 on the first 2,000 rows, training data, a load check only) | same versions | OK |
| `compare_fixes.py` | needs scipy: absent in system Python 3.14, present in `.venv` | — | run it with `.venv/bin/python` |
| `sudo` | needs an interactive password | root | the user has to start the privileged stages |
| Power | on AC; sleep inhibited with `systemd-inhibit` during runs | no sleep | OK |

## Code audit
* **Fix 1 (`IASH_ML_CONFIRM`)**: a counter per (switch, flow) counts consecutive polls with P(attack) ≥ 0.5 and resets to 0 on a
  negative poll; an `ml_anomaly` hit is added only if no rule/policy hit exists and the counter ≥ K. Rule and policy detections
  are not delayed. The counter is cleared on every `/reset` (each run). K = 1 reproduces the old behaviour exactly.
* **Fix 2 (`IASH_SHARE_ROLLBACK`)**: with 1, a peer's `rollback` carries the rules to withdraw; the receiving controller deletes
  them, adds its own rules on that source, and stops ML-only blocking of that source. In `verdict()`, if a failed client is blocked
  by a rule a peer issued, a `peer_withdrawal` rollback is queued. With 0, `remote()` receives `rollback` with an empty withdraw
  list and deletes nothing, as in the earlier campaigns.
* Minor: every `peer_withdrawal` job has id 4000; it is not stored in the incident list, so it does not affect verdicts or counts.
* `campaign.py` sets `IASH_ML_CONFIRM=1, IASH_SHARE_ROLLBACK=0` and then the arm's value before every testbed is built,
  so the `peers` campaign runs with K = 1 and the `confirm` campaign with sharing off.
* Seeds: traffic seed = `rep*1000 + len(attack)` (deterministic; the `hash()` variant is disabled).
* Run counts (enumerated from `campaign.py` itself):
  * `confirm`: 200 = per K: 8 sw 34 (10 UDP + 4 reps x 6 other attacks), 50/75/100 sw 22 each (10 UDP + 2 x 6).
  * `peers`: 80 = 50 switches x {2, 4} controllers x {0, 1} x (10 wrong-block + 10 with 200 new flows/s).
  * `IASH_REPS=1 peers`: 8.
* Restart: finished runs (lines without `error`) are skipped; a crash writes an `error` line, closes the testbed and tries the
  run once more at once. Error lines are kept and will be reported.

## Isolation
* Hosts live in Mininet network namespaces with 10.0.0.0/8 addresses; links join only Mininet switches and hosts. No physical
  interface, NAT or root-namespace route is attached. Switches use `failMode=secure`, userspace datapath.
* Controllers listen on 127.0.0.1:6653–6656 (OpenFlow) and 127.0.0.1:8090–8093 (REST); these ports are free.
* `sysctl` and `tc` calls run inside host namespaces (per-namespace settings). IP forwarding of the host is 0 and is not changed.
* Files: `/tmp/iash` (does not exist yet), the two new JSONL files, logs in this folder.

## Problems that need the user's decision
1. **`cleanup.sh` kills every `iperf3` process.** A system service `iperf3.service` (pid 2125, user `iperf3`, `Restart=always`)
   is running. `cleanup.sh` runs at every testbed build and close (about 25 times), so it would kill this service each time.
   Systemd restarts it, but can hit its start limit and leave it failed. The task forbids stopping processes it did not start.
2. **Root is needed and `sudo` needs a password**, so I cannot start the campaigns myself.
3. **Open vSwitch bridges cannot be listed without root.** `cleanup.sh` deletes every bridge named `s<number>`; none are
   visible as `s<N>-eth` links, but this must be confirmed with `sudo ovs-vsctl list-br`.
4. eventlet 0.41.0 instead of 0.41.4, and Ubuntu 26.04 instead of 22.04/24.04: no change proposed; the check run tests them.

## Decisions of the user (2026-12-15)
* `sudo ovs-vsctl list-br`, run by the user: no bridges exist.
* `iperf3.service` stopped by the user for the campaigns (`systemctl is-active iperf3` = inactive). Restart it afterwards.
* Kept as found, and to be stated as differences from the documented environment:
  * OS Ubuntu 26.04.1 LTS, kernel 7.0 (README: 22.04 or 24.04).
  * eventlet 0.41.0 in the controller environment (`requirements_controller.txt`: 0.41.4).
  * The Ryu import fix uses `None` instead of `[]` as the fallback for `ALREADY_HANDLED`.
  * `campaign.py` and `testbed.py` run under the system Python 3.14.4 (root `python3`); controllers under Python 3.10.22.
  * Machine: 12 logical CPUs, 30 GiB RAM (the pilot in the task used 2 cores); times are not comparable with Testbed B.
* The 8-run check writes to `part23_repro/check_peers.jsonl`, not `/tmp/check.jsonl`. It is not reported or counted.

## What cleanup.sh can touch (checked again before the check run)
* Processes whose command line contains `ryu-manager` or `host_tools.py`, processes named exactly `hping3` or `iperf3`,
  and Mininet shells (`mininet:` in the command line). None was running (only the checking shell itself matched).
  Consequence: no command containing the strings `ryu-manager` or `host_tools.py` may run on the machine during the campaigns.
* OVS bridges named `s<number>`: none exist. Links named `s<number>-eth<number>`: none exist.
  Host interfaces are `lo enp46s0 wlp45s0 wlx002e2d003ac9`; none matches.
