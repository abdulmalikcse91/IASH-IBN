#!/usr/bin/env python3
"""Extra checks for the supplementary stages mlonly8 / mlonly100 (in addition to validate_stage.py).

usage: validate_mlonly.py <campaign_mlonly_*.jsonl> <switches> <expected_runs>
Every run line: mode ml_only_verified, the expected size and one controller, K in {1, 3}, no incident of a
traffic-rule type (icmp_flood, syn_flood, udp_flood, port_scan, unauthorized_access: proof that those detectors were off
in the live run), and every (attack, rep) present with both K. Error lines are counted and reported, never hidden.
Exit 0 only if every check passes."""
import json, sys
from collections import defaultdict

f, n, want = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
RULE = {"icmp_flood", "syn_flood", "udp_flood", "port_scan", "unauthorized_access"}
bad, ok, err, P = [], {}, 0, defaultdict(set)
for k, l in enumerate(open(f), 1):
    r = json.loads(l)
    if r.get("error"): err += 1; continue
    ok[r["_key"]] = r; tag = f"line {k} (K{r.get('ml_confirm')} {r['attack']} rep{r['rep']})"
    if r["mode"] != "ml_only_verified": bad.append(f"{tag}: mode {r['mode']}")
    if r["switches"] != n or r["controllers"] != 1: bad.append(f"{tag}: {r['switches']} switches, {r['controllers']} controllers")
    if r["ml_confirm"] not in (1, 3) or r["share_rollback"] != 0: bad.append(f"{tag}: K {r['ml_confirm']} share {r['share_rollback']}")
    t = sorted({i["type"] for i in r["_inc"]} & RULE)
    if t: bad.append(f"{tag}: traffic-rule incident types present {t}")
    P[(r["attack"], r["rep"])].add(r["ml_confirm"])
unpaired = sorted(k for k, v in P.items() if v != {1, 3})
if unpaired: bad.append(f"unpaired (attack, rep): {unpaired}")
if len(ok) != want: bad.append(f"{len(ok)} distinct successful runs, expected {want}")
print(f"successful runs {len(ok)} of {want}, error lines {err}, pairs {len(P) - len(unpaired)}")
print("PASS" if not bad else "FAIL:\n  " + "\n  ".join(bad)); sys.exit(0 if not bad else 1)
