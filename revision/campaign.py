#!/usr/bin/env python3
"""Run one live campaign and append one JSON line per run. Safe to restart.

usage: campaign.py <main|partial|faults|scale|load|multi|noml|confirm|peers|mlonly8|mlonly100|push> <output.jsonl> [model.joblib]"""
import json, os, sys, time, traceback
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from testbed import *
what, out = sys.argv[1], sys.argv[2]; model = sys.argv[3] if len(sys.argv) > 3 else ""
AT = ["icmp_flood", "syn_flood", "udp_flood", "port_scan", "unauthorized_access", "intent_policy_violation", "repetition"]
J = []                                             # (testbed key, run kwargs)
if what == "main":
    J = [((8, 1), dict(attack=a, mode=m, rep=r)) for r in range(1, 11) for a in AT for m in ("normal", "none", "detect_only", "hybrid", "full")]
elif what == "partial":
    J = [((8, 1), dict(attack=a, mode=m, rep=r)) for r in range(1, 6) for a in AT for m in ("rule_only", "ml_only")]
elif what == "faults":
    J = [((8, 1), dict(attack="udp_flood", mode=m, rep=r, fault=f)) for r in range(1, 11)
         for f in ("silent_rule_loss", "persistent_rule_loss", "rogue_override", "cookie_spoofed_rule", "false_positive_block", "switch_outage_transient", "switch_outage_permanent") for m in ("hybrid", "full")]
elif what == "scale":
    for n in (4, 8, 12, 25, 50, 75, 100):
        J += [((n, 1), dict(attack="udp_flood", mode="full", rep=r)) for r in range(1, 11)]
        J += [((n, 1), dict(attack=a, mode="full", rep=r)) for r in (1, 2) for a in AT if a != "udp_flood"]
        J += [((n, 1), dict(attack="udp_flood", mode="full", rep=r, scope="edge")) for r in range(1, 6)]
elif what == "load":
    J = [((50, 1), dict(attack="udp_flood", mode="full", rep=r, storm=s, tmax=40)) for s in (0, 50, 100, 200, 400) for r in range(1, 9)]
elif what == "multi":
    J = [((50, c), dict(attack="udp_flood", mode="full", rep=r, storm=200, tmax=40)) for c in (1, 2, 4) for r in range(1, 9)]
elif what == "noml":                              # control for the collateral damage: classifier disabled
    model = ""
    J = [((100, 1), dict(attack="udp_flood", mode="full", rep=r)) for r in range(1, 11)] + [((100, 1), dict(attack=a, mode="full", rep=r)) for r in (1, 2) for a in AT if a != "udp_flood"]
elif what == "confirm":                           # fix 1: ML-only verdicts act after K positive polls in a row; K = 1 is the paired control
    for lo, hi in ((1, 5), (6, 10)):
        for n in (8, 50, 75, 100):
            for K in ("1", "3"):
                e = dict(IASH_ML_CONFIRM=K)
                J += [((n, 1, e), dict(attack="udp_flood", mode="full", rep=r)) for r in range(lo, hi + 1)]
                J += [((n, 1, e), dict(attack=a, mode="full", rep=r)) for r in (lo, lo + 1) for a in AT if a != "udp_flood" if lo == 1 or n == 8]
elif what == "peers":                             # fix 2: controllers share withdrawals; 0 is the paired control
    for lo, hi in ((1, 5), (6, 10)):
        for c in (2, 4):
            for s in ("0", "1"):
                e = dict(IASH_SHARE_ROLLBACK=s)
                J += [((50, c, e), dict(attack="udp_flood", mode="full", rep=r, fault="false_positive_block")) for r in range(lo, hi + 1)]
                J += [((50, c, e), dict(attack="udp_flood", mode="full", rep=r, storm=200, tmax=40)) for r in range(lo, hi + 1)]
elif what in ("mlonly8", "mlonly100"):           # supplementary: classifier the only traffic detector, K = 1 (paired control) vs K = 3
    # mode ml_only_verified = full without the traffic-rule detectors (see iash_controller.py); seeds as in every stage
    # (rep * 1000 + len(attack)), so the K = 1 and K = 3 run of a pair see the same traffic.
    # Order counterbalanced (ABBA): blocks alternate which arm runs first, so each arm runs first in half of the pairs
    # (8 switches: 18 K1-first / 17 K3-first, rep 5 split by attack; 100 switches: 7 / 7) and both arms have the same
    # mean position in the run sequence. Consecutive blocks with the same K share one testbed.
    if what == "mlonly8":
        n = 8; blocks = [((1,), AT, "13"), ((2,), AT, "31"), ((3,), AT, "13"), ((4,), AT, "31"), ((5,), AT[:4], "13"), ((5,), AT[4:], "31")]
    else:
        n = 100; blocks = [((1,), AT, "13"), ((2,), AT, "31")]
    for reps, atts, first in blocks:
        for K in first:
            J += [((n, 1, dict(IASH_ML_CONFIRM=K)), dict(attack=a, mode="ml_only_verified", rep=r)) for r in reps for a in atts]
elif what == "push":
    with open(out, "a") as F:
        for n in (8, 50, 100):
            T = Testbed(n, n_hosts=max(8, n // 5))
            for r in range(30):
                for k in (1, 8, 24, 48, 96):
                    for b in (True, False):
                        T.api(0, "/reset", dict(mode="none")); time.sleep(.25)
                        F.write(json.dumps(dict(T.api(0, "/push", dict(k=k, batched=b), to=60), rep=r)) + "\n"); F.flush()
            T.close(); print("push", n, flush=True)
    sys.exit()
if os.environ.get("IASH_REPS"): J = [j for j in J if j[1]["rep"] <= int(os.environ["IASH_REPS"])]   # short check
key = lambda t, k: json.dumps([t, k], sort_keys=True)
done = set()
if os.path.exists(out):
    for l in open(out):
        d = json.loads(l)
        if not d.get("error"): done.add(d["_key"])
T = cur = None
with open(out, "a") as F:
    for n, (t, k) in enumerate(J):
        if key(t, k) in done: continue
        for attempt in (1, 2):
            try:
                if t != cur:
                    if T: T.close()
                    os.environ.update({**dict(IASH_ML_CONFIRM="1", IASH_SHARE_ROLLBACK="0"), **(t[2] if len(t) > 2 else {})})
                    T = Testbed(t[0], controllers=t[1], model=model); cur = t
                r = T.run(**k); r["_key"] = key(t, k); r["attempt"] = attempt; r.update(ml_confirm=int(os.environ["IASH_ML_CONFIRM"]), share_rollback=int(os.environ["IASH_SHARE_ROLLBACK"]))
                F.write(json.dumps(r, default=str) + "\n"); F.flush()
                print(n + 1, len(J), t, {a: b for a, b in k.items()}, r["declared"], r["gt_recovered"], round(r.get("recovery_ms") or 0), flush=True); break
            except Exception as e:
                traceback.print_exc(); cur = None; F.write(json.dumps(dict(error=repr(e), _key=key(t, k), attempt=attempt)) + "\n"); F.flush()
                try: T and T.close()
                except Exception: pass
                T = None
if T: T.close()
