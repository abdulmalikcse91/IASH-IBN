#!/usr/bin/env python3
"""Compare the two controller fixes with their paired controls.

usage: compare_fixes.py <results_dir>     reads campaign_confirm.jsonl and campaign_peers.jsonl, writes fixes.json"""
import json, math, os, sys
from collections import defaultdict
from scipy.stats import fisher_exact, mannwhitneyu
R = sys.argv[1]; ATT = "10.0.3.11"; O = {}


def load(n):
    if not os.path.exists(f"{R}/{n}"): return []
    D = {r["_key"]: r for r in map(json.loads, open(f"{R}/{n}")) if not r.get("error")}
    for r in D.values():
        L = [i for i in r["_inc"] if i["src"] not in (ATT, "*")]; r["restricted"] = any(i["history"] for i in L)
        r["blocked"] = any(h["action"] in ("block_source", "isolate_host") for i in L for h in i["history"])
        # same correction of the ground-truth flag as in analyse.py
        if r["attack"] == "intent_policy_violation" and r["n_incidents"] == 0 and r["_inc"] and r["foreign"] == 0 and r["gt_contained"] and r["gt_service"]:
            r.update(gt_recovered=True, declared="recovered")
    return list(D.values())


def ci(k, n, z=1.959964):
    p = k / n; d = 1 + z * z / n; c = p + z * z / 2 / n; h = z * math.sqrt(p * (1 - p) / n + z * z / 4 / n / n); return [max(0, (c - h) / d), min(1, (c + h) / d)]


def summary(L):
    n = len(L); s = {k: dict(k=sum(map(bool, v)), n=n, ci=ci(sum(map(bool, v)), n)) for k, v in dict(restored=[r["gt_recovered"] for r in L], contained=[r["gt_contained"] for r in L],
         false_closure=[r["declared"] == "recovered" and not r["gt_recovered"] for r in L], legit_restricted=[r["restricted"] for r in L], legit_blocked=[r["blocked"] for r in L]).items()}
    for k in ("recovery_ms", "detect_ms", "loss_pct", "ctl_cpu"):
        v = sorted(r[k] for r in L if r.get(k) is not None); s[k] = dict(n=len(v), mean=sum(v) / len(v), median=v[len(v) // 2], max=v[-1]) if v else None
    return s


def pair(name, groups, a, b, outcome):
    O[name] = {}
    for g, D in sorted(groups.items(), key=str):
        if a not in D or b not in D: continue
        x, y = summary(D[a]), summary(D[b]); t = lambda s: [s[outcome]["k"], s[outcome]["n"] - s[outcome]["k"]]; u = [[r["recovery_ms"] for r in D[q] if r.get("recovery_ms")] for q in (a, b)]
        O[name][str(g)] = dict(before=x, after=y, fisher_p=float(fisher_exact([t(x), t(y)])[1]), recovery_p=float(mannwhitneyu(*u)[1]) if all(u) else None)
        f = lambda s: f"restored {s['restored']['k']}/{s['restored']['n']}  legit restricted {s['legit_restricted']['k']}, blocked {s['legit_blocked']['k']}  false closures {s['false_closure']['k']}  recovery {(s['recovery_ms'] or {}).get('mean', 0) / 1e3:.2f} s  loss {(s['loss_pct'] or {}).get('mean', 0):.1f}%"
        print(f"{name} {g}\n  before: {f(x)}\n  after:  {f(y)}\n  Fisher p ({outcome}) = {O[name][str(g)]['fisher_p']:.2g}")


G = defaultdict(lambda: defaultdict(list)); C = defaultdict(lambda: defaultdict(list)); P = defaultdict(lambda: defaultdict(list))
for r in load("campaign_confirm.jsonl"): G[r["switches"]][r["ml_confirm"]].append(r); C[r["attack"]][r["ml_confirm"]].append(r)
for r in load("campaign_peers.jsonl"): P[f"{r['controllers']} controllers, {'wrong block injected' if r['fault'] else '200 new flows/s'}"][r["share_rollback"]].append(r)
pair("confirm_by_size", G, 1, 3, "legit_restricted"); pair("confirm_by_attack", C, 1, 3, "restored"); pair("peers", P, 0, 1, "restored")
json.dump(O, open(f"{R}/fixes.json", "w"), indent=1)
