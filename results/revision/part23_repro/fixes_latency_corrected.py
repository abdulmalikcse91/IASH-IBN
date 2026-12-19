#!/usr/bin/env python3
"""Separate corrected latency analysis next to the unchanged fixes.json.

usage: fixes_latency_corrected.py <results_dir> <out.json>
compare_fixes.py averages the record field detect_ms (first attacker incident minus t0) including negative values,
i.e. detections stamped before the scenario started.  A negative value is not a latency.  For every group of fixes.json
this script reports, side by side: the original statistics (read from fixes.json, unchanged), the statistics over
detect_ms >= 0 only (n, mean, SD, median, max, t-based 95 % CI), and the excluded runs listed one by one.
Groups and arms are formed exactly as in compare_fixes.py.  fixes.json is only read."""
import json, math, sys
from collections import defaultdict
from scipy.stats import t as tdist, mannwhitneyu

R, out = sys.argv[1], sys.argv[2]; F = json.load(open(f"{R}/fixes.json"))


def load(name):
    D = {}
    for l in open(f"{R}/{name}"):
        r = json.loads(l)
        if not r.get("error"): D[r["_key"]] = r
    return list(D.values())


def desc(v):
    if not v: return dict(n=0)
    n = len(v); m = sum(v) / n; s = sorted(v)
    sd = math.sqrt(sum((x - m) ** 2 for x in v) / (n - 1)) if n > 1 else None
    h = tdist.ppf(.975, n - 1) * sd / math.sqrt(n) if n > 1 else None
    return dict(n=n, mean=m, sd=sd, ci95=[m - h, m + h] if h is not None else None, median=s[n // 2], max=s[-1])


G = {"confirm_by_size": defaultdict(lambda: defaultdict(list)), "confirm_by_attack": defaultdict(lambda: defaultdict(list)), "peers": defaultdict(lambda: defaultdict(list))}
for r in load("campaign_confirm.jsonl"):
    G["confirm_by_size"][str(r["switches"])]["before" if r["ml_confirm"] == 1 else "after"].append(r)
    G["confirm_by_attack"][r["attack"]]["before" if r["ml_confirm"] == 1 else "after"].append(r)
for r in load("campaign_peers.jsonl"):
    g = f"{r['controllers']} controllers, {'wrong block injected' if r['fault'] else '200 new flows/s'}"
    G["peers"][g]["after" if r["share_rollback"] else "before"].append(r)

O = dict(note="original = fixes.json as written by compare_fixes.py (unchanged); corrected = detect_ms >= 0 only", groups={})
for name, groups in G.items():
    for g, arms in groups.items():
        E = {}
        for arm, L in arms.items():
            v = [r["detect_ms"] for r in L if r.get("detect_ms") is not None]
            E[arm] = dict(original=F[name][g][arm]["detect_ms"], corrected=desc([x for x in v if x >= 0]),
                          runs=len(L), no_detection=sum(1 for r in L if r.get("detect_ms") is None),
                          excluded_negative=[dict(switches=r["switches"], attack=r["attack"], rep=r["rep"], controllers=r["controllers"],
                                                  detect_ms=r["detect_ms"]) for r in L if r.get("detect_ms") is not None and r["detect_ms"] < 0])
            o = E[arm]["original"]
            if o and o["n"] != len(v): sys.exit(f"{name} {g} {arm}: fixes.json n {o['n']} differs from the records ({len(v)})")
        a = [x["detect_ms"] for x in arms["before"] if x.get("detect_ms") is not None and x["detect_ms"] >= 0]
        b = [x["detect_ms"] for x in arms["after"] if x.get("detect_ms") is not None and x["detect_ms"] >= 0]
        E["mann_whitney_p_corrected"] = float(mannwhitneyu(a, b)[1]) if a and b else None
        O["groups"][f"{name}|{g}"] = E
json.dump(O, open(out, "w"), indent=1)
print("| group | arm | original: n, mean (ms) | corrected (≥ 0): n, mean ± SD [95 % CI] | runs without detection | excluded negative values |\n|---|---|---|---|---|---|")
for k, E in O["groups"].items():
    for arm in ("before", "after"):
        e = E[arm]; o = e["original"]; c = e["corrected"]
        cc = f"{c['n']}, {c['mean']:.1f} ± {c['sd']:.1f} [{c['ci95'][0]:.1f}, {c['ci95'][1]:.1f}]" if c.get("n", 0) > 1 else (f"{c['n']}, {c['mean']:.1f}" if c.get("n") else "0")
        ex = "; ".join(f"{x['attack']} rep {x['rep']}: {x['detect_ms']:.1f}" for x in e["excluded_negative"]) or "—"
        print(f"| {k.replace('|', ' = ', 1)} | {arm} | {o['n']}, {o['mean']:.1f} | {cc} | {e['no_detection']} | {ex} |" if o else f"| {k} | {arm} | — | {cc} | {e['no_detection']} | {ex} |")
