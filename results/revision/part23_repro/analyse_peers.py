#!/usr/bin/env python3
"""Direct analysis of campaign_peers.jsonl for PART3_RESULTS.md. Reads only the raw JSONL; writes peers_analysis.json.

usage: analyse_peers.py <campaign_peers.jsonl> <out.json>
Groups: controllers (2, 4) x scenario (wrong block injected, 200 new flows/s); arms: share_rollback 0 / 1; 10 runs each.
Pairs: the two arms of a group with the same repetition number use the same traffic seed (rep*1000 + len(attack)),
so they are paired by rep. Binary outcomes: counts with Wilson 95 % CI, two-sided Fisher (unpaired, as compare_fixes.py)
and exact McNemar on the paired discordant runs. Times: mean, SD, t-based 95 % CI, median, and Wilcoxon signed-rank on
the pairs where both arms have a value. Nothing is filtered: every run of the file is counted.
"""
import json, math, sys
from collections import defaultdict
import numpy as np
from scipy.stats import binomtest, fisher_exact, t as tdist, wilcoxon, mannwhitneyu

sys.path.insert(0, __file__.rsplit("/results/", 1)[0] + "/revision")
import fixes_ext as X

ATT = X.ATT
f, out = sys.argv[1], sys.argv[2]
lines = [json.loads(l) for l in open(f)]
runs = [r for r in lines if not r.get("error")]
O = dict(file=f, lines=len(lines), error_lines=len(lines) - len(runs), unique_keys=len({r["_key"] for r in runs}),
         attempts={str(a): sum(r["attempt"] == a for r in runs) for a in (1, 2)})


def wilson(k, n, z=1.959964):
    p = k / n; d = 1 + z * z / n; c = p + z * z / 2 / n; h = z * math.sqrt(p * (1 - p) / n + z * z / 4 / n / n); return [max(0, (c - h) / d), min(1, (c + h) / d)]


def desc(v):
    v = [x for x in v if x is not None]
    if not v: return dict(n=0)
    a = np.array(v, float); n = len(a); m = float(a.mean()); sd = float(a.std(ddof=1)) if n > 1 else None
    ci = [m - tdist.ppf(.975, n - 1) * sd / math.sqrt(n), m + tdist.ppf(.975, n - 1) * sd / math.sqrt(n)] if n > 1 else None
    return dict(n=n, mean=m, sd=sd, ci95=ci, median=float(np.median(a)), min=float(a.min()), max=float(a.max()))


def per_run(r):
    o = X.outcomes(r); inc = r["_inc"]
    legit_inc = [i for i in inc if i["src"] not in (ATT, "*")]
    att_inc = [i for i in inc if i["src"] in (ATT, "*")]
    rules = r.get("gt2_legit_rule_switches", {})
    d = dict(rep=r["rep"], restored=o["restored"], target=o["target_client_restored"], all_legit=o["all_legit_restored"],
             legit_rule_left=o["legit_rule_left"], c1_rule_switches=rules.get(X.C1, 0),
             other_legit_rule_hosts=sorted(k for k in rules if k != X.C1), other_legit_rule_switches=sum(v for k, v in rules.items() if k != X.C1),
             premature=o["premature_ml_block"], ml_legit_after_t0=o["ml_block_legit_after_t0"],
             collateral_hosts=sorted({i["src"] for i in legit_inc if i.get("history") and not X.injected(i, r)}),
             legit_blocked_source=any(h["action"] in ("block_source", "isolate_host") for i in legit_inc for h in i["history"]),
             declared=r["declared"], false_closure=r["declared"] == "recovered" and not r["gt_recovered"],
             recovery_s=r["recovery_ms"] / 1e3 if r.get("recovery_ms") else None,
             reach={k: v for k, v in r["gt2_reach"].items() if not k.endswith("_error")}, probe_errors={k: v for k, v in r["gt2_reach"].items() if k.endswith("_error")},
             loss_pct=r.get("loss_pct"), throughput_mbps=r.get("throughput_mbps"), rtt_ms=r.get("rtt_ms"),
             contained=bool(r["gt_contained"]), service=bool(r["gt_service"]), Pr=r["Pr"], rounds=r.get("rounds"),
             escalated=r["declared"] == "escalated", n_incidents=r["n_incidents"], assur_checks=r["assur_checks"],
             attacker_rule_switches=r.get("gt2_rules_attacker_switches"), switches_up=r["switches_up"], foreign=r["foreign"],
             ctl_cpu=r.get("ctl_cpu"), pin_rate=r.get("pin_rate"), gt2_ms=r.get("gt2_ms"))
    if r["fault"]:
        d.update(injected=o["wrong_block_injected"], by_classifier=o["wrong_block_by_classifier"])
    else:
        lat = [(i["t_detect"] - r["t0"]) * 1e3 for i in att_inc[:1]]
        d.update(attacker_detected=bool(att_inc), detect_ms=lat[0] if lat and lat[0] >= 0 else None, detect_ms_negative=bool(lat and lat[0] < 0),
                 attacker_contained=bool(r["gt_contained"]), post_pps=r.get("post_pps"), pre_pps=r.get("pre_pps"))
    return d


G = defaultdict(lambda: defaultdict(dict))
for r in runs:
    g = f"{r['controllers']} controllers, {'wrong block injected' if r['fault'] else '200 new flows/s'}"
    G[g][r["share_rollback"]][r["rep"]] = per_run(r)
O["groups"] = {}
BIN = ["restored", "target", "all_legit", "legit_rule_left", "premature", "ml_legit_after_t0", "legit_blocked_source", "false_closure", "escalated",
       "contained", "service", "injected", "by_classifier", "attacker_detected", "attacker_contained", "detect_ms_negative"]
NUM = ["recovery_s", "loss_pct", "throughput_mbps", "rtt_ms", "detect_ms", "c1_rule_switches", "other_legit_rule_switches", "Pr", "ctl_cpu", "pin_rate", "gt2_ms", "post_pps"]
for g in sorted(G):
    A = G[g]; E = O["groups"][g] = dict(n={str(s): len(A[s]) for s in A}, reps={str(s): sorted(A[s]) for s in A}, runs={str(s): A[s] for s in A})
    reps = sorted(set(A[0]) & set(A[1]))
    for k in BIN:
        if k not in next(iter(A[0].values())): continue
        e = {}
        for s in (0, 1):
            v = [bool(A[s][q][k]) for q in sorted(A[s])]; e[str(s)] = dict(k=sum(v), n=len(v), ci95=wilson(sum(v), len(v)))
        x, y = e["0"], e["1"]; e["fisher_p"] = float(fisher_exact([[x["k"], x["n"] - x["k"]], [y["k"], y["n"] - y["k"]]])[1])
        b = sum(bool(A[0][q][k]) and not A[1][q][k] for q in reps); c = sum(not A[0][q][k] and bool(A[1][q][k]) for q in reps)
        e["paired"] = dict(pairs=len(reps), only_share0=b, only_share1=c, mcnemar_exact_p=float(binomtest(b, b + c, .5).pvalue) if b + c else 1.0)
        E[k] = e
    for k in NUM:
        if k not in next(iter(A[0].values())): continue
        e = {str(s): desc([A[s][q][k] for q in sorted(A[s])]) for s in (0, 1)}
        pr = [(A[0][q][k], A[1][q][k]) for q in reps if A[0][q][k] is not None and A[1][q][k] is not None]
        if len(pr) >= 1:
            dd = [b - a for a, b in pr]; e["paired_diff_share1_minus_share0"] = desc(dd)
            e["wilcoxon_p"] = float(wilcoxon([a for a, _ in pr], [b for _, b in pr]).pvalue) if len(pr) >= 2 and any(dd) else None
        u = [[A[s][q][k] for q in A[s] if A[s][q][k] is not None] for s in (0, 1)]
        e["mannwhitney_p"] = float(mannwhitneyu(*u).pvalue) if all(len(x) >= 2 for x in u) else None
        E[k] = e
json.dump(O, open(out, "w"), indent=1, default=str)
for g, E in O["groups"].items():
    print(f"\n## {g}  n={E['n']}")
    for k in BIN:
        if k in E: print(f"  {k:22s} share0 {E[k]['0']['k']:2d}/{E[k]['0']['n']}  share1 {E[k]['1']['k']:2d}/{E[k]['1']['n']}  Fisher {E[k]['fisher_p']:.3g}  McNemar {E[k]['paired']['mcnemar_exact_p']:.3g} (b={E[k]['paired']['only_share0']},c={E[k]['paired']['only_share1']})")
    for k in NUM:
        if k in E:
            s = lambda d: f"n={d['n']}" + (f" mean={d['mean']:.3f} sd={d['sd'] if d['sd'] is None else round(d['sd'],3)} ci={None if not d.get('ci95') else [round(x,3) for x in d['ci95']]} med={d['median']:.3f} [{d['min']:.3f},{d['max']:.3f}]" if d['n'] else "")
            print(f"  {k:22s} share0 {s(E[k]['0'])}\n  {'':22s} share1 {s(E[k]['1'])}  wilcoxon={E[k].get('wilcoxon_p')} mwu={E[k]['mannwhitney_p']}")
