#!/usr/bin/env python3
"""Direct paired analysis of campaign_confirm.jsonl (Part 2: K = 1 versus K = 3) for PART2_RESULTS.md.

usage: analyse_confirm.py <campaign_confirm.jsonl> <out.json>
Reads only the raw JSONL (and fixes_ext.py for the shared outcome definitions). Nothing is filtered or dropped.

Pairs: a run with K = 1 and a run with K = 3 with the same (switches, attack, rep) use the same traffic seed
(rep*1000 + len(attack)) and the same testbed size: 100 pairs.
Binary outcomes: k/n with Wilson 95 % CI per arm; risk difference K3 - K1 with Newcombe hybrid-score 95 % CI (unpaired);
paired: discordant counts b (only K1) and c (only K3), exact McNemar p, conditional odds ratio c/b; two-sided Fisher (unpaired).
Continuous: n, mean, SD, t-based 95 % CI, median, range per arm; on the pairs with both values: mean paired difference
(K3 - K1) with t-based 95 % CI, Hodges-Lehmann median of differences, Wilcoxon signed-rank p and the matched-pairs
rank-biserial correlation r (effect size, -1..1; positive = larger with K = 3).
Definitions:
  legit_restricted / legit_blocked / false_closure / restored : exactly as compare_fixes.py
  all_legit_restored, legit_rule_left, premature/after-t0 classifier blocks : as fixes_ext.py (post-run instrumentation)
  detected: an incident against the attacker (or '*' for policy drift); detect_ms: its detection time, >= 0 only
  first_detector: type of that first incident (rule/policy detector or 'ml_anomaly')
"""
import json, math, sys
from collections import defaultdict
import numpy as np
from scipy.stats import binomtest, fisher_exact, t as tdist, wilcoxon, rankdata

sys.path.insert(0, __file__.rsplit("/results/", 1)[0] + "/revision")
import fixes_ext as X

f, out = sys.argv[1], sys.argv[2]
lines = [json.loads(l) for l in open(f)]
runs = [r for r in lines if not r.get("error")]
ATT = X.ATT
O = dict(file=f, lines=len(lines), error_lines=len(lines) - len(runs), unique_keys=len({r["_key"] for r in runs}),
         attempts={str(a): sum(r["attempt"] == a for r in runs) for a in (1, 2)})


def wilson(k, n, z=1.959964):
    if n == 0: return None
    p = k / n; d = 1 + z * z / n; c = p + z * z / 2 / n; h = z * math.sqrt(p * (1 - p) / n + z * z / 4 / n / n); return [max(0, (c - h) / d), min(1, (c + h) / d)]


def newcombe(k1, n1, k2, n2):
    """CI of p2 - p1 (Newcombe 1998, method 10, hybrid score)."""
    p1, p2 = k1 / n1, k2 / n2; l1, u1 = wilson(k1, n1); l2, u2 = wilson(k2, n2); d = p2 - p1
    return [d - math.sqrt((p2 - l2) ** 2 + (u1 - p1) ** 2), d + math.sqrt((u2 - p2) ** 2 + (p1 - l1) ** 2)]


def desc(v):
    v = [x for x in v if x is not None]
    if not v: return dict(n=0)
    a = np.array(v, float); n = len(a); m = float(a.mean()); sd = float(a.std(ddof=1)) if n > 1 else None
    ci = [m - tdist.ppf(.975, n - 1) * sd / math.sqrt(n), m + tdist.ppf(.975, n - 1) * sd / math.sqrt(n)] if n > 1 else None
    return dict(n=n, mean=m, sd=sd, ci95=ci, median=float(np.median(a)), min=float(a.min()), max=float(a.max()))


def paired_num(x, y):
    """x = K1 values, y = K3 values, same pairs."""
    d = np.array(y, float) - np.array(x, float); n = len(d)
    if n == 0: return None
    o = dict(pairs=n, mean_diff=desc(list(d)))
    w = [(a + b) / 2 for i, a in enumerate(d) for b in d[i:]]; o["hodges_lehmann"] = float(np.median(w))
    nz = d[d != 0]
    if len(nz) >= 1:
        rk = rankdata(np.abs(nz)); rp, rm = rk[nz > 0].sum(), rk[nz < 0].sum(); o["rank_biserial"] = float((rp - rm) / (rp + rm))
        o["wilcoxon_p"] = float(wilcoxon(nz).pvalue) if len(nz) >= 1 else None
    else: o["rank_biserial"] = 0.0; o["wilcoxon_p"] = None
    return o


def per_run(r):
    o = X.outcomes(r); inc = r["_inc"]
    L = [i for i in inc if i["src"] not in (ATT, "*")]
    own = [i for i in inc if i["src"] in (ATT, "*")]
    restricted = any(i["history"] for i in L); blocked = any(h["action"] in ("block_source", "isolate_host") for i in L for h in i["history"])
    restored = bool(r["gt_recovered"]); declared = r["declared"]
    if r["attack"] == "intent_policy_violation" and r["n_incidents"] == 0 and r["_inc"] and r["foreign"] == 0 and r["gt_contained"] and r["gt_service"]:
        restored, declared = True, "recovered"                     # same correction as compare_fixes.py / analyse.py
    det = (own[0]["t_detect"] - r["t0"]) * 1e3 if own else None
    return dict(
        restored=restored, false_closure=declared == "recovered" and not restored, legit_restricted=restricted, legit_blocked=blocked,
        all_legit=o["all_legit_restored"], target_c1=o["target_client_restored"], legit_rule_left=o["legit_rule_left"],
        premature=o["premature_ml_block"], ml_legit_after_t0=o["ml_block_legit_after_t0"],
        legit_hosts_mitigated=len({i["src"] for i in L if i["history"]}), legit_rule_switches=sum(r["gt2_legit_rule_switches"].values()),
        detected=bool(own), first_detector=own[0]["type"] if own else None, ml_first=bool(own) and own[0]["type"] == "ml_anomaly",
        detect_ms=det if det is not None and det >= 0 else None, detect_negative=det is not None and det < 0,
        contained=bool(r["gt_contained"]), service=bool(r["gt_service"]), escalated=declared == "escalated", declared=declared,
        recovery_s=r["recovery_ms"] / 1e3 if r.get("recovery_ms") else None, mitigate_ms=r.get("mitigate_ms"),
        loss_pct=r.get("loss_pct"), throughput_mbps=r.get("throughput_mbps"), rtt_ms=r.get("rtt_ms"),
        ctl_cpu=r.get("ctl_cpu"), ctl_mem_mb=r.get("ctl_mem_mb"), ovs_cpu=r.get("ovs_cpu"), pin_rate=r.get("pin_rate"),
        n_incidents=r["n_incidents"], false_incidents=r["false_incidents"], post_pps=r.get("post_pps"), gt2_ms=r.get("gt2_ms"),
        reach_fail=sorted(k for k, v in r["gt2_reach"].items() if v is False), probe_errors={k: v for k, v in r["gt2_reach"].items() if k.endswith("_error")},
        attacker_rule_switches=r.get("gt2_rules_attacker_switches"), switches_up=r["switches_up"], switches=r["switches"])


BIN = ["restored", "false_closure", "legit_restricted", "legit_blocked", "all_legit", "target_c1", "legit_rule_left", "premature",
       "ml_legit_after_t0", "detected", "ml_first", "detect_negative", "contained", "service", "escalated"]
NUM = ["detect_ms", "recovery_s", "mitigate_ms", "loss_pct", "throughput_mbps", "rtt_ms", "ctl_cpu", "ctl_mem_mb", "ovs_cpu", "pin_rate",
       "legit_hosts_mitigated", "legit_rule_switches", "n_incidents", "gt2_ms"]

P = {}                                                           # (switches, attack, rep) -> {K: run}
for r in runs: P.setdefault((r["switches"], r["attack"], r["rep"]), {})[r["ml_confirm"]] = per_run(r)
O["pairs_total"] = len(P); O["pairs_complete"] = sum(set(v) == {1, 3} for v in P.values())
O["pairs_by_size"] = {str(n): sum(1 for k in P if k[0] == n) for n in sorted({k[0] for k in P})}


def compare(keys):
    E = {}; pr = [P[k] for k in keys if set(P[k]) == {1, 3}]
    E["pairs"] = len(pr)
    for b in BIN:
        x = [p[1][b] for p in pr]; y = [p[3][b] for p in pr]; k1, k3, n = sum(x), sum(y), len(pr)
        bb = sum(a and not c for a, c in zip(x, y)); cc = sum(c and not a for a, c in zip(x, y))
        E[b] = {"K1": dict(k=k1, n=n, ci95=wilson(k1, n)), "K3": dict(k=k3, n=n, ci95=wilson(k3, n)), "risk_diff_K3_minus_K1": (k3 - k1) / n,
                "risk_diff_ci95": newcombe(k1, n, k3, n), "fisher_p": float(fisher_exact([[k1, n - k1], [k3, n - k3]])[1]),
                "paired": dict(only_K1=bb, only_K3=cc, mcnemar_exact_p=float(binomtest(bb, bb + cc, .5).pvalue) if bb + cc else 1.0,
                               conditional_OR_K3_vs_K1=(cc / bb) if bb else (None if not cc else float("inf")))}
    for v in NUM:
        x = [p[1][v] for p in pr]; y = [p[3][v] for p in pr]; both = [(a, c) for a, c in zip(x, y) if a is not None and c is not None]
        E[v] = {"K1": desc(x), "K3": desc(y), "paired": paired_num([a for a, _ in both], [c for _, c in both]) if both else None}
    E["first_detector"] = {f"K{K}": dict(sorted(((str(t), sum(p[K]["first_detector"] == t for p in pr)) for t in {p[K]["first_detector"] for p in pr}))) for K in (1, 3)}
    return E


sizes = sorted({k[0] for k in P}); attacks = sorted({k[1] for k in P})
O["by_size"] = {str(n): compare([k for k in P if k[0] == n]) for n in sizes}
O["by_attack"] = {a: compare([k for k in P if k[1] == a]) for a in attacks}
O["by_size_attack"] = {f"{n}|{a}": compare([k for k in P if k[0] == n and k[1] == a]) for n in sizes for a in attacks}
O["all"] = compare(list(P))
O["runs"] = {f"{k[0]}|{k[1]}|{k[2]}": {f"K{K}": v for K, v in P[k].items()} for k in sorted(P)}
json.dump(O, open(out, "w"), indent=1, default=str)
print(json.dumps({k: O[k] for k in ("lines", "error_lines", "unique_keys", "attempts", "pairs_total", "pairs_complete", "pairs_by_size")}))
