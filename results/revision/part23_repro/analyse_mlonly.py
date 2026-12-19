#!/usr/bin/env python3
"""Paired analysis of the supplementary classifier-only campaigns (mode ml_only_verified, K = 1 vs K = 3), as fixed in
SUPPLEMENTARY_MLONLY_PLAN.md before any run.

usage: analyse_mlonly.py <campaign_mlonly_8sw.jsonl> <campaign_mlonly_100sw.jsonl> <out.json>
Reads only the raw JSONL files (and fixes_ext.py for the shared post-run outcome definitions). Nothing is dropped.
Pairs: (switches, attack, rep); both arms use the traffic seed rep*1000 + len(attack).
Statistics as in analyse_confirm.py (Part 2): Wilson 95 % CI per arm, Newcombe risk difference, exact McNemar on
discordant pairs, Fisher (unpaired); continuous: n, mean, SD, t 95 % CI, median, range; paired mean difference with t
95 % CI, Hodges-Lehmann, matched-pairs rank-biserial r, Wilcoxon signed-rank p.
Detection definitions (attacker = 10.0.3.11; '*' = policy drift, which has no source):
  detected_any       an incident against the attacker or a policy-drift incident
  detected_classifier an ml_anomaly incident against the attacker (classifier success)
  detected_drift     a policy_drift incident (reported separately, never a classifier success)
  missed             no incident against the attacker and no policy-drift incident
  detect_ms          first such incident minus t0; classifier_ms, drift_ms per detector; only values >= 0 enter
                     latency statistics, negative values are counted (detect_negative) and listed.
Execution order: the line order of each file is the execution order (one process, sequential runs); for each pair
'first' is the arm that ran first. Order effects: the paired difference K3 - K1 is compared between pairs with K1 first
and pairs with K3 first (Mann-Whitney for continuous; counts for binary), and each arm's runs are compared between first
and second position."""
import json, math, sys
from collections import defaultdict
import numpy as np
from scipy.stats import binomtest, fisher_exact, mannwhitneyu, t as tdist, wilcoxon, rankdata

sys.path.insert(0, __file__.rsplit("/results/", 1)[0] + "/revision")
import fixes_ext as X

ATT = X.ATT; files = sys.argv[1:3]; out = sys.argv[3]
O = dict(files={}, runs={})


def wilson(k, n, z=1.959964):
    if n == 0: return None
    p = k / n; d = 1 + z * z / n; c = p + z * z / 2 / n; h = z * math.sqrt(p * (1 - p) / n + z * z / 4 / n / n); return [max(0, (c - h) / d), min(1, (c + h) / d)]


def newcombe(k1, n1, k2, n2):
    p1, p2 = k1 / n1, k2 / n2; l1, u1 = wilson(k1, n1); l2, u2 = wilson(k2, n2); d = p2 - p1
    return [d - math.sqrt((p2 - l2) ** 2 + (u1 - p1) ** 2), d + math.sqrt((u2 - p2) ** 2 + (p1 - l1) ** 2)]


def desc(v):
    v = [x for x in v if x is not None]
    if not v: return dict(n=0)
    a = np.array(v, float); n = len(a); m = float(a.mean()); sd = float(a.std(ddof=1)) if n > 1 else None
    ci = [m - tdist.ppf(.975, n - 1) * sd / math.sqrt(n), m + tdist.ppf(.975, n - 1) * sd / math.sqrt(n)] if n > 1 else None
    return dict(n=n, mean=m, sd=sd, ci95=ci, median=float(np.median(a)), min=float(a.min()), max=float(a.max()))


def paired_num(x, y):
    d = np.array(y, float) - np.array(x, float); n = len(d)
    if n == 0: return None
    o = dict(pairs=n, mean_diff=desc(list(d)), hodges_lehmann=float(np.median([(a + b) / 2 for i, a in enumerate(d) for b in d[i:]])))
    nz = d[d != 0]
    if len(nz):
        rk = rankdata(np.abs(nz)); rp, rm = rk[nz > 0].sum(), rk[nz < 0].sum(); o["rank_biserial"] = float((rp - rm) / (rp + rm)); o["wilcoxon_p"] = float(wilcoxon(nz).pvalue)
    else: o["rank_biserial"] = 0.0; o["wilcoxon_p"] = None
    return o


def lat(inc, r):
    return None if inc is None else (inc["t_detect"] - r["t0"]) * 1e3


def per_run(r, pos):
    o = X.outcomes(r); inc = r["_inc"]
    L = [i for i in inc if i["src"] not in (ATT, "*")]; own = [i for i in inc if i["src"] in (ATT, "*")]
    ml = [i for i in inc if i["src"] == ATT and i["type"] == "ml_anomaly"]; dr = [i for i in inc if i["type"] == "policy_drift"]
    restored = bool(r["gt_recovered"]); declared = r["declared"]
    if r["attack"] == "intent_policy_violation" and r["n_incidents"] == 0 and r["_inc"] and r["foreign"] == 0 and r["gt_contained"] and r["gt_service"]:
        restored, declared = True, "recovered"                     # same correction as compare_fixes.py
    d_any, d_ml, d_dr = lat(own[0] if own else None, r), lat(ml[0] if ml else None, r), lat(dr[0] if dr else None, r)
    v = lambda x: x if x is not None and x >= 0 else None
    return dict(
        pos=pos, detected_any=bool(own), detected_classifier=bool(ml), detected_drift=bool(dr), missed=not own,
        first_detector=own[0]["type"] if own else None,
        detect_ms=v(d_any), classifier_ms=v(d_ml), drift_ms=v(d_dr),
        detect_negative=d_any is not None and d_any < 0, classifier_negative=d_ml is not None and d_ml < 0,
        raw_detect_ms=d_any, raw_classifier_ms=d_ml, raw_drift_ms=d_dr,
        ml_prob_first=ml[0]["ml_prob"] if ml else None,
        restored=restored, false_closure=declared == "recovered" and not restored, declared=declared, escalated=declared == "escalated",
        contained=bool(r["gt_contained"]), service=bool(r["gt_service"]),
        legit_restricted=any(i["history"] for i in L), legit_blocked=any(h["action"] in ("block_source", "isolate_host") for i in L for h in i["history"]),
        premature=o["premature_ml_block"], ml_legit_after_t0=o["ml_block_legit_after_t0"], legit_rule_left=o["legit_rule_left"],
        all_legit=o["all_legit_restored"], target_c1=o["target_client_restored"],
        legit_hosts_mitigated=len({i["src"] for i in L if i["history"]}), legit_rule_switches=sum(r["gt2_legit_rule_switches"].values()),
        recovery_s=r["recovery_ms"] / 1e3 if r.get("recovery_ms") else None, mitigate_ms=r.get("mitigate_ms"),
        loss_pct=r.get("loss_pct"), throughput_mbps=r.get("throughput_mbps"), rtt_ms=r.get("rtt_ms"),
        ctl_cpu=r.get("ctl_cpu"), ctl_mem_mb=r.get("ctl_mem_mb"), ovs_cpu=r.get("ovs_cpu"), pin_rate=r.get("pin_rate"),
        n_incidents=r["n_incidents"], attacker_rule_switches=r.get("gt2_rules_attacker_switches"),
        reach_fail=sorted(k for k, x in r["gt2_reach"].items() if x is False), mode=r["mode"])


BIN = ["detected_any", "detected_classifier", "detected_drift", "missed", "detect_negative", "classifier_negative", "restored", "false_closure",
       "escalated", "contained", "service", "legit_restricted", "legit_blocked", "premature", "ml_legit_after_t0", "legit_rule_left", "all_legit", "target_c1"]
NUM = ["detect_ms", "classifier_ms", "drift_ms", "recovery_s", "mitigate_ms", "loss_pct", "throughput_mbps", "rtt_ms", "ctl_cpu", "ctl_mem_mb", "ovs_cpu",
       "pin_rate", "legit_hosts_mitigated", "legit_rule_switches", "n_incidents"]

P = {}
for f in files:
    lines = [json.loads(l) for l in open(f)]; ok = [r for r in lines if not r.get("error")]
    O["files"][f] = dict(lines=len(lines), error_lines=len(lines) - len(ok), unique_keys=len({r["_key"] for r in ok}), attempts={str(a): sum(r["attempt"] == a for r in ok) for a in (1, 2)},
                         modes=sorted({r["mode"] for r in ok}), K=sorted({r["ml_confirm"] for r in ok}), switches=sorted({r["switches"] for r in ok}))
    for i, r in enumerate(ok): P.setdefault((r["switches"], r["attack"], r["rep"]), {})[r["ml_confirm"]] = per_run(r, i)
O["pairs_complete"] = sum(set(v) == {1, 3} for v in P.values()); O["pairs_total"] = len(P)
for v in P.values(): v["first"] = 1 if v[1]["pos"] < v[3]["pos"] else 3


def compare(keys):
    pr = [P[k] for k in keys if {1, 3} <= set(P[k])]; E = dict(pairs=len(pr))
    for b in BIN:
        x = [p[1][b] for p in pr]; y = [p[3][b] for p in pr]; k1, k3, n = sum(x), sum(y), len(pr)
        bb = sum(a and not c for a, c in zip(x, y)); cc = sum(c and not a for a, c in zip(x, y))
        E[b] = {"K1": dict(k=k1, n=n, ci95=wilson(k1, n)), "K3": dict(k=k3, n=n, ci95=wilson(k3, n)), "risk_diff_K3_minus_K1": (k3 - k1) / n,
                "risk_diff_ci95": newcombe(k1, n, k3, n), "fisher_p": float(fisher_exact([[k1, n - k1], [k3, n - k3]])[1]),
                "paired": dict(only_K1=bb, only_K3=cc, mcnemar_exact_p=float(binomtest(bb, bb + cc, .5).pvalue) if bb + cc else 1.0)}
    for v in NUM:
        x = [p[1][v] for p in pr]; y = [p[3][v] for p in pr]; both = [(a, c) for a, c in zip(x, y) if a is not None and c is not None]
        E[v] = {"K1": desc(x), "K3": desc(y), "paired": paired_num([a for a, _ in both], [c for _, c in both]) if both else None}
    E["first_detector"] = {f"K{K}": dict(sorted((str(t), sum(p[K]["first_detector"] == t for p in pr)) for t in {p[K]["first_detector"] for p in pr})) for K in (1, 3)}
    # execution order
    Ord = dict(pairs_K1_first=sum(p["first"] == 1 for p in pr), pairs_K3_first=sum(p["first"] == 3 for p in pr))
    for v in ("detect_ms", "classifier_ms", "recovery_s", "ctl_cpu", "ctl_mem_mb", "ovs_cpu", "throughput_mbps"):
        g = {F: [p[3][v] - p[1][v] for p in pr if p["first"] == F and p[1][v] is not None and p[3][v] is not None] for F in (1, 3)}
        arm = {f"K{K}": {pos: desc([p[K][v] for p in pr if (p["first"] == K) == (pos == "first")]) for pos in ("first", "second")} for K in (1, 3)}
        Ord[v] = dict(diff_when_K1_first=desc(g[1]), diff_when_K3_first=desc(g[3]),
                      mann_whitney_p=float(mannwhitneyu(g[1], g[3])[1]) if g[1] and g[3] else None, by_arm_position=arm)
    for b in ("detected_classifier", "missed", "legit_restricted", "all_legit", "restored"):
        Ord[b] = {f"K1_first": dict(K1=sum(p[1][b] for p in pr if p["first"] == 1), K3=sum(p[3][b] for p in pr if p["first"] == 1), n=Ord["pairs_K1_first"]),
                  f"K3_first": dict(K1=sum(p[1][b] for p in pr if p["first"] == 3), K3=sum(p[3][b] for p in pr if p["first"] == 3), n=Ord["pairs_K3_first"])}
    E["order"] = Ord
    return E


sizes = sorted({k[0] for k in P}); attacks = sorted({k[1] for k in P})
O["by_size"] = {str(n): compare([k for k in P if k[0] == n]) for n in sizes}
O["by_size_attack"] = {f"{n}|{a}": compare([k for k in P if k[0] == n and k[1] == a]) for n in sizes for a in attacks}
O["by_attack"] = {a: compare([k for k in P if k[1] == a]) for a in attacks}
O["all"] = compare(list(P))
O["runs"] = {f"{k[0]}|{k[1]}|{k[2]}": {("first" if K == "first" else f"K{K}"): v for K, v in P[k].items()} for k in sorted(P)}
json.dump(O, open(out, "w"), indent=1, default=str)
print(json.dumps({k: O[k] for k in ("files", "pairs_total", "pairs_complete")}, indent=1))
