#!/usr/bin/env python3
"""Paired 95 % confidence intervals for the risk differences of Parts 2 and 3 and of the supplementary campaigns.

usage: paired_risk_differences.py <results/revision> <out.json> > table.md
The Newcombe intervals in PART2_RESULTS.md and SUPPLEMENTARY_MLONLY_RESULTS.md (`risk_diff_ci95`) treat the two arms as
independent samples (Newcombe 1998, Stat Med 17:873, method 10 for unpaired data). The arms are paired (same seed, same size, same
attack), so this script adds, for every reported binary outcome, the interval for paired proportions:
Newcombe's square-and-add (hybrid score) interval for paired data (Newcombe 1998, Stat Med 17:2635, method 10), with
the correlation phi = (a*d - b*c) / sqrt((a+b)(c+d)(a+c)(b+d)), set to 0 when a margin is empty, without continuity
correction, as given by Fagerland, Lydersen and Laake (2014, Stat Med 33:2850). a = both arms positive,
b = only control arm, c = only treated arm, d = neither. Difference = treated - control.
The original unpaired intervals are recomputed and shown next to it; nothing in the earlier files is changed.
A coverage simulation of the paired interval is run once and stored (seeded)."""
import json, math, sys
import numpy as np
from scipy.stats import binomtest

R, out = sys.argv[1], sys.argv[2]
sys.path.insert(0, __file__.rsplit("/results/", 1)[0] + "/revision")
import fixes_ext as X


def wilson(k, n, z=1.959964):
    p = k / n; d = 1 + z * z / n; c = p + z * z / 2 / n; h = z * math.sqrt(p * (1 - p) / n + z * z / 4 / n / n); return max(0, (c - h) / d), min(1, (c + h) / d)


def unpaired(k1, k2, n):
    p1, p2 = k1 / n, k2 / n; l1, u1 = wilson(k1, n); l2, u2 = wilson(k2, n); d = p2 - p1
    return d - math.sqrt((p2 - l2) ** 2 + (u1 - p1) ** 2), d + math.sqrt((u2 - p2) ** 2 + (p1 - l1) ** 2)


def paired(a, b, c, d):
    """control positive = a + b, treated positive = a + c; returns (diff, lo, hi, phi)."""
    n = a + b + c + d; p1, p2 = (a + b) / n, (a + c) / n; l1, u1 = wilson(a + b, n); l2, u2 = wilson(a + c, n)
    den = (a + b) * (c + d) * (a + c) * (b + d); phi = (a * d - b * c) / math.sqrt(den) if den > 0 else 0.0
    dl = math.sqrt(max(0.0, (p2 - l2) ** 2 - 2 * phi * (p2 - l2) * (u1 - p1) + (u1 - p1) ** 2))
    du = math.sqrt(max(0.0, (u2 - p2) ** 2 - 2 * phi * (u2 - p2) * (p1 - l1) + (p1 - l1) ** 2))
    return p2 - p1, max(-1.0, p2 - p1 - dl), min(1.0, p2 - p1 + du), phi


def row(pairs, key):
    x = [bool(p[0][key]) for p in pairs]; y = [bool(p[1][key]) for p in pairs]
    a = sum(u and v for u, v in zip(x, y)); b = sum(u and not v for u, v in zip(x, y)); c = sum(v and not u for u, v in zip(x, y)); d = len(x) - a - b - c
    dd, lo, hi, phi = paired(a, b, c, d); ul, uh = unpaired(a + b, a + c, len(x))
    return dict(n=len(x), control=a + b, treated=a + c, a=a, b=b, c=c, d=d, diff=dd, paired_ci95=[lo, hi], phi=phi, unpaired_ci95=[ul, uh],
                mcnemar_exact_p=float(binomtest(b, b + c, .5).pvalue) if b + c else 1.0)


O = dict(method=__doc__.split("\n\n")[1].strip(), groups={})
# ---- Part 2 (confirm) and supplementary, from the per-run outcomes already derived from the raw records
C = json.load(open(f"{R}/part23_repro/confirm_analysis.json"))["runs"]; M = json.load(open(f"{R}/part23_repro/mlonly_analysis.json"))["runs"]
CB = ["legit_restricted", "legit_blocked", "premature", "ml_legit_after_t0", "legit_rule_left", "all_legit", "restored", "detected", "contained", "false_closure", "escalated"]
MB = ["detected_any", "detected_classifier", "detected_drift", "missed", "contained", "restored", "legit_restricted", "legit_blocked", "premature", "ml_legit_after_t0", "legit_rule_left", "all_legit"]
for name, runs, keys, sizes in (("confirm (Part 2, hybrid full mode)", C, CB, ("8", "50", "75", "100")), ("supplementary classifier-only", M, MB, ("8", "100"))):
    for g in list(sizes) + ["all"]:
        pr = [(v["K1"], v["K3"]) for k, v in runs.items() if g == "all" or k.split("|")[0] == g]
        O["groups"][f"{name} | {g} switches" if g != "all" else f"{name} | all sizes"] = {b: row(pr, b) for b in keys}
# ---- Part 3 (peers): pairs by (controllers, scenario, rep); control = independent withdrawal (0), treated = shared (1)
D = {}
for l in open(f"{R}/campaign_peers.jsonl"):
    r = json.loads(l)
    if not r.get("error"): D[r["_key"]] = r
P = {}
for r in D.values():
    o = X.outcomes(r); o["escalated"] = r["declared"] == "escalated"; o["legit_restricted"] = any(i["history"] for i in r["_inc"] if i["src"] not in (X.ATT, "*"))
    P.setdefault((r["controllers"], "wrong block injected" if r["fault"] else "200 new flows/s", r["rep"]), {})[r["share_rollback"]] = o
for c in (2, 4):
    for s in ("wrong block injected", "200 new flows/s"):
        pr = [(v[0], v[1]) for k, v in P.items() if k[0] == c and k[1] == s]
        O["groups"][f"peers (Part 3) | {c} controllers, {s}"] = {b: row(pr, b) for b in ("restored", "target_client_restored", "all_legit_restored", "legit_rule_left", "escalated", "premature_ml_block", "ml_block_legit_after_t0")}
# ---- coverage check of the paired interval (seeded)
rng = np.random.default_rng(20261217); cov = []
for n, p1, p2, rho in ((14, .5, .05, 0), (35, .1, .05, .3), (49, .2, .02, .1), (100, .3, .02, .2), (22, .4, .4, .5), (100, .98, .98, .2)):
    hit = 0; T = 4000
    for _ in range(T):
        z = rng.multivariate_normal([0, 0], [[1, rho], [rho, 1]], size=n); from scipy.stats import norm
        x = z[:, 0] < norm.ppf(p1); y = z[:, 1] < norm.ppf(p2)
        a = int((x & y).sum()); b = int((x & ~y).sum()); c = int((~x & y).sum()); d = n - a - b - c
        tp1, tp2 = p1, p2; _, lo, hi, _ = paired(a, b, c, d); hit += lo <= tp2 - tp1 <= hi
    cov.append(dict(n=n, p_control=p1, p_treated=p2, latent_rho=rho, coverage=hit / T, trials=T))
O["coverage_simulation"] = cov
json.dump(O, open(out, "w"), indent=1)
print("| group | outcome | control k/n | treated k/n | difference | paired 95 % CI (Newcombe, paired) | unpaired 95 % CI (as in earlier reports) | McNemar p |\n|---|---|---|---|---|---|---|---|")
for g, E in O["groups"].items():
    for b, e in E.items():
        print(f"| {g} | {b} | {e['control']}/{e['n']} | {e['treated']}/{e['n']} | {e['diff']:+.3f} | [{e['paired_ci95'][0]:+.3f}, {e['paired_ci95'][1]:+.3f}] | "
              f"[{e['unpaired_ci95'][0]:+.3f}, {e['unpaired_ci95'][1]:+.3f}] | {e['mcnemar_exact_p']:.3g} |")
print("\nCoverage of the paired interval (4,000 simulated tables each, nominal 0.95): " + "; ".join(f"n {c['n']}, p {c['p_control']}→{c['p_treated']}, ρ {c['latent_rho']}: {c['coverage']:.3f}" for c in cov))
