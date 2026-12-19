#!/usr/bin/env python3
"""Execution order and the binary K comparison in the supplementary classifier-only campaigns.

usage: order_binary_tests.py <mlonly_analysis.json> <out.json> > table.md
SUPPLEMENTARY_MLONLY_RESULTS.md section 4 compared the order groups for binary outcomes by counts only and called them
"the same". This script tests it: for every outcome and size, the pairs are classified by the paired change K3 - K1
(-1, 0 or +1), and the pairs with K1 first are compared with the pairs with K3 first by Fisher's exact test on the
2 x 2 table (pair discordant or not x order group), two-sided. Few discordant pairs give little power: a p-value above
0.05 means only that no statistically significant difference was detected. Pooled sizes are reported as well."""
import json, sys
from scipy.stats import fisher_exact

A = json.load(open(sys.argv[1]))["runs"]
B = ["detected_any", "detected_classifier", "detected_drift", "missed", "contained", "restored", "legit_restricted", "legit_blocked", "premature", "legit_rule_left", "all_legit"]
O = dict(method=__doc__.split("\n\n")[1].strip(), groups={})
for g in ("8", "100", "all"):
    pr = [(k, v) for k, v in A.items() if g == "all" or k.split("|")[0] == g]; E = {}
    for b in B:
        row = {}
        for f in (1, 3):
            q = [(k, int(bool(v["K3"][b])) - int(bool(v["K1"][b]))) for k, v in pr if v["first"] == f]
            row[f"K{f}_first"] = dict(n=len(q), K1=sum(bool(A[k]["K1"][b]) for k, _ in q), K3=sum(bool(A[k]["K3"][b]) for k, _ in q),
                                      minus=sum(d < 0 for _, d in q), plus=sum(d > 0 for _, d in q), discordant_pairs=[k for k, d in q if d])
        a, c = row["K1_first"], row["K3_first"]; da, dc = a["minus"] + a["plus"], c["minus"] + c["plus"]
        row["fisher_p_discordance_by_order"] = float(fisher_exact([[da, a["n"] - da], [dc, c["n"] - dc]])[1])
        E[b] = row
    O["groups"][g] = E
json.dump(O, open(sys.argv[2], "w"), indent=1)
print("| switches | outcome | K1 first: K1, K3 of n (pairs −/+) | K3 first: K1, K3 of n (pairs −/+) | Fisher p | discordant pairs |\n|---|---|---|---|---|---|")
for g, E in O["groups"].items():
    for b, r in E.items():
        a, c = r["K1_first"], r["K3_first"]
        print(f"| {g} | {b} | {a['K1']}, {a['K3']} of {a['n']} ({a['minus']}/{a['plus']}) | {c['K1']}, {c['K3']} of {c['n']} ({c['minus']}/{c['plus']}) | "
              f"{r['fisher_p_discordance_by_order']:.3g} | {'; '.join(a['discordant_pairs'] + c['discordant_pairs']) or '—'} |")
