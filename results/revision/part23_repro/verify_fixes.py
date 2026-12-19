#!/usr/bin/env python3
"""Independent check of results/revision/fixes.json (written by compare_fixes.py).

usage: verify_fixes.py <results_dir> <fixes_peers_only.json>
Recomputes every count, mean, median, max and p-value of fixes.json from the raw JSONL files with separately written
code (same definitions as compare_fixes.py) and compares them; also checks that the peers part equals the copy made
before the confirm campaign. Exit 0 only if everything agrees (floats to 1e-9 relative)."""
import json, math, sys
from collections import defaultdict
from scipy.stats import fisher_exact, mannwhitneyu

R, peers_copy = sys.argv[1], sys.argv[2]; ATT = "10.0.3.11"
F = json.load(open(f"{R}/fixes.json")); bad = []; n_checked = 0


def rows(name):
    D = {}
    for l in open(f"{R}/{name}"):
        r = json.loads(l)
        if not r.get("error"): D[r["_key"]] = r
    out = []
    for r in D.values():
        legit = [i for i in r["_inc"] if i["src"] != ATT and i["src"] != "*"]
        restored = bool(r["gt_recovered"]); declared = r["declared"]
        if r["attack"] == "intent_policy_violation" and r["n_incidents"] == 0 and r["_inc"] and r["foreign"] == 0 and r["gt_contained"] and r["gt_service"]:
            restored, declared = True, "recovered"
        out.append(dict(r=r, restored=restored, contained=bool(r["gt_contained"]), false_closure=(declared == "recovered" and not restored),
                        legit_restricted=any(len(i["history"]) > 0 for i in legit),
                        legit_blocked=any(h["action"] in ("block_source", "isolate_host") for i in legit for h in i["history"])))
    return out


def stats(L):
    s = {}
    for k in ("restored", "contained", "false_closure", "legit_restricted", "legit_blocked"):
        kk = sum(1 for x in L if x[k]); s[k] = (kk, len(L))
    for k in ("recovery_ms", "detect_ms", "loss_pct", "ctl_cpu"):
        v = sorted(x["r"][k] for x in L if x["r"].get(k) is not None)
        s[k] = None if not v else (len(v), sum(v) / len(v), v[len(v) // 2], v[-1])
    return s


def close(a, b): return (a is None and b is None) or (a is not None and b is not None and math.isclose(a, b, rel_tol=1e-9, abs_tol=1e-12))


def check(name, groups, a, b, outcome):
    global n_checked
    for g, D in groups.items():
        if a not in D or b not in D: continue
        F_g = F[name].get(str(g))
        if F_g is None: bad.append(f"{name} {g}: missing in fixes.json"); continue
        for arm, L in (("before", D[a]), ("after", D[b])):
            s = stats(L); f = F_g[arm]
            for k in ("restored", "contained", "false_closure", "legit_restricted", "legit_blocked"):
                n_checked += 1
                if (f[k]["k"], f[k]["n"]) != s[k]: bad.append(f"{name} {g} {arm} {k}: fixes {f[k]['k']}/{f[k]['n']} vs {s[k]}")
            for k in ("recovery_ms", "detect_ms", "loss_pct", "ctl_cpu"):
                n_checked += 1; e = s[k]; v = f[k]
                if (e is None) != (v is None) or (e and not all(close(x, y) for x, y in zip(e, (v["n"], v["mean"], v["median"], v["max"])))):
                    bad.append(f"{name} {g} {arm} {k}: fixes {v} vs {e}")
        t = lambda s: [s[outcome][0], s[outcome][1] - s[outcome][0]]
        p = fisher_exact([t(stats(D[a])), t(stats(D[b]))])[1]; n_checked += 1
        if not close(p, F_g["fisher_p"]): bad.append(f"{name} {g} fisher {F_g['fisher_p']} vs {p}")
        u = [[x["r"]["recovery_ms"] for x in D[q] if x["r"].get("recovery_ms")] for q in (a, b)]
        mp = mannwhitneyu(*u)[1] if all(u) else None; n_checked += 1
        if not close(mp, F_g["recovery_p"]): bad.append(f"{name} {g} recovery_p {F_g['recovery_p']} vs {mp}")


G = defaultdict(lambda: defaultdict(list)); C = defaultdict(lambda: defaultdict(list)); P = defaultdict(lambda: defaultdict(list))
for x in rows("campaign_confirm.jsonl"): G[x["r"]["switches"]][x["r"]["ml_confirm"]].append(x); C[x["r"]["attack"]][x["r"]["ml_confirm"]].append(x)
for x in rows("campaign_peers.jsonl"):
    r = x["r"]; P[f"{r['controllers']} controllers, {'wrong block injected' if r['fault'] else '200 new flows/s'}"][r["share_rollback"]].append(x)
check("confirm_by_size", G, 1, 3, "legit_restricted"); check("confirm_by_attack", C, 1, 3, "restored"); check("peers", P, 0, 1, "restored")
for name, groups in (("confirm_by_size", G), ("confirm_by_attack", C), ("peers", P)):
    extra = set(F[name]) - {str(g) for g in groups}
    if extra: bad.append(f"{name}: unexpected groups {extra}")
same_peers = F["peers"] == json.load(open(peers_copy))["peers"]
if not same_peers: bad.append("peers section differs from fixes_peers_only.json")
print(f"values checked: {n_checked}; groups: confirm_by_size {len(F['confirm_by_size'])}, confirm_by_attack {len(F['confirm_by_attack'])}, peers {len(F['peers'])}; peers part identical to pre-confirm copy: {same_peers}")
print("PASS" if not bad else "FAIL:\n  " + "\n  ".join(bad)); sys.exit(0 if not bad else 1)
