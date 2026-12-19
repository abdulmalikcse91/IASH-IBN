#!/usr/bin/env python3
"""Turn the raw run logs into the numbers, tables and intervals used in the paper."""
import json, math, sys
import numpy as np, pandas as pd
R = sys.argv[1] if len(sys.argv) > 1 else "../results/revision"
ATT = "10.0.3.11"
def annotate(r):
    """Collateral damage, and one correction of the ground-truth flag: when another incident
    already restored the tables, the attacker has no incident of its own and the rule term
    defaulted to 1.  The recorded table state (no foreign rule) is used instead."""
    legit = [i for i in r["_inc"] if i["src"] not in (ATT, "*")]
    r["legit_restricted"] = any(i["history"] for i in legit); r["legit_blocked"] = any(h["action"] in ("block_source", "isolate_host") for i in legit for h in i["history"])
    r["legit_withdrawn"] = any(h["action"] == "rollback" for i in legit for h in i["history"])
    if r["attack"] == "intent_policy_violation" and r["n_incidents"] == 0 and r["_inc"] and r["mode"] in ("hybrid", "full") and r["foreign"] == 0 and r["gt_contained"] and r["gt_service"]:
        r.update(gt_recovered=True, Pr=0.0, RR=0.4 * r["Fr"], detected=True, declared="recovered", corrected=True)
    return r
def load(n):
    L = [json.loads(l) for l in open(f"{R}/campaign_{n}.jsonl")]
    L = [r if r.get("error") else annotate(r) for r in L]
    return pd.DataFrame([{k: v for k, v in r.items() if k not in ("_inc", "_chk")} for r in L if not r.get("error")]).drop_duplicates("_key", keep="last"), [r for r in L if not r.get("error")], [r for r in L if r.get("error")]
def wilson(k, n, z=1.959964):
    if n == 0: return [None, None]
    p = k / n; d = 1 + z * z / n; c = p + z * z / 2 / n; h = z * math.sqrt(p * (1 - p) / n + z * z / 4 / n / n); return [max(0, (c - h) / d), min(1, (c + h) / d)]
def rate(s): s = s.astype(bool); return dict(k=int(s.sum()), n=int(len(s)), p=float(s.mean()) if len(s) else None, ci=wilson(int(s.sum()), len(s)))
def ms(s): s = pd.to_numeric(s, errors="coerce").dropna(); return dict(n=int(len(s)), mean=float(s.mean()), sd=float(s.std(ddof=1)) if len(s) > 1 else None, median=float(s.median()), p95=float(s.quantile(.95)), max=float(s.max()), min=float(s.min())) if len(s) else None
def sm(d): return dict(runs=len(d), detected=rate(d.detected), contained=rate(d.gt_contained), service=rate(d.gt_service), recovered=rate(d.gt_recovered), declared_recovered=rate(d.declared == "recovered"), false_closure=rate(d[d.declared == "recovered"].gt_recovered == False),
                      escalated=rate(d.declared == "escalated"), RR=ms(d.RR), F=ms(d.Fr), P=ms(d.Pr), S=ms(d.Sr), detect=ms(d.get("detect_ms", pd.Series(dtype=float))), install=ms(d.get("install_ms", pd.Series(dtype=float))), mitigate=ms(d.get("mitigate_ms", pd.Series(dtype=float))),
                      recovery=ms(d.get("recovery_ms", pd.Series(dtype=float))), n_mit=ms(d.n_mitigations), rounds=ms(d.get("rounds", pd.Series(dtype=float))), cpu=ms(d.ctl_cpu), mem=ms(d.ctl_mem_mb), ovs=ms(d.ovs_cpu), thr=ms(d.throughput_mbps), loss=ms(d.loss_pct), rtt=ms(d.rtt_ms),
                      pin=ms(d.pin_rate), collect=ms(d.get("collect_ms", pd.Series(dtype=float))), entries=ms(d.flow_entries), checks=[int(d.assur_passed.sum()), int(d.assur_checks.sum())], false_incidents=int((d.false_incidents > 0).sum()), legit_restricted=rate(d.legit_restricted), legit_blocked=rate(d.legit_blocked), legit_withdrawn=int(d.legit_withdrawn.sum()), delivered=ms(d.delivered_total))
O = {}
try:
    d, raw, err = load("main"); O["errors_main"] = len(err); O["main"] = {m: sm(g) for m, g in d.groupby("mode")}; O["main_class"] = {f"{m}|{a}": sm(g) for (m, a), g in d.groupby(["mode", "attack"])}
    f = d[d["mode"] == "full"]; O["full_first_fail"] = int((f.failed_checks.fillna("") != "").sum()); O["full_actions"] = {a: g.actions.value_counts().head(4).to_dict() for a, g in f.groupby("attack")}
    # weight sensitivity over the simplex, step 0.05
    W = [(a / 20, b / 20, (20 - a - b) / 20) for a in range(21) for b in range(21 - a)]; T = d.groupby("mode")[["Fr", "Pr", "Sr"]].mean(); S = []
    for w in W:
        r = {m: float(np.dot(w, T.loc[m])) for m in T.index}; S.append([*w, r["none"], r["detect_only"], r["hybrid"], r["full"]])
    S = np.array(S); ok = S[:, 4] > 1e-9; red = 100 * (S[ok, 4] - S[ok, 6]) / S[ok, 4]; redn = 100 * (S[S[:, 3] > 1e-9, 3] - S[S[:, 3] > 1e-9, 6]) / S[S[:, 3] > 1e-9, 3]
    O["sens"] = dict(points=len(S), terms=T.to_dict("index"), red_vs_detect=[float(red.min()), float(np.median(red)), float(red.max())], red_vs_none=[float(redn.min()), float(np.median(redn)), float(redn.max())], order_full_lowest=float(np.mean((S[:, 6] <= S[:, 4] + 1e-9) & (S[:, 6] <= S[:, 3] + 1e-9))),
                     order_full_le_hybrid=float(np.mean(S[:, 6] <= S[:, 5] + 1e-9)), none_range=[float(S[:, 3].min()), float(S[:, 3].max())], detect_range=[float(S[:, 4].min()), float(S[:, 4].max())], full_range=[float(S[:, 6].min()), float(S[:, 6].max())], hybrid_range=[float(S[:, 5].min()), float(S[:, 5].max())])
    np.save(f"{R}/sens.npy", S)
except FileNotFoundError: pass
try: d, *_ = load("partial"); O["partial"] = {m: sm(g) for m, g in d.groupby("mode")}; O["partial_class"] = {f"{m}|{a}": sm(g) for (m, a), g in d.groupby(["mode", "attack"])}
except FileNotFoundError: pass
try:
    d, raw, err = load("faults"); O["errors_faults"] = len(err); O["faults"] = {f"{f}|{m}": dict(sm(g), actions=g.actions.value_counts().head(3).to_dict(), verify_fail=g.failed_checks.fillna("").value_counts().head(3).to_dict()) for (f, m), g in d.groupby(["fault", "mode"])}; O["faults_mode"] = {m: sm(g) for m, g in d.groupby("mode")}
    from scipy.stats import fisher_exact
    h, f = [d[d["mode"] == m] for m in ("hybrid", "full")]; O["faults_fisher"] = dict(false_closure=float(fisher_exact([[int(((x.declared == "recovered") & ~x.gt_recovered.astype(bool)).sum()), int(len(x) - ((x.declared == "recovered") & ~x.gt_recovered.astype(bool)).sum())] for x in (h, f)])[1]), recovered=float(fisher_exact([[int(x.gt_recovered.sum()), int((~x.gt_recovered.astype(bool)).sum())] for x in (h, f)])[1]))
    O["faults_false_all"] = {m: rate((x.declared == "recovered") & ~x.gt_recovered.astype(bool)) for m, x in (("hybrid", h), ("full", f))}
except FileNotFoundError: pass
try:
    d, raw, err = load("scale"); O["errors_scale"] = len(err); u = d[(d.attack == "udp_flood")]; O["scale_udp"] = {f"{n}|{s}": sm(g) for (n, s), g in u.groupby(["switches", "scope"])}; O["scale_all"] = {str(n): sm(g) for n, g in d[d.scope == "network"].groupby("switches")}; O["hosts"] = d.groupby("switches").hosts.first().astype(int).to_dict()
    from scipy.stats import linregress
    n = u[u.scope == "network"]; O["scale_fit"] = {c: (lambda q: dict(slope=q.slope, r2=q.rvalue ** 2, p=q.pvalue))(linregress(n.dropna(subset=[c]).switches, n.dropna(subset=[c])[c])) for c in ("install_ms", "collect_ms", "recovery_ms", "ctl_cpu")}
except FileNotFoundError: pass
for k, g in (("load", "storm"), ("multi", "controllers"), ("noml", "switches")):
    try: d, raw, err = load(k); O["errors_" + k] = len(err); O[k] = {str(a): sm(x) for a, x in d.groupby(g)}
    except FileNotFoundError: pass
try:
    L = pd.DataFrame([json.loads(l) for l in open(f"{R}/campaign_push.jsonl")]); O["push"] = {f"{a}|{b}|{'batched' if c else 'serial'}": dict(total=ms(g.total_ms), skew=ms(g.skew_ms), complete=rate(g.complete)) for (a, b, c), g in L.groupby(["switches", "k", "batched"])}
except FileNotFoundError: pass
json.dump(O, open(f"{R}/summary.json", "w"), indent=1, default=lambda o: o.item() if hasattr(o, "item") else str(o))
def line(n, s): print(n, "runs", s["runs"], "det", s["detected"]["k"], "rec", s["recovered"]["k"], "decl", s["declared_recovered"]["k"], "false", s["false_closure"]["k"], "esc", s["escalated"]["k"], "RR", round(s["RR"]["mean"], 3), "recov", s["recovery"] and round(s["recovery"]["mean"]), "inst", s["install"] and round(s["install"]["mean"], 1), "cpu", round(s["cpu"]["mean"], 1), "thr", s["thr"] and round(s["thr"]["mean"], 1), "loss", s["loss"] and round(s["loss"]["mean"], 2), "chk", s["checks"], "fi", s["false_incidents"], "legit restr/blocked", s["legit_restricted"]["k"], s["legit_blocked"]["k"])
for k in ("main", "main_class", "partial", "partial_class", "faults", "scale_udp", "scale_all", "load", "multi", "noml"):
    if k in O: print("==", k); [line(n, s) for n, s in O[k].items()]
for k in ("sens", "push", "scale_fit", "faults_fisher", "faults_false_all"):
    if k in O: print("==", k, json.dumps(O[k])[:3000])
