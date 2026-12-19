#!/usr/bin/env python3
"""Additional outcomes for the campaigns `confirm` and `peers`; complements compare_fixes.py (which stays as it is).

usage: fixes_ext.py <campaign.jsonl> [...] [-o out.json]

Per group (switches for `confirm`, controllers x scenario for `peers`) and arm (K or share), with counts, 95 % Wilson
intervals and two-sided Fisher p-values (arm before vs after):
  restored                  ground truth of testbed.py, unchanged (gt_recovered; probes of c1 and c2 only)
  target_client_restored    IASH_GT2: c1 answers a TCP/80 request after the run and no mitigation rule names c1
  all_legit_restored        IASH_GT2: c1, c2 and g1 answer and no mitigation rule names any legitimate source
  legit_rule_left           IASH_GT2: some mitigation rule names a legitimate source after the run
  premature_ml_block        a classifier incident against a legitimate source detected before t0 (scenario start)
  ml_block_legit_after_t0   a classifier incident against a legitimate source at or after t0, other than the injected one
  wrong_block_injected      peers, wrong-block scenario: the injected verdict created the incident on c1
  wrong_block_by_classifier peers, wrong-block scenario: c1 was already blocked by the classifier, the injection was ignored
Detection latency is reported only for incidents against the attacker detected at or after t0; negative values are
counted (`detect_ms_negative`) and never averaged. In the wrong-block scenario no detection latency is reported.
"""
import json, math, sys
from collections import defaultdict
from scipy.stats import fisher_exact

ATT, C1 = "10.0.3.11", "10.0.1.11"


def wilson(k, n, z=1.959964):
    if n == 0: return None
    p = k / n; d = 1 + z * z / n; c = p + z * z / 2 / n; h = z * math.sqrt(p * (1 - p) / n + z * z / 4 / n / n)
    return [max(0.0, (c - h) / d), min(1.0, (c + h) / d)]


def injected(i, r):
    """Signature of the /inject_fp verdict: confidence and P = 0.99, rate 0, on c1 tcp/80, not before the injection."""
    t = r.get("t_inject", r["t0"])
    return i["type"] == "ml_anomaly" and i["src"] == C1 and i["confidence"] == 0.99 and i["ml_prob"] == 0.99 and i["pre_pps"] == 0.0 and i["t_detect"] >= t - 1e-6


def outcomes(r):
    inc = r["_inc"]; t0 = r["t0"]; fp = r["fault"] == "false_positive_block"
    ml_legit = [i for i in inc if i["type"] == "ml_anomaly" and i["src"] not in (ATT, "*") and i.get("history")]
    o = dict(restored=bool(r["gt_recovered"]),
             premature_ml_block=any(i["t_detect"] < t0 for i in ml_legit),
             ml_block_legit_after_t0=any(i["t_detect"] >= t0 and not injected(i, r) for i in ml_legit))
    if "gt2_all_legit_ok" in r:
        o.update(target_client_restored=bool(r["gt2_target_client_ok"]), all_legit_restored=bool(r["gt2_all_legit_ok"]),
                 legit_rule_left=bool(r["gt2_legit_rule_switches"]))
    if fp:
        c1 = [i for i in inc if i["src"] == C1]
        o.update(wrong_block_injected=any(injected(i, r) for i in c1), wrong_block_by_classifier=any(not injected(i, r) and i["t_detect"] < r.get("t_inject", t0) for i in c1))
    return o


def group(r):
    if r.get("share_rollback") is not None and r["controllers"] > 1 and r.get("ml_confirm") == 1 and (r["fault"] or r["storm"]):
        return "peers", f"{r['controllers']} controllers, {'wrong block injected' if r['fault'] else '200 new flows/s'}", r["share_rollback"]
    return "confirm", f"{r['switches']} switches", r["ml_confirm"]


def main():
    a = sys.argv[1:]; out = None
    if "-o" in a: i = a.index("-o"); out = a[i + 1]; del a[i:i + 2]
    runs = {}
    for f in a:
        for l in open(f):
            r = json.loads(l)
            if not r.get("error"): runs[r["_key"]] = r                  # last successful line per run, as compare_fixes.py
    G = defaultdict(lambda: defaultdict(list)); lat = defaultdict(lambda: defaultdict(list)); neg = defaultdict(lambda: defaultdict(int))
    for r in runs.values():
        camp, g, arm = group(r); G[(camp, g)][arm].append(outcomes(r))
        if not r["fault"]:
            att = [i for i in r["_inc"] if i["src"] in (ATT, "*")]
            if att:
                d = (att[0]["t_detect"] - r["t0"]) * 1e3
                if d >= 0: lat[(camp, g)][arm].append(d)
                else: neg[(camp, g)][arm] += 1
    O = {}
    for (camp, g), arms in sorted(G.items(), key=str):
        A = sorted(arms); E = O.setdefault(camp, {}).setdefault(g, {})
        for arm in A:
            L = arms[arm]; E[str(arm)] = {"n": len(L)}
            for k in sorted({k for o in L for k in o}):
                v = [o[k] for o in L if k in o]; E[str(arm)][k] = dict(k=sum(v), n=len(v), ci95=wilson(sum(v), len(v)))
            d = sorted(lat[(camp, g)][arm]); E[str(arm)]["detect_ms_valid"] = dict(n=len(d), mean=sum(d) / len(d), median=d[len(d) // 2], max=d[-1]) if d else None
            E[str(arm)]["detect_ms_negative"] = neg[(camp, g)][arm]
        if len(A) == 2:
            x, y = E[str(A[0])], E[str(A[1])]; E["fisher_p"] = {}
            for k in x:
                if isinstance(x[k], dict) and "k" in x[k] and k in y and x[k]["n"] and y[k]["n"]:
                    E["fisher_p"][k] = float(fisher_exact([[x[k]["k"], x[k]["n"] - x[k]["k"]], [y[k]["k"], y[k]["n"] - y[k]["k"]]])[1])
    s = json.dumps(O, indent=1)
    if out: open(out, "w").write(s)
    print(s)


if __name__ == "__main__":
    main()
