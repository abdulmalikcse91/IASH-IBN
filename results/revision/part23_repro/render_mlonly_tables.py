#!/usr/bin/env python3
"""Renders the tables of SUPPLEMENTARY_MLONLY_RESULTS.md from mlonly_analysis.json (no number typed by hand), plus the
comparison rows taken from confirm_analysis.json (Part 2), replay_live_flows.json and campaign_partial.jsonl.
usage: render_mlonly_tables.py <mlonly_analysis.json> <confirm_analysis.json> <replay_live_flows.json> <campaign_partial.jsonl> > tables.md"""
import json, sys
O, C, RP = (json.load(open(p)) for p in sys.argv[1:4]); PART = [json.loads(l) for l in open(sys.argv[4])]
AT = ["udp_flood", "icmp_flood", "syn_flood", "port_scan", "unauthorized_access", "intent_policy_violation", "repetition"]


def p(x): return "—" if x is None else ("< 0.0001" if x < 1e-4 else f"{x:.4f}" if x < 0.01 else f"{x:.3f}")
def kn(e): return f"{e['k']}/{e['n']}"
def ci(e): return f"[{e['ci95'][0]:.2f}, {e['ci95'][1]:.2f}]"


def bin_row(E, label, key):
    e = E[key]; q = e["paired"]
    return (f"| {label} | {kn(e['K1'])} {ci(e['K1'])} | {kn(e['K3'])} {ci(e['K3'])} | {e['risk_diff_K3_minus_K1']:+.3f} "
            f"[{e['risk_diff_ci95'][0]:+.3f}, {e['risk_diff_ci95'][1]:+.3f}] | {q['only_K1']} / {q['only_K3']} | {p(q['mcnemar_exact_p'])} |")


def cell(d, f):
    if not d or not d.get("n"): return "n = 0"
    s = f"{d['mean']:.{f}f}"
    if d.get("sd") is not None: s += f" ± {d['sd']:.{f}f} [{d['ci95'][0]:.{f}f}, {d['ci95'][1]:.{f}f}]"
    return s + f" (n = {d['n']})"


def num_row(E, label, key, f):
    e = E[key]; q = e["paired"]
    if not q: return f"| {label} | {cell(e['K1'], f)} | {cell(e['K3'], f)} | 0 | — | — | — | — |"
    m = q["mean_diff"]; dd = f"{m['mean']:+.{f}f} [{m['ci95'][0]:+.{f}f}, {m['ci95'][1]:+.{f}f}]" if m.get("ci95") else f"{m['mean']:+.{f}f}"
    return f"| {label} | {cell(e['K1'], f)} | {cell(e['K3'], f)} | {q['pairs']} | {dd} | {q['hodges_lehmann']:+.{f}f} | {q['rank_biserial']:+.2f} | {p(q['wilcoxon_p'])} |"


BH = "| outcome | K = 1 (control) [95 % CI] | K = 3 [95 % CI] | risk difference K3 − K1 [95 % CI] | discordant pairs only K1 / only K3 | exact McNemar p |\n|---|---|---|---|---|---|"
NH = "| measure | K = 1: mean ± SD [95 % CI] (n) | K = 3: mean ± SD [95 % CI] (n) | pairs | paired difference K3 − K1 [95 % CI] | Hodges-Lehmann | rank-biserial r | Wilcoxon p |\n|---|---|---|---|---|---|---|---|"
BIN = [("detected_any", "attack detected (any detector)"), ("detected_classifier", "attack detected by the classifier (ml_anomaly)"),
       ("detected_drift", "policy drift detected (not a classifier success)"), ("missed", "missed (no incident)"),
       ("detect_negative", "detection stamped before t0 (excluded from latency)"),
       ("contained", "attack contained"), ("restored", "restored (existing ground truth)"), ("false_closure", "declared recovered but not restored"),
       ("escalated", "escalated"), ("service", "c1/c2 service during attack window"),
       ("legit_restricted", "legitimate host restricted"), ("legit_blocked", "legitimate host blocked as a whole"),
       ("premature", "classifier mitigation of a legitimate host before t0"), ("ml_legit_after_t0", "classifier mitigation of a legitimate host at/after t0"),
       ("legit_rule_left", "rule on a legitimate host left after the run"), ("all_legit", "all legitimate hosts restored (post-run)")]
TIMES = [("classifier_ms", "classifier detection latency (ms), ≥ 0", 0), ("drift_ms", "policy-drift detection latency (ms), ≥ 0", 0),
         ("detect_ms", "first detection, any detector (ms), ≥ 0", 0), ("mitigate_ms", "detection → mitigation confirmed (ms)", 1), ("recovery_s", "recovery time (s)", 2)]
TRAF = [("loss_pct", "ping loss c1 (%)", 2), ("throughput_mbps", "iperf c2 (Mbit/s)", 2), ("rtt_ms", "ping RTT c1 (ms)", 2),
        ("legit_hosts_mitigated", "legitimate hosts mitigated per run", 2), ("legit_rule_switches", "switches with rules on legitimate hosts (post-run)", 2)]
COST = [("ctl_cpu", "controller CPU (% of one core)", 2), ("ctl_mem_mb", "controller memory RSS (MiB)", 2), ("ovs_cpu", "ovs-vswitchd CPU (%)", 1),
        ("pin_rate", "packet-in rate (/s)", 1), ("n_incidents", "incidents per run", 2)]

f = O["files"]
print("| file | lines | error lines | unique runs | first attempt | mode | K | switches |\n|---|---|---|---|---|---|---|---|")
for k, v in f.items(): print(f"| `{k.split('/')[-1]}` | {v['lines']} | {v['error_lines']} | {v['unique_keys']} | {v['attempts']['1']} | {', '.join(v['modes'])} | {v['K']} | {v['switches']} |")
print(f"\nPairs with both K: {O['pairs_complete']} of {O['pairs_total']}.")
for g, head in (("8", "8 switches (35 pairs)"), ("100", "100 switches (14 pairs)"), ("all", "Both sizes pooled (49 pairs; descriptive pooling of two designs)")):
    E = O["all"] if g == "all" else O["by_size"][g]
    print(f"\n### {head}\n\n**Detection, containment, restoration, false mitigation**\n\n{BH}"); [print(bin_row(E, l, k)) for k, l in BIN]
    print(f"\n**Times**\n\n{NH}"); [print(num_row(E, l, k, d)) for k, l, d in TIMES]
    print(f"\n**Legitimate traffic**\n\n{NH}"); [print(num_row(E, l, k, d)) for k, l, d in TRAF]
    print(f"\n**Overhead**\n\n{NH}"); [print(num_row(E, l, k, d)) for k, l, d in COST]
    print(f"\nFirst detector: K = 1 {E['first_detector']['K1']}; K = 3 {E['first_detector']['K3']}.")

print("\n## Per attack and size\n")
print("| switches | attack | pairs | classifier detected K1 → K3 | drift detected K1 → K3 | missed K1 → K3 | contained K1 → K3 | classifier latency ms K1 → K3 (n) | paired Δ ms [95 % CI] | Wilcoxon p | recovery s K1 → K3 (n) | legit. restricted K1 → K3 |\n|---|---|---|---|---|---|---|---|---|---|---|---|")
for n in ("8", "100"):
    for a in AT:
        E = O["by_size_attack"][f"{n}|{a}"]; b = lambda k: f"{kn(E[k]['K1'])} → {kn(E[k]['K3'])}"
        c = E["classifier_ms"]; q = c["paired"]; r = E["recovery_s"]
        m = lambda d, fm: f"{d['mean']:{fm}}" if d.get("n") else "—"
        dd = (f"{q['mean_diff']['mean']:+.0f} [{q['mean_diff']['ci95'][0]:+.0f}, {q['mean_diff']['ci95'][1]:+.0f}]" if q and q["mean_diff"].get("ci95") else "—")
        print(f"| {n} | {a} | {E['pairs']} | {b('detected_classifier')} | {b('detected_drift')} | {b('missed')} | {b('contained')} | {m(c['K1'], '.0f')} → {m(c['K3'], '.0f')} ({c['K1']['n']}/{c['K3']['n']}) | {dd} | {p(q and q['wilcoxon_p'])} | "
              f"{m(r['K1'], '.2f')} → {m(r['K3'], '.2f')} ({r['K1']['n']}/{r['K3']['n']}) | {b('legit_restricted')} |")

print("\n## Execution order (counterbalanced ABBA)\n")
print("| switches | measure | paired Δ K3 − K1 when K1 ran first: mean (n) | when K3 ran first: mean (n) | Mann-Whitney p | K1 runs first / second position: mean | K3 runs first / second: mean |\n|---|---|---|---|---|---|---|")
for n in ("8", "100"):
    o = O["by_size"][n]["order"]
    for v, fm in (("classifier_ms", ".0f"), ("detect_ms", ".0f"), ("recovery_s", ".2f"), ("ctl_cpu", ".2f"), ("ctl_mem_mb", ".2f"), ("ovs_cpu", ".1f"), ("throughput_mbps", ".2f")):
        x = o[v]; a = x["by_arm_position"]; g = lambda d: f"{d['mean']:+{fm}} ({d['n']})" if d.get("n") else "—"; h = lambda d: f"{d['mean']:{fm}}" if d.get("n") else "—"
        print(f"| {n} | {v} | {g(x['diff_when_K1_first'])} | {g(x['diff_when_K3_first'])} | {p(x['mann_whitney_p'])} | {h(a['K1']['first'])} / {h(a['K1']['second'])} | {h(a['K3']['first'])} / {h(a['K3']['second'])} |")
print("\n| switches | outcome | pairs K1 first: K1, K3 (n) | pairs K3 first: K1, K3 (n) |\n|---|---|---|---|")
for n in ("8", "100"):
    o = O["by_size"][n]["order"]
    for b in ("detected_classifier", "missed", "restored", "legit_restricted", "all_legit"):
        x = o[b]; print(f"| {n} | {b} | {x['K1_first']['K1']}, {x['K1_first']['K3']} ({x['K1_first']['n']}) | {x['K3_first']['K1']}, {x['K3_first']['K3']} ({x['K3_first']['n']}) |")

print("\n## Comparison with the replay and with the 200-run hybrid campaign (descriptive; different designs, not pooled or tested)\n")
R3 = RP["out_of_fold"]["per_run"]; RD = RP["deployed_in_sample"]["per_run"]
print("| attack | replay, classifier alone, attacker caught per run, out-of-fold K1 → K3 (deployed in-sample) | live classifier-only: classifier detected K1 → K3 (8 + 100 switches) | live classifier-only: contained K1 → K3 |\n|---|---|---|---|")
for a in AT:
    E = O["by_attack"][a]
    print(f"| {a} | {R3['K1']['attacker_caught_by_attack'][a]} → {R3['K3']['attacker_caught_by_attack'][a]} ({RD['K1']['attacker_caught_by_attack'][a]} → {RD['K3']['attacker_caught_by_attack'][a]}) | "
          f"{kn(E['detected_classifier']['K1'])} → {kn(E['detected_classifier']['K3'])} | {kn(E['contained']['K1'])} → {kn(E['contained']['K3'])} |")
print(f"\nReplay, runs with a legitimate flow triggered: out-of-fold {R3['K1']['runs_with_legit_flow_triggered']} → {R3['K3']['runs_with_legit_flow_triggered']}; "
      f"deployed {RD['K1']['runs_with_legit_flow_triggered']} → {RD['K3']['runs_with_legit_flow_triggered']}.\n")
print("| switches | measure | hybrid `full` (confirm, Part 2) K1 → K3 | classifier-only (`ml_only_verified`) K1 → K3 |\n|---|---|---|---|")
for n in ("8", "100"):
    H, M = C["by_size"][n], O["by_size"][n]
    for k, lab in (("legit_restricted", "legitimate host restricted"), ("all_legit", "all legitimate hosts restored"), ("restored", "restored"), ("contained", "contained")):
        print(f"| {n} | {lab} | {kn(H[k]['K1'])} → {kn(H[k]['K3'])} | {kn(M[k]['K1'])} → {kn(M[k]['K3'])} |")
    for k, lab, fm in (("detect_ms", "first detection ms (≥ 0)", ".0f"), ("recovery_s", "recovery s", ".2f"), ("ctl_cpu", "controller CPU %", ".2f"), ("ctl_mem_mb", "controller memory MiB", ".1f")):
        g = lambda d: f"{d['mean']:{fm}} (n {d['n']})"
        print(f"| {n} | {lab} | {g(H[k]['K1'])} → {g(H[k]['K3'])} | {g(M[k]['K1'])} → {g(M[k]['K3'])} |")
pm = [r for r in PART if not r.get("error") and r["mode"] == "ml_only"]
det = sum(any(i["src"] in ("10.0.3.11", "*") for i in r["_inc"]) for r in pm); clf = sum(any(i["src"] == "10.0.3.11" and i["type"] == "ml_anomaly" for i in r["_inc"]) for r in pm)
lr = sum(any(i["history"] for i in r["_inc"] if i["src"] not in ("10.0.3.11", "*")) for r in pm)
print(f"\nEarlier `partial` campaign, mode `ml_only` (verification off), K = 1, 8 switches: {len(pm)} runs; attack detected (any) {det}/{len(pm)}, "
      f"by the classifier {clf}/{len(pm)}, legitimate host restricted {lr}/{len(pm)}. Different mode; context only.")
