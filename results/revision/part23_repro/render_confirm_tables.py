#!/usr/bin/env python3
"""Renders the tables of PART2_RESULTS.md from confirm_analysis.json and fixes.json (no number typed by hand).
usage: render_confirm_tables.py <confirm_analysis.json> <fixes.json>  > tables.md"""
import json, sys
O = json.load(open(sys.argv[1])); F = json.load(open(sys.argv[2]))
SZ = ["8", "50", "75", "100"]; AT = ["udp_flood", "icmp_flood", "syn_flood", "port_scan", "unauthorized_access", "intent_policy_violation", "repetition"]


def p(x): return "—" if x is None else ("< 0.0001" if x < 1e-4 else f"{x:.4f}" if x < 0.01 else f"{x:.3f}")
def kn(e): return f"{e['k']}/{e['n']}"
def ci(e): return f"[{e['ci95'][0]:.2f}, {e['ci95'][1]:.2f}]"


def bin_rows(E, label, key):
    e = E[key]; q = e["paired"]
    return (f"| {label} | {kn(e['K1'])} {ci(e['K1'])} | {kn(e['K3'])} {ci(e['K3'])} | {e['risk_diff_K3_minus_K1']:+.3f} "
            f"[{e['risk_diff_ci95'][0]:+.3f}, {e['risk_diff_ci95'][1]:+.3f}] | {q['only_K1']} / {q['only_K3']} | {p(q['mcnemar_exact_p'])} | {p(e['fisher_p'])} |")


def num_cell(d, f):
    if not d or not d.get("n"): return "n = 0"
    s = f"{d['mean']:.{f}f}"
    if d.get("sd") is not None: s += f" ± {d['sd']:.{f}f} [{d['ci95'][0]:.{f}f}, {d['ci95'][1]:.{f}f}]"
    return s + f" (n = {d['n']})"


def num_rows(E, label, key, f):
    e = E[key]; q = e["paired"]
    if not q: return f"| {label} | {num_cell(e['K1'], f)} | {num_cell(e['K3'], f)} | — | — | — | — | — |"
    m = q["mean_diff"]
    dd = f"{m['mean']:+.{f}f} [{m['ci95'][0]:+.{f}f}, {m['ci95'][1]:+.{f}f}]" if m.get("ci95") else f"{m['mean']:+.{f}f}"
    return f"| {label} | {num_cell(e['K1'], f)} | {num_cell(e['K3'], f)} | {q['pairs']} | {dd} | {q['hodges_lehmann']:+.{f}f} | {q['rank_biserial']:+.2f} | {p(q['wilcoxon_p'])} |"


BH = "| outcome | K = 1 (control) | K = 3 | risk difference K3 − K1 [95 % CI] | discordant pairs only K1 / only K3 | exact McNemar p | Fisher p |\n|---|---|---|---|---|---|---|"
NH = "| measure | K = 1: mean ± SD [95 % CI] (n) | K = 3: mean ± SD [95 % CI] (n) | pairs | paired mean difference K3 − K1 [95 % CI] | Hodges-Lehmann | rank-biserial r | Wilcoxon p |\n|---|---|---|---|---|---|---|---|"
BIN = [("legit_restricted", "legitimate host restricted (compare_fixes)"), ("legit_blocked", "legitimate host blocked as a whole"),
       ("premature", "classifier mitigation of a legitimate host before t0"), ("ml_legit_after_t0", "classifier mitigation of a legitimate host at/after t0"),
       ("legit_rule_left", "rule on a legitimate host left after the run"), ("all_legit", "all legitimate hosts restored (post-run)"),
       ("restored", "restored (existing ground truth)"), ("detected", "attacker detected"), ("ml_first", "attacker first detected by the classifier"),
       ("contained", "attack contained"), ("service", "c1/c2 service during attack window"), ("false_closure", "declared recovered but not restored"),
       ("escalated", "escalated to the administrator"), ("detect_negative", "detection time before t0 (excluded from latency)")]
TIMES = [("detect_ms", "detection latency (ms), ≥ 0", 1), ("mitigate_ms", "detection → mitigation confirmed (ms)", 1), ("recovery_s", "recovery time t0 → recovered (s)", 3)]
TRAF = [("loss_pct", "ping loss c1 (%)", 2), ("throughput_mbps", "iperf c2 (Mbit/s)", 2), ("rtt_ms", "ping RTT c1 (ms)", 2), ("legit_hosts_mitigated", "legitimate hosts mitigated per run", 2),
        ("legit_rule_switches", "switches with rules on legitimate hosts (post-run)", 2)]
COST = [("ctl_cpu", "controller CPU (% of one core)", 2), ("ctl_mem_mb", "controller memory RSS (MiB)", 2), ("ovs_cpu", "ovs-vswitchd CPU (%)", 1), ("pin_rate", "packet-in rate (/s)", 1), ("n_incidents", "incidents per run", 2)]

print(f"Runs: {O['lines']} lines, {O['error_lines']} error lines, {O['unique_keys']} unique configurations, attempts {O['attempts']}; "
      f"pairs (switches, attack, rep) with both K: {O['pairs_complete']} of {O['pairs_total']}; pairs per size {O['pairs_by_size']}.")
for scope, keys, title in (("by_size", SZ, "switches"), ("all", None, "")):
    for g in (keys or ["all"]):
        E = O[scope][g] if keys else O["all"]; head = f"{g} switches" if keys else "All sizes and attacks pooled"
        print(f"\n### {head} ({E['pairs']} pairs)\n\n**False mitigation, restoration, detection**\n\n{BH}")
        for k, lab in BIN: print(bin_rows(E, lab, k))
        print(f"\n**Times**\n\n{NH}"); [print(num_rows(E, lab, k, f)) for k, lab, f in TIMES]
        print(f"\n**Legitimate traffic**\n\n{NH}"); [print(num_rows(E, lab, k, f)) for k, lab, f in TRAF]
        print(f"\n**Controller and switch overhead**\n\n{NH}"); [print(num_rows(E, lab, k, f)) for k, lab, f in COST]
        print(f"\nFirst detector of the attacker: K = 1 {E['first_detector']['K1']}; K = 3 {E['first_detector']['K3']}.")
print("\n## Per attack category (all sizes; udp_flood 40 pairs, the others 10 pairs: 4 at 8 switches, 2 each at 50, 75, 100)\n")
print("| attack | pairs | legit. restricted K1 → K3 (McNemar p) | legit. blocked K1 → K3 | all legit. restored K1 → K3 (p) | restored K1 → K3 | attacker first by classifier K1 → K3 | "
      "detection ms K1 → K3 (n; paired Δ, r, p) | recovery s K1 → K3 (n; paired Δ, r, p) | iperf Mbit/s K1 → K3 (p) |\n|---|---|---|---|---|---|---|---|---|---|")
for a in AT:
    E = O["by_attack"][a]
    def b(k, withp=False): return f"{kn(E[k]['K1'])} → {kn(E[k]['K3'])}" + (f" ({p(E[k]['paired']['mcnemar_exact_p'])})" if withp else "")
    def t(k, f):
        e = E[k]; q = e["paired"]
        return (f"{e['K1']['mean']:.{f}f} → {e['K3']['mean']:.{f}f} ({e['K1']['n']}/{e['K3']['n']}; {q['mean_diff']['mean']:+.{f}f}, r = {q['rank_biserial']:+.2f}, p = {p(q['wilcoxon_p'])})")
    print(f"| {a} | {E['pairs']} | {b('legit_restricted', True)} | {b('legit_blocked')} | {b('all_legit', True)} | {b('restored')} | {b('ml_first')} | {t('detect_ms', 0)} | {t('recovery_s', 2)} | "
          f"{E['throughput_mbps']['K1']['mean']:.2f} → {E['throughput_mbps']['K3']['mean']:.2f} ({p(E['throughput_mbps']['paired']['wilcoxon_p'])}) |")
print("\n## 8 switches per attack category (the cost check prescribed in REVISION_TASK.md: detect_ms and restored)\n")
print("| attack | pairs | restored K1 → K3 | detection ms K1: mean ± SD (n) | K3: mean ± SD (n) | paired Δ K3 − K1 [95 % CI] | Wilcoxon p | first detector K1 / K3 |\n|---|---|---|---|---|---|---|---|")
for a in AT:
    E = O["by_size_attack"][f"8|{a}"]; e = E["detect_ms"]; q = e["paired"]; m = q["mean_diff"] if q else None
    sd = lambda d: f"{d['mean']:.0f} ± {d['sd']:.0f} ({d['n']})" if d.get("n", 0) > 1 else (f"{d['mean']:.0f} ({d['n']})" if d.get("n") else "n = 0")
    dd = (f"{m['mean']:+.0f} [{m['ci95'][0]:+.0f}, {m['ci95'][1]:+.0f}]" if m and m.get("ci95") else (f"{m['mean']:+.0f}" if m else "—"))
    print(f"| {a} | {E['pairs']} | {kn(E['restored']['K1'])} → {kn(E['restored']['K3'])} | {sd(e['K1'])} | {sd(e['K3'])} | {dd} | {p(q and q['wilcoxon_p'])} | {E['first_detector']['K1']} / {E['first_detector']['K3']} |")
print("\n## fixes.json (prescribed `compare_fixes.py`; verified value by value by `verify_fixes.py`)\n")
print("| group | before (K = 1): restored, legit. restricted, blocked, false closures | after (K = 3) | recovery mean s before → after (n) | detect mean ms before → after (n) | ping loss mean % before → after | Fisher p (outcome) |\n|---|---|---|---|---|---|---|")
for name, outcome in (("confirm_by_size", "legit_restricted"), ("confirm_by_attack", "restored")):
    for g, E in F[name].items():
        x, y = E["before"], E["after"]
        f = lambda s: f"{s['restored']['k']}/{s['restored']['n']}, {s['legit_restricted']['k']}, {s['legit_blocked']['k']}, {s['false_closure']['k']}"
        m = lambda s, k, sc, fmt: f"{s[k]['mean'] / sc:{fmt}} ({s[k]['n']})" if s[k] else "—"
        print(f"| {name.split('_by_')[1]} = {g} | {f(x)} | {f(y)} | {m(x, 'recovery_ms', 1e3, '.2f')} → {m(y, 'recovery_ms', 1e3, '.2f')} | {m(x, 'detect_ms', 1, '.0f')} → {m(y, 'detect_ms', 1, '.0f')} | "
              f"{x['loss_pct']['mean']:.1f} → {y['loss_pct']['mean']:.1f} | {p(E['fisher_p'])} ({outcome}) |")
