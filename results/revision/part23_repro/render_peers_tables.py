#!/usr/bin/env python3
"""Renders the tables of PART3_RESULTS.md from peers_analysis.json (no number is typed by hand).
usage: render_peers_tables.py <peers_analysis.json>  > tables.md"""
import json, sys
O = json.load(open(sys.argv[1])); G = O["groups"]
WB = ["2 controllers, wrong block injected", "4 controllers, wrong block injected"]; ST = ["2 controllers, 200 new flows/s", "4 controllers, 200 new flows/s"]
ci = lambda e: f"{e['k']}/{e['n']} [{e['ci95'][0]:.2f}, {e['ci95'][1]:.2f}]"
p = lambda x: "—" if x is None else (f"{x:.2g}" if x < 0.01 else f"{x:.3f}")


def bin_table(groups, keys, title):
    print(f"\n#### {title}\n\n| outcome | group | independent (share 0) | shared (share 1) | Fisher p | paired McNemar p (b, c) |\n|---|---|---|---|---|---|")
    for k, lab in keys:
        for g in groups:
            if k in G[g]:
                e = G[g][k]; q = e["paired"]
                print(f"| {lab} | {g.split(',')[0]} | {ci(e['0'])} | {ci(e['1'])} | {p(e['fisher_p'])} | {p(q['mcnemar_exact_p'])} ({q['only_share0']}, {q['only_share1']}) |")


def num(d, f=3):
    if not d or not d.get("n"): return "n = 0"
    s = f"{d['mean']:.{f}f}"
    if d.get("sd") is not None: s += f" ± {d['sd']:.{f}f} [{d['ci95'][0]:.{f}f}, {d['ci95'][1]:.{f}f}]"
    return s + f", median {d['median']:.{f}f}, range {d['min']:.{f}f}–{d['max']:.{f}f}, n = {d['n']}"


def num_table(groups, keys, title):
    print(f"\n#### {title}\n\nMean ± SD [t-based 95 % CI], median, range, n.\n\n| measure | group | independent (share 0) | shared (share 1) | paired Wilcoxon p | Mann-Whitney p |\n|---|---|---|---|---|---|")
    for k, lab, f in keys:
        for g in groups:
            if k in G[g]:
                e = G[g][k]; print(f"| {lab} | {g.split(',')[0]} | {num(e['0'], f)} | {num(e['1'], f)} | {p(e.get('wilcoxon_p'))} | {p(e.get('mannwhitney_p'))} |")


print(f"Runs: {O['lines']} lines, {O['error_lines']} error lines, {O['unique_keys']} unique configurations, attempts {O['attempts']}.")
bin_table(WB, [("restored", "restored (existing ground truth, compare_fixes.py)"), ("target", "target client c1 restored"), ("all_legit", "all legitimate hosts restored"),
               ("legit_rule_left", "a mitigation rule still names a legitimate host"), ("escalated", "escalated to the administrator"), ("service", "c1/c2 service during attack window"),
               ("injected", "wrong block created by the injection"), ("by_classifier", "c1 already blocked by the classifier before the injection"),
               ("premature", "classifier block of a legitimate host before t0"), ("ml_legit_after_t0", "classifier block of a legitimate host after t0 (not the injection)"),
               ("legit_blocked_source", "legitimate host blocked as a whole (block_source/isolate)"), ("false_closure", "declared recovered but not restored")], "Wrong block injected on c1 (the scenario of the fix)")
num_table(WB, [("recovery_s", "recovery time (s)", 3), ("c1_rule_switches", "switches still holding a rule on c1 (of 50)", 1), ("other_legit_rule_switches", "switches with rules on other legitimate hosts", 1),
               ("loss_pct", "ping loss c1 (%)", 2), ("throughput_mbps", "iperf c2 (Mbit/s)", 2), ("rtt_ms", "ping RTT c1 (ms)", 2), ("ctl_cpu", "controller CPU (% of one core, summed)", 2), ("pin_rate", "packet-in rate (/s)", 1)], "Wrong block: times, residual rules, traffic and cost")
bin_table(ST, [("restored", "restored (existing ground truth)"), ("target", "c1 restored"), ("all_legit", "all legitimate hosts restored"), ("legit_rule_left", "a mitigation rule still names a legitimate host"),
               ("attacker_detected", "attacker detected"), ("attacker_contained", "attack contained"), ("detect_ms_negative", "negative detection time"),
               ("premature", "classifier block of a legitimate host before t0"), ("ml_legit_after_t0", "classifier block of a legitimate host after t0"), ("false_closure", "declared recovered but not restored")], "UDP flood with 200 new flows/s (control scenario)")
num_table(ST, [("detect_ms", "detection latency (ms), attacker, ≥ 0 only", 1), ("recovery_s", "recovery time (s)", 3), ("loss_pct", "ping loss c1 (%)", 2), ("throughput_mbps", "iperf c2 (Mbit/s)", 2),
               ("rtt_ms", "ping RTT c1 (ms)", 2), ("other_legit_rule_switches", "switches with rules on legitimate hosts", 1), ("ctl_cpu", "controller CPU (%)", 2), ("pin_rate", "packet-in rate (/s)", 1)], "Flood: detection, times and traffic")
