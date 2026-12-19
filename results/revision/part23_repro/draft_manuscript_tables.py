#!/usr/bin/env python3
"""Draft contents of the new manuscript tables of Sections 6.11.2 and 6.11.3 (for the revision plan; not applied).

usage: draft_manuscript_tables.py <results/revision/part23_repro> > manuscript_table_drafts.md
Reads only confirm_analysis.json, mlonly_analysis.json, peers_analysis.json and paired_risk_differences.json. Every cell is
printed from those files; nothing is typed by hand. Proportions: k/n with Wilson 95 % CI; differences: paired 95 % CI
(paired_risk_differences.py); times: mean +- SD (n), detection latency only for detect_ms >= 0."""
import json, sys

D = sys.argv[1]
C = json.load(open(f"{D}/confirm_analysis.json")); M = json.load(open(f"{D}/mlonly_analysis.json")); P = json.load(open(f"{D}/paired_risk_differences.json"))["groups"]
pc = lambda e: f"{e['k']}/{e['n']}"
ci = lambda e: f"[{100 * e['ci95'][0]:.1f}, {100 * e['ci95'][1]:.1f}] %"
ms = lambda e, f=".0f": f"{e['mean']:{f}} ± {e['sd']:{f}} ({e['n']})" if e.get("n") else "—"
rd = lambda g, b: f"{P[g][b]['diff']:+.3f} [{P[g][b]['paired_ci95'][0]:+.3f}, {P[g][b]['paired_ci95'][1]:+.3f}]"


def block(title, A, gname, sizes, lat_key, lat_label):
    print(f"\n### {title}\n")
    print(f"| switches | pairs | legitimate host restricted K1 → K3 (K3 Wilson CI) | paired difference [95 % CI] | blocked as a whole K1 → K3 | all legitimate hosts restored K1 → K3 | contained K1 → K3 | {lat_label} K1 → K3, ms, mean ± SD (n) | recovery K1 → K3, s, mean ± SD (n) |")
    print("|---|---|---|---|---|---|---|---|---|")
    for s in list(sizes) + ["all"]:
        e = A["by_size"][s] if s != "all" else A["all"]; g = f"{gname} | {s} switches" if s != "all" else f"{gname} | all sizes"
        print(f"| {s} | {e['legit_restricted']['K1']['n']} | {pc(e['legit_restricted']['K1'])} → {pc(e['legit_restricted']['K3'])} ({ci(e['legit_restricted']['K3'])}) | {rd(g, 'legit_restricted')} | "
              f"{pc(e['legit_blocked']['K1'])} → {pc(e['legit_blocked']['K3'])} | {pc(e['all_legit']['K1'])} → {pc(e['all_legit']['K3'])} | {pc(e['contained']['K1'])} → {pc(e['contained']['K3'])} | "
              f"{ms(e[lat_key]['K1'])} → {ms(e[lat_key]['K3'])} | {ms(e['recovery_s']['K1'], '.2f')} → {ms(e['recovery_s']['K3'], '.2f')} |")


print("## Draft: new table in Section 6.11.2 (Testbed C)")
block("(a) Complete framework (hybrid, mode full), K = 1 first in every pair", C, "confirm (Part 2, hybrid full mode)", ("8", "50", "75", "100"), "detect_ms", "attacker detection")
block("(b) Classifier-only verified mode (ml_only_verified), order counterbalanced", M, "supplementary classifier-only", ("8", "100"), "classifier_ms", "classifier detection")
e = M["all"]
print(f"\nClassifier-only, policy violations detected by the drift check K1 → K3: {pc(e['detected_drift']['K1'])} → {pc(e['detected_drift']['K3'])}; "
      f"policy violation not detected (no attacker or drift incident): {pc(e['missed']['K1'])} → {pc(e['missed']['K3'])}.")

print("\n## Draft: new table in Section 6.11.3 (Testbed C, 50 switches, wrong block injected on c1, 10 paired runs per row)\n")
Q = json.load(open(f"{D}/peers_analysis.json"))
print("| controllers | restored, independent → shared | paired difference [95 % CI] | target client restored | all legitimate hosts restored | escalated | recovery with sharing, s, mean ± SD (n) | controller CPU, % of one core |")
print("|---|---|---|---|---|---|---|---|")
for c in (2, 4):
    g = f"peers (Part 3) | {c} controllers, wrong block injected"; p = P[g]
    f = lambda b: f"{p[b]['control']}/{p[b]['n']} → {p[b]['treated']}/{p[b]['n']}"
    G = Q["groups"][f"{c} controllers, wrong block injected"]
    print(f"| {c} | {f('restored')} | {rd(g, 'restored')} | {f('target_client_restored')} | {f('all_legit_restored')} | {f('escalated')} | {ms(G['recovery_s']['1'], '.2f')} | {G['ctl_cpu']['0']['mean']:.2f} → {G['ctl_cpu']['1']['mean']:.2f} |")
print("\nControl scenario (UDP flood with 200 new flows/s, same cells): restored independent → shared " + "; ".join(
    f"{c} controllers {P[f'peers (Part 3) | {c} controllers, 200 new flows/s']['restored']['control']}/10 → {P[f'peers (Part 3) | {c} controllers, 200 new flows/s']['restored']['treated']}/10" for c in (2, 4)) + ".")
