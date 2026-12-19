#!/usr/bin/env python3
"""Figures of the revised manuscript, drawn from results/revision."""
import glob as _glob, os, pathlib, json, sys
_plugins = os.environ.get("CS_PLUGINS") or (os.environ["CS_WORKDIR"].rpartition("/claude-science-work/")[0] if os.environ.get("CS_WORKDIR") else os.environ.get("HOME", "")) + "/.claude/plugins/synced/*"
try:
    _helper_files = [f for g in ("", "~g*") for f in _glob.glob(_plugins + "/claude-science" + g + "/skills/sci-core-figure-style/kernel.py") if os.path.isfile(f) and os.access(f, os.R_OK) and (_plugins == os.environ.get("CS_PLUGINS") or os.name == "posix" and all(not s.st_mode & (0o22 if s.st_gid else 2) and s.st_uid in (0, os.getuid()) for s in map(os.stat, [f, *list(pathlib.Path(f).parents)[:8]])))]
    exec(pathlib.Path(max(_helper_files, key=os.path.getctime) if len({f.rpartition("/claude-science")[0] for f in _helper_files}) == 1 else "/helpers-not-found").read_text(encoding="utf-8"))
except OSError:
    print("figure helpers not loaded")
    apply_figure_style = lambda **k: None
    set_frame = panel_letter = goodness_arrow = lambda *a, **k: None
    panel_crops = lambda *a, **k: {}
    render_check = lambda *a, **k: dict.fromkeys(("overlaps", "outside", "cut", "small", "on_data"), ())
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt, numpy as np
R, OUT = sys.argv[1], sys.argv[2]; apply_figure_style(sizes=(8, 7, 7)); W = 5.2
S = json.load(open(R + "/summary.json")); B, O, G, K = "#1F5A99", "#C8641B", "#2E7D5B", "#6B6B6B"
def save(f, n):
    f.savefig(f"{OUT}/{n}.pdf"); f.savefig(f"/tmp/{n}.png", dpi=220); c = render_check(f, final_width_in=W, min_pt=6); print(n, {k: v for k, v in c.items() if v})
# ------------------------------------------------------------ residual risk
f, a = plt.subplots(1, 2, figsize=(W, 2.3), width_ratios=[1.25, 1], layout="constrained")
M = S["main"]; ks = ["none", "detect_only", "hybrid", "full"]; lb = ["No defense", "Detection only", "Mitigation without\nassurance", "Complete\nIASH-IBN"]; y = np.arange(4)[::-1]
F = np.array([.4 * M[k]["F"]["mean"] for k in ks]); P = np.array([.4 * M[k]["P"]["mean"] for k in ks]); Q = np.array([.2 * M[k]["S"]["mean"] for k in ks])
a[0].barh(y, F, color=B, label="Flow term", height=.55); a[0].barh(y, P, left=F, color="#9DBFE0", hatch="////", edgecolor="white", label="Policy term", height=.55); a[0].barh(y, Q, left=F + P, color=O, label="Service term (0)", height=.55)
for i, k in enumerate(ks):
    t = F[i] + P[i] + Q[i]; a[0].text(t + .02, y[i], f"{t:.2f}", va="center", fontsize=7)
a[0].set_yticks(y, lb); a[0].set_xlim(0, 1); a[0].set_xlabel("Residual risk"); a[0].set_title("70 live runs each"); a[0].legend(loc="lower right", fontsize=7, handlelength=1.4, borderaxespad=0.2)
Z = np.load(R + "/sens.npy"); h = a[1].tricontourf(Z[:, 0], Z[:, 1], Z[:, 4], levels=np.linspace(0, 1, 11), cmap="Blues")
a[1].plot([.4], [.4], "o", color=O, ms=5, mec="white"); a[1].annotate("used here", (.4, .4), (.5, .62), fontsize=7, arrowprops=dict(arrowstyle="-", lw=.6))
a[1].set_xlabel(r"Flow weight $\alpha$"); a[1].set_ylabel(r"Policy weight $\beta$"); a[1].set_title("Detection only, all weights"); cb = f.colorbar(h, ax=a[1], ticks=[0, .5, 1]); cb.set_label("Residual risk")
panel_letter(a[0], "a", dx=-.5); panel_letter(a[1], "b", dx=-.28); save(f, "fig_risk")
# ------------------------------------------------------------ scalability
N = [4, 8, 12, 25, 50, 75, 100]; U = [S["scale_udp"][f"{n}|network"] for n in N]; E = [S["scale_udp"][f"{n}|edge"] for n in N]
f, a = plt.subplots(1, 3, figsize=(W, 2.2), layout="constrained")
g = lambda L, k, sc=1: ([x[k]["mean"] / sc for x in L], [x[k]["sd"] / sc for x in L])
m, s = g(U, "collect"); a[0].errorbar(N, m, s, color=B, marker="s", ms=3.5, lw=1.1, capsize=2, label="Table read-back")
m, s = g(U, "install"); a[0].errorbar(N, m, s, color=O, marker="o", ms=3.5, lw=1.1, capsize=2, label="Rules, all switches")
m, s = g(E, "install"); a[0].errorbar(N, m, s, color=K, marker="^", ms=3.5, lw=1.1, ls="--", capsize=2, label="Rules, ingress only")
a[0].set_xlabel("Switches"); a[0].set_ylabel("Time (ms)"); a[0].set_title("Control-plane steps"); a[0].set_ylim(0, 265); a[0].legend(loc="upper left", fontsize=7, handlelength=1.6)
raw = [json.loads(l) for l in open(R + "/campaign_scale.jsonl")]
for n in N:
    v = [r["recovery_ms"] / 1e3 for r in raw if not r.get("error") and r["switches"] == n and r["attack"] == "udp_flood" and r["scope"] == "network" and r.get("recovery_ms")]
    a[1].plot(n + np.linspace(-1.5, 1.5, len(v)), v, "o", ms=2.2, color=B, alpha=.45); a[1].plot([n - 3, n + 3], [np.median(v)] * 2, color="black", lw=1.4)
a[1].set_xlabel("Switches"); a[1].set_ylabel("Recovery time (s)"); a[1].set_title("UDP flood"); a[1].set_ylim(0); a[1].margins(x=.04)
L = S["load"]; X = [0, 50, 100, 200, 400]; pos = np.arange(5)
raw = [json.loads(l) for l in open(R + "/campaign_load.jsonl")]
for i, x in enumerate(X):
    v = [r for r in raw if not r.get("error") and r["storm"] == x]; ok = [r["recovery_ms"] / 1e3 for r in v if r.get("recovery_ms") and r["gt_recovered"]]
    a[2].plot(i + np.linspace(-.15, .15, len(ok)), ok, "o", ms=2.8, color=B, alpha=.6)
    if ok: a[2].plot([i - .25, i + .25], [np.median(ok)] * 2, color="black", lw=1.4)
    a[2].text(i, 1.0, f"{L[str(x)]['declared_recovered']['k']}/{L[str(x)]['declared_recovered']['n']}", transform=a[2].get_xaxis_transform(), ha="center", va="top", fontsize=7)
a[2].set_xticks(pos, X); a[2].set_xlabel("New flows per second"); a[2].set_ylabel("Recovery time (s)"); a[2].set_title("Runs verified"); a[2].set_ylim(0, a[2].get_ylim()[1] * 1.2); a[2].margins(x=.08)
[panel_letter(x, c, dx=-.32) for x, c in zip(a, "abc")]; save(f, "fig_scale")
# ------------------------------------------------------------ ROC / PR of the archived model
from sklearn.metrics import precision_recall_curve, roc_curve
D = np.load(R + "/archived_test.npy"); yy, p = D[:, 0], D[:, 1]; fp, tp, _ = roc_curve(yy, p); pr, rc, _ = precision_recall_curve(yy, p); h = p >= .5; op = ((h & (yy == 0)).sum() / (yy == 0).sum(), (h & (yy == 1)).sum() / (yy == 1).sum()); opp = (op[1], (h & (yy == 1)).sum() / h.sum())
f, a = plt.subplots(1, 2, figsize=(W, 2.5), layout="constrained")
a[0].plot(fp, tp, color=B, lw=1.4); a[0].plot([0, 1], [0, 1], ls="--", color=K, lw=.8); a[0].text(.6, .5, "random", fontsize=7, color=K, rotation=42); a[0].plot(*op, "o", color=O, ms=4); a[0].set_xlabel("False-positive rate"); a[0].set_ylabel("True-positive rate"); a[0].set_title("ROC curve"); i = a[0].inset_axes([.42, .12, .52, .3]); i.plot(fp, tp, color=B, lw=1.2); i.plot(*op, "o", color=O, ms=3.5); i.set_xlim(-.0001, .003); i.set_ylim(.998, 1.0002); i.set_xticks([0, .002]); i.set_yticks([.998, 1])
a[1].plot(rc, pr, color=B, lw=1.4); a[1].axhline(yy.mean(), ls="--", color=K, lw=.8); a[1].text(.02, yy.mean() - .015, "share of attacks", fontsize=7, color=K, va="top"); a[1].plot(*opp, "o", color=O, ms=4); a[1].set_ylim(.4, 1.02); a[1].set_xlabel("Recall"); a[1].set_ylabel("Precision"); a[1].set_title("Precision-recall curve"); i = a[1].inset_axes([.42, .12, .52, .3]); i.plot(rc, pr, color=B, lw=1.2); i.plot(*opp, "o", color=O, ms=3.5); i.set_xlim(.996, 1.0002); i.set_ylim(.998, 1.0002); i.set_xticks([.996, 1]); i.set_yticks([.998, 1])
[x.margins(.03) for x in a]; panel_letter(a[0], "a", dx=-.2); panel_letter(a[1], "b", dx=-.2); save(f, "fig_roc")
# ------------------------------------------------------------ detectors on three datasets
Dn = [("synthetic", "Synthetic IBN-SDN"), ("live", "Live flows"), ("public", "CICIDS2017 subset")]; mo = ["XGBoost", "LightGBM", "RF", "DT", "SVM", "MLP", "1D-CNN", "CNN-LSTM", "Transformer"]
f, a = plt.subplots(1, 3, figsize=(W, 2.5), sharey=True, layout="constrained"); y = np.arange(9)[::-1]
for x, (k, t), c in zip(a, Dn, "abc"):
    V = json.load(open(f"{R}/detector_{k}.json"))["cv"]
    for j, n in enumerate(mo):
        col = O if n == "XGBoost" else B if j < 5 else G; x.errorbar(V[n]["f1"][0], y[j], xerr=V[n]["f1"][1], fmt="o" if j < 5 else "D", color=col, ms=4, lw=1, capsize=2)
    x.axhline(3.5, color=K, lw=.5, ls=":"); x.set_title(t); x.set_xlabel("F1-score"); x.margins(x=.12); x.locator_params(axis="x", nbins=3); panel_letter(x, c, dx=-.1 if c != "a" else -.5)
a[0].set_yticks(y, mo); save(f, "fig_models")
