#!/usr/bin/env python3
"""Offline replay of the recorded live flows through the K-in-a-row rule (no live experiment).

usage: .venv/bin/python replay_live_flows.py <results/revision> <out.json>
Data: results/revision/live_flows.jsonl, recorded by the controller itself in 'collect' mode (8 switches, no mitigation):
one row per flow and poll in which the flow had new packets, with the 18 features the deployed model reads.  The
controller evaluates only flows towards the protected server, at their ingress switch, and skips polls without new
packets (neither counting nor resetting), so a flow's rows in time order are exactly the sequence the counter sees.
Flow identity as in the controller: (run, switch, src, dst, protocol, dst_port).

Two scorings:
  deployed     results/revision/live_xgboost.joblib as deployed.  It was trained on ALL of live_flows.jsonl
               (detector_study.py train_live), so this replay is in-sample and optimistic.
  out_of_fold  the same training recipe (train_live: all rows, no cleaning, class weights, XGBoost settings, no context
               features), refitted 5 times with GroupKFold by run; every row is scored by the model that did not see its
               run.  This is the independent estimate.
A flow triggers with K if it has K positive polls (p >= 0.5) in a row; the trigger poll is the poll index of the K-th.
Attack rows are labelled with the attack name in the data; 'normal' rows are legitimate traffic.  Nothing is filtered
except the destination (protected server), as in the controller.  The rule detectors are not replayed: this measures
what the classifier alone would do."""
import json, sys
import numpy as np, pandas as pd, joblib
from sklearn.model_selection import GroupKFold
from sklearn.pipeline import Pipeline
from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import StandardScaler, OneHotEncoder

R, out = sys.argv[1], sys.argv[2]
# detector_study.py imports lightgbm, which the controller environment (the one whose scikit-learn/xgboost load the
# deployed model) does not have; its constants are therefore copied here and checked against its source text.
import types, re
from xgboost import XGBClassifier
SRC = open(__file__.rsplit("/results/", 1)[0] + "/revision/detector_study.py").read()
F18 = ["switch_id", "src_zone", "dst_zone", "src_port", "dst_port", "protocol", "packet_count", "byte_count", "duration_sec", "packet_rate", "byte_rate",
       "flow_count_per_src", "unique_dst_ip_count", "unique_dst_port_count", "icmp_count", "syn_count", "udp_count", "packet_in_rate"]
CTX = ["switch_id", "src_zone", "dst_zone", "src_port", "dst_port"]
XGB = dict(n_estimators=200, max_depth=6, learning_rate=.05, subsample=.9, colsample_bytree=.9, eval_metric="logloss", random_state=42, n_jobs=2)
assert 'dict(n_estimators=200, max_depth=6, learning_rate=.05, subsample=.9, colsample_bytree=.9, eval_metric="logloss", random_state=42, n_jobs=2)' in SRC
assert eval(re.search(r"^F18 = (\[.*?\])", SRC, re.S | re.M).group(1)) == F18 and eval(re.search(r"^CTX = (\[.*?\])", SRC, re.M).group(1)) == CTX
DS = types.SimpleNamespace(F18=F18, CTX=CTX, xgb=lambda **k: XGBClassifier(**{**XGB, **k}))

d = pd.read_json(f"{R}/live_flows.jsonl", lines=True); d["y"] = (d.label != "normal").astype(int)
O = dict(rows_total=len(d), runs=int(d.run.nunique()))
# ---- deployed model, in-sample
m = joblib.load(f"{R}/live_xgboost.joblib")
d["p_deployed"] = m.predict_proba(d[DS.F18])[:, 1]
# ---- out-of-fold, identical recipe to train_live
c = [x for x in DS.F18 if x not in DS.CTX]; p = np.zeros(len(d))
for a, b in GroupKFold(5).split(d, d.y, d.run):
    tr = d.iloc[a]; y = tr.y.values; w = np.where(y == 1, (y == 0).sum() / max(1, (y == 1).sum()), 1.0)
    P = ColumnTransformer([("n", StandardScaler(), [x for x in c if x != "protocol"]), ("c", OneHotEncoder(handle_unknown="ignore", sparse_output=False), ["protocol"])])
    p[b] = Pipeline([("p", P), ("m", DS.xgb(n_jobs=4))]).fit(tr[DS.F18], y, m__sample_weight=w).predict_proba(d.iloc[b][DS.F18])[:, 1]
d["p_oof"] = p

e = d[d.dst_ip == "10.0.9.100"].sort_values("t")                 # the population the controller evaluates
O["rows_evaluated"] = len(e)
KEY = ["run", "switch_id", "src_ip", "dst_ip", "protocol", "dst_port"]


def first_run(pos, K):
    n = 0
    for i, v in enumerate(pos, 1):
        n = n + 1 if v else 0
        if n >= K: return i
    return None


def summarise(col):
    F = []
    for k, g in e.groupby(KEY, sort=False):
        pos = list(g[col].values >= 0.5); lab = g.label.iloc[0] if g.label.nunique() == 1 else "mixed"
        F.append(dict(run=k[0], src=k[2], label=lab, polls=len(g), positives=int(sum(pos)),
                      **{f"K{K}": first_run(pos, K) for K in (1, 2, 3)}))
    F = pd.DataFrame(F); S = {}
    S["flows"] = {str(k): int(v) for k, v in F.label.value_counts().items()}
    S["row_positive_rate"] = {lab: float((g[col] >= .5).mean()) for lab, g in e.groupby("label")}
    for lab, g in F.groupby("label"):
        s = dict(flows=len(g), polls_median=float(g.polls.median()), flows_with_3plus_polls=int((g.polls >= 3).sum()))
        for K in (1, 2, 3):
            t = g[f"K{K}"].dropna(); s[f"K{K}_flows_triggered"] = int(len(t)); s[f"K{K}_share"] = len(t) / len(g)
            s[f"K{K}_trigger_poll_median"] = float(t.median()) if len(t) else None
        S[lab] = s
    # per run: is the attacker caught by the classifier alone (any attacker flow triggers)?  legitimate sources hit?
    runs = {}
    for K in (1, 3):
        att = F[F.label != "normal"].groupby("run")[f"K{K}"].apply(lambda s: s.notna().any())
        leg = F[F.label == "normal"].groupby("run")[f"K{K}"].apply(lambda s: s.notna().any())
        lab = F[F.label != "normal"].groupby("run").label.first()
        runs[f"K{K}"] = dict(attack_runs=int(len(att)), attacker_caught=int(att.sum()),
                             attacker_caught_by_attack={a: f"{int(att[lab == a].sum())}/{int((lab == a).sum())}" for a in sorted(lab.unique())},
                             runs_with_legit_flow_triggered=f"{int(leg.sum())}/{int(len(leg))}")
    S["per_run"] = runs
    return S


O["deployed_in_sample"] = summarise("p_deployed"); O["out_of_fold"] = summarise("p_oof")
json.dump(O, open(out, "w"), indent=1, default=str); print(json.dumps(O, indent=1, default=str))
