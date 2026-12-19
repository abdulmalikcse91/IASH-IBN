#!/usr/bin/env python3
"""Detector study for the revision. Every split, seed and setting is fixed here.

usage: detector_study.py <part> <results_dir>
parts: synthetic | live | public | adversarial | sample
sample: detector_study.py sample <results_dir> <public_sample_NAME.csv.xz> <NAME>
"""
import json, os, random, sys, time, warnings
warnings.filterwarnings("ignore"); os.environ["TF_CPP_MIN_LOG_LEVEL"] = "3"; os.environ["CUDA_VISIBLE_DEVICES"] = ""
import numpy as np, pandas as pd
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE)
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (average_precision_score, confusion_matrix, f1_score, matthews_corrcoef, roc_auc_score)
from sklearn.model_selection import GroupKFold, StratifiedKFold, train_test_split
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.svm import LinearSVC, SVC
from sklearn.tree import DecisionTreeClassifier
from xgboost import XGBClassifier
from lightgbm import LGBMClassifier
F18 = ["switch_id", "src_zone", "dst_zone", "src_port", "dst_port", "protocol", "packet_count", "byte_count", "duration_sec", "packet_rate", "byte_rate",
       "flow_count_per_src", "unique_dst_ip_count", "unique_dst_port_count", "icmp_count", "syn_count", "udp_count", "packet_in_rate"]
CTX = ["switch_id", "src_zone", "dst_zone", "src_port", "dst_port"]

def pre(X):
    cat = [c for c in X if X[c].dtype == object or str(X[c].dtype).startswith("str")]; num = [c for c in X if c not in cat]
    return ColumnTransformer([("n", Pipeline([("i", SimpleImputer(strategy="median")), ("s", StandardScaler())]), num),
                              ("c", OneHotEncoder(handle_unknown="ignore", sparse_output=False), cat)])

def xgb(**k): return XGBClassifier(**{**dict(n_estimators=200, max_depth=6, learning_rate=.05, subsample=.9, colsample_bytree=.9, eval_metric="logloss", random_state=42, n_jobs=2), **k})
CLASSIC = {"DT": lambda: DecisionTreeClassifier(random_state=42, class_weight="balanced"),
           "RF": lambda: RandomForestClassifier(150, random_state=42, class_weight="balanced", n_jobs=2), "XGBoost": xgb,
           "LightGBM": lambda: LGBMClassifier(n_estimators=200, random_state=42, verbose=-1, n_jobs=2),
           "SVM": lambda: SVC(kernel="rbf", class_weight="balanced", random_state=42, cache_size=800)}

def deep(kind, d, seed=0):
    import tensorflow as tf
    from tensorflow.keras import layers as L, Model
    tf.keras.utils.set_random_seed(seed); i = L.Input((d,))
    if kind == "MLP": x = L.Dense(128, "relu")(i); x = L.Dropout(.2)(x); x = L.Dense(64, "relu")(x); x = L.Dense(32, "relu")(x)
    else:
        s = L.Reshape((d, 1))(i)
        if kind == "1D-CNN": x = L.Conv1D(64, 3, padding="same", activation="relu")(s); x = L.Conv1D(64, 3, padding="same", activation="relu")(x); x = L.GlobalMaxPooling1D()(x)
        if kind == "CNN-LSTM": x = L.Conv1D(64, 3, padding="same", activation="relu")(s); x = L.MaxPooling1D(2)(x); x = L.LSTM(64)(x)
        if kind == "Transformer":
            x = L.Dense(32)(s) + L.Embedding(d, 32)(tf.range(d))
            for _ in range(2):
                a = L.MultiHeadAttention(4, 8)(x, x); x = L.LayerNormalization()(x + a); f = L.Dense(32)(L.Dense(64, "relu")(x)); x = L.LayerNormalization()(x + f)
            x = L.GlobalAveragePooling1D()(x)
        x = L.Dense(32, "relu")(x)
    m = Model(i, L.Dense(1, "sigmoid")(x)); m.compile(tf.keras.optimizers.Adam(1e-3), "binary_crossentropy"); return m
DEEP = ["MLP", "1D-CNN", "CNN-LSTM", "Transformer"]

def scores(y, p, t=.5):
    h = (p >= t).astype(int); tn, fp, fn, tp = confusion_matrix(y, h, labels=[0, 1]).ravel()
    return dict(acc=(tp + tn) / len(y), precision=tp / max(1, tp + fp), recall=tp / max(1, tp + fn), f1=f1_score(y, h), f1_macro=f1_score(y, h, average="macro"), fpr=fp / max(1, fp + tn), fnr=fn / max(1, fn + tp),
                mcc=matthews_corrcoef(y, h), auc=roc_auc_score(y, p), ap=average_precision_score(y, p), cm=[int(tn), int(fp), int(fn), int(tp)])

def fit_predict(name, Xa, ya, Xb, seed=0, weight=True, groups=None):
    """Returns P(attack), training seconds and per-sample inference time in ms."""
    P = pre(Xa); A = P.fit_transform(Xa).astype("float32"); B = P.transform(Xb).astype("float32"); t = time.time(); w = {0: len(ya) / 2 / max(1, (ya == 0).sum()), 1: len(ya) / 2 / max(1, (ya == 1).sum())}
    if name in DEEP:
        import tensorflow as tf
        tf.keras.backend.clear_session(); m = deep(name, A.shape[1], seed); r = np.random.RandomState(seed)
        if groups is not None: g = np.unique(groups); v = np.isin(groups, r.choice(g, max(1, len(g) // 8), replace=False))
        else: v = r.rand(len(ya)) < .12
        m.fit(A[~v], ya[~v], validation_data=(A[v], ya[v]), epochs=30, batch_size=512, verbose=0, class_weight=w if weight else None,
              callbacks=[tf.keras.callbacks.EarlyStopping(patience=4, restore_best_weights=True)])
        tr = time.time() - t; m.predict(B[:512], batch_size=512, verbose=0); t = time.time(); p = m.predict(B, batch_size=1024, verbose=0).ravel()
    else:
        m = CLASSIC[name](); sw = np.where(ya == 1, w[1], w[0]) if weight and name in ("XGBoost", "LightGBM") else None
        m.fit(A, ya, **({"sample_weight": sw} if sw is not None else {})); tr = time.time() - t; t = time.time()
        p = m.predict_proba(B)[:, 1] if hasattr(m, "predict_proba") and name != "SVM" else 1 / (1 + np.exp(-np.clip(m.decision_function(B), -50, 50)))
    return p, tr, (time.time() - t) / len(B) * 1e3

def mean_sd(L): return {k: [float(np.mean([r[k] for r in L])), float(np.std([r[k] for r in L], ddof=1))] for k in L[0] if k != "cm"}

LEGIT_PORTS = {0, 53, 80, 443, 5001, 5201, 8080}
def load_live(path, requests_only=True, clean=True):
    """Live flows.  The deployed loop evaluates flows towards the protected server, so the
    study uses the same population; reply flows are recorded but not evaluated.

    Cleaning: packet-in messages that were still queued when a run ended are processed in the
    next run and get the label 'normal' there.  Legitimate generators only use LEGIT_PORTS,
    so 'normal' records on other ports are such leftovers.  Records from the attacker of the
    previous run in the first 2.5 s of a run are removed for the same reason."""
    d = pd.read_json(path, lines=True); d["y"] = (d.label != "normal").astype(int); n = len(d)
    if clean:
        att = d[d.y == 1].groupby("run").src_ip.first().to_dict(); t0 = d.groupby("run").t.min()
        stale = (d.y == 0) & ((~d.dst_port.isin(LEGIT_PORTS)) | ((d.src_ip == d.run.map(lambda r: att.get(r - 1))) & (d.t < d.run.map(t0) + 2.5)))
        d = d[~stale]; print("stale records removed", int(stale.sum()), "of", n)
    return d[d.dst_ip == "10.0.9.100"].reset_index(drop=True) if requests_only else d.reset_index(drop=True)

def compare(X, y, splits, names, groups=None, log=""):
    out = {}; folds = {n: [] for n in names}; pooled = {n: np.zeros(len(y)) for n in names}
    for k, (a, b) in enumerate(splits):
        for n in names:
            p, tr, inf = fit_predict(n, X.iloc[a], y[a], X.iloc[b], seed=k, groups=None if groups is None else groups[a]); s = scores(y[b], p); s.update(train_s=tr, infer_ms=inf); folds[n].append(s); pooled[n][b] = p
            print(log, k, n, round(s["f1"], 5), round(s["fpr"], 5), round(tr, 1), flush=True)
    for n in names: out[n] = dict(mean_sd(folds[n]), folds=[f["f1"] for f in folds[n]], cm=np.sum([f["cm"] for f in folds[n]], 0).tolist())
    return out, pooled

def stat_tests(res):
    from scipy.stats import friedmanchisquare, wilcoxon
    N = list(res); M = [res[n]["folds"] for n in N]; s, p = friedmanchisquare(*M); return dict(chi2=float(s), p=float(p), models=N)

def synthetic(R):
    import joblib
    sys.path.insert(0, ROOT + "/datasets"); import generate_ibn_sdn_dataset as g
    def gen(seed):
        random.seed(seed); np.random.seed(seed); base = pd.Timestamp("2026-05-20T09:00:00")
        fr = [g.GENERATORS[l](c, base + pd.to_timedelta(i * 100000, unit="s"))[g.FINAL_COLUMNS] for i, (l, c) in enumerate(g.BETTER_TARGET_COUNTS.items())]
        return pd.concat(fr, ignore_index=True).sample(frac=1, random_state=seed).reset_index(drop=True)
    d, d101 = gen(42), gen(101); y = (d.label != "normal").astype(int).values; y1 = (d101.label != "normal").astype(int).values; X = d[F18]; O = {}
    a, b = train_test_split(np.arange(len(d)), test_size=.3, random_state=42, stratify=y); v, te = train_test_split(b, test_size=.5, random_state=42, stratify=y[b])
    try:                                            # archived artefact of the submission
        m = joblib.load(ROOT + "/models/ml_revision/xgboost_pipeline.joblib"); p = m.predict_proba(X.iloc[te])[:, 1]; O["archived_test"] = scores(y[te], p); np.save(R + "/archived_test.npy", np.c_[y[te], p]); rs = np.random.RandomState(0); B = []
        for _ in range(2000):
            i = rs.randint(0, len(te), len(te)); s = scores(y[te][i], p[i]); B.append([s[k] for k in ("acc", "precision", "recall", "f1", "auc", "ap")])
        O["archived_boot"] = np.percentile(B, [2.5, 97.5], axis=0).T.tolist(); O["archived_seed101"] = scores(y1, m.predict_proba(d101[F18])[:, 1])
        from sklearn.inspection import permutation_importance
        q = permutation_importance(m, X.iloc[te], y[te], scoring="f1", n_repeats=5, random_state=0); O["permutation"] = dict(sorted(zip(F18, map(float, q.importances_mean)), key=lambda t: -t[1])[:6])
        import xgboost; pp = m.named_steps["preprocessor"]; mm = list(m.named_steps.values())[-1]; Z = pp.transform(X.iloc[te]); C = np.abs(mm.get_booster().predict(xgboost.DMatrix(Z), pred_contribs=True)[:, :-1]).mean(0)
        nm = [n.split("__", 1)[1] for n in pp.get_feature_names_out()]; ag = {}
        for n_, c_ in zip(nm, C): k_ = next((f for f in sorted(F18, key=len, reverse=True) if n_.startswith(f)), n_); ag[k_] = ag.get(k_, 0) + float(c_)
        O["shap_mean_abs"] = dict(sorted(ag.items(), key=lambda t: -t[1])[:6])
    except Exception as e: O["archived_error"] = repr(e)
    sk = list(StratifiedKFold(5, shuffle=True, random_state=42).split(X, y)); r = np.random.RandomState(0)
    # SVM and deep models use the same 30 % stratified subsample in every fold
    sub = np.sort(train_test_split(np.arange(len(d)), train_size=.3, random_state=1, stratify=y)[0]); Xs, ys = X.iloc[sub].reset_index(drop=True), y[sub]
    O["cv"], _ = compare(Xs, ys, list(StratifiedKFold(5, shuffle=True, random_state=42).split(Xs, ys)), list(CLASSIC) + DEEP, log="syn"); O["cv_n"] = len(sub); O["friedman"] = stat_tests(O["cv"])
    # leakage audit
    O["single_auc"] = {c: float(max(q := roc_auc_score(y, X[c]), 1 - q)) for c in F18 if X[c].dtype != object and not str(X[c].dtype).startswith("str")}
    z = pd.crosstab(d.src_zone, y).to_dict(); O["zone_table"] = {str(k): v for k, v in z.items()}
    def f1x(cols, yy=None):
        yy = y if yy is None else yy; P = pre(X[cols]); m = xgb().fit(P.fit_transform(X[cols].iloc[a]), yy[a]); return scores(yy[te], m.predict_proba(P.transform(X[cols].iloc[te]))[:, 1])
    O["ablation"] = {"all 18": f1x(F18), "no packet_in_rate": f1x([c for c in F18 if c != "packet_in_rate"]), "no flow_count_per_src": f1x([c for c in F18 if c != "flow_count_per_src"]), "no context (zones, ports, switch)": f1x([c for c in F18 if c not in CTX]),
                     "no src_zone": f1x([c for c in F18 if c != "src_zone"]), "no packet_in_rate, flow_count_per_src, context": f1x([c for c in F18 if c not in CTX + ["packet_in_rate", "flow_count_per_src"]]), "packet_in_rate + flow_count_per_src only": f1x(["packet_in_rate", "flow_count_per_src"]), "src_zone only": f1x(["src_zone"])}
    yp = y.copy(); r.shuffle(yp); O["permuted_labels"] = f1x(F18, yp); O["duplicates"] = int(X.duplicated().sum())
    json.dump(O, open(R + "/detector_synthetic.json", "w"), indent=1, default=str)

def live(R):
    import joblib
    d = load_live(R + "/live_flows.jsonl"); y = d.y.values; X = d[F18]; g = d.run.values; O = dict(n=len(d), runs=int(d.run.nunique()), counts=d.label.value_counts().to_dict())
    gk = list(GroupKFold(5).split(X, y, g))
    O["cv"], P = compare(X, y, gk, list(CLASSIC) + DEEP, groups=g, log="live"); O["friedman"] = stat_tests(O["cv"])
    O["per_class"] = {n: {c: float((P[n][(d.label == c).values] >= .5).mean()) for c in d.label.unique()} for n in P}
    O["cv_random_split"], _ = compare(X, y, list(StratifiedKFold(5, shuffle=True, random_state=42).split(X, y)), ["XGBoost"], log="live-rnd")
    O["cv_no_context"], Pn = compare(X[[c for c in F18 if c not in CTX]], y, gk, ["XGBoost", "RF", "CNN-LSTM"], groups=g, log="live-noctx")
    O["per_class_no_context"] = {c: float((Pn["XGBoost"][(d.label == c).values] >= .5).mean()) for c in d.label.unique()}
    m = joblib.load(ROOT + "/models/ml_revision/xgboost_pipeline.joblib"); O["transfer_archived"] = scores(y, m.predict_proba(X)[:, 1])
    O["transfer_per_class"] = {c: float(m.predict(X[(d.label == c).values]).mean()) for c in d.label.unique()}
    # class imbalance: attack share of the training and test folds reduced to the given ratio
    O["imbalance"] = {}; rs = np.random.RandomState(0)
    for share in (.5, .2, .1, .05, .01):
        for w in (False, True):
            fs = []
            for a, b in gk:
                def sub(i):
                    ne, po = i[y[i] == 0], i[y[i] == 1]; k = int(len(ne) * share / (1 - share)); return np.r_[ne, rs.choice(po, min(k, len(po)), replace=False)] if k < len(po) else np.r_[rs.choice(ne, int(len(po) * (1 - share) / share), replace=False), po]
                a, b = sub(a), sub(b); p, *_ = fit_predict("XGBoost", X.iloc[a], y[a], X.iloc[b], weight=w); fs.append(scores(y[b], p))
            O["imbalance"][f"{share}|{'weighted' if w else 'plain'}"] = mean_sd(fs)
    json.dump(O, open(R + "/detector_live.json", "w"), indent=1, default=str)

def train_live(R):
    """Model deployed in the closed-loop campaigns: XGBoost without context features shortcuts."""
    import joblib
    d = load_live(R + "/live_flows.jsonl", requests_only=False, clean=False); X = d[F18]; c = [x for x in F18 if x not in CTX]; y = d.y.values; w = np.where(y == 1, (y == 0).sum() / max(1, (y == 1).sum()), 1.0)
    P = ColumnTransformer([("n", StandardScaler(), [x for x in c if x != "protocol"]), ("c", OneHotEncoder(handle_unknown="ignore", sparse_output=False), ["protocol"])])
    m = Pipeline([("p", P), ("m", xgb(n_jobs=1))]).fit(X, y, m__sample_weight=w); joblib.dump(m, R + "/live_xgboost.joblib"); print("trained", len(d), d.label.value_counts().to_dict())

def deployed_check(R):
    """Does the deployed classifier, trained before the cleaning, differ from one trained on clean request flows?"""
    import joblib
    d = load_live(R + "/live_flows.jsonl"); y = d.y.values; g = d.run.values; c = [x for x in F18 if x not in CTX]; raw = load_live(R + "/live_flows.jsonl", False, False); O = {}
    for name, tr in (("as deployed", raw), ("clean requests", d)):
        p = np.zeros(len(d))
        for a, b in GroupKFold(5).split(d, y, g):
            q = tr[tr.run.isin(np.unique(g[a]))]; yy = q.y.values; w = np.where(yy == 1, (yy == 0).sum() / (yy == 1).sum(), 1.0); P = pre(q[c]); p[b] = xgb().fit(P.fit_transform(q[c]), yy, sample_weight=w).predict_proba(P.transform(d[c].iloc[b]))[:, 1]
        O[name] = scores(y, p); O[name]["pred"] = (p >= .5)
    O["agreement"] = float((O["as deployed"].pop("pred") == O["clean requests"].pop("pred")).mean()); json.dump(O, open(R + "/detector_deployed_check.json", "w"), indent=1); print(json.dumps(O))

def public(R):
    d = pd.read_csv(sys.argv[3]); n0 = len(d); d = d.replace([np.inf, -np.inf], np.nan).drop_duplicates().reset_index(drop=True); y = (d.Label != "BENIGN").astype(int).values; X = d.drop(columns=["Label"]); X = X.drop(columns=[c for c in X if X[c].nunique() < 2]); O = dict(n0=n0, n=len(d), features=X.shape[1], benign=int((y == 0).sum()))
    O["cv"], _ = compare(X, y, list(StratifiedKFold(5, shuffle=True, random_state=42).split(X, y)), list(CLASSIC) + DEEP, log="cic"); O["friedman"] = stat_tests(O["cv"])
    c = [k for k in X if k.strip().lower() != "destination port"]; O["no_port"], _ = compare(X[c], y, list(StratifiedKFold(5, shuffle=True, random_state=42).split(X, y)), ["XGBoost", "RF"], log="cic-np")
    json.dump(O, open(R + "/detector_public.json", "w"), indent=1, default=str)

def adversarial(R):
    """Evasion (attacker slows down / pads / fragments) and training-label poisoning on live flows."""
    sys.path.insert(0, HERE); from intent_translator import PolicyMatcher
    d = load_live(R + "/live_flows.jsonl"); y = d.y.values; c = [x for x in F18 if x not in CTX]; X = d[c]; g = d.run.values; gk = list(GroupKFold(5).split(X, y, g)); O = {}
    pol = json.load(open(R + "/campaign_policy.json")); M = PolicyMatcher(pol["policies"]); th = pol["thresholds"]
    viol = np.array([M.expected(s, t, p.lower(), int(q) if q else None) in ("deny", "unspecified") for s, t, p, q in zip(d.src_ip, d.dst_ip, d.protocol, d.dst_port)])
    def rules(D, v):
        p = D.protocol; r = D.packet_rate; sr = D.syn_count / np.maximum(D.duration_sec, 1)
        return v | ((p == "ICMP") & (r >= th["icmp_pps"])).values | ((p == "UDP") & (r >= th["udp_pps"])).values | ((p == "TCP") & (sr >= th["syn_pps"])).values | (D.unique_dst_port_count > th["unique_ports"]).values
    def shape(D, k, pad=1.0):
        D = D.copy()
        for q in ("packet_rate", "packet_count", "icmp_count", "syn_count", "udp_count"): D[q] = np.maximum(D[q] / k, np.where(D[q] > 0, 1, 0))
        for q in ("byte_rate", "byte_count"): D[q] = D[q] / k * pad
        for q in ("flow_count_per_src", "unique_dst_port_count"): D[q] = np.maximum(1, np.round(D[q] / k))
        D["packet_in_rate"] = D["packet_in_rate"] / k; return D
    models = []
    for a, b in gk: P = pre(X); models.append((P, xgb().fit(P.fit_transform(X.iloc[a]), y[a]), b))
    robust = []
    for a, b in gk:
        at = a[y[a] == 1]; E = [X.iloc[a]] + [shape(X.iloc[at], k, pad) for k, pad in ((2, 1), (5, 2), (20, 4))]; P = pre(X); XX = pd.concat(E, ignore_index=True); yy = np.r_[y[a], np.ones(3 * len(at), int)]; robust.append((P, xgb().fit(P.fit_transform(XX), yy), b))
    rows = []
    for k, pad in ((1, 1), (2, 1), (5, 1), (5, 4), (10, 4), (20, 4), (50, 8)):
        ml, adv, ru, hy, ha = [], [], [], [], []
        for (P, m, b), (P2, m2, _) in zip(models, robust):
            i = b[y[b] == 1]; D = shape(X.iloc[i], k, pad); e = m.predict(P.transform(D)) == 1; e2 = m2.predict(P2.transform(D)) == 1; q = rules(D, viol[i]); ml.append(e.mean()); adv.append(e2.mean()); ru.append(q.mean()); hy.append((e | q).mean()); ha.append((e2 | q).mean())
        rows.append(dict(slowdown=k, padding=pad, **{n: [float(np.mean(v)), float(np.std(v, ddof=1))] for n, v in dict(ml=ml, ml_adv_trained=adv, rules=ru, hybrid=hy, hybrid_adv=ha).items()}))
    O["evasion"] = rows
    def fpr(MM): return float(np.mean([(m.predict(P.transform(X.iloc[b[y[b] == 0]])) == 1).mean() for P, m, b in MM]))
    O["fpr"] = dict(ml=fpr(models), ml_adv_trained=fpr(robust), rules=float(rules(X[y == 0], viol[y == 0]).mean()))
    isf = d.label.isin(["icmp_flood", "syn_flood", "udp_flood"]).values; fl = []
    for k, pad in ((1, 1), (2, 1), (5, 1), (5, 4), (10, 4), (20, 4), (50, 8)):
        v = [[], [], []]
        for (P, m, b), (P2, m2, _) in zip(models, robust):
            i = b[isf[b]]; D = shape(X.iloc[i], k, pad); e = m.predict(P.transform(D)) == 1; q = rules(D, viol[i]); v[0].append(e.mean()); v[1].append((e | q).mean()); v[2].append(((m2.predict(P2.transform(D)) == 1) | q).mean())
        fl.append(dict(slowdown=k, padding=pad, ml=float(np.mean(v[0])), hybrid=float(np.mean(v[1])), hybrid_adv=float(np.mean(v[2]))))
    O["evasion_permitted_floods"] = fl; rs = np.random.RandomState(0); O["poisoning"] = []
    for f in (0, .05, .1, .2, .3, .4):
        S, H = [], []
        for a, b in gk:
            yy = y[a].copy(); i = np.where(yy == 1)[0]; yy[rs.choice(i, int(f * len(i)), replace=False)] = 0; P = pre(X); m = xgb().fit(P.fit_transform(X.iloc[a]), yy); p = m.predict_proba(P.transform(X.iloc[b]))[:, 1]; S.append(scores(y[b], p)); H.append(float(((p[y[b] == 1] >= .5) | rules(X.iloc[b[y[b] == 1]], viol[b[y[b] == 1]])).mean()))
        O["poisoning"].append(dict(flipped=f, f1=float(np.mean([s["f1"] for s in S])), recall=float(np.mean([s["recall"] for s in S])), fpr=float(np.mean([s["fpr"] for s in S])), hybrid_recall=float(np.mean(H))))
    json.dump(O, open(R + "/detector_adversarial.json", "w"), indent=1); print(json.dumps(O, indent=1))

def sample(R):
    """Re-test of a public dataset on a file from make_public_sample.py.

    audit:     Random Forest with the submitted feature set (row index included), then without the index,
               then without ports and the direction flag; each once on all rows and once on deduplicated rows
    index_only: the row index as the only feature
    cv:        nine models, five folds, clean features, duplicates removed before the split
    cross_day: CICDDoS2019 only, trained on one capture day and tested on the other"""
    f, name = sys.argv[3], sys.argv[4]; META = ["addr_group", "file_row", "source_file", "Label"]; IDX = ["Unnamed: 0"]; NET = ["Source Port", "Destination Port", "Src Port", "Dst Port", "Inbound"]
    d = pd.read_csv(f, low_memory=False); y = (d.Label.str.upper() != "BENIGN").astype(int).values; day = d.source_file.str.extract(r"(01-12|03-11)")[0].fillna("").values
    X = d.drop(columns=META).apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan); X = X.drop(columns=[c for c in X if X[c].isna().all()])
    clean = [c for c in X if c not in IDX]; strict = [c for c in clean if c not in NET]; O = dict(dataset=name, rows=len(d), benign=int((y == 0).sum()), labels=d.Label.value_counts().to_dict(), columns=dict(submitted=len(X.columns), clean=len(clean), strict=len(strict)))
    key = X[clean].copy(); key["y"] = y; keep = ~key.duplicated().values; O["rows_unique"] = int(keep.sum()); O["benign_unique"] = int((y[keep] == 0).sum())
    cv = lambda y: list(StratifiedKFold(5, shuffle=True, random_state=42).split(np.zeros(len(y)), y)); O["audit"] = {}
    for tag, m in (("all rows", np.ones(len(d), bool)), ("unique rows", keep)):
        for s, c in (("submitted", list(X.columns)), ("clean", clean), ("strict", strict)) + ((("index_only", IDX),) if IDX[0] in X else ()):
            O["audit"][f"{s}, {tag}"] = compare(X.loc[m, c].reset_index(drop=True), y[m], cv(y[m]), ["RF"], log=f"{name} audit {s} {tag}")[0]["RF"]
    U, yu, du = X.loc[keep, clean].reset_index(drop=True), y[keep], day[keep]; U = U.drop(columns=[c for c in U if U[c].nunique() < 2]); save = lambda: json.dump(O, open(R + f"/detector_sample_{name}.json", "w"), indent=1, default=str); save()
    if set(du) == {"01-12", "03-11"}:
        a, b = np.where(du == "01-12")[0], np.where(du == "03-11")[0]; st = [c for c in U if c in strict]
        O["cross_day"] = {"train 01-12": compare(U, yu, [(a, b)], ["RF", "XGBoost", "LightGBM", "MLP"], log=name + " day")[0], "train 01-12, strict": compare(U[st], yu, [(a, b)], ["RF", "XGBoost", "LightGBM", "MLP"], log=name + " day strict")[0],
                          "train 03-11": compare(U, yu, [(b, a)], ["RF", "XGBoost", "LightGBM", "MLP"], log=name + " day back")[0]}; save()
    O["cv"], P = compare(U, yu, cv(yu), list(CLASSIC) + DEEP, log=name); O["friedman"] = stat_tests(O["cv"]); L = d.Label.values[keep]
    O["per_class"] = {n: {c: float((P[n][L == c] >= .5).mean()) for c in sorted(set(L))} for n in P}; save(); print(json.dumps({n: v["f1"] for n, v in O["cv"].items()}, indent=1))

if __name__ == "__main__": globals()[sys.argv[1]](sys.argv[2])
