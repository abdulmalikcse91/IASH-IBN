"""Cross-day Random Forest of the CICDDoS2019 sample, recall by attack type (correction C3).

Refits exactly the cross-day RF of `revision/detector_study.py sample` (same sample, features,
de-duplication, model and seed), checks that F1 equals the stored value, and splits the recall
of each direction into attack types present on both capture days and types present only on
the test day. Attack types are taken from the sample itself; label spellings are harmonised.

Usage: .venv-revision-detector/bin/python -I results/revision/part1_repro/crossday_by_type.py ROOT
Writes ROOT/results/revision/crossday_by_type.json (refuses to overwrite)."""
import hashlib, importlib.util, json, os, re, sys
import numpy as np, pandas as pd

ROOT = sys.argv[1]; R = f"{ROOT}/results/revision"; OUT = f"{R}/crossday_by_type.json"
SAMPLE = "datasets/public/public_sample_cicddos2019.csv.xz"
if os.path.exists(OUT): sys.exit(f"refusing to overwrite {OUT}")
want = {l.split()[1]: l.split()[0] for l in open(f"{R}/part1_repro/sha256_samples.txt")}[SAMPLE]
got = hashlib.sha256(open(f"{ROOT}/{SAMPLE}", "rb").read()).hexdigest()
if got != want: sys.exit(f"SHA-256 mismatch for {SAMPLE}")
spec = importlib.util.spec_from_file_location("detector_study", f"{ROOT}/revision/detector_study.py"); DS = importlib.util.module_from_spec(spec); spec.loader.exec_module(DS)
STORED = json.load(open(f"{R}/detector_sample_cicddos2019.json"))["cross_day"]

# preprocessing copied from detector_study.sample (lines 244-253)
META = ["addr_group", "file_row", "source_file", "Label"]; IDX = ["Unnamed: 0"]
d = pd.read_csv(f"{ROOT}/{SAMPLE}", low_memory=False); y = (d.Label.str.upper() != "BENIGN").astype(int).values
day = d.source_file.str.extract(r"(01-12|03-11)")[0].fillna("").values
X = d.drop(columns=META).apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan); X = X.drop(columns=[c for c in X if X[c].isna().all()])
clean = [c for c in X if c not in IDX]
key = X[clean].copy(); key["y"] = y; keep = ~key.duplicated().values
U, yu, du = X.loc[keep, clean].reset_index(drop=True), y[keep], day[keep]; U = U.drop(columns=[c for c in U if U[c].nunique() < 2])
lab = d.Label.values[keep]

def harm(s):
    """DrDoS_LDAP -> LDAP, UDP-lag / UDPLag -> UDPLAG, Syn -> SYN."""
    return re.sub(r"[^A-Z0-9]", "", re.sub(r"^DRDOS_", "", s.strip().upper()))
mapping = {s: harm(s) for s in sorted(set(d.Label))}
T = np.array([mapping[s] for s in lab])
types = {k: sorted(set(T[(du == k) & (yu == 1)])) for k in ("01-12", "03-11")}
a, b = np.where(du == "01-12")[0], np.where(du == "03-11")[0]

O = dict(source=SAMPLE, sha256=got, script="results/revision/part1_repro/crossday_by_type.py",
         model="RF as in detector_study.CLASSIC (150 trees, random_state=42, class_weight=balanced), clean features of the unique rows, threshold 0.5",
         label_mapping=mapping, attack_types_by_day=types, directions={})
for tag, tr, te, test_day in (("train 03-11", b, a, "01-12"), ("train 01-12", a, b, "03-11")):
    res, pooled = DS.compare(U, yu, [(tr, te)], ["RF"], log="crossday " + tag)
    f1, stored = res["RF"]["f1"][0], STORED[tag]["RF"]["f1"][0]
    if abs(f1 - stored) > 1e-12: sys.exit(f"{tag}: refit F1 {f1!r} differs from stored {stored!r}")
    p = pooled["RF"][te] >= .5; t = T[te]; att = yu[te] == 1; train_types = set(T[tr][yu[tr] == 1])
    def rec(m): k = int((p & m).sum()); n = int(m.sum()); return dict(k=k, n=n, recall=k / n if n else None)
    shared = att & np.isin(t, sorted(train_types)); only = att & ~np.isin(t, sorted(train_types))
    O["directions"][tag] = dict(test_day=test_day, f1=f1, f1_stored=stored, f1_equal=True, recall_all=rec(att),
        types_shared=sorted(set(t[shared])), types_test_day_only=sorted(set(t[only])),
        recall_shared_types=rec(shared), recall_test_day_only_types=rec(only),
        recall_by_type={s: rec(att & (t == s)) for s in sorted(set(t[att]))},
        benign_test=rec(~att) | dict(note="k = benign flows predicted as attack (false positives)"))
json.dump(O, open(OUT, "w"), indent=1); os.chmod(OUT, 0o444)
print(json.dumps({k: {x: v[x] for x in ("f1", "recall_all", "types_test_day_only", "recall_shared_types", "recall_test_day_only_types")} for k, v in O["directions"].items()}, indent=1))
