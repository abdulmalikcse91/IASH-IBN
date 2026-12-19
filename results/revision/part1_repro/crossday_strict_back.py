"""Strict cross-day Random Forest of the CICDDoS2019 sample, train 03-11, test 01-12.

The direction missing from detector_sample_cicddos2019.json: cross_day['train 01-12, strict'] exists,
'train 03-11, strict' does not. Same protocol as `revision/detector_study.py sample` lines 244-257:
same sample, de-duplication on the clean features, constant columns dropped, strict columns
st = [c for c in U if c in strict] (no row index, ports or direction flag), RF of detector_study.CLASSIC
(150 trees, random_state=42, class_weight=balanced), split index 0 as in the stored call, threshold 0.5.

As a check of the reproduction, the existing 'train 01-12, strict' RF result is refitted first and must
equal the stored F1; otherwise the script stops before writing anything.

Usage: .venv-revision-detector/bin/python -I results/revision/part1_repro/crossday_strict_back.py ROOT
Writes ROOT/results/revision/crossday_strict_train0311.json (refuses to overwrite)."""
import hashlib, importlib.util, json, os, re, sys
import numpy as np, pandas as pd

ROOT = sys.argv[1]; R = f"{ROOT}/results/revision"; OUT = f"{R}/crossday_strict_train0311.json"
SAMPLE = "datasets/public/public_sample_cicddos2019.csv.xz"
if os.path.exists(OUT): sys.exit(f"refusing to overwrite {OUT}")
want = {l.split()[1]: l.split()[0] for l in open(f"{R}/part1_repro/sha256_samples.txt")}[SAMPLE]
got = hashlib.sha256(open(f"{ROOT}/{SAMPLE}", "rb").read()).hexdigest()
if got != want: sys.exit(f"SHA-256 mismatch for {SAMPLE}")
spec = importlib.util.spec_from_file_location("detector_study", f"{ROOT}/revision/detector_study.py"); DS = importlib.util.module_from_spec(spec); spec.loader.exec_module(DS)
STORED = json.load(open(f"{R}/detector_sample_cicddos2019.json"))["cross_day"]

META = ["addr_group", "file_row", "source_file", "Label"]; IDX = ["Unnamed: 0"]; NET = ["Source Port", "Destination Port", "Src Port", "Dst Port", "Inbound"]
d = pd.read_csv(f"{ROOT}/{SAMPLE}", low_memory=False); y = (d.Label.str.upper() != "BENIGN").astype(int).values
day = d.source_file.str.extract(r"(01-12|03-11)")[0].fillna("").values
X = d.drop(columns=META).apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan); X = X.drop(columns=[c for c in X if X[c].isna().all()])
clean = [c for c in X if c not in IDX]; strict = [c for c in clean if c not in NET]
key = X[clean].copy(); key["y"] = y; keep = ~key.duplicated().values
U, yu, du = X.loc[keep, clean].reset_index(drop=True), y[keep], day[keep]; U = U.drop(columns=[c for c in U if U[c].nunique() < 2])
a, b = np.where(du == "01-12")[0], np.where(du == "03-11")[0]; st = [c for c in U if c in strict]
removed = [c for c in U if c not in st]

chk, _ = DS.compare(U[st], yu, [(a, b)], ["RF"], log="check train 01-12 strict")
if abs(chk["RF"]["f1"][0] - STORED["train 01-12, strict"]["RF"]["f1"][0]) > 1e-12: sys.exit("reproduction check failed: train 01-12, strict RF F1 differs from stored value")

res, pooled = DS.compare(U[st], yu, [(b, a)], ["RF"], log="train 03-11 strict")
harm = lambda s: re.sub(r"[^A-Z0-9]", "", re.sub(r"^DRDOS_", "", s.strip().upper()))
T = np.array([harm(s) for s in d.Label.values[keep]]); p = pooled["RF"][a] >= .5; t = T[a]; att = yu[a] == 1; train_types = sorted(set(T[b][yu[b] == 1]))
def rec(m): k = int((p & m).sum()); n = int(m.sum()); return dict(k=k, n=n, recall=k / n if n else None)
shared = att & np.isin(t, train_types)
O = dict(source=SAMPLE, sha256=got, script="results/revision/part1_repro/crossday_strict_back.py", train_day="03-11", test_day="01-12",
         features="strict: clean features of the unique rows without row index, ports and direction flag; constant columns dropped as in detector_study",
         n_features=len(st), columns_removed_from_clean=removed, model="RF of detector_study.CLASSIC, random_state=42, threshold 0.5",
         reproduction_check={"train 01-12, strict": dict(f1_refit=chk["RF"]["f1"][0], f1_stored=STORED["train 01-12, strict"]["RF"]["f1"][0], equal=True)},
         RF=res["RF"], recall_shared_types=rec(shared), recall_test_day_only_types=rec(att & ~shared),
         recall_by_type={s: rec(att & (t == s)) for s in sorted(set(t[att]))})
json.dump(O, open(OUT, "w"), indent=1, default=str); os.chmod(OUT, 0o444)
print(json.dumps({k: O[k] for k in ("n_features", "columns_removed_from_clean", "reproduction_check", "recall_shared_types", "recall_test_day_only_types", "recall_by_type")}, indent=1))
print(json.dumps({k: res["RF"][k][0] for k in ("f1", "acc", "precision", "recall", "fpr", "fnr", "auc")}), res["RF"]["cm"])
