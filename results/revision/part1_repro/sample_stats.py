#!/usr/bin/env python3
"""Independent statistics of a public sample, recounted from the .xz file itself.

usage: sample_stats.py <public_sample_NAME.csv.xz> <counts.csv> <out.json>
Repeats the feature and duplicate definitions of detector_study.py sample() so the counts can
be compared with its output, and checks the sampler's counts file against the real rows.
"""
import json, sys
import numpy as np, pandas as pd

f, cnt, out = sys.argv[1:4]
META = ["addr_group", "file_row", "source_file", "Label"]; IDX = ["Unnamed: 0"]
NET = ["Source Port", "Destination Port", "Src Port", "Dst Port", "Inbound"]
d = pd.read_csv(f, low_memory=False)
y = (d.Label.str.upper() != "BENIGN").astype(int).values
X = d.drop(columns=META).apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan)
allnan = [c for c in X if X[c].isna().all()]; X = X.drop(columns=allnan)
clean = [c for c in X if c not in IDX]; strict = [c for c in clean if c not in NET]
key = X[clean].copy(); key["y"] = y; keep = ~key.duplicated().values
U = X.loc[keep, clean]; const = [c for c in U if U[c].nunique() < 2]
# duplicates under the strict feature set (not removed by the study; reported as a limitation)
ks = X.loc[keep, strict].copy(); ks["y"] = y[keep]; strict_dup = int(ks.duplicated().sum())
# identical feature vectors with conflicting labels (clean features)
g = X[clean].assign(y=y).groupby(clean, dropna=False).y.nunique(); conflict_vectors = int((g > 1).sum())
# address-pair overlap: groups that contain both classes / that occur in many rows
ag = d.addr_group.values
day = d.source_file.str.extract(r"(01-12|03-11)")[0].fillna("").values
c = pd.read_csv(cnt)
S = d.groupby(["source_file", "Label"]).size()
c["rows_in_file_sample"] = [int(S.get((a, b), 0)) for a, b in zip(c.source_file, c.Label)]
O = dict(
    rows=len(d), benign=int((y == 0).sum()), attack=int((y == 1).sum()),
    labels=d.Label.value_counts().to_dict(), rows_per_day=pd.Series(day).value_counts().to_dict(),
    labels_per_day={k: v.Label.value_counts().to_dict() for k, v in d.assign(day=day).groupby("day")},
    columns_in_file=int(d.shape[1]), feature_columns_numeric=int(X.shape[1]), all_nan_dropped=allnan,
    n_submitted=len(X.columns), n_clean=len(clean), n_strict=len(strict), index_present=IDX[0] in X,
    rows_unique_clean=int(keep.sum()), duplicates_removed=int((~keep).sum()),
    duplicates_removed_by_class={"benign": int(((~keep) & (y == 0)).sum()), "attack": int(((~keep) & (y == 1)).sum())},
    benign_unique=int((y[keep] == 0).sum()), constant_columns_dropped_after_dedup=const,
    n_features_cv=len(clean) - len(const),
    strict_duplicates_left_in_unique_rows=strict_dup, clean_vectors_with_both_labels=conflict_vectors,
    addr_groups=int(pd.Series(ag).nunique()), rows_with_addr_group=int((ag >= 0).sum()),
    addr_groups_with_both_classes=int(pd.Series(y).groupby(ag).nunique().gt(1).sum()),
    largest_addr_group_rows=int(pd.Series(ag).value_counts().iloc[0]),
    rows_in_groups_of_size_ge_5=int(pd.Series(ag).map(pd.Series(ag).value_counts()).ge(5).sum()),
    counts_file_matches_rows=bool((c.rows_in_sample == c.rows_in_file_sample).all()),
    counts_file_mismatches=c[c.rows_in_sample != c.rows_in_file_sample].to_dict("records"),
    rows_in_dataset_total=int(c.rows_in_dataset.sum()),
    rows_in_dataset_by_label=c.groupby("Label").rows_in_dataset.sum().astype(int).to_dict(),
)
if IDX[0] in X:
    O["index_range_by_class"] = {k: [float(v.min()), float(v.median()), float(v.max())] for k, v in X[IDX[0]].groupby(y)}
json.dump(O, open(out, "w"), indent=1, default=str); print(json.dumps({k: O[k] for k in ("rows", "benign", "rows_unique_clean", "benign_unique", "n_submitted", "n_clean", "n_strict", "n_features_cv", "strict_duplicates_left_in_unique_rows", "addr_groups_with_both_classes", "counts_file_matches_rows")}))
