#!/usr/bin/env python3
"""Checks that a detector_sample_<name>.json from detector_study.py is complete.

usage: validate_detector_json.py <json> <name>
Exit 0 only if every part the protocol requires is present: audit rows, nine models
with five folds each in cv, the Friedman test, per-class recall for all nine models,
and for CICDDoS2019 the three cross-day entries with four models each.
"""
import json, sys

MODELS = ["DT", "RF", "XGBoost", "LightGBM", "SVM", "MLP", "1D-CNN", "CNN-LSTM", "Transformer"]
path, name = sys.argv[1], sys.argv[2]
errors = []
try:
    O = json.load(open(path))
except Exception as e:
    print(f"INVALID: cannot read {path}: {e!r}"); sys.exit(1)

audit = O.get("audit", {})
need = [f"{s}, {t}" for t in ("all rows", "unique rows") for s in ("submitted", "clean", "strict")]
if name == "cicddos2019":
    need += ["index_only, all rows", "index_only, unique rows"]
for k in need:
    if k not in audit:
        errors.append(f"audit entry missing: {k}")
    elif len(audit[k].get("folds", [])) != 5:
        errors.append(f"audit {k}: {len(audit[k].get('folds', []))} folds, expected 5")

cv = O.get("cv", {})
for m in MODELS:
    if m not in cv:
        errors.append(f"cv model missing: {m}")
    elif len(cv[m].get("folds", [])) != 5:
        errors.append(f"cv {m}: {len(cv[m].get('folds', []))} folds, expected 5")
if "friedman" not in O:
    errors.append("friedman missing")
pc = O.get("per_class", {})
for m in MODELS:
    if m not in pc:
        errors.append(f"per_class missing for {m}")

if name == "cicddos2019":
    cd = O.get("cross_day", {})
    for k in ("train 01-12", "train 01-12, strict", "train 03-11"):
        if k not in cd:
            errors.append(f"cross_day missing: {k}")
        else:
            for m in ("RF", "XGBoost", "LightGBM", "MLP"):
                if m not in cd[k]:
                    errors.append(f"cross_day {k}: model {m} missing")

if errors:
    print("INCOMPLETE:\n  " + "\n  ".join(errors)); sys.exit(1)
print(f"COMPLETE: {path}"); sys.exit(0)
