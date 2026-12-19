#!/usr/bin/env python3
"""Prints the Part 1 results from detector_sample_<name>.json as tables. No number is changed:
values are printed with 5 decimals (mean ± sample SD over the folds).
usage: summarize.py <detector_sample_NAME.json> [...]"""
import json, sys

def ms(v): return f"{v[0]:.5f} ± {v[1]:.5f}"
for f in sys.argv[1:]:
    O = json.load(open(f)); print(f"\n# {O['dataset']}  ({f})")
    print(f"rows {O['rows']}, benign {O['benign']}, unique rows {O['rows_unique']}, unique benign {O['benign_unique']}, columns {O['columns']}")
    print("\n## Feature audit (RF, 5-fold)\n| setting | F1 | FPR | recall | MCC | AUC | folds F1 |\n|---|---|---|---|---|---|---|")
    for k, v in O["audit"].items():
        print(f"| {k} | {ms(v['f1'])} | {ms(v['fpr'])} | {ms(v['recall'])} | {ms(v['mcc'])} | {ms(v['auc'])} | {', '.join(f'{x:.5f}' for x in v['folds'])} |")
    if "cross_day" in O:
        print("\n## Cross-day (single split; SD not defined)\n| direction | model | F1 | precision | recall | FPR | MCC | AUC | cm [tn,fp,fn,tp] |\n|---|---|---|---|---|---|---|---|---|")
        for k, mm in O["cross_day"].items():
            for m, v in mm.items():
                print(f"| {k} | {m} | {v['f1'][0]:.5f} | {v['precision'][0]:.5f} | {v['recall'][0]:.5f} | {v['fpr'][0]:.5f} | {v['mcc'][0]:.5f} | {v['auc'][0]:.5f} | {v['cm']} |")
    print("\n## Five-fold CV, clean features, duplicates removed\n| model | F1 | precision | recall | FPR | MCC | AUC | F1 macro | train s | infer ms | cm [tn,fp,fn,tp] |\n|---|---|---|---|---|---|---|---|---|---|---|")
    for m, v in O["cv"].items():
        print(f"| {m} | {ms(v['f1'])} | {ms(v['precision'])} | {ms(v['recall'])} | {ms(v['fpr'])} | {ms(v['mcc'])} | {ms(v['auc'])} | {ms(v['f1_macro'])} | {v['train_s'][0]:.1f} | {v['infer_ms'][0]:.4f} | {v['cm']} |")
    fr = O["friedman"]; print(f"\nFriedman over the 9 models' fold F1: chi2 = {fr['chi2']:.4f}, p = {fr['p']:.3g}")
    pc = O["per_class"]; labels = list(next(iter(pc.values())))
    print("\n## Per-class recall (share predicted attack; for BENIGN this is the false-alarm rate)\n| class | " + " | ".join(pc) + " |\n|---|" + "---|" * len(pc))
    for c in labels:
        print(f"| {c} | " + " | ".join(f"{pc[m][c]:.4f}" for m in pc) + " |")
