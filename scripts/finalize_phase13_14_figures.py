#!/usr/bin/env python3
"""
Finalize Phase 13 and Phase 14 paper-ready comparison outputs.

Creates:
- results/tables/public_dataset_benchmark_comparison.csv
- results/phase13/public_dataset_benchmark_comparison.csv
- results/figures/public_dataset_f1_comparison.png
- results/figures/public_dataset_fnr_comparison.png
- results/phase13/public_dataset_benchmark_summary.txt
"""

from pathlib import Path

import matplotlib.pyplot as plt
import pandas as pd


PHASE14_RESULTS = Path("results/phase14/ml_model_comparison.csv")
CICIDS_RESULTS = Path("results/phase13/cicids2017_benchmark_results.csv")
CICDDOS_RESULTS = Path("results/phase13/cicddos2019_benchmark_results.csv")

TABLES_DIR = Path("results/tables")
FIGURES_DIR = Path("results/figures")
PHASE13_DIR = Path("results/phase13")


def load_self_generated_best():
    df = pd.read_csv(PHASE14_RESULTS)

    ranked = df.sort_values(
        by=["f1_score", "recall", "false_negative_rate", "inference_time_ms"],
        ascending=[False, False, True, True],
    )

    best = ranked.iloc[0]

    return {
        "dataset": "Self-generated IBN-SDN",
        "dataset_role": "Main proposed dataset",
        "model": best["model"],
        "samples": 70000,
        "features": "",
        "accuracy": best["accuracy"],
        "precision": best["precision"],
        "recall": best["recall"],
        "f1_score": best["f1_score"],
        "false_positive_rate": best["false_positive_rate"],
        "false_negative_rate": best["false_negative_rate"],
        "inference_time_ms": best["inference_time_ms"],
    }


def load_public_result(path, role):
    row = pd.read_csv(path).iloc[0].to_dict()
    row["dataset_role"] = role
    return row


def save_bar_chart(df, metric, ylabel, title, output_path):
    plot_df = df.copy()

    fig, ax = plt.subplots(figsize=(8, 5))
    ax.bar(plot_df["dataset"], plot_df[metric])
    ax.set_title(title)
    ax.set_xlabel("Dataset")
    ax.set_ylabel(ylabel)

    if metric in ["f1_score", "recall", "accuracy", "precision"]:
        ax.set_ylim(0, 1.05)

    plt.xticks(rotation=20, ha="right")
    plt.tight_layout()
    fig.savefig(output_path, dpi=300, bbox_inches="tight")
    plt.close(fig)


def main():
    TABLES_DIR.mkdir(parents=True, exist_ok=True)
    FIGURES_DIR.mkdir(parents=True, exist_ok=True)
    PHASE13_DIR.mkdir(parents=True, exist_ok=True)

    rows = [
        load_self_generated_best(),
        load_public_result(CICIDS_RESULTS, "General IDS public benchmark"),
        load_public_result(CICDDOS_RESULTS, "DDoS-focused public benchmark"),
    ]

    comparison = pd.DataFrame(rows)

    ordered_cols = [
        "dataset",
        "dataset_role",
        "model",
        "samples",
        "features",
        "accuracy",
        "precision",
        "recall",
        "f1_score",
        "false_positive_rate",
        "false_negative_rate",
        "inference_time_ms",
    ]

    comparison = comparison[ordered_cols]

    out_table_main = TABLES_DIR / "public_dataset_benchmark_comparison.csv"
    out_table_phase13 = PHASE13_DIR / "public_dataset_benchmark_comparison.csv"

    comparison.to_csv(out_table_main, index=False)
    comparison.to_csv(out_table_phase13, index=False)

    save_bar_chart(
        comparison,
        "f1_score",
        "F1-score",
        "Dataset Benchmark F1-Score Comparison",
        FIGURES_DIR / "public_dataset_f1_comparison.png",
    )

    save_bar_chart(
        comparison,
        "false_negative_rate",
        "False Negative Rate",
        "Dataset Benchmark False Negative Rate Comparison",
        FIGURES_DIR / "public_dataset_fnr_comparison.png",
    )

    summary_path = PHASE13_DIR / "public_dataset_benchmark_summary.txt"

    with open(summary_path, "w", encoding="utf-8") as f:
        f.write("Public Dataset Benchmark Comparison Summary\n")
        f.write("=" * 44 + "\n\n")
        f.write("Purpose:\n")
        f.write("Compare the proposed self-generated IBN-SDN dataset results against public IDS/DDoS benchmark datasets.\n\n")
        f.write("Important interpretation:\n")
        f.write("The self-generated IBN-SDN dataset is the main contribution dataset. CICIDS2017 and CICDDoS2019 are used only as external public benchmarks.\n\n")
        f.write("Comparison table:\n")
        f.write(comparison.to_string(index=False))
        f.write("\n\n")
        f.write("Paper usage note:\n")
        f.write("Do not claim that all datasets are directly equivalent. They differ in topology, traffic generation, attack distribution, and feature semantics.\n")

    print("Finalized Phase 13 and Phase 14 paper-ready outputs.")
    print(f"Saved: {out_table_main}")
    print(f"Saved: {out_table_phase13}")
    print(f"Saved: {FIGURES_DIR / 'public_dataset_f1_comparison.png'}")
    print(f"Saved: {FIGURES_DIR / 'public_dataset_fnr_comparison.png'}")
    print(f"Saved: {summary_path}")


if __name__ == "__main__":
    main()
