#!/usr/bin/env python3
"""
Generate paper-ready figures for Phase 13 and Phase 14.

Design rules:
- no titles inside figures
- clean white background
- journal-style fonts
- subtle colors
- PNG and PDF outputs
"""

from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd


OUT_DIR = Path("results/figures/paper_ready")
OUT_DIR.mkdir(parents=True, exist_ok=True)

COMPARISON_CSV = Path("results/tables/public_dataset_benchmark_comparison.csv")


plt.rcParams.update({
    "font.family": "serif",
    "font.size": 10,
    "axes.labelsize": 10,
    "xtick.labelsize": 9,
    "ytick.labelsize": 9,
    "legend.fontsize": 9,
    "figure.dpi": 300,
    "savefig.dpi": 300,
    "axes.linewidth": 0.8,
})


def save_png_pdf(fig, name):
    fig.savefig(OUT_DIR / f"{name}.png", bbox_inches="tight", dpi=300)
    fig.savefig(OUT_DIR / f"{name}.pdf", bbox_inches="tight")
    plt.close(fig)


def plot_confusion_matrix(cm, labels, name):
    fig, ax = plt.subplots(figsize=(3.4, 3.0))

    im = ax.imshow(cm, cmap="Blues", interpolation="nearest")

    ax.set_xlabel("Predicted class")
    ax.set_ylabel("True class")
    ax.set_xticks(np.arange(len(labels)))
    ax.set_yticks(np.arange(len(labels)))
    ax.set_xticklabels(labels)
    ax.set_yticklabels(labels)

    max_val = cm.max()

    for i in range(cm.shape[0]):
        for j in range(cm.shape[1]):
            value = cm[i, j]
            text_color = "white" if value > max_val * 0.55 else "black"
            ax.text(
                j,
                i,
                f"{value:,}",
                ha="center",
                va="center",
                color=text_color,
                fontsize=10,
            )

    for spine in ax.spines.values():
        spine.set_visible(False)

    ax.set_xticks(np.arange(cm.shape[1] + 1) - 0.5, minor=True)
    ax.set_yticks(np.arange(cm.shape[0] + 1) - 0.5, minor=True)
    ax.grid(which="minor", color="white", linestyle="-", linewidth=1.2)
    ax.tick_params(which="minor", bottom=False, left=False)

    cbar = fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04)
    cbar.ax.tick_params(labelsize=8)

    fig.tight_layout()
    save_png_pdf(fig, name)


def plot_metric_bar(df, metric, ylabel, name, ylim=None):
    labels = ["IBN-SDN", "CICIDS2017", "CICDDoS2019"]
    values = df[metric].astype(float).values

    fig, ax = plt.subplots(figsize=(4.3, 2.8))

    bars = ax.bar(
        labels,
        values,
        color=["#4c78a8", "#72b7b2", "#8c8c8c"],
        edgecolor="black",
        linewidth=0.6,
        width=0.58,
    )

    ax.set_ylabel(ylabel)

    if ylim is not None:
        ax.set_ylim(*ylim)

    ax.grid(axis="y", linestyle="--", linewidth=0.5, alpha=0.45)
    ax.set_axisbelow(True)

    for bar, value in zip(bars, values):
        if metric == "false_negative_rate":
            label = f"{value:.5f}"
        else:
            label = f"{value:.4f}"

        ax.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height(),
            label,
            ha="center",
            va="bottom",
            fontsize=8,
        )

    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)

    fig.tight_layout()
    save_png_pdf(fig, name)


def plot_ml_model_comparison():
    df = pd.read_csv("results/phase14/ml_model_comparison.csv")

    metric_df = df[["model", "inference_time_ms"]].copy()
    metric_df = metric_df.sort_values("inference_time_ms", ascending=True)

    fig, ax = plt.subplots(figsize=(4.6, 2.9))

    bars = ax.barh(
        metric_df["model"],
        metric_df["inference_time_ms"],
        color="#4c78a8",
        edgecolor="black",
        linewidth=0.6,
    )

    ax.set_xlabel("Inference time (ms/sample)")
    ax.set_ylabel("Model")
    ax.grid(axis="x", linestyle="--", linewidth=0.5, alpha=0.45)
    ax.set_axisbelow(True)

    for bar, value in zip(bars, metric_df["inference_time_ms"]):
        ax.text(
            value,
            bar.get_y() + bar.get_height() / 2,
            f" {value:.4f}",
            va="center",
            fontsize=8,
        )

    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)

    fig.tight_layout()
    save_png_pdf(fig, "fig_ml_inference_time_comparison")


def main():
    comparison = pd.read_csv(COMPARISON_CSV)

    cm_self = np.array([[3000, 0], [0, 7500]])
    cm_cicids = np.array([[64525, 68], [88, 15319]])
    cm_cicddos = np.array([[535, 5], [2, 35458]])

    plot_confusion_matrix(cm_self, ["Normal", "Attack"], "fig_cm_self_generated")
    plot_confusion_matrix(cm_cicids, ["Benign", "Attack"], "fig_cm_cicids2017")
    plot_confusion_matrix(cm_cicddos, ["Benign", "Attack"], "fig_cm_cicddos2019")

    plot_metric_bar(
        comparison,
        "f1_score",
        "F1-score",
        "fig_dataset_f1_comparison",
        ylim=(0.98, 1.002),
    )

    plot_metric_bar(
        comparison,
        "false_negative_rate",
        "False negative rate",
        "fig_dataset_fnr_comparison",
        ylim=(0, 0.0065),
    )

    plot_metric_bar(
        comparison,
        "inference_time_ms",
        "Inference time (ms/sample)",
        "fig_dataset_inference_time_comparison",
        ylim=(0, comparison["inference_time_ms"].max() * 1.25),
    )

    plot_ml_model_comparison()

    print("Paper-ready figures generated in:", OUT_DIR)
    for path in sorted(OUT_DIR.glob("*")):
        print(path)


if __name__ == "__main__":
    main()
