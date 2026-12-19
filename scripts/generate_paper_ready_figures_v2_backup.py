#!/usr/bin/env python3
"""
Generate journal-style paper-ready figures for Phase 13 and Phase 14.

Design rules:
- no titles inside figures
- no colorbars for 2x2 confusion matrices
- compact serif typography
- restrained blue/teal/gray palette
- count + row percentage annotations for confusion matrices
- PNG and PDF outputs
"""

from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from matplotlib.colors import LinearSegmentedColormap


OUT_DIR = Path("results/figures/paper_ready")
OUT_DIR.mkdir(parents=True, exist_ok=True)

COMPARISON_CSV = Path("results/tables/public_dataset_benchmark_comparison.csv")
ML_RESULTS_CSV = Path("results/phase14/ml_model_comparison.csv")


plt.rcParams.update({
    "font.family": "serif",
    "font.serif": ["Times New Roman", "DejaVu Serif"],
    "font.size": 8,
    "axes.labelsize": 8.5,
    "xtick.labelsize": 8,
    "ytick.labelsize": 8,
    "legend.fontsize": 8,
    "figure.dpi": 300,
    "savefig.dpi": 300,
    "axes.linewidth": 0.7,
    "xtick.major.width": 0.7,
    "ytick.major.width": 0.7,
    "xtick.major.size": 3,
    "ytick.major.size": 3,
})


PALETTE = {
    "blue": "#4E79A7",
    "teal": "#76B7B2",
    "gray": "#8F8F8F",
    "dark": "#222222",
    "grid": "#D9D9D9",
}

CM_CMAP = LinearSegmentedColormap.from_list(
    "journal_blues",
    ["#F7FAFC", "#D9E8F5", "#9EC3DF", "#4E79A7", "#1F4E79"],
)


def save_png_pdf(fig, name):
    fig.savefig(OUT_DIR / f"{name}.png", bbox_inches="tight", dpi=300)
    fig.savefig(OUT_DIR / f"{name}.pdf", bbox_inches="tight")
    plt.close(fig)


def row_percentages(cm):
    row_sums = cm.sum(axis=1, keepdims=True)
    return np.divide(cm, row_sums, out=np.zeros_like(cm, dtype=float), where=row_sums != 0)


def plot_confusion_matrix(cm, labels, name):
    cm = np.asarray(cm)
    pct = row_percentages(cm)

    fig, ax = plt.subplots(figsize=(2.35, 2.15))

    ax.imshow(cm, cmap=CM_CMAP, interpolation="nearest")

    ax.set_xlabel("Predicted class", labelpad=4)
    ax.set_ylabel("True class", labelpad=4)

    ax.set_xticks(np.arange(2))
    ax.set_yticks(np.arange(2))
    ax.set_xticklabels(labels)
    ax.set_yticklabels(labels)

    max_val = cm.max()

    for i in range(2):
        for j in range(2):
            value = cm[i, j]
            percent = pct[i, j] * 100
            text_color = "white" if value > max_val * 0.48 else PALETTE["dark"]

            ax.text(
                j,
                i,
                f"{value:,}\n({percent:.2f}%)",
                ha="center",
                va="center",
                color=text_color,
                fontsize=7.8,
                linespacing=1.25,
            )

    ax.set_xticks(np.arange(3) - 0.5, minor=True)
    ax.set_yticks(np.arange(3) - 0.5, minor=True)
    ax.grid(which="minor", color="white", linestyle="-", linewidth=1.0)
    ax.tick_params(which="minor", bottom=False, left=False)

    for spine in ax.spines.values():
        spine.set_visible(False)

    fig.tight_layout(pad=0.4)
    save_png_pdf(fig, name)


def plot_metric_bar(df, metric, ylabel, name, ylim, decimals):
    labels = ["IBN-SDN", "CICIDS2017", "CICDDoS2019"]
    values = df[metric].astype(float).values
    colors = [PALETTE["blue"], PALETTE["teal"], PALETTE["gray"]]

    fig, ax = plt.subplots(figsize=(3.45, 2.15))

    bars = ax.bar(
        labels,
        values,
        color=colors,
        edgecolor=PALETTE["dark"],
        linewidth=0.55,
        width=0.52,
    )

    ax.set_ylabel(ylabel)
    ax.set_ylim(*ylim)

    ax.grid(axis="y", linestyle="--", linewidth=0.45, alpha=0.65, color=PALETTE["grid"])
    ax.set_axisbelow(True)

    offset = (ylim[1] - ylim[0]) * 0.015

    for bar, value in zip(bars, values):
        if value == 0:
            text_y = ylim[0] + offset
        else:
            text_y = value + offset

        ax.text(
            bar.get_x() + bar.get_width() / 2,
            text_y,
            f"{value:.{decimals}f}",
            ha="center",
            va="bottom",
            fontsize=7.2,
            color=PALETTE["dark"],
        )

    ax.tick_params(axis="x", pad=2)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)

    fig.tight_layout(pad=0.5)
    save_png_pdf(fig, name)


def plot_ml_inference_time():
    df = pd.read_csv(ML_RESULTS_CSV)
    metric_df = df[["model", "inference_time_ms"]].copy()
    metric_df = metric_df.sort_values("inference_time_ms", ascending=True)

    fig, ax = plt.subplots(figsize=(3.55, 2.35))

    bars = ax.barh(
        metric_df["model"],
        metric_df["inference_time_ms"],
        color=PALETTE["blue"],
        edgecolor=PALETTE["dark"],
        linewidth=0.55,
        height=0.55,
    )

    ax.set_xlabel("Inference time (ms/sample)")
    ax.set_ylabel("Model")

    xmax = metric_df["inference_time_ms"].max() * 1.18
    ax.set_xlim(0, xmax)

    ax.grid(axis="x", linestyle="--", linewidth=0.45, alpha=0.65, color=PALETTE["grid"])
    ax.set_axisbelow(True)

    for bar, value in zip(bars, metric_df["inference_time_ms"]):
        ax.text(
            value + xmax * 0.01,
            bar.get_y() + bar.get_height() / 2,
            f"{value:.4f}",
            va="center",
            ha="left",
            fontsize=7.2,
            color=PALETTE["dark"],
        )

    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)

    fig.tight_layout(pad=0.5)
    save_png_pdf(fig, "fig_ml_inference_time_comparison_v2")


def main():
    comparison = pd.read_csv(COMPARISON_CSV)

    cm_self = np.array([[3000, 0], [0, 7500]])
    cm_cicids = np.array([[64525, 68], [88, 15319]])
    cm_cicddos = np.array([[535, 5], [2, 35458]])

    plot_confusion_matrix(cm_self, ["Normal", "Attack"], "fig_cm_self_generated_v2")
    plot_confusion_matrix(cm_cicids, ["Benign", "Attack"], "fig_cm_cicids2017_v2")
    plot_confusion_matrix(cm_cicddos, ["Benign", "Attack"], "fig_cm_cicddos2019_v2")

    plot_metric_bar(
        comparison,
        metric="f1_score",
        ylabel="F1-score",
        name="fig_dataset_f1_comparison_v2",
        ylim=(0.990, 1.0015),
        decimals=4,
    )

    plot_metric_bar(
        comparison,
        metric="false_negative_rate",
        ylabel="False negative rate",
        name="fig_dataset_fnr_comparison_v2",
        ylim=(0.0, 0.0064),
        decimals=5,
    )

    plot_metric_bar(
        comparison,
        metric="inference_time_ms",
        ylabel="Inference time (ms/sample)",
        name="fig_dataset_inference_time_comparison_v2",
        ylim=(0.0, comparison["inference_time_ms"].max() * 1.25),
        decimals=4,
    )

    plot_ml_inference_time()

    print("Generated v2 paper-ready figures:")
    for path in sorted(OUT_DIR.glob("*_v2.*")):
        print(path)


if __name__ == "__main__":
    main()
