#!/usr/bin/env python3
"""
Generate final journal-style figures for Phase 13 and Phase 14.

Final design rules:
- no titles inside figures
- compact serif typography
- confusion matrix colors use row-normalized percentages
- confusion matrix text shows raw count and row percentage
- no colorbars for 2x2 confusion matrices
- restrained blue/teal/gray palette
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
    "font.size": 7.5,
    "axes.labelsize": 8.0,
    "xtick.labelsize": 7.5,
    "ytick.labelsize": 7.5,
    "legend.fontsize": 7.5,
    "figure.dpi": 300,
    "savefig.dpi": 300,
    "axes.linewidth": 0.65,
    "xtick.major.width": 0.65,
    "ytick.major.width": 0.65,
    "xtick.major.size": 0,
    "ytick.major.size": 0,
})


PALETTE = {
    "blue": "#4E79A7",
    "teal": "#76B7B2",
    "gray": "#8F8F8F",
    "dark": "#222222",
    "grid": "#D9D9D9",
}

CM_CMAP = LinearSegmentedColormap.from_list(
    "journal_blue_norm",
    ["#F8FBFD", "#DCEAF5", "#AFCBE2", "#6FA4C9", "#2F6F9F"],
)


def save_png_pdf(fig, name):
    fig.savefig(OUT_DIR / f"{name}.png", bbox_inches="tight", dpi=300)
    fig.savefig(OUT_DIR / f"{name}.pdf", bbox_inches="tight")
    plt.close(fig)


def row_percentages(cm):
    cm = np.asarray(cm, dtype=float)
    row_sums = cm.sum(axis=1, keepdims=True)
    return np.divide(cm, row_sums, out=np.zeros_like(cm), where=row_sums != 0)


def plot_confusion_matrix(cm, labels, name):
    cm = np.asarray(cm)
    pct = row_percentages(cm)

    fig, ax = plt.subplots(figsize=(2.15, 1.95))

    ax.imshow(pct, cmap=CM_CMAP, vmin=0, vmax=1, interpolation="nearest")

    ax.set_xlabel("Predicted class", labelpad=3)
    ax.set_ylabel("True class", labelpad=3)

    ax.set_xticks(np.arange(2))
    ax.set_yticks(np.arange(2))
    ax.set_xticklabels(labels)
    ax.set_yticklabels(labels)

    ax.tick_params(axis="both", which="both", length=0)

    for i in range(2):
        for j in range(2):
            value = cm[i, j]
            percent = pct[i, j] * 100
            text_color = "white" if pct[i, j] >= 0.72 else PALETTE["dark"]

            ax.text(
                j,
                i,
                f"{value:,}\n({percent:.2f}%)",
                ha="center",
                va="center",
                color=text_color,
                fontsize=6.9,
                linespacing=1.18,
            )

    ax.set_xticks(np.arange(3) - 0.5, minor=True)
    ax.set_yticks(np.arange(3) - 0.5, minor=True)
    ax.grid(which="minor", color="white", linestyle="-", linewidth=0.9)
    ax.tick_params(which="minor", bottom=False, left=False)

    for spine in ax.spines.values():
        spine.set_visible(False)

    fig.tight_layout(pad=0.25)
    save_png_pdf(fig, name)


def plot_f1_dot(df):
    labels = ["IBN-SDN", "CICIDS2017", "CICDDoS2019"]
    values = df["f1_score"].astype(float).values
    x = np.arange(len(labels))

    fig, ax = plt.subplots(figsize=(3.25, 1.9))

    ax.plot(
        x,
        values,
        color=PALETTE["dark"],
        linewidth=0.7,
        alpha=0.55,
        zorder=1,
    )

    ax.scatter(
        x,
        values,
        s=42,
        color=[PALETTE["blue"], PALETTE["teal"], PALETTE["gray"]],
        edgecolor=PALETTE["dark"],
        linewidth=0.55,
        zorder=2,
    )

    ax.set_ylabel("F1-score")
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_ylim(0.990, 1.0012)
    ax.set_xlim(-0.35, len(labels) - 0.65)

    ax.grid(axis="y", linestyle="--", linewidth=0.4, alpha=0.65, color=PALETTE["grid"])
    ax.set_axisbelow(True)

    for xi, value in zip(x, values):
        ax.text(
            xi,
            value + 0.00032,
            f"{value:.4f}",
            ha="center",
            va="bottom",
            fontsize=6.7,
            color=PALETTE["dark"],
        )

    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)

    fig.tight_layout(pad=0.35)
    save_png_pdf(fig, "fig_dataset_f1_comparison_v3")


def plot_metric_bar(df, metric, ylabel, name, ylim, decimals):
    labels = ["IBN-SDN", "CICIDS2017", "CICDDoS2019"]
    values = df[metric].astype(float).values
    colors = [PALETTE["blue"], PALETTE["teal"], PALETTE["gray"]]

    fig, ax = plt.subplots(figsize=(3.25, 1.95))

    bars = ax.bar(
        labels,
        values,
        color=colors,
        edgecolor=PALETTE["dark"],
        linewidth=0.5,
        width=0.48,
    )

    ax.set_ylabel(ylabel)
    ax.set_ylim(*ylim)

    ax.grid(axis="y", linestyle="--", linewidth=0.4, alpha=0.65, color=PALETTE["grid"])
    ax.set_axisbelow(True)

    offset = (ylim[1] - ylim[0]) * 0.025

    for bar, value in zip(bars, values):
        text_y = max(value + offset, ylim[0] + offset)
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            text_y,
            f"{value:.{decimals}f}",
            ha="center",
            va="bottom",
            fontsize=6.7,
            color=PALETTE["dark"],
        )

    ax.tick_params(axis="x", pad=2, length=0)
    ax.tick_params(axis="y", length=3)

    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)

    fig.tight_layout(pad=0.35)
    save_png_pdf(fig, name)


def plot_ml_inference_time():
    df = pd.read_csv(ML_RESULTS_CSV)
    metric_df = df[["model", "inference_time_ms"]].copy()
    metric_df = metric_df.sort_values("inference_time_ms", ascending=True)

    fig, ax = plt.subplots(figsize=(3.35, 2.15))

    xmax = metric_df["inference_time_ms"].max() * 1.24

    bars = ax.barh(
        metric_df["model"],
        metric_df["inference_time_ms"],
        color=PALETTE["blue"],
        edgecolor=PALETTE["dark"],
        linewidth=0.5,
        height=0.52,
    )

    ax.set_xlabel("Inference time (ms/sample)")
    ax.set_ylabel("Model")
    ax.set_xlim(0, xmax)

    ax.grid(axis="x", linestyle="--", linewidth=0.4, alpha=0.65, color=PALETTE["grid"])
    ax.set_axisbelow(True)

    for bar, value in zip(bars, metric_df["inference_time_ms"]):
        ax.text(
            value + xmax * 0.012,
            bar.get_y() + bar.get_height() / 2,
            f"{value:.4f}",
            va="center",
            ha="left",
            fontsize=6.7,
            color=PALETTE["dark"],
        )

    ax.tick_params(axis="y", length=0)
    ax.tick_params(axis="x", length=3)

    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)

    fig.tight_layout(pad=0.35)
    save_png_pdf(fig, "fig_ml_inference_time_comparison_v3")


def main():
    comparison = pd.read_csv(COMPARISON_CSV)

    cm_self = np.array([[3000, 0], [0, 7500]])
    cm_cicids = np.array([[64525, 68], [88, 15319]])
    cm_cicddos = np.array([[535, 5], [2, 35458]])

    plot_confusion_matrix(cm_self, ["Normal", "Attack"], "fig_cm_self_generated_v3")
    plot_confusion_matrix(cm_cicids, ["Benign", "Attack"], "fig_cm_cicids2017_v3")
    plot_confusion_matrix(cm_cicddos, ["Benign", "Attack"], "fig_cm_cicddos2019_v3")

    plot_f1_dot(comparison)

    plot_metric_bar(
        comparison,
        metric="false_negative_rate",
        ylabel="False negative rate",
        name="fig_dataset_fnr_comparison_v3",
        ylim=(0.0, 0.0068),
        decimals=5,
    )

    plot_metric_bar(
        comparison,
        metric="inference_time_ms",
        ylabel="Inference time (ms/sample)",
        name="fig_dataset_inference_time_comparison_v3",
        ylim=(0.0, comparison["inference_time_ms"].max() * 1.30),
        decimals=4,
    )

    plot_ml_inference_time()

    print("Generated v3 final paper-ready figures:")
    for path in sorted(OUT_DIR.glob("*_v3.*")):
        print(path)


if __name__ == "__main__":
    main()
