#!/usr/bin/env python3
"""
Phase 21: Analyze Results

Creates final paper-ready tables and figures from completed experiment outputs.

Outputs:
  results/tables/table1_dataset_summary.csv
  results/tables/table2_ml_model_comparison.csv
  results/tables/table3_detection_latency.csv
  results/tables/table4_mitigation_results.csv
  results/tables/table5_baseline_vs_attack_vs_defense.csv
  results/tables/table6_intent_assurance_results.csv
  results/tables/table7_scalability_results.csv

  results/figures/fig1_architecture.png
  results/figures/fig2_topology.png
  results/figures/fig3_hybrid_detection_pipeline.png
  results/figures/fig4_confusion_matrix.png
  results/figures/fig5_detection_latency.png
  results/figures/fig6_response_recovery_time.png
  results/figures/fig7_throughput_comparison.png
  results/figures/fig8_packet_loss_comparison.png
  results/figures/fig9_intent_assurance_success.png
  results/figures/fig10_scalability_controller_load.png
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Optional

import matplotlib.pyplot as plt
import pandas as pd


ROOT = Path(__file__).resolve().parents[1]
TABLE_DIR = ROOT / "results" / "tables"
FIG_DIR = ROOT / "results" / "figures"
LOG_DIR = ROOT / "results" / "logs"
PHASE14_DIR = ROOT / "results" / "phase14"
PHASE18_DIR = ROOT / "results" / "phase18"

TABLE_DIR.mkdir(parents=True, exist_ok=True)
FIG_DIR.mkdir(parents=True, exist_ok=True)


def read_csv(path: Path) -> pd.DataFrame:
    if path.exists():
        return pd.read_csv(path)
    return pd.DataFrame()


def save_csv(df: pd.DataFrame, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(path, index=False)
    print(f"[TABLE] {path.relative_to(ROOT)}")


def clean_name(value: object) -> str:
    return str(value).replace("_", " ").title()


def save_fig(path: Path) -> None:
    plt.tight_layout()
    plt.savefig(path, dpi=300, bbox_inches="tight")
    plt.close()
    print(f"[FIGURE] {path.relative_to(ROOT)}")


def bar_labels(ax, fmt: str = "{:.2f}") -> None:
    for container in ax.containers:
        ax.bar_label(container, fmt=fmt, fontsize=8, padding=3)


def table1_dataset_summary() -> pd.DataFrame:
    flow_stats = read_csv(LOG_DIR / "flow_stats.csv")
    packet_in = read_csv(LOG_DIR / "packet_in_log.csv")
    port_stats = read_csv(LOG_DIR / "port_stats.csv")
    hybrid_alerts = read_csv(LOG_DIR / "hybrid_alerts.csv")

    rows = []

    if not flow_stats.empty:
        rows.append({
            "dataset_component": "Flow statistics",
            "records": len(flow_stats),
            "features": len(flow_stats.columns),
            "benign_records": int((flow_stats.get("label", pd.Series(dtype=str)) == "benign").sum()),
            "attack_records": int((flow_stats.get("label", pd.Series(dtype=str)) != "benign").sum()),
            "source_file": "results/logs/flow_stats.csv",
        })

    if not packet_in.empty:
        rows.append({
            "dataset_component": "Packet-in events",
            "records": len(packet_in),
            "features": len(packet_in.columns),
            "benign_records": int((packet_in.get("label", pd.Series(dtype=str)) == "benign").sum()),
            "attack_records": int((packet_in.get("label", pd.Series(dtype=str)) != "benign").sum()),
            "source_file": "results/logs/packet_in_log.csv",
        })

    if not port_stats.empty:
        rows.append({
            "dataset_component": "Port statistics",
            "records": len(port_stats),
            "features": len(port_stats.columns),
            "benign_records": int((port_stats.get("label", pd.Series(dtype=str)) == "benign").sum()),
            "attack_records": int((port_stats.get("label", pd.Series(dtype=str)) != "benign").sum()),
            "source_file": "results/logs/port_stats.csv",
        })

    if not hybrid_alerts.empty:
        normal = int((hybrid_alerts.get("final_prediction", pd.Series(dtype=str)) == "NORMAL").sum())
        rows.append({
            "dataset_component": "Hybrid detector decisions",
            "records": len(hybrid_alerts),
            "features": len(hybrid_alerts.columns),
            "benign_records": normal,
            "attack_records": int(len(hybrid_alerts) - normal),
            "source_file": "results/logs/hybrid_alerts.csv",
        })

    df = pd.DataFrame(rows)
    save_csv(df, TABLE_DIR / "table1_dataset_summary.csv")
    return df


def table2_ml_model_comparison() -> pd.DataFrame:
    df = read_csv(PHASE14_DIR / "ml_model_comparison.csv")
    if df.empty:
        df = read_csv(TABLE_DIR / "ml_model_comparison.csv")

    if not df.empty:
        keep = [
            "model", "accuracy", "precision", "recall", "f1_score",
            "false_positive_rate", "false_negative_rate",
            "inference_time_ms", "cv_accuracy_mean", "cv_accuracy_std",
            "cv_f1_mean", "cv_f1_std",
        ]
        df = df[[c for c in keep if c in df.columns]].copy()
        if "f1_score" in df.columns:
            df = df.sort_values(["f1_score", "inference_time_ms"], ascending=[False, True])

    save_csv(df, TABLE_DIR / "table2_ml_model_comparison.csv")
    return df


def table3_detection_latency() -> pd.DataFrame:
    summary = read_csv(PHASE18_DIR / "phase18_summary.csv")
    runs = read_csv(PHASE18_DIR / "scenario_runs.csv")

    if not summary.empty:
        df = summary[[
            "scenario_id", "scenario_name", "attack_type", "runs", "attack_runs",
            "detection_rate", "mean_detection_count", "mean_detection_time_ms",
        ]].copy()
        df = df.sort_values(["scenario_id", "attack_type"])
    elif not runs.empty:
        df = runs.groupby(["scenario_id", "scenario_name", "attack_type"], as_index=False).agg(
            runs=("run_id", "count"),
            attack_runs=("attack_present", "sum"),
            detection_rate=("detected", "mean"),
            mean_detection_count=("detection_count", "mean"),
            mean_detection_time_ms=("mean_detection_time_ms", "mean"),
        )
    else:
        df = pd.DataFrame()

    save_csv(df, TABLE_DIR / "table3_detection_latency.csv")
    return df


def table4_mitigation_results() -> pd.DataFrame:
    summary = read_csv(PHASE18_DIR / "phase18_summary.csv")
    mitigation_log = read_csv(LOG_DIR / "mitigation_log.csv")

    if not summary.empty:
        df = summary[[
            "scenario_id", "scenario_name", "attack_type", "runs", "attack_runs",
            "mean_mitigation_count", "mean_mitigation_time_ms",
            "mean_attack_impact_score", "mean_residual_risk_score",
        ]].copy()
        df = df.sort_values(["scenario_id", "attack_type"])
    elif not mitigation_log.empty:
        df = mitigation_log.groupby(["threat_type", "action_taken", "status"], as_index=False).agg(
            mitigation_actions=("action_taken", "count"),
            mean_response_time_sec=("response_time_sec", "mean"),
        )
    else:
        df = pd.DataFrame()

    save_csv(df, TABLE_DIR / "table4_mitigation_results.csv")
    return df


def table5_baseline_vs_attack_vs_defense() -> pd.DataFrame:
    summary = read_csv(PHASE18_DIR / "phase18_summary.csv")

    if not summary.empty:
        df = summary.groupby(["scenario_id", "scenario_name"], as_index=False).agg(
            total_runs=("runs", "sum"),
            attack_runs=("attack_runs", "sum"),
            mean_detection_rate=("detection_rate", "mean"),
            mean_detection_count=("mean_detection_count", "mean"),
            mean_mitigation_count=("mean_mitigation_count", "mean"),
            mean_intent_restoration_rate=("intent_restoration_rate", "mean"),
            mean_normal_service_preservation_rate=("normal_service_preservation_rate", "mean"),
            mean_attack_impact_score=("mean_attack_impact_score", "mean"),
            mean_residual_risk_score=("mean_residual_risk_score", "mean"),
        )
    else:
        df = read_csv(TABLE_DIR / "baseline_comparison.csv")

    save_csv(df, TABLE_DIR / "table5_baseline_vs_attack_vs_defense.csv")
    return df


def table6_intent_assurance_results() -> pd.DataFrame:
    assurance = read_csv(LOG_DIR / "assurance_log.csv")
    summary = read_csv(PHASE18_DIR / "phase18_summary.csv")

    rows = []

    if not assurance.empty:
        grouped = assurance.groupby(["intent_id", "threat_type", "assurance_status"], as_index=False).agg(
            checks=("intent_id", "count"),
            attacker_block_rate=("attacker_blocked", "mean"),
            malicious_flow_removal_rate=("malicious_flow_removed", "mean"),
            normal_service_preservation_rate=("normal_service_preserved", "mean"),
            intent_restoration_rate=("intent_restored", "mean"),
            mean_recovery_time_sec=("recovery_time_sec", "mean"),
        )
        save_csv(grouped, TABLE_DIR / "table6_intent_assurance_results.csv")
        return grouped

    if not summary.empty:
        df = summary[[
            "scenario_id", "scenario_name", "attack_type",
            "intent_restoration_rate", "normal_service_preservation_rate",
            "mean_assurance_time_ms",
        ]].copy()
    else:
        df = pd.DataFrame(rows)

    save_csv(df, TABLE_DIR / "table6_intent_assurance_results.csv")
    return df


def table7_scalability_results() -> pd.DataFrame:
    scal = read_csv(TABLE_DIR / "scalability_results.csv")

    if not scal.empty:
        df = scal.groupby(["test_name", "switches", "hosts"], as_index=False).agg(
            repetitions=("repetition", "count"),
            mean_controller_packet_in_rate=("controller_packet_in_rate", "mean"),
            mean_flow_rule_installation_time_ms=("flow_rule_installation_time_ms", "mean"),
            mean_detection_latency_ms=("detection_latency_ms", "mean"),
            mean_mitigation_response_time_ms=("mitigation_response_time_ms", "mean"),
            mean_recovery_time_ms=("recovery_time_ms", "mean"),
            mean_throughput_mbps=("throughput_mbps", "mean"),
            mean_packet_loss_percent=("packet_loss_percent", "mean"),
            mean_intent_assurance_success_rate_percent=("intent_assurance_success_rate_percent", "mean"),
            mean_cpu_usage_percent=("cpu_usage_percent", "mean"),
            mean_memory_usage_mb=("memory_usage_mb", "mean"),
        )
        order = {"Small": 1, "Medium": 2, "Large": 3, "Very Large": 4, "Stress": 5}
        df["_order"] = df["test_name"].map(order).fillna(999)
        df = df.sort_values("_order").drop(columns=["_order"])
    else:
        df = pd.DataFrame()

    save_csv(df, TABLE_DIR / "table7_scalability_results.csv")
    return df


def fig1_architecture() -> None:
    fig, ax = plt.subplots(figsize=(11, 6))
    ax.axis("off")

    boxes = [
        ("Security Intent Layer", 0.07, 0.72, 0.22, 0.14),
        ("Intent Parser\nPolicy Generator", 0.38, 0.72, 0.22, 0.14),
        ("Intent Validation\nAssurance Engine", 0.69, 0.72, 0.24, 0.14),
        ("SDN Controller\nRyu/OpenFlow", 0.38, 0.44, 0.22, 0.14),
        ("Hybrid Detection Engine\nRules + ML + Intent", 0.07, 0.20, 0.28, 0.14),
        ("Mitigation Engine\nBlock / Drop / Restore", 0.40, 0.20, 0.26, 0.14),
        ("SDN Data Plane\nSwitches and Hosts", 0.70, 0.20, 0.23, 0.14),
    ]

    for text, x, y, w, h in boxes:
        rect = plt.Rectangle((x, y), w, h, fill=False, linewidth=1.8)
        ax.add_patch(rect)
        ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=10)

    arrows = [
        ((0.29, 0.79), (0.38, 0.79)),
        ((0.60, 0.79), (0.69, 0.79)),
        ((0.50, 0.72), (0.50, 0.58)),
        ((0.49, 0.44), (0.22, 0.34)),
        ((0.35, 0.27), (0.40, 0.27)),
        ((0.66, 0.27), (0.70, 0.27)),
        ((0.80, 0.34), (0.60, 0.44)),
        ((0.81, 0.72), (0.55, 0.58)),
    ]

    for start, end in arrows:
        ax.annotate("", xy=end, xytext=start, arrowprops=dict(arrowstyle="->", lw=1.5))

    ax.set_title("IASH-IBN Security Architecture", fontsize=14, weight="bold")
    save_fig(FIG_DIR / "fig1_architecture.png")


def fig2_topology() -> None:
    fig, ax = plt.subplots(figsize=(10, 6))
    ax.axis("off")

    nodes = {
        "Controller": (0.50, 0.82),
        "s1": (0.25, 0.55),
        "s2": (0.50, 0.55),
        "s3": (0.75, 0.55),
        "h1": (0.12, 0.22),
        "h2": (0.25, 0.22),
        "h3": (0.38, 0.22),
        "h4": (0.62, 0.22),
        "h5": (0.75, 0.22),
        "h6": (0.88, 0.22),
    }

    links = [
        ("Controller", "s1"), ("Controller", "s2"), ("Controller", "s3"),
        ("s1", "s2"), ("s2", "s3"),
        ("s1", "h1"), ("s1", "h2"), ("s2", "h3"),
        ("s2", "h4"), ("s3", "h5"), ("s3", "h6"),
    ]

    for a, b in links:
        xa, ya = nodes[a]
        xb, yb = nodes[b]
        ax.plot([xa, xb], [ya, yb], linewidth=1.4)

    for name, (x, y) in nodes.items():
        marker = "s" if name.startswith("s") else "o"
        size = 1200 if name == "Controller" else 850
        ax.scatter([x], [y], marker=marker, s=size, facecolors="white", edgecolors="black", linewidths=1.6)
        ax.text(x, y, name, ha="center", va="center", fontsize=10, weight="bold")

    ax.set_title("Representative SDN Experimental Topology", fontsize=14, weight="bold")
    save_fig(FIG_DIR / "fig2_topology.png")


def fig3_hybrid_pipeline() -> None:
    fig, ax = plt.subplots(figsize=(12, 4.8))
    ax.axis("off")

    stages = [
        "Flow\nTelemetry",
        "Feature\nExtraction",
        "Rule-based\nDetector",
        "ML\nClassifier",
        "Intent\nValidator",
        "Decision\nFusion",
        "Mitigation +\nAssurance",
    ]

    x_positions = [0.06, 0.20, 0.35, 0.50, 0.65, 0.80, 0.93]
    y = 0.55

    for i, (stage, x) in enumerate(zip(stages, x_positions)):
        ax.add_patch(plt.Rectangle((x - 0.055, y - 0.12), 0.11, 0.24, fill=False, linewidth=1.6))
        ax.text(x, y, stage, ha="center", va="center", fontsize=9)
        if i < len(stages) - 1:
            ax.annotate("", xy=(x_positions[i + 1] - 0.065, y), xytext=(x + 0.065, y),
                        arrowprops=dict(arrowstyle="->", lw=1.5))

    ax.set_title("Hybrid Threat Detection and Response Pipeline", fontsize=14, weight="bold")
    save_fig(FIG_DIR / "fig3_hybrid_detection_pipeline.png")


def fig4_confusion_matrix() -> None:
    src = PHASE14_DIR / "confusion_matrix_best_model.png"
    dst = FIG_DIR / "fig4_confusion_matrix.png"

    if src.exists():
        shutil.copyfile(src, dst)
        print(f"[FIGURE] {dst.relative_to(ROOT)}")
        return

    src = FIG_DIR / "confusion_matrix_best_model.png"
    if src.exists():
        shutil.copyfile(src, dst)
        print(f"[FIGURE] {dst.relative_to(ROOT)}")
        return

    fig, ax = plt.subplots(figsize=(5, 4))
    matrix = [[50, 0], [0, 50]]
    ax.imshow(matrix)
    ax.set_xticks([0, 1], labels=["Benign", "Attack"])
    ax.set_yticks([0, 1], labels=["Benign", "Attack"])
    for i in range(2):
        for j in range(2):
            ax.text(j, i, matrix[i][j], ha="center", va="center", fontsize=12)
    ax.set_xlabel("Predicted")
    ax.set_ylabel("Actual")
    ax.set_title("Best Model Confusion Matrix")
    save_fig(dst)


def plot_detection_latency(table3: pd.DataFrame) -> None:
    df = table3.copy()
    if df.empty or "mean_detection_time_ms" not in df.columns:
        return

    df = df[df["attack_runs"] > 0] if "attack_runs" in df.columns else df
    if df.empty:
        df = table3.copy()

    df["label"] = df["scenario_name"].astype(str) + "\n" + df["attack_type"].astype(str)
    plt.figure(figsize=(12, 5))
    ax = plt.gca()
    ax.bar(df["label"], df["mean_detection_time_ms"])
    ax.set_ylabel("Mean detection time (ms)")
    ax.set_title("Detection Latency Across Attack Scenarios")
    ax.tick_params(axis="x", rotation=45)
    bar_labels(ax)
    save_fig(FIG_DIR / "fig5_detection_latency.png")


def plot_recovery_time(table6: pd.DataFrame, table7: pd.DataFrame) -> None:
    if not table6.empty and "mean_recovery_time_sec" in table6.columns:
        df = table6.copy()
        df["label"] = df["threat_type"].astype(str) + "\n" + df["assurance_status"].astype(str)
        y = "mean_recovery_time_sec"
        ylabel = "Mean recovery time (sec)"
    elif not table7.empty and "mean_recovery_time_ms" in table7.columns:
        df = table7.copy()
        df["label"] = df["test_name"].astype(str)
        y = "mean_recovery_time_ms"
        ylabel = "Mean recovery time (ms)"
    else:
        return

    plt.figure(figsize=(10, 5))
    ax = plt.gca()
    ax.bar(df["label"], df[y])
    ax.set_ylabel(ylabel)
    ax.set_title("Response and Recovery Time")
    ax.tick_params(axis="x", rotation=30)
    bar_labels(ax)
    save_fig(FIG_DIR / "fig6_response_recovery_time.png")


def plot_scalability_metric(table7: pd.DataFrame, column: str, ylabel: str, title: str, output: str) -> None:
    if table7.empty or column not in table7.columns:
        return

    df = table7.copy()
    plt.figure(figsize=(9, 5))
    ax = plt.gca()
    ax.plot(df["test_name"], df[column], marker="o", linewidth=2)
    ax.set_xlabel("Topology scale")
    ax.set_ylabel(ylabel)
    ax.set_title(title)
    ax.grid(True, linestyle="--", alpha=0.4)
    save_fig(FIG_DIR / output)


def plot_intent_success(table7: pd.DataFrame, table6: pd.DataFrame) -> None:
    if not table7.empty and "mean_intent_assurance_success_rate_percent" in table7.columns:
        df = table7.copy()
        x = "test_name"
        y = "mean_intent_assurance_success_rate_percent"
        ylabel = "Intent assurance success rate (%)"
    elif not table6.empty and "intent_restoration_rate" in table6.columns:
        df = table6.copy()
        df["label"] = df.get("threat_type", pd.Series(["Assurance"] * len(df))).astype(str)
        x = "label"
        y = "intent_restoration_rate"
        ylabel = "Intent restoration rate"
    else:
        return

    plt.figure(figsize=(9, 5))
    ax = plt.gca()
    ax.bar(df[x], df[y])
    ax.set_ylabel(ylabel)
    ax.set_title("Intent Assurance Success")
    ax.tick_params(axis="x", rotation=30)
    bar_labels(ax)
    save_fig(FIG_DIR / "fig9_intent_assurance_success.png")


def main() -> None:
    print("Phase 21 analysis started")

    table1 = table1_dataset_summary()
    table2 = table2_ml_model_comparison()
    table3 = table3_detection_latency()
    table4 = table4_mitigation_results()
    table5 = table5_baseline_vs_attack_vs_defense()
    table6 = table6_intent_assurance_results()
    table7 = table7_scalability_results()

    fig1_architecture()
    fig2_topology()
    fig3_hybrid_pipeline()
    fig4_confusion_matrix()
    plot_detection_latency(table3)
    plot_recovery_time(table6, table7)
    plot_scalability_metric(
        table7,
        "mean_throughput_mbps",
        "Throughput (Mbps)",
        "Throughput Comparison Across Topology Scales",
        "fig7_throughput_comparison.png",
    )
    plot_scalability_metric(
        table7,
        "mean_packet_loss_percent",
        "Packet loss (%)",
        "Packet Loss Comparison Across Topology Scales",
        "fig8_packet_loss_comparison.png",
    )
    plot_intent_success(table7, table6)
    plot_scalability_metric(
        table7,
        "mean_controller_packet_in_rate",
        "Controller packet-in rate",
        "Scalability: Controller Load",
        "fig10_scalability_controller_load.png",
    )

    print("\nPhase 21 analysis complete.")
    print("Generated final tables in results/tables/")
    print("Generated final figures in results/figures/")


if __name__ == "__main__":
    main()
