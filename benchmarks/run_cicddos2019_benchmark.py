#!/usr/bin/env python3
"""
Phase 13 extension: CICDDoS2019 public dataset benchmark.

This script uses CICDDoS2019 as an external DDoS benchmark only.
It does not require copying the dataset into the GitHub repository.

Example:
python benchmarks/run_cicddos2019_benchmark.py \
  --data-dirs /mnt/c/Users/lumiy/Downloads/CSV-01-12/01-12 /mnt/c/Users/lumiy/Downloads/CSV-03-11/03-11
"""

from pathlib import Path
import argparse
import time
import warnings

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

warnings.filterwarnings("ignore")

RANDOM_STATE = 42
OUT_DIR = Path("results/phase13")


def clean_columns(df):
    df = df.copy()
    df.columns = [c.strip() for c in df.columns]
    return df


def load_cicddos2019(data_dirs, max_rows_per_file):
    csv_files = []

    for data_dir in data_dirs:
        data_dir = Path(data_dir)
        csv_files.extend(sorted(data_dir.glob("*.csv")))

    if not csv_files:
        raise FileNotFoundError("No CICDDoS2019 CSV files found.")

    frames = []

    for csv_file in csv_files:
        print(f"Loading: {csv_file.name}")
        sampled_chunks = []
        rows_needed = max_rows_per_file

        try:
            chunk_iter = pd.read_csv(csv_file, low_memory=False, chunksize=100000)
        except Exception as exc:
            print(f"Skipping {csv_file.name}: {exc}")
            continue

        for chunk in chunk_iter:
            chunk = clean_columns(chunk)

            if "Label" not in chunk.columns:
                print(f"Skipping {csv_file.name}: no Label column")
                sampled_chunks = []
                break

            take_n = min(rows_needed, len(chunk))
            sampled_chunks.append(chunk.sample(n=take_n, random_state=RANDOM_STATE))
            rows_needed -= take_n

            if rows_needed <= 0:
                break

        if sampled_chunks:
            frames.append(pd.concat(sampled_chunks, ignore_index=True))

    if not frames:
        raise ValueError("No usable CICDDoS2019 CSV files were loaded.")

    return pd.concat(frames, ignore_index=True)


def prepare_data(df):
    df = clean_columns(df)

    y = df["Label"].apply(lambda x: 0 if str(x).strip().upper() == "BENIGN" else 1)

    drop_cols = [
        "Flow ID",
        "Source IP",
        "Destination IP",
        "Timestamp",
        "SimillarHTTP",
        "Label",
    ]

    X = df.drop(columns=[c for c in drop_cols if c in df.columns], errors="ignore")

    X = X.replace([np.inf, -np.inf], np.nan)

    for col in X.columns:
        X[col] = pd.to_numeric(X[col], errors="coerce")

    X = X.dropna(axis=1, how="all")

    return X, y


def compute_rates(y_true, y_pred):
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = cm.ravel()

    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    fnr = fn / (fn + tp) if (fn + tp) else 0.0

    return fpr, fnr, cm


def save_confusion_matrix(cm, out_path):
    fig, ax = plt.subplots(figsize=(6, 5))
    image = ax.imshow(cm)
    plt.colorbar(image, ax=ax)

    ax.set_title("CICDDoS2019 Benchmark Confusion Matrix")
    ax.set_xlabel("Predicted")
    ax.set_ylabel("True")
    ax.set_xticks([0, 1])
    ax.set_yticks([0, 1])
    ax.set_xticklabels(["Benign", "Attack"])
    ax.set_yticklabels(["Benign", "Attack"])

    for i in range(2):
        for j in range(2):
            ax.text(j, i, str(cm[i, j]), ha="center", va="center")

    plt.tight_layout()
    fig.savefig(out_path, dpi=300, bbox_inches="tight")
    plt.close(fig)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--data-dirs", nargs="+", required=True, help="Paths to CICDDoS2019 CSV folders")
    parser.add_argument("--max-rows-per-file", type=int, default=50000)
    args = parser.parse_args()

    OUT_DIR.mkdir(parents=True, exist_ok=True)

    df = load_cicddos2019(args.data_dirs, args.max_rows_per_file)
    X, y = prepare_data(df)

    print(f"Dataset shape after loading: {df.shape}")
    print(f"Feature shape after cleaning: {X.shape}")
    print("Binary label distribution:")
    print(y.value_counts().rename(index={0: "benign", 1: "attack"}))

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, stratify=y, random_state=RANDOM_STATE
    )

    model = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="median")),
            ("scaler", StandardScaler()),
            ("classifier", RandomForestClassifier(
                n_estimators=100,
                random_state=RANDOM_STATE,
                class_weight="balanced",
                n_jobs=-1,
            )),
        ]
    )

    print("Training Random Forest benchmark model...")
    model.fit(X_train, y_train)

    start = time.perf_counter()
    y_pred = model.predict(X_test)
    end = time.perf_counter()

    inference_time_ms = ((end - start) / len(X_test)) * 1000
    fpr, fnr, cm = compute_rates(y_test, y_pred)

    results = pd.DataFrame([{
        "dataset": "CICDDoS2019",
        "model": "Random Forest",
        "samples": len(df),
        "features": X.shape[1],
        "accuracy": accuracy_score(y_test, y_pred),
        "precision": precision_score(y_test, y_pred, zero_division=0),
        "recall": recall_score(y_test, y_pred, zero_division=0),
        "f1_score": f1_score(y_test, y_pred, zero_division=0),
        "false_positive_rate": fpr,
        "false_negative_rate": fnr,
        "inference_time_ms": inference_time_ms,
    }])

    results_path = OUT_DIR / "cicddos2019_benchmark_results.csv"
    cm_path = OUT_DIR / "cicddos2019_confusion_matrix.png"
    summary_path = OUT_DIR / "cicddos2019_public_benchmark_summary.txt"

    results.to_csv(results_path, index=False)
    save_confusion_matrix(cm, cm_path)

    with open(summary_path, "w", encoding="utf-8") as f:
        f.write("CICDDoS2019 Public Dataset Benchmark Summary\n")
        f.write("=" * 47 + "\n\n")
        f.write("Data directories:\n")
        for data_dir in args.data_dirs:
            f.write(f"- {data_dir}\n")
        f.write(f"\nSamples used: {len(df)}\n")
        f.write(f"Features used: {X.shape[1]}\n")
        f.write("Binary mapping: BENIGN=0, attack=1\n\n")
        f.write("Label distribution:\n")
        f.write(df["Label"].value_counts().to_string())
        f.write("\n\n")
        f.write(results.to_string(index=False))
        f.write("\n")

    print("Benchmark completed.")
    print(results)
    print(f"Saved: {results_path}")
    print(f"Saved: {cm_path}")
    print(f"Saved: {summary_path}")


if __name__ == "__main__":
    main()
