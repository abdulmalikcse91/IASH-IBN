#!/usr/bin/env python3
"""
Phase 14: ML Model Training for IBN-SDN Attack Detection

This script trains and evaluates multiple machine learning classifiers using
the self-generated IBN-SDN security dataset from Phase 12.

Dataset:
    datasets/processed/ibn_sdn_security_dataset.csv

Binary label mapping:
    normal traffic  -> 0
    attack traffic  -> 1

Models:
    Decision Tree
    Random Forest
    XGBoost
    LightGBM
    SVM
    MLP

Outputs:
    models/random_forest.pkl
    models/xgboost.pkl
    models/lightgbm.pkl
    models/best_ml_model.pkl

    results/tables/ml_model_comparison.csv
    results/phase14/ml_model_comparison.csv

    results/figures/confusion_matrix_best_model.png
    results/phase14/confusion_matrix_best_model.png
    results/phase14/feature_importance_best_model.png
    results/phase14/ml_model_f1_comparison.png

    results/phase14/best_model_report.txt
    results/phase14/training_summary.txt
"""

from __future__ import annotations

import os
import time
import warnings
from pathlib import Path

import joblib
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

from sklearn.compose import ColumnTransformer
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import StratifiedKFold, cross_validate, train_test_split
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.svm import SVC
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer

warnings.filterwarnings("ignore")

RANDOM_STATE = 42

DATASET_PATH = Path("datasets/processed/ibn_sdn_security_dataset.csv")

MODELS_DIR = Path("models")
PHASE14_DIR = Path("results/phase14")
TABLES_DIR = Path("results/tables")
FIGURES_DIR = Path("results/figures")

MODEL_SAVE_PATHS = {
    "Random Forest": MODELS_DIR / "random_forest.pkl",
    "XGBoost": MODELS_DIR / "xgboost.pkl",
    "LightGBM": MODELS_DIR / "lightgbm.pkl",
}

BEST_MODEL_PATH = MODELS_DIR / "best_ml_model.pkl"

COMPARISON_TABLE_MAIN = TABLES_DIR / "ml_model_comparison.csv"
COMPARISON_TABLE_PHASE14 = PHASE14_DIR / "ml_model_comparison.csv"

CONFUSION_MATRIX_MAIN = FIGURES_DIR / "confusion_matrix_best_model.png"
CONFUSION_MATRIX_PHASE14 = PHASE14_DIR / "confusion_matrix_best_model.png"
FEATURE_IMPORTANCE_PHASE14 = PHASE14_DIR / "feature_importance_best_model.png"
F1_COMPARISON_PHASE14 = PHASE14_DIR / "ml_model_f1_comparison.png"

BEST_MODEL_REPORT = PHASE14_DIR / "best_model_report.txt"
TRAINING_SUMMARY = PHASE14_DIR / "training_summary.txt"


def ensure_output_dirs() -> None:
    """Create output directories if they do not already exist."""
    for directory in [MODELS_DIR, PHASE14_DIR, TABLES_DIR, FIGURES_DIR]:
        directory.mkdir(parents=True, exist_ok=True)


def load_dataset(path: Path) -> pd.DataFrame:
    """Load the Phase 12 dataset."""
    if not path.exists():
        raise FileNotFoundError(f"Dataset not found: {path}")

    df = pd.read_csv(path)
    if "label" not in df.columns:
        raise ValueError("Dataset must contain a 'label' column.")

    return df


def prepare_features_and_target(df: pd.DataFrame) -> tuple[pd.DataFrame, pd.Series, pd.Series]:
    """
    Prepare feature matrix and binary target.

    Original label values are preserved separately for reporting.
    Binary target:
        normal -> 0
        all other classes -> 1
    """
    original_labels = df["label"].copy()

    y = df["label"].apply(lambda value: 0 if str(value).lower() == "normal" else 1)

    drop_columns = [
        "timestamp",
        "src_ip",
        "dst_ip",
        "flow_id",
        "event_id",
        "note",
        "label",
    ]

    X = df.drop(columns=[col for col in drop_columns if col in df.columns], errors="ignore")

    return X, y, original_labels


def build_preprocessor(X: pd.DataFrame) -> ColumnTransformer:
    """Create preprocessing pipeline for numeric and categorical features."""
    numeric_features = X.select_dtypes(include=["int64", "float64", "int32", "float32"]).columns.tolist()
    categorical_features = X.select_dtypes(include=["object", "category", "bool"]).columns.tolist()

    numeric_transformer = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="median")),
            ("scaler", StandardScaler()),
        ]
    )

    categorical_transformer = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="most_frequent")),
            ("encoder", OneHotEncoder(handle_unknown="ignore")),
        ]
    )

    return ColumnTransformer(
        transformers=[
            ("numeric", numeric_transformer, numeric_features),
            ("categorical", categorical_transformer, categorical_features),
        ],
        remainder="drop",
    )


def build_models() -> dict:
    """Define all ML models for Phase 14."""
    models = {
        "Decision Tree": DecisionTreeClassifier(
            random_state=RANDOM_STATE,
            class_weight="balanced",
        ),
        "Random Forest": RandomForestClassifier(
            n_estimators=200,
            random_state=RANDOM_STATE,
            class_weight="balanced",
            n_jobs=-1,
        ),
        "XGBoost": None,
        "LightGBM": None,
        "SVM": SVC(
            kernel="rbf",
            C=1.0,
            gamma="scale",
            class_weight="balanced",
            random_state=RANDOM_STATE,
        ),
        "MLP": MLPClassifier(
            hidden_layer_sizes=(64, 32),
            activation="relu",
            solver="adam",
            max_iter=300,
            random_state=RANDOM_STATE,
        ),
    }

    try:
        from xgboost import XGBClassifier

        models["XGBoost"] = XGBClassifier(
            n_estimators=200,
            learning_rate=0.05,
            max_depth=6,
            subsample=0.9,
            colsample_bytree=0.9,
            eval_metric="logloss",
            random_state=RANDOM_STATE,
            n_jobs=-1,
        )
    except Exception as exc:
        print(f"[WARNING] XGBoost unavailable and will be skipped: {exc}")
        models.pop("XGBoost", None)

    try:
        from lightgbm import LGBMClassifier

        models["LightGBM"] = LGBMClassifier(
            n_estimators=200,
            learning_rate=0.05,
            random_state=RANDOM_STATE,
            class_weight="balanced",
            n_jobs=-1,
            verbose=-1,
        )
    except Exception as exc:
        print(f"[WARNING] LightGBM unavailable and will be skipped: {exc}")
        models.pop("LightGBM", None)

    return models


def compute_rates(y_true: pd.Series, y_pred: np.ndarray) -> tuple[float, float]:
    """Compute false positive rate and false negative rate."""
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = cm.ravel()

    false_positive_rate = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    false_negative_rate = fn / (fn + tp) if (fn + tp) > 0 else 0.0

    return false_positive_rate, false_negative_rate


def evaluate_model(
    model_name: str,
    pipeline: Pipeline,
    X_train: pd.DataFrame,
    y_train: pd.Series,
    X_test: pd.DataFrame,
    y_test: pd.Series,
) -> dict:
    """Train, cross-validate, and evaluate one model."""
    print(f"\nTraining model: {model_name}")

    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=RANDOM_STATE)

    scoring = {
        "accuracy": "accuracy",
        "f1": "f1",
    }

    cv_scores = cross_validate(
        pipeline,
        X_train,
        y_train,
        cv=cv,
        scoring=scoring,
        n_jobs=-1,
    )

    pipeline.fit(X_train, y_train)

    start_time = time.perf_counter()
    y_pred = pipeline.predict(X_test)
    end_time = time.perf_counter()

    inference_time_ms = ((end_time - start_time) / len(X_test)) * 1000

    false_positive_rate, false_negative_rate = compute_rates(y_test, y_pred)

    result = {
        "model": model_name,
        "accuracy": accuracy_score(y_test, y_pred),
        "precision": precision_score(y_test, y_pred, zero_division=0),
        "recall": recall_score(y_test, y_pred, zero_division=0),
        "f1_score": f1_score(y_test, y_pred, zero_division=0),
        "false_positive_rate": false_positive_rate,
        "false_negative_rate": false_negative_rate,
        "inference_time_ms": inference_time_ms,
        "cv_accuracy_mean": cv_scores["test_accuracy"].mean(),
        "cv_accuracy_std": cv_scores["test_accuracy"].std(),
        "cv_f1_mean": cv_scores["test_f1"].mean(),
        "cv_f1_std": cv_scores["test_f1"].std(),
    }

    print(
        f"{model_name}: "
        f"F1={result['f1_score']:.4f}, "
        f"Recall={result['recall']:.4f}, "
        f"FNR={result['false_negative_rate']:.4f}, "
        f"Inference={result['inference_time_ms']:.6f} ms/sample"
    )

    return result


def select_best_model(results_df: pd.DataFrame) -> str:
    """
    Select the best model using cybersecurity-oriented ranking:
        1. Highest F1-score
        2. Highest recall
        3. Lowest false negative rate
        4. Lowest inference time
    """
    ranked = results_df.sort_values(
        by=["f1_score", "recall", "false_negative_rate", "inference_time_ms"],
        ascending=[False, False, True, True],
    )

    return str(ranked.iloc[0]["model"])


def plot_confusion_matrix(y_true: pd.Series, y_pred: np.ndarray, title: str, output_paths: list[Path]) -> None:
    """Save confusion matrix figure."""
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])

    fig, ax = plt.subplots(figsize=(6, 5))
    image = ax.imshow(cm)
    plt.colorbar(image, ax=ax)

    ax.set_title(title)
    ax.set_xlabel("Predicted label")
    ax.set_ylabel("True label")
    ax.set_xticks([0, 1])
    ax.set_yticks([0, 1])
    ax.set_xticklabels(["Normal", "Attack"])
    ax.set_yticklabels(["Normal", "Attack"])

    for i in range(cm.shape[0]):
        for j in range(cm.shape[1]):
            ax.text(j, i, str(cm[i, j]), ha="center", va="center")

    plt.tight_layout()

    for output_path in output_paths:
        fig.savefig(output_path, dpi=300, bbox_inches="tight")

    plt.close(fig)


def plot_f1_comparison(results_df: pd.DataFrame, output_path: Path) -> None:
    """Save F1-score comparison figure."""
    sorted_df = results_df.sort_values("f1_score", ascending=False)

    fig, ax = plt.subplots(figsize=(9, 5))
    ax.bar(sorted_df["model"], sorted_df["f1_score"])
    ax.set_title("ML Model F1-Score Comparison")
    ax.set_xlabel("Model")
    ax.set_ylabel("F1-score")
    ax.set_ylim(0, 1.05)
    plt.xticks(rotation=30, ha="right")
    plt.tight_layout()
    fig.savefig(output_path, dpi=300, bbox_inches="tight")
    plt.close(fig)


def get_feature_names(preprocessor: ColumnTransformer) -> list[str]:
    """Extract transformed feature names from the fitted preprocessor."""
    feature_names: list[str] = []

    for name, transformer, columns in preprocessor.transformers_:
        if name == "remainder":
            continue

        if hasattr(transformer, "named_steps"):
            final_step = list(transformer.named_steps.values())[-1]

            if hasattr(final_step, "get_feature_names_out"):
                names = final_step.get_feature_names_out(columns)
                feature_names.extend(names.tolist())
            else:
                feature_names.extend(list(columns))
        else:
            feature_names.extend(list(columns))

    return feature_names


def plot_feature_importance(best_pipeline: Pipeline, output_path: Path) -> None:
    """Save feature importance figure if the best model supports it."""
    model = best_pipeline.named_steps["model"]
    preprocessor = best_pipeline.named_steps["preprocessor"]

    if not hasattr(model, "feature_importances_"):
        with open(output_path.with_suffix(".txt"), "w", encoding="utf-8") as file:
            file.write("Best model does not provide feature_importances_.\n")
        return

    feature_names = get_feature_names(preprocessor)
    importances = model.feature_importances_

    importance_df = pd.DataFrame(
        {
            "feature": feature_names,
            "importance": importances,
        }
    ).sort_values("importance", ascending=False).head(15)

    fig, ax = plt.subplots(figsize=(9, 6))
    ax.barh(importance_df["feature"][::-1], importance_df["importance"][::-1])
    ax.set_title("Top Feature Importance for Best Model")
    ax.set_xlabel("Importance")
    ax.set_ylabel("Feature")
    plt.tight_layout()
    fig.savefig(output_path, dpi=300, bbox_inches="tight")
    plt.close(fig)


def save_reports(
    df: pd.DataFrame,
    X: pd.DataFrame,
    y: pd.Series,
    original_labels: pd.Series,
    results_df: pd.DataFrame,
    best_model_name: str,
) -> None:
    """Save text reports for Phase 14."""
    best_row = results_df[results_df["model"] == best_model_name].iloc[0]

    with open(BEST_MODEL_REPORT, "w", encoding="utf-8") as file:
        file.write("Phase 14 Best ML Model Report\n")
        file.write("=" * 35 + "\n\n")
        file.write(f"Best model: {best_model_name}\n\n")
        file.write("Selection criteria:\n")
        file.write("1. Highest F1-score\n")
        file.write("2. Highest recall\n")
        file.write("3. Lowest false negative rate\n")
        file.write("4. Lowest inference time\n\n")

        for column in results_df.columns:
            if column != "model":
                file.write(f"{column}: {best_row[column]}\n")

    with open(TRAINING_SUMMARY, "w", encoding="utf-8") as file:
        file.write("Phase 14 ML Training Summary\n")
        file.write("=" * 32 + "\n\n")
        file.write(f"Dataset path: {DATASET_PATH}\n")
        file.write(f"Dataset shape: {df.shape}\n")
        file.write(f"Feature count after dropping non-feature columns: {X.shape[1]}\n\n")

        file.write("Original label distribution:\n")
        file.write(original_labels.value_counts().to_string())
        file.write("\n\nBinary label distribution:\n")
        file.write(y.value_counts().rename(index={0: "normal", 1: "attack"}).to_string())
        file.write("\n\nModels trained:\n")
        for model_name in results_df["model"]:
            file.write(f"- {model_name}\n")

        file.write(f"\nBest model: {best_model_name}\n")


def main() -> None:
    ensure_output_dirs()

    print("Phase 14: ML Model Training for IBN-SDN Attack Detection")
    print("=" * 60)

    df = load_dataset(DATASET_PATH)
    X, y, original_labels = prepare_features_and_target(df)

    print(f"Dataset loaded: {DATASET_PATH}")
    print(f"Dataset shape: {df.shape}")
    print("\nOriginal label distribution:")
    print(original_labels.value_counts())
    print("\nBinary label distribution:")
    print(y.value_counts().rename(index={0: "normal", 1: "attack"}))

    X_train_full, X_test, y_train_full, y_test = train_test_split(
        X,
        y,
        test_size=0.15,
        stratify=y,
        random_state=RANDOM_STATE,
    )

    validation_ratio = 0.15 / 0.85

    X_train, X_val, y_train, y_val = train_test_split(
        X_train_full,
        y_train_full,
        test_size=validation_ratio,
        stratify=y_train_full,
        random_state=RANDOM_STATE,
    )

    print("\nData split:")
    print(f"Training set:   {X_train.shape[0]} samples")
    print(f"Validation set: {X_val.shape[0]} samples")
    print(f"Testing set:    {X_test.shape[0]} samples")

    X_train_eval = pd.concat([X_train, X_val], axis=0)
    y_train_eval = pd.concat([y_train, y_val], axis=0)

    preprocessor = build_preprocessor(X)
    models = build_models()

    trained_pipelines = {}
    results = []

    for model_name, model in models.items():
        if model is None:
            continue

        pipeline = Pipeline(
            steps=[
                ("preprocessor", preprocessor),
                ("model", model),
            ]
        )

        result = evaluate_model(
            model_name=model_name,
            pipeline=pipeline,
            X_train=X_train_eval,
            y_train=y_train_eval,
            X_test=X_test,
            y_test=y_test,
        )

        trained_pipelines[model_name] = pipeline
        results.append(result)

    results_df = pd.DataFrame(results)
    best_model_name = select_best_model(results_df)
    best_pipeline = trained_pipelines[best_model_name]

    print(f"\nBest model selected: {best_model_name}")

    results_df.to_csv(COMPARISON_TABLE_MAIN, index=False)
    results_df.to_csv(COMPARISON_TABLE_PHASE14, index=False)

    for model_name, save_path in MODEL_SAVE_PATHS.items():
        if model_name in trained_pipelines:
            joblib.dump(trained_pipelines[model_name], save_path)
            print(f"Saved model: {save_path}")

    joblib.dump(best_pipeline, BEST_MODEL_PATH)
    print(f"Saved best model: {BEST_MODEL_PATH}")

    y_best_pred = best_pipeline.predict(X_test)

    plot_confusion_matrix(
        y_true=y_test,
        y_pred=y_best_pred,
        title=f"Confusion Matrix: {best_model_name}",
        output_paths=[CONFUSION_MATRIX_MAIN, CONFUSION_MATRIX_PHASE14],
    )

    plot_f1_comparison(results_df, F1_COMPARISON_PHASE14)
    plot_feature_importance(best_pipeline, FEATURE_IMPORTANCE_PHASE14)

    save_reports(
        df=df,
        X=X,
        y=y,
        original_labels=original_labels,
        results_df=results_df,
        best_model_name=best_model_name,
    )

    print("\nPhase 14 training completed successfully.")
    print(f"Comparison table saved to: {COMPARISON_TABLE_PHASE14}")
    print(f"Best model report saved to: {BEST_MODEL_REPORT}")


if __name__ == "__main__":
    main()
