#!/usr/bin/env python3
"""
Phase 15: ML-Based Live Flow Detector

Goal:
- Load the trained Phase 14 ML model
- Read live flow features
- Preprocess features
- Predict attack/normal class
- Return prediction, confidence, and inference time
- Save ML alerts to results/logs/ml_alerts.csv
"""

from __future__ import annotations

import argparse
import csv
import os
import time
from datetime import datetime
from typing import Any, Dict, List, Tuple

import joblib
import numpy as np
import pandas as pd


PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

DEFAULT_MODEL_PATH = os.path.join(PROJECT_ROOT, "models", "best_ml_model.pkl")
DEFAULT_DATASET_PATH = os.path.join(
    PROJECT_ROOT, "datasets", "processed", "ibn_sdn_security_dataset.csv"
)
DEFAULT_LOG_PATH = os.path.join(PROJECT_ROOT, "results", "logs", "ml_alerts.csv")

LOG_FIELDS = [
    "timestamp",
    "src_ip",
    "dst_ip",
    "protocol",
    "dst_port",
    "ml_prediction",
    "confidence",
    "inference_time_ms",
]

NON_FEATURE_COLUMNS = {
    "timestamp",
    "src_ip",
    "dst_ip",
    "protocol",
    "dst_port",
    "label",
    "class",
    "attack_type",
    "traffic_type",
    "prediction",
    "ml_prediction",
}


class MLDetector:
    """Reusable ML detector for live IBN-SDN flow prediction."""

    def __init__(
        self,
        model_path: str = DEFAULT_MODEL_PATH,
        dataset_path: str = DEFAULT_DATASET_PATH,
        log_path: str = DEFAULT_LOG_PATH,
    ) -> None:
        self.model_path = model_path
        self.dataset_path = dataset_path
        self.log_path = log_path

        self.model = self._load_model()
        self.feature_columns = self._load_feature_columns()

    def _load_model(self) -> Any:
        if not os.path.exists(self.model_path):
            raise FileNotFoundError(f"Model file not found: {self.model_path}")

        return joblib.load(self.model_path)

    def _load_feature_columns(self) -> List[str]:
        """
        Try to recover the exact training feature order.

        Priority:
        1. Model feature_names_in_, if available
        2. Dataset columns excluding metadata/label columns
        """

        if hasattr(self.model, "feature_names_in_"):
            return list(self.model.feature_names_in_)

        if not os.path.exists(self.dataset_path):
            raise FileNotFoundError(
                "Could not infer feature columns because dataset was not found: "
                f"{self.dataset_path}"
            )

        df = pd.read_csv(self.dataset_path, nrows=5)

        feature_columns = [
            col
            for col in df.columns
            if col not in NON_FEATURE_COLUMNS and pd.api.types.is_numeric_dtype(df[col])
        ]

        if not feature_columns:
            raise ValueError("No numeric feature columns found for ML prediction.")

        return feature_columns

    def preprocess_flow(self, flow: Dict[str, Any]) -> pd.DataFrame:
        """
        Convert one live flow dictionary into a model-ready single-row DataFrame.

        The Phase 14 model is a sklearn Pipeline with both numeric and
        categorical columns. Numeric missing values are filled with 0, while
        categorical values are preserved as strings so the OneHotEncoder can
        process them correctly.
        """

        categorical_columns = {
            "switch_id",
            "src_zone",
            "dst_zone",
            "protocol",
            "mitigation_action",
        }

        row = {}

        for col in self.feature_columns:
            value = flow.get(col, "" if col in categorical_columns else 0)

            if col in categorical_columns:
                if value in ("", None):
                    row[col] = "unknown"
                else:
                    row[col] = str(value)
                continue

            try:
                row[col] = float(value)
            except (TypeError, ValueError):
                row[col] = 0.0

        return pd.DataFrame([row], columns=self.feature_columns)

    def predict(self, flow: Dict[str, Any]) -> Dict[str, Any]:
        """
        Predict the class of one flow.

        Returns:
        - timestamp
        - src_ip
        - dst_ip
        - protocol
        - dst_port
        - ml_prediction
        - confidence
        - inference_time_ms
        """

        features = self.preprocess_flow(flow)

        start_time = time.perf_counter()

        prediction = self.model.predict(features)[0]

        confidence = self._calculate_confidence(features, prediction)

        end_time = time.perf_counter()
        inference_time_ms = (end_time - start_time) * 1000

        result = {
            "timestamp": datetime.now().isoformat(timespec="seconds"),
            "src_ip": flow.get("src_ip", "unknown"),
            "dst_ip": flow.get("dst_ip", "unknown"),
            "protocol": flow.get("protocol", "unknown"),
            "dst_port": flow.get("dst_port", "unknown"),
            "ml_prediction": str(prediction),
            "confidence": round(float(confidence), 6),
            "inference_time_ms": round(float(inference_time_ms), 6),
        }

        return result

    def _calculate_confidence(self, features: pd.DataFrame, prediction: Any) -> float:
        """
        Calculate confidence.

        For classifiers with predict_proba, use the highest class probability.
        For classifiers without probabilities, return 1.0 as deterministic confidence.
        """

        if hasattr(self.model, "predict_proba"):
            probabilities = self.model.predict_proba(features)[0]
            return float(np.max(probabilities))

        if hasattr(self.model, "decision_function"):
            decision = self.model.decision_function(features)
            decision_array = np.asarray(decision).ravel()

            if decision_array.size == 1:
                return float(1 / (1 + np.exp(-abs(decision_array[0]))))

            exp_values = np.exp(decision_array - np.max(decision_array))
            softmax_values = exp_values / exp_values.sum()
            return float(np.max(softmax_values))

        return 1.0

    def log_prediction(self, result: Dict[str, Any]) -> None:
        os.makedirs(os.path.dirname(self.log_path), exist_ok=True)

        file_exists = os.path.exists(self.log_path)

        with open(self.log_path, "a", newline="") as csvfile:
            writer = csv.DictWriter(csvfile, fieldnames=LOG_FIELDS)

            if not file_exists:
                writer.writeheader()

            writer.writerow({field: result.get(field, "") for field in LOG_FIELDS})

    def predict_and_log(self, flow: Dict[str, Any]) -> Dict[str, Any]:
        result = self.predict(flow)
        self.log_prediction(result)
        return result


def parse_flow_args() -> Dict[str, Any]:
    parser = argparse.ArgumentParser(description="Phase 15 ML live flow detector")

    parser.add_argument("--src-ip", default="10.0.0.1")
    parser.add_argument("--dst-ip", default="10.0.0.2")
    parser.add_argument("--protocol", default="TCP")
    parser.add_argument("--dst-port", default="80")

    parser.add_argument("--model", default=DEFAULT_MODEL_PATH)
    parser.add_argument("--dataset", default=DEFAULT_DATASET_PATH)
    parser.add_argument("--log", default=DEFAULT_LOG_PATH)

    parser.add_argument(
        "--features",
        default="",
        help=(
            "Optional comma-separated feature values as key=value pairs. "
            "Example: packet_count=100,byte_count=2048,flow_duration=1.5"
        ),
    )

    args = parser.parse_args()

    flow: Dict[str, Any] = {
        "src_ip": args.src_ip,
        "dst_ip": args.dst_ip,
        "protocol": args.protocol,
        "dst_port": args.dst_port,
        "_model": args.model,
        "_dataset": args.dataset,
        "_log": args.log,
    }

    if args.features.strip():
        for item in args.features.split(","):
            if "=" not in item:
                continue

            key, value = item.split("=", 1)
            key = key.strip()
            value = value.strip()

            try:
                flow[key] = float(value)
            except ValueError:
                flow[key] = value

    return flow


def main() -> None:
    flow = parse_flow_args()

    detector = MLDetector(
        model_path=flow.pop("_model"),
        dataset_path=flow.pop("_dataset"),
        log_path=flow.pop("_log"),
    )

    result = detector.predict_and_log(flow)

    print("ML prediction completed")
    print(f"Source IP: {result['src_ip']}")
    print(f"Destination IP: {result['dst_ip']}")
    print(f"Protocol: {result['protocol']}")
    print(f"Destination port: {result['dst_port']}")
    print(f"Prediction: {result['ml_prediction']}")
    print(f"Confidence: {result['confidence']}")
    print(f"Inference time: {result['inference_time_ms']} ms")
    print(f"Log file: {detector.log_path}")


if __name__ == "__main__":
    main()
