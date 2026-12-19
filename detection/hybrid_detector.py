#!/usr/bin/env python3
"""
Phase 16: Hybrid Threat Detection Engine for IBN-SDN Security Model

Goal:
    Combine intent validation, rule-based detection, and ML-based detection.

Decision order:
    1. Intent violation detector
    2. Rule-based detector
    3. ML classifier
    4. Final decision

Priority logic:
    Intent violation > Confirmed rule attack > ML attack > Normal

Output:
    results/logs/hybrid_alerts.csv
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import os
import sys
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional


PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from detection.rule_detector import RuleBasedDetector, load_flows_from_csv
from detection.ml_detector import MLDetector
from intent.intent_validator import IntentPolicyValidator


DEFAULT_INPUT_PATH = os.path.join(PROJECT_ROOT, "results", "logs", "flow_stats.csv")
DEFAULT_HYBRID_LOG_PATH = os.path.join(PROJECT_ROOT, "results", "logs", "hybrid_alerts.csv")
DEFAULT_POLICY_FILE = os.path.join(PROJECT_ROOT, "results", "logs", "generated_security_policies.json")
DEFAULT_MODEL_PATH = os.path.join(PROJECT_ROOT, "models", "best_ml_model.pkl")
DEFAULT_DATASET_PATH = os.path.join(PROJECT_ROOT, "datasets", "processed", "ibn_sdn_security_dataset.csv")

HYBRID_FIELDS = [
    "timestamp",
    "src_ip",
    "dst_ip",
    "protocol",
    "dst_port",
    "intent_violation",
    "rule_prediction",
    "ml_prediction",
    "final_prediction",
    "confidence",
    "recommended_action",
]


class HybridThreatDetector:
    """Combine IBN intent validation, rule detection, and ML detection."""

    def __init__(
        self,
        policy_file: str = DEFAULT_POLICY_FILE,
        model_path: str = DEFAULT_MODEL_PATH,
        dataset_path: str = DEFAULT_DATASET_PATH,
        hybrid_log_path: str = DEFAULT_HYBRID_LOG_PATH,
        enable_intent: bool = True,
        enable_rules: bool = True,
        enable_ml: bool = True,
    ) -> None:
        self.policy_file = policy_file
        self.model_path = model_path
        self.dataset_path = dataset_path
        self.hybrid_log_path = hybrid_log_path

        self.enable_intent = enable_intent
        self.enable_rules = enable_rules
        self.enable_ml = enable_ml

        self.intent_validator: Optional[IntentPolicyValidator] = None
        self.rule_detector: Optional[RuleBasedDetector] = None
        self.ml_detector: Optional[MLDetector] = None

        if self.enable_intent:
            self.intent_validator = self._load_intent_validator()

        if self.enable_rules:
            self.rule_detector = RuleBasedDetector()

        if self.enable_ml:
            self.ml_detector = MLDetector(
                model_path=self.model_path,
                dataset_path=self.dataset_path,
            )

        self._ensure_hybrid_log()

    def _load_intent_validator(self) -> Optional[IntentPolicyValidator]:
        if not os.path.exists(self.policy_file):
            print(f"[WARN] Intent policy file not found. Intent validation disabled: {self.policy_file}")
            return None

        return IntentPolicyValidator(policy_file=self.policy_file)

    def _ensure_hybrid_log(self) -> None:
        os.makedirs(os.path.dirname(self.hybrid_log_path), exist_ok=True)

        if not os.path.exists(self.hybrid_log_path):
            with open(self.hybrid_log_path, "w", newline="", encoding="utf-8") as file:
                writer = csv.DictWriter(file, fieldnames=HYBRID_FIELDS)
                writer.writeheader()

    @staticmethod
    def _now() -> str:
        return datetime.now().isoformat(timespec="seconds")

    @staticmethod
    def _normalize_prediction(value: Any) -> str:
        if value is None:
            return "NORMAL"

        text = str(value).strip().upper()

        if text in {"0", "NORMAL", "BENIGN", "LEGITIMATE"}:
            return "NORMAL"

        if text in {"1", "ATTACK", "MALICIOUS", "ANOMALY", "DDoS".upper()}:
            return "ATTACK"

        if "NORMAL" in text or "BENIGN" in text:
            return "NORMAL"

        if "ATTACK" in text or "MALICIOUS" in text or "ANOMALY" in text:
            return "ATTACK"

        return text

    @staticmethod
    def _normalize_action(flow: Dict[str, Any]) -> str:
        return str(
            flow.get("actual_action")
            or flow.get("action")
            or flow.get("decision")
            or "ALLOW"
        ).upper()

    @staticmethod
    def _flow_value(flow: Dict[str, Any], key: str, default: str = "unknown") -> Any:
        value = flow.get(key, default)
        if value in ("", None):
            return default
        return value

    def _check_intent_violation(self, flow: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        Check only explicit restrictive intent conflicts.

        In the hybrid detector, an intent violation should dominate only when
        the generated security intent clearly says DROP but the observed or
        installed action allows the flow.

        Unspecified traffic is left for rule-based and ML detection instead of
        being treated as an automatic intent violation.
        """
        if not self.intent_validator:
            return None

        intent_flow = dict(flow)
        intent_flow["actual_action"] = self._normalize_action(flow)

        if "flow_id" not in intent_flow:
            intent_flow["flow_id"] = (
                f"{intent_flow.get('src_ip', 'unknown')}-"
                f"{intent_flow.get('dst_ip', 'unknown')}-"
                f"{intent_flow.get('protocol', 'unknown')}-"
                f"{intent_flow.get('dst_port', 'unknown')}"
            )

        expected_action = self.intent_validator.expected_action_for_flow(intent_flow)
        actual_action = intent_flow["actual_action"]

        if expected_action == "DROP" and actual_action in {"ALLOW", "FORWARD", "OUTPUT"}:
            self.intent_validator.log_violation(
                flow=intent_flow,
                violation_type="RESTRICTIVE_INTENT_VIOLATED",
                expected_action=expected_action,
                actual_action=actual_action,
            )

            return {
                "flow_id": intent_flow.get("flow_id", "UNKNOWN_FLOW"),
                "violation_type": "RESTRICTIVE_INTENT_VIOLATED",
                "expected_action": expected_action,
                "actual_action": actual_action,
                "status": "VIOLATION",
            }

        return None

    def _check_rule_prediction(self, flow: Dict[str, Any]) -> Dict[str, Any]:
        if not self.rule_detector:
            return {
                "rule_prediction": "NORMAL",
                "confidence": 0.0,
                "recommended_action": "NO_ACTION",
            }

        alerts = self.rule_detector.analyze_flow(flow)

        if not alerts:
            return {
                "rule_prediction": "NORMAL",
                "confidence": 0.0,
                "recommended_action": "NO_ACTION",
            }

        strongest_alert = max(alerts, key=lambda alert: float(alert.confidence))

        return {
            "rule_prediction": "ATTACK",
            "confidence": float(strongest_alert.confidence),
            "recommended_action": strongest_alert.recommended_action,
            "threat_type": strongest_alert.threat_type,
        }

    def _check_ml_prediction(self, flow: Dict[str, Any]) -> Dict[str, Any]:
        if not self.ml_detector:
            return {
                "ml_prediction": "NORMAL",
                "confidence": 0.0,
            }

        result = self.ml_detector.predict(flow)
        ml_prediction = self._normalize_prediction(result.get("ml_prediction"))

        return {
            "ml_prediction": ml_prediction,
            "confidence": float(result.get("confidence", 0.0)),
        }

    @staticmethod
    def _zone_from_ip(ip_value: Any) -> str:
        """Map IP addresses to the simple zones used in the Phase 14 dataset."""
        try:
            ip_obj = ipaddress.ip_address(str(ip_value))
        except ValueError:
            return "unknown_zone"

        zone_map = [
            ("10.0.3.66/32", "attacker_zone"),
            ("10.0.1.0/24", "user_zone"),
            ("10.0.2.0/24", "server_zone"),
            ("10.0.3.0/24", "guest_zone"),
            ("10.0.0.0/24", "internal_zone"),
        ]

        for cidr, zone_name in zone_map:
            if ip_obj in ipaddress.ip_network(cidr, strict=False):
                return zone_name

        return "external_zone"

    @staticmethod
    def _safe_int(value: Any, default: int = 0) -> int:
        try:
            if value in ("", None, "unknown"):
                return default
            return int(float(value))
        except (TypeError, ValueError):
            return default

    @staticmethod
    def _safe_float(value: Any, default: float = 0.0) -> float:
        try:
            if value in ("", None, "unknown"):
                return default
            return float(value)
        except (TypeError, ValueError):
            return default

    def _enrich_flow_for_ml(
        self,
        flow: Dict[str, Any],
        flow_count_per_src: int = 1,
        unique_dst_ip_count: int = 1,
        unique_dst_port_count: int = 1,
        intent_violation_flag: int = 0,
        rule_alert_flag: int = 0,
    ) -> Dict[str, Any]:
        """Add missing Phase 14 ML feature fields to a live flow record."""
        enriched = dict(flow)

        protocol = str(enriched.get("protocol", "")).upper()
        dst_port = self._safe_int(enriched.get("dst_port"), 0)

        enriched["src_zone"] = enriched.get("src_zone") or self._zone_from_ip(enriched.get("src_ip"))
        enriched["dst_zone"] = enriched.get("dst_zone") or self._zone_from_ip(enriched.get("dst_ip"))

        enriched["src_port"] = self._safe_int(enriched.get("src_port"), 0)
        enriched["dst_port"] = dst_port
        enriched["packet_count"] = self._safe_float(enriched.get("packet_count"), 0.0)
        enriched["byte_count"] = self._safe_float(enriched.get("byte_count"), 0.0)
        enriched["duration_sec"] = self._safe_float(enriched.get("duration_sec"), 0.0)
        enriched["packet_rate"] = self._safe_float(enriched.get("packet_rate"), 0.0)
        enriched["byte_rate"] = self._safe_float(enriched.get("byte_rate"), 0.0)

        enriched["flow_count_per_src"] = flow_count_per_src
        enriched["unique_dst_ip_count"] = unique_dst_ip_count
        enriched["unique_dst_port_count"] = unique_dst_port_count

        enriched["icmp_count"] = 1 if protocol == "ICMP" else 0
        enriched["syn_count"] = 1 if protocol == "TCP" and "SYN" in str(enriched.get("tcp_flags", "")).upper() else 0
        enriched["udp_count"] = 1 if protocol == "UDP" else 0

        enriched["packet_in_rate"] = self._safe_float(
            enriched.get("packet_in_rate", enriched.get("packet_rate", 0.0)),
            0.0,
        )

        enriched["intent_violation_flag"] = intent_violation_flag
        enriched["rule_alert_flag"] = rule_alert_flag
        enriched["mitigation_action"] = enriched.get("mitigation_action") or "none"

        return enriched

    def analyze_flow(
        self,
        flow: Dict[str, Any],
        flow_count_per_src: int = 1,
        unique_dst_ip_count: int = 1,
        unique_dst_port_count: int = 1,
    ) -> Dict[str, Any]:
        """
        Analyze one flow and apply final priority logic:
            Intent violation > Rule attack > ML attack > Normal
        """

        intent_result = self._check_intent_violation(flow)
        intent_violation = "YES" if intent_result else "NO"

        rule_result = self._check_rule_prediction(flow)

        rule_prediction = rule_result["rule_prediction"]

        ml_flow = self._enrich_flow_for_ml(
            flow=flow,
            flow_count_per_src=flow_count_per_src,
            unique_dst_ip_count=unique_dst_ip_count,
            unique_dst_port_count=unique_dst_port_count,
            intent_violation_flag=1 if intent_result else 0,
            rule_alert_flag=1 if rule_prediction == "ATTACK" else 0,
        )
        ml_result = self._check_ml_prediction(ml_flow)
        ml_prediction = ml_result["ml_prediction"]

        if intent_result:
            final_prediction = "INTENT_VIOLATION"
            confidence = 1.0
            recommended_action = "BLOCK_FLOW_AND_REMEDIATE_POLICY"
        elif rule_prediction == "ATTACK":
            final_prediction = "RULE_ATTACK"
            confidence = rule_result["confidence"]
            recommended_action = rule_result["recommended_action"]
        elif ml_prediction == "ATTACK":
            final_prediction = "ML_ATTACK"
            confidence = ml_result["confidence"]
            recommended_action = "BLOCK_OR_RATE_LIMIT_FLOW"
        else:
            final_prediction = "NORMAL"
            confidence = max(rule_result["confidence"], ml_result["confidence"])
            recommended_action = "NO_ACTION"

        row = {
            "timestamp": self._now(),
            "src_ip": self._flow_value(flow, "src_ip"),
            "dst_ip": self._flow_value(flow, "dst_ip"),
            "protocol": self._flow_value(flow, "protocol"),
            "dst_port": self._flow_value(flow, "dst_port"),
            "intent_violation": intent_violation,
            "rule_prediction": rule_prediction,
            "ml_prediction": ml_prediction,
            "final_prediction": final_prediction,
            "confidence": round(float(confidence), 6),
            "recommended_action": recommended_action,
        }

        self.log_result(row)
        return row

    def analyze_flows(self, flows: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
        flow_list = list(flows)
        results = []

        src_flow_counts: Dict[str, int] = {}
        src_dst_ips: Dict[str, set] = {}
        src_dst_ports: Dict[str, set] = {}

        for flow in flow_list:
            src_ip = str(flow.get("src_ip", "unknown"))
            dst_ip = str(flow.get("dst_ip", "unknown"))
            dst_port = str(flow.get("dst_port", "unknown"))

            src_flow_counts[src_ip] = src_flow_counts.get(src_ip, 0) + 1
            src_dst_ips.setdefault(src_ip, set()).add(dst_ip)
            src_dst_ports.setdefault(src_ip, set()).add(dst_port)

        for flow in flow_list:
            src_ip = str(flow.get("src_ip", "unknown"))
            results.append(
                self.analyze_flow(
                    flow,
                    flow_count_per_src=src_flow_counts.get(src_ip, 1),
                    unique_dst_ip_count=len(src_dst_ips.get(src_ip, set())) or 1,
                    unique_dst_port_count=len(src_dst_ports.get(src_ip, set())) or 1,
                )
            )

        return results

    def log_result(self, row: Dict[str, Any]) -> None:
        with open(self.hybrid_log_path, "a", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(file, fieldnames=HYBRID_FIELDS)
            writer.writerow({field: row.get(field, "") for field in HYBRID_FIELDS})


def build_demo_flows() -> List[Dict[str, Any]]:
    """Small built-in demo for quick Phase 16 verification."""

    return [
        {
            "flow_id": "HYBRID_DEMO_NORMAL_001",
            "src_ip": "10.0.1.10",
            "dst_ip": "10.0.2.10",
            "protocol": "TCP",
            "dst_port": 80,
            "actual_action": "ALLOW",
            "packet_count": 5,
            "byte_count": 500,
            "duration_sec": 1.0,
        },
        {
            "flow_id": "HYBRID_DEMO_INTENT_001",
            "src_ip": "10.0.3.10",
            "dst_ip": "10.0.2.10",
            "protocol": "TCP",
            "dst_port": 22,
            "actual_action": "ALLOW",
            "packet_count": 10,
            "byte_count": 1000,
            "duration_sec": 1.0,
        },
        {
            "flow_id": "HYBRID_DEMO_RULE_001",
            "src_ip": "8.8.8.8",
            "dst_ip": "10.0.0.100",
            "protocol": "TCP",
            "dst_port": 6633,
            "actual_action": "ALLOW",
            "packet_count": 20,
            "byte_count": 2000,
            "duration_sec": 1.0,
        },
    ]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Phase 16 hybrid threat detection engine")

    parser.add_argument(
        "--input",
        default="",
        help="Input CSV file. If omitted, a small built-in demo is used.",
    )
    parser.add_argument(
        "--output",
        default=DEFAULT_HYBRID_LOG_PATH,
        help="Hybrid alert output CSV path.",
    )
    parser.add_argument(
        "--policy-file",
        default=DEFAULT_POLICY_FILE,
        help="Generated security policy JSON file.",
    )
    parser.add_argument(
        "--model",
        default=DEFAULT_MODEL_PATH,
        help="Trained ML model path.",
    )
    parser.add_argument(
        "--dataset",
        default=DEFAULT_DATASET_PATH,
        help="Processed training dataset path used to infer feature columns.",
    )
    parser.add_argument("--disable-intent", action="store_true")
    parser.add_argument("--disable-rules", action="store_true")
    parser.add_argument("--disable-ml", action="store_true")

    return parser.parse_args()


def main() -> None:
    args = parse_args()

    detector = HybridThreatDetector(
        policy_file=args.policy_file,
        model_path=args.model,
        dataset_path=args.dataset,
        hybrid_log_path=args.output,
        enable_intent=not args.disable_intent,
        enable_rules=not args.disable_rules,
        enable_ml=not args.disable_ml,
    )

    if args.input:
        flows = load_flows_from_csv(args.input)
    else:
        flows = build_demo_flows()

    results = detector.analyze_flows(flows)

    final_counts: Dict[str, int] = {}
    for row in results:
        final_prediction = row["final_prediction"]
        final_counts[final_prediction] = final_counts.get(final_prediction, 0) + 1

    print("Phase 16 Hybrid Threat Detection completed")
    print(f"Processed flows: {len(results)}")
    print(f"Output log: {args.output}")
    print("Final prediction counts:")

    for label, count in sorted(final_counts.items()):
        print(f"  {label}: {count}")


if __name__ == "__main__":
    main()
