#!/usr/bin/env python3
"""
Phase 10: Rule-Based Detector for IBN-SDN Security Model.

This module implements the first working attack detector before ML.

Supported detections:
- ICMP flood
- SYN flood
- UDP flood
- Port scan
- Unauthorized access
- Intent violation against a YAML intent policy

Alert output:
- results/logs/rule_alerts.csv
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import os
import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass, asdict
from datetime import datetime
from typing import Any, Deque, Dict, Iterable, List, Optional, Set, Tuple

try:
    import yaml
except ImportError:  # YAML intent validation becomes optional if PyYAML is missing.
    yaml = None


DEFAULT_ALERT_LOG = "results/logs/rule_alerts.csv"


@dataclass
class FlowRecord:
    timestamp: float
    src_ip: str
    dst_ip: str
    protocol: str
    dst_port: Optional[int] = None
    tcp_flags: str = ""
    action: str = "ALLOW"


@dataclass
class Alert:
    timestamp: str
    alert_id: str
    threat_type: str
    src_ip: str
    dst_ip: str
    dst_port: str
    confidence: float
    triggered_rule: str
    recommended_action: str


class RuleBasedDetector:
    """
    Lightweight rule-based detector for SDN flow records.

    The detector operates on simple flow dictionaries or FlowRecord objects.
    It uses sliding time windows for rate-based attacks and policy checks
    for unauthorized access and intent violations.
    """

    def __init__(
        self,
        icmp_rate_threshold: int = 20,
        syn_rate_threshold: int = 20,
        udp_rate_threshold: int = 30,
        port_scan_threshold: int = 10,
        window_seconds: int = 10,
        restricted_rules: Optional[List[Dict[str, Any]]] = None,
        intent_policy_path: Optional[str] = None,
        alert_log_path: str = DEFAULT_ALERT_LOG,
    ) -> None:
        self.icmp_rate_threshold = icmp_rate_threshold
        self.syn_rate_threshold = syn_rate_threshold
        self.udp_rate_threshold = udp_rate_threshold
        self.port_scan_threshold = port_scan_threshold
        self.window_seconds = window_seconds
        self.alert_log_path = alert_log_path

        self.icmp_events: Dict[str, Deque[float]] = defaultdict(deque)
        self.syn_events: Dict[str, Deque[float]] = defaultdict(deque)
        self.udp_events: Dict[str, Deque[float]] = defaultdict(deque)
        self.port_scan_events: Dict[str, Deque[Tuple[float, int]]] = defaultdict(deque)

        self.restricted_rules = restricted_rules or self._default_restricted_rules()
        self.intent_policy = self._load_intent_policy(intent_policy_path)

        self._ensure_alert_log()

    @staticmethod
    def _default_restricted_rules() -> List[Dict[str, Any]]:
        return [
            {
                "name": "block_external_to_controller",
                "src_cidr": "0.0.0.0/0",
                "dst_ip": "10.0.0.100",
                "protocol": "TCP",
                "dst_port": 6633,
                "recommended_action": "BLOCK_FLOW",
            },
            {
                "name": "block_external_to_management_ssh",
                "src_cidr": "0.0.0.0/0",
                "dst_cidr": "10.0.0.0/24",
                "protocol": "TCP",
                "dst_port": 22,
                "recommended_action": "BLOCK_SOURCE",
            },
        ]

    def _load_intent_policy(self, intent_policy_path: Optional[str]) -> Dict[str, Any]:
        if not intent_policy_path:
            return {}

        if yaml is None:
            print("[WARN] PyYAML is not installed. YAML intent checks are disabled.")
            return {}

        if not os.path.exists(intent_policy_path):
            print(f"[WARN] Intent policy file not found: {intent_policy_path}")
            return {}

        with open(intent_policy_path, "r", encoding="utf-8") as file_obj:
            data = yaml.safe_load(file_obj) or {}

        return data

    def _ensure_alert_log(self) -> None:
        os.makedirs(os.path.dirname(self.alert_log_path), exist_ok=True)

        if not os.path.exists(self.alert_log_path):
            with open(self.alert_log_path, "w", newline="", encoding="utf-8") as file_obj:
                writer = csv.DictWriter(
                    file_obj,
                    fieldnames=[
                        "timestamp",
                        "alert_id",
                        "threat_type",
                        "src_ip",
                        "dst_ip",
                        "dst_port",
                        "confidence",
                        "triggered_rule",
                        "recommended_action",
                    ],
                )
                writer.writeheader()

    @staticmethod
    def _normalize_flow(flow: Dict[str, Any] | FlowRecord) -> FlowRecord:
        if isinstance(flow, FlowRecord):
            return flow

        timestamp = flow.get("timestamp", time.time())
        if isinstance(timestamp, str):
            try:
                timestamp = datetime.fromisoformat(timestamp).timestamp()
            except ValueError:
                timestamp = time.time()

        dst_port = flow.get("dst_port")
        if dst_port in ("", None):
            dst_port = None
        else:
            dst_port = int(dst_port)

        return FlowRecord(
            timestamp=float(timestamp),
            src_ip=str(flow.get("src_ip", "")),
            dst_ip=str(flow.get("dst_ip", "")),
            protocol=str(flow.get("protocol", "")).upper(),
            dst_port=dst_port,
            tcp_flags=str(flow.get("tcp_flags", "")).upper(),
            action=str(flow.get("action", "ALLOW")).upper(),
        )

    def analyze_flow(self, flow: Dict[str, Any] | FlowRecord) -> List[Alert]:
        record = self._normalize_flow(flow)
        alerts: List[Alert] = []

        alerts.extend(self._detect_icmp_flood(record))
        alerts.extend(self._detect_syn_flood(record))
        alerts.extend(self._detect_udp_flood(record))
        alerts.extend(self._detect_port_scan(record))
        alerts.extend(self._detect_unauthorized_access(record))
        alerts.extend(self._detect_intent_violation(record))

        for alert in alerts:
            self._write_alert(alert)

        return alerts

    def analyze_flows(self, flows: Iterable[Dict[str, Any] | FlowRecord]) -> List[Alert]:
        all_alerts: List[Alert] = []

        for flow in flows:
            all_alerts.extend(self.analyze_flow(flow))

        return all_alerts

    def _prune_deque(self, events: Deque[Any], current_time: float) -> None:
        while events and current_time - events[0] > self.window_seconds:
            events.popleft()

    def _prune_port_deque(self, events: Deque[Tuple[float, int]], current_time: float) -> None:
        while events and current_time - events[0][0] > self.window_seconds:
            events.popleft()

    def _detect_icmp_flood(self, record: FlowRecord) -> List[Alert]:
        if record.protocol != "ICMP":
            return []

        events = self.icmp_events[record.src_ip]
        events.append(record.timestamp)
        self._prune_deque(events, record.timestamp)

        if len(events) > self.icmp_rate_threshold:
            return [
                self._make_alert(
                    record=record,
                    threat_type="ICMP flood",
                    confidence=self._rate_confidence(len(events), self.icmp_rate_threshold),
                    triggered_rule=f"ICMP packet rate > {self.icmp_rate_threshold} packets/{self.window_seconds}s",
                    recommended_action="RATE_LIMIT_OR_BLOCK_SOURCE",
                )
            ]

        return []

    def _detect_syn_flood(self, record: FlowRecord) -> List[Alert]:
        is_syn = record.protocol == "TCP" and "SYN" in record.tcp_flags and "ACK" not in record.tcp_flags
        if not is_syn:
            return []

        events = self.syn_events[record.src_ip]
        events.append(record.timestamp)
        self._prune_deque(events, record.timestamp)

        if len(events) > self.syn_rate_threshold:
            return [
                self._make_alert(
                    record=record,
                    threat_type="SYN flood",
                    confidence=self._rate_confidence(len(events), self.syn_rate_threshold),
                    triggered_rule=f"SYN packet rate > {self.syn_rate_threshold} packets/{self.window_seconds}s",
                    recommended_action="BLOCK_SOURCE_OR_ENABLE_SYN_PROTECTION",
                )
            ]

        return []

    def _detect_udp_flood(self, record: FlowRecord) -> List[Alert]:
        if record.protocol != "UDP":
            return []

        events = self.udp_events[record.src_ip]
        events.append(record.timestamp)
        self._prune_deque(events, record.timestamp)

        if len(events) > self.udp_rate_threshold:
            return [
                self._make_alert(
                    record=record,
                    threat_type="UDP flood",
                    confidence=self._rate_confidence(len(events), self.udp_rate_threshold),
                    triggered_rule=f"UDP packet rate > {self.udp_rate_threshold} packets/{self.window_seconds}s",
                    recommended_action="RATE_LIMIT_OR_BLOCK_SOURCE",
                )
            ]

        return []

    def _detect_port_scan(self, record: FlowRecord) -> List[Alert]:
        if record.dst_port is None or record.protocol not in {"TCP", "UDP"}:
            return []

        key = f"{record.src_ip}->{record.dst_ip}"
        events = self.port_scan_events[key]
        events.append((record.timestamp, record.dst_port))
        self._prune_port_deque(events, record.timestamp)

        unique_ports: Set[int] = {port for _, port in events}

        if len(unique_ports) > self.port_scan_threshold:
            return [
                self._make_alert(
                    record=record,
                    threat_type="Port scan",
                    confidence=self._rate_confidence(len(unique_ports), self.port_scan_threshold),
                    triggered_rule=f"Unique destination ports > {self.port_scan_threshold} ports/{self.window_seconds}s",
                    recommended_action="BLOCK_SOURCE_AND_LOG_SCAN",
                )
            ]

        return []

    def _detect_unauthorized_access(self, record: FlowRecord) -> List[Alert]:
        for rule in self.restricted_rules:
            if self._flow_matches_rule(record, rule):
                return [
                    self._make_alert(
                        record=record,
                        threat_type="Unauthorized access",
                        confidence=0.95,
                        triggered_rule=f"Restricted traffic matched: {rule.get('name', 'restricted_rule')}",
                        recommended_action=str(rule.get("recommended_action", "BLOCK_FLOW")),
                    )
                ]

        return []

    def _detect_intent_violation(self, record: FlowRecord) -> List[Alert]:
        if not self.intent_policy:
            return []

        deny_rules = self.intent_policy.get("deny", [])
        allow_rules = self.intent_policy.get("allow", [])

        for rule in deny_rules:
            if self._flow_matches_rule(record, rule):
                return [
                    self._make_alert(
                        record=record,
                        threat_type="Intent violation",
                        confidence=0.98,
                        triggered_rule=f"Flow violates YAML intent deny rule: {rule.get('name', 'deny_rule')}",
                        recommended_action=str(rule.get("recommended_action", "BLOCK_FLOW")),
                    )
                ]

        if allow_rules:
            allowed = any(self._flow_matches_rule(record, rule) for rule in allow_rules)
            if not allowed:
                return [
                    self._make_alert(
                        record=record,
                        threat_type="Intent violation",
                        confidence=0.85,
                        triggered_rule="Flow violates YAML intent allow-list policy",
                        recommended_action="BLOCK_OR_REVIEW_FLOW",
                    )
                ]

        return []

    def _flow_matches_rule(self, record: FlowRecord, rule: Dict[str, Any]) -> bool:
        protocol = rule.get("protocol")
        if protocol and record.protocol != str(protocol).upper():
            return False

        dst_port = rule.get("dst_port")
        if dst_port not in (None, "", "*") and record.dst_port != int(dst_port):
            return False

        src_ip = rule.get("src_ip")
        if src_ip and src_ip != "*" and record.src_ip != src_ip:
            return False

        dst_ip = rule.get("dst_ip")
        if dst_ip and dst_ip != "*" and record.dst_ip != dst_ip:
            return False

        src_cidr = rule.get("src_cidr")
        if src_cidr and not self._ip_in_cidr(record.src_ip, src_cidr):
            return False

        dst_cidr = rule.get("dst_cidr")
        if dst_cidr and not self._ip_in_cidr(record.dst_ip, dst_cidr):
            return False

        return True

    @staticmethod
    def _ip_in_cidr(ip_address: str, cidr: str) -> bool:
        try:
            return ipaddress.ip_address(ip_address) in ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            return False

    @staticmethod
    def _rate_confidence(observed: int, threshold: int) -> float:
        if threshold <= 0:
            return 1.0

        ratio = observed / threshold
        confidence = min(1.0, 0.55 + (ratio - 1.0) * 0.35)
        return round(max(0.55, confidence), 2)

    def _make_alert(
        self,
        record: FlowRecord,
        threat_type: str,
        confidence: float,
        triggered_rule: str,
        recommended_action: str,
    ) -> Alert:
        return Alert(
            timestamp=datetime.fromtimestamp(record.timestamp).isoformat(timespec="seconds"),
            alert_id=f"ALERT-{uuid.uuid4().hex[:8].upper()}",
            threat_type=threat_type,
            src_ip=record.src_ip,
            dst_ip=record.dst_ip,
            dst_port="" if record.dst_port is None else str(record.dst_port),
            confidence=confidence,
            triggered_rule=triggered_rule,
            recommended_action=recommended_action,
        )

    def _write_alert(self, alert: Alert) -> None:
        with open(self.alert_log_path, "a", newline="", encoding="utf-8") as file_obj:
            writer = csv.DictWriter(file_obj, fieldnames=list(asdict(alert).keys()))
            writer.writerow(asdict(alert))


def load_flows_from_csv(csv_path: str) -> List[Dict[str, Any]]:
    with open(csv_path, "r", newline="", encoding="utf-8") as file_obj:
        return list(csv.DictReader(file_obj))


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Phase 10 rule-based detector.")
    parser.add_argument("--input", help="Input CSV file containing flow records.")
    parser.add_argument("--intent", help="Optional YAML intent policy file.")
    parser.add_argument("--alert-log", default=DEFAULT_ALERT_LOG, help="Output alert CSV path.")
    parser.add_argument("--icmp-threshold", type=int, default=20)
    parser.add_argument("--syn-threshold", type=int, default=20)
    parser.add_argument("--udp-threshold", type=int, default=30)
    parser.add_argument("--port-threshold", type=int, default=10)
    parser.add_argument("--window", type=int, default=10)

    args = parser.parse_args()

    detector = RuleBasedDetector(
        icmp_rate_threshold=args.icmp_threshold,
        syn_rate_threshold=args.syn_threshold,
        udp_rate_threshold=args.udp_threshold,
        port_scan_threshold=args.port_threshold,
        window_seconds=args.window,
        intent_policy_path=args.intent,
        alert_log_path=args.alert_log,
    )

    if not args.input:
        print("No input CSV supplied. Detector initialized successfully.")
        print(f"Alert log path: {args.alert_log}")
        return

    flows = load_flows_from_csv(args.input)
    alerts = detector.analyze_flows(flows)

    print(f"Processed flows: {len(flows)}")
    print(f"Generated alerts: {len(alerts)}")
    print(f"Alert log saved to: {args.alert_log}")


if __name__ == "__main__":
    main()
