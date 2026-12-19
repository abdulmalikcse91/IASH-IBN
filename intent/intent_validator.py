#!/usr/bin/env python3
"""
Phase 8: Intent-Policy Validation Engine

Purpose:
    Detect IBN-specific policy violations, not only traffic attacks.

This module validates observed or installed flows against generated security
policies from Phase 7.

It detects:
    1. Restricted traffic allowed incorrectly
    2. Allowed traffic blocked incorrectly
    3. Unauthorized flow installed in OVS
    4. Current flow table mismatch with generated policy
    5. Stale malicious/restricted rule remaining after mitigation

Output:
    results/logs/intent_violation_log.csv
"""

import csv
import ipaddress
import json
import os
from datetime import datetime
from typing import Any, Dict, List, Optional


DEFAULT_POLICY_FILE = "results/logs/generated_security_policies.json"
DEFAULT_LOG_FILE = "results/logs/intent_violation_log.csv"


VIOLATION_FIELDS = [
    "timestamp",
    "intent_id",
    "flow_id",
    "src_ip",
    "dst_ip",
    "protocol",
    "dst_port",
    "violation_type",
    "expected_action",
    "actual_action",
    "status",
]


class IntentPolicyValidator:
    """Validate traffic and installed flows against generated IBN policies."""

    def __init__(
        self,
        policy_file: str = DEFAULT_POLICY_FILE,
        log_file: str = DEFAULT_LOG_FILE,
    ) -> None:
        self.policy_file = policy_file
        self.log_file = log_file
        self.policy_bundle = self._load_policy_bundle(policy_file)
        self.intent_id = self.policy_bundle.get("intent_id", "UNKNOWN_INTENT")
        self.policies = self.policy_bundle.get("policies", [])
        self._ensure_log_file()

    def _load_policy_bundle(self, policy_file: str) -> Dict[str, Any]:
        if not os.path.exists(policy_file):
            raise FileNotFoundError(f"Policy file not found: {policy_file}")

        with open(policy_file, "r", encoding="utf-8") as file:
            return json.load(file)

    def _ensure_log_file(self) -> None:
        os.makedirs(os.path.dirname(self.log_file), exist_ok=True)

        if not os.path.exists(self.log_file):
            with open(self.log_file, "w", newline="", encoding="utf-8") as file:
                writer = csv.DictWriter(file, fieldnames=VIOLATION_FIELDS)
                writer.writeheader()

    def _timestamp(self) -> str:
        return datetime.now().isoformat(timespec="seconds")

    def _normalize_protocol(self, protocol: Any) -> str:
        if protocol is None:
            return "ANY"
        return str(protocol).upper()

    def _normalize_port(self, dst_port: Any) -> str:
        if dst_port is None:
            return "ANY"
        return str(dst_port).upper()

    def _ip_in_subnet(self, ip_value: str, subnet_value: str) -> bool:
        try:
            return ipaddress.ip_address(ip_value) in ipaddress.ip_network(
                subnet_value,
                strict=False,
            )
        except ValueError:
            return False

    def _protocol_matches(self, flow_protocol: Any, policy_protocol: Any) -> bool:
        policy_proto = self._normalize_protocol(policy_protocol)
        flow_proto = self._normalize_protocol(flow_protocol)
        return policy_proto == "ANY" or policy_proto == flow_proto

    def _port_matches(self, flow_port: Any, policy_port: Any) -> bool:
        policy_port_norm = self._normalize_port(policy_port)
        flow_port_norm = self._normalize_port(flow_port)
        return policy_port_norm == "ANY" or policy_port_norm == flow_port_norm

    def _flow_matches_policy(self, flow: Dict[str, Any], policy: Dict[str, Any]) -> bool:
        src_ip = flow.get("src_ip", "")
        dst_ip = flow.get("dst_ip", "")

        return (
            self._ip_in_subnet(src_ip, policy.get("src_subnet", "0.0.0.0/0"))
            and self._ip_in_subnet(dst_ip, policy.get("dst_subnet", "0.0.0.0/0"))
            and self._protocol_matches(flow.get("protocol"), policy.get("protocol"))
            and self._port_matches(flow.get("dst_port"), policy.get("dst_port"))
        )

    def find_matching_policies(self, flow: Dict[str, Any]) -> List[Dict[str, Any]]:
        return [
            policy
            for policy in self.policies
            if self._flow_matches_policy(flow, policy)
        ]

    def expected_action_for_flow(self, flow: Dict[str, Any]) -> str:
        matches = self.find_matching_policies(flow)

        if not matches:
            return "UNSPECIFIED"

        restrict_matches = [
            policy for policy in matches if policy.get("rule_type") == "restrict"
        ]
        if restrict_matches:
            return "DROP"

        allow_matches = [policy for policy in matches if policy.get("rule_type") == "allow"]
        if allow_matches:
            return "ALLOW"

        return str(matches[0].get("action", "UNSPECIFIED")).upper()

    def log_violation(
        self,
        flow: Dict[str, Any],
        violation_type: str,
        expected_action: str,
        actual_action: str,
        status: str = "VIOLATION",
    ) -> None:
        row = {
            "timestamp": self._timestamp(),
            "intent_id": self.intent_id,
            "flow_id": flow.get("flow_id", "UNKNOWN_FLOW"),
            "src_ip": flow.get("src_ip", ""),
            "dst_ip": flow.get("dst_ip", ""),
            "protocol": self._normalize_protocol(flow.get("protocol")),
            "dst_port": self._normalize_port(flow.get("dst_port")),
            "violation_type": violation_type,
            "expected_action": expected_action,
            "actual_action": actual_action,
            "status": status,
        }

        with open(self.log_file, "a", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(file, fieldnames=VIOLATION_FIELDS)
            writer.writerow(row)

    def validate_observed_flow(self, flow: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        Validate a traffic/packet decision against generated policy.

        Required flow keys:
            flow_id, src_ip, dst_ip, protocol, dst_port, actual_action
        """
        expected_action = self.expected_action_for_flow(flow)
        actual_action = str(flow.get("actual_action", "UNKNOWN")).upper()

        violation_type = None

        if expected_action == "DROP" and actual_action in {"ALLOW", "FORWARD", "OUTPUT"}:
            violation_type = "RESTRICTED_TRAFFIC_ALLOWED"

        elif expected_action == "ALLOW" and actual_action in {"DROP", "BLOCK", "DENY"}:
            violation_type = "ALLOWED_SERVICE_BLOCKED"

        elif expected_action == "UNSPECIFIED" and actual_action in {"ALLOW", "FORWARD", "OUTPUT"}:
            violation_type = "UNAUTHORIZED_FLOW_ALLOWED"

        if violation_type:
            self.log_violation(
                flow=flow,
                violation_type=violation_type,
                expected_action=expected_action,
                actual_action=actual_action,
            )

            return {
                "flow_id": flow.get("flow_id", "UNKNOWN_FLOW"),
                "violation_type": violation_type,
                "expected_action": expected_action,
                "actual_action": actual_action,
                "status": "VIOLATION",
            }

        return None

    def validate_installed_ovs_flow(self, flow: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        Validate one installed OVS rule against generated intent policy.

        Required flow keys:
            flow_id, src_ip, dst_ip, protocol, dst_port, actual_action

        IBN meaning:
            If generated policy says DROP but OVS forwards/allows it,
            the installed rule conflicts with the intent-derived policy.
        """
        expected_action = self.expected_action_for_flow(flow)
        actual_action = str(flow.get("actual_action", "UNKNOWN")).upper()

        if expected_action == "DROP" and actual_action in {"ALLOW", "FORWARD", "OUTPUT"}:
            violation_type = "INTENT_FLOW_MISMATCH"

        elif expected_action == "UNSPECIFIED" and actual_action in {"ALLOW", "FORWARD", "OUTPUT"}:
            violation_type = "UNAUTHORIZED_OVS_FLOW_INSTALLED"

        elif expected_action == "ALLOW" and actual_action in {"DROP", "BLOCK", "DENY"}:
            violation_type = "ALLOWED_SERVICE_BLOCKED_BY_OVS"

        else:
            return None

        self.log_violation(
            flow=flow,
            violation_type=violation_type,
            expected_action=expected_action,
            actual_action=actual_action,
        )

        return {
            "flow_id": flow.get("flow_id", "UNKNOWN_FLOW"),
            "violation_type": violation_type,
            "expected_action": expected_action,
            "actual_action": actual_action,
            "status": "VIOLATION",
        }

    def validate_flow_table(self, installed_flows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Validate a complete current flow table against generated policy."""
        violations = []

        for flow in installed_flows:
            result = self.validate_installed_ovs_flow(flow)
            if result:
                violations.append(result)

        return violations

    def check_stale_malicious_rule(
        self,
        flow: Dict[str, Any],
        mitigation_active: bool = True,
    ) -> Optional[Dict[str, Any]]:
        """
        Detect whether a restricted/malicious flow remains after mitigation.

        This supports the assurance case:
            Stale malicious rule remains -> Assurance failure
        """
        expected_action = self.expected_action_for_flow(flow)
        actual_action = str(flow.get("actual_action", "UNKNOWN")).upper()

        if mitigation_active and expected_action == "DROP" and actual_action in {
            "ALLOW",
            "FORWARD",
            "OUTPUT",
        }:
            self.log_violation(
                flow=flow,
                violation_type="STALE_MALICIOUS_RULE_REMAINS",
                expected_action="DROP",
                actual_action=actual_action,
                status="ASSURANCE_FAILURE",
            )

            return {
                "flow_id": flow.get("flow_id", "UNKNOWN_FLOW"),
                "violation_type": "STALE_MALICIOUS_RULE_REMAINS",
                "expected_action": "DROP",
                "actual_action": actual_action,
                "status": "ASSURANCE_FAILURE",
            }

        return None


def demo_phase8_validation() -> None:
    """Run representative IBN-specific validation scenarios."""
    validator = IntentPolicyValidator()

    test_flows = [
        {
            "flow_id": "FLOW_GUEST_SSH_001",
            "src_ip": "10.0.3.10",
            "dst_ip": "10.0.2.10",
            "protocol": "TCP",
            "dst_port": 22,
            "actual_action": "ALLOW",
        },
        {
            "flow_id": "FLOW_ATTACKER_SERVER_001",
            "src_ip": "10.0.3.66",
            "dst_ip": "10.0.2.10",
            "protocol": "TCP",
            "dst_port": 80,
            "actual_action": "FORWARD",
        },
        {
            "flow_id": "FLOW_USER_WEB_BLOCKED_001",
            "src_ip": "10.0.1.10",
            "dst_ip": "10.0.2.10",
            "protocol": "TCP",
            "dst_port": 80,
            "actual_action": "DROP",
        },
        {
            "flow_id": "FLOW_USER_HTTPS_OK_001",
            "src_ip": "10.0.1.10",
            "dst_ip": "10.0.2.10",
            "protocol": "TCP",
            "dst_port": 443,
            "actual_action": "ALLOW",
        },
        {
            "flow_id": "FLOW_UNKNOWN_TO_SERVER_001",
            "src_ip": "10.0.9.10",
            "dst_ip": "10.0.2.10",
            "protocol": "TCP",
            "dst_port": 445,
            "actual_action": "ALLOW",
        },
    ]

    print("Phase 8 Intent-Policy Validation Engine")
    print("---------------------------------------")

    for flow in test_flows:
        result = validator.validate_observed_flow(flow)
        if result:
            print(f"[VIOLATION] {result}")
        else:
            print(f"[OK] {flow['flow_id']}")

    stale_flow = {
        "flow_id": "FLOW_STALE_ATTACKER_RULE_001",
        "src_ip": "10.0.3.66",
        "dst_ip": "10.0.2.10",
        "protocol": "TCP",
        "dst_port": 443,
        "actual_action": "FORWARD",
    }

    stale_result = validator.check_stale_malicious_rule(stale_flow)
    if stale_result:
        print(f"[ASSURANCE_FAILURE] {stale_result}")

    print(f"\nViolation log written to: {DEFAULT_LOG_FILE}")


if __name__ == "__main__":
    demo_phase8_validation()
