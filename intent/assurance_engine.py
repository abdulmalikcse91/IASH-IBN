#!/usr/bin/env python3
"""
Phase 17: Assurance Engine for IBN-SDN Security System

Goal:
    Verify that the system restored the intended secure state after threat detection
    and mitigation.

This module evaluates whether:
    - the attacker was blocked,
    - malicious flows were removed,
    - allowed user traffic is still active,
    - permitted users can still reach the server,
    - the current flow table matches the security intent,
    - the response completed within the allowed response time.

Main output:
    results/logs/assurance_log.csv

Key metric:
    Intent restoration success rate
"""

from __future__ import annotations

import csv
import os
from dataclasses import dataclass, asdict
from datetime import datetime
from typing import Any, Dict, List, Optional


DEFAULT_ASSURANCE_LOG = "results/logs/assurance_log.csv"


@dataclass
class AssuranceResult:
    """
    Structured assurance result for one security intent and one mitigation action.
    """

    timestamp: str
    intent_id: str
    threat_type: str
    action_taken: str
    attacker_blocked: bool
    malicious_flow_removed: bool
    normal_service_preserved: bool
    intent_restored: bool
    assurance_status: str
    recovery_time_sec: float


class AssuranceEngine:
    """
    Assurance Engine for validating post-mitigation secure state.

    The engine does not perform mitigation by itself.
    It only verifies whether the mitigation result restored the intended state.
    """

    def __init__(
        self,
        assurance_log_path: str = DEFAULT_ASSURANCE_LOG,
        max_response_time_sec: float = 2.0,
    ) -> None:
        self.assurance_log_path = assurance_log_path
        self.max_response_time_sec = max_response_time_sec
        self._ensure_log_file()

    def _ensure_log_file(self) -> None:
        """
        Create the assurance log directory and CSV header if needed.
        """

        log_dir = os.path.dirname(self.assurance_log_path)
        if log_dir:
            os.makedirs(log_dir, exist_ok=True)

        if not os.path.exists(self.assurance_log_path):
            with open(self.assurance_log_path, mode="w", newline="", encoding="utf-8") as file:
                writer = csv.DictWriter(
                    file,
                    fieldnames=[
                        "timestamp",
                        "intent_id",
                        "threat_type",
                        "action_taken",
                        "attacker_blocked",
                        "malicious_flow_removed",
                        "normal_service_preserved",
                        "intent_restored",
                        "assurance_status",
                        "recovery_time_sec",
                    ],
                )
                writer.writeheader()

    @staticmethod
    def _now() -> str:
        return datetime.utcnow().isoformat(timespec="seconds") + "Z"

    @staticmethod
    def _safe_lower(value: Any) -> str:
        return str(value).strip().lower()

    def was_attacker_blocked(
        self,
        attacker_ip: str,
        blocked_sources: Optional[List[str]] = None,
        mitigation_records: Optional[List[Dict[str, Any]]] = None,
    ) -> bool:
        """
        Check whether the attacker appears in blocked sources or mitigation records.
        """

        blocked_sources = blocked_sources or []
        mitigation_records = mitigation_records or []

        if attacker_ip in blocked_sources:
            return True

        for record in mitigation_records:
            source = str(record.get("source_ip", record.get("attacker_ip", "")))
            action = self._safe_lower(record.get("action_taken", record.get("action", "")))
            status = self._safe_lower(record.get("status", ""))

            if source == attacker_ip and (
                "block" in action
                or "isolate" in action
                or "blocked" in status
                or "isolated" in status
            ):
                return True

        return False

    def was_malicious_flow_removed(
        self,
        attacker_ip: str,
        victim_ip: Optional[str] = None,
        current_flows: Optional[List[Dict[str, Any]]] = None,
    ) -> bool:
        """
        Check whether malicious attacker-related flows are absent from the current flow table.
        """

        current_flows = current_flows or []

        for flow in current_flows:
            src = str(flow.get("src_ip", flow.get("source_ip", "")))
            dst = str(flow.get("dst_ip", flow.get("destination_ip", "")))

            if src == attacker_ip:
                if victim_ip is None or dst == victim_ip:
                    return False

        return True

    def is_allowed_user_traffic_active(
        self,
        allowed_users: Optional[List[str]] = None,
        current_flows: Optional[List[Dict[str, Any]]] = None,
    ) -> bool:
        """
        Check whether at least one allowed user still has an active flow.
        """

        allowed_users = allowed_users or []
        current_flows = current_flows or []

        if not allowed_users:
            return True

        for flow in current_flows:
            src = str(flow.get("src_ip", flow.get("source_ip", "")))
            status = self._safe_lower(flow.get("status", "active"))

            if src in allowed_users and status in {"active", "allowed", "forwarded"}:
                return True

        return False

    def is_server_reachable_by_permitted_users(
        self,
        server_ip: str,
        allowed_users: Optional[List[str]] = None,
        connectivity_records: Optional[List[Dict[str, Any]]] = None,
    ) -> bool:
        """
        Check whether permitted users can still reach the protected server.
        """

        allowed_users = allowed_users or []
        connectivity_records = connectivity_records or []

        if not allowed_users:
            return True

        reachable_users = set()

        for record in connectivity_records:
            src = str(record.get("src_ip", record.get("source_ip", "")))
            dst = str(record.get("dst_ip", record.get("destination_ip", "")))
            reachable = bool(record.get("reachable", record.get("success", False)))

            if src in allowed_users and dst == server_ip and reachable:
                reachable_users.add(src)

        return len(reachable_users) > 0

    def does_flow_table_match_intent(
        self,
        intent: Dict[str, Any],
        current_flows: Optional[List[Dict[str, Any]]] = None,
    ) -> bool:
        """
        Validate the current flow table against the security intent.

        Expected intent fields may include:
            - intent_id
            - allowed_sources
            - blocked_sources
            - protected_server
        """

        current_flows = current_flows or []

        allowed_sources = set(intent.get("allowed_sources", []))
        blocked_sources = set(intent.get("blocked_sources", []))
        protected_server = intent.get("protected_server")

        for flow in current_flows:
            src = str(flow.get("src_ip", flow.get("source_ip", "")))
            dst = str(flow.get("dst_ip", flow.get("destination_ip", "")))
            status = self._safe_lower(flow.get("status", "active"))

            if src in blocked_sources and status in {"active", "allowed", "forwarded"}:
                return False

            if protected_server and dst == protected_server:
                if allowed_sources and src not in allowed_sources and src not in blocked_sources:
                    return False

        return True

    def was_response_within_time(self, recovery_time_sec: float) -> bool:
        """
        Check whether mitigation and recovery completed within the allowed response time.
        """

        return recovery_time_sec <= self.max_response_time_sec

    def evaluate_assurance(
        self,
        intent: Dict[str, Any],
        threat_type: str,
        action_taken: str,
        attacker_ip: str,
        server_ip: str,
        current_flows: Optional[List[Dict[str, Any]]] = None,
        blocked_sources: Optional[List[str]] = None,
        mitigation_records: Optional[List[Dict[str, Any]]] = None,
        connectivity_records: Optional[List[Dict[str, Any]]] = None,
        recovery_time_sec: float = 0.0,
    ) -> AssuranceResult:
        """
        Run all assurance checks and return a structured assurance result.
        """

        allowed_users = intent.get("allowed_sources", [])

        attacker_blocked = self.was_attacker_blocked(
            attacker_ip=attacker_ip,
            blocked_sources=blocked_sources,
            mitigation_records=mitigation_records,
        )

        malicious_flow_removed = self.was_malicious_flow_removed(
            attacker_ip=attacker_ip,
            victim_ip=server_ip,
            current_flows=current_flows,
        )

        allowed_traffic_active = self.is_allowed_user_traffic_active(
            allowed_users=allowed_users,
            current_flows=current_flows,
        )

        server_reachable = self.is_server_reachable_by_permitted_users(
            server_ip=server_ip,
            allowed_users=allowed_users,
            connectivity_records=connectivity_records,
        )

        normal_service_preserved = allowed_traffic_active and server_reachable

        flow_table_matches_intent = self.does_flow_table_match_intent(
            intent=intent,
            current_flows=current_flows,
        )

        response_within_time = self.was_response_within_time(recovery_time_sec)

        intent_restored = (
            attacker_blocked
            and malicious_flow_removed
            and normal_service_preserved
            and flow_table_matches_intent
            and response_within_time
        )

        assurance_status = "RESTORED" if intent_restored else "NOT_RESTORED"

        result = AssuranceResult(
            timestamp=self._now(),
            intent_id=str(intent.get("intent_id", "UNKNOWN_INTENT")),
            threat_type=threat_type,
            action_taken=action_taken,
            attacker_blocked=attacker_blocked,
            malicious_flow_removed=malicious_flow_removed,
            normal_service_preserved=normal_service_preserved,
            intent_restored=intent_restored,
            assurance_status=assurance_status,
            recovery_time_sec=round(float(recovery_time_sec), 6),
        )

        self.write_assurance_log(result)
        return result

    def write_assurance_log(self, result: AssuranceResult) -> None:
        """
        Append one assurance result to the CSV log.
        """

        with open(self.assurance_log_path, mode="a", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(file, fieldnames=list(asdict(result).keys()))
            writer.writerow(asdict(result))

    def calculate_intent_restoration_success_rate(
        self,
        assurance_results: List[AssuranceResult],
    ) -> float:
        """
        Calculate the key Phase 17 metric:
            Intent restoration success rate.
        """

        if not assurance_results:
            return 0.0

        restored_count = sum(1 for result in assurance_results if result.intent_restored)
        return restored_count / len(assurance_results)


def demo() -> None:
    """
    Small standalone demo for Phase 17 validation.
    """

    engine = AssuranceEngine(max_response_time_sec=2.0)

    intent = {
        "intent_id": "INTENT_PROTECT_SERVER_001",
        "allowed_sources": ["10.0.0.1", "10.0.0.2"],
        "blocked_sources": ["10.0.0.9"],
        "protected_server": "10.0.0.100",
    }

    current_flows = [
        {
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.100",
            "status": "active",
        },
        {
            "src_ip": "10.0.0.2",
            "dst_ip": "10.0.0.100",
            "status": "active",
        },
    ]

    mitigation_records = [
        {
            "source_ip": "10.0.0.9",
            "action_taken": "BLOCK_SOURCE",
            "status": "blocked",
        }
    ]

    connectivity_records = [
        {
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.100",
            "reachable": True,
        },
        {
            "src_ip": "10.0.0.2",
            "dst_ip": "10.0.0.100",
            "reachable": True,
        },
    ]

    result = engine.evaluate_assurance(
        intent=intent,
        threat_type="DDoS",
        action_taken="BLOCK_SOURCE",
        attacker_ip="10.0.0.9",
        server_ip="10.0.0.100",
        current_flows=current_flows,
        blocked_sources=["10.0.0.9"],
        mitigation_records=mitigation_records,
        connectivity_records=connectivity_records,
        recovery_time_sec=0.734,
    )

    print("Phase 17 Assurance Demo Result")
    print("--------------------------------")
    print(f"Intent ID: {result.intent_id}")
    print(f"Threat Type: {result.threat_type}")
    print(f"Action Taken: {result.action_taken}")
    print(f"Attacker Blocked: {result.attacker_blocked}")
    print(f"Malicious Flow Removed: {result.malicious_flow_removed}")
    print(f"Normal Service Preserved: {result.normal_service_preserved}")
    print(f"Intent Restored: {result.intent_restored}")
    print(f"Assurance Status: {result.assurance_status}")
    print(f"Recovery Time Sec: {result.recovery_time_sec}")
    print(f"Log Written To: {DEFAULT_ASSURANCE_LOG}")


if __name__ == "__main__":
    demo()
