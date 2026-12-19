#!/usr/bin/env python3
"""
Phase 11: Mitigation Engine

This module applies OpenFlow-style mitigation responses for detected threats
in the Intent-Based SDN Security Model.

Supported mitigation actions:
- alert
- drop_flow
- block_source
- rate_limit
- isolate_host
- restore_policy

The engine records every mitigation decision in:
results/logs/mitigation_log.csv
"""

from __future__ import annotations

import csv
import time
import uuid
from dataclasses import dataclass, asdict
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional


# Response levels
LEVEL_0_NORMAL = "LEVEL_0_NORMAL"
LEVEL_1_ALERT = "LEVEL_1_ALERT"
LEVEL_2_DROP_FLOW = "LEVEL_2_DROP_FLOW"
LEVEL_3_BLOCK_SOURCE = "LEVEL_3_BLOCK_SOURCE"
LEVEL_4_ISOLATE_HOST = "LEVEL_4_ISOLATE_HOST"
LEVEL_5_RESTORE_INTENT = "LEVEL_5_RESTORE_INTENT"


# Mitigation actions
ACTION_ALERT = "alert"
ACTION_DROP_FLOW = "drop_flow"
ACTION_BLOCK_SOURCE = "block_source"
ACTION_RATE_LIMIT = "rate_limit"
ACTION_ISOLATE_HOST = "isolate_host"
ACTION_RESTORE_POLICY = "restore_policy"


MITIGATION_LOG_FIELDS = [
    "timestamp",
    "threat_type",
    "src_ip",
    "dst_ip",
    "action_taken",
    "flow_rule_id",
    "response_time_sec",
    "status",
]


@dataclass
class MitigationResult:
    timestamp: str
    threat_type: str
    src_ip: str
    dst_ip: str
    action_taken: str
    flow_rule_id: str
    response_time_sec: float
    status: str
    response_level: str
    openflow_instruction: Dict[str, Any]


class MitigationEngine:
    """
    OpenFlow-style mitigation engine.

    The class is written so it can be used in two ways:
    1. Standalone testing without a live Ryu datapath.
    2. Integrated later with a Ryu controller by passing datapath/parser objects.

    In Phase 11, we generate structured OpenFlow-style instructions and logs.
    Live datapath installation can be attached later without changing the API.
    """

    def __init__(self, log_path: str = "results/logs/mitigation_log.csv") -> None:
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._ensure_log_file()

    def _ensure_log_file(self) -> None:
        if not self.log_path.exists():
            with self.log_path.open("w", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(f, fieldnames=MITIGATION_LOG_FIELDS)
                writer.writeheader()

    def _now(self) -> str:
        return datetime.utcnow().isoformat(timespec="microseconds") + "Z"

    def _new_rule_id(self, prefix: str) -> str:
        return f"{prefix}-{uuid.uuid4().hex[:10]}"

    def _write_log(self, result: MitigationResult) -> None:
        row = {
            "timestamp": result.timestamp,
            "threat_type": result.threat_type,
            "src_ip": result.src_ip,
            "dst_ip": result.dst_ip,
            "action_taken": result.action_taken,
            "flow_rule_id": result.flow_rule_id,
            "response_time_sec": result.response_time_sec,
            "status": result.status,
        }

        with self.log_path.open("a", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=MITIGATION_LOG_FIELDS)
            writer.writerow(row)

    def mitigate(
        self,
        threat_type: str,
        src_ip: str,
        dst_ip: str,
        response_level: str,
        action: Optional[str] = None,
        datapath: Any = None,
        parser: Any = None,
        priority: int = 100,
        rate_limit_kbps: int = 100,
    ) -> MitigationResult:
        """
        Apply a mitigation action based on the response level.

        Parameters:
            threat_type: Type of detected threat.
            src_ip: Source IP of suspected attacker.
            dst_ip: Destination IP involved in the event.
            response_level: One of LEVEL_0 to LEVEL_5.
            action: Optional explicit action. If not provided, action is inferred.
            datapath/parser: Reserved for live Ryu/OpenFlow integration.
            priority: Flow priority for OpenFlow-style rules.
            rate_limit_kbps: Rate limit value for rate_limit response.

        Returns:
            MitigationResult with log and OpenFlow-style instruction.
        """

        start_time = time.perf_counter()

        resolved_action = action or self._action_from_level(response_level)

        instruction_builder = {
            ACTION_ALERT: self._build_alert_instruction,
            ACTION_DROP_FLOW: self._build_drop_flow_instruction,
            ACTION_BLOCK_SOURCE: self._build_block_source_instruction,
            ACTION_RATE_LIMIT: self._build_rate_limit_instruction,
            ACTION_ISOLATE_HOST: self._build_isolate_host_instruction,
            ACTION_RESTORE_POLICY: self._build_restore_policy_instruction,
        }.get(resolved_action)

        if instruction_builder is None:
            instruction = {
                "type": "unknown",
                "message": f"Unsupported mitigation action: {resolved_action}",
            }
            rule_id = self._new_rule_id("unsupported")
            status = "failed"
        else:
            instruction = instruction_builder(
                src_ip=src_ip,
                dst_ip=dst_ip,
                threat_type=threat_type,
                priority=priority,
                rate_limit_kbps=rate_limit_kbps,
            )
            rule_id = instruction["flow_rule_id"]
            status = "success"

        # Placeholder for future live Ryu rule installation.
        # If datapath and parser are provided, this method can be extended
        # to call datapath.send_msg(...) with actual OFPFlowMod messages.
        _ = datapath
        _ = parser

        response_time = round(time.perf_counter() - start_time, 6)

        result = MitigationResult(
            timestamp=self._now(),
            threat_type=threat_type,
            src_ip=src_ip,
            dst_ip=dst_ip,
            action_taken=resolved_action,
            flow_rule_id=rule_id,
            response_time_sec=response_time,
            status=status,
            response_level=response_level,
            openflow_instruction=instruction,
        )

        self._write_log(result)
        return result

    def _action_from_level(self, response_level: str) -> str:
        mapping = {
            LEVEL_0_NORMAL: ACTION_ALERT,
            LEVEL_1_ALERT: ACTION_ALERT,
            LEVEL_2_DROP_FLOW: ACTION_DROP_FLOW,
            LEVEL_3_BLOCK_SOURCE: ACTION_BLOCK_SOURCE,
            LEVEL_4_ISOLATE_HOST: ACTION_ISOLATE_HOST,
            LEVEL_5_RESTORE_INTENT: ACTION_RESTORE_POLICY,
        }
        return mapping.get(response_level, ACTION_ALERT)

    def _build_alert_instruction(
        self,
        src_ip: str,
        dst_ip: str,
        threat_type: str,
        priority: int,
        rate_limit_kbps: int,
    ) -> Dict[str, Any]:
        return {
            "type": ACTION_ALERT,
            "flow_rule_id": self._new_rule_id("alert"),
            "description": "Log threat only. No OpenFlow rule installed.",
            "match": {
                "eth_type": "IPv4",
                "ipv4_src": src_ip,
                "ipv4_dst": dst_ip,
            },
            "actions": ["log"],
            "priority": priority,
            "threat_type": threat_type,
        }

    def _build_drop_flow_instruction(
        self,
        src_ip: str,
        dst_ip: str,
        threat_type: str,
        priority: int,
        rate_limit_kbps: int,
    ) -> Dict[str, Any]:
        return {
            "type": ACTION_DROP_FLOW,
            "flow_rule_id": self._new_rule_id("drop"),
            "description": "Drop only the malicious source-to-destination flow.",
            "match": {
                "eth_type": "IPv4",
                "ipv4_src": src_ip,
                "ipv4_dst": dst_ip,
            },
            "actions": [],
            "openflow_semantics": "empty action list means drop",
            "priority": priority,
            "threat_type": threat_type,
        }

    def _build_block_source_instruction(
        self,
        src_ip: str,
        dst_ip: str,
        threat_type: str,
        priority: int,
        rate_limit_kbps: int,
    ) -> Dict[str, Any]:
        return {
            "type": ACTION_BLOCK_SOURCE,
            "flow_rule_id": self._new_rule_id("blocksrc"),
            "description": "Block all traffic from the malicious source host.",
            "match": {
                "eth_type": "IPv4",
                "ipv4_src": src_ip,
            },
            "actions": [],
            "openflow_semantics": "drop all packets from source",
            "priority": priority + 10,
            "threat_type": threat_type,
        }

    def _build_rate_limit_instruction(
        self,
        src_ip: str,
        dst_ip: str,
        threat_type: str,
        priority: int,
        rate_limit_kbps: int,
    ) -> Dict[str, Any]:
        return {
            "type": ACTION_RATE_LIMIT,
            "flow_rule_id": self._new_rule_id("ratelimit"),
            "description": "Limit attack traffic rate using meter-style OpenFlow semantics.",
            "match": {
                "eth_type": "IPv4",
                "ipv4_src": src_ip,
                "ipv4_dst": dst_ip,
            },
            "meter": {
                "rate_kbps": rate_limit_kbps,
                "burst_size_kbps": max(rate_limit_kbps // 2, 1),
            },
            "actions": ["apply_meter", "forward_if_under_limit"],
            "priority": priority,
            "threat_type": threat_type,
        }

    def _build_isolate_host_instruction(
        self,
        src_ip: str,
        dst_ip: str,
        threat_type: str,
        priority: int,
        rate_limit_kbps: int,
    ) -> Dict[str, Any]:
        return {
            "type": ACTION_ISOLATE_HOST,
            "flow_rule_id": self._new_rule_id("isolate"),
            "description": "Isolate malicious host from the production network.",
            "match": {
                "eth_type": "IPv4",
                "ipv4_src": src_ip,
            },
            "actions": ["redirect_to_quarantine_or_drop"],
            "openflow_semantics": "highest priority containment rule",
            "priority": priority + 20,
            "threat_type": threat_type,
        }

    def _build_restore_policy_instruction(
        self,
        src_ip: str,
        dst_ip: str,
        threat_type: str,
        priority: int,
        rate_limit_kbps: int,
    ) -> Dict[str, Any]:
        return {
            "type": ACTION_RESTORE_POLICY,
            "flow_rule_id": self._new_rule_id("restore"),
            "description": "Remove incorrect rule and reinstall intended policy.",
            "match": {
                "eth_type": "IPv4",
                "ipv4_src": src_ip,
                "ipv4_dst": dst_ip,
            },
            "actions": [
                "delete_wrong_flow_rule",
                "reinstall_intended_policy",
            ],
            "priority": priority + 30,
            "threat_type": threat_type,
        }


def demo() -> None:
    engine = MitigationEngine()

    sample_events = [
        ("ddos", "10.0.0.1", "10.0.0.5", LEVEL_1_ALERT, None),
        ("malicious_flow", "10.0.0.2", "10.0.0.6", LEVEL_2_DROP_FLOW, None),
        ("attacker_host", "10.0.0.3", "10.0.0.7", LEVEL_3_BLOCK_SOURCE, None),
        ("high_rate_attack", "10.0.0.4", "10.0.0.8", LEVEL_2_DROP_FLOW, ACTION_RATE_LIMIT),
        ("compromised_host", "10.0.0.9", "10.0.0.10", LEVEL_4_ISOLATE_HOST, None),
        ("intent_violation", "10.0.0.11", "10.0.0.12", LEVEL_5_RESTORE_INTENT, None),
    ]

    for threat_type, src_ip, dst_ip, level, action in sample_events:
        result = engine.mitigate(
            threat_type=threat_type,
            src_ip=src_ip,
            dst_ip=dst_ip,
            response_level=level,
            action=action,
        )
        print(asdict(result))


if __name__ == "__main__":
    demo()
