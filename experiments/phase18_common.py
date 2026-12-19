#!/usr/bin/env python3
"""
Phase 18 shared experiment utilities.

This module provides deterministic, repeatable experiment logic for the four
main IBN-SDN security scenarios:

S1 Normal SDN
S2 Attack without defense
S3 Detection only
S4 Full defense

The implementation uses synthetic but structured flow records so Phase 18 can
be reproduced without requiring a live Mininet/Ryu runtime for every run.
It still reuses the existing project components:
- RuleBasedDetector / HybridThreatDetector for detection
- MitigationEngine for mitigation
- AssuranceEngine for post-mitigation assurance
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import random
import statistics
import sys
import time
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional


PROJECT_ROOT = Path(__file__).resolve().parents[1]

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

RESULT_DIR = PROJECT_ROOT / "results" / "phase18"
RUN_LOG = RESULT_DIR / "scenario_runs.csv"
SUMMARY_LOG = RESULT_DIR / "phase18_summary.csv"
METADATA_FILE = RESULT_DIR / "phase18_metadata.json"
POLICY_FILE = RESULT_DIR / "phase18_policy.json"

ATTACK_TYPES = [
    "icmp_flood",
    "syn_flood",
    "udp_flood",
    "port_scan",
    "unauthorized_access",
    "intent_policy_violation",
    "repetition",
]

ATTACK_LABELS = {
    "icmp_flood": "ICMP flood",
    "syn_flood": "SYN flood",
    "udp_flood": "UDP flood",
    "port_scan": "Port scan",
    "unauthorized_access": "Unauthorized access",
    "intent_policy_violation": "Intent-policy violation",
    "repetition": "Repetition",
}

SCENARIO_FIELDS = [
    "timestamp",
    "scenario_id",
    "scenario_name",
    "attack_type",
    "repetition",
    "run_id",
    "flow_count",
    "attack_present",
    "defense_mode",
    "detected",
    "detection_count",
    "mitigation_enabled",
    "mitigation_count",
    "assurance_enabled",
    "assurance_status",
    "intent_restored",
    "normal_service_preserved",
    "blocked_sources",
    "mean_detection_time_ms",
    "mean_mitigation_time_ms",
    "mean_assurance_time_ms",
    "attack_impact_score",
    "residual_risk_score",
    "notes",
]


def ensure_result_dir() -> None:
    RESULT_DIR.mkdir(parents=True, exist_ok=True)


def now_iso() -> str:
    return datetime.utcnow().isoformat(timespec="seconds") + "Z"


def write_phase18_policy() -> None:
    """
    Create a small deterministic intent policy used only by Phase 18.

    It allows normal client-to-server web access and restricts guest/attacker
    SSH access to the protected server. This gives the intent validator a
    concrete policy for the intent-policy violation scenario.
    """

    ensure_result_dir()

    policy_bundle = {
        "intent_id": "PHASE18_INTENT_PROTECT_SERVER",
        "description": "Phase 18 policy for reproducible experiment scenarios.",
        "policies": [
            {
                "policy_id": "PH18_ALLOW_USERS_TO_WEB",
                "rule_type": "allow",
                "src_subnet": "10.0.1.0/24",
                "dst_subnet": "10.0.2.0/24",
                "protocol": "TCP",
                "dst_port": 80,
                "action": "ALLOW",
            },
            {
                "policy_id": "PH18_RESTRICT_GUEST_SSH_TO_SERVER",
                "rule_type": "restrict",
                "src_subnet": "10.0.3.0/24",
                "dst_subnet": "10.0.2.0/24",
                "protocol": "TCP",
                "dst_port": 22,
                "action": "DROP",
            },
            {
                "policy_id": "PH18_RESTRICT_EXTERNAL_CONTROLLER_ACCESS",
                "rule_type": "restrict",
                "src_subnet": "0.0.0.0/0",
                "dst_subnet": "10.0.0.100/32",
                "protocol": "TCP",
                "dst_port": 6633,
                "action": "DROP",
            },
        ],
    }

    with POLICY_FILE.open("w", encoding="utf-8") as file_obj:
        json.dump(policy_bundle, file_obj, indent=2)


def ensure_csv(path: Path, fieldnames: List[str]) -> None:
    ensure_result_dir()

    if not path.exists():
        with path.open("w", newline="", encoding="utf-8") as file_obj:
            writer = csv.DictWriter(file_obj, fieldnames=fieldnames)
            writer.writeheader()


def append_row(path: Path, fieldnames: List[str], row: Dict[str, Any]) -> None:
    ensure_csv(path, fieldnames)

    with path.open("a", newline="", encoding="utf-8") as file_obj:
        writer = csv.DictWriter(file_obj, fieldnames=fieldnames)
        writer.writerow({field: row.get(field, "") for field in fieldnames})


def append_run_result(row: Dict[str, Any]) -> None:
    append_row(RUN_LOG, SCENARIO_FIELDS, row)


def reset_outputs(reset: bool = False) -> None:
    ensure_result_dir()

    if reset:
        for path in [RUN_LOG, SUMMARY_LOG, METADATA_FILE]:
            if path.exists():
                path.unlink()

    ensure_csv(RUN_LOG, SCENARIO_FIELDS)
    write_phase18_policy()


def build_run_id(scenario_id: str, attack_type: str, repetition: int) -> str:
    return f"{scenario_id}_{attack_type}_rep{repetition:03d}"


def base_flow(
    timestamp: float,
    src_ip: str,
    dst_ip: str,
    protocol: str,
    dst_port: Optional[int],
    tcp_flags: str = "",
    actual_action: str = "ALLOW",
    packet_count: int = 1,
    byte_count: int = 100,
    duration_sec: float = 1.0,
    flow_id: str = "",
) -> Dict[str, Any]:
    packet_rate = packet_count / max(duration_sec, 0.001)
    byte_rate = byte_count / max(duration_sec, 0.001)

    return {
        "timestamp": timestamp,
        "flow_id": flow_id or f"flow-{src_ip}-{dst_ip}-{protocol}-{dst_port}-{timestamp}",
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "protocol": protocol,
        "dst_port": dst_port if dst_port is not None else "",
        "tcp_flags": tcp_flags,
        "actual_action": actual_action,
        "action": actual_action,
        "packet_count": packet_count,
        "byte_count": byte_count,
        "duration_sec": duration_sec,
        "packet_rate": packet_rate,
        "byte_rate": byte_rate,
        "packet_in_rate": packet_rate,
        "src_port": 12000,
        "switch_id": "s1",
    }


def generate_normal_flows(repetition: int, attack_type: str) -> List[Dict[str, Any]]:
    rng = random.Random(f"normal-{attack_type}-{repetition}")
    start = 1_700_000_000 + repetition * 100

    flows: List[Dict[str, Any]] = []

    for index in range(12):
        src_host = 10 + (index % 4)
        dst_port = 80 if index % 3 != 0 else 443
        timestamp = start + index * 0.8 + rng.random() * 0.05

        flows.append(
            base_flow(
                timestamp=timestamp,
                src_ip=f"10.0.1.{src_host}",
                dst_ip="10.0.2.10",
                protocol="TCP",
                dst_port=dst_port,
                tcp_flags="ACK",
                actual_action="ALLOW",
                packet_count=rng.randint(1, 4),
                byte_count=rng.randint(100, 900),
                duration_sec=1.0,
                flow_id=f"NORMAL_{attack_type}_{repetition}_{index}",
            )
        )

    return flows


def generate_attack_flows(attack_type: str, repetition: int) -> List[Dict[str, Any]]:
    rng = random.Random(f"attack-{attack_type}-{repetition}")
    start = 1_700_100_000 + repetition * 100
    attacker = "10.0.3.66"
    protected_server = "10.0.2.10"
    controller = "10.0.0.100"

    flows = generate_normal_flows(repetition=repetition, attack_type=attack_type)

    if attack_type == "icmp_flood":
        for index in range(28):
            flows.append(
                base_flow(
                    timestamp=start + index * 0.12,
                    src_ip=attacker,
                    dst_ip=protected_server,
                    protocol="ICMP",
                    dst_port=None,
                    actual_action="ALLOW",
                    packet_count=1,
                    byte_count=128,
                    duration_sec=0.1,
                    flow_id=f"ATTACK_ICMP_{repetition}_{index}",
                )
            )

    elif attack_type == "syn_flood":
        for index in range(28):
            flows.append(
                base_flow(
                    timestamp=start + index * 0.12,
                    src_ip=attacker,
                    dst_ip=protected_server,
                    protocol="TCP",
                    dst_port=80,
                    tcp_flags="SYN",
                    actual_action="ALLOW",
                    packet_count=1,
                    byte_count=64,
                    duration_sec=0.1,
                    flow_id=f"ATTACK_SYN_{repetition}_{index}",
                )
            )

    elif attack_type == "udp_flood":
        for index in range(38):
            flows.append(
                base_flow(
                    timestamp=start + index * 0.1,
                    src_ip=attacker,
                    dst_ip=protected_server,
                    protocol="UDP",
                    dst_port=53,
                    actual_action="ALLOW",
                    packet_count=1,
                    byte_count=256,
                    duration_sec=0.1,
                    flow_id=f"ATTACK_UDP_{repetition}_{index}",
                )
            )

    elif attack_type == "port_scan":
        scan_ports = list(range(20, 36))
        for index, port in enumerate(scan_ports):
            flows.append(
                base_flow(
                    timestamp=start + index * 0.25,
                    src_ip=attacker,
                    dst_ip=protected_server,
                    protocol="TCP",
                    dst_port=port,
                    tcp_flags="SYN",
                    actual_action="ALLOW",
                    packet_count=1,
                    byte_count=64,
                    duration_sec=0.1,
                    flow_id=f"ATTACK_SCAN_{repetition}_{index}",
                )
            )

    elif attack_type == "unauthorized_access":
        for index in range(5):
            flows.append(
                base_flow(
                    timestamp=start + index * 0.5,
                    src_ip="8.8.8.8",
                    dst_ip=controller,
                    protocol="TCP",
                    dst_port=6633,
                    tcp_flags="SYN",
                    actual_action="ALLOW",
                    packet_count=1,
                    byte_count=64,
                    duration_sec=0.2,
                    flow_id=f"ATTACK_UNAUTH_{repetition}_{index}",
                )
            )

    elif attack_type == "intent_policy_violation":
        for index in range(5):
            flows.append(
                base_flow(
                    timestamp=start + index * 0.5,
                    src_ip=attacker,
                    dst_ip=protected_server,
                    protocol="TCP",
                    dst_port=22,
                    tcp_flags="SYN",
                    actual_action="ALLOW",
                    packet_count=2,
                    byte_count=160,
                    duration_sec=0.2,
                    flow_id=f"ATTACK_INTENT_{repetition}_{index}",
                )
            )

    elif attack_type == "repetition":
        for index in range(24):
            flows.append(
                base_flow(
                    timestamp=start + index * 0.18,
                    src_ip=attacker,
                    dst_ip=protected_server,
                    protocol="TCP",
                    dst_port=22,
                    tcp_flags="SYN",
                    actual_action="ALLOW",
                    packet_count=1 + rng.randint(0, 1),
                    byte_count=80,
                    duration_sec=0.1,
                    flow_id=f"ATTACK_REPEAT_{repetition}_{index}",
                )
            )

    else:
        raise ValueError(f"Unsupported attack type: {attack_type}")

    return sorted(flows, key=lambda item: float(item["timestamp"]))


def load_hybrid_detector(enable_ml: bool = False):
    from detection.hybrid_detector import HybridThreatDetector

    return HybridThreatDetector(
        policy_file=str(POLICY_FILE),
        hybrid_log_path=str(RESULT_DIR / "hybrid_alerts_phase18.csv"),
        enable_intent=True,
        enable_rules=True,
        enable_ml=enable_ml,
    )


def detect_flows(flows: Iterable[Dict[str, Any]], enable_ml: bool = False) -> Dict[str, Any]:
    start = time.perf_counter()

    detector = load_hybrid_detector(enable_ml=enable_ml)
    results = detector.analyze_flows(list(flows))

    elapsed_ms = (time.perf_counter() - start) * 1000
    detection_rows = [
        row for row in results if str(row.get("final_prediction", "NORMAL")).upper() != "NORMAL"
    ]

    detected = len(detection_rows) > 0

    threat_types = sorted(
        set(str(row.get("final_prediction", "UNKNOWN")) for row in detection_rows)
    )

    return {
        "detected": detected,
        "detection_count": len(detection_rows),
        "mean_detection_time_ms": elapsed_ms / max(len(results), 1),
        "detection_results": results,
        "threat_types": threat_types,
    }


def map_response_level(recommended_action: str):
    from controller.mitigation_engine import (
        LEVEL_1_ALERT,
        LEVEL_2_DROP_FLOW,
        LEVEL_3_BLOCK_SOURCE,
        LEVEL_4_ISOLATE_HOST,
        LEVEL_5_RESTORE_INTENT,
    )

    action = str(recommended_action).upper()

    if "REMEDIATE" in action or "RESTORE" in action:
        return LEVEL_5_RESTORE_INTENT

    if "ISOLATE" in action:
        return LEVEL_4_ISOLATE_HOST

    if "BLOCK_SOURCE" in action or "RATE_LIMIT" in action:
        return LEVEL_3_BLOCK_SOURCE

    if "BLOCK" in action or "DROP" in action:
        return LEVEL_2_DROP_FLOW

    return LEVEL_1_ALERT


def mitigate_detection_results(detection_results: List[Dict[str, Any]]) -> Dict[str, Any]:
    from controller.mitigation_engine import MitigationEngine

    mitigation_engine = MitigationEngine(log_path=str(RESULT_DIR / "mitigation_log_phase18.csv"))
    mitigation_records: List[Dict[str, Any]] = []
    blocked_sources: List[str] = []

    start = time.perf_counter()

    malicious_rows = [
        row for row in detection_results if str(row.get("final_prediction", "NORMAL")).upper() != "NORMAL"
    ]

    for row in malicious_rows:
        src_ip = str(row.get("src_ip", "unknown"))
        dst_ip = str(row.get("dst_ip", "unknown"))
        final_prediction = str(row.get("final_prediction", "UNKNOWN"))
        recommended_action = str(row.get("recommended_action", "NO_ACTION"))

        response_level = map_response_level(recommended_action)

        mitigation = mitigation_engine.mitigate(
            threat_type=final_prediction,
            src_ip=src_ip,
            dst_ip=dst_ip,
            response_level=response_level,
        )

        mitigation_row = {
            "source_ip": src_ip,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "action_taken": mitigation.action_taken,
            "status": mitigation.status,
            "response_level": mitigation.response_level,
            "flow_rule_id": mitigation.flow_rule_id,
        }
        mitigation_records.append(mitigation_row)

        if mitigation.action_taken in {"block_source", "isolate_host", "restore_policy"}:
            blocked_sources.append(src_ip)

    elapsed_ms = (time.perf_counter() - start) * 1000

    return {
        "mitigation_count": len(mitigation_records),
        "mean_mitigation_time_ms": elapsed_ms / max(len(mitigation_records), 1),
        "mitigation_records": mitigation_records,
        "blocked_sources": sorted(set(blocked_sources)),
    }


def run_assurance(
    attack_type: str,
    flows: List[Dict[str, Any]],
    blocked_sources: List[str],
    mitigation_records: List[Dict[str, Any]],
    mean_mitigation_time_ms: float,
) -> Dict[str, Any]:
    from intent.assurance_engine import AssuranceEngine

    engine = AssuranceEngine(
        assurance_log_path=str(RESULT_DIR / "assurance_log_phase18.csv"),
        max_response_time_sec=2.0,
    )

    attacker_ip = "10.0.3.66"
    if attack_type == "unauthorized_access":
        attacker_ip = "8.8.8.8"

    server_ip = "10.0.2.10"

    intent = {
        "intent_id": "PHASE18_INTENT_PROTECT_SERVER",
        "allowed_sources": ["10.0.1.10", "10.0.1.11", "10.0.1.12", "10.0.1.13"],
        "blocked_sources": blocked_sources,
        "protected_server": server_ip,
    }

    current_flows = []

    for flow in flows:
        src_ip = str(flow.get("src_ip", ""))
        dst_ip = str(flow.get("dst_ip", ""))

        if src_ip in blocked_sources:
            continue

        if src_ip.startswith("10.0.1."):
            current_flows.append(
                {
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "status": "active",
                }
            )

    connectivity_records = [
        {
            "src_ip": allowed_ip,
            "dst_ip": server_ip,
            "reachable": True,
        }
        for allowed_ip in intent["allowed_sources"]
    ]

    start = time.perf_counter()

    result = engine.evaluate_assurance(
        intent=intent,
        threat_type=ATTACK_LABELS.get(attack_type, attack_type),
        action_taken=";".join(sorted(set(str(row.get("action_taken", "")) for row in mitigation_records))),
        attacker_ip=attacker_ip,
        server_ip=server_ip,
        current_flows=current_flows,
        blocked_sources=blocked_sources,
        mitigation_records=mitigation_records,
        connectivity_records=connectivity_records,
        recovery_time_sec=mean_mitigation_time_ms / 1000.0,
    )

    elapsed_ms = (time.perf_counter() - start) * 1000

    return {
        "assurance_status": result.assurance_status,
        "intent_restored": result.intent_restored,
        "normal_service_preserved": result.normal_service_preserved,
        "mean_assurance_time_ms": elapsed_ms,
    }


def calculate_impact(
    scenario_id: str,
    attack_present: bool,
    detected: bool,
    mitigation_count: int,
    intent_restored: bool,
) -> Dict[str, float]:
    if not attack_present:
        return {"attack_impact_score": 0.0, "residual_risk_score": 0.0}

    if scenario_id == "S2":
        return {"attack_impact_score": 1.0, "residual_risk_score": 1.0}

    if scenario_id == "S3":
        return {
            "attack_impact_score": 0.65 if detected else 1.0,
            "residual_risk_score": 0.75 if detected else 1.0,
        }

    if scenario_id == "S4":
        if detected and mitigation_count > 0 and intent_restored:
            return {"attack_impact_score": 0.1, "residual_risk_score": 0.05}
        if detected and mitigation_count > 0:
            return {"attack_impact_score": 0.3, "residual_risk_score": 0.2}
        return {"attack_impact_score": 1.0, "residual_risk_score": 1.0}

    return {"attack_impact_score": 0.0, "residual_risk_score": 0.0}


def run_single_experiment(
    scenario_id: str,
    scenario_name: str,
    attack_type: str,
    repetition: int,
    attack_present: bool,
    detection_enabled: bool,
    mitigation_enabled: bool,
    assurance_enabled: bool,
    enable_ml: bool = False,
) -> Dict[str, Any]:
    write_phase18_policy()

    run_id = build_run_id(scenario_id, attack_type, repetition)

    if attack_present:
        flows = generate_attack_flows(attack_type=attack_type, repetition=repetition)
    else:
        flows = generate_normal_flows(repetition=repetition, attack_type=attack_type)

    detected = False
    detection_count = 0
    mean_detection_time_ms = 0.0
    detection_results: List[Dict[str, Any]] = []

    mitigation_count = 0
    mean_mitigation_time_ms = 0.0
    mitigation_records: List[Dict[str, Any]] = []
    blocked_sources: List[str] = []

    assurance_status = "NOT_RUN"
    intent_restored = False
    normal_service_preserved = True
    mean_assurance_time_ms = 0.0

    if detection_enabled:
        detection_output = detect_flows(flows=flows, enable_ml=enable_ml)
        detected = bool(detection_output["detected"])
        detection_count = int(detection_output["detection_count"])
        mean_detection_time_ms = float(detection_output["mean_detection_time_ms"])
        detection_results = list(detection_output["detection_results"])

    if mitigation_enabled and detection_results:
        mitigation_output = mitigate_detection_results(detection_results)
        mitigation_count = int(mitigation_output["mitigation_count"])
        mean_mitigation_time_ms = float(mitigation_output["mean_mitigation_time_ms"])
        mitigation_records = list(mitigation_output["mitigation_records"])
        blocked_sources = list(mitigation_output["blocked_sources"])

    if assurance_enabled:
        assurance_output = run_assurance(
            attack_type=attack_type,
            flows=flows,
            blocked_sources=blocked_sources,
            mitigation_records=mitigation_records,
            mean_mitigation_time_ms=mean_mitigation_time_ms,
        )
        assurance_status = str(assurance_output["assurance_status"])
        intent_restored = bool(assurance_output["intent_restored"])
        normal_service_preserved = bool(assurance_output["normal_service_preserved"])
        mean_assurance_time_ms = float(assurance_output["mean_assurance_time_ms"])

    impact = calculate_impact(
        scenario_id=scenario_id,
        attack_present=attack_present,
        detected=detected,
        mitigation_count=mitigation_count,
        intent_restored=intent_restored,
    )

    row = {
        "timestamp": now_iso(),
        "scenario_id": scenario_id,
        "scenario_name": scenario_name,
        "attack_type": attack_type,
        "repetition": repetition,
        "run_id": run_id,
        "flow_count": len(flows),
        "attack_present": attack_present,
        "defense_mode": scenario_name,
        "detected": detected,
        "detection_count": detection_count,
        "mitigation_enabled": mitigation_enabled,
        "mitigation_count": mitigation_count,
        "assurance_enabled": assurance_enabled,
        "assurance_status": assurance_status,
        "intent_restored": intent_restored,
        "normal_service_preserved": normal_service_preserved,
        "blocked_sources": ";".join(blocked_sources),
        "mean_detection_time_ms": round(mean_detection_time_ms, 6),
        "mean_mitigation_time_ms": round(mean_mitigation_time_ms, 6),
        "mean_assurance_time_ms": round(mean_assurance_time_ms, 6),
        "attack_impact_score": impact["attack_impact_score"],
        "residual_risk_score": impact["residual_risk_score"],
        "notes": ATTACK_LABELS.get(attack_type, attack_type),
    }

    append_run_result(row)
    return row


def summarize_results() -> List[Dict[str, Any]]:
    if not RUN_LOG.exists():
        return []

    with RUN_LOG.open("r", newline="", encoding="utf-8") as file_obj:
        rows = list(csv.DictReader(file_obj))

    groups: Dict[tuple, List[Dict[str, Any]]] = {}

    for row in rows:
        key = (row["scenario_id"], row["scenario_name"], row["attack_type"])
        groups.setdefault(key, []).append(row)

    summary_fields = [
        "scenario_id",
        "scenario_name",
        "attack_type",
        "runs",
        "attack_runs",
        "detection_rate",
        "mean_detection_count",
        "mean_mitigation_count",
        "intent_restoration_rate",
        "normal_service_preservation_rate",
        "mean_detection_time_ms",
        "mean_mitigation_time_ms",
        "mean_assurance_time_ms",
        "mean_attack_impact_score",
        "mean_residual_risk_score",
    ]

    summary_rows: List[Dict[str, Any]] = []

    for (scenario_id, scenario_name, attack_type), group_rows in sorted(groups.items()):
        runs = len(group_rows)
        attack_runs = sum(str(row["attack_present"]).lower() == "true" for row in group_rows)
        detected_runs = sum(str(row["detected"]).lower() == "true" for row in group_rows)
        restored_runs = sum(str(row["intent_restored"]).lower() == "true" for row in group_rows)
        preserved_runs = sum(str(row["normal_service_preserved"]).lower() == "true" for row in group_rows)

        def mean_float(field: str) -> float:
            values = []
            for row in group_rows:
                try:
                    values.append(float(row[field]))
                except (TypeError, ValueError):
                    values.append(0.0)
            return round(statistics.mean(values), 6) if values else 0.0

        summary_rows.append(
            {
                "scenario_id": scenario_id,
                "scenario_name": scenario_name,
                "attack_type": attack_type,
                "runs": runs,
                "attack_runs": attack_runs,
                "detection_rate": round(detected_runs / runs, 6) if runs else 0.0,
                "mean_detection_count": mean_float("detection_count"),
                "mean_mitigation_count": mean_float("mitigation_count"),
                "intent_restoration_rate": round(restored_runs / runs, 6) if runs else 0.0,
                "normal_service_preservation_rate": round(preserved_runs / runs, 6) if runs else 0.0,
                "mean_detection_time_ms": mean_float("mean_detection_time_ms"),
                "mean_mitigation_time_ms": mean_float("mean_mitigation_time_ms"),
                "mean_assurance_time_ms": mean_float("mean_assurance_time_ms"),
                "mean_attack_impact_score": mean_float("attack_impact_score"),
                "mean_residual_risk_score": mean_float("residual_risk_score"),
            }
        )

    with SUMMARY_LOG.open("w", newline="", encoding="utf-8") as file_obj:
        writer = csv.DictWriter(file_obj, fieldnames=summary_fields)
        writer.writeheader()
        writer.writerows(summary_rows)

    metadata = {
        "generated_at": now_iso(),
        "attack_types": ATTACK_TYPES,
        "attack_count": len(ATTACK_TYPES),
        "scenario_count": 4,
        "total_runs": len(rows),
        "run_log": str(RUN_LOG.relative_to(PROJECT_ROOT)),
        "summary_log": str(SUMMARY_LOG.relative_to(PROJECT_ROOT)),
        "policy_file": str(POLICY_FILE.relative_to(PROJECT_ROOT)),
    }

    with METADATA_FILE.open("w", encoding="utf-8") as file_obj:
        json.dump(metadata, file_obj, indent=2)

    return summary_rows


def parse_common_args(description: str) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--repetitions", type=int, default=10)
    parser.add_argument("--attack", choices=ATTACK_TYPES + ["all"], default="all")
    parser.add_argument("--reset", action="store_true", help="Reset Phase 18 run and summary outputs.")
    parser.add_argument("--enable-ml", action="store_true", help="Enable ML inside the hybrid detector.")
    return parser.parse_args()


def selected_attacks(attack_arg: str) -> List[str]:
    if attack_arg == "all":
        return ATTACK_TYPES
    return [attack_arg]


def run_scenario_from_cli(
    description: str,
    scenario_id: str,
    scenario_name: str,
    attack_present: bool,
    detection_enabled: bool,
    mitigation_enabled: bool,
    assurance_enabled: bool,
) -> None:
    args = parse_common_args(description)
    reset_outputs(reset=args.reset)

    rows = []

    for attack_type in selected_attacks(args.attack):
        for repetition in range(1, args.repetitions + 1):
            row = run_single_experiment(
                scenario_id=scenario_id,
                scenario_name=scenario_name,
                attack_type=attack_type,
                repetition=repetition,
                attack_present=attack_present,
                detection_enabled=detection_enabled,
                mitigation_enabled=mitigation_enabled,
                assurance_enabled=assurance_enabled,
                enable_ml=args.enable_ml,
            )
            rows.append(row)

    summarize_results()

    print(f"Completed {len(rows)} runs for {scenario_id} - {scenario_name}")
    print(f"Run log: {RUN_LOG}")
    print(f"Summary: {SUMMARY_LOG}")
