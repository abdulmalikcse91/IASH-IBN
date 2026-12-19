#!/usr/bin/env python3
"""
Phase 17 test driver for the Assurance Engine.

This script validates several post-mitigation assurance scenarios and computes
the key metric:

    Intent restoration success rate
"""

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from intent.assurance_engine import AssuranceEngine


def main() -> None:
    engine = AssuranceEngine(
        assurance_log_path="results/logs/assurance_log.csv",
        max_response_time_sec=2.0,
    )

    intent = {
        "intent_id": "INTENT_PROTECT_SERVER_001",
        "allowed_sources": ["10.0.0.1", "10.0.0.2"],
        "blocked_sources": ["10.0.0.9"],
        "protected_server": "10.0.0.100",
    }

    scenarios = [
        {
            "name": "successful_restoration",
            "threat_type": "DDoS",
            "action_taken": "BLOCK_SOURCE",
            "attacker_ip": "10.0.0.9",
            "server_ip": "10.0.0.100",
            "current_flows": [
                {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.100", "status": "active"},
                {"src_ip": "10.0.0.2", "dst_ip": "10.0.0.100", "status": "active"},
            ],
            "blocked_sources": ["10.0.0.9"],
            "mitigation_records": [
                {"source_ip": "10.0.0.9", "action_taken": "BLOCK_SOURCE", "status": "blocked"}
            ],
            "connectivity_records": [
                {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.100", "reachable": True},
                {"src_ip": "10.0.0.2", "dst_ip": "10.0.0.100", "reachable": True},
            ],
            "recovery_time_sec": 0.734,
        },
        {
            "name": "attacker_not_blocked",
            "threat_type": "DDoS",
            "action_taken": "ALERT_ONLY",
            "attacker_ip": "10.0.0.9",
            "server_ip": "10.0.0.100",
            "current_flows": [
                {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.100", "status": "active"},
                {"src_ip": "10.0.0.9", "dst_ip": "10.0.0.100", "status": "active"},
            ],
            "blocked_sources": [],
            "mitigation_records": [
                {"source_ip": "10.0.0.9", "action_taken": "ALERT_ONLY", "status": "alerted"}
            ],
            "connectivity_records": [
                {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.100", "reachable": True},
            ],
            "recovery_time_sec": 0.812,
        },
        {
            "name": "normal_service_disrupted",
            "threat_type": "PortScan",
            "action_taken": "BLOCK_SOURCE",
            "attacker_ip": "10.0.0.9",
            "server_ip": "10.0.0.100",
            "current_flows": [],
            "blocked_sources": ["10.0.0.9"],
            "mitigation_records": [
                {"source_ip": "10.0.0.9", "action_taken": "BLOCK_SOURCE", "status": "blocked"}
            ],
            "connectivity_records": [
                {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.100", "reachable": False},
            ],
            "recovery_time_sec": 0.691,
        },
        {
            "name": "slow_recovery",
            "threat_type": "DDoS",
            "action_taken": "BLOCK_SOURCE",
            "attacker_ip": "10.0.0.9",
            "server_ip": "10.0.0.100",
            "current_flows": [
                {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.100", "status": "active"},
            ],
            "blocked_sources": ["10.0.0.9"],
            "mitigation_records": [
                {"source_ip": "10.0.0.9", "action_taken": "BLOCK_SOURCE", "status": "blocked"}
            ],
            "connectivity_records": [
                {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.100", "reachable": True},
            ],
            "recovery_time_sec": 3.422,
        },
    ]

    results = []

    print("Phase 17 Assurance Engine Test")
    print("--------------------------------")

    for scenario in scenarios:
        result = engine.evaluate_assurance(
            intent=intent,
            threat_type=scenario["threat_type"],
            action_taken=scenario["action_taken"],
            attacker_ip=scenario["attacker_ip"],
            server_ip=scenario["server_ip"],
            current_flows=scenario["current_flows"],
            blocked_sources=scenario["blocked_sources"],
            mitigation_records=scenario["mitigation_records"],
            connectivity_records=scenario["connectivity_records"],
            recovery_time_sec=scenario["recovery_time_sec"],
        )
        results.append(result)

        print(
            f"{scenario['name']}: "
            f"status={result.assurance_status}, "
            f"intent_restored={result.intent_restored}, "
            f"recovery_time_sec={result.recovery_time_sec}"
        )

    success_rate = engine.calculate_intent_restoration_success_rate(results)

    print("--------------------------------")
    print(f"Intent restoration success rate: {success_rate:.4f}")
    print(f"Intent restoration success rate (%): {success_rate * 100:.2f}%")
    print("Assurance log: results/logs/assurance_log.csv")


if __name__ == "__main__":
    main()
