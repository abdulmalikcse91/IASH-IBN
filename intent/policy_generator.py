#!/usr/bin/env python3
"""
Phase 7 Policy Generator.

Converts high-level YAML security intent into SDN/OpenFlow-style policies.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Union

from intent_parser import SecurityIntent, TrafficRule, parse_security_intent


PortValue = Union[int, str]


@dataclass
class GeneratedPolicy:
    policy_id: str
    rule_name: str
    rule_type: str
    src_zone: str
    dst_zone: str
    src_subnet: str
    dst_subnet: str
    protocol: str
    dst_port: PortValue
    action: str
    priority: int


def normalize_protocol(protocol: str) -> str:
    return protocol.upper()


def get_action(rule: TrafficRule) -> str:
    if rule.rule_type == "restrict":
        return "DROP"
    return "ALLOW"


def get_priority(rule: TrafficRule) -> int:
    if rule.rule_type == "restrict":
        return 200
    return 100


def expand_rule(rule: TrafficRule, intent: SecurityIntent, start_index: int) -> List[GeneratedPolicy]:
    if rule.source_zone not in intent.zones:
        raise ValueError(f"Unknown source zone: {rule.source_zone}")

    if rule.destination_zone not in intent.zones:
        raise ValueError(f"Unknown destination zone: {rule.destination_zone}")

    src_zone = intent.zones[rule.source_zone]
    dst_zone = intent.zones[rule.destination_zone]

    ports: List[PortValue] = rule.ports if rule.ports else ["ANY"]

    policies: List[GeneratedPolicy] = []

    for offset, port in enumerate(ports):
        policy_index = start_index + offset

        policies.append(
            GeneratedPolicy(
                policy_id=f"POLICY_{policy_index:03d}",
                rule_name=rule.name,
                rule_type=rule.rule_type,
                src_zone=src_zone.name,
                dst_zone=dst_zone.name,
                src_subnet=src_zone.subnet,
                dst_subnet=dst_zone.subnet,
                protocol=normalize_protocol(rule.protocol),
                dst_port=port,
                action=get_action(rule),
                priority=get_priority(rule),
            )
        )

    return policies


def generate_internal_policy_objects(intent: SecurityIntent) -> List[GeneratedPolicy]:
    policies: List[GeneratedPolicy] = []
    next_policy_index = 1

    ordered_rules = intent.restricted_rules + intent.allowed_rules

    for rule in ordered_rules:
        expanded = expand_rule(rule, intent, next_policy_index)
        policies.extend(expanded)
        next_policy_index += len(expanded)

    return policies


def build_export(intent: SecurityIntent, policies: List[GeneratedPolicy]) -> Dict[str, Any]:
    return {
        "intent_id": intent.intent_id,
        "intent_name": intent.intent_name,
        "intent_type": intent.intent_type,
        "description": intent.description,
        "policy_count": len(policies),
        "policies": [asdict(policy) for policy in policies],
        "thresholds": intent.thresholds,
        "response_policy": intent.response_policy,
        "assurance": intent.assurance,
    }


def export_generated_policies(data: Dict[str, Any], output_file: str) -> None:
    output_path = Path(output_file)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8") as file:
        json.dump(data, file, indent=2)


def generate_policies_from_intent(
    intent_file: str = "intent/security_intent.yaml",
    output_file: str = "results/logs/generated_security_policies.json",
) -> Dict[str, Any]:
    intent = parse_security_intent(intent_file)
    policies = generate_internal_policy_objects(intent)
    export_data = build_export(intent, policies)
    export_generated_policies(export_data, output_file)
    return export_data


if __name__ == "__main__":
    export_data = generate_policies_from_intent()

    print("Intent-to-policy translation completed")
    print(f"Generated policies: {export_data['policy_count']}")
    print("Output file: results/logs/generated_security_policies.json")

    for policy in export_data["policies"]:
        print(
            f"{policy['policy_id']}: "
            f"{policy['src_subnet']} -> {policy['dst_subnet']} "
            f"{policy['protocol']}:{policy['dst_port']} "
            f"{policy['action']} priority={policy['priority']}"
        )
