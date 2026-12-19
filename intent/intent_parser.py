#!/usr/bin/env python3
"""
Intent Parser for Phase 7.

This module loads a high-level YAML security intent and converts it into
structured internal intent objects that can be consumed by the policy generator.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List

import yaml


@dataclass
class Zone:
    """Represents a logical network zone from the intent model."""
    name: str
    subnet: str
    hosts: List[str]


@dataclass
class TrafficRule:
    """Represents either an allowed or restricted traffic rule."""
    name: str
    source_zone: str
    destination_zone: str
    protocol: str
    ports: List[int]
    rule_type: str


@dataclass
class SecurityIntent:
    """Internal representation of the complete security intent."""
    intent_id: str
    intent_name: str
    intent_type: str
    description: str
    zones: Dict[str, Zone]
    allowed_rules: List[TrafficRule]
    restricted_rules: List[TrafficRule]
    threats_to_detect: List[str]
    thresholds: Dict[str, Any]
    response_policy: Dict[str, str]
    assurance: Dict[str, Any]


def load_yaml_intent(intent_file: str | Path) -> Dict[str, Any]:
    """
    Load a YAML intent file.

    Args:
        intent_file: Path to the YAML intent file.

    Returns:
        Parsed YAML content as a dictionary.
    """
    intent_path = Path(intent_file)

    if not intent_path.exists():
        raise FileNotFoundError(f"Intent file not found: {intent_path}")

    with intent_path.open("r", encoding="utf-8") as file:
        data = yaml.safe_load(file)

    if not isinstance(data, dict):
        raise ValueError("Invalid YAML intent: expected a dictionary at the root level.")

    return data


def parse_zones(intent_data: Dict[str, Any]) -> Dict[str, Zone]:
    """
    Parse zone definitions from the YAML intent.

    Returns:
        Dictionary of zone name to Zone object.
    """
    zones_data = intent_data.get("zones", {})
    if not isinstance(zones_data, dict):
        raise ValueError("Invalid intent: 'zones' must be a dictionary.")

    zones: Dict[str, Zone] = {}

    for zone_name, zone_info in zones_data.items():
        if not isinstance(zone_info, dict):
            raise ValueError(f"Invalid zone definition for {zone_name}")

        subnet = zone_info.get("subnet")
        hosts = zone_info.get("hosts", [])

        if not subnet:
            raise ValueError(f"Zone '{zone_name}' is missing required field: subnet")

        zones[zone_name] = Zone(
            name=zone_name,
            subnet=str(subnet),
            hosts=list(hosts),
        )

    return zones


def _parse_traffic_rules(
    intent_data: Dict[str, Any],
    section_name: str,
    rule_type: str,
) -> List[TrafficRule]:
    """
    Parse allowed or restricted traffic rules.
    """
    rules_data = intent_data.get(section_name, [])
    if not isinstance(rules_data, list):
        raise ValueError(f"Invalid intent: '{section_name}' must be a list.")

    rules: List[TrafficRule] = []

    for rule in rules_data:
        if not isinstance(rule, dict):
            raise ValueError(f"Invalid traffic rule in section '{section_name}'")

        required_fields = ["name", "source_zone", "destination_zone", "protocol"]
        for field in required_fields:
            if field not in rule:
                raise ValueError(
                    f"Traffic rule in '{section_name}' is missing required field: {field}"
                )

        ports = rule.get("ports", [])
        if ports is None:
            ports = []

        rules.append(
            TrafficRule(
                name=str(rule["name"]),
                source_zone=str(rule["source_zone"]),
                destination_zone=str(rule["destination_zone"]),
                protocol=str(rule["protocol"]).lower(),
                ports=list(ports),
                rule_type=rule_type,
            )
        )

    return rules


def parse_allowed_rules(intent_data: Dict[str, Any]) -> List[TrafficRule]:
    """Parse allowed traffic rules."""
    return _parse_traffic_rules(intent_data, "allowed_traffic", "allow")


def parse_restricted_rules(intent_data: Dict[str, Any]) -> List[TrafficRule]:
    """Parse restricted traffic rules."""
    return _parse_traffic_rules(intent_data, "restricted_traffic", "restrict")


def parse_thresholds(intent_data: Dict[str, Any]) -> Dict[str, Any]:
    """Parse detection thresholds."""
    thresholds = intent_data.get("thresholds", {})
    if not isinstance(thresholds, dict):
        raise ValueError("Invalid intent: 'thresholds' must be a dictionary.")
    return thresholds


def parse_response_policies(intent_data: Dict[str, Any]) -> Dict[str, str]:
    """Parse response policy mapping."""
    response_policy = intent_data.get("response_policy", {})
    if not isinstance(response_policy, dict):
        raise ValueError("Invalid intent: 'response_policy' must be a dictionary.")
    return {str(threat): str(action) for threat, action in response_policy.items()}


def parse_security_intent(intent_file: str | Path) -> SecurityIntent:
    """
    Load and parse the full security intent YAML file.

    Args:
        intent_file: Path to the YAML intent file.

    Returns:
        SecurityIntent object.
    """
    intent_data = load_yaml_intent(intent_file)

    zones = parse_zones(intent_data)
    allowed_rules = parse_allowed_rules(intent_data)
    restricted_rules = parse_restricted_rules(intent_data)
    thresholds = parse_thresholds(intent_data)
    response_policy = parse_response_policies(intent_data)

    return SecurityIntent(
        intent_id=str(intent_data.get("intent_id", "UNKNOWN_INTENT")),
        intent_name=str(intent_data.get("intent_name", "unnamed_security_intent")),
        intent_type=str(intent_data.get("intent_type", "security")),
        description=str(intent_data.get("description", "")),
        zones=zones,
        allowed_rules=allowed_rules,
        restricted_rules=restricted_rules,
        threats_to_detect=list(intent_data.get("threats_to_detect", [])),
        thresholds=thresholds,
        response_policy=response_policy,
        assurance=dict(intent_data.get("assurance", {})),
    )


if __name__ == "__main__":
    parsed_intent = parse_security_intent("intent/security_intent.yaml")

    print("Intent parsed successfully")
    print(f"Intent ID: {parsed_intent.intent_id}")
    print(f"Intent name: {parsed_intent.intent_name}")
    print(f"Zones parsed: {len(parsed_intent.zones)}")
    print(f"Allowed rules parsed: {len(parsed_intent.allowed_rules)}")
    print(f"Restricted rules parsed: {len(parsed_intent.restricted_rules)}")
    print(f"Thresholds parsed: {len(parsed_intent.thresholds)}")
    print(f"Response policies parsed: {len(parsed_intent.response_policy)}")
