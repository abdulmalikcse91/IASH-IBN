#!/usr/bin/env python3
"""Adaptive mitigation policy R(.) and the assurance-driven escalation rule."""
from __future__ import annotations
from dataclasses import dataclass

LADDER = ["rate_limit", "drop_flow", "block_source", "isolate_host", "escalate_admin"]
LEVEL = {a: i + 1 for i, a in enumerate(LADDER)}

# severity weights: rate, confidence, asset criticality, recurrence
W_RATE, W_CONF, W_ASSET, W_HIST = 0.35, 0.25, 0.20, 0.20
CUTS = (0.35, 0.60, 0.80)            # S < c1 -> L1, < c2 -> L2, < c3 -> L3, else L4
FLOOR = {"icmp_flood": 1, "syn_flood": 2, "udp_flood": 2, "port_scan": 3,
         "unauthorized_access": 2, "ml_anomaly": 1}
H_MAX = 3                            # recurrences at which the history term saturates
RATE_LIMIT_PPS = 10
MAX_ROUNDS = 4


def severity(rate_ratio: float, confidence: float, asset: float, recurrences: int) -> float:
    """rate_ratio = observed value / detection threshold of the triggering feature."""
    r = min(1.0, max(0.0, rate_ratio) / 4.0)
    h = min(1.0, recurrences / H_MAX)
    return W_RATE * r + W_CONF * min(1.0, confidence) + W_ASSET * asset + W_HIST * h


def select_action(attack_type: str, S: float, recurrences: int = 0) -> str:
    """Initial action: severity sets the level, the attack type sets its floor.
    A first ML-only verdict is capped at L2 because no rule or policy confirms it."""
    if attack_type == "policy_drift":
        return "restore_policy"
    lvl = 1 + sum(S >= c for c in CUTS)
    if attack_type == "ml_anomaly" and recurrences == 0:
        lvl = min(lvl, 2)
    return LADDER[max(lvl, FLOOR.get(attack_type, 1)) - 1]


def next_action(current: str, failed: set, round_no: int, reinstalled: bool, collateral: bool = False) -> str:
    """Escalation rule, applied when the assurance predicate returns 0.

    Order matters: a wrong table is repaired before a stronger action is tried,
    and collateral damage is never answered with a stronger action.
    """
    if round_no >= MAX_ROUNDS:
        return "escalate_admin"
    if "policy" in failed:
        return "restore_policy"                    # delete foreign rules, reinstall intended ones
    if "service" in failed and collateral:
        return "rollback"                          # a mitigation covers the failing client: withdraw it
    if failed <= {"service", "risk"}:
        return "reverify"                          # no rule of ours explains the failure: check again
    if "rules" in failed and not reinstalled:
        return "reinstall:" + current              # same level, missing switches only
    if current == "restore_policy":
        return "block_source" if "containment" in failed else "escalate_admin"
    return LADDER[min(LEVEL[current], len(LADDER) - 1)]
