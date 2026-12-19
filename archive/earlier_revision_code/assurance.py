#!/usr/bin/env python3
"""Assurance predicate A_check(S_{t+1}, S*, P) as a pure, reproducible function."""
from __future__ import annotations
from dataclasses import dataclass, asdict

ALPHA, BETA, GAMMA = 0.4, 0.4, 0.2     # residual-risk weights (flow, policy, service)
THETA_F = 0.0                          # forwarded offender packets per second
THETA_S = 1.0                          # fraction of service probes that must pass
THETA_RR = 0.05                        # residual-risk threshold
LIMIT_SLACK = 1.5                      # tolerance on a rate-limited flow


@dataclass
class StateVars:
    leak_pps: float          # offender packets forwarded to the target per second in window Delta
    pre_pps: float           # the same quantity when the incident was opened
    limit_pps: float         # permitted residual rate (0 unless action = rate_limit)
    missing_rules: int       # targeted switches without the intended mitigation rule
    targeted: int
    foreign_rules: int       # flow entries that contradict P or were not issued by the controller
    probes_ok: int
    probes_total: int
    switches_up: int
    switches_expected: int


def residual_terms(v: StateVars):
    F = min(1.0, max(0.0, v.leak_pps - v.limit_pps * LIMIT_SLACK) / v.pre_pps) if v.pre_pps > 0 else float(v.leak_pps > 0)
    P = min(1.0, (v.missing_rules + v.foreign_rules) / max(1, v.targeted))
    S = 1.0 - v.probes_ok / max(1, v.probes_total)
    return F, P, S


def a_check(v: StateVars, a=ALPHA, b=BETA, g=GAMMA):
    """Return (C_t, residual risk, set of failed conditions)."""
    F, P, S = residual_terms(v)
    rr = a * F + b * P + g * S
    failed = set()
    if v.leak_pps > THETA_F + v.limit_pps * LIMIT_SLACK: failed.add("containment")
    if v.missing_rules > 0 or v.switches_up < v.switches_expected: failed.add("rules")
    if v.foreign_rules > 0: failed.add("policy")
    if v.probes_ok / max(1, v.probes_total) < THETA_S: failed.add("service")
    if rr > THETA_RR: failed.add("risk")
    return int(not failed), rr, failed
