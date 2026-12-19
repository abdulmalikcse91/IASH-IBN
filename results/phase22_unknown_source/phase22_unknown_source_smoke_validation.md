# Phase 22 Unknown-Source Smoke Validation

Validation status: **PASS**

## Run

- Run ID: `PH22-20260613T090220522441Z-FULL-IASH-IBN-MEDIUM-8SW-20H-R01`
- Topology: `Medium-8SW-20H`
- Defense mode: `full_iash_ibn`
- Run status: `COMPLETED`

## Unknown-source discovery

- Ground-truth attacker host: `h6`
- Ground-truth attacker IP: `10.0.0.21`
- Discovered attacker IP: `10.0.0.21`
- Discovery success: `True`
- Discovery method: `rule`
- Discovery confidence: `0.95`
- Discovery latency: `723.977289 ms`

## Closed-loop recovery

- Detection success: `True`
- Mitigation success: `True`
- Assurance success: `True`
- Assurance checks: `6/6`
- Residual risk: `0.000000`

## Assurance checks

{
  "all_expected_switches_connected": true,
  "attacker_cannot_reach_target": true,
  "discovered_source_matches_ground_truth": true,
  "intended_openflow_rule_present": true,
  "legitimate_service_reachable": true,
  "malicious_flow_blocked_or_removed": true
}
