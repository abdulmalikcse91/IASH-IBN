#!/usr/bin/env python3
"""Phase 18 Scenario S1: Normal SDN, no attack and no defense."""

from phase18_common import run_scenario_from_cli


def main() -> None:
    run_scenario_from_cli(
        description="Phase 18 S1 Normal SDN",
        scenario_id="S1",
        scenario_name="Normal SDN",
        attack_present=False,
        detection_enabled=False,
        mitigation_enabled=False,
        assurance_enabled=False,
    )


if __name__ == "__main__":
    main()
