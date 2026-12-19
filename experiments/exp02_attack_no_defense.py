#!/usr/bin/env python3
"""Phase 18 Scenario S2: Attack without detection or mitigation."""

from phase18_common import run_scenario_from_cli


def main() -> None:
    run_scenario_from_cli(
        description="Phase 18 S2 Attack without defense",
        scenario_id="S2",
        scenario_name="Attack without defense",
        attack_present=True,
        detection_enabled=False,
        mitigation_enabled=False,
        assurance_enabled=False,
    )


if __name__ == "__main__":
    main()
