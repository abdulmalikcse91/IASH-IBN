#!/usr/bin/env python3
"""Phase 18 Scenario S4: Detection, mitigation, and assurance."""

from phase18_common import run_scenario_from_cli


def main() -> None:
    run_scenario_from_cli(
        description="Phase 18 S4 Full defense",
        scenario_id="S4",
        scenario_name="Full defense",
        attack_present=True,
        detection_enabled=True,
        mitigation_enabled=True,
        assurance_enabled=True,
    )


if __name__ == "__main__":
    main()
