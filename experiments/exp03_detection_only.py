#!/usr/bin/env python3
"""Phase 18 Scenario S3: Attack detection only, no blocking."""

from phase18_common import run_scenario_from_cli


def main() -> None:
    run_scenario_from_cli(
        description="Phase 18 S3 Detection only",
        scenario_id="S3",
        scenario_name="Detection only",
        attack_present=True,
        detection_enabled=True,
        mitigation_enabled=False,
        assurance_enabled=False,
    )


if __name__ == "__main__":
    main()
