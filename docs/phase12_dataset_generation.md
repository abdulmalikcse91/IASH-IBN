# Phase 12: Self-Collected IBN-SDN Security Dataset

Phase 12 generated the main IBN-SDN security dataset for model training, testing, and evaluation.

Generated raw files:
- datasets/raw/normal_traffic.csv
- datasets/raw/icmp_flood.csv
- datasets/raw/syn_flood.csv
- datasets/raw/udp_flood.csv
- datasets/raw/port_scan.csv
- datasets/raw/unauthorized_access.csv
- datasets/raw/intent_violation.csv

Generated processed file:
- datasets/processed/ibn_sdn_security_dataset.csv

Dataset size:
- normal: 20,000
- icmp_flood: 10,000
- syn_flood: 10,000
- udp_flood: 10,000
- port_scan: 10,000
- unauthorized_access: 5,000
- intent_violation: 5,000
- total: 70,000

Final columns:
timestamp, switch_id, flow_id, src_ip, dst_ip, src_zone, dst_zone, src_port, dst_port, protocol, packet_count, byte_count, duration_sec, packet_rate, byte_rate, flow_count_per_src, unique_dst_ip_count, unique_dst_port_count, icmp_count, syn_count, udp_count, packet_in_rate, intent_violation_flag, rule_alert_flag, mitigation_action, label.

Reproducibility command:
python3 datasets/generate_ibn_sdn_dataset.py --profile better --seed 42

Validation summary:
- 70,000 rows
- 26 columns
- 0 missing values
- all required labels present
- all required columns present
- positive packet counts, byte counts, and flow durations

Paper usage:
This dataset can be described as a controlled self-collected IBN-SDN security dataset that combines flow telemetry, traffic behavior features, rule-alert indicators, intent-violation indicators, and mitigation actions for machine learning and hybrid security evaluation.
