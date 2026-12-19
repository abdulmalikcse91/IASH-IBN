# Phase 9: Generate Attack Traffic

Goal: generate repeatable attack scenarios for the IBN-SDN security model.

Implemented scripts:
- attacks/run_icmp_flood.sh
- attacks/run_syn_flood.sh
- attacks/run_udp_flood.sh
- attacks/run_port_scan.sh
- attacks/run_unauthorized_access.sh
- attacks/common_attack_utils.sh

Default attacks:
- ICMP flood: h6 to h3, target IP 10.0.2.10
- SYN flood: h6 to h3, target IP 10.0.2.10, target port 80
- UDP flood: h6 to h3, target IP 10.0.2.10, target port 53
- Port scan: h6 to h3, target IP 10.0.2.10, ports 1-1000
- Unauthorized SSH access: h5 to h4, target IP 10.0.2.20, target port 22

Mininet commands:
- h6 bash attacks/run_icmp_flood.sh
- h6 bash attacks/run_syn_flood.sh
- h6 bash attacks/run_udp_flood.sh
- h6 bash attacks/run_port_scan.sh
- h5 bash attacks/run_unauthorized_access.sh

Attack log:
- results/logs/attack_log.csv

Attack log fields:
timestamp, attack_type, source_host, source_ip, target_host, target_ip, target_port, start_time, end_time, notes

Required tools:
- hping3
- nmap
- nc or netcat

Install missing tools:
sudo apt install -y hping3 nmap netcat-openbsd

Safety note:
These scripts are only for the local Mininet research testbed. Do not run flood or scan traffic against external networks.
