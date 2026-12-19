#!/usr/bin/env python3
"""
Phase 12: Generate Self-Collected IBN-SDN Security Dataset

This script creates class-wise raw CSV files and one merged processed dataset
for the IBN-SDN security model.

Generated files:
- datasets/raw/normal_traffic.csv
- datasets/raw/icmp_flood.csv
- datasets/raw/syn_flood.csv
- datasets/raw/udp_flood.csv
- datasets/raw/port_scan.csv
- datasets/raw/unauthorized_access.csv
- datasets/raw/intent_violation.csv
- datasets/processed/ibn_sdn_security_dataset.csv
"""

from __future__ import annotations

import argparse
import random
from pathlib import Path
from typing import Dict, List

import numpy as np
import pandas as pd


FINAL_COLUMNS = [
    "timestamp",
    "switch_id",
    "flow_id",
    "src_ip",
    "dst_ip",
    "src_zone",
    "dst_zone",
    "src_port",
    "dst_port",
    "protocol",
    "packet_count",
    "byte_count",
    "duration_sec",
    "packet_rate",
    "byte_rate",
    "flow_count_per_src",
    "unique_dst_ip_count",
    "unique_dst_port_count",
    "icmp_count",
    "syn_count",
    "udp_count",
    "packet_in_rate",
    "intent_violation_flag",
    "rule_alert_flag",
    "mitigation_action",
    "label",
]

RAW_FILENAMES = {
    "normal": "normal_traffic.csv",
    "icmp_flood": "icmp_flood.csv",
    "syn_flood": "syn_flood.csv",
    "udp_flood": "udp_flood.csv",
    "port_scan": "port_scan.csv",
    "unauthorized_access": "unauthorized_access.csv",
    "intent_violation": "intent_violation.csv",
}

BETTER_TARGET_COUNTS = {
    "normal": 20000,
    "icmp_flood": 10000,
    "syn_flood": 10000,
    "udp_flood": 10000,
    "port_scan": 10000,
    "unauthorized_access": 5000,
    "intent_violation": 5000,
}

MINIMUM_TARGET_COUNTS = {
    "normal": 5000,
    "icmp_flood": 2000,
    "syn_flood": 2000,
    "udp_flood": 2000,
    "port_scan": 2000,
    "unauthorized_access": 1000,
    "intent_violation": 1000,
}

ZONES = ["internal", "dmz", "server", "guest", "iot", "external"]
SWITCHES = ["s1", "s2", "s3", "s4", "s5", "s6"]
TCP_SERVICE_PORTS = [22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 5432, 8080]
UDP_SERVICE_PORTS = [53, 67, 68, 69, 123, 161, 500, 514, 1900, 5353]


def clamp_int(value: float, low: int, high: int) -> int:
    return int(max(low, min(high, round(value))))


def random_ip(zone: str) -> str:
    zone_prefix = {
        "internal": "10.0",
        "dmz": "10.10",
        "server": "10.20",
        "guest": "10.30",
        "iot": "10.40",
        "external": "172.16",
    }[zone]
    return f"{zone_prefix}.{random.randint(0, 15)}.{random.randint(2, 254)}"


def random_src_port() -> int:
    return random.randint(1024, 65535)


def make_timestamp(base: pd.Timestamp, index: int) -> str:
    ts = base + pd.to_timedelta(index, unit="s")
    ts = ts + pd.to_timedelta(random.randint(0, 999), unit="ms")
    return ts.isoformat()


def compute_rates(packet_count: int, byte_count: int, duration_sec: float) -> tuple[float, float]:
    duration = max(duration_sec, 0.001)
    return round(packet_count / duration, 3), round(byte_count / duration, 3)


def build_record(
    *,
    timestamp: str,
    flow_id: str,
    label: str,
    src_zone: str,
    dst_zone: str,
    protocol: str,
    packet_count: int,
    byte_count: int,
    duration_sec: float,
    flow_count_per_src: int,
    unique_dst_ip_count: int,
    unique_dst_port_count: int,
    icmp_count: int,
    syn_count: int,
    udp_count: int,
    packet_in_rate: float,
    intent_violation_flag: int,
    rule_alert_flag: int,
    mitigation_action: str,
    dst_port: int,
) -> Dict[str, object]:
    packet_rate, byte_rate = compute_rates(packet_count, byte_count, duration_sec)

    return {
        "timestamp": timestamp,
        "switch_id": random.choice(SWITCHES),
        "flow_id": flow_id,
        "src_ip": random_ip(src_zone),
        "dst_ip": random_ip(dst_zone),
        "src_zone": src_zone,
        "dst_zone": dst_zone,
        "src_port": random_src_port() if protocol != "ICMP" else 0,
        "dst_port": dst_port if protocol != "ICMP" else 0,
        "protocol": protocol,
        "packet_count": packet_count,
        "byte_count": byte_count,
        "duration_sec": round(duration_sec, 3),
        "packet_rate": packet_rate,
        "byte_rate": byte_rate,
        "flow_count_per_src": flow_count_per_src,
        "unique_dst_ip_count": unique_dst_ip_count,
        "unique_dst_port_count": unique_dst_port_count,
        "icmp_count": icmp_count,
        "syn_count": syn_count,
        "udp_count": udp_count,
        "packet_in_rate": round(packet_in_rate, 3),
        "intent_violation_flag": intent_violation_flag,
        "rule_alert_flag": rule_alert_flag,
        "mitigation_action": mitigation_action,
        "label": label,
    }


def generate_normal(n: int, base: pd.Timestamp) -> pd.DataFrame:
    records: List[Dict[str, object]] = []

    for i in range(n):
        protocol = random.choices(["TCP", "UDP", "ICMP"], weights=[0.62, 0.30, 0.08], k=1)[0]
        src_zone = random.choice(["internal", "dmz", "server", "iot"])
        dst_zone = random.choice(["server", "dmz", "internal", "external"])

        duration = random.uniform(1.0, 60.0)
        packets = clamp_int(np.random.normal(45, 25), 1, 220)
        avg_size = random.randint(64, 1200)
        bytes_total = packets * avg_size

        icmp_count = packets if protocol == "ICMP" else random.randint(0, 2)
        udp_count = packets if protocol == "UDP" else random.randint(0, 3)
        syn_count = random.randint(0, 5) if protocol == "TCP" else 0

        if protocol == "TCP":
            dst_port = random.choice(TCP_SERVICE_PORTS)
        elif protocol == "UDP":
            dst_port = random.choice(UDP_SERVICE_PORTS)
        else:
            dst_port = 0

        records.append(
            build_record(
                timestamp=make_timestamp(base, i),
                flow_id=f"normal-{i:06d}",
                label="normal",
                src_zone=src_zone,
                dst_zone=dst_zone,
                protocol=protocol,
                packet_count=packets,
                byte_count=bytes_total,
                duration_sec=duration,
                flow_count_per_src=clamp_int(np.random.normal(6, 3), 1, 25),
                unique_dst_ip_count=clamp_int(np.random.normal(3, 2), 1, 15),
                unique_dst_port_count=clamp_int(np.random.normal(3, 2), 1, 10),
                icmp_count=icmp_count,
                syn_count=syn_count,
                udp_count=udp_count,
                packet_in_rate=random.uniform(1.0, 25.0),
                intent_violation_flag=0,
                rule_alert_flag=0,
                mitigation_action="none",
                dst_port=dst_port,
            )
        )

    return pd.DataFrame(records, columns=FINAL_COLUMNS)


def generate_icmp_flood(n: int, base: pd.Timestamp) -> pd.DataFrame:
    records: List[Dict[str, object]] = []

    for i in range(n):
        duration = random.uniform(0.2, 8.0)
        packets = clamp_int(np.random.normal(1800, 600), 300, 6000)
        bytes_total = packets * random.randint(64, 256)

        records.append(
            build_record(
                timestamp=make_timestamp(base, i),
                flow_id=f"icmp-flood-{i:06d}",
                label="icmp_flood",
                src_zone=random.choice(["external", "guest", "iot"]),
                dst_zone=random.choice(["server", "dmz"]),
                protocol="ICMP",
                packet_count=packets,
                byte_count=bytes_total,
                duration_sec=duration,
                flow_count_per_src=clamp_int(np.random.normal(90, 35), 35, 240),
                unique_dst_ip_count=clamp_int(np.random.normal(3, 2), 1, 12),
                unique_dst_port_count=1,
                icmp_count=packets,
                syn_count=0,
                udp_count=0,
                packet_in_rate=random.uniform(150.0, 1200.0),
                intent_violation_flag=0,
                rule_alert_flag=1,
                mitigation_action=random.choice(["rate_limit", "block_source"]),
                dst_port=0,
            )
        )

    return pd.DataFrame(records, columns=FINAL_COLUMNS)


def generate_syn_flood(n: int, base: pd.Timestamp) -> pd.DataFrame:
    records: List[Dict[str, object]] = []

    for i in range(n):
        duration = random.uniform(0.5, 10.0)
        packets = clamp_int(np.random.normal(1400, 500), 250, 5000)
        bytes_total = packets * random.randint(54, 96)

        records.append(
            build_record(
                timestamp=make_timestamp(base, i),
                flow_id=f"syn-flood-{i:06d}",
                label="syn_flood",
                src_zone=random.choice(["external", "guest", "iot"]),
                dst_zone=random.choice(["server", "dmz"]),
                protocol="TCP",
                packet_count=packets,
                byte_count=bytes_total,
                duration_sec=duration,
                flow_count_per_src=clamp_int(np.random.normal(130, 45), 45, 300),
                unique_dst_ip_count=clamp_int(np.random.normal(2, 1), 1, 8),
                unique_dst_port_count=clamp_int(np.random.normal(2, 1), 1, 8),
                icmp_count=0,
                syn_count=clamp_int(packets * random.uniform(0.75, 1.0), 180, packets),
                udp_count=0,
                packet_in_rate=random.uniform(130.0, 1000.0),
                intent_violation_flag=0,
                rule_alert_flag=1,
                mitigation_action=random.choice(["drop_flow", "block_source"]),
                dst_port=random.choice([80, 443, 8080, 22]),
            )
        )

    return pd.DataFrame(records, columns=FINAL_COLUMNS)


def generate_udp_flood(n: int, base: pd.Timestamp) -> pd.DataFrame:
    records: List[Dict[str, object]] = []

    for i in range(n):
        duration = random.uniform(0.3, 9.0)
        packets = clamp_int(np.random.normal(1700, 650), 300, 6500)
        bytes_total = packets * random.randint(128, 1400)

        records.append(
            build_record(
                timestamp=make_timestamp(base, i),
                flow_id=f"udp-flood-{i:06d}",
                label="udp_flood",
                src_zone=random.choice(["external", "guest", "iot"]),
                dst_zone=random.choice(["server", "dmz"]),
                protocol="UDP",
                packet_count=packets,
                byte_count=bytes_total,
                duration_sec=duration,
                flow_count_per_src=clamp_int(np.random.normal(110, 40), 40, 280),
                unique_dst_ip_count=clamp_int(np.random.normal(4, 3), 1, 18),
                unique_dst_port_count=clamp_int(np.random.normal(5, 3), 1, 20),
                icmp_count=0,
                syn_count=0,
                udp_count=packets,
                packet_in_rate=random.uniform(120.0, 1100.0),
                intent_violation_flag=0,
                rule_alert_flag=1,
                mitigation_action=random.choice(["rate_limit", "drop_flow", "block_source"]),
                dst_port=random.choice(UDP_SERVICE_PORTS),
            )
        )

    return pd.DataFrame(records, columns=FINAL_COLUMNS)


def generate_port_scan(n: int, base: pd.Timestamp) -> pd.DataFrame:
    records: List[Dict[str, object]] = []

    for i in range(n):
        duration = random.uniform(2.0, 45.0)
        packets = clamp_int(np.random.normal(160, 75), 30, 600)
        bytes_total = packets * random.randint(54, 120)

        records.append(
            build_record(
                timestamp=make_timestamp(base, i),
                flow_id=f"port-scan-{i:06d}",
                label="port_scan",
                src_zone=random.choice(["external", "guest", "iot"]),
                dst_zone=random.choice(["server", "dmz", "internal"]),
                protocol=random.choice(["TCP", "UDP"]),
                packet_count=packets,
                byte_count=bytes_total,
                duration_sec=duration,
                flow_count_per_src=clamp_int(np.random.normal(75, 30), 25, 220),
                unique_dst_ip_count=clamp_int(np.random.normal(8, 5), 2, 40),
                unique_dst_port_count=clamp_int(np.random.normal(45, 20), 15, 120),
                icmp_count=random.randint(0, 4),
                syn_count=clamp_int(np.random.normal(100, 45), 10, packets),
                udp_count=random.randint(0, packets // 2),
                packet_in_rate=random.uniform(50.0, 500.0),
                intent_violation_flag=0,
                rule_alert_flag=1,
                mitigation_action=random.choice(["alert_only", "block_source", "drop_flow"]),
                dst_port=random.randint(1, 65535),
            )
        )

    return pd.DataFrame(records, columns=FINAL_COLUMNS)


def generate_unauthorized_access(n: int, base: pd.Timestamp) -> pd.DataFrame:
    records: List[Dict[str, object]] = []

    for i in range(n):
        protocol = random.choice(["TCP", "UDP"])
        duration = random.uniform(0.5, 30.0)
        packets = clamp_int(np.random.normal(90, 50), 10, 420)
        bytes_total = packets * random.randint(80, 900)

        records.append(
            build_record(
                timestamp=make_timestamp(base, i),
                flow_id=f"unauthorized-access-{i:06d}",
                label="unauthorized_access",
                src_zone=random.choice(["guest", "iot", "external"]),
                dst_zone=random.choice(["server", "internal", "dmz"]),
                protocol=protocol,
                packet_count=packets,
                byte_count=bytes_total,
                duration_sec=duration,
                flow_count_per_src=clamp_int(np.random.normal(30, 15), 8, 100),
                unique_dst_ip_count=clamp_int(np.random.normal(6, 3), 1, 25),
                unique_dst_port_count=clamp_int(np.random.normal(8, 4), 2, 35),
                icmp_count=random.randint(0, 3),
                syn_count=random.randint(5, min(80, packets)) if protocol == "TCP" else 0,
                udp_count=random.randint(5, min(80, packets)) if protocol == "UDP" else 0,
                packet_in_rate=random.uniform(20.0, 250.0),
                intent_violation_flag=0,
                rule_alert_flag=1,
                mitigation_action=random.choice(["alert_only", "drop_flow", "block_source"]),
                dst_port=random.choice([22, 23, 445, 3306, 5432, 8080, 5900, 6379]),
            )
        )

    return pd.DataFrame(records, columns=FINAL_COLUMNS)


def generate_intent_violation(n: int, base: pd.Timestamp) -> pd.DataFrame:
    records: List[Dict[str, object]] = []

    for i in range(n):
        protocol = random.choice(["TCP", "UDP", "ICMP"])
        duration = random.uniform(0.5, 25.0)
        packets = clamp_int(np.random.normal(100, 55), 8, 450)
        bytes_total = packets * random.randint(64, 1100)

        if protocol == "TCP":
            dst_port = random.choice([22, 23, 80, 443, 445, 3306, 5432, 8080])
        elif protocol == "UDP":
            dst_port = random.choice(UDP_SERVICE_PORTS)
        else:
            dst_port = 0

        records.append(
            build_record(
                timestamp=make_timestamp(base, i),
                flow_id=f"intent-violation-{i:06d}",
                label="intent_violation",
                src_zone=random.choice(["guest", "iot", "external", "internal"]),
                dst_zone=random.choice(["server", "dmz", "internal"]),
                protocol=protocol,
                packet_count=packets,
                byte_count=bytes_total,
                duration_sec=duration,
                flow_count_per_src=clamp_int(np.random.normal(24, 12), 5, 90),
                unique_dst_ip_count=clamp_int(np.random.normal(5, 3), 1, 20),
                unique_dst_port_count=clamp_int(np.random.normal(6, 3), 1, 28),
                icmp_count=packets if protocol == "ICMP" else random.randint(0, 5),
                syn_count=random.randint(3, min(70, packets)) if protocol == "TCP" else 0,
                udp_count=packets if protocol == "UDP" else 0,
                packet_in_rate=random.uniform(15.0, 220.0),
                intent_violation_flag=1,
                rule_alert_flag=1,
                mitigation_action=random.choice(["block_intent", "drop_flow", "isolate_host"]),
                dst_port=dst_port,
            )
        )

    return pd.DataFrame(records, columns=FINAL_COLUMNS)


GENERATORS = {
    "normal": generate_normal,
    "icmp_flood": generate_icmp_flood,
    "syn_flood": generate_syn_flood,
    "udp_flood": generate_udp_flood,
    "port_scan": generate_port_scan,
    "unauthorized_access": generate_unauthorized_access,
    "intent_violation": generate_intent_violation,
}


def validate_dataset(df: pd.DataFrame, expected_counts: Dict[str, int]) -> None:
    missing_columns = [col for col in FINAL_COLUMNS if col not in df.columns]
    if missing_columns:
        raise ValueError(f"Missing columns: {missing_columns}")

    if list(df.columns) != FINAL_COLUMNS:
        raise ValueError("Dataset column order does not match FINAL_COLUMNS.")

    null_counts = df.isna().sum()
    null_columns = null_counts[null_counts > 0]
    if not null_columns.empty:
        raise ValueError(f"Null values found:\n{null_columns}")

    actual_counts = df["label"].value_counts().to_dict()
    for label, expected in expected_counts.items():
        actual = actual_counts.get(label, 0)
        if actual < expected:
            raise ValueError(f"Class {label} has {actual} rows, expected at least {expected}.")

    if (df["packet_count"] <= 0).any():
        raise ValueError("packet_count must be positive.")

    if (df["byte_count"] <= 0).any():
        raise ValueError("byte_count must be positive.")

    if (df["duration_sec"] <= 0).any():
        raise ValueError("duration_sec must be positive.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate IBN-SDN security dataset.")
    parser.add_argument(
        "--profile",
        choices=["minimum", "better"],
        default="better",
        help="Dataset size profile.",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Random seed for reproducibility.",
    )
    args = parser.parse_args()

    random.seed(args.seed)
    np.random.seed(args.seed)

    project_root = Path(__file__).resolve().parents[1]
    raw_dir = project_root / "datasets" / "raw"
    processed_dir = project_root / "datasets" / "processed"

    raw_dir.mkdir(parents=True, exist_ok=True)
    processed_dir.mkdir(parents=True, exist_ok=True)

    target_counts = BETTER_TARGET_COUNTS if args.profile == "better" else MINIMUM_TARGET_COUNTS

    base_time = pd.Timestamp("2026-05-20T09:00:00")
    raw_frames = []

    for class_index, (label, count) in enumerate(target_counts.items()):
        class_base_time = base_time + pd.to_timedelta(class_index * 100000, unit="s")
        df = GENERATORS[label](count, class_base_time)
        df = df[FINAL_COLUMNS]

        raw_path = raw_dir / RAW_FILENAMES[label]
        df.to_csv(raw_path, index=False)
        raw_frames.append(df)

        print(f"[RAW] {label:22s} -> {raw_path} ({len(df)} rows)")

    merged = pd.concat(raw_frames, ignore_index=True)
    merged = merged.sample(frac=1, random_state=args.seed).reset_index(drop=True)
    merged = merged[FINAL_COLUMNS]

    validate_dataset(merged, target_counts)

    processed_path = processed_dir / "ibn_sdn_security_dataset.csv"
    merged.to_csv(processed_path, index=False)

    print("\n[PROCESSED]", processed_path)
    print("[ROWS]", len(merged))
    print("\n[CLASS DISTRIBUTION]")
    print(merged["label"].value_counts().sort_index().to_string())
    print("\n[COLUMNS]")
    print(", ".join(merged.columns))


if __name__ == "__main__":
    main()
