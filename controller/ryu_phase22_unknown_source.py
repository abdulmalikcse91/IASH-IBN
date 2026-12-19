#!/usr/bin/env python3
"""
Instrumented empirical Ryu controller for Phase 22.

This controller provides:
- OpenFlow 1.3 L2 learning-switch forwarding.
- LLDP exclusion from empirical traffic measurements.
- Packet-In, flow-statistics, and port-statistics event logs.
- Leakage-safe online aggregation for the validated 18-feature XGBoost model.
- Hybrid detection using XGBoost, rule-based, and intent-policy branches.
- Live OpenFlow mitigation for drop_flow, block_source, and restore_policy.
- Barrier-confirmed flow-rule installation and mitigation timing.
- Periodic controller CPU and RSS memory sampling with psutil.
- A local Ryu WSGI REST interface for deterministic experiment control.

REST endpoints (default Ryu WSGI port 8080):
    GET  /phase22/health
    GET  /phase22/status
    GET  /phase22/timing
    GET  /phase22/switches
    GET  /phase22/wait/detection?timeout=<seconds>
    GET  /phase22/wait/mitigation?timeout=<seconds>
    POST /phase22/run/start
    POST /phase22/run/reset
    POST /phase22/counters/reset
    POST /phase22/attack/start
    POST /phase22/assurance/start
    POST /phase22/assurance/complete
    POST /phase22/run/end

Run with:
    ryu-manager controller/ryu_phase22_unknown_source.py
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import sys
import threading
import time
import uuid
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Deque, Dict, Iterable, List, Optional, Set, Tuple

import joblib
import pandas as pd
import psutil
from webob import Response

from ryu.app.wsgi import ControllerBase, WSGIApplication, route
from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import (
    CONFIG_DISPATCHER,
    DEAD_DISPATCHER,
    MAIN_DISPATCHER,
    set_ev_cls,
)
from ryu.lib import hub
from ryu.lib.packet import ethernet, ether_types, icmp, ipv4, packet, tcp, udp
from ryu.ofproto import ofproto_v1_3


PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from detection.rule_detector import RuleBasedDetector
from intent.intent_validator import IntentPolicyValidator


APP_INSTANCE_NAME = "phase22_unknown_source_app"
REST_BASE = "/phase22"

RESULT_ROOT = PROJECT_ROOT / "results" / "phase22_unknown_source"
EVENT_DIR = RESULT_ROOT / "controller_events"
CONFIG_DIR = RESULT_ROOT / "config"

MODEL_PATH = PROJECT_ROOT / "models" / "ml_revision" / "xgboost_pipeline.joblib"
POLICY_PATH = CONFIG_DIR / "phase22_unknown_source_policy.json"

PACKET_IN_FILE = EVENT_DIR / "packet_in_events.csv"
FLOW_STATS_FILE = EVENT_DIR / "flow_stats_events.csv"
PORT_STATS_FILE = EVENT_DIR / "port_stats_events.csv"
DETECTION_FILE = EVENT_DIR / "detection_events.csv"
FLOW_RULE_FILE = EVENT_DIR / "flow_rule_events.csv"
MITIGATION_FILE = EVENT_DIR / "mitigation_events.csv"
RESOURCE_FILE = EVENT_DIR / "resource_samples.csv"
STATUS_FILE = EVENT_DIR / "controller_status.json"
INTERNAL_RULE_FILE = EVENT_DIR / "_rule_branch_internal.csv"
INTERNAL_INTENT_FILE = EVENT_DIR / "_intent_branch_internal.csv"

EXPECTED_FEATURES = [
    "switch_id",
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
]

CONTEXT_FIELDS = ["run_id", "topology", "repetition", "timestamp"]

PACKET_IN_FIELDS = CONTEXT_FIELDS + [
    "monotonic_timestamp",
    "attack_event_id",
    "switch_id",
    "in_port",
    "src_mac",
    "dst_mac",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol",
    "tcp_flags",
    "packet_len",
    "is_protected_target_candidate",
]

FLOW_STATS_FIELDS = CONTEXT_FIELDS + [
    "monotonic_timestamp",
    "attack_event_id",
    "switch_id",
    "flow_id",
    "src_ip",
    "dst_ip",
    "src_zone",
    "dst_zone",
    "src_port",
    "dst_port",
    "protocol",
    "tcp_flags",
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
    "priority",
    "in_port",
    "out_port",
    "is_mitigation_rule",
]

PORT_STATS_FIELDS = CONTEXT_FIELDS + [
    "monotonic_timestamp",
    "switch_id",
    "port_no",
    "rx_packets",
    "tx_packets",
    "rx_bytes",
    "tx_bytes",
    "rx_errors",
    "tx_errors",
    "duration_sec",
]

DETECTION_FIELDS = CONTEXT_FIELDS + [
    "monotonic_timestamp",
    "attack_event_id",
    "flow_id",
    "switch_id",
    "src_ip",
    "dst_ip",
    "protocol",
    "dst_port",
    "intent_violation",
    "rule_prediction",
    "rule_reason",
    "ml_prediction",
    "ml_probability",
    "final_prediction",
    "confidence",
    "recommended_action",
    "first_malicious_event_timestamp",
    "detection_timestamp",
    "detection_latency_ms",
    "discovery_accepted",
    "discovered_attacker_ip",
    "discovery_method",
]

FLOW_RULE_FIELDS = CONTEXT_FIELDS + [
    "monotonic_timestamp",
    "attack_event_id",
    "operation_id",
    "flow_rule_id",
    "switch_id",
    "mitigation_action",
    "openflow_command",
    "flow_mod_count",
    "match_json",
    "priority",
    "xid",
    "flow_mod_send_timestamp",
    "barrier_reply_timestamp",
    "flow_rule_installation_time_ms",
    "status",
]

MITIGATION_FIELDS = CONTEXT_FIELDS + [
    "monotonic_timestamp",
    "attack_event_id",
    "operation_id",
    "src_ip",
    "dst_ip",
    "threat_type",
    "action_taken",
    "switches_targeted",
    "barriers_expected",
    "barriers_received",
    "detection_timestamp",
    "mitigation_decision_timestamp",
    "flow_mod_send_timestamp",
    "barrier_reply_timestamp",
    "flow_rule_installation_time_ms",
    "mitigation_response_time_ms",
    "status",
    "failure_reason",
]

RESOURCE_FIELDS = CONTEXT_FIELDS + [
    "monotonic_timestamp",
    "cpu_percent",
    "rss_memory_mb",
    "thread_count",
    "connected_switches",
]


class CSVEventWriter:
    """Thread-safe append-only CSV writer with header validation."""

    def __init__(self) -> None:
        self._lock = threading.RLock()

    def ensure(self, path: Path, fieldnames: List[str]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            if not path.exists():
                with path.open("w", newline="", encoding="utf-8") as file_obj:
                    csv.DictWriter(file_obj, fieldnames=fieldnames).writeheader()
                return

            with path.open("r", newline="", encoding="utf-8") as file_obj:
                reader = csv.reader(file_obj)
                current_header = next(reader, [])

            if current_header != fieldnames:
                raise RuntimeError(
                    f"CSV header mismatch for {path}. "
                    f"Expected {fieldnames}, found {current_header}."
                )

    def append(self, path: Path, fieldnames: List[str], row: Dict[str, Any]) -> None:
        self.ensure(path, fieldnames)
        clean_row = {field: row.get(field, "") for field in fieldnames}
        with self._lock:
            with path.open("a", newline="", encoding="utf-8") as file_obj:
                writer = csv.DictWriter(file_obj, fieldnames=fieldnames)
                writer.writerow(clean_row)



DEFENSE_MODES = {
    "no_defense",
    "detection_only",
    "rule_only",
    "ml_only",
    "hybrid_no_assurance",
    "full_iash_ibn",
}

DETECTION_MODES = DEFENSE_MODES - {
    "no_defense",
}

MITIGATION_MODES = {
    "rule_only",
    "ml_only",
    "hybrid_no_assurance",
    "full_iash_ibn",
}

ASSURANCE_MODES = {
    "full_iash_ibn",
}


class Phase22UnknownSourceRyu(app_manager.RyuApp):
    """OpenFlow 1.3 empirical controller with instrumentation and REST control."""

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]
    _CONTEXTS = {"wsgi": WSGIApplication}

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)

        EVENT_DIR.mkdir(parents=True, exist_ok=True)
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)

        self._lock = threading.RLock()
        self.csv_writer = CSVEventWriter()
        self._ensure_event_files()

        self.datapaths: Dict[int, Any] = {}
        self.mac_to_port: Dict[int, Dict[str, int]] = defaultdict(dict)
        self.previous_flow_stats: Dict[Tuple[int, str], Tuple[float, int, int]] = {}
        self.flow_metadata: Dict[str, Dict[str, Any]] = {}
        self.source_window: Dict[str, Deque[Dict[str, Any]]] = defaultdict(deque)
        self.pending_barriers: Dict[Tuple[int, int], Dict[str, Any]] = {}
        self.operations: Dict[str, Dict[str, Any]] = {}
        self.mitigated_keys: Set[str] = set()

        self.policy = self._load_json(POLICY_PATH)
        self.model = self._load_and_validate_model(MODEL_PATH)
        self.model_sha256 = self._sha256(MODEL_PATH)

        detection_cfg = self.policy.get("detection", {})
        self.stats_interval_sec = float(
            os.getenv(
                "PHASE22_STATS_INTERVAL",
                detection_cfg.get("flow_stats_interval_sec", 1.0),
            )
        )
        self.resource_interval_sec = float(
            os.getenv("PHASE22_RESOURCE_INTERVAL", "1.0")
        )
        self.observation_window_sec = float(
            detection_cfg.get("observation_window_sec", 2.0)
        )
        self.ml_threshold = float(
            detection_cfg.get("ml_attack_probability_threshold", 0.5)
        )
        self.mitigation_priority = int(
            self.policy.get("openflow", {}).get("mitigation_flow_priority", 500)
        )
        self.learning_priority = int(
            self.policy.get("openflow", {}).get("learning_flow_priority", 10)
        )

        restricted_rules = self._build_restricted_rules(self.policy)
        self.rule_detector = RuleBasedDetector(
            icmp_rate_threshold=max(
                1,
                int(detection_cfg.get("icmp_packet_rate_threshold", 100)),
            ),
            syn_rate_threshold=max(
                1,
                int(detection_cfg.get("syn_packet_rate_threshold", 80)),
            ),
            udp_rate_threshold=max(
                1,
                int(detection_cfg.get("udp_packet_rate_threshold", 120)),
            ),
            port_scan_threshold=max(
                1,
                int(detection_cfg.get("unique_destination_port_threshold", 20)),
            ),
            window_seconds=max(1, int(round(self.observation_window_sec))),
            restricted_rules=restricted_rules,
            alert_log_path=str(INTERNAL_RULE_FILE),
        )
        self.intent_validator = IntentPolicyValidator(
            policy_file=str(POLICY_PATH),
            log_file=str(INTERNAL_INTENT_FILE),
        )

        self.process = psutil.Process(os.getpid())
        self.process.cpu_percent(interval=None)

        self.run_state = self._new_run_state()

        wsgi = kwargs["wsgi"]
        wsgi.register(
            Phase22RestController,
            {APP_INSTANCE_NAME: self},
        )

        self.monitor_thread = hub.spawn(self._monitor_loop)
        self.resource_thread = hub.spawn(self._resource_loop)

        self._write_status_file()
        self.logger.info("Phase 22 empirical Ryu controller initialized")
        self.logger.info("Model: %s", MODEL_PATH)
        self.logger.info("Model SHA-256: %s", self.model_sha256)
        self.logger.info("Policy: %s", POLICY_PATH)
        self.logger.info("REST base: %s", REST_BASE)

    # ------------------------------------------------------------------
    # Initialization and shared helpers
    # ------------------------------------------------------------------

    def _ensure_event_files(self) -> None:
        for path, fields in [
            (PACKET_IN_FILE, PACKET_IN_FIELDS),
            (FLOW_STATS_FILE, FLOW_STATS_FIELDS),
            (PORT_STATS_FILE, PORT_STATS_FIELDS),
            (DETECTION_FILE, DETECTION_FIELDS),
            (FLOW_RULE_FILE, FLOW_RULE_FIELDS),
            (MITIGATION_FILE, MITIGATION_FIELDS),
            (RESOURCE_FILE, RESOURCE_FIELDS),
        ]:
            self.csv_writer.ensure(path, fields)

    @staticmethod
    def _load_json(path: Path) -> Dict[str, Any]:
        if not path.is_file():
            raise FileNotFoundError(f"Required JSON file not found: {path}")
        with path.open("r", encoding="utf-8") as file_obj:
            value = json.load(file_obj)
        if not isinstance(value, dict):
            raise ValueError(f"Expected a JSON object in {path}")
        return value

    @staticmethod
    def _sha256(path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as file_obj:
            for chunk in iter(lambda: file_obj.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()

    @staticmethod
    def _wall_time() -> float:
        return time.time()

    @staticmethod
    def _monotonic() -> float:
        return time.monotonic()

    @staticmethod
    def _iso(timestamp: Optional[float] = None) -> str:
        value = time.time() if timestamp is None else timestamp
        return datetime.fromtimestamp(value, tz=timezone.utc).isoformat(
            timespec="microseconds"
        )

    @staticmethod
    def _json_safe(value: Any) -> Any:
        if isinstance(value, dict):
            return {str(k): Phase22UnknownSourceRyu._json_safe(v) for k, v in value.items()}
        if isinstance(value, (list, tuple, set, deque)):
            return [Phase22UnknownSourceRyu._json_safe(v) for v in value]
        if isinstance(value, Path):
            return str(value)
        if isinstance(value, (str, int, float, bool)) or value is None:
            return value
        return str(value)

    def _context(self, wall_time: Optional[float] = None) -> Dict[str, Any]:
        with self._lock:
            return {
                "run_id": self.run_state.get("run_id", "UNSET"),
                "topology": self.run_state.get("topology", "UNSET"),
                "repetition": self.run_state.get("repetition", 0),
                "timestamp": self._iso(wall_time),
            }

    def _new_run_state(self) -> Dict[str, Any]:
        return {
            "controller_ready": True,
            "model_valid": True,
            "model_path": str(MODEL_PATH.relative_to(PROJECT_ROOT)),
            "model_sha256": getattr(self, "model_sha256", ""),
            "feature_count": len(EXPECTED_FEATURES),
            "feature_schema": list(EXPECTED_FEATURES),
            "run_status": "IDLE",
            "defense_mode": "full_iash_ibn",
            "detection_enabled": True,
            "mitigation_enabled": True,
            "assurance_enabled": True,
            "run_id": "UNSET",
            "topology": "UNSET",
            "repetition": 0,
            "expected_switches": 0,
            "observation_duration_sec": 0.0,
            "measurement_window_start_timestamp": None,
            "measurement_window_start_monotonic": None,
            "measurement_window_end_timestamp": None,
            "measurement_window_end_monotonic": None,
            "packet_in_count": 0,
            "controller_packet_in_rate": 0.0,
            "attack_event_id": "",
            "attack_type": "",
            "attacker_ip": "",
            "target_ip": self._stable_role_ip("protected_server", "10.0.0.100"),
            "discovered_attacker_ip": "",
            "discovered_flow_id": "",
            "discovery_method": "",
            "discovery_confidence": 0.0,
            "discovery_timestamp": None,
            "discovery_monotonic": None,
            "attack_start_timestamp": None,
            "attack_start_monotonic": None,
            "first_malicious_event_timestamp": None,
            "first_malicious_event_monotonic": None,
            "detection_timestamp": None,
            "detection_monotonic": None,
            "mitigation_decision_timestamp": None,
            "mitigation_decision_monotonic": None,
            "flow_mod_send_timestamp": None,
            "flow_mod_send_monotonic": None,
            "barrier_reply_timestamp": None,
            "barrier_reply_monotonic": None,
            "assurance_start_timestamp": None,
            "assurance_start_monotonic": None,
            "assurance_success_timestamp": None,
            "assurance_success_monotonic": None,
            "detection_latency_ms": None,
            "flow_rule_installation_time_ms": None,
            "mitigation_response_time_ms": None,
            "recovery_time_ms": None,
            "detection_confirmed": False,
            "mitigation_confirmed": False,
            "assurance_success": None,
            "assurance_checks": {},
            "last_detection": None,
            "last_mitigation": None,
            "failure_reason": "",
        }

    def _stable_role_ip(self, role: str, default: str) -> str:
        try:
            return str(self.policy["stable_roles"][role]["ip"])
        except Exception:
            return default

    def _load_and_validate_model(self, path: Path) -> Any:
        if not path.is_file():
            raise FileNotFoundError(f"Required model not found: {path}")

        pipeline = joblib.load(path)
        actual_features = list(getattr(pipeline, "feature_names_in_", []))
        if actual_features != EXPECTED_FEATURES:
            raise RuntimeError(
                "Model feature schema mismatch. "
                f"Expected {EXPECTED_FEATURES}, found {actual_features}."
            )

        if not hasattr(pipeline, "named_steps") or not pipeline.named_steps:
            raise RuntimeError("Model artifact is not a fitted Scikit-learn pipeline.")

        final_estimator = list(pipeline.named_steps.values())[-1]
        if final_estimator.__class__.__name__ != "XGBClassifier":
            raise RuntimeError(
                "Final pipeline estimator must be XGBClassifier, found "
                f"{final_estimator.__class__.__name__}."
            )

        if int(getattr(pipeline, "n_features_in_", 0)) != len(EXPECTED_FEATURES):
            raise RuntimeError("Model reports an unexpected input feature count.")

        return pipeline

    @staticmethod
    def _build_restricted_rules(policy: Dict[str, Any]) -> List[Dict[str, Any]]:
        rules: List[Dict[str, Any]] = []
        for item in policy.get("policies", []):
            if str(item.get("rule_type", "")).lower() != "restrict":
                continue
            rules.append(
                {
                    "name": item.get("rule_name", item.get("policy_id", "restrict")),
                    "src_cidr": item.get("src_subnet", "0.0.0.0/0"),
                    "dst_cidr": item.get("dst_subnet", "0.0.0.0/0"),
                    "protocol": (
                        None
                        if str(item.get("protocol", "ANY")).upper() == "ANY"
                        else item.get("protocol")
                    ),
                    "dst_port": (
                        "*"
                        if str(item.get("dst_port", "ANY")).upper() == "ANY"
                        else item.get("dst_port")
                    ),
                    "recommended_action": "BLOCK_SOURCE",
                }
            )
        return rules

    def _write_status_file(self) -> None:
        EVENT_DIR.mkdir(parents=True, exist_ok=True)
        status = self.get_status()
        temporary = STATUS_FILE.with_suffix(".json.tmp")
        temporary.write_text(
            json.dumps(self._json_safe(status), indent=2) + "\n",
            encoding="utf-8",
        )
        temporary.replace(STATUS_FILE)

    # ------------------------------------------------------------------
    # Run-control API methods
    # ------------------------------------------------------------------

    def start_run(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        required = ["run_id", "topology", "repetition", "expected_switches"]
        missing = [key for key in required if payload.get(key) in (None, "")]
        if missing:
            raise ValueError(f"Missing required run fields: {missing}")

        defense_mode = str(
            payload.get(
                "defense_mode",
                "full_iash_ibn",
            )
        ).strip().lower()

        if defense_mode not in DEFENSE_MODES:
            raise ValueError(
                f"Unsupported defense mode: {defense_mode}. "
                f"Expected one of {sorted(DEFENSE_MODES)}."
            )

        with self._lock:
            self.run_state = self._new_run_state()
            self.run_state.update(
                {
                    "run_status": "ACTIVE",
                    "defense_mode": defense_mode,
                    "detection_enabled": defense_mode in DETECTION_MODES,
                    "mitigation_enabled": defense_mode in MITIGATION_MODES,
                    "assurance_enabled": defense_mode in ASSURANCE_MODES,
                    "run_id": str(payload["run_id"]),
                    "topology": str(payload["topology"]),
                    "repetition": int(payload["repetition"]),
                    "expected_switches": int(payload["expected_switches"]),
                    "observation_duration_sec": float(
                        payload.get("observation_duration_sec", 0.0)
                    ),
                    "attacker_ip": "",
                    "target_ip": str(
                        payload.get(
                            "target_ip",
                            self._stable_role_ip("protected_server", "10.0.0.100"),
                        )
                    ),
                    "attack_type": str(payload.get("attack_type", "udp_flood")),
                    "measurement_window_start_timestamp": self._iso(),
                    "measurement_window_start_monotonic": self._monotonic(),
                }
            )
            self.previous_flow_stats.clear()
            self.flow_metadata.clear()
            self.source_window.clear()
            self.pending_barriers.clear()
            self.operations.clear()
            self.mitigated_keys.clear()
            self.mac_to_port.clear()

        self._write_status_file()
        return self.get_status()

    def reset_run(self) -> Dict[str, Any]:
        with self._lock:
            self.run_state = self._new_run_state()
            self.previous_flow_stats.clear()
            self.flow_metadata.clear()
            self.source_window.clear()
            self.pending_barriers.clear()
            self.operations.clear()
            self.mitigated_keys.clear()
            self.mac_to_port.clear()
        self._write_status_file()
        return self.get_status()

    def reset_counters(self) -> Dict[str, Any]:
        now_wall = self._wall_time()
        now_mono = self._monotonic()
        with self._lock:
            if self.run_state.get("run_status") != "ACTIVE":
                raise RuntimeError("A run must be active before resetting counters.")
            preserved = {
                key: self.run_state.get(key)
                for key in [
                    "run_id",
                    "topology",
                    "repetition",
                    "expected_switches",
                    "attacker_ip",
                    "target_ip",
                    "attack_type",
                    "defense_mode",
                    "detection_enabled",
                    "mitigation_enabled",
                    "assurance_enabled",
                    "observation_duration_sec",
                ]
            }
            self.run_state = self._new_run_state()
            self.run_state.update(preserved)
            self.run_state.update(
                {
                    "run_status": "ACTIVE",
                    "measurement_window_start_timestamp": self._iso(now_wall),
                    "measurement_window_start_monotonic": now_mono,
                }
            )
            self.previous_flow_stats.clear()
            self.flow_metadata.clear()
            self.source_window.clear()
            self.pending_barriers.clear()
            self.operations.clear()
            self.mitigated_keys.clear()
            self.mac_to_port.clear()
        self._write_status_file()
        return self.get_status()

    def wait_for_state(self, field: str, timeout_sec: float) -> Dict[str, Any]:
        deadline = self._monotonic() + max(float(timeout_sec), 0.0)
        while self._monotonic() <= deadline:
            status = self.get_status()
            if bool(status.get(field)):
                return {
                    "condition": field,
                    "satisfied": True,
                    "status": status,
                }
            hub.sleep(0.1)
        return {
            "condition": field,
            "satisfied": False,
            "timeout_sec": float(timeout_sec),
            "status": self.get_status(),
        }

    def mark_attack_start(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        now_wall = self._wall_time()
        now_mono = self._monotonic()
        with self._lock:
            if self.run_state["run_status"] != "ACTIVE":
                raise RuntimeError("A run must be active before marking attack start.")
            self.run_state["attack_event_id"] = str(
                payload.get("attack_event_id")
                or f"ATTACK-{uuid.uuid4().hex[:12].upper()}"
            )
            self.run_state["attack_type"] = str(
                payload.get("attack_type", self.run_state.get("attack_type", "udp_flood"))
            )
            self.run_state["target_ip"] = str(
                payload.get("target_ip", self.run_state["target_ip"])
            )
            self.run_state["attack_start_timestamp"] = self._iso(now_wall)
            self.run_state["attack_start_monotonic"] = now_mono
        self._write_status_file()
        return self.get_status()

    def mark_assurance_start(self) -> Dict[str, Any]:
        now_wall = self._wall_time()
        now_mono = self._monotonic()
        with self._lock:
            self.run_state["assurance_start_timestamp"] = self._iso(now_wall)
            self.run_state["assurance_start_monotonic"] = now_mono
        self._write_status_file()
        return self.get_status()

    def complete_assurance(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        now_wall = self._wall_time()
        now_mono = self._monotonic()
        checks = payload.get("checks", {})
        success = bool(payload.get("assurance_success", False))
        with self._lock:
            self.run_state["assurance_checks"] = checks if isinstance(checks, dict) else {}
            self.run_state["assurance_success"] = success
            if success:
                self.run_state["assurance_success_timestamp"] = self._iso(now_wall)
                self.run_state["assurance_success_monotonic"] = now_mono
                attack_start = self.run_state.get("attack_start_monotonic")
                if attack_start is not None:
                    self.run_state["recovery_time_ms"] = round(
                        (now_mono - float(attack_start)) * 1000.0,
                        6,
                    )
        self._write_status_file()
        return self.get_status()

    def end_run(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        now_wall = self._wall_time()
        now_mono = self._monotonic()
        with self._lock:
            self.run_state["measurement_window_end_timestamp"] = self._iso(now_wall)
            self.run_state["measurement_window_end_monotonic"] = now_mono
            start = self.run_state.get("measurement_window_start_monotonic")
            elapsed = max(now_mono - float(start), 1e-9) if start is not None else 0.0
            self.run_state["observation_duration_sec"] = round(elapsed, 6)
            self.run_state["controller_packet_in_rate"] = round(
                self.run_state["packet_in_count"] / elapsed,
                6,
            ) if elapsed > 0 else 0.0
            self.run_state["run_status"] = str(payload.get("run_status", "COMPLETED"))
            self.run_state["failure_reason"] = str(payload.get("failure_reason", ""))
        self._write_status_file()
        return self.get_status()

    def get_status(self) -> Dict[str, Any]:
        with self._lock:
            status = dict(self.run_state)
            connected_ids = sorted(int(value) for value in self.datapaths)
            now_mono = self._monotonic()
            start = status.get("measurement_window_start_monotonic")
            end = status.get("measurement_window_end_monotonic")
            if start is not None:
                elapsed = max((float(end) if end is not None else now_mono) - float(start), 1e-9)
                status["observation_duration_sec"] = round(elapsed, 6)
                status["controller_packet_in_rate"] = round(
                    int(status.get("packet_in_count", 0)) / elapsed,
                    6,
                )
            status.update(
                {
                    "connected_switch_ids": connected_ids,
                    "connected_switches": len(connected_ids),
                    "all_expected_switches_connected": (
                        int(status.get("expected_switches", 0)) > 0
                        and len(connected_ids) == int(status.get("expected_switches", 0))
                    ),
                    "pending_barriers": len(self.pending_barriers),
                    "active_operations": len(
                        [op for op in self.operations.values() if op.get("status") == "PENDING"]
                    ),
                }
            )
            return self._json_safe(status)

    def get_timing(self) -> Dict[str, Any]:
        status = self.get_status()
        keys = [
            "run_id",
            "topology",
            "repetition",
            "attack_event_id",
            "attack_start_timestamp",
            "first_malicious_event_timestamp",
            "detection_timestamp",
            "mitigation_decision_timestamp",
            "flow_mod_send_timestamp",
            "barrier_reply_timestamp",
            "assurance_start_timestamp",
            "assurance_success_timestamp",
            "detection_latency_ms",
            "flow_rule_installation_time_ms",
            "mitigation_response_time_ms",
            "recovery_time_ms",
        ]
        return {key: status.get(key) for key in keys}

    # ------------------------------------------------------------------
    # OpenFlow learning-switch behavior and datapath tracking
    # ------------------------------------------------------------------

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev: Any) -> None:
        datapath = ev.msg.datapath
        parser = datapath.ofproto_parser
        ofproto = datapath.ofproto
        match = parser.OFPMatch()
        actions = [
            parser.OFPActionOutput(
                ofproto.OFPP_CONTROLLER,
                ofproto.OFPCML_NO_BUFFER,
            )
        ]
        self._add_flow(
            datapath=datapath,
            priority=0,
            match=match,
            actions=actions,
            idle_timeout=0,
            hard_timeout=0,
        )
        self.logger.info("Installed table-miss flow on switch %s", datapath.id)

    @set_ev_cls(
        ofp_event.EventOFPStateChange,
        [MAIN_DISPATCHER, DEAD_DISPATCHER],
    )
    def state_change_handler(self, ev: Any) -> None:
        datapath = ev.datapath
        with self._lock:
            if ev.state == MAIN_DISPATCHER:
                self.datapaths[datapath.id] = datapath
                self.logger.info("Registered datapath %s", datapath.id)
            elif ev.state == DEAD_DISPATCHER:
                self.datapaths.pop(datapath.id, None)
                self.mac_to_port.pop(datapath.id, None)
                self.logger.info("Unregistered datapath %s", datapath.id)
        self._write_status_file()

    def _add_flow(
        self,
        datapath: Any,
        priority: int,
        match: Any,
        actions: List[Any],
        buffer_id: Optional[int] = None,
        idle_timeout: int = 120,
        hard_timeout: int = 0,
    ) -> None:
        parser = datapath.ofproto_parser
        ofproto = datapath.ofproto
        instructions = [
            parser.OFPInstructionActions(
                ofproto.OFPIT_APPLY_ACTIONS,
                actions,
            )
        ]
        kwargs: Dict[str, Any] = {
            "datapath": datapath,
            "priority": priority,
            "match": match,
            "instructions": instructions,
            "idle_timeout": idle_timeout,
            "hard_timeout": hard_timeout,
        }
        if buffer_id is not None and buffer_id != ofproto.OFP_NO_BUFFER:
            kwargs["buffer_id"] = buffer_id
        datapath.send_msg(parser.OFPFlowMod(**kwargs))

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev: Any) -> None:
        msg = ev.msg
        datapath = msg.datapath
        parser = datapath.ofproto_parser
        ofproto = datapath.ofproto
        switch_id = int(datapath.id)
        in_port = int(msg.match["in_port"])

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        if eth is None or eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return

        src_mac = eth.src
        dst_mac = eth.dst
        self.mac_to_port[switch_id][src_mac] = in_port
        out_port = self.mac_to_port[switch_id].get(dst_mac, ofproto.OFPP_FLOOD)
        actions = [parser.OFPActionOutput(out_port)]

        parsed = self._parse_packet(pkt)
        now_wall = self._wall_time()
        now_mono = self._monotonic()

        with self._lock:
            if self.run_state.get("run_status") == "ACTIVE":
                self.run_state["packet_in_count"] += 1

        is_protected_target_candidate = self._is_protected_target_candidate(
            parsed.get("src_ip", ""),
            parsed.get("dst_ip", ""),
        )
        # Candidate traffic is not labelled malicious here.
        # Source discovery occurs only after behavioral classification.

        flow_id = self._make_flow_id(
            switch_id=switch_id,
            src_ip=parsed.get("src_ip", ""),
            dst_ip=parsed.get("dst_ip", ""),
            src_port=parsed.get("src_port", 0),
            dst_port=parsed.get("dst_port", 0),
            protocol=parsed.get("protocol", ""),
            in_port=in_port,
            out_port=out_port,
        )
        self.flow_metadata[flow_id] = {
            **parsed,
            "switch_id": switch_id,
            "in_port": in_port,
            "out_port": out_port,
            "updated_monotonic": now_mono,
        }

        self.csv_writer.append(
            PACKET_IN_FILE,
            PACKET_IN_FIELDS,
            {
                **self._context(now_wall),
                "monotonic_timestamp": now_mono,
                "attack_event_id": self.run_state.get("attack_event_id", ""),
                "switch_id": switch_id,
                "in_port": in_port,
                "src_mac": src_mac,
                "dst_mac": dst_mac,
                "src_ip": parsed.get("src_ip", ""),
                "dst_ip": parsed.get("dst_ip", ""),
                "src_port": parsed.get("src_port", 0),
                "dst_port": parsed.get("dst_port", 0),
                "protocol": parsed.get("protocol", ""),
                "tcp_flags": parsed.get("tcp_flags", ""),
                "packet_len": len(msg.data),
                "is_protected_target_candidate": is_protected_target_candidate,
            },
        )

        if out_port != ofproto.OFPP_FLOOD:
            match_fields: Dict[str, Any] = {
                "in_port": in_port,
                "eth_src": src_mac,
                "eth_dst": dst_mac,
            }
            if parsed.get("src_ip") and parsed.get("dst_ip"):
                match_fields.update(
                    {
                        "eth_type": ether_types.ETH_TYPE_IP,
                        "ipv4_src": parsed["src_ip"],
                        "ipv4_dst": parsed["dst_ip"],
                    }
                )
                protocol = parsed.get("protocol")
                if protocol == "TCP":
                    match_fields.update(
                        {
                            "ip_proto": 6,
                            "tcp_src": int(parsed.get("src_port", 0)),
                            "tcp_dst": int(parsed.get("dst_port", 0)),
                        }
                    )
                elif protocol == "UDP":
                    match_fields.update(
                        {
                            "ip_proto": 17,
                            "udp_src": int(parsed.get("src_port", 0)),
                            "udp_dst": int(parsed.get("dst_port", 0)),
                        }
                    )
                elif protocol == "ICMP":
                    match_fields["ip_proto"] = 1

            match = parser.OFPMatch(**match_fields)
            self._add_flow(
                datapath=datapath,
                priority=self.learning_priority,
                match=match,
                actions=actions,
                buffer_id=msg.buffer_id,
            )
            if msg.buffer_id != ofproto.OFP_NO_BUFFER:
                return

        data = msg.data if msg.buffer_id == ofproto.OFP_NO_BUFFER else None
        datapath.send_msg(
            parser.OFPPacketOut(
                datapath=datapath,
                buffer_id=msg.buffer_id,
                in_port=in_port,
                actions=actions,
                data=data,
            )
        )

    @staticmethod
    def _parse_packet(pkt: packet.Packet) -> Dict[str, Any]:
        ip_pkt = pkt.get_protocol(ipv4.ipv4)
        tcp_pkt = pkt.get_protocol(tcp.tcp)
        udp_pkt = pkt.get_protocol(udp.udp)
        icmp_pkt = pkt.get_protocol(icmp.icmp)
        result: Dict[str, Any] = {
            "src_ip": "",
            "dst_ip": "",
            "src_port": 0,
            "dst_port": 0,
            "protocol": "",
            "tcp_flags": "",
        }
        if ip_pkt is None:
            return result
        result["src_ip"] = ip_pkt.src
        result["dst_ip"] = ip_pkt.dst
        if tcp_pkt is not None:
            result.update(
                {
                    "src_port": int(tcp_pkt.src_port),
                    "dst_port": int(tcp_pkt.dst_port),
                    "protocol": "TCP",
                    "tcp_flags": Phase22UnknownSourceRyu._tcp_flags_text(
                        int(getattr(tcp_pkt, "bits", 0))
                    ),
                }
            )
        elif udp_pkt is not None:
            result.update(
                {
                    "src_port": int(udp_pkt.src_port),
                    "dst_port": int(udp_pkt.dst_port),
                    "protocol": "UDP",
                }
            )
        elif icmp_pkt is not None:
            result["protocol"] = "ICMP"
        else:
            result["protocol"] = str(ip_pkt.proto)
        return result

    @staticmethod
    def _tcp_flags_text(bits: int) -> str:
        flags = [
            (0x01, "FIN"),
            (0x02, "SYN"),
            (0x04, "RST"),
            (0x08, "PSH"),
            (0x10, "ACK"),
            (0x20, "URG"),
            (0x40, "ECE"),
            (0x80, "CWR"),
        ]
        return "|".join(name for mask, name in flags if bits & mask)

    # ------------------------------------------------------------------
    # Flow and port statistics
    # ------------------------------------------------------------------

    def _monitor_loop(self) -> None:
        while True:
            for datapath in list(self.datapaths.values()):
                try:
                    parser = datapath.ofproto_parser
                    datapath.send_msg(parser.OFPFlowStatsRequest(datapath))
                    datapath.send_msg(
                        parser.OFPPortStatsRequest(
                            datapath,
                            0,
                            datapath.ofproto.OFPP_ANY,
                        )
                    )
                except Exception as error:
                    self.logger.exception(
                        "Stats request failed for switch %s: %s",
                        getattr(datapath, "id", "unknown"),
                        error,
                    )
            hub.sleep(self.stats_interval_sec)

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def flow_stats_reply_handler(self, ev: Any) -> None:
        datapath = ev.msg.datapath
        switch_id = int(datapath.id)
        now_wall = self._wall_time()
        now_mono = self._monotonic()

        for stat in sorted(
            ev.msg.body,
            key=lambda item: (item.priority, item.packet_count, item.byte_count),
        ):
            if int(stat.priority) == 0:
                continue

            fields = self._extract_flow_fields(switch_id, stat)
            if not fields["src_ip"] or not fields["dst_ip"] or not fields["protocol"]:
                continue

            flow_id = self._make_flow_id(
                switch_id=switch_id,
                src_ip=fields["src_ip"],
                dst_ip=fields["dst_ip"],
                src_port=fields["src_port"],
                dst_port=fields["dst_port"],
                protocol=fields["protocol"],
                in_port=fields["in_port"],
                out_port=fields["out_port"],
            )

            previous = self.previous_flow_stats.get((switch_id, flow_id))
            packet_count = int(stat.packet_count)
            byte_count = int(stat.byte_count)
            duration_sec = float(stat.duration_sec) + float(stat.duration_nsec) / 1e9

            if previous is None:
                elapsed = max(duration_sec, 1e-9)
                packet_delta = packet_count
                byte_delta = byte_count
            else:
                previous_time, previous_packets, previous_bytes = previous
                elapsed = max(now_mono - previous_time, 1e-9)
                packet_delta = max(packet_count - previous_packets, 0)
                byte_delta = max(byte_count - previous_bytes, 0)

            self.previous_flow_stats[(switch_id, flow_id)] = (
                now_mono,
                packet_count,
                byte_count,
            )

            packet_rate = packet_delta / elapsed
            byte_rate = byte_delta / elapsed
            packet_in_rate = self._current_packet_in_rate(now_mono)

            window_features = self._update_source_window(
                src_ip=fields["src_ip"],
                flow_id=flow_id,
                dst_ip=fields["dst_ip"],
                dst_port=fields["dst_port"],
                now_mono=now_mono,
            )

            tcp_flags = str(
                self.flow_metadata.get(flow_id, {}).get("tcp_flags", "")
            )
            protocol = fields["protocol"]
            features = {
                "switch_id": f"s{switch_id}",
                "src_zone": self._zone_from_ip(fields["src_ip"]),
                "dst_zone": self._zone_from_ip(fields["dst_ip"]),
                "src_port": int(fields["src_port"] or 0),
                "dst_port": int(fields["dst_port"] or 0),
                "protocol": protocol,
                "packet_count": float(packet_count),
                "byte_count": float(byte_count),
                "duration_sec": float(max(duration_sec, 1e-9)),
                "packet_rate": float(packet_rate),
                "byte_rate": float(byte_rate),
                "flow_count_per_src": int(window_features["flow_count_per_src"]),
                "unique_dst_ip_count": int(window_features["unique_dst_ip_count"]),
                "unique_dst_port_count": int(window_features["unique_dst_port_count"]),
                "icmp_count": float(packet_count if protocol == "ICMP" else 0),
                "syn_count": float(
                    packet_count
                    if protocol == "TCP" and "SYN" in tcp_flags and "ACK" not in tcp_flags
                    else 0
                ),
                "udp_count": float(packet_count if protocol == "UDP" else 0),
                "packet_in_rate": float(packet_in_rate),
            }

            is_mitigation_rule = int(stat.priority) >= self.mitigation_priority
            self.csv_writer.append(
                FLOW_STATS_FILE,
                FLOW_STATS_FIELDS,
                {
                    **self._context(now_wall),
                    "monotonic_timestamp": now_mono,
                    "attack_event_id": self.run_state.get("attack_event_id", ""),
                    "switch_id": switch_id,
                    "flow_id": flow_id,
                    "src_ip": fields["src_ip"],
                    "dst_ip": fields["dst_ip"],
                    "src_zone": features["src_zone"],
                    "dst_zone": features["dst_zone"],
                    "src_port": fields["src_port"],
                    "dst_port": fields["dst_port"],
                    "protocol": protocol,
                    "tcp_flags": tcp_flags,
                    "packet_count": packet_count,
                    "byte_count": byte_count,
                    "duration_sec": duration_sec,
                    "packet_rate": packet_rate,
                    "byte_rate": byte_rate,
                    "flow_count_per_src": features["flow_count_per_src"],
                    "unique_dst_ip_count": features["unique_dst_ip_count"],
                    "unique_dst_port_count": features["unique_dst_port_count"],
                    "icmp_count": features["icmp_count"],
                    "syn_count": features["syn_count"],
                    "udp_count": features["udp_count"],
                    "packet_in_rate": packet_in_rate,
                    "priority": stat.priority,
                    "in_port": fields["in_port"],
                    "out_port": fields["out_port"],
                    "is_mitigation_rule": is_mitigation_rule,
                },
            )

            if is_mitigation_rule or self.run_state.get("run_status") != "ACTIVE":
                continue

            defense_mode = str(
                self.run_state.get(
                    "defense_mode",
                    "full_iash_ibn",
                )
            )

            # In the no-defense baseline, retain packet, flow, port, and
            # resource telemetry but do not execute either detection branch.
            if defense_mode == "no_defense":
                continue

            # Detection is evaluated only for the controlled attack flow.
            is_protected_target_candidate = self._is_protected_target_candidate(
                fields["src_ip"],
                fields["dst_ip"],
            )
            if not is_protected_target_candidate:
                continue

            self._evaluate_hybrid_detection(
                switch_id=switch_id,
                flow_id=flow_id,
                src_ip=fields["src_ip"],
                dst_ip=fields["dst_ip"],
                protocol=protocol,
                dst_port=int(fields["dst_port"] or 0),
                tcp_flags=tcp_flags,
                features=features,
                now_wall=now_wall,
                now_mono=now_mono,
            )

    def _extract_flow_fields(self, switch_id: int, stat: Any) -> Dict[str, Any]:
        match = stat.match
        ip_proto = self._safe_match_get(match, "ip_proto", "")
        protocol = {1: "ICMP", 6: "TCP", 17: "UDP"}.get(ip_proto, "")
        src_port = 0
        dst_port = 0
        if protocol == "TCP":
            src_port = int(self._safe_match_get(match, "tcp_src", 0) or 0)
            dst_port = int(self._safe_match_get(match, "tcp_dst", 0) or 0)
        elif protocol == "UDP":
            src_port = int(self._safe_match_get(match, "udp_src", 0) or 0)
            dst_port = int(self._safe_match_get(match, "udp_dst", 0) or 0)

        out_port = 0
        try:
            for instruction in stat.instructions:
                for action in getattr(instruction, "actions", []):
                    if hasattr(action, "port"):
                        out_port = int(action.port)
        except Exception:
            out_port = 0

        return {
            "switch_id": switch_id,
            "src_ip": str(self._safe_match_get(match, "ipv4_src", "")),
            "dst_ip": str(self._safe_match_get(match, "ipv4_dst", "")),
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": protocol,
            "in_port": int(self._safe_match_get(match, "in_port", 0) or 0),
            "out_port": out_port,
        }

    @staticmethod
    def _safe_match_get(match: Any, key: str, default: Any = "") -> Any:
        try:
            value = match.get(key, default)
        except Exception:
            return default
        return default if value is None else value

    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER)
    def port_stats_reply_handler(self, ev: Any) -> None:
        switch_id = int(ev.msg.datapath.id)
        now_wall = self._wall_time()
        now_mono = self._monotonic()
        for stat in sorted(ev.msg.body, key=lambda item: item.port_no):
            duration_sec = float(stat.duration_sec) + float(stat.duration_nsec) / 1e9
            self.csv_writer.append(
                PORT_STATS_FILE,
                PORT_STATS_FIELDS,
                {
                    **self._context(now_wall),
                    "monotonic_timestamp": now_mono,
                    "switch_id": switch_id,
                    "port_no": stat.port_no,
                    "rx_packets": stat.rx_packets,
                    "tx_packets": stat.tx_packets,
                    "rx_bytes": stat.rx_bytes,
                    "tx_bytes": stat.tx_bytes,
                    "rx_errors": stat.rx_errors,
                    "tx_errors": stat.tx_errors,
                    "duration_sec": duration_sec,
                },
            )

    # ------------------------------------------------------------------
    # Online feature aggregation and hybrid detection
    # ------------------------------------------------------------------

    def _current_packet_in_rate(self, now_mono: Optional[float] = None) -> float:
        current = self._monotonic() if now_mono is None else now_mono
        with self._lock:
            start = self.run_state.get("measurement_window_start_monotonic")
            if start is None:
                return 0.0
            elapsed = max(current - float(start), 1e-9)
            return float(self.run_state.get("packet_in_count", 0)) / elapsed

    def _update_source_window(
        self,
        src_ip: str,
        flow_id: str,
        dst_ip: str,
        dst_port: int,
        now_mono: float,
    ) -> Dict[str, int]:
        events = self.source_window[src_ip]
        events.append(
            {
                "timestamp": now_mono,
                "flow_id": flow_id,
                "dst_ip": dst_ip,
                "dst_port": int(dst_port or 0),
            }
        )
        while events and now_mono - float(events[0]["timestamp"]) > self.observation_window_sec:
            events.popleft()
        return {
            "flow_count_per_src": len({event["flow_id"] for event in events}),
            "unique_dst_ip_count": len({event["dst_ip"] for event in events}),
            "unique_dst_port_count": len({event["dst_port"] for event in events}),
        }

    def _zone_from_ip(
        self,
        ip_value: str,
    ) -> str:
        """Map known service roles without encoding attacker identity."""
        role_ips = {
            self._stable_role_ip(
                "protected_server",
                "10.0.0.100",
            ): "server",
            self._stable_role_ip(
                "legitimate_client_1",
                "10.0.0.11",
            ): "internal",
            self._stable_role_ip(
                "legitimate_client_2",
                "10.0.0.12",
            ): "internal",
            self._stable_role_ip(
                "background_client",
                "10.0.0.20",
            ): "internal",
        }

        value = str(ip_value)

        return role_ips.get(
            value,
            (
                "internal"
                if value.startswith("10.")
                else "external"
            ),
        )

    def _evaluate_hybrid_detection(
        self,
        switch_id: int,
        flow_id: str,
        src_ip: str,
        dst_ip: str,
        protocol: str,
        dst_port: int,
        tcp_flags: str,
        features: Dict[str, Any],
        now_wall: float,
        now_mono: float,
    ) -> None:
        defense_mode = str(
            self.run_state.get(
                "defense_mode",
                "full_iash_ibn",
            )
        )

        ml_probability = 0.0
        ml_prediction = "NOT_EVALUATED"

        if defense_mode in {
            "ml_only",
            "detection_only",
            "hybrid_no_assurance",
            "full_iash_ibn",
        }:
            frame = pd.DataFrame(
                [[features[name] for name in EXPECTED_FEATURES]],
                columns=EXPECTED_FEATURES,
            )
            ml_probability = float(
                self.model.predict_proba(frame)[0, 1]
            )
            ml_prediction = (
                "ATTACK"
                if ml_probability >= self.ml_threshold
                else "NORMAL"
            )

        intent_violation = False
        rule_prediction = "NOT_EVALUATED"
        rule_reason = ""
        rule_confidence = 0.0
        rule_action = "none"

        if defense_mode in {
            "rule_only",
            "detection_only",
            "hybrid_no_assurance",
            "full_iash_ibn",
        }:
            intent_flow = {
                "flow_id": flow_id,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "protocol": protocol,
                "dst_port": dst_port,
                "actual_action": "FORWARD",
            }
            expected_action = (
                self.intent_validator
                .expected_action_for_flow(intent_flow)
            )
            intent_violation = expected_action == "DROP"

            rule_flow = {
                "timestamp": now_wall,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "protocol": protocol,
                "dst_port": dst_port,
                "tcp_flags": tcp_flags,
                "action": "ALLOW",
            }
            alerts = self.rule_detector.analyze_flow(
                rule_flow
            )
            (
                rule_prediction,
                rule_reason,
                rule_confidence,
                rule_action,
            ) = self._rule_branch_decision(
                alerts=alerts,
                protocol=protocol,
                features=features,
            )

        if defense_mode == "ml_only":
            if ml_prediction == "ATTACK":
                final_prediction = "ML_ATTACK"
                confidence = ml_probability
                recommended_action = "block_source"
            else:
                final_prediction = "NORMAL"
                confidence = ml_probability
                recommended_action = "none"

        elif defense_mode == "rule_only":
            if intent_violation:
                final_prediction = "INTENT_VIOLATION"
                confidence = 1.0
                recommended_action = "restore_policy"
            elif rule_prediction == "ATTACK":
                final_prediction = "RULE_ATTACK"
                confidence = rule_confidence
                recommended_action = rule_action
            else:
                final_prediction = "NORMAL"
                confidence = rule_confidence
                recommended_action = "none"

        else:
            # detection_only, hybrid_no_assurance, and full_iash_ibn
            # use the complete hybrid decision hierarchy.
            if intent_violation:
                final_prediction = "INTENT_VIOLATION"
                confidence = 1.0
                recommended_action = "restore_policy"
            elif rule_prediction == "ATTACK":
                final_prediction = "RULE_ATTACK"
                confidence = rule_confidence
                recommended_action = rule_action
            elif ml_prediction == "ATTACK":
                final_prediction = "ML_ATTACK"
                confidence = ml_probability
                recommended_action = "block_source"
            else:
                final_prediction = "NORMAL"
                confidence = max(
                    ml_probability,
                    rule_confidence,
                )
                recommended_action = "none"

        # An isolated low-rate ML alert is insufficient for unknown-source
        # discovery. This prevents a benign target-directed flow from being
        # accepted as the first malicious source solely because of model noise.
        discovery_cfg = self.policy.get(
            "unknown_source_detection",
            {},
        )
        minimum_behavioral_rate = float(
            discovery_cfg.get(
                "minimum_behavioral_packet_rate",
                self.policy.get(
                    "detection",
                    {},
                ).get(
                    "udp_packet_rate_threshold",
                    120.0,
                ),
            )
        )

        if (
            final_prediction == "ML_ATTACK"
            and float(
                features.get(
                    "packet_rate",
                    0.0,
                )
            ) < minimum_behavioral_rate
        ):
            final_prediction = "NORMAL"
            confidence = ml_probability
            recommended_action = "none"

        detection_latency_ms: Optional[float] = None
        first_timestamp = self.run_state.get(
            "first_malicious_event_timestamp"
        )
        attack_active = bool(
            self.run_state.get(
                "attack_event_id"
            )
        )
        target_ip = str(
            self.run_state.get(
                "target_ip",
                "",
            )
        )

        # The controller accepts the first malicious classification
        # directed toward the protected target. No expected source IP
        # is available in controller state.
        # Trusted identities come only from the intent policy.
        # The hidden attacker identity is not included in stable_roles.
        trusted_source_ips = {
            str(record.get("ip", "")).split("/", 1)[0]
            for record in self.policy.get(
                "stable_roles",
                {},
            ).values()
            if isinstance(record, dict)
            and str(record.get("ip", "")).strip()
        }

        source_is_trusted = (
            str(src_ip) in trusted_source_ips
        )

        behavioral_packet_rate = float(
            features.get(
                "packet_rate",
                0.0,
            )
        )

        udp_rate_threshold = float(
            self.policy.get(
                "unknown_source_detection",
                {},
            ).get(
                "minimum_behavioral_packet_rate",
                self.policy.get(
                    "detection",
                    {},
                ).get(
                    "udp_packet_rate_threshold",
                    120.0,
                ),
            )
        )

        # Phase 22 evaluates an unknown-source UDP-flood scenario.
        # A source is accepted only when it is outside the trusted
        # policy roles and exhibits the required high-rate UDP behavior.
        behaviorally_suspicious = (
            str(protocol).upper() == "UDP"
            and behavioral_packet_rate
            >= udp_rate_threshold
        )

        attack_relevant = (
            attack_active
            and bool(str(src_ip))
            and str(src_ip) != target_ip
            and str(dst_ip) == target_ip
            and not source_is_trusted
            and behaviorally_suspicious
        )

        discovery_accepted = False
        discovery_method = ""

        if final_prediction != "NORMAL" and attack_relevant:
            if intent_violation:
                discovery_method = "intent"
            elif rule_prediction == "ATTACK":
                discovery_method = "rule"
            elif ml_prediction == "ATTACK":
                discovery_method = "ml"
            else:
                discovery_method = "hybrid"

            with self._lock:
                current_discovery = str(
                    self.run_state.get(
                        "discovered_attacker_ip",
                        "",
                    )
                )

                if not current_discovery:
                    self.run_state[
                        "discovered_attacker_ip"
                    ] = str(src_ip)
                    self.run_state[
                        "discovered_flow_id"
                    ] = str(flow_id)
                    self.run_state[
                        "discovery_method"
                    ] = discovery_method
                    self.run_state[
                        "discovery_confidence"
                    ] = float(confidence)
                    self.run_state[
                        "discovery_timestamp"
                    ] = self._iso(now_wall)
                    self.run_state[
                        "discovery_monotonic"
                    ] = now_mono
                    discovery_accepted = True

                elif current_discovery == str(src_ip):
                    discovery_accepted = True

            if discovery_accepted:
                self._mark_first_malicious_event(
                    now_wall,
                    now_mono,
                )
                self._mark_detection(
                    now_wall,
                    now_mono,
                )

                attack_start_mono = (
                    self.run_state.get(
                        "attack_start_monotonic"
                    )
                )

                if attack_start_mono is not None:
                    detection_latency_ms = round(
                        (
                            now_mono
                            - float(
                                attack_start_mono
                            )
                        )
                        * 1000.0,
                        6,
                    )

                first_timestamp = (
                    self.run_state.get(
                        "first_malicious_event_timestamp"
                    )
                )

        self.csv_writer.append(
            DETECTION_FILE,
            DETECTION_FIELDS,
            {
                **self._context(now_wall),
                "monotonic_timestamp": now_mono,
                "attack_event_id": self.run_state.get("attack_event_id", ""),
                "flow_id": flow_id,
                "switch_id": switch_id,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "protocol": protocol,
                "dst_port": dst_port,
                "intent_violation": intent_violation,
                "rule_prediction": rule_prediction,
                "rule_reason": rule_reason,
                "ml_prediction": ml_prediction,
                "ml_probability": round(ml_probability, 10),
                "final_prediction": final_prediction,
                "confidence": round(float(confidence), 10),
                "recommended_action": recommended_action,
                "first_malicious_event_timestamp": first_timestamp or "",
                "detection_timestamp": (
                    self._iso(now_wall)
                    if discovery_accepted
                    else ""
                ),
                "detection_latency_ms": (
                    detection_latency_ms
                    if detection_latency_ms is not None
                    else ""
                ),
                "discovery_accepted": discovery_accepted,
                "discovered_attacker_ip": (
                    self.run_state.get(
                        "discovered_attacker_ip",
                        "",
                    )
                ),
                "discovery_method": (
                    self.run_state.get(
                        "discovery_method",
                        "",
                    )
                ),
            },
        )

        if final_prediction == "NORMAL" or not discovery_accepted:
            return

        with self._lock:
            self.run_state["last_detection"] = {
                "flow_id": flow_id,
                "switch_id": switch_id,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "protocol": protocol,
                "dst_port": dst_port,
                "intent_violation": intent_violation,
                "rule_prediction": rule_prediction,
                "rule_reason": rule_reason,
                "ml_prediction": ml_prediction,
                "ml_probability": ml_probability,
                "final_prediction": final_prediction,
                "recommended_action": recommended_action,
            }

        if defense_mode not in MITIGATION_MODES:
            # Detection-only mode records the detection event and state,
            # but deliberately performs no corrective OpenFlow action.
            return

        mitigation_key = (
            f"{self.run_state.get('attack_event_id', '')}|{src_ip}|{dst_ip}|{recommended_action}"
        )
        if mitigation_key in self.mitigated_keys:
            return
        self.mitigated_keys.add(mitigation_key)

        self._apply_mitigation(
            src_ip=src_ip,
            dst_ip=dst_ip,
            threat_type=final_prediction,
            action=recommended_action,
            detection_wall=now_wall,
            detection_mono=now_mono,
        )

    def _rule_branch_decision(
        self,
        alerts: Iterable[Any],
        protocol: str,
        features: Dict[str, Any],
    ) -> Tuple[str, str, float, str]:
        alert_list = list(alerts)
        if alert_list:
            strongest = max(alert_list, key=lambda item: float(item.confidence))
            action = self._normalize_recommended_action(strongest.recommended_action)
            return (
                "ATTACK",
                str(strongest.triggered_rule),
                float(strongest.confidence),
                action,
            )

        cfg = self.policy.get("detection", {})
        checks = [
            (
                protocol == "ICMP" and float(features["packet_rate"]) >= float(cfg.get("icmp_packet_rate_threshold", 100)),
                "ICMP packet rate threshold exceeded",
            ),
            (
                protocol == "TCP" and float(features["syn_count"]) > 0 and float(features["packet_rate"]) >= float(cfg.get("syn_packet_rate_threshold", 80)),
                "TCP SYN packet rate threshold exceeded",
            ),
            (
                protocol == "UDP" and float(features["packet_rate"]) >= float(cfg.get("udp_packet_rate_threshold", 120)),
                "UDP packet rate threshold exceeded",
            ),
            (
                int(features["unique_dst_port_count"]) > int(cfg.get("unique_destination_port_threshold", 20)),
                "Unique destination-port threshold exceeded",
            ),
        ]
        for matched, reason in checks:
            if matched:
                return "ATTACK", reason, 0.95, "block_source"
        return "NORMAL", "", 0.0, "none"

    @staticmethod
    def _normalize_recommended_action(value: str) -> str:
        text = str(value).strip().lower()
        if "restore" in text or "remediate" in text:
            return "restore_policy"
        if "block_source" in text or "block source" in text or "isolate" in text:
            return "block_source"
        if "drop" in text or "block_flow" in text or "block flow" in text:
            return "drop_flow"
        if "rate" in text:
            return "block_source"
        return "block_source"

    def _mark_first_malicious_event(self, now_wall: float, now_mono: float) -> None:
        with self._lock:
            if self.run_state.get("attack_start_monotonic") is None:
                return
            if self.run_state.get("first_malicious_event_monotonic") is None:
                self.run_state["first_malicious_event_timestamp"] = self._iso(now_wall)
                self.run_state["first_malicious_event_monotonic"] = now_mono
                self._write_status_file()

    def _mark_detection(self, now_wall: float, now_mono: float) -> None:
        with self._lock:
            if self.run_state.get("detection_monotonic") is None:
                self.run_state["detection_timestamp"] = self._iso(now_wall)
                self.run_state["detection_monotonic"] = now_mono
                self.run_state["detection_confirmed"] = True
                attack_start_mono = self.run_state.get("attack_start_monotonic")
                if attack_start_mono is not None:
                    self.run_state["detection_latency_ms"] = round(
                        (now_mono - float(attack_start_mono)) * 1000.0,
                        6,
                    )
                self._write_status_file()

    def _is_protected_target_candidate(
        self,
        src_ip: str,
        dst_ip: str,
    ) -> bool:
        """Return True for any inbound flow to the protected target.

        The source identity is deliberately not compared with ground
        truth. The controller knows only that an attack observation
        window is active and which destination is protected.
        """
        with self._lock:
            attack_active = bool(
                self.run_state.get(
                    "attack_event_id"
                )
            )
            target_ip = str(
                self.run_state.get(
                    "target_ip",
                    "",
                )
            )

        source = str(src_ip)
        destination = str(dst_ip)

        return (
            attack_active
            and bool(source)
            and bool(destination)
            and source != destination
            and destination == target_ip
        )

    # ------------------------------------------------------------------
    # Live mitigation and barrier-confirmed timing
    # ------------------------------------------------------------------

    def _apply_mitigation(
        self,
        src_ip: str,
        dst_ip: str,
        threat_type: str,
        action: str,
        detection_wall: float,
        detection_mono: float,
    ) -> None:
        action = action if action in {"drop_flow", "block_source", "restore_policy"} else "block_source"
        decision_wall = self._wall_time()
        decision_mono = self._monotonic()
        operation_id = f"MIT-{uuid.uuid4().hex[:12].upper()}"
        datapaths = list(self.datapaths.values())

        if not datapaths:
            self._log_failed_mitigation(
                operation_id=operation_id,
                src_ip=src_ip,
                dst_ip=dst_ip,
                threat_type=threat_type,
                action=action,
                detection_wall=detection_wall,
                decision_wall=decision_wall,
                reason="No connected datapaths",
            )
            return

        operation = {
            "operation_id": operation_id,
            "attack_event_id": self.run_state.get("attack_event_id", ""),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "threat_type": threat_type,
            "action": action,
            "detection_wall": detection_wall,
            "detection_mono": detection_mono,
            "decision_wall": decision_wall,
            "decision_mono": decision_mono,
            "earliest_send_wall": None,
            "earliest_send_mono": None,
            "latest_reply_wall": None,
            "latest_reply_mono": None,
            "pending_xids": set(),
            "received_xids": set(),
            "switches_targeted": len(datapaths),
            "barriers_expected": 0,
            "status": "PENDING",
            "failure_reason": "",
        }
        self.operations[operation_id] = operation

        with self._lock:
            if self.run_state.get("mitigation_decision_monotonic") is None:
                self.run_state["mitigation_decision_timestamp"] = self._iso(decision_wall)
                self.run_state["mitigation_decision_monotonic"] = decision_mono

        for datapath in datapaths:
            try:
                self._send_mitigation_batch(
                    datapath=datapath,
                    operation=operation,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    action=action,
                )
            except Exception as error:
                operation["failure_reason"] = (
                    f"Switch {getattr(datapath, 'id', 'unknown')}: {type(error).__name__}: {error}"
                )
                self.logger.exception("Mitigation batch failed: %s", error)

        if not operation["pending_xids"]:
            operation["status"] = "FAILED"
            self._log_failed_mitigation(
                operation_id=operation_id,
                src_ip=src_ip,
                dst_ip=dst_ip,
                threat_type=threat_type,
                action=action,
                detection_wall=detection_wall,
                decision_wall=decision_wall,
                reason=operation["failure_reason"] or "No barrier requests were sent",
            )

    def _send_mitigation_batch(
        self,
        datapath: Any,
        operation: Dict[str, Any],
        src_ip: str,
        dst_ip: str,
        action: str,
    ) -> None:
        parser = datapath.ofproto_parser
        ofproto = datapath.ofproto
        switch_id = int(datapath.id)
        flow_mod_count = 0

        if action == "block_source":
            match = parser.OFPMatch(
                eth_type=ether_types.ETH_TYPE_IP,
                ipv4_src=src_ip,
            )
            flow_mod = parser.OFPFlowMod(
                datapath=datapath,
                priority=self.mitigation_priority + 10,
                match=match,
                instructions=[],
                idle_timeout=0,
                hard_timeout=0,
            )
            datapath.send_msg(flow_mod)
            flow_mod_count = 1
            command_name = "ADD_DROP_SOURCE"
            priority = self.mitigation_priority + 10

        elif action == "drop_flow":
            match = parser.OFPMatch(
                eth_type=ether_types.ETH_TYPE_IP,
                ipv4_src=src_ip,
                ipv4_dst=dst_ip,
            )
            flow_mod = parser.OFPFlowMod(
                datapath=datapath,
                priority=self.mitigation_priority,
                match=match,
                instructions=[],
                idle_timeout=0,
                hard_timeout=0,
            )
            datapath.send_msg(flow_mod)
            flow_mod_count = 1
            command_name = "ADD_DROP_FLOW"
            priority = self.mitigation_priority

        else:  # restore_policy
            match = parser.OFPMatch(
                eth_type=ether_types.ETH_TYPE_IP,
                ipv4_src=src_ip,
                ipv4_dst=dst_ip,
            )
            delete_mod = parser.OFPFlowMod(
                datapath=datapath,
                command=ofproto.OFPFC_DELETE,
                out_port=ofproto.OFPP_ANY,
                out_group=ofproto.OFPG_ANY,
                match=match,
            )
            datapath.send_msg(delete_mod)

            add_mod = parser.OFPFlowMod(
                datapath=datapath,
                priority=self.mitigation_priority + 20,
                match=match,
                instructions=[],
                idle_timeout=0,
                hard_timeout=0,
            )
            datapath.send_msg(add_mod)
            flow_mod_count = 2
            command_name = "DELETE_CONFLICT_AND_REINSTALL_DROP"
            priority = self.mitigation_priority + 20

        send_wall = self._wall_time()
        send_mono = self._monotonic()
        barrier = parser.OFPBarrierRequest(datapath)
        datapath.set_xid(barrier)
        xid = int(barrier.xid)

        flow_rule_id = f"RULE-{uuid.uuid4().hex[:12].upper()}"
        pending = {
            "xid": xid,
            "operation_id": operation["operation_id"],
            "flow_rule_id": flow_rule_id,
            "switch_id": switch_id,
            "action": action,
            "command_name": command_name,
            "flow_mod_count": flow_mod_count,
            "match_json": json.dumps(
                {"eth_type": "IPv4", "ipv4_src": src_ip, "ipv4_dst": dst_ip if action != "block_source" else "ANY"},
                sort_keys=True,
            ),
            "priority": priority,
            "send_wall": send_wall,
            "send_mono": send_mono,
        }
        barrier_key = (switch_id, xid)
        self.pending_barriers[barrier_key] = pending
        operation["pending_xids"].add(barrier_key)
        operation["barriers_expected"] += 1
        if operation["earliest_send_mono"] is None or send_mono < operation["earliest_send_mono"]:
            operation["earliest_send_mono"] = send_mono
            operation["earliest_send_wall"] = send_wall

        with self._lock:
            if self.run_state.get("flow_mod_send_monotonic") is None:
                self.run_state["flow_mod_send_timestamp"] = self._iso(send_wall)
                self.run_state["flow_mod_send_monotonic"] = send_mono

        datapath.send_msg(barrier)

    @set_ev_cls(ofp_event.EventOFPBarrierReply, MAIN_DISPATCHER)
    def barrier_reply_handler(self, ev: Any) -> None:
        xid = int(ev.msg.xid)
        switch_id = int(ev.msg.datapath.id)
        barrier_key = (switch_id, xid)
        pending = self.pending_barriers.pop(barrier_key, None)
        if pending is None:
            return

        reply_wall = self._wall_time()
        reply_mono = self._monotonic()
        installation_ms = round(
            (reply_mono - float(pending["send_mono"])) * 1000.0,
            6,
        )

        self.csv_writer.append(
            FLOW_RULE_FILE,
            FLOW_RULE_FIELDS,
            {
                **self._context(reply_wall),
                "monotonic_timestamp": reply_mono,
                "attack_event_id": self.run_state.get("attack_event_id", ""),
                "operation_id": pending["operation_id"],
                "flow_rule_id": pending["flow_rule_id"],
                "switch_id": pending["switch_id"],
                "mitigation_action": pending["action"],
                "openflow_command": pending["command_name"],
                "flow_mod_count": pending["flow_mod_count"],
                "match_json": pending["match_json"],
                "priority": pending["priority"],
                "xid": xid,
                "flow_mod_send_timestamp": self._iso(pending["send_wall"]),
                "barrier_reply_timestamp": self._iso(reply_wall),
                "flow_rule_installation_time_ms": installation_ms,
                "status": "CONFIRMED",
            },
        )

        operation = self.operations.get(pending["operation_id"])
        if operation is None:
            return
        operation["received_xids"].add(barrier_key)
        operation["pending_xids"].discard(barrier_key)
        operation["latest_reply_wall"] = reply_wall
        operation["latest_reply_mono"] = reply_mono

        if not operation["pending_xids"]:
            self._complete_mitigation_operation(operation)

    def _complete_mitigation_operation(self, operation: Dict[str, Any]) -> None:
        operation["status"] = (
            "CONFIRMED"
            if not operation.get("failure_reason")
            and len(operation["received_xids"]) == int(operation.get("barriers_expected", 0))
            and int(operation.get("barriers_expected", 0)) == int(operation.get("switches_targeted", 0))
            else "PARTIAL_FAILURE"
        )
        send_mono = float(operation["earliest_send_mono"])
        reply_mono = float(operation["latest_reply_mono"])
        detection_mono = float(operation["detection_mono"])
        installation_ms = round((reply_mono - send_mono) * 1000.0, 6)
        mitigation_response_ms = round((reply_mono - detection_mono) * 1000.0, 6)

        with self._lock:
            self.run_state["barrier_reply_timestamp"] = self._iso(operation["latest_reply_wall"])
            self.run_state["barrier_reply_monotonic"] = reply_mono
            self.run_state["flow_rule_installation_time_ms"] = installation_ms
            self.run_state["mitigation_response_time_ms"] = mitigation_response_ms
            self.run_state["mitigation_confirmed"] = operation["status"] == "CONFIRMED"
            self.run_state["last_mitigation"] = {
                "operation_id": operation["operation_id"],
                "action": operation["action"],
                "src_ip": operation["src_ip"],
                "dst_ip": operation["dst_ip"],
                "status": operation["status"],
                "barriers_received": len(operation["received_xids"]),
                "flow_rule_installation_time_ms": installation_ms,
                "mitigation_response_time_ms": mitigation_response_ms,
            }

        self.csv_writer.append(
            MITIGATION_FILE,
            MITIGATION_FIELDS,
            {
                **self._context(operation["latest_reply_wall"]),
                "monotonic_timestamp": reply_mono,
                "attack_event_id": operation["attack_event_id"],
                "operation_id": operation["operation_id"],
                "src_ip": operation["src_ip"],
                "dst_ip": operation["dst_ip"],
                "threat_type": operation["threat_type"],
                "action_taken": operation["action"],
                "switches_targeted": operation["switches_targeted"],
                "barriers_expected": operation["barriers_expected"],
                "barriers_received": len(operation["received_xids"]),
                "detection_timestamp": self._iso(operation["detection_wall"]),
                "mitigation_decision_timestamp": self._iso(operation["decision_wall"]),
                "flow_mod_send_timestamp": self._iso(operation["earliest_send_wall"]),
                "barrier_reply_timestamp": self._iso(operation["latest_reply_wall"]),
                "flow_rule_installation_time_ms": installation_ms,
                "mitigation_response_time_ms": mitigation_response_ms,
                "status": operation["status"],
                "failure_reason": operation.get("failure_reason", ""),
            },
        )
        self._write_status_file()

    def _log_failed_mitigation(
        self,
        operation_id: str,
        src_ip: str,
        dst_ip: str,
        threat_type: str,
        action: str,
        detection_wall: float,
        decision_wall: float,
        reason: str,
    ) -> None:
        now_wall = self._wall_time()
        self.csv_writer.append(
            MITIGATION_FILE,
            MITIGATION_FIELDS,
            {
                **self._context(now_wall),
                "monotonic_timestamp": self._monotonic(),
                "attack_event_id": self.run_state.get("attack_event_id", ""),
                "operation_id": operation_id,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "threat_type": threat_type,
                "action_taken": action,
                "switches_targeted": len(self.datapaths),
                "barriers_expected": 0,
                "barriers_received": 0,
                "detection_timestamp": self._iso(detection_wall),
                "mitigation_decision_timestamp": self._iso(decision_wall),
                "flow_mod_send_timestamp": "",
                "barrier_reply_timestamp": "",
                "flow_rule_installation_time_ms": "",
                "mitigation_response_time_ms": "",
                "status": "FAILED",
                "failure_reason": reason,
            },
        )
        with self._lock:
            self.run_state["failure_reason"] = reason
        self._write_status_file()

    # ------------------------------------------------------------------
    # Resource sampling
    # ------------------------------------------------------------------

    def _resource_loop(self) -> None:
        while True:
            try:
                now_wall = self._wall_time()
                now_mono = self._monotonic()
                cpu = float(self.process.cpu_percent(interval=None))
                memory_mb = float(self.process.memory_info().rss) / (1024.0 * 1024.0)
                if self.run_state.get("run_status") == "ACTIVE":
                    self.csv_writer.append(
                        RESOURCE_FILE,
                        RESOURCE_FIELDS,
                        {
                            **self._context(now_wall),
                            "monotonic_timestamp": now_mono,
                            "cpu_percent": round(cpu, 6),
                            "rss_memory_mb": round(memory_mb, 6),
                            "thread_count": self.process.num_threads(),
                            "connected_switches": len(self.datapaths),
                        },
                    )
                self._write_status_file()
            except Exception as error:
                self.logger.exception("Resource sampling failed: %s", error)
            hub.sleep(self.resource_interval_sec)

    # ------------------------------------------------------------------
    # Identifier helper
    # ------------------------------------------------------------------

    @staticmethod
    def _make_flow_id(
        switch_id: int,
        src_ip: str,
        dst_ip: str,
        src_port: Any,
        dst_port: Any,
        protocol: str,
        in_port: Any,
        out_port: Any,
    ) -> str:
        raw = (
            f"{switch_id}|{src_ip}|{dst_ip}|{src_port}|{dst_port}|"
            f"{protocol}|{in_port}|{out_port}"
        )
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:20]


class Phase22RestController(ControllerBase):
    """Ryu WSGI controller exposing deterministic local experiment control."""

    def __init__(
        self,
        req: Any,
        link: Any,
        data: Dict[str, Any],
        **config: Any,
    ) -> None:
        super().__init__(req, link, data, **config)
        self.app: Phase22UnknownSourceRyu = data[APP_INSTANCE_NAME]

    @staticmethod
    def _response(payload: Dict[str, Any], status: int = 200) -> Response:
        return Response(
            status=status,
            content_type="application/json",
            body=json.dumps(
                payload,
                indent=2,
                sort_keys=True,
            ).encode("utf-8"),
        )

    @staticmethod
    def _payload(req: Any) -> Dict[str, Any]:
        if not req.body:
            return {}
        value = json.loads(req.body.decode("utf-8"))
        if not isinstance(value, dict):
            raise ValueError("JSON request body must be an object.")
        return value

    def _execute(self, callback: Any, *args: Any) -> Response:
        try:
            return self._response({"ok": True, "data": callback(*args)})
        except (ValueError, json.JSONDecodeError) as error:
            return self._response(
                {"ok": False, "error": f"{type(error).__name__}: {error}"},
                status=400,
            )
        except Exception as error:
            self.app.logger.exception("REST request failed: %s", error)
            return self._response(
                {"ok": False, "error": f"{type(error).__name__}: {error}"},
                status=500,
            )

    @route("phase21_health", REST_BASE + "/health", methods=["GET"])
    def health(self, req: Any, **kwargs: Any) -> Response:
        return self._response(
            {
                "ok": True,
                "data": {
                    "controller_ready": True,
                    "model_valid": True,
                    "model_path": str(MODEL_PATH.relative_to(PROJECT_ROOT)),
                    "model_sha256": self.app.model_sha256,
                    "feature_count": len(EXPECTED_FEATURES),
                    "connected_switches": len(self.app.datapaths),
                },
            }
        )

    @route("phase21_status", REST_BASE + "/status", methods=["GET"])
    def status(self, req: Any, **kwargs: Any) -> Response:
        return self._execute(self.app.get_status)

    @route("phase21_timing", REST_BASE + "/timing", methods=["GET"])
    def timing(self, req: Any, **kwargs: Any) -> Response:
        return self._execute(self.app.get_timing)

    @route("phase21_switches", REST_BASE + "/switches", methods=["GET"])
    def switches(self, req: Any, **kwargs: Any) -> Response:
        return self._response(
            {
                "ok": True,
                "data": {
                    "switch_ids": sorted(int(value) for value in self.app.datapaths),
                    "connected_switches": len(self.app.datapaths),
                    "expected_switches": self.app.run_state.get("expected_switches", 0),
                },
            }
        )

    @route("phase21_run_start", REST_BASE + "/run/start", methods=["POST"])
    def run_start(self, req: Any, **kwargs: Any) -> Response:
        return self._execute(self.app.start_run, self._payload(req))

    @route("phase21_run_reset", REST_BASE + "/run/reset", methods=["POST"])
    def run_reset(self, req: Any, **kwargs: Any) -> Response:
        return self._execute(self.app.reset_run)

    @route("phase21_counters_reset", REST_BASE + "/counters/reset", methods=["POST"])
    def counters_reset(self, req: Any, **kwargs: Any) -> Response:
        return self._execute(self.app.reset_counters)

    @route("phase21_wait_detection", REST_BASE + "/wait/detection", methods=["GET"])
    def wait_detection(self, req: Any, **kwargs: Any) -> Response:
        timeout = float(req.params.get("timeout", 30.0))
        return self._execute(self.app.wait_for_state, "detection_confirmed", timeout)

    @route("phase21_wait_mitigation", REST_BASE + "/wait/mitigation", methods=["GET"])
    def wait_mitigation(self, req: Any, **kwargs: Any) -> Response:
        timeout = float(req.params.get("timeout", 30.0))
        return self._execute(self.app.wait_for_state, "mitigation_confirmed", timeout)

    @route("phase21_attack_start", REST_BASE + "/attack/start", methods=["POST"])
    def attack_start(self, req: Any, **kwargs: Any) -> Response:
        return self._execute(self.app.mark_attack_start, self._payload(req))

    @route("phase21_assurance_start", REST_BASE + "/assurance/start", methods=["POST"])
    def assurance_start(self, req: Any, **kwargs: Any) -> Response:
        return self._execute(self.app.mark_assurance_start)

    @route(
        "phase21_assurance_complete",
        REST_BASE + "/assurance/complete",
        methods=["POST"],
    )
    def assurance_complete(self, req: Any, **kwargs: Any) -> Response:
        return self._execute(self.app.complete_assurance, self._payload(req))

    @route("phase21_run_end", REST_BASE + "/run/end", methods=["POST"])
    def run_end(self, req: Any, **kwargs: Any) -> Response:
        return self._execute(self.app.end_run, self._payload(req))


if __name__ == "__main__":
    print("Run with: ryu-manager controller/ryu_phase22_unknown_source.py")
