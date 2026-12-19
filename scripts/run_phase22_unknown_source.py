#!/usr/bin/env python3
"""
Automated live Phase 22 empirical experiment runner.

This runner executes the non-synthetic five-scale Mininet/Ryu evaluation for
IASH-IBN. It starts the instrumented empirical controller, builds each topology
in-process, generates controlled legitimate and malicious traffic, records
iperf3 throughput and ping loss, waits for hybrid detection and barrier-
confirmed mitigation, performs five strict assurance checks, and writes only
log-derived run-level results under results/phase22_unknown_source/.

Typical commands
----------------
Static validation in Colab (does not import or run Mininet):

    python3 scripts/run_phase22_unknown_source.py --static-validate

Small-topology WSL2 smoke test:

    sudo .venv/bin/python scripts/run_phase22_unknown_source.py --mode smoke

Full empirical experiment (5 topologies x 5 repetitions):

    sudo .venv/bin/python scripts/run_phase22_unknown_source.py --mode full

The script also exposes private worker subcommands used inside Mininet host
namespaces. They are intentionally undocumented in the normal CLI help.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import importlib.metadata
import json
import math
import os
import platform
import re
import shlex
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, MutableMapping, Optional, Sequence, Tuple


SCRIPT_PATH = Path(__file__).resolve()
PROJECT_ROOT = SCRIPT_PATH.parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

RESULT_ROOT = PROJECT_ROOT / "results" / "phase22_unknown_source"
RUN_CSV = RESULT_ROOT / "unknown_source_runs_empirical.csv"
SMOKE_CSV = RESULT_ROOT / "unknown_source_smoke_runs_empirical.csv"
METADATA_FILE = RESULT_ROOT / "phase22_unknown_source_metadata.json"
CONTROLLER_EVENT_DIR = RESULT_ROOT / "controller_events"
CONTROLLER_LOG_DIR = RESULT_ROOT / "controller_logs"
TOPOLOGY_LOG_DIR = RESULT_ROOT / "topology_logs"
IPERF_LOG_DIR = RESULT_ROOT / "iperf_logs"
PACKET_LOSS_LOG_DIR = RESULT_ROOT / "packet_loss_logs"
ASSURANCE_LOG_DIR = RESULT_ROOT / "assurance_logs"
ATTACK_LOG_DIR = RESULT_ROOT / "attack_logs"
BACKGROUND_LOG_DIR = RESULT_ROOT / "background_logs"
RUN_ARTIFACT_DIR = RESULT_ROOT / "run_artifacts"
METADATA_BACKUP_DIR = RESULT_ROOT / "metadata_backups"

CONTROLLER_PATH = PROJECT_ROOT / "controller" / "ryu_phase22_unknown_source.py"
TOPOLOGY_PATH = PROJECT_ROOT / "topology" / "phase20_empirical_topology.py"
MODEL_PATH = PROJECT_ROOT / "models" / "ml_revision" / "xgboost_pipeline.joblib"
POLICY_PATH = RESULT_ROOT / "config" / "phase22_unknown_source_policy.json"

CONTROLLER_EVENT_FILES = [
    "packet_in_events.csv",
    "flow_stats_events.csv",
    "port_stats_events.csv",
    "detection_events.csv",
    "flow_rule_events.csv",
    "mitigation_events.csv",
    "resource_samples.csv",
]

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

DEFENSE_MODES = [
    "full_iash_ibn",
]

DETECTION_MODES = {
    "full_iash_ibn",
}

MITIGATION_MODES = {
    "full_iash_ibn",
}

ASSURANCE_MODES = {
    "full_iash_ibn",
}


SCALE_ORDER = [
    "small",
    "medium-6sw-12h",
    "medium-8sw-20h",
    "large",
    "large-12sw-40h",
]

RUN_FIELDS = [
    "run_id",
    "timestamp",
    "test_name",
    "defense_mode",
    "ground_truth_attacker_host",
    "ground_truth_attacker_ip",
    "ground_truth_attacker_switch",
    "discovered_attacker_ip",
    "source_discovery_success",
    "source_discovery_method",
    "source_discovery_confidence",
    "source_discovery_latency_ms",
    "repetition",
    "switches",
    "hosts",
    "attack_type",
    "attack_rate",
    "attack_duration_sec",
    "observation_duration_sec",
    "controller_packet_in_count",
    "controller_packet_in_rate",
    "flow_rule_installation_time_ms",
    "detection_latency_ms",
    "mitigation_response_time_ms",
    "recovery_time_ms",
    "throughput_mbps",
    "packets_transmitted",
    "packets_received",
    "packet_loss_percent",
    "detection_success",
    "mitigation_success",
    "assurance_executed",
    "attacker_blocked",
    "malicious_flow_blocked_or_removed",
    "legitimate_service_preserved",
    "intended_rule_present",
    "residual_risk",
    "assurance_checks_total",
    "assurance_checks_passed",
    "assurance_success",
    "cpu_usage_percent_mean",
    "cpu_usage_percent_std",
    "memory_usage_mb_mean",
    "memory_usage_mb_std",
    "switches_connected",
    "expected_switches",
    "run_status",
    "notes",
]

REQUIRED_BASE_EVENT_COUNTS = {
    "packet_in_events.csv": 1,
    "flow_stats_events.csv": 1,
    "port_stats_events.csv": 1,
    "resource_samples.csv": 1,
}



# ---------------------------------------------------------------------------
# Generic helpers
# ---------------------------------------------------------------------------


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def compact_utc_timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file_obj:
        for chunk in iter(lambda: file_obj.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def atomic_write_json(path: Path, payload: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(payload, indent=2, sort_keys=True, default=str) + "\n",
        encoding="utf-8",
    )
    temporary.replace(path)


def read_json(path: Path) -> Dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"Expected a JSON object in {path}")
    return value


def ensure_result_directories() -> None:
    for path in [
        RESULT_ROOT,
        CONTROLLER_EVENT_DIR,
        CONTROLLER_LOG_DIR,
        TOPOLOGY_LOG_DIR,
        IPERF_LOG_DIR,
        PACKET_LOSS_LOG_DIR,
        ASSURANCE_LOG_DIR,
        ATTACK_LOG_DIR,
        BACKGROUND_LOG_DIR,
        RUN_ARTIFACT_DIR,
        METADATA_BACKUP_DIR,
    ]:
        path.mkdir(parents=True, exist_ok=True)


def run_command(
    command: Sequence[str],
    *,
    cwd: Path = PROJECT_ROOT,
    timeout: float = 30.0,
    check: bool = True,
    env: Optional[Mapping[str, str]] = None,
) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        [str(item) for item in command],
        cwd=str(cwd),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=timeout,
        env=None if env is None else dict(env),
        check=False,
    )
    if check and result.returncode != 0:
        raise RuntimeError(
            f"Command failed with exit code {result.returncode}: "
            f"{shlex.join([str(item) for item in command])}\n{result.stdout}"
        )
    return result


def command_version(command: Sequence[str], timeout: float = 10.0) -> str:
    try:
        result = run_command(command, timeout=timeout, check=False)
        text = result.stdout.strip()
        return text[:4000] if text else f"exit_status={result.returncode}"
    except Exception as error:
        return f"UNAVAILABLE: {type(error).__name__}: {error}"


def package_version(name: str) -> str:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return "not-installed"


def bool_text(value: Any) -> str:
    return "True" if bool(value) else "False"


def optional_float(value: Any) -> Optional[float]:
    if value in (None, "", "N/A", "None"):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) else None


def append_csv_row(path: Path, fieldnames: Sequence[str], row: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    exists = path.exists()
    if exists:
        with path.open("r", newline="", encoding="utf-8") as file_obj:
            current = next(csv.reader(file_obj), [])
        if current != list(fieldnames):
            raise RuntimeError(
                f"CSV header mismatch for {path}. Expected {list(fieldnames)}, found {current}."
            )
    with path.open("a", newline="", encoding="utf-8") as file_obj:
        writer = csv.DictWriter(file_obj, fieldnames=list(fieldnames))
        if not exists:
            writer.writeheader()
        writer.writerow({field: row.get(field, "") for field in fieldnames})


def existing_run_ids(path: Path) -> set[str]:
    if not path.exists():
        return set()
    with path.open("r", newline="", encoding="utf-8") as file_obj:
        return {
            str(row.get("run_id", ""))
            for row in csv.DictReader(file_obj)
            if row.get("run_id")
        }


def tail_text(path: Path, lines: int = 80) -> str:
    if not path.exists():
        return ""
    content = path.read_text(encoding="utf-8", errors="replace").splitlines()
    return "\n".join(content[-lines:])


# ---------------------------------------------------------------------------
# Private traffic workers executed inside Mininet host namespaces
# ---------------------------------------------------------------------------


def worker_udp_sender(argv: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--target-ip", required=True)
    parser.add_argument("--target-port", type=int, required=True)
    parser.add_argument("--rate-pps", type=float, required=True)
    parser.add_argument("--duration-sec", type=float, required=True)
    parser.add_argument("--payload-bytes", type=int, default=256)
    parser.add_argument("--label", default="udp_sender")
    args = parser.parse_args(argv)

    if args.rate_pps <= 0 or args.duration_sec <= 0 or args.payload_bytes <= 0:
        raise ValueError("Rate, duration, and payload size must be positive.")

    udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    payload = (args.label.encode("utf-8") + b"-")
    payload = (payload * ((args.payload_bytes // len(payload)) + 1))[: args.payload_bytes]

    interval = 1.0 / args.rate_pps
    started_wall = utc_now_iso()
    started = time.monotonic()
    deadline = started + args.duration_sec
    next_send = started
    sent_packets = 0
    sent_bytes = 0
    send_errors = 0

    try:
        while True:
            now = time.monotonic()
            if now >= deadline:
                break
            delay = next_send - now
            if delay > 0:
                time.sleep(delay)
            try:
                sent_bytes += udp_socket.sendto(
                    payload,
                    (args.target_ip, args.target_port),
                )
                sent_packets += 1
            except OSError:
                send_errors += 1
            next_send += interval
            if time.monotonic() - next_send > interval * 10:
                next_send = time.monotonic()
    finally:
        udp_socket.close()

    elapsed = max(time.monotonic() - started, 1e-9)
    print(
        json.dumps(
            {
                "label": args.label,
                "started_at_utc": started_wall,
                "completed_at_utc": utc_now_iso(),
                "target_ip": args.target_ip,
                "target_port": args.target_port,
                "configured_rate_pps": args.rate_pps,
                "configured_duration_sec": args.duration_sec,
                "payload_bytes": args.payload_bytes,
                "sent_packets": sent_packets,
                "sent_bytes": sent_bytes,
                "send_errors": send_errors,
                "elapsed_sec": elapsed,
                "achieved_rate_pps": sent_packets / elapsed,
            },
            sort_keys=True,
        )
    )
    return 0 if sent_packets > 0 and send_errors == 0 else 1


def worker_udp_sink(argv: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--listen-port", type=int, required=True)
    parser.add_argument("--duration-sec", type=float, required=True)
    args = parser.parse_args(argv)

    udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    udp_socket.bind(("0.0.0.0", args.listen_port))
    udp_socket.settimeout(0.2)

    started = time.monotonic()
    packets = 0
    received_bytes = 0
    try:
        while time.monotonic() - started < args.duration_sec:
            try:
                data, _address = udp_socket.recvfrom(65535)
                packets += 1
                received_bytes += len(data)
            except socket.timeout:
                continue
    finally:
        udp_socket.close()

    print(
        json.dumps(
            {
                "listen_port": args.listen_port,
                "duration_sec": args.duration_sec,
                "received_packets": packets,
                "received_bytes": received_bytes,
            },
            sort_keys=True,
        )
    )
    return 0


def worker_tcp_service(argv: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--listen-port", type=int, required=True)
    parser.add_argument("--duration-sec", type=float, required=True)
    args = parser.parse_args(argv)

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", args.listen_port))
    server.listen(16)
    server.settimeout(0.2)
    accepted = 0
    started = time.monotonic()
    try:
        while time.monotonic() - started < args.duration_sec:
            try:
                connection, _address = server.accept()
            except socket.timeout:
                continue
            with connection:
                connection.settimeout(2.0)
                try:
                    connection.recv(1024)
                    connection.sendall(b"OK")
                    accepted += 1
                except OSError:
                    pass
    finally:
        server.close()

    print(json.dumps({"listen_port": args.listen_port, "accepted_connections": accepted}))
    return 0


def worker_tcp_probe(argv: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--target-ip", required=True)
    parser.add_argument("--target-port", type=int, required=True)
    parser.add_argument("--timeout-sec", type=float, default=2.0)
    args = parser.parse_args(argv)

    result: Dict[str, Any] = {
        "target_ip": args.target_ip,
        "target_port": args.target_port,
        "success": False,
        "response": "",
        "error": "",
    }
    try:
        with socket.create_connection(
            (args.target_ip, args.target_port),
            timeout=args.timeout_sec,
        ) as connection:
            connection.settimeout(args.timeout_sec)
            connection.sendall(b"PHASE20-PROBE")
            response = connection.recv(64)
            result["response"] = response.decode("utf-8", errors="replace")
            result["success"] = response == b"OK"
    except OSError as error:
        result["error"] = f"{type(error).__name__}: {error}"

    print(json.dumps(result, sort_keys=True))
    return 0 if result["success"] else 1


def dispatch_worker_mode(argv: Sequence[str]) -> Optional[int]:
    if not argv:
        return None
    worker = argv[0]
    remaining = argv[1:]
    if worker == "_udp_sender":
        return worker_udp_sender(remaining)
    if worker == "_udp_sink":
        return worker_udp_sink(remaining)
    if worker == "_tcp_service":
        return worker_tcp_service(remaining)
    if worker == "_tcp_probe":
        return worker_tcp_probe(remaining)
    return None


# ---------------------------------------------------------------------------
# REST client
# ---------------------------------------------------------------------------


class ControllerAPI:
    def __init__(self, base_url: str) -> None:
        self.base_url = base_url.rstrip("/")

    def _request(
        self,
        method: str,
        path: str,
        payload: Optional[Mapping[str, Any]] = None,
        timeout: float = 10.0,
    ) -> Dict[str, Any]:
        url = self.base_url + path
        body = None
        headers: Dict[str, str] = {}
        if payload is not None:
            body = json.dumps(dict(payload)).encode("utf-8")
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(url, data=body, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                parsed = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as error:
            response_body = error.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"Controller HTTP {error.code} for {url}: {response_body}") from error
        except urllib.error.URLError as error:
            raise RuntimeError(f"Controller request failed for {url}: {error}") from error
        if not isinstance(parsed, dict):
            raise RuntimeError(f"Unexpected controller response from {url}: {parsed!r}")
        if not parsed.get("ok", False):
            raise RuntimeError(f"Controller rejected {method} {path}: {parsed.get('error', parsed)}")
        data = parsed.get("data", {})
        if not isinstance(data, dict):
            raise RuntimeError(f"Controller returned non-object data for {path}: {data!r}")
        return data

    def get(self, path: str, timeout: float = 10.0) -> Dict[str, Any]:
        return self._request("GET", path, timeout=timeout)

    def post(
        self,
        path: str,
        payload: Optional[Mapping[str, Any]] = None,
        timeout: float = 10.0,
    ) -> Dict[str, Any]:
        return self._request("POST", path, payload or {}, timeout=timeout)

    def wait_for_health(
        self,
        controller_process: subprocess.Popen[Any],
        controller_log: Path,
        timeout_sec: float,
    ) -> Dict[str, Any]:
        deadline = time.monotonic() + timeout_sec
        last_error = ""
        while time.monotonic() < deadline:
            if controller_process.poll() is not None:
                raise RuntimeError(
                    "Ryu controller exited before becoming ready.\n"
                    + tail_text(controller_log)
                )
            try:
                health = self.get("/health", timeout=2.0)
                if health.get("controller_ready") and health.get("model_valid"):
                    return health
            except Exception as error:
                last_error = f"{type(error).__name__}: {error}"
            time.sleep(0.25)
        raise TimeoutError(
            f"Controller readiness endpoint did not become ready within {timeout_sec}s. "
            f"Last error: {last_error}\n{tail_text(controller_log)}"
        )

    def wait_for_switches(self, expected: int, timeout_sec: float) -> Dict[str, Any]:
        deadline = time.monotonic() + timeout_sec
        last: Dict[str, Any] = {}
        while time.monotonic() < deadline:
            # Before /run/start, the controller run context intentionally has
            # expected_switches=0. The dedicated switches endpoint still
            # reports the live datapath count and is therefore the correct
            # pre-run readiness source.
            last = self.get("/switches", timeout=3.0)
            if int(last.get("connected_switches", 0)) == expected:
                return last
            time.sleep(0.25)
        raise TimeoutError(
            f"Controller did not report {expected} connected switches within {timeout_sec}s. "
            f"Last status: {json.dumps(last, sort_keys=True)}"
        )


# ---------------------------------------------------------------------------
# Managed processes
# ---------------------------------------------------------------------------


@dataclass
class ManagedProcess:
    name: str
    process: subprocess.Popen[Any]
    log_path: Path
    log_handle: Any

    def wait(self, timeout: float) -> int:
        return_code = self.process.wait(timeout=timeout)
        self.log_handle.flush()
        return return_code

    def close_log(self) -> None:
        try:
            self.log_handle.flush()
        except Exception:
            pass
        try:
            self.log_handle.close()
        except Exception:
            pass

    def terminate(self, grace_sec: float = 2.0) -> None:
        if self.process.poll() is None:
            try:
                self.process.terminate()
                self.process.wait(timeout=grace_sec)
            except Exception:
                try:
                    self.process.kill()
                    self.process.wait(timeout=grace_sec)
                except Exception:
                    pass
        self.close_log()


def start_host_process(host: Any, name: str, command: Sequence[str], log_path: Path) -> ManagedProcess:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    handle = log_path.open("w", encoding="utf-8")
    process = host.popen(
        [str(value) for value in command],
        stdout=handle,
        stderr=subprocess.STDOUT,
    )
    return ManagedProcess(name=name, process=process, log_path=log_path, log_handle=handle)


def wait_managed(process: ManagedProcess, timeout: float, require_zero: bool = True) -> int:
    try:
        return_code = process.wait(timeout)
    except subprocess.TimeoutExpired as error:
        process.terminate()
        raise TimeoutError(f"Process {process.name} exceeded {timeout}s") from error
    finally:
        process.close_log()
    if require_zero and return_code != 0:
        raise RuntimeError(
            f"Process {process.name} failed with exit code {return_code}.\n"
            f"Log: {process.log_path}\n{tail_text(process.log_path)}"
        )
    return return_code


# ---------------------------------------------------------------------------
# Environment, cleanup, and controller lifecycle
# ---------------------------------------------------------------------------


def require_root() -> None:
    if os.name != "posix" or not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise PermissionError("Live Phase 22 execution requires root privileges. Use sudo.")


def verify_required_commands() -> Dict[str, str]:
    required = [
        "mn",
        "ovs-vsctl",
        "ovs-ofctl",
        "ryu-manager",
        "iperf3",
        "ping",
        "git",
        "python3",
    ]
    resolved: Dict[str, str] = {}
    missing: List[str] = []
    for command in required:
        path = shutil.which(command)
        if path:
            resolved[command] = path
        else:
            missing.append(command)
    if missing:
        raise FileNotFoundError(f"Missing required commands: {', '.join(missing)}")
    return resolved


def check_required_files() -> None:
    for path in [CONTROLLER_PATH, TOPOLOGY_PATH, MODEL_PATH, POLICY_PATH]:
        if not path.is_file():
            raise FileNotFoundError(f"Required project file is missing: {path}")


def ensure_ports_available(ports: Iterable[int]) -> None:
    unavailable: List[int] = []
    for port in ports:
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind(("127.0.0.1", int(port)))
        except OSError:
            unavailable.append(int(port))
        finally:
            probe.close()
    if unavailable:
        raise RuntimeError(
            "Required local controller ports are already in use: "
            + ", ".join(str(port) for port in unavailable)
        )


def clean_mininet_state() -> None:
    run_command(["mn", "-c"], timeout=60.0, check=True)


def clean_stale_phase20_bridges() -> List[str]:
    result = run_command(["ovs-vsctl", "list-br"], timeout=10.0, check=False)
    bridges = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    removed: List[str] = []
    for bridge in bridges:
        if re.fullmatch(r"s\d+", bridge) or bridge.startswith("phase20-"):
            run_command(
                ["ovs-vsctl", "--if-exists", "del-br", bridge],
                timeout=10.0,
                check=True,
            )
            removed.append(bridge)
    return removed


def start_controller(
    session_id: str,
    rest_port: int,
    stats_interval_sec: float,
    resource_interval_sec: float,
) -> Tuple[subprocess.Popen[Any], Any, Path]:
    CONTROLLER_LOG_DIR.mkdir(parents=True, exist_ok=True)
    log_path = CONTROLLER_LOG_DIR / f"ryu_{session_id}.log"
    log_handle = log_path.open("w", encoding="utf-8")
    environment = os.environ.copy()
    environment["PYTHONUNBUFFERED"] = "1"
    environment["PHASE22_STATS_INTERVAL"] = str(stats_interval_sec)
    environment["PHASE22_RESOURCE_INTERVAL"] = str(resource_interval_sec)
    # Ryu WSGI uses its standard 8080 port. The runner currently requires that
    # value so the controller source remains deterministic and auditable.
    if rest_port != 8080:
        raise ValueError("The current empirical controller exposes Ryu WSGI on port 8080.")
    process = subprocess.Popen(
        [
            "ryu-manager",
            "--ofp-tcp-listen-port",
            "6653",
            str(CONTROLLER_PATH),
        ],
        cwd=str(PROJECT_ROOT),
        stdout=log_handle,
        stderr=subprocess.STDOUT,
        env=environment,
        start_new_session=True,
        text=True,
    )
    return process, log_handle, log_path


def stop_controller(process: Optional[subprocess.Popen[Any]], log_handle: Any) -> None:
    if process is not None and process.poll() is None:
        try:
            os.killpg(process.pid, signal.SIGTERM)
            process.wait(timeout=8.0)
        except Exception:
            try:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=3.0)
            except Exception:
                pass
    if log_handle is not None:
        try:
            log_handle.flush()
            log_handle.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Measurement parsing and OVS assurance
# ---------------------------------------------------------------------------


def extract_json_from_text(text: str) -> Dict[str, Any]:
    stripped = text.strip()
    if not stripped:
        raise ValueError("Expected JSON output, received an empty string.")
    candidates = [stripped]
    first = stripped.find("{")
    last = stripped.rfind("}")
    if first >= 0 and last > first:
        candidates.append(stripped[first : last + 1])
    for candidate in candidates:
        try:
            value = json.loads(candidate)
            if isinstance(value, dict):
                return value
        except json.JSONDecodeError:
            continue
    raise ValueError(f"Could not parse JSON output: {stripped[:1000]}")


def parse_iperf_client(path: Path) -> Dict[str, Any]:
    payload = extract_json_from_text(path.read_text(encoding="utf-8", errors="replace"))
    if payload.get("error"):
        raise RuntimeError(f"iperf3 client reported: {payload['error']}")
    end = payload.get("end", {})
    if not isinstance(end, dict):
        raise ValueError("iperf3 output does not contain an end object.")
    received = end.get("sum_received", {})
    sent = end.get("sum_sent", {})
    bits_per_second = optional_float(
        received.get("bits_per_second") if isinstance(received, dict) else None
    )
    if bits_per_second is None and isinstance(sent, dict):
        bits_per_second = optional_float(sent.get("bits_per_second"))
    if bits_per_second is None or bits_per_second <= 0:
        raise ValueError("iperf3 output does not contain a positive throughput value.")
    retransmissions = None
    if isinstance(sent, dict):
        retransmissions = sent.get("retransmits")
    return {
        "bits_per_second": bits_per_second,
        "throughput_mbps": bits_per_second / 1_000_000.0,
        "retransmissions": retransmissions,
    }


def parse_ping_output(text: str) -> Dict[str, Any]:
    pattern = re.compile(
        r"(?P<tx>\d+)\s+packets transmitted,\s+"
        r"(?P<rx>\d+)\s+(?:packets )?received",
        re.IGNORECASE,
    )
    match = pattern.search(text)
    if not match:
        raise ValueError(f"Could not parse ping summary: {text[-1000:]}")
    transmitted = int(match.group("tx"))
    received = int(match.group("rx"))
    if transmitted <= 0:
        raise ValueError("Ping transmitted zero packets.")
    loss = 100.0 * (transmitted - received) / transmitted
    return {
        "packets_transmitted": transmitted,
        "packets_received": received,
        "packet_loss_percent": loss,
    }


def run_ping_probe(
    host: Any,
    target_ip: str,
    count: int,
    interval_sec: float,
    output_path: Path,
) -> Dict[str, Any]:
    command = [
        "ping",
        "-n",
        "-q",
        "-i",
        str(interval_sec),
        "-c",
        str(count),
        "-W",
        "1",
        target_ip,
    ]
    process = start_host_process(host, "ping_probe", command, output_path)
    wait_managed(process, timeout=max(10.0, count * interval_sec + 8.0), require_zero=False)
    return parse_ping_output(output_path.read_text(encoding="utf-8", errors="replace"))


def dump_ovs_flows(net: Any, output_dir: Path, suffix: str) -> Dict[str, str]:
    output_dir.mkdir(parents=True, exist_ok=True)
    dumps: Dict[str, str] = {}
    for switch in sorted(net.switches, key=lambda item: str(item.name)):
        text = switch.cmd(
            f"ovs-ofctl -O OpenFlow13 dump-flows {shlex.quote(str(switch.name))}"
        )
        dumps[str(switch.name)] = text
        (output_dir / f"{switch.name}_{suffix}.txt").write_text(text, encoding="utf-8")
    return dumps


def parse_source_drop_rules(
    dumps: Mapping[str, str],
    attacker_ip: str,
    minimum_priority: int = 500,
) -> Dict[str, Dict[str, Any]]:
    matched: Dict[str, Dict[str, Any]] = {}
    for switch_name, text in dumps.items():
        lines: List[Dict[str, Any]] = []
        total_packets = 0
        for raw_line in text.splitlines():
            if f"nw_src={attacker_ip}" not in raw_line and f"ipv4_src={attacker_ip}" not in raw_line:
                continue
            priority_match = re.search(r"priority=(\d+)", raw_line)
            priority = int(priority_match.group(1)) if priority_match else 0
            if priority < minimum_priority:
                continue
            actions = raw_line.split("actions=", 1)[1].strip() if "actions=" in raw_line else ""
            is_drop = actions in {"", "drop"} or actions.startswith("drop,")
            if not is_drop:
                continue
            packet_match = re.search(r"n_packets=(\d+)", raw_line)
            packets = int(packet_match.group(1)) if packet_match else 0
            total_packets += packets
            lines.append(
                {
                    "priority": priority,
                    "n_packets": packets,
                    "actions": actions,
                    "raw": raw_line.strip(),
                }
            )
        if lines:
            matched[switch_name] = {
                "rules": lines,
                "total_packets": total_packets,
            }
    return matched


def run_tcp_probe(host: Any, target_ip: str, target_port: int) -> Dict[str, Any]:
    command = [
        sys.executable,
        str(SCRIPT_PATH),
        "_tcp_probe",
        "--target-ip",
        target_ip,
        "--target-port",
        str(target_port),
        "--timeout-sec",
        "2.0",
    ]
    output = host.cmd(shlex.join(command))
    return extract_json_from_text(output)


def wait_for_tcp_service(
    host: Any,
    target_ip: str,
    target_port: int,
    timeout_sec: float = 6.0,
) -> Dict[str, Any]:
    deadline = time.monotonic() + timeout_sec
    last: Dict[str, Any] = {}
    while time.monotonic() < deadline:
        try:
            last = run_tcp_probe(host, target_ip, target_port)
            if last.get("success"):
                return last
        except Exception as error:
            last = {"success": False, "error": f"{type(error).__name__}: {error}"}
        time.sleep(0.2)
    raise TimeoutError(
        f"Protected TCP service did not become ready at {target_ip}:{target_port}. "
        f"Last result: {last}"
    )


def run_tcp_probe_with_retries(
    host: Any,
    target_ip: str,
    target_port: int,
    attempts: int = 5,
    retry_interval_sec: float = 0.5,
) -> Dict[str, Any]:
    """Retry a post-mitigation service probe for transient recovery."""

    if attempts <= 0:
        raise ValueError(
            "Probe attempts must be positive."
        )

    history: List[Dict[str, Any]] = []
    last_result: Dict[str, Any] = {
        "target_ip": target_ip,
        "target_port": target_port,
        "success": False,
        "response": "",
        "error": "No probe was executed.",
    }

    for attempt in range(1, attempts + 1):
        try:
            result = run_tcp_probe(
                host,
                target_ip,
                target_port,
            )
        except Exception as error:
            result = {
                "target_ip": target_ip,
                "target_port": target_port,
                "success": False,
                "response": "",
                "error": (
                    f"{type(error).__name__}: "
                    f"{error}"
                ),
            }

        result = dict(result)
        result["attempt"] = attempt
        history.append(result)
        last_result = result

        if bool(result.get("success")):
            final_result = dict(result)
            final_result["attempts_used"] = attempt
            final_result["attempts_configured"] = attempts
            final_result["probe_history"] = history
            return final_result

        if attempt < attempts:
            time.sleep(retry_interval_sec)

    final_result = dict(last_result)
    final_result["attempts_used"] = attempts
    final_result["attempts_configured"] = attempts
    final_result["probe_history"] = history
    return final_result


def export_controller_event_slices(
run_id: str, destination: Path) -> Dict[str, int]:
    destination.mkdir(parents=True, exist_ok=True)
    counts: Dict[str, int] = {}
    for filename in CONTROLLER_EVENT_FILES:
        source = CONTROLLER_EVENT_DIR / filename
        target = destination / filename
        if not source.exists():
            counts[filename] = 0
            continue
        with source.open("r", newline="", encoding="utf-8") as file_obj:
            reader = csv.DictReader(file_obj)
            fieldnames = list(reader.fieldnames or [])
            rows = [row for row in reader if str(row.get("run_id", "")) == run_id]
        counts[filename] = len(rows)
        if fieldnames:
            with target.open("w", newline="", encoding="utf-8") as file_obj:
                writer = csv.DictWriter(file_obj, fieldnames=fieldnames)
                writer.writeheader()
                writer.writerows(rows)
    status_source = CONTROLLER_EVENT_DIR / "controller_status.json"
    if status_source.exists():
        shutil.copy2(status_source, destination / "controller_status.json")
    return counts


def resource_statistics(run_id: str) -> Dict[str, float]:
    source = CONTROLLER_EVENT_DIR / "resource_samples.csv"
    if not source.exists():
        raise FileNotFoundError(source)
    with source.open("r", newline="", encoding="utf-8") as file_obj:
        rows = [
            row
            for row in csv.DictReader(file_obj)
            if str(row.get("run_id", "")) == run_id
        ]
    cpu = [float(row["cpu_percent"]) for row in rows if optional_float(row.get("cpu_percent")) is not None]
    memory = [float(row["rss_memory_mb"]) for row in rows if optional_float(row.get("rss_memory_mb")) is not None]
    if not cpu or not memory:
        raise RuntimeError(f"No valid resource samples were found for run {run_id}")
    return {
        "sample_count": float(len(rows)),
        "cpu_usage_percent_mean": statistics.mean(cpu),
        "cpu_usage_percent_std": statistics.stdev(cpu) if len(cpu) > 1 else 0.0,
        "memory_usage_mb_mean": statistics.mean(memory),
        "memory_usage_mb_std": statistics.stdev(memory) if len(memory) > 1 else 0.0,
    }


# ---------------------------------------------------------------------------
# Static and live validation
# ---------------------------------------------------------------------------


def import_topology_module() -> Any:
    import importlib.util

    module_name = "phase22_unknown_source_topology_runtime"
    specification = importlib.util.spec_from_file_location(module_name, TOPOLOGY_PATH)
    if specification is None or specification.loader is None:
        raise ImportError(f"Could not load topology module from {TOPOLOGY_PATH}")
    module = importlib.util.module_from_spec(specification)
    sys.modules[module_name] = module
    specification.loader.exec_module(module)
    return module


def validate_model_artifact() -> Dict[str, Any]:
    import joblib

    pipeline = joblib.load(MODEL_PATH)
    features = list(getattr(pipeline, "feature_names_in_", []))
    if features != EXPECTED_FEATURES:
        raise AssertionError(f"Model feature mismatch: {features}")
    if int(getattr(pipeline, "n_features_in_", 0)) != len(EXPECTED_FEATURES):
        raise AssertionError("Model reports an unexpected feature count.")
    final_estimator = list(pipeline.named_steps.values())[-1]
    if final_estimator.__class__.__name__ != "XGBClassifier":
        raise AssertionError(
            f"Final model must be XGBClassifier, found {final_estimator.__class__.__name__}"
        )
    return {
        "model_path": str(MODEL_PATH.relative_to(PROJECT_ROOT)),
        "model_sha256": sha256_file(MODEL_PATH),
        "feature_count": len(features),
        "final_estimator": final_estimator.__class__.__name__,
    }


def static_validate() -> Dict[str, Any]:
    check_required_files()
    topology = import_topology_module()
    topology_validation = topology.validate_all_topology_definitions()
    if len(topology_validation) != 5:
        raise AssertionError("Expected five topology definitions.")
    model = validate_model_artifact()
    policy = read_json(POLICY_PATH)
    if "attacker" in policy.get(
        "stable_roles",
        {},
    ):
        raise AssertionError(
            "Phase 22 policy must not expose "
            "an attacker stable role."
        )

    explicit_restrictions = [
        rule
        for rule
        in policy.get(
            "policies",
            [],
        )
        if str(
            rule.get(
                "rule_type",
                "",
            )
        ).lower()
        == "restrict"
    ]

    if explicit_restrictions:
        raise AssertionError(
            "Phase 22 policy contains an explicit "
            "source restriction."
        )

    checks = policy.get("assurance", {}).get("checks", [])
    if len(checks) != 6:
        raise AssertionError("Empirical policy must define six assurance checks.")
    controller_source = CONTROLLER_PATH.read_text(encoding="utf-8")
    endpoints = [
        "/phase22/health",
        "/phase22/status",
        "/phase22/timing",
        "/phase22/switches",
        "/phase22/wait/detection",
        "/phase22/wait/mitigation",
        "/phase22/run/start",
        "/phase22/run/reset",
        "/phase22/counters/reset",
        "/phase22/attack/start",
        "/phase22/assurance/start",
        "/phase22/assurance/complete",
        "/phase22/run/end",
    ]
    missing = [endpoint for endpoint in endpoints if endpoint not in controller_source]
    if missing:
        raise AssertionError(f"Controller is missing REST endpoints: {missing}")
    return {
        "static_validation": "PASS",
        "runner_path": str(SCRIPT_PATH),
        "runner_sha256": sha256_file(SCRIPT_PATH),
        "topology_count": len(topology_validation),
        "model": model,
        "policy_rule_count": len(policy.get("policies", [])),
        "assurance_check_count": len(checks),
        "controller_endpoint_count": len(endpoints),
    }


def validate_completed_row(
    row: Mapping[str, Any],
    event_counts: Mapping[str, int],
) -> None:
    defense_mode = str(
        row.get("defense_mode", "")
    )

    if defense_mode not in DEFENSE_MODES:
        raise AssertionError(
            f"Unsupported defense mode in completed row: {defense_mode}"
        )

    required_common = [
        "run_id",
        "timestamp",
        "test_name",
        "defense_mode",
        "ground_truth_attacker_host",
        "ground_truth_attacker_ip",
        "ground_truth_attacker_switch",
        "discovered_attacker_ip",
        "source_discovery_success",
        "source_discovery_method",
        "source_discovery_confidence",
        "source_discovery_latency_ms",
        "repetition",
        "switches",
        "hosts",
        "attack_type",
        "attack_rate",
        "attack_duration_sec",
        "observation_duration_sec",
        "controller_packet_in_count",
        "controller_packet_in_rate",
        "throughput_mbps",
        "packets_transmitted",
        "packet_loss_percent",
        "detection_success",
        "mitigation_success",
        "assurance_executed",
        "attacker_blocked",
        "malicious_flow_blocked_or_removed",
        "legitimate_service_preserved",
        "intended_rule_present",
        "residual_risk",
        "assurance_checks_total",
        "assurance_checks_passed",
        "assurance_success",
        "memory_usage_mb_mean",
        "switches_connected",
        "expected_switches",
        "run_status",
        "notes",
    ]

    missing = [
        field
        for field in required_common
        if row.get(field) in (None, "")
    ]

    if missing:
        raise AssertionError(
            "Completed ablation run has missing fields: "
            f"{missing}"
        )

    positive_common = [
        "controller_packet_in_count",
        "controller_packet_in_rate",
        "throughput_mbps",
        "packets_transmitted",
        "memory_usage_mb_mean",
    ]

    non_positive = [
        field
        for field in positive_common
        if optional_float(row.get(field)) is None
        or float(row[field]) <= 0
    ]

    if non_positive:
        raise AssertionError(
            "Completed ablation run has non-positive "
            f"common metrics: {non_positive}"
        )

    packet_loss = float(
        row["packet_loss_percent"]
    )

    if packet_loss < 0 or packet_loss > 100:
        raise AssertionError(
            "Packet loss is outside [0, 100]."
        )

    residual_risk = float(
        row["residual_risk"]
    )

    if residual_risk < 0 or residual_risk > 1:
        raise AssertionError(
            "Residual risk is outside [0, 1]."
        )

    detection_success = (
        str(row["detection_success"]).lower()
        == "true"
    )

    mitigation_success = (
        str(row["mitigation_success"]).lower()
        == "true"
    )

    assurance_executed = (
        str(row["assurance_executed"]).lower()
        == "true"
    )

    if defense_mode in DETECTION_MODES:
        if not detection_success:
            raise AssertionError(
                f"{defense_mode} did not confirm detection."
            )

        detection_latency = optional_float(
            row.get("detection_latency_ms")
        )

        if (
            detection_latency is None
            or detection_latency <= 0
        ):
            raise AssertionError(
                f"{defense_mode} has invalid detection latency."
            )
    elif detection_success:
        raise AssertionError(
            "The no-defense baseline unexpectedly confirmed detection."
        )

    if defense_mode in MITIGATION_MODES:
        if not mitigation_success:
            raise AssertionError(
                f"{defense_mode} did not confirm mitigation."
            )

        for field in [
            "flow_rule_installation_time_ms",
            "mitigation_response_time_ms",
        ]:
            value = optional_float(
                row.get(field)
            )

            if value is None or value <= 0:
                raise AssertionError(
                    f"{defense_mode} has invalid {field}."
                )
    elif mitigation_success:
        raise AssertionError(
            f"{defense_mode} unexpectedly confirmed mitigation."
        )

    if defense_mode in ASSURANCE_MODES:
        if not assurance_executed:
            raise AssertionError(
                "Full IASH-IBN did not execute assurance."
            )

        if (
            str(row["assurance_success"]).lower()
            != "true"
        ):
            raise AssertionError(
                "Full IASH-IBN assurance did not succeed."
            )

        if (
            int(row["assurance_checks_total"]) != 6
            or int(row["assurance_checks_passed"]) != 6
        ):
            raise AssertionError(
                "Full IASH-IBN did not pass all six checks."
            )

        recovery_time = optional_float(
            row.get("recovery_time_ms")
        )

        if recovery_time is None or recovery_time <= 0:
            raise AssertionError(
                "Full IASH-IBN has invalid recovery time."
            )
    elif assurance_executed:
        raise AssertionError(
            f"{defense_mode} unexpectedly executed assurance."
        )

    source_discovery_success = (
        str(
            row[
                "source_discovery_success"
            ]
        ).strip().lower()
        == "true"
    )

    if not source_discovery_success:
        raise AssertionError(
            "Unknown-source discovery did not succeed."
        )

    if (
        str(
            row[
                "discovered_attacker_ip"
            ]
        )
        != str(
            row[
                "ground_truth_attacker_ip"
            ]
        )
    ):
        raise AssertionError(
            "Discovered source does not match "
            "runner-only ground truth."
        )

    if float(
        row[
            "source_discovery_latency_ms"
        ]
    ) <= 0:
        raise AssertionError(
            "Source-discovery latency is invalid."
        )

    if int(row["switches_connected"]) != int(
        row["expected_switches"]
    ):
        raise AssertionError(
            "Connected switch count does not match expectation."
        )

    insufficient = {
        filename: event_counts.get(filename, 0)
        for filename, minimum
        in REQUIRED_BASE_EVENT_COUNTS.items()
        if event_counts.get(filename, 0) < minimum
    }

    if defense_mode in DETECTION_MODES:
        if event_counts.get(
            "detection_events.csv",
            0,
        ) < 1:
            insufficient[
                "detection_events.csv"
            ] = 0

    if defense_mode in MITIGATION_MODES:
        if event_counts.get(
            "mitigation_events.csv",
            0,
        ) < 1:
            insufficient[
                "mitigation_events.csv"
            ] = 0

    if insufficient:
        raise AssertionError(
            "Required controller event logs are empty: "
            f"{insufficient}"
        )


# ---------------------------------------------------------------------------
# Metadata
# ---------------------------------------------------------------------------


def create_metadata(
    session_id: str,
    args: argparse.Namespace,
    topology_module: Any,
    command_paths: Mapping[str, str],
) -> Dict[str, Any]:
    if METADATA_FILE.exists():
        METADATA_BACKUP_DIR.mkdir(parents=True, exist_ok=True)
        backup = METADATA_BACKUP_DIR / f"phase22_unknown_source_metadata_{compact_utc_timestamp()}.json"
        shutil.copy2(METADATA_FILE, backup)

    topology_definitions = []
    for scale_key in SCALE_ORDER:
        spec = topology_module.build_topology_spec(
            scale_key=scale_key,
            bandwidth_mbps=args.bandwidth_mbps,
            link_delay=args.link_delay,
            controller_ip=args.controller_ip,
            controller_port=args.controller_port,
        )
        topology_definitions.append(
            {
                "scale_key": scale_key,
                "display_name": spec["display_name"],
                "switches": spec["switch_count"],
                "hosts": spec["host_count"],
                "links": spec["link_count"],
                "stable_host_roles": spec["stable_host_roles"],
            }
        )

    attack_command = (
        f"{sys.executable} scripts/run_phase22_unknown_source.py _udp_sender "
        f"--target-ip 10.0.0.100 --target-port {args.udp_attack_port} "
        f"--rate-pps {args.attack_rate_pps} --duration-sec {args.attack_duration_sec} "
        f"--payload-bytes {args.udp_payload_bytes} --label controlled_udp_flood"
    )

    metadata: Dict[str, Any] = {
        "generated_at_utc": utc_now_iso(),
        "session_id": session_id,
        "mode": args.mode,
        "repository": {
            "path": str(PROJECT_ROOT),
            "git_commit": command_version(["git", "rev-parse", "HEAD"]),
            "git_status_short": command_version(["git", "status", "--short"]),
        },
        "environment": {
            "operating_system": platform.platform(),
            "kernel": platform.release(),
            "python_version": sys.version,
            "ryu_version": command_version(["ryu-manager", "--version"]),
            "mininet_version": command_version(["mn", "--version"]),
            "open_vswitch_version": command_version(["ovs-vsctl", "--version"]),
            "openflow_version": "OpenFlow13",
            "iperf3_version": command_version(["iperf3", "--version"]),
            "psutil_version": package_version("psutil"),
            "xgboost_version": package_version("xgboost"),
            "scikit_learn_version": package_version("scikit-learn"),
            "pandas_version": package_version("pandas"),
            "numpy_version": package_version("numpy"),
            "command_paths": dict(command_paths),
        },
        "model": {
            "path": str(MODEL_PATH.relative_to(PROJECT_ROOT)),
            "sha256": sha256_file(MODEL_PATH),
            "feature_count": 18,
            "feature_schema": EXPECTED_FEATURES,
        },
        "topology_definitions": topology_definitions,
        "experiment": {
            "repetitions": args.repetitions,
            "scales": args.scales,
            "attack_type": "udp_flood",
            "source_selection": (
                "Generic non-role host selected "
                "per repetition"
            ),
            "source_identity_sent_to_controller": False,
            "ground_truth_usage": (
                "Runner-only post-detection validation"
            ),
            "target_host": "h3",
            "target_ip": "10.0.0.100",
            "udp_destination_port": args.udp_attack_port,
            "attack_rate_pps": args.attack_rate_pps,
            "attack_duration_sec": args.attack_duration_sec,
            "attack_command": attack_command,
            "background_rate_pps": args.background_rate_pps,
            "background_duration_sec": args.observation_duration_sec,
            "measurement_window_duration_sec": args.observation_duration_sec,
            "throughput_duration_sec": args.throughput_duration_sec,
            "packet_loss_duration_sec": args.packet_loss_duration_sec,
            "bandwidth_mbps": args.bandwidth_mbps,
            "link_delay": args.link_delay,
        },
        "timing_definitions": {
            "detection_latency_ms": "1000 * (detection_timestamp - attack_start_timestamp)",
            "flow_rule_installation_time_ms": "1000 * (barrier_reply_timestamp - flow_mod_send_timestamp)",
            "mitigation_response_time_ms": "1000 * (barrier_reply_timestamp - detection_timestamp)",
            "recovery_time_ms": "1000 * (assurance_success_timestamp - attack_start_timestamp)",
        },
        "confidence_interval_method": (
            "Student's t two-sided 95% confidence interval with sample standard deviation; "
            "for the full experiment n=5 and degrees of freedom=4."
        ),
        "output_files": {
            "run_level_csv": str((SMOKE_CSV if args.mode == "smoke" else RUN_CSV).relative_to(PROJECT_ROOT)),
            "controller_events": str(CONTROLLER_EVENT_DIR.relative_to(PROJECT_ROOT)),
        },
        "session_status": "RUNNING",
        "completed_runs": 0,
        "failed_runs": 0,
    }
    atomic_write_json(METADATA_FILE, metadata)
    return metadata


# ---------------------------------------------------------------------------
# Per-run execution
# ---------------------------------------------------------------------------


def make_run_id(
    session_id: str,
    scale_key: str,
    defense_mode: str,
    repetition: int,
) -> str:
    safe_scale = re.sub(
        r"[^A-Za-z0-9]+",
        "-",
        scale_key,
    ).strip("-").upper()

    safe_mode = re.sub(
        r"[^A-Za-z0-9]+",
        "-",
        defense_mode,
    ).strip("-").upper()

    return (
        f"PH22-{session_id}-{safe_mode}-"
        f"{safe_scale}-R{repetition:02d}"
    )


def perform_outcome_assessment(
    *,
    net: Any,
    api: ControllerAPI,
    run_id: str,
    metadata: Mapping[str, Any],
    service_port: int,
    expected_switches: int,
    record_controller_assurance: bool,
    ground_truth_attacker_host: str,
    ground_truth_attacker_ip: str,
    ground_truth_attacker_switch: str,
) -> Dict[str, Any]:
    """Evaluate discovery against runner-only hidden ground truth."""

    role_map = metadata["stable_host_roles"]

    attacker = net.get(
        ground_truth_attacker_host
    )
    protected_server = net.get(
        role_map[
            "protected_server"
        ][
            "host_name"
        ]
    )
    client1 = net.get(
        role_map[
            "legitimate_client_1"
        ][
            "host_name"
        ]
    )
    client2 = net.get(
        role_map[
            "legitimate_client_2"
        ][
            "host_name"
        ]
    )

    target_ip = str(
        role_map[
            "protected_server"
        ][
            "ip_address"
        ]
    )

    assurance_dir = (
        ASSURANCE_LOG_DIR
        / run_id
    )

    assurance_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    if record_controller_assurance:
        api.post(
            "/assurance/start"
        )

    status_before = api.get(
        "/status"
    )

    discovered_attacker_ip = str(
        status_before.get(
            "discovered_attacker_ip",
            "",
        )
    )

    source_discovery_success = (
        bool(discovered_attacker_ip)
        and discovered_attacker_ip
        == ground_truth_attacker_ip
    )

    rule_source_ip = (
        discovered_attacker_ip
        or ground_truth_attacker_ip
    )

    before_dumps = dump_ovs_flows(
        net,
        assurance_dir,
        "before_probe",
    )

    before_rules = parse_source_drop_rules(
        before_dumps,
        rule_source_ip,
    )

    before_packets = int(
        before_rules.get(
            ground_truth_attacker_switch,
            {},
        ).get(
            "total_packets",
            0,
        )
    )

    attacker_ping_path = (
        assurance_dir
        / "attacker_post_mitigation_ping.txt"
    )

    attacker_ping = run_ping_probe(
        attacker,
        target_ip,
        count=3,
        interval_sec=0.2,
        output_path=attacker_ping_path,
    )

    server_local_probe = run_tcp_probe_with_retries(
        protected_server,
        "127.0.0.1",
        service_port,
        attempts=3,
        retry_interval_sec=0.25,
    )

    # For Phase 22 unknown-source validation, application liveness
    # and legitimate network reachability are checked separately.
    # The local TCP probe confirms the protected service remains alive.
    # ICMP probes from legitimate clients confirm that mitigation did
    # not isolate legitimate hosts while blocking only the discovered source.
    client1_probe = run_ping_probe(
        client1,
        target_ip,
        count=3,
        interval_sec=0.2,
        output_path=assurance_dir / "client1_post_mitigation_ping.txt",
    )

    client2_probe = run_ping_probe(
        client2,
        target_ip,
        count=3,
        interval_sec=0.2,
        output_path=assurance_dir / "client2_post_mitigation_ping.txt",
    )

    after_dumps = dump_ovs_flows(
        net,
        assurance_dir,
        "after_probe",
    )

    after_rules = parse_source_drop_rules(
        after_dumps,
        rule_source_ip,
    )

    after_packets = int(
        after_rules.get(
            ground_truth_attacker_switch,
            {},
        ).get(
            "total_packets",
            0,
        )
    )

    status = api.get(
        "/status"
    )

    checks = {
        "discovered_source_matches_ground_truth":
            source_discovery_success,
        "attacker_cannot_reach_target": (
            attacker_ping[
                "packets_transmitted"
            ] > 0
            and attacker_ping[
                "packets_received"
            ] == 0
        ),
        "malicious_flow_blocked_or_removed": (
            ground_truth_attacker_switch
            in after_rules
            and after_packets
            > before_packets
        ),
        "legitimate_service_reachable": bool(
            server_local_probe.get(
                "success"
            )
            and client1_probe.get(
                "packets_received",
                0,
            ) > 0
            and client2_probe.get(
                "packets_received",
                0,
            ) > 0
        ),
        "intended_openflow_rule_present": (
            len(after_rules)
            == expected_switches
            and all(
                switch.name
                in after_rules
                for switch in net.switches
            )
        ),
        "all_expected_switches_connected": bool(
            status.get(
                "all_expected_switches_connected"
            )
            and int(
                status.get(
                    "connected_switches",
                    0,
                )
            )
            == expected_switches
        ),
    }

    success = all(
        checks.values()
    )

    if record_controller_assurance:
        completed_status = api.post(
            "/assurance/complete",
            {
                "checks": checks,
                "assurance_success": success,
            },
        )
    else:
        completed_status = status

    result = {
        "run_id": run_id,
        "timestamp": utc_now_iso(),
        "ground_truth_attacker_host":
            ground_truth_attacker_host,
        "ground_truth_attacker_ip":
            ground_truth_attacker_ip,
        "ground_truth_attacker_switch":
            ground_truth_attacker_switch,
        "discovered_attacker_ip":
            discovered_attacker_ip,
        "source_discovery_success":
            source_discovery_success,
        "source_discovery_method":
            status.get(
                "discovery_method",
                "",
            ),
        "source_discovery_confidence":
            status.get(
                "discovery_confidence",
                0.0,
            ),
        "source_discovery_latency_ms":
            status.get(
                "detection_latency_ms",
                None,
            ),
        "checks": checks,
        "assurance_checks_total":
            len(checks),
        "assurance_checks_passed":
            sum(
                bool(value)
                for value
                in checks.values()
            ),
        "assurance_executed":
            bool(
                record_controller_assurance
            ),
        "assurance_success": success,
        "residual_risk": (
            1.0
            - sum(
                bool(value)
                for value
                in checks.values()
            )
            / len(checks)
        ),
        "attacker_ping": attacker_ping,
        "server_local_service_probe":
            server_local_probe,
        "client1_service_probe":
            client1_probe,
        "client2_service_probe":
            client2_probe,
        "drop_rule_switches_before":
            sorted(before_rules),
        "drop_rule_switches_after":
            sorted(after_rules),
        "attacker_switch":
            ground_truth_attacker_switch,
        "attacker_drop_packets_before":
            before_packets,
        "attacker_drop_packets_after":
            after_packets,
        "controller_status_after_assurance":
            completed_status,
    }

    atomic_write_json(
        assurance_dir
        / "assurance_result.json",
        result,
    )

    return result


def execute_single_run(
    *,
    args: argparse.Namespace,
    topology_module: Any,
    api: ControllerAPI,
    session_id: str,
    scale_key: str,
    repetition: int,
    run_csv_path: Path,
) -> Dict[str, Any]:
    run_id = make_run_id(
        session_id,
        scale_key,
        args.defense_mode,
        repetition,
    )
    if run_id in existing_run_ids(run_csv_path):
        raise RuntimeError(f"Duplicate run_id already exists in {run_csv_path}: {run_id}")

    run_timestamp = utc_now_iso()
    run_dir = RUN_ARTIFACT_DIR / run_id
    event_slice_dir = run_dir / "controller_events"
    run_dir.mkdir(parents=True, exist_ok=True)

    net = None
    processes: List[ManagedProcess] = []
    controller_run_started = False
    status: Dict[str, Any] = {}
    timing: Dict[str, Any] = {}
    topology_metadata: Dict[str, Any] = {}
    throughput: Dict[str, Any] = {}
    packet_loss: Dict[str, Any] = {}
    assurance: Dict[str, Any] = {}
    event_counts: Dict[str, int] = {}
    failure_reason = ""
    ground_truth_attacker_host = ""
    ground_truth_attacker_ip = ""
    ground_truth_attacker_switch = ""

    row: MutableMapping[str, Any] = {field: "" for field in RUN_FIELDS}
    row.update(
        {
            "run_id": run_id,
            "timestamp": run_timestamp,
            "test_name": scale_key,
            "defense_mode": args.defense_mode,
            "repetition": repetition,
            "attack_type": "udp_flood",
            "attack_rate": args.attack_rate_pps,
            "attack_duration_sec": args.attack_duration_sec,
            "run_status": "FAILED",
        }
    )

    try:
        print(f"\n{'=' * 78}\nRUN {run_id}\n{'=' * 78}")
        # Do not run `mn -c` here. The controller is already active,
        # and Mininet cleanup terminates controller processes.
        removed = clean_stale_phase20_bridges()
        print(f"Cleaned stale Phase 22 bridges: {removed or 'none'}")

        net, topology_metadata = topology_module.start_network(
            scale_key=scale_key,
            bandwidth_mbps=args.bandwidth_mbps,
            link_delay=args.link_delay,
            controller_ip=args.controller_ip,
            controller_port=args.controller_port,
            connection_timeout_seconds=args.switch_timeout_sec,
            require_all_switches=True,
            log_level=args.mininet_log_level,
        )
        expected_switches = int(topology_metadata["expected_switches"])
        switch_status = api.wait_for_switches(expected_switches, args.switch_timeout_sec)

        smoke = topology_module.run_connectivity_smoke_test(
            net=net,
            metadata=topology_metadata,
            timeout_seconds=1,
            retries=2,
        )
        topology_record = {
            "run_id": run_id,
            "timestamp": utc_now_iso(),
            "topology": topology_metadata,
            "controller_switch_status": switch_status,
            "connectivity_smoke_test": smoke,
        }
        atomic_write_json(TOPOLOGY_LOG_DIR / f"{run_id}.json", topology_record)
        if not smoke.get("all_pairs_passed"):
            raise RuntimeError(f"Connectivity smoke test failed: {smoke.get('failed_pairs')}")

        role_map = topology_metadata[
            "stable_host_roles"
        ]

        client1 = net.get(
            role_map[
                "legitimate_client_1"
            ][
                "host_name"
            ]
        )

        client2 = net.get(
            role_map[
                "legitimate_client_2"
            ][
                "host_name"
            ]
        )

        protected_server = net.get(
            role_map[
                "protected_server"
            ][
                "host_name"
            ]
        )

        background_client = net.get(
            role_map[
                "background_client"
            ][
                "host_name"
            ]
        )

        target_ip = str(
            role_map[
                "protected_server"
            ][
                "ip_address"
            ]
        )

        # Select a generic host that has no stable policy role.
        # The controller does not receive this identity.
        reserved_names = {
            str(record["host_name"])
            for record
            in role_map.values()
        }

        unknown_source_candidates = [
            record
            for record
            in topology_metadata[
                "hosts"
            ]
            if str(
                record["name"]
            )
            not in reserved_names
        ]

        unknown_source_candidates.sort(
            key=lambda record: int(
                record.get(
                    "host_index",
                    0,
                )
            )
        )

        if not unknown_source_candidates:
            raise RuntimeError(
                "No generic host is available "
                "for unknown-source validation."
            )

        selected_source = (
            unknown_source_candidates[
                (
                    repetition - 1
                )
                % len(
                    unknown_source_candidates
                )
            ]
        )

        ground_truth_attacker_host = str(
            selected_source[
                "name"
            ]
        )

        ground_truth_attacker_ip = str(
            selected_source[
                "ip_address"
            ]
        )

        ground_truth_attacker_switch = str(
            selected_source[
                "attached_switch"
            ]
        )

        attacker = net.get(
            ground_truth_attacker_host
        )

        attacker_ip = (
            ground_truth_attacker_ip
        )

        topology_record[
            "hidden_ground_truth"
        ] = {
            "evaluation_only": True,
            "not_sent_to_controller": True,
            "attacker_host":
                ground_truth_attacker_host,
            "attacker_ip":
                ground_truth_attacker_ip,
            "attacker_switch":
                ground_truth_attacker_switch,
        }

        atomic_write_json(
            TOPOLOGY_LOG_DIR
            / f"{run_id}.json",
            topology_record,
        )

        api.post(
            "/run/start",
            {
                "run_id": run_id,
                "topology": scale_key,
                "defense_mode": args.defense_mode,
                "repetition": repetition,
                "expected_switches": expected_switches,
                "observation_duration_sec": args.observation_duration_sec,
                "target_ip": target_ip,
                "attack_type": "udp_flood",
            },
        )
        controller_run_started = True

        service_lifetime = (
            args.observation_duration_sec
            + args.detection_timeout_sec
            + args.mitigation_timeout_sec
            + 30.0
        )
        tcp_service = start_host_process(
            protected_server,
            "protected_tcp_service",
            [
                sys.executable,
                str(SCRIPT_PATH),
                "_tcp_service",
                "--listen-port",
                str(args.service_port),
                "--duration-sec",
                str(service_lifetime),
            ],
            run_dir / "protected_tcp_service.log",
        )
        processes.append(tcp_service)

        udp_sink = start_host_process(
            protected_server,
            "udp_sink",
            [
                sys.executable,
                str(SCRIPT_PATH),
                "_udp_sink",
                "--listen-port",
                str(args.udp_attack_port),
                "--duration-sec",
                str(service_lifetime),
            ],
            run_dir / "udp_sink.log",
        )
        processes.append(udp_sink)
        baseline_service_probe = wait_for_tcp_service(
            client1,
            target_ip,
            args.service_port,
            timeout_sec=6.0,
        )
        atomic_write_json(
            run_dir / "baseline_service_probe.json",
            baseline_service_probe,
        )

        api.post("/counters/reset")
        local_window_start = time.monotonic()

        iperf_server_path = IPERF_LOG_DIR / f"{run_id}_server.json"
        iperf_client_path = IPERF_LOG_DIR / f"{run_id}_client.json"
        iperf_server = start_host_process(
            protected_server,
            "iperf3_server",
            ["iperf3", "-s", "-1", "-p", str(args.iperf_port), "-J"],
            iperf_server_path,
        )
        processes.append(iperf_server)
        time.sleep(1.0)

        background = start_host_process(
            background_client,
            "legitimate_background_udp",
            [
                sys.executable,
                str(SCRIPT_PATH),
                "_udp_sender",
                "--target-ip",
                target_ip,
                "--target-port",
                str(args.udp_attack_port),
                "--rate-pps",
                str(args.background_rate_pps),
                "--duration-sec",
                str(args.observation_duration_sec),
                "--payload-bytes",
                str(args.udp_payload_bytes),
                "--label",
                "legitimate_background_udp",
            ],
            BACKGROUND_LOG_DIR / f"{run_id}.json",
        )
        processes.append(background)

        iperf_client = start_host_process(
            client1,
            "iperf3_client",
            [
                "iperf3",
                "-c",
                target_ip,
                "-p",
                str(args.iperf_port),
                "-t",
                str(args.throughput_duration_sec),
                "-J",
            ],
            iperf_client_path,
        )
        processes.append(iperf_client)

        ping_count = max(5, int(math.ceil(args.packet_loss_duration_sec / args.ping_interval_sec)))
        ping_path = PACKET_LOSS_LOG_DIR / f"{run_id}.txt"
        ping_process = start_host_process(
            client2,
            "packet_loss_ping",
            [
                "ping",
                "-n",
                "-q",
                "-i",
                str(args.ping_interval_sec),
                "-c",
                str(ping_count),
                "-W",
                "1",
                target_ip,
            ],
            ping_path,
        )
        processes.append(ping_process)

        time.sleep(args.pre_attack_sec)
        attack_event_id = f"ATTACK-{run_id}"
        api.post(
            "/attack/start",
            {
                "attack_event_id": attack_event_id,
                "attack_type": "udp_flood",
                "target_ip": target_ip,
            },
        )

        attack_command = [
            sys.executable,
            str(SCRIPT_PATH),
            "_udp_sender",
            "--target-ip",
            target_ip,
            "--target-port",
            str(args.udp_attack_port),
            "--rate-pps",
            str(args.attack_rate_pps),
            "--duration-sec",
            str(args.attack_duration_sec),
            "--payload-bytes",
            str(args.udp_payload_bytes),
            "--label",
            "controlled_udp_flood",
        ]
        attack = start_host_process(
            attacker,
            "controlled_udp_flood",
            attack_command,
            ATTACK_LOG_DIR / f"{run_id}.json",
        )
        processes.append(attack)

        defense_mode = args.defense_mode
        detection_expected = (
            defense_mode in DETECTION_MODES
        )
        mitigation_expected = (
            defense_mode in MITIGATION_MODES
        )
        assurance_enabled = (
            defense_mode in ASSURANCE_MODES
        )

        if detection_expected:
            detection_wait = api.get(
                "/wait/detection?"
                + urllib.parse.urlencode(
                    {
                        "timeout":
                            args.detection_timeout_sec
                    }
                ),
                timeout=(
                    args.detection_timeout_sec
                    + 5.0
                ),
            )

            if not detection_wait.get("satisfied"):
                raise TimeoutError(
                    f"{defense_mode} detection was not "
                    f"confirmed: {detection_wait}"
                )
        else:
            # Allow the undefended attack to remain active before
            # measuring its post-attack security state.
            time.sleep(
                min(
                    2.0,
                    max(
                        0.5,
                        args.attack_duration_sec
                        / 2.0,
                    ),
                )
            )

        if mitigation_expected:
            mitigation_wait = api.get(
                "/wait/mitigation?"
                + urllib.parse.urlencode(
                    {
                        "timeout":
                            args.mitigation_timeout_sec
                    }
                ),
                timeout=(
                    args.mitigation_timeout_sec
                    + 5.0
                ),
            )

            if not mitigation_wait.get("satisfied"):
                raise TimeoutError(
                    f"{defense_mode} mitigation was not "
                    f"confirmed: {mitigation_wait}"
                )

        assurance = perform_outcome_assessment(
            net=net,
            api=api,
            run_id=run_id,
            metadata=topology_metadata,
            service_port=args.service_port,
            expected_switches=expected_switches,
            record_controller_assurance=(
                assurance_enabled
            ),
            ground_truth_attacker_host=(
                ground_truth_attacker_host
            ),
            ground_truth_attacker_ip=(
                ground_truth_attacker_ip
            ),
            ground_truth_attacker_switch=(
                ground_truth_attacker_switch
            ),
        )

        if (
            assurance_enabled
            and not assurance["assurance_success"]
        ):
            raise RuntimeError(
                "Full IASH-IBN assurance failed: "
                f"{assurance['checks']}"
            )

        if (
            not assurance_enabled
            and assurance["assurance_executed"]
        ):
            raise AssertionError(
                f"{defense_mode} unexpectedly executed "
                "the assurance component."
            )

        wait_managed(
            attack,
            timeout=args.attack_duration_sec + 10.0,
            require_zero=True,
        )
        wait_managed(
            iperf_client,
            timeout=args.throughput_duration_sec + 15.0,
            require_zero=True,
        )
        wait_managed(
            iperf_server,
            timeout=args.throughput_duration_sec + 15.0,
            require_zero=True,
        )
        wait_managed(
            ping_process,
            timeout=args.packet_loss_duration_sec + 15.0,
            require_zero=False,
        )
        wait_managed(
            background,
            timeout=args.observation_duration_sec + 15.0,
            require_zero=True,
        )

        throughput = parse_iperf_client(iperf_client_path)
        packet_loss = parse_ping_output(ping_path.read_text(encoding="utf-8", errors="replace"))
        atomic_write_json(PACKET_LOSS_LOG_DIR / f"{run_id}.json", packet_loss)

        remaining = args.observation_duration_sec - (time.monotonic() - local_window_start)
        if remaining > 0:
            time.sleep(remaining)

        api.post("/run/end", {"run_status": "COMPLETED", "failure_reason": ""})
        status = api.get("/status")
        timing = api.get("/timing")
        atomic_write_json(run_dir / "controller_status_final.json", status)
        atomic_write_json(run_dir / "timing.json", timing)

        # Give the resource sampler a short opportunity to flush its current row.
        time.sleep(0.2)
        event_counts = export_controller_event_slices(run_id, event_slice_dir)
        resources = resource_statistics(run_id)

        row.update(
            {
                "test_name": topology_metadata["display_name"],
                "defense_mode": args.defense_mode,
                "ground_truth_attacker_host": (
                    ground_truth_attacker_host
                ),
                "ground_truth_attacker_ip": (
                    ground_truth_attacker_ip
                ),
                "ground_truth_attacker_switch": (
                    ground_truth_attacker_switch
                ),
                "discovered_attacker_ip": (
                    assurance.get(
                        "discovered_attacker_ip",
                        status.get(
                            "discovered_attacker_ip",
                            "",
                        ),
                    )
                ),
                "source_discovery_success": bool_text(
                    assurance.get(
                        "source_discovery_success",
                        False,
                    )
                ),
                "source_discovery_method": (
                    assurance.get(
                        "source_discovery_method",
                        status.get(
                            "discovery_method",
                            "",
                        ),
                    )
                ),
                "source_discovery_confidence": (
                    assurance.get(
                        "source_discovery_confidence",
                        status.get(
                            "discovery_confidence",
                            "",
                        ),
                    )
                ),
                "source_discovery_latency_ms": (
                    assurance.get(
                        "source_discovery_latency_ms",
                        status.get(
                            "detection_latency_ms",
                            "",
                        ),
                    )
                ),
                "switches": topology_metadata["switch_count"],
                "hosts": topology_metadata["host_count"],
                "observation_duration_sec": status.get("observation_duration_sec"),
                "controller_packet_in_count": status.get("packet_in_count"),
                "controller_packet_in_rate": status.get("controller_packet_in_rate"),
                "flow_rule_installation_time_ms": timing.get("flow_rule_installation_time_ms"),
                "detection_latency_ms": timing.get("detection_latency_ms"),
                "mitigation_response_time_ms": timing.get("mitigation_response_time_ms"),
                "recovery_time_ms": timing.get("recovery_time_ms"),
                "throughput_mbps": round(float(throughput["throughput_mbps"]), 6),
                "packets_transmitted": packet_loss["packets_transmitted"],
                "packets_received": packet_loss["packets_received"],
                "packet_loss_percent": round(float(packet_loss["packet_loss_percent"]), 6),
                "detection_success": bool_text(
                    status.get(
                        "detection_confirmed",
                        False,
                    )
                ),
                "mitigation_success": bool_text(
                    status.get(
                        "mitigation_confirmed",
                        False,
                    )
                ),
                "assurance_executed": bool_text(
                    assurance[
                        "assurance_executed"
                    ]
                ),
                "attacker_blocked": bool_text(
                    assurance["checks"][
                        "attacker_cannot_reach_target"
                    ]
                ),
                "malicious_flow_blocked_or_removed": bool_text(
                    assurance["checks"][
                        "malicious_flow_blocked_or_removed"
                    ]
                ),
                "legitimate_service_preserved": bool_text(
                    assurance["checks"][
                        "legitimate_service_reachable"
                    ]
                ),
                "intended_rule_present": bool_text(
                    assurance["checks"][
                        "intended_openflow_rule_present"
                    ]
                ),
                "residual_risk": round(
                    float(
                        assurance[
                            "residual_risk"
                        ]
                    ),
                    6,
                ),
                "assurance_checks_total": assurance["assurance_checks_total"],
                "assurance_checks_passed": assurance["assurance_checks_passed"],
                "assurance_success": bool_text(assurance["assurance_success"]),
                "cpu_usage_percent_mean": round(resources["cpu_usage_percent_mean"], 6),
                "cpu_usage_percent_std": round(resources["cpu_usage_percent_std"], 6),
                "memory_usage_mb_mean": round(resources["memory_usage_mb_mean"], 6),
                "memory_usage_mb_std": round(resources["memory_usage_mb_std"], 6),
                "switches_connected": status.get("connected_switches"),
                "expected_switches": status.get("expected_switches"),
                "run_status": "COMPLETED",
                "notes": json.dumps(
                    {
                        "attack_event_id": attack_event_id,
                        "event_counts": event_counts,
                        "iperf_retransmissions": throughput.get("retransmissions"),
                        "assurance_checks": assurance["checks"],
                    },
                    sort_keys=True,
                ),
            }
        )
        validate_completed_row(row, event_counts)
        print(f"Run validation PASS: {run_id}")

    except Exception as error:
        failure_reason = f"{type(error).__name__}: {error}"
        print(f"Run FAILED: {run_id}: {failure_reason}", file=sys.stderr)
        traceback.print_exc()
        if controller_run_started:
            try:
                api.post(
                    "/run/end",
                    {"run_status": "FAILED", "failure_reason": failure_reason},
                )
            except Exception:
                pass
            try:
                status = api.get("/status")
            except Exception:
                status = {}
            try:
                timing = api.get("/timing")
            except Exception:
                timing = {}
        try:
            event_counts = export_controller_event_slices(run_id, event_slice_dir)
        except Exception:
            event_counts = {}
        row.update(
            {
                "test_name": topology_metadata.get("display_name", scale_key),
                "defense_mode": args.defense_mode,
                "ground_truth_attacker_host": (
                    ground_truth_attacker_host
                ),
                "ground_truth_attacker_ip": (
                    ground_truth_attacker_ip
                ),
                "ground_truth_attacker_switch": (
                    ground_truth_attacker_switch
                ),
                "discovered_attacker_ip": (
                    assurance.get(
                        "discovered_attacker_ip",
                        status.get(
                            "discovered_attacker_ip",
                            "",
                        ),
                    )
                ),
                "source_discovery_success": bool_text(
                    assurance.get(
                        "source_discovery_success",
                        False,
                    )
                ),
                "source_discovery_method": (
                    assurance.get(
                        "source_discovery_method",
                        status.get(
                            "discovery_method",
                            "",
                        ),
                    )
                ),
                "source_discovery_confidence": (
                    assurance.get(
                        "source_discovery_confidence",
                        status.get(
                            "discovery_confidence",
                            "",
                        ),
                    )
                ),
                "source_discovery_latency_ms": (
                    assurance.get(
                        "source_discovery_latency_ms",
                        status.get(
                            "detection_latency_ms",
                            "",
                        ),
                    )
                ),
                "switches": topology_metadata.get("switch_count", ""),
                "hosts": topology_metadata.get("host_count", ""),
                "observation_duration_sec": status.get("observation_duration_sec", ""),
                "controller_packet_in_count": status.get("packet_in_count", ""),
                "controller_packet_in_rate": status.get("controller_packet_in_rate", ""),
                "flow_rule_installation_time_ms": timing.get("flow_rule_installation_time_ms", ""),
                "detection_latency_ms": timing.get("detection_latency_ms", ""),
                "mitigation_response_time_ms": timing.get("mitigation_response_time_ms", ""),
                "recovery_time_ms": timing.get("recovery_time_ms", ""),
                "throughput_mbps": throughput.get("throughput_mbps", ""),
                "packets_transmitted": packet_loss.get("packets_transmitted", ""),
                "packets_received": packet_loss.get("packets_received", ""),
                "packet_loss_percent": packet_loss.get("packet_loss_percent", ""),
                "detection_success": (
                    bool_text(
                        status.get(
                            "detection_confirmed",
                            False,
                        )
                    )
                    if status
                    else ""
                ),
                "mitigation_success": (
                    bool_text(
                        status.get(
                            "mitigation_confirmed",
                            False,
                        )
                    )
                    if status
                    else ""
                ),
                "assurance_executed": (
                    bool_text(
                        assurance.get(
                            "assurance_executed",
                            False,
                        )
                    )
                    if assurance
                    else ""
                ),
                "attacker_blocked": "",
                "malicious_flow_blocked_or_removed": "",
                "legitimate_service_preserved": "",
                "intended_rule_present": "",
                "residual_risk": assurance.get(
                    "residual_risk",
                    "",
                ),
                "assurance_checks_total": assurance.get("assurance_checks_total", ""),
                "assurance_checks_passed": assurance.get("assurance_checks_passed", ""),
                "assurance_success": (
                    bool_text(assurance.get("assurance_success"))
                    if "assurance_success" in assurance
                    else ""
                ),
                "switches_connected": status.get("connected_switches", ""),
                "expected_switches": status.get("expected_switches", ""),
                "run_status": "FAILED",
                "notes": json.dumps(
                    {"failure_reason": failure_reason, "event_counts": event_counts},
                    sort_keys=True,
                ),
            }
        )
        atomic_write_json(
            run_dir / "failure.json",
            {
                "run_id": run_id,
                "timestamp": utc_now_iso(),
                "failure_reason": failure_reason,
                "status": status,
                "timing": timing,
                "event_counts": event_counts,
                "traceback": traceback.format_exc(),
            },
        )

    finally:
        for process in reversed(processes):
            process.terminate()
        if net is not None:
            try:
                topology_module.safe_cleanup(net)
            except Exception as cleanup_error:
                print(f"Mininet cleanup warning: {cleanup_error}", file=sys.stderr)
        # Do not run `mn -c` between runs because the shared Ryu
        # controller must remain active. The current Mininet network
        # has already been stopped above using safe_cleanup(net).
        try:
            clean_stale_phase20_bridges()
        except Exception as cleanup_error:
            print(f"OVS cleanup warning: {cleanup_error}", file=sys.stderr)

    append_csv_row(run_csv_path, RUN_FIELDS, row)
    atomic_write_json(run_dir / "run_record.json", dict(row))
    return dict(row)


# ---------------------------------------------------------------------------
# CLI and main orchestration
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run the live Phase 22 empirical Mininet/Ryu experiment."
    )
    parser.add_argument("--static-validate", action="store_true")
    parser.add_argument("--mode", choices=("smoke", "full", "single"), default="smoke")
    parser.add_argument("--scale", choices=SCALE_ORDER)
    parser.add_argument("--repetitions", type=int)
    parser.add_argument("--continue-on-failure", action="store_true")
    parser.add_argument(
        "--defense-mode",
        choices=DEFENSE_MODES,
        default="full_iash_ibn",
        help=(
            "Ablation configuration to evaluate. "
            "Each invocation executes one defense mode."
        ),
    )
    parser.add_argument("--controller-ip", default="127.0.0.1")
    parser.add_argument("--controller-port", type=int, default=6653)
    parser.add_argument("--controller-rest-port", type=int, default=8080)
    parser.add_argument("--controller-readiness-timeout-sec", type=float, default=40.0)
    parser.add_argument("--switch-timeout-sec", type=float, default=30.0)
    parser.add_argument("--detection-timeout-sec", type=float, default=20.0)
    parser.add_argument("--mitigation-timeout-sec", type=float, default=20.0)
    parser.add_argument("--stats-interval-sec", type=float, default=1.0)
    parser.add_argument("--resource-interval-sec", type=float, default=1.0)
    parser.add_argument("--bandwidth-mbps", type=float, default=100.0)
    parser.add_argument("--link-delay", default="2ms")
    parser.add_argument("--attack-rate-pps", type=float)
    parser.add_argument("--attack-duration-sec", type=float)
    parser.add_argument("--observation-duration-sec", type=float)
    parser.add_argument("--throughput-duration-sec", type=float)
    parser.add_argument("--packet-loss-duration-sec", type=float)
    parser.add_argument("--background-rate-pps", type=float)
    parser.add_argument("--pre-attack-sec", type=float)
    parser.add_argument("--udp-payload-bytes", type=int, default=256)
    parser.add_argument("--udp-attack-port", type=int, default=5001)
    parser.add_argument("--service-port", type=int, default=5201)
    parser.add_argument("--iperf-port", type=int, default=5202)
    parser.add_argument("--ping-interval-sec", type=float, default=0.2)
    parser.add_argument(
        "--mininet-log-level",
        choices=("debug", "info", "output", "warning", "error", "critical"),
        default="warning",
    )
    return parser


def resolve_mode_defaults(args: argparse.Namespace) -> argparse.Namespace:
    if args.mode == "smoke":
        args.scales = ["small"]
        args.repetitions = 1 if args.repetitions is None else args.repetitions
        defaults = {
            "attack_rate_pps": 200.0,
            "attack_duration_sec": 2.0,
            "observation_duration_sec": 6.0,
            "throughput_duration_sec": 4.0,
            "packet_loss_duration_sec": 4.0,
            "background_rate_pps": 10.0,
            "pre_attack_sec": 0.75,
        }
    elif args.mode == "full":
        args.scales = list(SCALE_ORDER)
        args.repetitions = 5 if args.repetitions is None else args.repetitions
        defaults = {
            "attack_rate_pps": 500.0,
            "attack_duration_sec": 5.0,
            "observation_duration_sec": 10.0,
            "throughput_duration_sec": 7.0,
            "packet_loss_duration_sec": 7.0,
            "background_rate_pps": 20.0,
            "pre_attack_sec": 1.0,
        }
    else:
        if not args.scale:
            raise ValueError("--scale is required when --mode single is used.")
        args.scales = [args.scale]
        args.repetitions = 1 if args.repetitions is None else args.repetitions
        defaults = {
            "attack_rate_pps": 500.0,
            "attack_duration_sec": 5.0,
            "observation_duration_sec": 10.0,
            "throughput_duration_sec": 7.0,
            "packet_loss_duration_sec": 7.0,
            "background_rate_pps": 20.0,
            "pre_attack_sec": 1.0,
        }

    for key, value in defaults.items():
        if getattr(args, key) is None:
            setattr(args, key, value)

    positive = [
        "repetitions",
        "bandwidth_mbps",
        "attack_rate_pps",
        "attack_duration_sec",
        "observation_duration_sec",
        "throughput_duration_sec",
        "packet_loss_duration_sec",
        "background_rate_pps",
        "pre_attack_sec",
        "udp_payload_bytes",
        "ping_interval_sec",
    ]
    invalid = [name for name in positive if float(getattr(args, name)) <= 0]
    if invalid:
        raise ValueError(f"These arguments must be positive: {invalid}")
    if args.attack_duration_sec >= args.observation_duration_sec:
        raise ValueError("Attack duration must be shorter than the observation duration.")
    if args.throughput_duration_sec > args.observation_duration_sec:
        raise ValueError("Throughput duration cannot exceed observation duration.")
    if args.packet_loss_duration_sec > args.observation_duration_sec:
        raise ValueError("Packet-loss duration cannot exceed observation duration.")
    return args


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = resolve_mode_defaults(parser.parse_args(argv))

    if args.static_validate:
        result = static_validate()
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0

    require_root()
    ensure_result_directories()
    check_required_files()
    command_paths = verify_required_commands()
    validate_model_artifact()
    ensure_ports_available([args.controller_port, args.controller_rest_port])

    topology_module = import_topology_module()
    topology_module.validate_all_topology_definitions(
        bandwidth_mbps=args.bandwidth_mbps,
        link_delay=args.link_delay,
    )

    session_id = compact_utc_timestamp()
    run_csv_path = SMOKE_CSV if args.mode == "smoke" else RUN_CSV
    metadata = create_metadata(session_id, args, topology_module, command_paths)

    controller_process: Optional[subprocess.Popen[Any]] = None
    controller_log_handle = None
    controller_log_path: Optional[Path] = None
    completed = 0
    failed = 0
    rows: List[Dict[str, Any]] = []

    try:
        clean_mininet_state()
        clean_stale_phase20_bridges()
        controller_process, controller_log_handle, controller_log_path = start_controller(
            session_id=session_id,
            rest_port=args.controller_rest_port,
            stats_interval_sec=args.stats_interval_sec,
            resource_interval_sec=args.resource_interval_sec,
        )
        api = ControllerAPI(
            f"http://{args.controller_ip}:{args.controller_rest_port}/phase22"
        )
        health = api.wait_for_health(
            controller_process,
            controller_log_path,
            args.controller_readiness_timeout_sec,
        )
        if health.get("model_sha256") != sha256_file(MODEL_PATH):
            raise RuntimeError("Controller model SHA-256 does not match the validated artifact.")
        print("Controller readiness validation: PASS")
        print(json.dumps(health, indent=2, sort_keys=True))

        for scale_key in args.scales:
            for repetition in range(1, args.repetitions + 1):
                row = execute_single_run(
                    args=args,
                    topology_module=topology_module,
                    api=api,
                    session_id=session_id,
                    scale_key=scale_key,
                    repetition=repetition,
                    run_csv_path=run_csv_path,
                )
                rows.append(row)
                if row["run_status"] == "COMPLETED":
                    completed += 1
                else:
                    failed += 1
                    if not args.continue_on_failure:
                        raise RuntimeError(
                            f"Run {row['run_id']} failed. Logs were preserved; stopping before the next run."
                        )

        expected_runs = len(args.scales) * args.repetitions
        if len(rows) != expected_runs:
            raise AssertionError(f"Expected {expected_runs} run rows, completed {len(rows)}")
        if failed:
            raise RuntimeError(f"Session completed with {failed} failed runs.")

        metadata["session_status"] = "PASSED"
        return_code = 0
    except Exception as error:
        metadata["session_status"] = "FAILED"
        metadata["session_failure_reason"] = f"{type(error).__name__}: {error}"
        print(metadata["session_failure_reason"], file=sys.stderr)
        traceback.print_exc()
        return_code = 1
    finally:
        metadata["completed_at_utc"] = utc_now_iso()
        metadata["completed_runs"] = completed
        metadata["failed_runs"] = failed
        metadata["run_ids"] = [row.get("run_id") for row in rows]
        metadata["controller_log"] = (
            str(controller_log_path.relative_to(PROJECT_ROOT))
            if controller_log_path is not None
            else None
        )
        atomic_write_json(METADATA_FILE, metadata)
        stop_controller(controller_process, controller_log_handle)
        try:
            clean_mininet_state()
            clean_stale_phase20_bridges()
        except Exception as cleanup_error:
            print(f"Final cleanup warning: {cleanup_error}", file=sys.stderr)

    print("\nSESSION SUMMARY")
    print(f"Mode: {args.mode}")
    print(f"Session ID: {session_id}")
    print(f"Completed runs: {completed}")
    print(f"Failed runs: {failed}")
    print(f"Run CSV: {run_csv_path}")
    print(f"Metadata: {METADATA_FILE}")
    return return_code


if __name__ == "__main__":
    worker_status = dispatch_worker_mode(sys.argv[1:])
    if worker_status is not None:
        raise SystemExit(worker_status)
    raise SystemExit(main())
