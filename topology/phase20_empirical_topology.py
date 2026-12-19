#!/usr/bin/env python3
"""Automated five-scale Mininet topology for empirical Phase 20 experiments.

This module intentionally imports Mininet only inside runtime functions. It can
therefore be imported, syntax-checked, and its topology definitions validated on
systems where Mininet is not installed, such as Google Colab.

The runner for the empirical experiment can import and call:

    validate_all_topology_definitions()
    build_topology_spec(...)
    start_network(...)
    confirm_connected_switches(...)
    run_connectivity_smoke_test(...)
    safe_cleanup(...)

The standalone CLI is intended for WSL2/Linux smoke testing after the empirical
Ryu controller is already listening on 127.0.0.1:6653.
"""

from __future__ import annotations

import argparse
import atexit
import json
import os
import re
import signal
import sys
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, MutableMapping, Optional, Sequence, Tuple


OPENFLOW_PROTOCOL = "OpenFlow13"
DEFAULT_CONTROLLER_IP = "127.0.0.1"
DEFAULT_CONTROLLER_PORT = 6653
DEFAULT_BANDWIDTH_MBPS = 100.0
DEFAULT_LINK_DELAY = "1ms"
DEFAULT_CONNECTION_TIMEOUT_SECONDS = 15.0


# The first five host indices keep the same operational role, host name, IP,
# and MAC address at every topology scale.
STABLE_HOST_ROLES: Mapping[str, Mapping[str, Any]] = {
    "legitimate_client_1": {
        "host_index": 1,
        "host_name": "h1",
        "ip": "10.0.0.11/24",
        "mac": "02:00:00:00:00:01",
    },
    "legitimate_client_2": {
        "host_index": 2,
        "host_name": "h2",
        "ip": "10.0.0.12/24",
        "mac": "02:00:00:00:00:02",
    },
    "protected_server": {
        "host_index": 3,
        "host_name": "h3",
        "ip": "10.0.0.100/24",
        "mac": "02:00:00:00:00:03",
    },
    "background_client": {
        "host_index": 4,
        "host_name": "h4",
        "ip": "10.0.0.20/24",
        "mac": "02:00:00:00:00:04",
    },
    "attacker": {
        "host_index": 5,
        "host_name": "h5",
        "ip": "10.0.0.250/24",
        "mac": "02:00:00:00:00:05",
    },
}


@dataclass(frozen=True)
class ScaleDefinition:
    """One supported empirical topology scale."""

    key: str
    display_name: str
    switches: int
    hosts: int


SCALE_DEFINITIONS: Mapping[str, ScaleDefinition] = {
    "small": ScaleDefinition(
        key="small",
        display_name="Small",
        switches=4,
        hosts=6,
    ),
    "medium-6sw-12h": ScaleDefinition(
        key="medium-6sw-12h",
        display_name="Medium-6SW-12H",
        switches=6,
        hosts=12,
    ),
    "medium-8sw-20h": ScaleDefinition(
        key="medium-8sw-20h",
        display_name="Medium-8SW-20H",
        switches=8,
        hosts=20,
    ),
    "large": ScaleDefinition(
        key="large",
        display_name="Large",
        switches=10,
        hosts=30,
    ),
    "large-12sw-40h": ScaleDefinition(
        key="large-12sw-40h",
        display_name="Large-12SW-40H",
        switches=12,
        hosts=40,
    ),
}


_ACTIVE_NETWORK: Any = None
_ACTIVE_NETWORK_STOPPED = True


def utc_now_iso() -> str:
    """Return an RFC 3339-style UTC timestamp."""

    return datetime.now(timezone.utc).isoformat()


def _strip_prefix(ip_with_prefix: str) -> str:
    return ip_with_prefix.split("/", 1)[0]


def _validate_delay(delay: str) -> str:
    """Validate a Linux traffic-control delay value such as 1ms or 250us."""

    normalized = str(delay).strip().lower()
    if not re.fullmatch(r"(?:0|[0-9]+(?:\.[0-9]+)?)(?:us|ms|s)", normalized):
        raise ValueError(
            f"Invalid link delay {delay!r}. Use a value such as '250us', "
            "'1ms', or '0.01s'."
        )
    return normalized


def _background_ip_pool() -> Iterable[str]:
    """Yield deterministic /24 addresses that do not collide with role hosts."""

    reserved = {
        _strip_prefix(str(role["ip"]))
        for role in STABLE_HOST_ROLES.values()
    }
    # Keep all hosts in one IPv4 subnet for predictable Mininet reachability.
    for final_octet in list(range(21, 100)) + list(range(101, 250)):
        candidate = f"10.0.0.{final_octet}"
        if candidate not in reserved:
            yield f"{candidate}/24"


def _host_mac(host_index: int) -> str:
    """Create a deterministic locally administered MAC address."""

    if not 1 <= host_index <= 255:
        raise ValueError(f"Host index {host_index} is outside the supported range 1..255.")
    return f"02:00:00:00:00:{host_index:02x}"


def _preferred_role_switches(switch_count: int) -> Mapping[int, int]:
    """Map the five role-host indices to deterministic switch indices.

    The attacker and protected server are placed at opposite ends of the switch
    chain. Legitimate and background roles are distributed through the chain.
    """

    if switch_count < 2:
        raise ValueError("At least two switches are required.")

    return {
        1: 2,  # legitimate_client_1
        2: max(1, switch_count - 1),  # legitimate_client_2
        3: switch_count,  # protected_server
        4: max(1, (switch_count + 1) // 2),  # background_client
        5: 1,  # attacker
    }


def _assign_hosts_to_switches(host_count: int, switch_count: int) -> Mapping[int, int]:
    """Assign every host to one switch while keeping all switches populated."""

    if host_count < len(STABLE_HOST_ROLES):
        raise ValueError(
            f"At least {len(STABLE_HOST_ROLES)} hosts are required for stable roles."
        )
    if host_count < switch_count:
        raise ValueError("Host count must be at least the switch count for this design.")

    preferred = dict(_preferred_role_switches(switch_count))
    assignment: Dict[int, int] = {}
    switch_load = {switch_index: 0 for switch_index in range(1, switch_count + 1)}

    for host_index in range(1, min(host_count, 5) + 1):
        switch_index = preferred[host_index]
        assignment[host_index] = switch_index
        switch_load[switch_index] += 1

    # Assign remaining hosts to the least-loaded switch. Ties are resolved by
    # switch index, making the mapping deterministic and ensuring every switch
    # receives a host before a second balancing round begins.
    for host_index in range(6, host_count + 1):
        switch_index = min(switch_load, key=lambda idx: (switch_load[idx], idx))
        assignment[host_index] = switch_index
        switch_load[switch_index] += 1

    return assignment


def build_topology_spec(
    scale_key: str,
    bandwidth_mbps: float = DEFAULT_BANDWIDTH_MBPS,
    link_delay: str = DEFAULT_LINK_DELAY,
    controller_ip: str = DEFAULT_CONTROLLER_IP,
    controller_port: int = DEFAULT_CONTROLLER_PORT,
) -> Dict[str, Any]:
    """Build a Mininet-independent topology specification and metadata object."""

    if scale_key not in SCALE_DEFINITIONS:
        supported = ", ".join(SCALE_DEFINITIONS)
        raise KeyError(f"Unknown scale {scale_key!r}. Supported scales: {supported}")

    try:
        bandwidth = float(bandwidth_mbps)
    except (TypeError, ValueError) as exc:
        raise ValueError("Bandwidth must be numeric.") from exc
    if bandwidth <= 0:
        raise ValueError("Bandwidth must be greater than zero Mbps.")

    delay = _validate_delay(link_delay)

    if not isinstance(controller_port, int) or not 1 <= controller_port <= 65535:
        raise ValueError("Controller port must be an integer in the range 1..65535.")
    if not str(controller_ip).strip():
        raise ValueError("Controller IP must not be empty.")

    scale = SCALE_DEFINITIONS[scale_key]
    switch_names = [f"s{index}" for index in range(1, scale.switches + 1)]
    assignment = _assign_hosts_to_switches(scale.hosts, scale.switches)
    role_by_host_index = {
        int(role_spec["host_index"]): role_name
        for role_name, role_spec in STABLE_HOST_ROLES.items()
    }
    stable_role_by_index = {
        int(role_spec["host_index"]): role_spec
        for role_spec in STABLE_HOST_ROLES.values()
    }
    background_ips = iter(_background_ip_pool())

    hosts: List[Dict[str, Any]] = []
    host_role_mapping: Dict[str, Dict[str, Any]] = {}
    stable_role_mapping: Dict[str, Dict[str, Any]] = {}

    for host_index in range(1, scale.hosts + 1):
        host_name = f"h{host_index}"
        switch_name = f"s{assignment[host_index]}"
        role_name = role_by_host_index.get(host_index, f"background_host_{host_index:02d}")

        if host_index in stable_role_by_index:
            stable = stable_role_by_index[host_index]
            ip_address = str(stable["ip"])
            mac_address = str(stable["mac"])
        else:
            ip_address = next(background_ips)
            mac_address = _host_mac(host_index)

        host_spec = {
            "index": host_index,
            "name": host_name,
            "role": role_name,
            "ip": ip_address,
            "ip_address": _strip_prefix(ip_address),
            "mac": mac_address,
            "attached_switch": switch_name,
        }
        hosts.append(host_spec)
        role_record = {
            "host_name": host_name,
            "ip": ip_address,
            "ip_address": _strip_prefix(ip_address),
            "mac": mac_address,
            "attached_switch": switch_name,
        }
        host_role_mapping[role_name] = role_record
        if role_name in STABLE_HOST_ROLES:
            stable_role_mapping[role_name] = role_record

    # A loop-free switch chain is deliberate. It gives the attacker-to-server
    # path increasing hop count as the scale grows, without requiring STP and
    # without introducing broadcast loops into a learning-switch experiment.
    switch_links = [
        {
            "node1": f"s{index}",
            "node2": f"s{index + 1}",
            "link_type": "switch-switch",
            "bandwidth_mbps": bandwidth,
            "delay": delay,
        }
        for index in range(1, scale.switches)
    ]

    host_links = [
        {
            "node1": host["name"],
            "node2": host["attached_switch"],
            "link_type": "host-switch",
            "bandwidth_mbps": bandwidth,
            "delay": delay,
        }
        for host in hosts
    ]

    return {
        "schema_version": "1.0",
        "phase": "phase20_empirical",
        "scale_key": scale.key,
        "display_name": scale.display_name,
        "topology_type": "loop-free switch chain with balanced host attachment",
        "switch_count": scale.switches,
        "host_count": scale.hosts,
        "expected_switches": scale.switches,
        "switches": switch_names,
        "hosts": hosts,
        "stable_host_roles": stable_role_mapping,
        "host_role_mapping": host_role_mapping,
        "switch_links": switch_links,
        "host_links": host_links,
        "all_links": switch_links + host_links,
        "link_count": len(switch_links) + len(host_links),
        "link_configuration": {
            "bandwidth_mbps": bandwidth,
            "delay": delay,
            "link_class": "TCLink",
        },
        "switch_configuration": {
            "switch_class": "OVSKernelSwitch",
            "protocols": OPENFLOW_PROTOCOL,
            "fail_mode": "secure",
        },
        "controller": {
            "type": "RemoteController",
            "ip": str(controller_ip),
            "port": controller_port,
        },
    }


def _reachable_switches(spec: Mapping[str, Any]) -> set[str]:
    """Return switches reachable from the first switch in a pure spec."""

    switches = [str(name) for name in spec["switches"]]
    adjacency: Dict[str, set[str]] = {name: set() for name in switches}
    for link in spec["switch_links"]:
        node1 = str(link["node1"])
        node2 = str(link["node2"])
        adjacency[node1].add(node2)
        adjacency[node2].add(node1)

    if not switches:
        return set()

    visited: set[str] = set()
    pending = [switches[0]]
    while pending:
        current = pending.pop()
        if current in visited:
            continue
        visited.add(current)
        pending.extend(sorted(adjacency[current] - visited))
    return visited


def validate_topology_spec(spec: Mapping[str, Any]) -> Dict[str, Any]:
    """Validate one Mininet-independent topology definition.

    Raises:
        ValueError: if any structural, role, addressing, or connectivity check
            fails.
    """

    errors: List[str] = []
    scale_key = str(spec.get("scale_key", ""))
    definition = SCALE_DEFINITIONS.get(scale_key)
    if definition is None:
        errors.append(f"Unsupported scale key: {scale_key!r}")
    else:
        if spec.get("display_name") != definition.display_name:
            errors.append("Display name does not match the registered definition.")
        if spec.get("switch_count") != definition.switches:
            errors.append("Switch count does not match the registered definition.")
        if spec.get("host_count") != definition.hosts:
            errors.append("Host count does not match the registered definition.")

    switches = [str(item) for item in spec.get("switches", [])]
    hosts = list(spec.get("hosts", []))
    switch_links = list(spec.get("switch_links", []))
    host_links = list(spec.get("host_links", []))

    if len(switches) != len(set(switches)):
        errors.append("Switch names are not unique.")
    if len(hosts) != len({str(host.get("name")) for host in hosts}):
        errors.append("Host names are not unique.")
    if len(hosts) != len({str(host.get("ip")) for host in hosts}):
        errors.append("Host IP addresses are not unique.")
    if len(hosts) != len({str(host.get("mac")) for host in hosts}):
        errors.append("Host MAC addresses are not unique.")

    if len(switch_links) != max(0, len(switches) - 1):
        errors.append("The switch backbone is not a chain with S-1 links.")
    if len(host_links) != len(hosts):
        errors.append("Every host must have exactly one host-switch link.")

    switch_set = set(switches)
    if switch_set and _reachable_switches(spec) != switch_set:
        errors.append("The switch graph is not connected.")

    host_names = {str(host.get("name")) for host in hosts}
    host_link_counts = {name: 0 for name in host_names}
    used_switches: set[str] = set()
    seen_links: set[Tuple[str, str]] = set()

    for link in switch_links + host_links:
        node1 = str(link.get("node1"))
        node2 = str(link.get("node2"))
        normalized = tuple(sorted((node1, node2)))
        if normalized in seen_links:
            errors.append(f"Duplicate link found: {normalized}")
        seen_links.add(normalized)

        if link in switch_links:
            if node1 not in switch_set or node2 not in switch_set:
                errors.append(f"Invalid switch-switch link endpoints: {node1}, {node2}")
        else:
            if node1 not in host_names or node2 not in switch_set:
                errors.append(f"Invalid host-switch link endpoints: {node1}, {node2}")
            else:
                host_link_counts[node1] += 1
                used_switches.add(node2)

    for host_name, count in host_link_counts.items():
        if count != 1:
            errors.append(f"Host {host_name} has {count} attachment links; expected 1.")

    if used_switches != switch_set:
        missing = sorted(switch_set - used_switches)
        errors.append(f"Switches without directly attached hosts: {missing}")

    role_map = spec.get("stable_host_roles", {})
    for role_name, stable in STABLE_HOST_ROLES.items():
        actual = role_map.get(role_name)
        if actual is None:
            errors.append(f"Stable role is missing: {role_name}")
            continue
        for field in ("host_name", "ip", "mac"):
            if str(actual.get(field)) != str(stable[field]):
                errors.append(
                    f"Stable role {role_name!r} has unexpected {field}: "
                    f"{actual.get(field)!r}; expected {stable[field]!r}."
                )

    attacker = role_map.get("attacker", {})
    protected_server = role_map.get("protected_server", {})
    if attacker.get("attached_switch") == protected_server.get("attached_switch"):
        errors.append("Attacker and protected server must be on different switches.")

    if spec.get("switch_configuration", {}).get("switch_class") != "OVSKernelSwitch":
        errors.append("Switch class must be OVSKernelSwitch.")
    if spec.get("switch_configuration", {}).get("protocols") != OPENFLOW_PROTOCOL:
        errors.append("Switch protocol must be OpenFlow13.")
    if spec.get("controller", {}).get("type") != "RemoteController":
        errors.append("Controller type must be RemoteController.")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(f"Topology validation failed for {scale_key!r}:\n - {joined}")

    return {
        "scale_key": scale_key,
        "display_name": spec["display_name"],
        "switches": len(switches),
        "hosts": len(hosts),
        "links": len(switch_links) + len(host_links),
        "stable_roles": sorted(role_map),
        "status": "PASS",
    }


def validate_all_topology_definitions(
    bandwidth_mbps: float = DEFAULT_BANDWIDTH_MBPS,
    link_delay: str = DEFAULT_LINK_DELAY,
) -> List[Dict[str, Any]]:
    """Programmatically validate all five definitions without importing Mininet."""

    results: List[Dict[str, Any]] = []
    for scale_key in SCALE_DEFINITIONS:
        spec = build_topology_spec(
            scale_key=scale_key,
            bandwidth_mbps=bandwidth_mbps,
            link_delay=link_delay,
        )
        results.append(validate_topology_spec(spec))
    return results


def _runtime_mininet_imports() -> Mapping[str, Any]:
    """Import Mininet only when a live network is requested."""

    try:
        from mininet.cli import CLI
        from mininet.link import TCLink
        from mininet.log import setLogLevel
        from mininet.net import Mininet
        from mininet.node import OVSKernelSwitch, RemoteController
        from mininet.topo import Topo
    except ImportError as exc:
        raise RuntimeError(
            "Mininet is required only for live execution. Install Mininet in "
            "WSL2/Linux before calling start_network() or using the live CLI."
        ) from exc

    return {
        "CLI": CLI,
        "TCLink": TCLink,
        "setLogLevel": setLogLevel,
        "Mininet": Mininet,
        "OVSKernelSwitch": OVSKernelSwitch,
        "RemoteController": RemoteController,
        "Topo": Topo,
    }


def create_mininet_topology(spec: Mapping[str, Any]) -> Any:
    """Create a Mininet Topo instance from a validated pure specification."""

    validate_topology_spec(spec)
    runtime = _runtime_mininet_imports()
    Topo = runtime["Topo"]

    class Phase20EmpiricalTopo(Topo):
        def build(self) -> None:  # type: ignore[override]
            switch_objects: Dict[str, str] = {}
            host_objects: Dict[str, str] = {}

            for switch_name in spec["switches"]:
                switch_objects[switch_name] = self.addSwitch(
                    switch_name,
                    cls=runtime["OVSKernelSwitch"],
                    protocols=OPENFLOW_PROTOCOL,
                    failMode="secure",
                )

            for host in spec["hosts"]:
                host_objects[host["name"]] = self.addHost(
                    host["name"],
                    ip=host["ip"],
                    mac=host["mac"],
                )

            common_link_options = {
                "cls": runtime["TCLink"],
                "bw": float(spec["link_configuration"]["bandwidth_mbps"]),
                "delay": str(spec["link_configuration"]["delay"]),
                "use_htb": True,
            }

            for link in spec["switch_links"]:
                self.addLink(
                    switch_objects[link["node1"]],
                    switch_objects[link["node2"]],
                    **common_link_options,
                )

            for link in spec["host_links"]:
                self.addLink(
                    host_objects[link["node1"]],
                    switch_objects[link["node2"]],
                    **common_link_options,
                )

    return Phase20EmpiricalTopo()


def _switch_connected(switch: Any) -> bool:
    """Safely query whether an OVS switch has an active controller channel."""

    try:
        return bool(switch.connected())
    except Exception:
        return False


def confirm_connected_switches(
    net: Any,
    expected_switches: int,
    timeout_seconds: float = DEFAULT_CONNECTION_TIMEOUT_SECONDS,
    poll_interval_seconds: float = 0.25,
    require_all: bool = True,
) -> Dict[str, Any]:
    """Wait for and report live switch-to-controller connections."""

    if expected_switches <= 0:
        raise ValueError("Expected switch count must be positive.")
    if timeout_seconds <= 0:
        raise ValueError("Connection timeout must be positive.")

    started = time.monotonic()
    deadline = started + timeout_seconds
    statuses: Dict[str, bool] = {}

    while True:
        statuses = {
            str(switch.name): _switch_connected(switch)
            for switch in net.switches
        }
        if len(statuses) == expected_switches and all(statuses.values()):
            break
        if time.monotonic() >= deadline:
            break
        time.sleep(poll_interval_seconds)

    connected_names = sorted(name for name, connected in statuses.items() if connected)
    disconnected_names = sorted(name for name, connected in statuses.items() if not connected)
    result = {
        "timestamp": utc_now_iso(),
        "expected_switches": expected_switches,
        "discovered_switches": len(statuses),
        "connected_switches": len(connected_names),
        "connected_switch_names": connected_names,
        "disconnected_switch_names": disconnected_names,
        "all_expected_switches_connected": (
            len(statuses) == expected_switches
            and len(connected_names) == expected_switches
        ),
        "wait_duration_seconds": time.monotonic() - started,
    }

    if require_all and not result["all_expected_switches_connected"]:
        raise RuntimeError(
            "Expected "
            f"{expected_switches} connected switches, but observed "
            f"{len(connected_names)}. Status: {json.dumps(result, sort_keys=True)}"
        )
    return result


def start_network(
    scale_key: str,
    bandwidth_mbps: float = DEFAULT_BANDWIDTH_MBPS,
    link_delay: str = DEFAULT_LINK_DELAY,
    controller_ip: str = DEFAULT_CONTROLLER_IP,
    controller_port: int = DEFAULT_CONTROLLER_PORT,
    connection_timeout_seconds: float = DEFAULT_CONNECTION_TIMEOUT_SECONDS,
    require_all_switches: bool = True,
    log_level: str = "info",
) -> Tuple[Any, Dict[str, Any]]:
    """Create and start the requested live Mininet network.

    Returns:
        (net, metadata), where ``net`` is the live Mininet instance and
        ``metadata`` contains the static topology description plus the measured
        switch-connection result.
    """

    global _ACTIVE_NETWORK, _ACTIVE_NETWORK_STOPPED

    if os.name != "posix":
        raise RuntimeError("Live Mininet execution requires a POSIX Linux environment.")
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        raise PermissionError("Live Mininet execution requires root privileges (use sudo).")

    spec = build_topology_spec(
        scale_key=scale_key,
        bandwidth_mbps=bandwidth_mbps,
        link_delay=link_delay,
        controller_ip=controller_ip,
        controller_port=controller_port,
    )
    validate_topology_spec(spec)

    runtime = _runtime_mininet_imports()
    runtime["setLogLevel"](log_level)
    topo = create_mininet_topology(spec)

    net = runtime["Mininet"](
        topo=topo,
        controller=None,
        switch=runtime["OVSKernelSwitch"],
        link=runtime["TCLink"],
        autoSetMacs=False,
        autoStaticArp=True,
        waitConnected=False,
    )
    net.addController(
        "c0",
        controller=runtime["RemoteController"],
        ip=str(controller_ip),
        port=int(controller_port),
    )

    _ACTIVE_NETWORK = net
    _ACTIVE_NETWORK_STOPPED = False

    try:
        net.start()

        # Reinforce the expected protocol and secure fail mode after bridge
        # creation. This does not replace the addSwitch configuration; it makes
        # the live OVS state explicit and auditable.
        for switch in net.switches:
            switch.cmd(
                "ovs-vsctl set bridge",
                switch.name,
                f"protocols={OPENFLOW_PROTOCOL}",
                "fail_mode=secure",
            )

        connection_result = confirm_connected_switches(
            net=net,
            expected_switches=int(spec["expected_switches"]),
            timeout_seconds=connection_timeout_seconds,
            require_all=require_all_switches,
        )
    except Exception:
        safe_cleanup(net)
        raise

    metadata = dict(spec)
    metadata["runtime"] = {
        "network_started_at": utc_now_iso(),
        "controller_connection": connection_result,
    }
    return net, metadata


def run_connectivity_smoke_test(
    net: Any,
    metadata: Mapping[str, Any],
    timeout_seconds: int = 1,
    retries: int = 2,
) -> Dict[str, Any]:
    """Verify every host can reach the protected server.

    This targeted O(H) check is preferable to all-pairs ``pingAll()`` for the
    larger scales. Each failed pair is retried to avoid classifying a transient
    first-packet ARP event as a persistent connectivity failure.
    """

    if timeout_seconds <= 0:
        raise ValueError("Ping timeout must be positive.")
    if retries < 0:
        raise ValueError("Ping retries cannot be negative.")

    protected_name = str(
        metadata["stable_host_roles"]["protected_server"]["host_name"]
    )
    protected = net.get(protected_name)
    pair_results: List[Dict[str, Any]] = []

    for host in sorted(net.hosts, key=lambda item: str(item.name)):
        if host.name == protected_name:
            continue

        losses: List[float] = []
        for attempt in range(1, retries + 2):
            loss_percent = float(
                net.ping(
                    hosts=[host, protected],
                    timeout=str(timeout_seconds),
                )
            )
            losses.append(loss_percent)
            if loss_percent == 0.0:
                break

        pair_results.append(
            {
                "source": str(host.name),
                "destination": protected_name,
                "attempts": len(losses),
                "loss_percent_each_attempt": losses,
                "passed": any(loss == 0.0 for loss in losses),
            }
        )

    failed_pairs = [item for item in pair_results if not item["passed"]]
    return {
        "timestamp": utc_now_iso(),
        "test": "each_host_to_protected_server",
        "protected_server": protected_name,
        "pairs_tested": len(pair_results),
        "pairs_passed": len(pair_results) - len(failed_pairs),
        "pairs_failed": len(failed_pairs),
        "all_pairs_passed": not failed_pairs,
        "failed_pairs": failed_pairs,
        "pair_results": pair_results,
    }


def safe_cleanup(net: Any = None) -> None:
    """Idempotently stop only the network created by this module.

    Broad host-wide cleanup such as ``mn -c`` is intentionally left to the
    experiment runner before a run. This function avoids deleting unrelated OVS
    bridges or processes.
    """

    global _ACTIVE_NETWORK, _ACTIVE_NETWORK_STOPPED

    target = net if net is not None else _ACTIVE_NETWORK
    if target is None or _ACTIVE_NETWORK_STOPPED:
        return

    _ACTIVE_NETWORK_STOPPED = True
    try:
        target.stop()
    except Exception as exc:  # cleanup must not hide the original exception
        print(f"WARNING: Mininet cleanup reported: {exc}", file=sys.stderr)
    finally:
        if target is _ACTIVE_NETWORK:
            _ACTIVE_NETWORK = None


def _signal_handler(signum: int, _frame: Any) -> None:
    """Stop the active Mininet network and terminate with a signal exit code."""

    safe_cleanup()
    raise SystemExit(128 + signum)


def _write_json(path: str, payload: Mapping[str, Any]) -> None:
    destination = Path(path).expanduser().resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_suffix(destination.suffix + ".tmp")
    temporary.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    temporary.replace(destination)


def _build_argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Build or validate the five-scale automated Mininet topology for "
            "the Phase 20 empirical experiment."
        )
    )
    parser.add_argument(
        "--scale",
        choices=list(SCALE_DEFINITIONS),
        help="Topology scale to start or describe.",
    )
    parser.add_argument(
        "--bandwidth-mbps",
        type=float,
        default=DEFAULT_BANDWIDTH_MBPS,
        help=f"Bandwidth for every TCLink (default: {DEFAULT_BANDWIDTH_MBPS}).",
    )
    parser.add_argument(
        "--link-delay",
        default=DEFAULT_LINK_DELAY,
        help=f"Delay for every TCLink (default: {DEFAULT_LINK_DELAY}).",
    )
    parser.add_argument(
        "--controller-ip",
        default=DEFAULT_CONTROLLER_IP,
        help=f"Remote Ryu controller IP (default: {DEFAULT_CONTROLLER_IP}).",
    )
    parser.add_argument(
        "--controller-port",
        type=int,
        default=DEFAULT_CONTROLLER_PORT,
        help=f"Remote Ryu controller port (default: {DEFAULT_CONTROLLER_PORT}).",
    )
    parser.add_argument(
        "--connection-timeout",
        type=float,
        default=DEFAULT_CONNECTION_TIMEOUT_SECONDS,
        help="Seconds to wait for all switches to connect.",
    )
    parser.add_argument(
        "--interactive",
        action="store_true",
        help="Open the Mininet CLI after startup checks.",
    )
    parser.add_argument(
        "--smoke-test",
        action="store_true",
        help="Ping every host to the protected server and fail if any pair fails.",
    )
    parser.add_argument(
        "--smoke-test-timeout",
        type=int,
        default=1,
        help="Per-ping timeout in seconds (default: 1).",
    )
    parser.add_argument(
        "--smoke-test-retries",
        type=int,
        default=2,
        help="Retries for a failed host/server pair (default: 2).",
    )
    parser.add_argument(
        "--hold-seconds",
        type=float,
        default=0.0,
        help="Keep a non-interactive network alive for this many seconds.",
    )
    parser.add_argument(
        "--validate-definitions",
        action="store_true",
        help="Validate all five definitions without importing Mininet.",
    )
    parser.add_argument(
        "--list-scales",
        action="store_true",
        help="Print the supported scale definitions and exit.",
    )
    parser.add_argument(
        "--print-metadata",
        action="store_true",
        help="Print pure topology metadata without starting Mininet.",
    )
    parser.add_argument(
        "--metadata-json",
        help="Optionally write resulting metadata/status to this JSON path.",
    )
    parser.add_argument(
        "--log-level",
        choices=("debug", "info", "output", "warning", "error", "critical"),
        default="info",
        help="Mininet log level (default: info).",
    )
    return parser


def _scale_table_payload() -> List[Dict[str, Any]]:
    return [asdict(definition) for definition in SCALE_DEFINITIONS.values()]


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_argument_parser()
    args = parser.parse_args(argv)

    if args.list_scales:
        print(json.dumps(_scale_table_payload(), indent=2))
        return 0

    validation_results = validate_all_topology_definitions(
        bandwidth_mbps=args.bandwidth_mbps,
        link_delay=args.link_delay,
    )

    if args.validate_definitions and args.scale is None:
        payload = {
            "timestamp": utc_now_iso(),
            "validation": validation_results,
            "all_definitions_valid": True,
        }
        print(json.dumps(payload, indent=2, sort_keys=True))
        if args.metadata_json:
            _write_json(args.metadata_json, payload)
        return 0

    if args.scale is None:
        parser.error(
            "--scale is required for metadata or live execution. Use "
            "--validate-definitions to validate all scales."
        )

    spec = build_topology_spec(
        scale_key=args.scale,
        bandwidth_mbps=args.bandwidth_mbps,
        link_delay=args.link_delay,
        controller_ip=args.controller_ip,
        controller_port=args.controller_port,
    )
    validate_topology_spec(spec)

    if args.print_metadata:
        payload = {
            "timestamp": utc_now_iso(),
            "validation": validation_results,
            "topology": spec,
        }
        print(json.dumps(payload, indent=2, sort_keys=True))
        if args.metadata_json:
            _write_json(args.metadata_json, payload)
        return 0

    if args.hold_seconds < 0:
        parser.error("--hold-seconds cannot be negative.")

    atexit.register(safe_cleanup)
    signal.signal(signal.SIGINT, _signal_handler)
    signal.signal(signal.SIGTERM, _signal_handler)

    net = None
    exit_code = 0
    payload: MutableMapping[str, Any] = {
        "timestamp": utc_now_iso(),
        "validation": validation_results,
        "topology": spec,
    }

    try:
        net, runtime_metadata = start_network(
            scale_key=args.scale,
            bandwidth_mbps=args.bandwidth_mbps,
            link_delay=args.link_delay,
            controller_ip=args.controller_ip,
            controller_port=args.controller_port,
            connection_timeout_seconds=args.connection_timeout,
            require_all_switches=True,
            log_level=args.log_level,
        )
        payload["topology"] = runtime_metadata

        if args.smoke_test:
            smoke_result = run_connectivity_smoke_test(
                net=net,
                metadata=runtime_metadata,
                timeout_seconds=args.smoke_test_timeout,
                retries=args.smoke_test_retries,
            )
            payload["connectivity_smoke_test"] = smoke_result
            if not smoke_result["all_pairs_passed"]:
                exit_code = 2

        if args.interactive:
            runtime = _runtime_mininet_imports()
            runtime["CLI"](net)
        elif args.hold_seconds > 0:
            time.sleep(args.hold_seconds)

    except Exception as exc:
        payload["runtime_error"] = {
            "type": type(exc).__name__,
            "message": str(exc),
        }
        print(json.dumps(payload, indent=2, sort_keys=True), file=sys.stderr)
        if args.metadata_json:
            _write_json(args.metadata_json, payload)
        return 1
    finally:
        safe_cleanup(net)

    payload["completed_at"] = utc_now_iso()
    payload["exit_code"] = exit_code
    print(json.dumps(payload, indent=2, sort_keys=True))
    if args.metadata_json:
        _write_json(args.metadata_json, payload)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
