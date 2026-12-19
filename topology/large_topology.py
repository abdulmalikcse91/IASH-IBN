#!/usr/bin/env python3

"""
Phase 3: Large SDN Topology

This topology is used to test whether the proposed IBN-SDN security model can
scale beyond small and medium networks.

Design:
- 1 core switch
- 9 segment switches
- 30 hosts
- Ryu controller running on 127.0.0.1:6653

Segments:
- User departments
- Server zone
- Admin zone
- Guest/IoT zone
- Attacker/test zone
"""

from mininet.net import Mininet
from mininet.node import RemoteController, OVSKernelSwitch
from mininet.cli import CLI
from mininet.log import setLogLevel, info


CONTROLLER_IP = "127.0.0.1"
CONTROLLER_PORT = 6653


SEGMENTS = [
    {
        "switch": "s2",
        "name": "User department A",
        "hosts": [
            ("h1", "10.0.1.10/8", "User A1"),
            ("h2", "10.0.1.20/8", "User A2"),
            ("h3", "10.0.1.30/8", "User A3"),
            ("h4", "10.0.1.40/8", "User A4"),
        ],
    },
    {
        "switch": "s3",
        "name": "User department B",
        "hosts": [
            ("h5", "10.0.2.10/8", "User B1"),
            ("h6", "10.0.2.20/8", "User B2"),
            ("h7", "10.0.2.30/8", "User B3"),
            ("h8", "10.0.2.40/8", "User B4"),
        ],
    },
    {
        "switch": "s4",
        "name": "User department C",
        "hosts": [
            ("h9", "10.0.3.10/8", "User C1"),
            ("h10", "10.0.3.20/8", "User C2"),
            ("h11", "10.0.3.30/8", "User C3"),
            ("h12", "10.0.3.40/8", "User C4"),
        ],
    },
    {
        "switch": "s5",
        "name": "Server zone",
        "hosts": [
            ("h13", "10.0.4.10/8", "Web server"),
            ("h14", "10.0.4.20/8", "Application server"),
            ("h15", "10.0.4.30/8", "Database server"),
            ("h16", "10.0.4.40/8", "Backup server"),
        ],
    },
    {
        "switch": "s6",
        "name": "Admin zone",
        "hosts": [
            ("h17", "10.0.5.10/8", "Admin workstation"),
            ("h18", "10.0.5.20/8", "Security analyst"),
            ("h19", "10.0.5.30/8", "Monitoring host"),
        ],
    },
    {
        "switch": "s7",
        "name": "Guest zone",
        "hosts": [
            ("h20", "10.0.6.10/8", "Guest 1"),
            ("h21", "10.0.6.20/8", "Guest 2"),
            ("h22", "10.0.6.30/8", "Guest 3"),
        ],
    },
    {
        "switch": "s8",
        "name": "IoT zone",
        "hosts": [
            ("h23", "10.0.7.10/8", "IoT sensor 1"),
            ("h24", "10.0.7.20/8", "IoT sensor 2"),
            ("h25", "10.0.7.30/8", "IoT gateway"),
        ],
    },
    {
        "switch": "s9",
        "name": "External/test zone",
        "hosts": [
            ("h26", "10.0.8.10/8", "External client"),
            ("h27", "10.0.8.20/8", "Test client"),
            ("h28", "10.0.8.30/8", "Traffic generator"),
        ],
    },
    {
        "switch": "s10",
        "name": "Attacker zone",
        "hosts": [
            ("h29", "10.0.9.10/8", "Compromised guest"),
            ("h30", "10.0.9.66/8", "Attacker"),
        ],
    },
]


def add_segment_hosts(net, segment):
    """
    Add hosts for one segment and return them in a list.
    """

    hosts = []

    for host_name, ip_address, role in segment["hosts"]:
        info(f"    Adding {host_name}: {role} ({ip_address})\n")
        host = net.addHost(host_name, ip=ip_address)
        hosts.append(host)

    return hosts


def build_large_topology():
    """
    Build and run the large SDN topology.
    """

    net = Mininet(
        controller=RemoteController,
        switch=OVSKernelSwitch,
        autoSetMacs=True
    )

    info("*** Adding Ryu controller\n")
    controller = net.addController(
        "c0",
        controller=RemoteController,
        ip=CONTROLLER_IP,
        port=CONTROLLER_PORT
    )

    info("*** Adding core switch\n")
    core_switch = net.addSwitch("s1")

    segment_switches = []

    info("*** Adding segment switches and hosts\n")
    for segment in SEGMENTS:
        switch = net.addSwitch(segment["switch"])
        segment_switches.append(switch)

        info(f"*** Segment: {segment['name']}\n")
        hosts = add_segment_hosts(net, segment)

        net.addLink(core_switch, switch)

        for host in hosts:
            net.addLink(switch, host)

    info("*** Starting network\n")
    net.build()
    controller.start()

    for switch in [core_switch] + segment_switches:
        switch.start([controller])

    info("*** Large topology is running\n")
    info("*** Run 'pingall' inside Mininet to test connectivity\n")

    CLI(net)

    info("*** Stopping network\n")
    net.stop()


if __name__ == "__main__":
    setLogLevel("info")
    build_large_topology()
