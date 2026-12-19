#!/usr/bin/env python3

"""
Phase 3: Medium SDN Topology

This topology extends the small SDN setup into a medium-size network so that
the project can test scalability from the beginning.

Design:
- 1 core switch
- 5 segment switches
- 12 hosts
- Ryu controller running on 127.0.0.1:6653

Segments:
- User segment A
- User segment B
- Server segment
- Guest/IoT segment
- Test/attacker segment
"""

from mininet.net import Mininet
from mininet.node import RemoteController, OVSKernelSwitch
from mininet.cli import CLI
from mininet.log import setLogLevel, info


CONTROLLER_IP = "127.0.0.1"
CONTROLLER_PORT = 6653


HOSTS = [
    ("h1", "10.0.1.10/8", "User A1"),
    ("h2", "10.0.1.20/8", "User A2"),
    ("h3", "10.0.1.30/8", "User A3"),

    ("h4", "10.0.2.10/8", "User B1"),
    ("h5", "10.0.2.20/8", "User B2"),
    ("h6", "10.0.2.30/8", "User B3"),

    ("h7", "10.0.3.10/8", "Web server"),
    ("h8", "10.0.3.20/8", "Admin/database server"),

    ("h9", "10.0.4.10/8", "Guest device"),
    ("h10", "10.0.4.20/8", "IoT device"),

    ("h11", "10.0.5.10/8", "Test client"),
    ("h12", "10.0.5.66/8", "Attacker"),
]


def add_hosts(net):
    """
    Add all hosts and return them in a dictionary.
    """

    hosts = {}

    for name, ip_address, role in HOSTS:
        info(f"    Adding {name}: {role} ({ip_address})\n")
        hosts[name] = net.addHost(name, ip=ip_address)

    return hosts


def build_medium_topology():
    """
    Build and run the medium SDN topology.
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

    info("*** Adding switches\n")
    core = net.addSwitch("s1")

    user_a_switch = net.addSwitch("s2")
    user_b_switch = net.addSwitch("s3")
    server_switch = net.addSwitch("s4")
    guest_iot_switch = net.addSwitch("s5")
    attacker_switch = net.addSwitch("s6")

    access_switches = [
        user_a_switch,
        user_b_switch,
        server_switch,
        guest_iot_switch,
        attacker_switch
    ]

    info("*** Adding hosts\n")
    hosts = add_hosts(net)

    info("*** Linking access switches to the core switch\n")
    for switch in access_switches:
        net.addLink(core, switch)

    info("*** Linking hosts to their segments\n")
    for host_name in ["h1", "h2", "h3"]:
        net.addLink(user_a_switch, hosts[host_name])

    for host_name in ["h4", "h5", "h6"]:
        net.addLink(user_b_switch, hosts[host_name])

    for host_name in ["h7", "h8"]:
        net.addLink(server_switch, hosts[host_name])

    for host_name in ["h9", "h10"]:
        net.addLink(guest_iot_switch, hosts[host_name])

    for host_name in ["h11", "h12"]:
        net.addLink(attacker_switch, hosts[host_name])

    info("*** Starting network\n")
    net.build()
    controller.start()

    for switch in [core] + access_switches:
        switch.start([controller])

    info("*** Medium topology is running\n")
    info("*** Run 'pingall' inside Mininet to test connectivity\n")

    CLI(net)

    info("*** Stopping network\n")
    net.stop()


if __name__ == "__main__":
    setLogLevel("info")
    build_medium_topology()
