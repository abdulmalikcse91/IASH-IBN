#!/usr/bin/env python3

"""
Phase 3: Small SDN Topology for IBN-SDN Security Model

Topology:
                 Ryu Controller
                       |
                    s1 Core
          _____________|_____________
         |             |             |
      s2 User       s3 Server      s4 Guest/Attacker
       |   |          |   |          |   |
      h1  h2         h3  h4         h5  h6

Host roles:
h1 - User                  10.0.1.10
h2 - User                  10.0.1.20
h3 - Web server             10.0.2.10
h4 - Admin/database server  10.0.2.20
h5 - Guest                 10.0.3.10
h6 - Attacker              10.0.3.66
"""

from mininet.net import Mininet
from mininet.node import RemoteController, OVSKernelSwitch
from mininet.cli import CLI
from mininet.log import setLogLevel, info


def build_small_topology():
    """
    Build a small 4-switch, 6-host SDN topology.
    The topology is designed for early IBN security testing.
    """

    net = Mininet(
        controller=RemoteController,
        switch=OVSKernelSwitch,
        autoSetMacs=True
    )

    info("*** Adding Ryu remote controller\n")
    c0 = net.addController(
        "c0",
        controller=RemoteController,
        ip="127.0.0.1",
        port=6653
    )

    info("*** Adding switches\n")
    s1 = net.addSwitch("s1")  # Core switch
    s2 = net.addSwitch("s2")  # User segment
    s3 = net.addSwitch("s3")  # Server segment
    s4 = net.addSwitch("s4")  # Guest/attacker segment

    info("*** Adding hosts\n")
    h1 = net.addHost("h1", ip="10.0.1.10/8")
    h2 = net.addHost("h2", ip="10.0.1.20/8")

    h3 = net.addHost("h3", ip="10.0.2.10/8")
    h4 = net.addHost("h4", ip="10.0.2.20/8")

    h5 = net.addHost("h5", ip="10.0.3.10/8")
    h6 = net.addHost("h6", ip="10.0.3.66/8")

    info("*** Creating links\n")
    net.addLink(s1, s2)
    net.addLink(s1, s3)
    net.addLink(s1, s4)

    net.addLink(s2, h1)
    net.addLink(s2, h2)

    net.addLink(s3, h3)
    net.addLink(s3, h4)

    net.addLink(s4, h5)
    net.addLink(s4, h6)

    info("*** Starting network\n")
    net.build()
    c0.start()

    for switch in [s1, s2, s3, s4]:
        switch.start([c0])

    info("*** Small topology is running\n")
    info("*** Use 'pingall' inside Mininet to test connectivity\n")

    CLI(net)

    info("*** Stopping network\n")
    net.stop()


if __name__ == "__main__":
    setLogLevel("info")
    build_small_topology()
