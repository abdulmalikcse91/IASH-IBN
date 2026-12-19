"""
Phase 4: Baseline Ryu L2 Controller

This is the first controller for the IBN-SDN project. At this stage, the
goal is simple: make the SDN network forward traffic correctly.

The controller behaves like a basic learning switch. It learns which host
MAC address is reachable through which switch port. When the destination is
known, it installs a flow rule. When the destination is unknown, it floods the
packet.

This file is kept simple on purpose. In later phases, we can build security,
monitoring, and intent-based decision logic on top of this controller.
"""

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER
from ryu.controller.handler import MAIN_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.lib.packet import ethernet
from ryu.lib.packet import ether_types
from ryu.lib.packet import packet
from ryu.ofproto import ofproto_v1_3


class BaselineL2Controller(app_manager.RyuApp):
    """
    A simple OpenFlow 1.3 learning-switch controller.
    """

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    TABLE_MISS_PRIORITY = 0
    FORWARDING_PRIORITY = 10

    def __init__(self, *args, **kwargs):
        super(BaselineL2Controller, self).__init__(*args, **kwargs)

        # Each switch gets its own MAC table.
        # Example:
        # {
        #     switch_id: {
        #         "00:00:00:00:00:01": 1
        #     }
        # }
        self.mac_to_port = {}

        self.logger.info("Phase 4 baseline Ryu L2 controller started")

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        """
        This runs once when a switch connects to the controller.

        We install a table-miss rule here. Without this rule, the switch would
        drop packets that do not already match a flow entry. With this rule,
        unknown packets are sent to the controller.
        """

        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        dpid = self._format_dpid(datapath.id)

        self.logger.info("Switch connected: dpid=%s", dpid)

        match = parser.OFPMatch()

        actions = [
            parser.OFPActionOutput(
                ofproto.OFPP_CONTROLLER,
                ofproto.OFPCML_NO_BUFFER
            )
        ]

        self._add_flow(
            datapath=datapath,
            priority=self.TABLE_MISS_PRIORITY,
            match=match,
            actions=actions
        )

        self.logger.info("Table-miss rule installed on switch: dpid=%s", dpid)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        """
        This runs whenever a switch sends a packet to the controller.

        The controller learns the source MAC address first. Then it checks
        whether the destination MAC address is already known. If yes, it
        forwards the packet to the correct port and installs a flow rule for
        future packets. If not, it floods the packet.
        """

        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        dpid_raw = datapath.id
        dpid = self._format_dpid(dpid_raw)
        in_port = msg.match["in_port"]

        pkt = packet.Packet(msg.data)
        eth_pkt = pkt.get_protocol(ethernet.ethernet)

        if eth_pkt is None:
            return

        # LLDP packets are not host traffic. Ignoring them keeps the MAC table
        # and logs clean.
        if eth_pkt.ethertype == ether_types.ETH_TYPE_LLDP:
            return

        src_mac = eth_pkt.src
        dst_mac = eth_pkt.dst

        self.mac_to_port.setdefault(dpid_raw, {})

        # Learn where the source host is connected.
        old_port = self.mac_to_port[dpid_raw].get(src_mac)
        self.mac_to_port[dpid_raw][src_mac] = in_port

        if old_port is None:
            self.logger.info(
                "Learned MAC address: dpid=%s mac=%s port=%s",
                dpid,
                src_mac,
                in_port
            )
        elif old_port != in_port:
            self.logger.info(
                "MAC address moved: dpid=%s mac=%s old_port=%s new_port=%s",
                dpid,
                src_mac,
                old_port,
                in_port
            )

        # If we already know the destination, forward directly.
        # Otherwise, flood so the destination can be discovered.
        if dst_mac in self.mac_to_port[dpid_raw]:
            out_port = self.mac_to_port[dpid_raw][dst_mac]
            action_name = "FORWARD"
        else:
            out_port = ofproto.OFPP_FLOOD
            action_name = "FLOOD"

        actions = [parser.OFPActionOutput(out_port)]

        self.logger.info(
            "Packet-In: dpid=%s src=%s dst=%s in_port=%s action=%s out_port=%s",
            dpid,
            src_mac,
            dst_mac,
            in_port,
            action_name,
            out_port
        )

        # Only install a flow when the destination is known.
        # Flooded packets should not become fixed flow rules.
        if out_port != ofproto.OFPP_FLOOD:
            match = parser.OFPMatch(
                in_port=in_port,
                eth_src=src_mac,
                eth_dst=dst_mac
            )

            if msg.buffer_id != ofproto.OFP_NO_BUFFER:
                self._add_flow(
                    datapath=datapath,
                    priority=self.FORWARDING_PRIORITY,
                    match=match,
                    actions=actions,
                    buffer_id=msg.buffer_id
                )

                self.logger.info(
                    "Flow installed: dpid=%s src=%s dst=%s out_port=%s",
                    dpid,
                    src_mac,
                    dst_mac,
                    out_port
                )
                return

            self._add_flow(
                datapath=datapath,
                priority=self.FORWARDING_PRIORITY,
                match=match,
                actions=actions
            )

            self.logger.info(
                "Flow installed: dpid=%s src=%s dst=%s out_port=%s",
                dpid,
                src_mac,
                dst_mac,
                out_port
            )

        # Send the current packet out now. The installed flow will handle the
        # next packets from the same traffic direction.
        data = None
        if msg.buffer_id == ofproto.OFP_NO_BUFFER:
            data = msg.data

        packet_out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=msg.buffer_id,
            in_port=in_port,
            actions=actions,
            data=data
        )

        datapath.send_msg(packet_out)

    def _add_flow(self, datapath, priority, match, actions, buffer_id=None):
        """
        Install one flow rule on a switch.
        """

        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        instructions = [
            parser.OFPInstructionActions(
                ofproto.OFPIT_APPLY_ACTIONS,
                actions
            )
        ]

        if buffer_id is not None:
            flow_mod = parser.OFPFlowMod(
                datapath=datapath,
                buffer_id=buffer_id,
                priority=priority,
                match=match,
                instructions=instructions
            )
        else:
            flow_mod = parser.OFPFlowMod(
                datapath=datapath,
                priority=priority,
                match=match,
                instructions=instructions
            )

        datapath.send_msg(flow_mod)

    @staticmethod
    def _format_dpid(dpid):
        """
        Make switch IDs easier to read in the logs.
        """

        return format(dpid, "016x")
