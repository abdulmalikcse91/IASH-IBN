#!/usr/bin/env python3
"""
Phase 5: SDN Flow Telemetry Collector for IBN-SDN Security Dataset

This Ryu controller performs:
1. Basic L2 learning-switch forwarding
2. Live OpenFlow flow statistics collection
3. Packet-in telemetry logging
4. Port statistics logging

Generated logs:
- results/logs/flow_stats.csv
- results/logs/packet_in_log.csv
- results/logs/port_stats.csv
"""

import csv
import hashlib
import os
import time
from pathlib import Path

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, DEAD_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.lib import hub
from ryu.lib.packet import packet, ethernet, ipv4, tcp, udp, icmp
from ryu.ofproto import ofproto_v1_3


LOG_DIR = Path("results/logs")
FLOW_STATS_FILE = LOG_DIR / "flow_stats.csv"
PACKET_IN_FILE = LOG_DIR / "packet_in_log.csv"
PORT_STATS_FILE = LOG_DIR / "port_stats.csv"

DEFAULT_LABEL = os.getenv("TELEMETRY_LABEL", "benign")
MONITOR_INTERVAL = float(os.getenv("MONITOR_INTERVAL", "2"))


class RyuFlowMonitor(app_manager.RyuApp):
    """
    Ryu OpenFlow 1.3 controller with live SDN telemetry collection.
    """

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(RyuFlowMonitor, self).__init__(*args, **kwargs)

        self.datapaths = {}
        self.mac_to_port = {}
        self.previous_flow_stats = {}

        LOG_DIR.mkdir(parents=True, exist_ok=True)
        self._init_csv_files()

        self.monitor_thread = hub.spawn(self._monitor)

        self.logger.info("Phase 5 Ryu Flow Telemetry Collector started")
        self.logger.info("Flow stats log: %s", FLOW_STATS_FILE)
        self.logger.info("Packet-in log: %s", PACKET_IN_FILE)
        self.logger.info("Port stats log: %s", PORT_STATS_FILE)
        self.logger.info("Default traffic label: %s", DEFAULT_LABEL)
        self.logger.info("Monitor interval: %.2f seconds", MONITOR_INTERVAL)

    def _init_csv_files(self):
        self._ensure_csv(
            FLOW_STATS_FILE,
            [
                "timestamp",
                "switch_id",
                "flow_id",
                "src_ip",
                "dst_ip",
                "src_port",
                "dst_port",
                "protocol",
                "packet_count",
                "byte_count",
                "duration_sec",
                "packet_rate",
                "byte_rate",
                "priority",
                "in_port",
                "out_port",
                "label",
            ],
        )

        self._ensure_csv(
            PACKET_IN_FILE,
            [
                "timestamp",
                "switch_id",
                "src_mac",
                "dst_mac",
                "src_ip",
                "dst_ip",
                "src_port",
                "dst_port",
                "protocol",
                "in_port",
                "packet_len",
                "label",
            ],
        )

        self._ensure_csv(
            PORT_STATS_FILE,
            [
                "timestamp",
                "switch_id",
                "port_no",
                "rx_packets",
                "tx_packets",
                "rx_bytes",
                "tx_bytes",
                "rx_errors",
                "tx_errors",
                "duration_sec",
                "label",
            ],
        )

    @staticmethod
    def _ensure_csv(file_path, headers):
        if not file_path.exists():
            with open(file_path, "w", newline="") as f:
                writer = csv.writer(f)
                writer.writerow(headers)

    @staticmethod
    def _append_csv(file_path, row):
        with open(file_path, "a", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(row)

    @staticmethod
    def _timestamp():
        return time.time()

    @staticmethod
    def _safe_get(match, key, default=""):
        value = match.get(key, default)
        return value if value is not None else default

    @staticmethod
    def _protocol_name(proto_num):
        if proto_num == 1:
            return "ICMP"
        if proto_num == 6:
            return "TCP"
        if proto_num == 17:
            return "UDP"
        if proto_num in ("ICMP", "TCP", "UDP"):
            return proto_num
        if proto_num == "":
            return ""
        return str(proto_num)

    @staticmethod
    def _make_flow_id(switch_id, src_ip, dst_ip, src_port, dst_port, protocol, in_port, out_port):
        raw = f"{switch_id}-{src_ip}-{dst_ip}-{src_port}-{dst_port}-{protocol}-{in_port}-{out_port}"
        return hashlib.md5(raw.encode("utf-8")).hexdigest()[:16]

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        match = parser.OFPMatch()
        actions = [
            parser.OFPActionOutput(
                ofproto.OFPP_CONTROLLER,
                ofproto.OFPCML_NO_BUFFER,
            )
        ]

        self.add_flow(datapath, priority=0, match=match, actions=actions)
        self.logger.info("Installed table-miss flow on switch %s", datapath.id)

    def add_flow(self, datapath, priority, match, actions, buffer_id=None, idle_timeout=120, hard_timeout=0):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        instructions = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]

        if buffer_id:
            mod = parser.OFPFlowMod(
                datapath=datapath,
                buffer_id=buffer_id,
                priority=priority,
                match=match,
                instructions=instructions,
                idle_timeout=idle_timeout,
                hard_timeout=hard_timeout,
            )
        else:
            mod = parser.OFPFlowMod(
                datapath=datapath,
                priority=priority,
                match=match,
                instructions=instructions,
                idle_timeout=idle_timeout,
                hard_timeout=hard_timeout,
            )

        datapath.send_msg(mod)

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def state_change_handler(self, ev):
        datapath = ev.datapath

        if ev.state == MAIN_DISPATCHER:
            if datapath.id not in self.datapaths:
                self.logger.info("Register datapath switch_id=%s", datapath.id)
                self.datapaths[datapath.id] = datapath

        elif ev.state == DEAD_DISPATCHER:
            if datapath.id in self.datapaths:
                self.logger.info("Unregister datapath switch_id=%s", datapath.id)
                del self.datapaths[datapath.id]

    def _monitor(self):
        while True:
            for datapath in list(self.datapaths.values()):
                self._request_stats(datapath)
            hub.sleep(MONITOR_INTERVAL)

    def _request_stats(self, datapath):
        parser = datapath.ofproto_parser

        flow_req = parser.OFPFlowStatsRequest(datapath)
        datapath.send_msg(flow_req)

        port_req = parser.OFPPortStatsRequest(datapath, 0, datapath.ofproto.OFPP_ANY)
        datapath.send_msg(port_req)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        switch_id = datapath.id
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        in_port = msg.match["in_port"]

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)

        if eth is None:
            return

        dst_mac = eth.dst
        src_mac = eth.src

        self.mac_to_port.setdefault(switch_id, {})
        self.mac_to_port[switch_id][src_mac] = in_port

        if dst_mac in self.mac_to_port[switch_id]:
            out_port = self.mac_to_port[switch_id][dst_mac]
        else:
            out_port = ofproto.OFPP_FLOOD

        actions = [parser.OFPActionOutput(out_port)]

        ip_pkt = pkt.get_protocol(ipv4.ipv4)
        tcp_pkt = pkt.get_protocol(tcp.tcp)
        udp_pkt = pkt.get_protocol(udp.udp)
        icmp_pkt = pkt.get_protocol(icmp.icmp)

        src_ip = ""
        dst_ip = ""
        src_port = ""
        dst_port = ""
        protocol = ""

        if ip_pkt:
            src_ip = ip_pkt.src
            dst_ip = ip_pkt.dst
            protocol = self._protocol_name(ip_pkt.proto)

            if tcp_pkt:
                src_port = tcp_pkt.src_port
                dst_port = tcp_pkt.dst_port
                protocol = "TCP"
            elif udp_pkt:
                src_port = udp_pkt.src_port
                dst_port = udp_pkt.dst_port
                protocol = "UDP"
            elif icmp_pkt:
                protocol = "ICMP"

        self._append_csv(
            PACKET_IN_FILE,
            [
                self._timestamp(),
                switch_id,
                src_mac,
                dst_mac,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                protocol,
                in_port,
                len(msg.data),
                DEFAULT_LABEL,
            ],
        )

        if out_port != ofproto.OFPP_FLOOD:
            match_fields = {
                "in_port": in_port,
                "eth_src": src_mac,
                "eth_dst": dst_mac,
            }

            if ip_pkt:
                match_fields["eth_type"] = 0x0800
                match_fields["ipv4_src"] = src_ip
                match_fields["ipv4_dst"] = dst_ip

                if tcp_pkt:
                    match_fields["ip_proto"] = 6
                    match_fields["tcp_src"] = src_port
                    match_fields["tcp_dst"] = dst_port
                elif udp_pkt:
                    match_fields["ip_proto"] = 17
                    match_fields["udp_src"] = src_port
                    match_fields["udp_dst"] = dst_port
                elif icmp_pkt:
                    match_fields["ip_proto"] = 1

            match = parser.OFPMatch(**match_fields)

            if msg.buffer_id != ofproto.OFP_NO_BUFFER:
                self.add_flow(
                    datapath,
                    priority=10,
                    match=match,
                    actions=actions,
                    buffer_id=msg.buffer_id,
                )
                return
            else:
                self.add_flow(
                    datapath,
                    priority=10,
                    match=match,
                    actions=actions,
                )

        data = None
        if msg.buffer_id == ofproto.OFP_NO_BUFFER:
            data = msg.data

        packet_out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=msg.buffer_id,
            in_port=in_port,
            actions=actions,
            data=data,
        )
        datapath.send_msg(packet_out)

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def flow_stats_reply_handler(self, ev):
        body = ev.msg.body
        switch_id = ev.msg.datapath.id

        for stat in sorted(body, key=lambda flow: (flow.priority, flow.packet_count, flow.byte_count)):
            match = stat.match

            priority = stat.priority
            # Skip table-miss/controller flows.
            # Dataset rows should represent real traffic flows only.
            if priority == 0:
                continue

            src_ip = self._safe_get(match, "ipv4_src")
            dst_ip = self._safe_get(match, "ipv4_dst")
            in_port = self._safe_get(match, "in_port")
            protocol = self._protocol_name(self._safe_get(match, "ip_proto"))

            src_port = ""
            dst_port = ""

            # Keep only IPv4 traffic flows in flow_stats.csv.
            # ARP, LLDP, IPv6 multicast, and pure Ethernet learning entries are excluded
            # because they do not provide src_ip, dst_ip, or L4 protocol fields.
            if not src_ip or not dst_ip or not protocol:
                continue

            if protocol == "TCP":
                src_port = self._safe_get(match, "tcp_src")
                dst_port = self._safe_get(match, "tcp_dst")
            elif protocol == "UDP":
                src_port = self._safe_get(match, "udp_src")
                dst_port = self._safe_get(match, "udp_dst")

            out_port = ""
            try:
                instructions = stat.instructions
                for inst in instructions:
                    for action in getattr(inst, "actions", []):
                        if hasattr(action, "port"):
                            out_port = action.port
            except Exception:
                out_port = ""

            duration_sec = stat.duration_sec + stat.duration_nsec / 1e9
            packet_count = stat.packet_count
            byte_count = stat.byte_count

            flow_id = self._make_flow_id(
                switch_id,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                protocol,
                in_port,
                out_port,
            )

            now = self._timestamp()
            key = (switch_id, flow_id)

            previous = self.previous_flow_stats.get(key)

            if previous:
                prev_time, prev_packets, prev_bytes = previous
                elapsed = max(now - prev_time, 1e-9)
                packet_rate = max(packet_count - prev_packets, 0) / elapsed
                byte_rate = max(byte_count - prev_bytes, 0) / elapsed
            else:
                elapsed = max(duration_sec, 1e-9)
                packet_rate = packet_count / elapsed
                byte_rate = byte_count / elapsed

            self.previous_flow_stats[key] = (now, packet_count, byte_count)

            self._append_csv(
                FLOW_STATS_FILE,
                [
                    now,
                    switch_id,
                    flow_id,
                    src_ip,
                    dst_ip,
                    src_port,
                    dst_port,
                    protocol,
                    packet_count,
                    byte_count,
                    duration_sec,
                    packet_rate,
                    byte_rate,
                    priority,
                    in_port,
                    out_port,
                    DEFAULT_LABEL,
                ],
            )

    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER)
    def port_stats_reply_handler(self, ev):
        switch_id = ev.msg.datapath.id

        for stat in sorted(ev.msg.body, key=lambda port: port.port_no):
            duration_sec = stat.duration_sec + stat.duration_nsec / 1e9

            self._append_csv(
                PORT_STATS_FILE,
                [
                    self._timestamp(),
                    switch_id,
                    stat.port_no,
                    stat.rx_packets,
                    stat.tx_packets,
                    stat.rx_bytes,
                    stat.tx_bytes,
                    stat.rx_errors,
                    stat.tx_errors,
                    duration_sec,
                    DEFAULT_LABEL,
                ],
            )


if __name__ == "__main__":
    print("Run with: ryu-manager controller/ryu_flow_monitor.py")
