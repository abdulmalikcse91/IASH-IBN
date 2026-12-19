#!/usr/bin/env python3
"""IASH-IBN revision controller (Ryu, OpenFlow 1.3).

Closed loop: flow telemetry -> hybrid detection for EVERY source (no prior
knowledge of the attacker) -> severity policy R(.) -> batched FlowMods with one
barrier per switch -> table read-back -> verdict from the assurance engine ->
escalation.  All timestamps are CLOCK_MONOTONIC.

Configuration through environment variables:
 IASH_TOPO, IASH_POLICY (JSON), IASH_MODEL (joblib or ''), IASH_MODE, IASH_PORT,
 IASH_DOMAIN (comma separated dpids or ''), IASH_PEERS (comma separated URLs),
 IASH_LOG (directory),
 IASH_ML_CONFIRM (polls in a row that must be ML-positive before an ML-only verdict acts; 1 = as in the first campaigns),
 IASH_SHARE_ROLLBACK (1 = controllers share the withdrawal of a rule; 0 = as in the first campaigns)
Mode "ml_only_verified" (supplementary classifier-only runs, added after the 280-run campaigns): exactly "full",
except that the traffic-rule detectors (flood thresholds, port scan, unauthorized access) are off. Classifier,
policy-drift check, verification, rollback and escalation are as in "full". "ml_only" (earlier ablation) also skips
verification and is unchanged.
"""
import json, os, sys, time, urllib.request
from collections import defaultdict, deque
import eventlet
from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, DEAD_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib import hub
from ryu.lib.packet import packet, ethernet, arp, ipv4, tcp, udp, ether_types
from ryu.app.wsgi import ControllerBase, WSGIApplication, Response, route

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from intent_translator import PolicyMatcher
import mitigation_policy as MP

PROTO = {1: "icmp", 6: "tcp", 17: "udp"}
NUM = {v: k for k, v in PROTO.items()}
PRI_FWD, PRI_SYN, PRI_DENY, PRI_MIT = 10, 12, 400, 500
CK_FWD, CK_SYN, CK_DENY, CK_MIT = 0x1A500001, 0x1A500002, 0x1A500003, 0x1A50F000
FEATURES = ["switch_id", "src_zone", "dst_zone", "src_port", "dst_port", "protocol", "packet_count",
            "byte_count", "duration_sec", "packet_rate", "byte_rate", "flow_count_per_src",
            "unique_dst_ip_count", "unique_dst_port_count", "icmp_count", "syn_count", "udp_count",
            "packet_in_rate"]
now = time.monotonic


class Iash(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]
    _CONTEXTS = {"wsgi": WSGIApplication}

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        E = os.environ
        self.topo = json.load(open(E["IASH_TOPO"]))
        pol = json.load(open(E["IASH_POLICY"]))
        self.policy = pol
        self.match = PolicyMatcher(pol["policies"])
        self.deny = [p for p in pol["policies"] if p["act"] == "deny"]
        self.protected = set(pol["protected"])
        self.th = pol["thresholds"]
        self.mode = E.get("IASH_MODE", "full")
        self.peers = [p for p in E.get("IASH_PEERS", "").split(",") if p]
        self.domain = {int(x) for x in E.get("IASH_DOMAIN", "").split(",") if x} or {int(x) for x in self.topo["switches"]}
        self.scope = "network"
        self.batching = True
        self.ml_confirm = int(E.get("IASH_ML_CONFIRM", "1")); self.share_rollback = E.get("IASH_SHARE_ROLLBACK", "0") == "1"
        self.dps = {}
        self.hosts = self.topo["hosts"]                       # ip -> mac, dpid, port, zone
        self.by_mac = {h["mac"]: ip for ip, h in self.hosts.items()}
        self.adj = {int(s): {int(n): p for n, p in v.items()} for s, v in self.topo["adj"].items()}
        self._nh = {}
        self.ml = None
        if E.get("IASH_MODEL"):
            import joblib, pandas as pd, warnings
            warnings.filterwarnings("ignore")
            self.pd = pd
            self.ml = joblib.load(E["IASH_MODEL"])
            try: self.ml.set_params(**{[p for p in self.ml.get_params() if p.endswith("__n_jobs") and "preproc" not in p][-1]: 1})
            except Exception: pass
        self.log_records = None                               # dataset collection
        self.reset()
        self.mitq = eventlet.queue.Queue()
        self.barriers, self.snap = {}, {}
        hub.spawn(self._poll); hub.spawn(self._mit_worker)
        k["wsgi"].register(Api, {"app": self})

    # ---------------------------------------------------------------- state
    def reset(self):
        self.prev, self.win = {}, defaultdict(deque)
        self.pin = deque(); self.pin_total = 0
        self.incidents, self.active = [], {}
        self.hist = defaultdict(int)
        self.mit_rules = {}                                   # key -> (action, src, dst, proto, port)
        self.fp_sources = set(); self.t_attack = None
        self.stats = dict(polls=0, drift_checks=0)
        self.installed = set()
        self.batches = []
        self.ml_run = {}                                      # (dpid,) + flow -> consecutive ML-positive polls

    # ------------------------------------------------------------- OpenFlow
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def _features(self, ev):
        dp = ev.msg.datapath
        self.dps[dp.id] = dp
        self.base_rules(dp)

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def _state(self, ev):
        dp = ev.datapath
        if ev.state == DEAD_DISPATCHER:
            if self.dps.get(dp.id) is dp: self.dps.pop(dp.id, None)
        elif dp.id: self.dps[dp.id] = dp

    def mod(self, dp, pri, match, actions=None, meter=None, cookie=CK_FWD, idle=0, cmd=None):
        o, p = dp.ofproto, dp.ofproto_parser
        inst = [p.OFPInstructionMeter(meter, o.OFPIT_METER)] if meter else []
        if actions: inst.append(p.OFPInstructionActions(o.OFPIT_APPLY_ACTIONS, actions))
        dp.send_msg(p.OFPFlowMod(datapath=dp, priority=pri, match=match, instructions=inst, cookie=cookie,
                                 idle_timeout=idle, command=cmd if cmd is not None else o.OFPFC_ADD,
                                 out_port=o.OFPP_ANY, out_group=o.OFPG_ANY))

    def base_rules(self, dp, meter=True):
        o, p = dp.ofproto, dp.ofproto_parser
        self.mod(dp, 0, p.OFPMatch(), [p.OFPActionOutput(o.OFPP_CONTROLLER, 256)], cookie=CK_FWD)
        if meter: dp.send_msg(p.OFPMeterMod(dp, o.OFPMC_ADD, o.OFPMF_PKTPS, 1,
                                  [p.OFPMeterBandDrop(rate=MP.RATE_LIMIT_PPS, burst_size=MP.RATE_LIMIT_PPS)]))
        for d in self.deny: self.deny_rule(dp, d)

    def deny_rule(self, dp, d):
        p = dp.ofproto_parser
        kw = dict(eth_type=0x800, ipv4_src=self._cidr(d["src"]), ipv4_dst=self._cidr(d["dst"]))
        if d["proto"] != "any": kw["ip_proto"] = NUM[d["proto"]]
        if d["port"]: kw[d["proto"] + "_dst"] = d["port"]
        self.mod(dp, PRI_DENY, p.OFPMatch(**kw), cookie=CK_DENY)

    @staticmethod
    def _cidr(c):
        import ipaddress
        n = ipaddress.ip_network(c)
        return (str(n.network_address), str(n.netmask))

    def next_hop(self, dst_sw):
        """BFS tree towards dst_sw: switch -> out port."""
        if dst_sw not in self._nh:
            nh, q = {dst_sw: None}, deque([dst_sw])
            while q:
                u = q.popleft()
                for v in self.adj[u]:
                    if v not in nh: nh[v] = self.adj[v][u]; q.append(v)
            self._nh[dst_sw] = nh
        return self._nh[dst_sw]

    def path(self, src_sw, dst_sw):
        nh, out, u = self.next_hop(dst_sw), [], src_sw
        inv = {s: {p: n for n, p in v.items()} for s, v in self.adj.items()} if not hasattr(self, "_inv") else self._inv
        self._inv = inv
        while u != dst_sw:
            out.append((u, nh[u])); u = inv[u][nh[u]]
        return out + [(dst_sw, None)]

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in(self, ev):
        m, dp = ev.msg, ev.msg.datapath
        t = now(); self.pin.append(t); self.pin_total += 1
        while self.pin and t - self.pin[0] > 2: self.pin.popleft()
        o, p = dp.ofproto, dp.ofproto_parser
        pkt = packet.Packet(m.data); eth = pkt.get_protocol(ethernet.ethernet)
        in_port = m.match["in_port"]
        if eth is None or eth.ethertype in (0x88CC, 0x86DD): return
        a = pkt.get_protocol(arp.arp)
        if a:
            h = self.hosts.get(a.dst_ip)
            if a.opcode == 1 and h:
                r = packet.Packet()
                r.add_protocol(ethernet.ethernet(dst=eth.src, src=h["mac"], ethertype=0x806))
                r.add_protocol(arp.arp(opcode=2, src_mac=h["mac"], src_ip=a.dst_ip, dst_mac=a.src_mac, dst_ip=a.src_ip))
                r.serialize()
                dp.send_msg(p.OFPPacketOut(datapath=dp, buffer_id=o.OFP_NO_BUFFER, in_port=o.OFPP_CONTROLLER,
                                           actions=[p.OFPActionOutput(in_port)], data=r.data))
            return
        ip = pkt.get_protocol(ipv4.ipv4)
        if ip is None or ip.proto not in PROTO: return
        h = self.hosts.get(ip.dst)
        if h is None: return
        pr = PROTO[ip.proto]
        l4 = pkt.get_protocol(tcp.tcp) if pr == "tcp" else pkt.get_protocol(udp.udp) if pr == "udp" else None
        port = l4.dst_port if l4 else None
        kw = dict(eth_type=0x800, ipv4_src=ip.src, ipv4_dst=ip.dst, ip_proto=ip.proto)
        # requests are matched on the service port; replies are aggregated on the
        # service port they come from, so spoofed client ports cannot fill the tables
        if port is not None:
            if ip.src in self.protected: kw[pr + "_src"] = l4.src_port
            else: kw[pr + "_dst"] = port
        src_sw = dp.id
        for sw, out in self.path(src_sw, h["dpid"]):
            if sw not in self.domain or sw not in self.dps: continue
            d = self.dps[sw]; pp = d.ofproto_parser
            op = h["port"] if out is None else out
            acts = [pp.OFPActionOutput(op)]
            self.mod(d, PRI_FWD, pp.OFPMatch(**kw), acts, idle=20)
            if pr == "tcp" and sw == src_sw and (pr + "_dst") in kw:
                self.mod(d, PRI_SYN, pp.OFPMatch(**kw, tcp_flags=(0x02, 0x12)), acts, cookie=CK_SYN, idle=20)
            if sw == src_sw:
                # through the table, so the first packet is counted by the new rule
                d.send_msg(pp.OFPPacketOut(datapath=d, buffer_id=o.OFP_NO_BUFFER, in_port=in_port,
                                           actions=[pp.OFPActionOutput(o.OFPP_TABLE)], data=m.data))

    @set_ev_cls(ofp_event.EventOFPErrorMsg, [CONFIG_DISPATCHER, MAIN_DISPATCHER])
    def _error(self, ev):
        self.stats["of_errors"] = self.stats.get("of_errors", 0) + 1
        self.logger.error("OFERROR type=%s code=%s", ev.msg.type, ev.msg.code)

    # ------------------------------------------------------------ telemetry
    def _poll(self):
        while True:
            t = now()
            for dp in list(self.dps.values()):
                try: dp.send_msg(dp.ofproto_parser.OFPFlowStatsRequest(dp))
                except Exception: pass
            self.stats["polls"] += 1
            hub.sleep(max(0.2, 1.0 - (now() - t)))

    @staticmethod
    def fields(m):
        pr = PROTO.get(m.get("ip_proto"))
        return (m.get("ipv4_src"), m.get("ipv4_dst"), pr, m.get("tcp_dst", m.get("udp_dst")))

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def _stats(self, ev):
        dp, t = ev.msg.datapath, now()
        s = self.snap.get((dp.id, ev.msg.xid))
        if s is not None:
            s["body"] += ev.msg.body
            if not (ev.msg.flags & dp.ofproto.OFPMPF_REPLY_MORE): s["done"].send(True) if not s["done"].ready() else None
            return
        rows, foreign = {}, []
        for st in ev.msg.body:
            ck = st.cookie
            if ck in (CK_DENY,) or (ck & 0xFFFFF000) == CK_MIT: continue
            if ck not in (CK_FWD, CK_SYN):
                foreign.append(st); continue
            f = self.fields(st.match)
            if not f[0] or not f[2] or not isinstance(f[0], str): continue
            r = rows.setdefault(f, [0, 0, 0.0, 0])
            r[0] += st.packet_count; r[1] += st.byte_count
            r[2] = max(r[2], st.duration_sec + st.duration_nsec / 1e9)
            if ck == CK_SYN: r[3] += st.packet_count
        recs = []
        for f, (pk, by, du, syn) in rows.items():
            h = self.hosts.get(f[0])
            if h is None or h["dpid"] != dp.id: continue          # evaluate once, at the ingress switch
            k = (dp.id,) + f
            t0, p0, b0, s0 = self.prev.get(k, (t - max(du, 1e-3), 0, 0, 0))
            self.prev[k] = (t, pk, by, syn)
            if pk < p0: p0 = b0 = s0 = 0
            el = max(t - t0, 1.0); dpk = pk - p0      # at least one polling interval
            if dpk <= 0: continue
            w = self.win[f[0]]; w.append((t, f[1], f[3], f, dpk / el, (syn - s0) / el))
            recs.append((f, pk, by, du, syn, dpk / el, (by - b0) / el, (syn - s0) / el))
        for src in {r[0][0] for r in recs}:
            w = self.win[src]
            while w and t - w[0][0] > float(self.th["window_sec"]) + 0.3: w.popleft()
        if foreign and self.mode not in ("none", "collect"): self._drift(dp, foreign, t)
        if recs and self.mode != "none": self._evaluate(dp, recs, t)

    def _feat(self, dp, r):
        f, pk, by, du, syn, pr, br, sr = r
        w = self.win[f[0]]
        return dict(switch_id=f"s{dp.id}", src_zone=self.hosts[f[0]]["zone"], dst_zone=self.hosts.get(f[1], {}).get("zone", "external"),
                    src_port=0, dst_port=int(f[3] or 0), protocol=f[2].upper(), packet_count=pk, byte_count=by,
                    duration_sec=du, packet_rate=pr, byte_rate=br, flow_count_per_src=len({x[3] for x in w}),
                    unique_dst_ip_count=len({x[1] for x in w}), unique_dst_port_count=len({x[2] for x in w if x[2]}),
                    icmp_count=pk if f[2] == "icmp" else 0, syn_count=syn, udp_count=pk if f[2] == "udp" else 0,
                    packet_in_rate=len(self.pin) / 2.0)

    def _evaluate(self, dp, recs, t):
        recs = [r for r in recs if r[0][1] in self.protected or self.mode == "collect"]
        if not recs: return
        feats = [self._feat(dp, r) for r in recs]
        if self.mode == "collect":
            if self.log_records is not None:
                for r, x in zip(recs, feats): self.log_records.append(dict(x, t=t, src_ip=r[0][0], dst_ip=r[0][1]))
            return
        prob = [0.0] * len(recs)
        if self.ml is not None and self.mode != "rule_only":
            prob = self.ml.predict_proba(self.pd.DataFrame(feats, columns=FEATURES))[:, 1]
        for r, x, pm in zip(recs, feats, prob):
            f = r[0]; src, dst, pr, port = f
            hits = []
            if self.mode not in ("ml_only", "ml_only_verified"):
                if pr == "icmp" and r[5] >= self.th["icmp_pps"]: hits.append(("icmp_flood", r[5] / self.th["icmp_pps"], .95))
                if r[7] >= self.th["syn_pps"]: hits.append(("syn_flood", r[7] / self.th["syn_pps"], .95))
                if pr == "udp" and r[5] >= self.th["udp_pps"]: hits.append(("udp_flood", r[5] / self.th["udp_pps"], .95))
                if x["unique_dst_port_count"] > self.th["unique_ports"]:
                    hits.append(("port_scan", x["unique_dst_port_count"] / self.th["unique_ports"], .95))
                exp = self.match.expected(src, dst, pr, port)
                if exp in ("deny", "unspecified") and (port is not None or pr == "icmp"):
                    hits.append(("unauthorized_access", r[5] / 100.0, 1.0))
            k = (dp.id,) + f; self.ml_run[k] = self.ml_run.get(k, 0) + 1 if pm >= 0.5 else 0
            if not hits and pm >= 0.5 and self.ml_run[k] >= self.ml_confirm: hits.append(("ml_anomaly", r[5] / 100.0, float(pm)))
            if not hits: continue
            order = ["syn_flood", "udp_flood", "icmp_flood", "port_scan", "unauthorized_access", "ml_anomaly"]
            typ, ratio, conf = min(hits, key=lambda h: order.index(h[0]))
            self._incident(typ, src, dst, pr, port, ratio, conf, t, r[5], dp.id, float(pm))

    def _drift(self, dp, foreign, t):
        self.stats["drift_checks"] += 1
        for st in foreign:
            f = self.fields(st.match); src = f[0] if isinstance(f[0], str) else None
            key = ("drift", st.priority, str(f))
            if key in self.active: continue
            self._incident("policy_drift", src or "*", f[1] if isinstance(f[1], str) else "*", f[2], f[3], 0, 1.0, t, 0, dp.id, 0.0, key)

    # ------------------------------------------------------------ incidents
    def _covered(self, src, dst, pr, port):
        for a, s, d, p, q in self.mit_rules.values():
            if s != src: continue
            if a in ("block_source", "isolate_host"): return True
            if (d, p, q) == (dst, pr, port): return True
        return False

    def _incident(self, typ, src, dst, pr, port, ratio, conf, t, pps, sw, pm, key=None):
        key = key or (src, dst, pr, port)
        if key in self.active: return
        if src in self.fp_sources and typ == "ml_anomaly": return   # withdrawn after a service failure
        if typ != "policy_drift" and self._covered(src, dst, pr, port): return
        # one incident per source while a source-wide condition is being handled
        if typ in ("port_scan", "syn_flood", "udp_flood", "icmp_flood"):
            if any(i["src"] == src and i["type"] == typ and i["status"] in ("OPEN", "MITIGATING", "VERIFYING") for i in self.incidents): return
        if typ != "policy_drift" and any(i["src"] == src and i["action"] in ("block_source", "isolate_host") and i["status"] in ("OPEN", "MITIGATING", "VERIFYING")
                                         for i in self.incidents): return
        S = MP.severity(ratio, conf, 1.0 if dst in self.protected else 0.2, self.hist[src])
        act = MP.select_action(typ, S, self.hist[src])
        inc = dict(id=len(self.incidents) + 1, type=typ, src=src, dst=dst, proto=pr, port=port, switch=sw,
                   t_detect=t, severity=round(S, 4), recurrence=self.hist[src], confidence=conf, pre_pps=pps,
                   ml_prob=pm, action=act, round=1, reinstalled=False, status="OPEN", history=[], key=list(map(str, key)))
        self.hist[src] += 1
        self.active[key] = inc; self.incidents.append(inc)
        if self.mode == "detect_only": inc["status"] = "DETECTED"; return
        self._enqueue(inc, act)

    def _enqueue(self, inc, act, only=None):
        inc["status"] = "MITIGATING"
        self.mitq.put(dict(inc=inc, act=act, only=only, t_enq=now()))

    # ----------------------------------------------------- mitigation worker
    def _mods(self, dp, inc, act):
        """Send the FlowMods of one action to one switch; returns number of messages."""
        p, o = dp.ofproto_parser, dp.ofproto
        s, d, pr, q = inc["src"], inc["dst"], inc["proto"], inc["port"]
        ck = CK_MIT | (inc["id"] & 0xFFF)
        if act == "rollback":
            n = 0                                              # withdraw every mitigation rule on this source
            for a, s1, d1, p1, q1 in inc.get("_withdraw", []):
                kw = dict(eth_type=0x800, ipv4_src=s1); pri = PRI_MIT + 20
                if a in ("drop_flow", "rate_limit"):
                    kw.update(ipv4_dst=d1, ip_proto=NUM[p1]); pri = PRI_MIT + (10 if a == "drop_flow" else 0)
                    if q1 is not None: kw[p1 + "_dst"] = q1
                if a == "isolate_host": pri = PRI_MIT + 30; kw = dict(in_port=self.hosts[s1]["port"]) if self.hosts[s1]["dpid"] == dp.id else kw
                dp.send_msg(p.OFPFlowMod(datapath=dp, command=o.OFPFC_DELETE_STRICT, priority=pri, match=p.OFPMatch(**kw),
                                         out_port=o.OFPP_ANY, out_group=o.OFPG_ANY)); n += 1
            return n
        if act == "restore_policy":
            n = 0
            for st in inc.get("_foreign", {}).get(dp.id, []):
                dp.send_msg(p.OFPFlowMod(datapath=dp, command=o.OFPFC_DELETE_STRICT, priority=st.priority, match=st.match,
                                         out_port=o.OFPP_ANY, out_group=o.OFPG_ANY)); n += 1
            for x in self.deny: self.deny_rule(dp, x); n += 1
            return n
        if act == "isolate_host":
            h = self.hosts.get(s)
            if h and h["dpid"] == dp.id:
                self.mod(dp, PRI_MIT + 30, p.OFPMatch(in_port=h["port"]), cookie=ck)
            else: self.mod(dp, PRI_MIT + 30, p.OFPMatch(eth_type=0x800, ipv4_src=s), cookie=ck)
            return 1
        kw = dict(eth_type=0x800, ipv4_src=s)
        if act == "block_source": self.mod(dp, PRI_MIT + 20, p.OFPMatch(**kw), cookie=ck); return 1
        kw.update(ipv4_dst=d, ip_proto=NUM[pr])
        if q is not None: kw[pr + "_dst"] = q
        if act == "drop_flow": self.mod(dp, PRI_MIT + 10, p.OFPMatch(**kw), cookie=ck); return 1
        if act == "rate_limit":                                # only where the source attaches
            if self.hosts[s]["dpid"] != dp.id: return 0
            nh = self.next_hop(self.hosts[d]["dpid"])
            op = nh[dp.id] if nh[dp.id] is not None else self.hosts[d]["port"]
            self.mod(dp, PRI_MIT, p.OFPMatch(**kw), [p.OFPActionOutput(op)], meter=1, cookie=ck); return 1
        return 0

    def targets(self, inc, act):
        if act in ("rate_limit", "isolate_host") or self.scope == "edge":
            e = self.hosts.get(inc["src"], {}).get("dpid")
            return {e} & self.domain if e else set(self.domain)
        return set(self.domain)

    def _mit_worker(self):
        while True:
            jobs = [self.mitq.get()]
            if self.batching:
                eventlet.sleep(0)
                while not self.mitq.empty() and len(jobs) < 256: jobs.append(self.mitq.get())
            self._execute(jobs)

    def _execute(self, jobs):
        t0 = now(); per = defaultdict(list); snapped = False
        for j in jobs:
            inc, act = j["inc"], j["act"]
            if act.startswith("reinstall:"): act = act.split(":")[1]
            if act == "restore_policy":
                if not snapped: tables = self.read_tables(); snapped = True
                inc["_foreign"] = {sw: [s for s in b if self._is_foreign(s)] for sw, b in tables.items()}
                j["targets"] = {sw for sw, v in inc["_foreign"].items() if v} or {inc["switch"]} & self.domain
            else:
                j["targets"] = set(self.domain) if act == "rollback" else self.targets(inc, act)
                if act == "rollback":
                    inc["_withdraw"] = [v for v in self.mit_rules.values() if v[1] == inc["src"]] + [v for h in inc["history"] for v in [(h["action"], inc["src"], inc["dst"], inc["proto"], inc["port"])] if h["action"] in MP.LEVEL]
                    self.mit_rules = {k: v for k, v in self.mit_rules.items() if v[1] != inc["src"]}; self.fp_sources.add(inc["src"])
                else: self.mit_rules[inc["id"]] = (act, inc["src"], inc["dst"], inc["proto"], inc["port"])
            j["act2"] = act
            for sw in (j["only"] or j["targets"]): per[sw].append(j)
        n_mod, waits, missing = 0, [], []
        for sw, js in per.items():
            dp = self.dps.get(sw)
            if dp is None: missing.append(sw); continue
            for j in js: n_mod += self._mods(dp, j["inc"], j["act2"])
            waits.append((sw, self._barrier(dp)))
        t_send = now(); lat = {}
        for sw, (ts, ev) in waits:
            tr = None
            with eventlet.Timeout(max(0.05, 3.0 - (now() - t_send)), False): tr = ev.wait()
            if tr is None: missing.append(sw)
            else: lat[sw] = (tr - ts) * 1e3
        t1 = now()
        last = t0 + 0
        for sw, (ts, ev) in waits:
            if ev.ready() and sw in lat: last = max(last, ts + lat[sw] / 1e3)
        for j in jobs:
            inc = j["inc"]
            if self.peers and self.scope == "network" and j["act2"] not in ("restore_policy", "rate_limit") and not inc.get("remote"):
                miss = self._peers(inc, j["act2"])
                missing += miss; last = now()
        self.batches.append(dict(jobs=len(jobs), flowmods=n_mod, switches=len(per), queue_ms=(t0 - min(j["t_enq"] for j in jobs)) * 1e3,
                                 send_ms=(t_send - t0) * 1e3, install_ms=(last - t0) * 1e3,
                                 barrier_min_ms=min(lat.values(), default=None), barrier_max_ms=max(lat.values(), default=None), missing=len(missing)))
        for j in jobs:
            inc = j["inc"]; inc.pop("_foreign", None); inc.pop("_withdraw", None)
            inc["history"].append(dict(round=inc["round"], action=j["act"], t_enq=j["t_enq"], t_send=t0, t_confirm=last,
                                       missing=sorted(missing), batch=len(jobs), flowmods=n_mod))
            if j["act2"] == "restore_policy": self.active = {k: v for k, v in self.active.items() if v is not inc}
            inc["acked"] = not missing
            inc["status"] = "VERIFYING" if self.mode in ("full", "ml_only_verified") else ("CLOSED_UNVERIFIED" if not missing else "PARTIAL")
            inc["t_mitigated"] = last

    def _peers(self, inc, act):
        body = json.dumps(dict(inc={k: inc[k] for k in ("id", "type", "src", "dst", "proto", "port", "switch")}, act=act, withdraw=inc.get("_withdraw", []))).encode()
        def go(u):
            try: return json.loads(urllib.request.urlopen(urllib.request.Request(u + "/remote", body), timeout=4).read())["missing"]
            except Exception: return [-1]
        g = [eventlet.spawn(go, u) for u in self.peers]
        return sum((x.wait() for x in g), [])

    def _forget(self, src):
        self.mit_rules = {k: v for k, v in self.mit_rules.items() if v[1] != src}; self.fp_sources.add(src)
        for i in self.incidents:
            if i["src"] == src and i["action"] in MP.LEVEL: i["withdrawn"] = True; i["action"] = "rollback"

    def remote(self, b):
        inc = dict(b["inc"]); act = b["act"]
        if act == "rollback" and self.share_rollback:          # withdraw here too, and do not block this source on ML alone again
            inc["_withdraw"] = [tuple(v) for v in b.get("withdraw", [])] + [v for v in self.mit_rules.values() if v[1] == inc["src"]]
            self._forget(inc["src"])
        else: self.mit_rules[("r", inc["id"], inc["src"])] = (act, inc["src"], inc["dst"], inc["proto"], inc["port"])
        ws = []; miss = []
        for sw in self.domain:
            dp = self.dps.get(sw)
            if dp is None: miss.append(sw); continue
            self._mods(dp, inc, act); ws.append((sw, self._barrier(dp)))
        for sw, (_, ev) in ws:
            r = None
            with eventlet.Timeout(3, False): r = ev.wait()
            if r is None: miss.append(sw)
        return dict(missing=miss)

    def _barrier(self, dp):
        b = dp.ofproto_parser.OFPBarrierRequest(dp); dp.set_xid(b)
        ev = eventlet.event.Event(); self.barriers[(dp.id, b.xid)] = ev; ts = now(); dp.send_msg(b)
        return ts, ev

    @set_ev_cls(ofp_event.EventOFPBarrierReply, MAIN_DISPATCHER)
    def _barrier_reply(self, ev):
        e = self.barriers.pop((ev.msg.datapath.id, ev.msg.xid), None)
        if e: e.send(now())

    # ------------------------------------------------------ table read-back
    def _is_foreign(self, st):
        return not (st.cookie in (CK_FWD, CK_SYN, CK_DENY) or (st.cookie & 0xFFFFF000) == CK_MIT)

    def read_tables(self, only=None):
        req = {}
        for sw, dp in list(self.dps.items()):
            if only and sw not in only: continue
            r = dp.ofproto_parser.OFPFlowStatsRequest(dp); dp.set_xid(r)
            s = req[sw] = dict(body=[], done=eventlet.event.Event(), xid=r.xid); self.snap[(sw, r.xid)] = s
            dp.send_msg(r)
        out, end = {}, now() + 4
        for sw, s in req.items():
            ok = None
            with eventlet.Timeout(max(0.05, end - now()), False): ok = s["done"].wait()
            self.snap.pop((sw, s["xid"]), None)
            if ok: out[sw] = s["body"]
        return out

    def _enforces(self, st, act, src, dst, proto, port, sw):
        """Does this table entry realise at least the intended restriction?"""
        m = st.match; h = self.hosts.get(src, {})
        outs = any(getattr(i, "actions", None) for i in st.instructions)
        if act == "rate_limit" and outs: return m.get("ipv4_src") == src
        if outs: return False
        if m.get("in_port") is not None: return h.get("dpid") == sw and m["in_port"] == h.get("port")
        if m.get("ipv4_src") != src: return False
        if m.get("ipv4_dst") is None: return True
        f = self.fields(m)
        return act in ("drop_flow", "rate_limit") and (f[1], f[2], str(f[3])) == (dst, proto, str(port))

    def verify(self, iid, src, dst, act, proto=None, port=None):
        """State read from the switches (not from controller memory) for one incident."""
        t0 = now(); T = self.read_tables(); t1 = now()
        fwd = 0; present = []; foreign = 0; deny_missing = 0
        edge = self.hosts.get(dst, {}).get("dpid"); n = 0
        for sw, body in T.items():
            n += len(body); deny = 0
            for st in body:
                if (st.cookie & 0xFFFFF000) == CK_MIT and self._enforces(st, act, src, dst, proto, port, sw): present.append(sw)
                if st.cookie == CK_DENY: deny += 1
                if self._is_foreign(st): foreign += 1
                if sw == edge and st.instructions:
                    m = st.match
                    if m.get("ipv4_src") == src and m.get("ipv4_dst") in (dst, None): fwd += st.packet_count
                    elif src == "*" or (self._is_foreign(st) and m.get("ipv4_src") in (src, None)): fwd += st.packet_count
            deny_missing += max(0, len(self.deny) - deny)
        return dict(t=t1, collect_ms=(t1 - t0) * 1e3, check_ms=(now() - t1) * 1e3, entries=n, fwd_packets=fwd,
                    present=sorted(set(present)), foreign=foreign, deny_missing=deny_missing, up=len(T), expected=len(self.domain))

    def verdict(self, b):
        inc = self.incidents[b["id"] - 1]
        inc["history"][-1].update(C=b["C"], rr=b["rr"], failed=b["failed"], t_verdict=now())
        if b["C"]:
            inc["status"] = "RECOVERED"; inc["t_recovered"] = now(); return {"status": "RECOVERED"}
        bad = set(b.get("failed_clients") or [])
        culprits = [i for i in self.incidents if i["src"] in bad and i["status"] in ("VERIFYING", "RECOVERED", "MITIGATING", "CLOSED_UNVERIFIED")
                    and i["action"] in MP.LEVEL and not i.get("withdrawn")]
        foreign_fp = [] if culprits or not self.share_rollback else [v for k, v in self.mit_rules.items() if k.__class__ is tuple and k[0] == "r" and v[1] in bad and v[0] in MP.LEVEL]
        act = MP.next_action(inc["action"], set(b["failed"]), inc["round"], inc["reinstalled"], bool(culprits or foreign_fp))
        inc["round"] += 1
        if act == "escalate_admin":
            inc["status"] = "ESCALATED"; inc["t_escalated"] = now(); return {"status": "ESCALATED"}
        if act == "reverify": return {"status": "RETRY", "action": act}
        if act == "rollback":
            for i in culprits:
                i["withdrawn"] = True; i["action"] = "rollback"; self._enqueue(i, "rollback")
            for v in {v[1]: v for v in foreign_fp}.values():   # the rule was issued by a peer: withdraw it everywhere
                self._enqueue(dict(id=4000, type="peer_withdrawal", src=v[1], dst=v[2], proto=v[3], port=v[4], switch=0, round=1, status="OPEN",
                                   history=[], action="rollback", pre_pps=0.0), "rollback")
            return {"status": "RETRY", "action": act}
        if act.startswith("reinstall:"):
            inc["reinstalled"] = True
            self._enqueue(inc, act, only=set(b.get("missing") or []) & self.domain or None)
        else:
            if act != "restore_policy": inc["action"] = act
            self._enqueue(inc, act)
        return {"status": "RETRY", "action": act}


class Api(ControllerBase):
    def __init__(self, req, link, data, **kw):
        super().__init__(req, link, data, **kw); self.app = data["app"]

    def _r(self, x): return Response(content_type="application/json", charset="utf-8", body=json.dumps(x, default=str).encode())

    @route("a", "/status", methods=["GET"])
    def status(self, req, **k):
        a = self.app
        return self._r(dict(switches=len(a.dps), expected=len(a.domain), mode=a.mode, pin_total=a.pin_total, pin_rate=len(a.pin) / 2.0,
                            queue=a.mitq.qsize(), pid=os.getpid(), polls=a.stats["polls"]))

    @route("a", "/incidents", methods=["GET"])
    def inc(self, req, **k): return self._r([{x: y for x, y in i.items() if not x.startswith("_")} for i in self.app.incidents])

    @route("a", "/batches", methods=["GET"])
    def bat(self, req, **k): return self._r(self.app.batches)

    @route("a", "/reset", methods=["POST"])
    def reset(self, req, **k):
        a = self.app; b = json.loads(req.body or b"{}")
        a.mode = b.get("mode", a.mode); a.scope = b.get("scope", "network"); a.batching = b.get("batching", True)
        a.reset()
        for dp in list(a.dps.values()):
            p, o = dp.ofproto_parser, dp.ofproto
            dp.send_msg(p.OFPFlowMod(datapath=dp, command=o.OFPFC_DELETE, match=p.OFPMatch(), out_port=o.OFPP_ANY, out_group=o.OFPG_ANY))
            a.base_rules(dp, meter=False); a._barrier(dp)
        a.log_records = [] if a.mode == "collect" else None
        return self._r({"ok": True})

    @route("a", "/records", methods=["GET"])
    def recs(self, req, **k): return self._r(self.app.log_records or [])

    @route("a", "/verify", methods=["GET"])
    def ver(self, req, **k):
        q = req.GET; return self._r(self.app.verify(q["id"], q["src"], q["dst"], q.get("act", "").split(":")[-1], q.get("proto"), q.get("port")))

    @route("a", "/verdict", methods=["POST"])
    def verd(self, req, **k): return self._r(self.app.verdict(json.loads(req.body)))

    @route("a", "/inject_fp", methods=["POST"])
    def fp(self, req, **k):
        """Fault injection: an erroneous high-confidence ML verdict against a legitimate client."""
        b = json.loads(req.body); a = self.app
        a._incident("ml_anomaly", b["src"], b["dst"], "tcp", 80, 4.0, 0.99, now(), 0.0, a.hosts[b["src"]]["dpid"], 0.99)
        return self._r({"ok": True})

    @route("a", "/remote", methods=["POST"])
    def rem(self, req, **k): return self._r(self.app.remote(json.loads(req.body)))

    @route("a", "/push", methods=["POST"])
    def push(self, req, **k):
        """Micro-benchmark: K distinct mitigation rules at once, batched or one by one."""
        b = json.loads(req.body); a = self.app; K = b["k"]; t0 = now(); lat = []; per_sw = {}
        incs = [dict(id=100 + i, src=f"10.77.{i // 250}.{i % 250 + 1}", dst="10.0.9.100", proto="tcp", port=1000 + i, switch=1) for i in range(K)]
        def wait(ws):
            for sw, (ts, ev) in ws: r = ev.wait(); per_sw[sw] = max(per_sw.get(sw, 0), r - t0)
        if b["batched"]:
            ws = []
            for sw, dp in a.dps.items():
                for i in incs: a._mods(dp, i, "drop_flow")
                ws.append((sw, a._barrier(dp)))
            t_send = now(); wait(ws)
        else:
            for i in incs:
                ws = []
                for sw, dp in a.dps.items(): a._mods(dp, i, "drop_flow"); ws.append((sw, a._barrier(dp)))
                wait(ws)
            t_send = now()
        v = sorted(per_sw.values())
        T = a.read_tables(); ok = all(sum((s.cookie & 0xFFFFF000) == CK_MIT for s in x) == K for x in T.values()) and len(T) == len(a.dps)
        return self._r(dict(k=K, switches=len(a.dps), batched=b["batched"], total_ms=v[-1] * 1e3, first_ms=v[0] * 1e3, skew_ms=(v[-1] - v[0]) * 1e3, complete=ok))
