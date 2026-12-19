#!/usr/bin/env python3
"""Live testbed: Mininet + Open vSwitch + Ryu, one closed-loop run per call."""
import json, os, re, signal, subprocess, sys, threading, time, urllib.request
import psutil
from mininet.net import Mininet
from mininet.node import OVSSwitch
from mininet.log import setLogLevel
setLogLevel("critical")
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import assurance as A
import mitigation_policy as MP
PY = os.environ.get("IASH_PY", "python3")
RYU = os.path.join(os.path.dirname(PY), "ryu-manager")
SRV = "10.0.9.100"; now = time.monotonic; TOOL = [sys.executable, HERE + "/host_tools.py"]
NORM = dict(icmp_flood=500, syn_flood=500, udp_flood=500, port_scan=100, unauthorized_access=5, intent_policy_violation=5, repetition=4)
HOSTS = {4: 10, 6: 12, 8: 20, 10: 30, 12: 40, 25: 60, 50: 100, 75: 150, 100: 200}


class Testbed:
    def __init__(self, n_sw, n_hosts=None, controllers=1, model="", tmp="/tmp/iash", collect=False):
        self.n, self.nh, self.nc = n_sw, n_hosts or HOSTS.get(n_sw, n_sw * 2), controllers
        self.tmp = tmp; os.makedirs(tmp, exist_ok=True)
        subprocess.run("bash " + HERE + "/cleanup.sh", shell=True, capture_output=True); time.sleep(.5)
        n = n_sw; parent = lambda i: (i - 2) // 3 + 1
        kids = {i: [j for j in range(2, n + 1) if parent(j) == i] for i in range(1, n + 1)}
        leaves = [i for i in kids if not kids[i]]
        self.att_sw, self.srv_sw = leaves[0], leaves[-1]
        roles = [("c1", "clients", leaves[len(leaves) // 2]), ("c2", "clients", leaves[len(leaves) // 3] if len(leaves) > 2 else leaves[0]),
                 ("srv", "server", self.srv_sw), ("bg", "background", leaves[len(leaves) * 2 // 3] if len(leaves) > 2 else 1),
                 ("att", "guest", self.att_sw), ("g1", "guest", leaves[-2])]
        cyc = ["clients", "background", "guest"]
        while len(roles) < self.nh: i = len(roles); roles.append((f"x{i}", cyc[i % 3], (i - 6) % n + 1))
        net = self.net = Mininet(switch=lambda nm, **k: OVSSwitch(nm, datapath="user", protocols="OpenFlow13", failMode="secure", **k), controller=None)
        sw = {i: net.addSwitch(f"s{i}", dpid=f"{i:016x}") for i in range(1, n + 1)}
        ports = {i: 0 for i in sw}; adj = {i: {} for i in sw}; ctr = dict(clients=0, background=0, guest=0); H = {}
        for i in range(2, n + 1):
            p = parent(i); ports[p] += 1; ports[i] += 1
            net.addLink(sw[p], sw[i], port1=ports[p], port2=ports[i]); adj[p][i] = ports[p]; adj[i][p] = ports[i]
        self.role = {}
        for k, (nm, z, s) in enumerate(roles):
            if z == "server": ip = SRV
            else: ctr[z] += 1; ip = f"10.0.{dict(clients=1, background=2, guest=3)[z]}.{ctr[z] + 10}"
            mac = f"02:00:00:00:{(k + 1) >> 8:02x}:{(k + 1) & 255:02x}"; ports[s] += 1
            h = net.addHost(nm, ip=ip + "/8", mac=mac); net.addLink(h, sw[s], port2=ports[s])
            H[ip] = dict(mac=mac, dpid=s, port=ports[s], zone=z, name=nm); self.role[nm] = ip
        self.H = H
        json.dump(dict(switches=list(sw), adj=adj, hosts=H), open(tmp + "/topo.json", "w"))
        out = subprocess.run([PY, HERE + "/intent_translator.py", HERE + "/campaign_intent.yaml"], capture_output=True, text=True).stdout
        open(tmp + "/policy.json", "w").write(out)
        # controllers (contiguous sub-trees are not required: domains are index ranges)
        self.urls, self.ctl = [], []
        doms = [[i for i in sw if (i - 1) * controllers // n == c] for c in range(controllers)]
        for c in range(controllers): self.urls.append(f"http://127.0.0.1:{8090 + c}")
        for c in range(controllers):
            env = dict(os.environ, IASH_TOPO=tmp + "/topo.json", IASH_POLICY=tmp + "/policy.json", IASH_MODEL=model,
                       IASH_DOMAIN=",".join(map(str, doms[c])) if controllers > 1 else "", OMP_NUM_THREADS="1",
                       IASH_PEERS=",".join(u for j, u in enumerate(self.urls) if j != c))
            self.ctl.append(subprocess.Popen([RYU, "--ofp-tcp-listen-port", str(6653 + c), "--wsapi-port", str(8090 + c), "--wsapi-host", "127.0.0.1",
                                              HERE + "/iash_controller.py"], env=env, stdout=open(f"{tmp}/ryu{c}.log", "w"), stderr=subprocess.STDOUT))
        self.own = {i: c for c, d in enumerate(doms) for i in d}
        for _ in range(100):
            try: [self.api(c, "/status") for c in range(controllers)]; break
            except Exception: time.sleep(.2)
        net.start()
        for i in sw: subprocess.run(["ovs-vsctl", "set-controller", f"s{i}", f"tcp:127.0.0.1:{6653 + self.own[i]}"])
        for ip, h in H.items():
            x = net.get(h["name"]); it = x.defaultIntf().name
            x.cmd(f"ethtool -K {it} tx off rx off tso off gso off gro off; tc qdisc replace dev {it} root tbf rate 100mbit burst 32kb latency 50ms; sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv4.icmp_ratelimit=0")
            x.cmd(" ; ".join(f"arp -s {b} {g['mac']}" for b, g in H.items() if b == SRV or ip == SRV)[:200000]) if ip != SRV else [x.cmd(f"arp -s {b} {g['mac']}") for b, g in H.items() if b != SRV]
        self.wait_sw()
        self.procs = []
        s = net.get("srv"); self.procs += [s.popen(TOOL + ["service", "1" if collect else "0"], stdout=-1)] + ([] if collect else [s.popen(["iperf3", "-s"], stdout=-3)])
        self.procs[0].stdout.readline()
        self.pr = {c: net.get(c).popen(TOOL + ["probe", SRV], stdin=-1, stdout=-1) for c in ("c1", "c2")}
        for p in self.pr.values(): p.stdout.readline()

    def wait_sw(self, to=60):
        e = now() + to
        while now() < e:
            s = [self.api(c, "/status") for c in range(self.nc)]
            if sum(x["switches"] for x in s) == self.n: return True
            time.sleep(.2)
        raise RuntimeError("switches did not connect")

    def api(self, c, path, body=None, to=20):
        d = None if body is None else json.dumps(body).encode()
        return json.loads(urllib.request.urlopen(urllib.request.Request(self.urls[c] + path, d), timeout=to).read())

    def probes(self):
        for p in self.pr.values(): p.stdin.write(b"go\n"); p.stdin.flush()
        r = [json.loads(p.stdout.readline()) for p in self.pr.values()]
        for k, p in enumerate(self.pr.values()):                # a probe fails only if its immediate retry fails too
            if not r[k]["ok"]: p.stdin.write(b"go\n"); p.stdin.flush(); r[k] = dict(json.loads(p.stdout.readline()), retried=True)
        return r

    def verify(self, i, c=0):
        q = f"/verify?id={i['id']}&src={i['src']}&dst={i['dst']}&act={i['action']}&proto={i.get('proto')}&port={i.get('port')}"; R = []
        def go(k): R.append(self.api(k, q))
        th = [threading.Thread(target=go, args=(k,)) for k in range(self.nc)]; [t.start() for t in th]; [t.join() for t in th]
        o = dict(R[0])
        for r in R[1:]:
            for k in ("entries", "fwd_packets", "foreign", "deny_missing", "up", "expected"): o[k] += r[k]
            o["present"] = o["present"] + r["present"]; o["collect_ms"] = max(o["collect_ms"], r["collect_ms"]); o["t"] = max(o["t"], r["t"])
        return o

    # ------------------------------------------------------ assurance engine
    def assure(self, i, c, delta=0.5, scope="network"):
        """Evaluate C_t for one incident; returns the verdict and the state vector."""
        t0 = now(); act = i["history"][-1]["action"].split(":")[-1]
        v0 = self.verify(i); tp = now(); pr = self.probes()
        time.sleep(max(0, delta - (now() - tp)))
        v1 = self.verify(i); leak = max(0, v1["fwd_packets"] - v0["fwd_packets"]) / max(.05, v1["t"] - v0["t"])
        if act == "rollback": leak = 0.0
        if leak > (MP.RATE_LIMIT_PPS * A.LIMIT_SLACK if act == "rate_limit" else 0):
            # Open vSwitch refreshes OpenFlow counters about twice per second, so a first
            # non-zero reading can be old traffic: confirm it with a second window
            time.sleep(.6); v0 = self.verify(i); time.sleep(delta); v1 = self.verify(i)
            leak = max(0, v1["fwd_packets"] - v0["fwd_packets"]) / max(.05, v1["t"] - v0["t"])
        tgt = [self.H[i["src"]]["dpid"]] if (act in ("rate_limit", "isolate_host") or scope == "edge") and i["src"] in self.H else list(range(1, self.n + 1))
        miss = [s for s in tgt if s not in v1["present"]] if act not in ("restore_policy", "rollback") else []
        sv = A.StateVars(leak, max(i["pre_pps"], 1e-9) if i["pre_pps"] else 0.0, MP.RATE_LIMIT_PPS if act == "rate_limit" else 0.0,
                         len(miss) + (v1["deny_missing"] if act == "restore_policy" else 0), len(tgt), v1["foreign"],
                         sum(p["ok"] for p in pr), len(pr), v1["up"], v1["expected"])
        C, rr, failed = A.a_check(sv)
        fc = [self.role[c] for c, p in zip(self.pr, pr) if not p["ok"]]
        return dict(id=i["id"], C=C, rr=rr, failed=sorted(failed), missing=miss, failed_clients=fc), dict(sv=sv.__dict__, collect_ms=v1["collect_ms"],
                    check_ms=v1["check_ms"], entries=v1["entries"], assurance_ms=(now() - t0) * 1e3, probe_ms=[p["ms"] for p in pr])

    # --------------------------------------------------------------- one run
    def run(self, attack="udp_flood", mode="full", rep=1, rate=None, scope="network", fault=None, storm=0, tmin=None, tmax=20,
            iperf=True, heavy="0", batching=True):
        net = self.net; R = dict(attack=attack, mode=mode, rep=rep, switches=self.n, hosts=self.nh, controllers=self.nc, scope=scope, fault=fault or "", storm=storm)
        for c in range(self.nc): self.api(c, "/reset", dict(mode=mode if mode != "normal" else "full", scope=scope, batching=batching))
        time.sleep(.5); e = now() + 10
        while now() < e and max(self.api(c, "/status")["pin_rate"] for c in range(self.nc)) > 5: time.sleep(.2)
        for c in range(self.nc): self.api(c, "/reset", dict(mode=mode if mode != "normal" else "full", scope=scope, batching=batching))
        time.sleep(.4); P = []; att, srv = net.get("att"), net.get("srv"); asw = self.H[self.role["att"]]["dpid"]
        mf = f"{self.tmp}/meter.json"
        if os.path.exists(mf): os.unlink(mf)
        m = srv.popen(TOOL + ["meter", mf, self.role["att"] + "/32"], stdout=-1); m.stdout.readline()
        seed = rep * 1000 + hash(attack) % 100 if False else rep * 1000 + len(attack)
        for nm, kind in (("c1", "clients"), ("bg", "background"), ("g1", "guest")): P.append(net.get(nm).popen(TOOL + ["benign", SRV, kind, str(seed), heavy]))
        st = [psutil.Process(p.pid) for p in self.ctl]; ovs = [p for p in psutil.process_iter(["name"]) if p.info["name"] == "ovs-vswitchd"]
        if storm: P.append(net.get("x7" if self.nh > 7 else "bg").popen(TOOL + ["storm", self.role.get("x8", self.role["g1"]), str(storm), "60"]))
        time.sleep(1.5)
        [p.cpu_percent() for p in st + ovs]; s0 = [self.api(c, "/status") for c in range(self.nc)]; tcpu = now()
        ipf = net.get("c2").popen(["iperf3", "-c", SRV, "-t", "4", "-J"], stdout=-1) if iperf else None
        ping = net.get("c1").popen(["ping", "-i", "0.1", "-c", "45", "-W", "1", SRV], stdout=-1)
        # ---- attack and faults
        rogue = f"priority=60000,tcp,nw_src={self.role['att']},nw_dst={SRV}"
        def ofctl(s, *a): subprocess.run(["ovs-ofctl", "-O", "OpenFlow13", a[0], f"s{s}", *a[1:]], capture_output=True)
        def path():
            par = lambda i: (i - 2) // 3 + 1; a, b = [asw], [self.srv_sw]
            while a[-1] != 1: a.append(par(a[-1]))
            while b[-1] != 1: b.append(par(b[-1]))
            while len(a) > 1 and len(b) > 1 and a[-2] == b[-2]: a.pop(); b.pop()
            return a + b[:-1][::-1]
        topo = json.load(open(self.tmp + "/topo.json"))
        def rogue_rules(spec):
            p = path()
            for x, s in enumerate(p):
                out = self.H[SRV]["port"] if x == len(p) - 1 else topo["adj"][str(s)][str(p[x + 1])]
                ofctl(s, "add-flow", f"{spec},actions=output:{out}")
        stop = threading.Event()
        if attack == "intent_policy_violation" and mode != "normal": rogue_rules(rogue)
        if fault == "rogue_override": rogue_rules(f"priority=60000,udp,nw_src={self.role['att']},nw_dst={SRV}")
        inner = {(j - 2) // 3 + 1 for j in range(2, self.n + 1)}; used = {asw, self.srv_sw, self.H[self.role["c1"]]["dpid"], self.H[self.role["c2"]]["dpid"]}
        victim_sw = next((s for s in range(1, self.n + 1) if s not in used | inner), 1)      # a leaf that carries none of the tested traffic
        if fault == "cookie_spoofed_rule": rogue_rules(f"cookie=0x1a500001,priority=60000,udp,nw_src={self.role['att']},nw_dst={SRV}")
        if fault and fault.startswith("switch_outage"): subprocess.run(["ovs-vsctl", "del-controller", f"s{victim_sw}"]); time.sleep(.2)
        t0 = now(); R["t0"] = t0
        if mode != "normal" and fault != "false_positive_block":
            P.append(att.popen(TOOL + ["attack", SRV, attack, str(rate or NORM[attack]), "60", str(seed)], stdout=-3, stderr=-3))
        if fault == "false_positive_block": self.api(self.own[self.H[self.role["c1"]]["dpid"]], "/inject_fp", dict(src=self.role["c1"], dst=SRV))
        def fault_thread():
            if fault == "switch_outage_transient": time.sleep(3.0); subprocess.run(["ovs-vsctl", "set-controller", f"s{victim_sw}", f"tcp:127.0.0.1:{6653 + self.own[victim_sw]}"])
            if fault in ("silent_rule_loss", "persistent_rule_loss"):
                while not stop.is_set():
                    if any(i["history"] for c in range(self.nc) for i in self.api(c, "/incidents")): break
                    time.sleep(.02)
                # entries vanish AFTER the barrier was acknowledged
                while not stop.is_set():
                    for s in range(1, self.n + 1): ofctl(s, "del-flows", "--strict", f"priority=520,ip,nw_src={self.role['att']}")
                    if fault == "silent_rule_loss": break
                    time.sleep(.1)
        ft = threading.Thread(target=fault_thread); ft.start() if fault else None
        tmin = tmin or (9 if attack == "repetition" else 5); DONE = ("RECOVERED", "ESCALATED", "CLOSED_UNVERIFIED", "PARTIAL", "DETECTED"); chk = []
        while now() - t0 < tmax:
            incs = [(c, i) for c in range(self.nc) for i in self.api(c, "/incidents")]
            pend = [x for x in incs if x[1]["status"] == "VERIFYING"]
            for c, i in pend:
                v, d = self.assure(i, c, scope=scope); r = self.api(c, "/verdict", v); chk.append(dict(v, **d, next=r, t=now() - t0))
                if "rules" in v["failed"] and r["status"] == "RETRY": time.sleep(.8)
            if not pend and now() - t0 >= tmin and (incs or mode in ("none", "normal")) and all(i["status"] in DONE for _, i in incs): break
            if not pend: time.sleep(.03)
        # ---- independent ground truth while the attack is still running
        gt0 = now(); time.sleep(1.0); gp = self.probes(); gt1 = now()
        incs = [dict(i, ctl=c) for c in range(self.nc) for i in self.api(c, "/incidents")]
        stop.set(); ft.join() if fault else None
        wall = now() - tcpu; R["ctl_cpu"] = sum(p.cpu_percent() for p in st); R["ctl_mem_mb"] = sum(p.memory_info().rss for p in st) / 2**20
        R["ovs_cpu"] = sum(p.cpu_percent() for p in ovs); s1 = [self.api(c, "/status") for c in range(self.nc)]
        R["pin_rate"] = sum(b["pin_total"] - a["pin_total"] for a, b in zip(s0, s1)) / wall
        own = [i for i in incs if i["src"] in (self.role["att"], "*")] if fault != "false_positive_block" else incs
        last = own[-1] if own else None
        v = self.verify(last or dict(id=0, src=self.role["att"], dst=SRV, action="none"))
        for p in P:
            try: os.killpg(p.pid, signal.SIGKILL)
            except Exception: p.kill()
        att.cmd("pkill -9 hping3"); m.send_signal(signal.SIGTERM); m.wait(5)
        M = [x for x in json.load(open(mf)) if x[1] == self.role["att"]]
        rate_in = lambda a, b: sum(n for t, _, n in M if a <= t < b) / max(.1, b - a)
        R["post_pps"] = rate_in(gt0 + .05, gt1); R["offered_pps"] = rate or NORM.get(attack, 0)
        tm = min((i["t_mitigated"] for i in own if i.get("t_mitigated")), default=None)
        R["pre_pps"] = rate_in(t0, (tm or t0 + 4)); R["delivered_total"] = sum(n for t, _, n in M if t >= t0)
        lim = MP.RATE_LIMIT_PPS * A.LIMIT_SLACK if last and last["action"] == "rate_limit" else 0
        contained = R["post_pps"] <= lim; svc = sum(p["ok"] for p in gp)
        enforced = [s for s in range(1, self.n + 1)]
        if last is None or not last.get("history"): Pr = 0.0 if mode == "normal" else 1.0
        else: Pr = self.gt_rules(last["action"] if last["action"] != "escalate_admin" else "block_source", last["src"] if last["src"] != "*" else self.role["att"], scope)
        Fr = 0.0 if mode == "normal" or fault == "false_positive_block" else min(1.0, max(0, R["post_pps"] - lim) / max(R["pre_pps"], 1e-9)) if R["pre_pps"] > 0 else float(R["post_pps"] > 0)
        R.update(Fr=Fr, Pr=Pr, Sr=1 - svc / 2, RR=A.ALPHA * Fr + A.BETA * Pr + A.GAMMA * (1 - svc / 2), gt_contained=contained, gt_service=svc == 2,
                 gt_recovered=bool(contained and svc == 2 and Pr == 0), foreign=v["foreign"], switches_up=v["up"], flow_entries=v["entries"])
        st_ = [i["status"] for i in own]; R["n_incidents"] = len(own); R["n_mitigations"] = sum(len(i["history"]) for i in own)
        R["detected"] = bool(own); R["false_incidents"] = len(incs) - len(own)
        R["declared"] = "none" if not own or mode == "detect_only" else "recovered" if all(s in ("RECOVERED", "CLOSED_UNVERIFIED") for s in st_) else "escalated" if "ESCALATED" in st_ else "open"
        if own:
            f = own[0]; R["detect_ms"] = (f["t_detect"] - t0) * 1e3; R["type"] = f["type"]; R["severity"] = f["severity"]
            if f.get("history"): R["first_action"] = f["history"][0]["action"]; R["final_action"] = own[-1]["action"]; R["install_ms"] = (f["history"][0]["t_confirm"] - f["history"][0]["t_send"]) * 1e3; R["mitigate_ms"] = (f["t_mitigated"] - f["t_detect"]) * 1e3 if len(f["history"]) == 1 else (f["history"][0]["t_confirm"] - f["t_detect"]) * 1e3
            R["rounds"] = max(i["round"] for i in own)
            if all(i.get("t_recovered") for i in own): R["recovery_ms"] = (max(i["t_recovered"] for i in own) - t0) * 1e3; R["verify_ms"] = (f["t_recovered"] - f["t_mitigated"]) * 1e3
            R["actions"] = " > ".join(f"{i['type']}:" + "/".join(h["action"] for h in i["history"]) for i in own)[:600]
        if chk: R["collect_ms"] = chk[0]["collect_ms"]; R["check_ms"] = chk[0]["check_ms"]; R["failed_checks"] = ";".join(",".join(c["failed"]) for c in chk if not c["C"])
        R["assur_checks"] = len(chk); R["assur_passed"] = sum(c["C"] for c in chk)
        if ipf:
            try: R["throughput_mbps"] = json.loads(ipf.communicate(timeout=6)[0])["end"]["sum_received"]["bits_per_second"] / 1e6
            except Exception: ipf.kill(); R["throughput_mbps"] = None
        o = ping.communicate(timeout=12)[0].decode(); g = re.search(r"([\d.]+)% packet loss", o); R["loss_pct"] = float(g.group(1)) if g else None
        g = re.search(r"= [\d.]+/([\d.]+)/", o); R["rtt_ms"] = float(g.group(1)) if g else None
        B = sum((self.api(c, "/batches") for c in range(self.nc)), []); R["max_batch"] = max((b["jobs"] for b in B), default=0); R["max_queue_ms"] = max((b["queue_ms"] for b in B), default=0)
        if fault and fault.startswith("switch_outage"):
            subprocess.run(["ovs-vsctl", "set-controller", f"s{victim_sw}", f"tcp:127.0.0.1:{6653 + self.own[victim_sw]}"]); self.wait_sw()
        R["_inc"], R["_chk"] = incs, chk
        return R

    def gt_rules(self, act, src, scope):
        """Share of targeted switches whose table, read with ovs-ofctl, lacks the intended state."""
        cmd = "; ".join(f"echo '#{s}'; ovs-ofctl -O OpenFlow13 dump-flows s{s} 'cookie=0/0'" for s in range(1, self.n + 1))
        txt = subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout; tab = {}
        for l in txt.split("\n"):
            if l.startswith("#"): cur = tab.setdefault(int(l[1:]), [])
            elif "cookie=" in l: cur.append(l)
        mit = lambda l: re.search(r"cookie=0x1a50f", l) is not None; ours = lambda l: mit(l) or re.search(r"cookie=0x1a50000[123],", l) is not None
        hi = lambda l: int(re.search(r"priority=(\d+)", l).group(1)) > 600 if "priority=" in l else False
        foreign = sum(any(not ours(l) or hi(l) for l in r) for r in tab.values()); asw = self.H[src]["dpid"] if src in self.H else None
        if act in ("restore_policy",): return min(1.0, sum(sum("cookie=0x1a500003" in l for l in r) < 3 or any(not ours(l) or hi(l) for l in r) for r in tab.values()) / self.n)
        if act == "rollback": return sum(any(mit(l) and f"nw_src={src}" in l for l in r) for r in tab.values()) / self.n
        tg = [asw] if act in ("rate_limit", "isolate_host") or scope == "edge" else list(tab)
        ok = lambda s: any(mit(l) and (f"nw_src={src}" in l or (act == "isolate_host" and "in_port" in l)) for l in tab[s]) and not any(hi(l) for l in tab[s])
        return sum(not ok(s) for s in tg) / len(tg)

    def close(self):
        for p in self.procs + list(self.pr.values()) + self.ctl: p.kill()
        self.net.stop(); subprocess.run("bash " + HERE + "/cleanup.sh", shell=True, capture_output=True)
