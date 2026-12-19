#!/usr/bin/env python3
"""Collect a labelled flow dataset from the live testbed (monitor-only mode).

Each run uses a different attacker host (any zone), a log-uniform attack rate that
reaches down into the benign range, and bursty legitimate traffic from eight hosts."""
import json, math, os, random, signal, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from testbed import *
out, runs = sys.argv[1], int(sys.argv[2]); T = Testbed(8, collect=True); start = int(sys.argv[3]) if len(sys.argv) > 3 else 0; r = random.Random(7 + start); F = open(out, "a")
A_ = ["icmp_flood", "syn_flood", "udp_flood", "port_scan", "unauthorized_access", "intent_policy_violation", "repetition", "benign_only"]
allowed = {80, 443, 8080, 5201, 53, 5001}; srvh = T.net.get("srv"); names = [h["name"] for h in T.H.values() if h["name"] != "srv"]
for k in range(start, start + runs):
    typ = A_[k % 8]; T.api(0, "/reset", dict(mode="collect")); time.sleep(.6); T.api(0, "/reset", dict(mode="collect")); time.sleep(.3)
    r.shuffle(names); att = names[0]; P = []
    for nm in names[1:9]: P.append(T.net.get(nm).popen(TOOL + ["benign", SRV, T.H[T.role[nm]]["zone"], str(r.randrange(10**6)), "1"]))
    time.sleep(2.5); t0 = now()
    rate = math.exp(r.uniform(math.log(15), math.log(800))) if "flood" in typ else math.exp(r.uniform(math.log(5), math.log(120))) if typ == "port_scan" else r.uniform(1, 12)
    port = {"syn_flood": r.choice([80, 443, 8080]), "udp_flood": r.choice([53, 5001])}.get(typ) or r.choice([p for p in (22, 23, 25, 445, 3306, 3389, 5432, 5900, 6379, 8081, 9200) if p not in allowed])
    if typ != "benign_only": P.append(T.net.get(att).popen(TOOL + ["attack", SRV, typ, f"{rate:.1f}", "30", str(k), str(port)], stdout=-3, stderr=-3))
    time.sleep(9); R = T.api(0, "/records")
    for p in P:
        try: os.killpg(p.pid, signal.SIGKILL)
        except Exception: p.kill()
    T.net.get(att).cmd("pkill -9 hping3")
    for x in R:
        x["label"] = typ if x["src_ip"] == T.role[att] and x["t"] >= t0 else "normal"; x["run"] = k; x["rate"] = rate if x["label"] != "normal" else 0
        F.write(json.dumps(x) + "\n")
    F.flush(); print(k, typ, round(rate), len(R), flush=True)
T.close()
