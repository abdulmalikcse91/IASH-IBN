#!/usr/bin/env python3
"""Offline checks of the controller mode "ml_only_verified" used by the supplementary stages mlonly8 / mlonly100.

usage: .venv/bin/python test_ml_only_verified.py <policy.json> <topo.json> <iash_controller.py before the change>
A. Static: every comparison on the mode in iash_controller.py and testbed.py is evaluated for each mode. The new mode
   must behave like "full" everywhere except the traffic-rule detectors, and every existing mode must give the same
   truth values in the new source as in the source before the change.
B. Behaviour, on the real controller class with hand-built flow statistics (no network, no root):
   rule detectors silent in the new mode and active in "full"; the classifier and the K rule still act; the
   policy-drift check still acts; the mitigation worker marks the incident VERIFYING (verification on), whereas the
   earlier "ml_only" gives CLOSED_UNVERIFIED.  Exit 0 only if every check passes."""
import ast, json, sys, types
from collections import defaultdict
import numpy as np, pandas as pd

HERE = __file__.rsplit("/results/", 1)[0]
sys.path.insert(0, HERE + "/revision")
import iash_controller as C
from intent_translator import PolicyMatcher

POL, TOPO, OLD = json.load(open(sys.argv[1])), json.load(open(sys.argv[2])), open(sys.argv[3]).read()
MODES = ["full", "hybrid", "detect_only", "none", "normal", "rule_only", "ml_only", "collect", "ml_only_verified"]
R = []
def case(name, ok, detail=""):
    R.append(bool(ok)); print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  [{detail}]" if detail else ""))


# ---------------------------------------------------------------- A. static truth table of every mode comparison
def mode_tests(src):
    out = []
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, (ast.Compare, ast.IfExp, ast.BoolOp)) and isinstance(node, ast.Compare):
            names = [n for n in ast.walk(node) if (isinstance(n, ast.Attribute) and n.attr == "mode") or (isinstance(n, ast.Name) and n.id == "mode")]
            others = [n for n in ast.walk(node) if isinstance(n, ast.Name) and n.id not in ("mode", "self", "a")]
            if names and not others: out.append((node.lineno, ast.unparse(node)))
    return out


def truth(expr, m):
    return eval(expr, {}, dict(mode=m, self=types.SimpleNamespace(mode=m), a=types.SimpleNamespace(mode=m)))


new_src = open(HERE + "/revision/iash_controller.py").read()
T_new, T_old = mode_tests(new_src), mode_tests(OLD)
case("same number of mode comparisons before and after the change", len(T_new) == len(T_old), f"{len(T_old)} -> {len(T_new)}")
for (ln, e_new), (_, e_old) in zip(T_new, T_old):
    same_old = all(truth(e_new, m) == truth(e_old, m) for m in MODES[:-1])
    case(f"iash_controller.py:{ln} `{e_new}`: existing modes unchanged", same_old)
    differs = truth(e_new, "ml_only_verified") != truth(e_new, "full")
    rule_line = "ml_only_verified" in e_new and "ml_only" in e_new and "not in" in e_new
    case(f"iash_controller.py:{ln}: new mode {'differs from' if differs else 'equals'} full", differs == rule_line,
         "only the traffic-rule detector switch may differ")
for ln, e in mode_tests(open(HERE + "/revision/testbed.py").read()):
    case(f"testbed.py:{ln} `{e}`: new mode equals full", truth(e, "ml_only_verified") == truth(e, "full"))

# ---------------------------------------------------------------- B. behaviour on the real class
CLOCK = [1000.0]; C.now = lambda: CLOCK[0]
C1, ATT, SRV = "10.0.1.11", "10.0.3.11", "10.0.9.100"


class Stub:
    def __init__(self, p=0.0): self.p = p
    def predict_proba(self, df): return np.array([[1 - self.p, self.p]] * len(df))


class Q(list):
    def put(self, x): self.append(x)


def ctl(mode, K=1, p=0.0):
    a = C.Iash.__new__(C.Iash)
    a.policy = POL; a.match = PolicyMatcher(POL["policies"]); a.protected = set(POL["protected"]); a.th = POL["thresholds"]
    a.mode = mode; a.ml_confirm = K; a.hosts = TOPO["hosts"]; a.ml = Stub(p); a.pd = pd; a.snap = {}; a.mitq = Q(); a.log_records = None
    a.reset(); return a


class DP:
    def __init__(self, i): self.id = i; self.ofproto = types.SimpleNamespace(OFPMPF_REPLY_MORE=1)


def st(src, dst, proto, port, pk, du, cookie=C.CK_FWD, prio=10):
    m = dict(ipv4_src=src, ipv4_dst=dst, ip_proto={"tcp": 6, "udp": 17, "icmp": 1}[proto])
    if port is not None: m[("tcp" if proto == "tcp" else "udp") + "_dst"] = port
    return types.SimpleNamespace(cookie=cookie, match=m, priority=prio, packet_count=pk, byte_count=pk * 100, duration_sec=int(du), duration_nsec=0)


def feed(a, stats, dpid):
    CLOCK[0] += 1.0
    a._stats(types.SimpleNamespace(msg=types.SimpleNamespace(datapath=DP(dpid), xid=1, body=stats, flags=0)))


def types_after(mode, scenario, p=0.0, K=1):
    a = ctl(mode, K, p); d = a.hosts[ATT]["dpid"]
    for n in range(1, 4):
        if scenario == "udp_flood": feed(a, [st(ATT, SRV, "udp", 5001, 500 * n, n)], d)
        if scenario == "icmp_flood": feed(a, [st(ATT, SRV, "icmp", None, 500 * n, n)], d)
        if scenario == "syn_flood": feed(a, [dict_syn(ATT, n)], d)
        if scenario == "port_scan": feed(a, [st(ATT, SRV, "tcp", 1000 + q, n, n) for q in range(30)], d)
        if scenario == "unauthorized_access": feed(a, [st(ATT, SRV, "tcp", 22, 5 * n, n)], d)
    return sorted({i["type"] for i in a.incidents})


def dict_syn(src, n):
    s = st(src, SRV, "tcp", 80, 500 * n, n, cookie=C.CK_SYN); return s


case("policy: attacker -> server tcp/22 is not allowed (unauthorized_access scenario valid)", ctl("full").match.expected(ATT, SRV, "tcp", 22) in ("deny", "unspecified"))
for sc in ("udp_flood", "icmp_flood", "syn_flood", "port_scan", "unauthorized_access"):
    f = types_after("full", sc); v = types_after("ml_only_verified", sc); v_ml = types_after("ml_only_verified", sc, p=0.9)
    case(f"{sc}: full raises the rule detector", sc in f, f"full {f}")
    case(f"{sc}: ml_only_verified with classifier negative raises nothing", v == [], f"{v}")
    case(f"{sc}: ml_only_verified with classifier positive raises ml_anomaly only", v_ml == ["ml_anomaly"], f"{v_ml}")
# K rule in the new mode
a = ctl("ml_only_verified", K=3, p=0.9); d = a.hosts[ATT]["dpid"]; first = None
for n in range(1, 5):
    feed(a, [st(ATT, SRV, "udp", 5001, 500 * n, n)], d)
    if first is None and a.incidents: first = n
case("ml_only_verified, K=3: classifier verdict on the third positive poll of a UDP flood", first == 3, f"poll {first}")
# drift check active in the new mode
for mode in ("full", "ml_only_verified"):
    a = ctl(mode); d = a.hosts[C1]["dpid"]
    feed(a, [st(ATT, SRV, "tcp", 80, 10, 1, cookie=0xBAD, prio=500)], d)
    case(f"{mode}: foreign rule -> policy_drift incident", [i["type"] for i in a.incidents] == ["policy_drift"], str([i["type"] for i in a.incidents]))


# mitigation worker: status after the rules are confirmed
def status_after_mitigation(mode):
    a = ctl(mode, p=0.9); d = a.hosts[ATT]["dpid"]
    feed(a, [st(ATT, SRV, "udp", 5001, 500, 1)], d)
    inc = a.incidents[0]; job = a.mitq[0]
    src = open(HERE + "/revision/iash_controller.py").read()
    line = [l.strip() for l in src.splitlines() if 'inc["status"] = "VERIFYING" if' in l][0]
    missing = []; self = a; exec(line, {}, dict(inc=inc, self=self, missing=missing))     # the exact line the worker runs
    return inc["status"]


case("ml_only_verified: after mitigation the incident goes to verification (VERIFYING)", status_after_mitigation("ml_only_verified") == "VERIFYING")
case("full: VERIFYING (reference)", status_after_mitigation("full") == "VERIFYING")
case("ml_only (earlier ablation, unchanged): CLOSED_UNVERIFIED", status_after_mitigation("ml_only") == "CLOSED_UNVERIFIED")
print(f"\n{sum(R)}/{len(R)} checks passed"); sys.exit(0 if all(R) else 1)
