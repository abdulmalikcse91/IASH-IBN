#!/usr/bin/env python3
"""Deterministic offline test of the classifier-confirmation logic (IASH_ML_CONFIRM) of revision/iash_controller.py.

usage: .venv/bin/python test_ml_confirm.py <policy.json> <topo.json>
No network, no switch, no root.  The real controller class is used; only the OpenFlow transport, the clock and the
classifier are replaced: flow-statistics replies are built by hand and fed to the real _stats() handler (so the real
rate computation, the skip of polls without new packets, the protected-destination filter, the rule detectors, the
consecutive counter and the real _incident()/_enqueue() run unchanged).  The classifier stub returns a scripted
probability for each poll.  Each case prints PASS/FAIL; exit status 0 only if every case passes."""
import json, sys, types
from collections import defaultdict, deque
import numpy as np, pandas as pd

sys.path.insert(0, __file__.rsplit("/results/", 1)[0] + "/revision")
import iash_controller as C
from intent_translator import PolicyMatcher

POL, TOPO = json.load(open(sys.argv[1])), json.load(open(sys.argv[2]))
C1, ATT, SRV = "10.0.1.11", "10.0.3.11", "10.0.9.100"
CLOCK = [1000.0]; C.now = lambda: CLOCK[0]


class Stub:
    """predict_proba returns the scripted probability for the current poll; records the feature frames it saw."""
    def __init__(self): self.p = {}; self.frames = []
    def predict_proba(self, df):
        self.frames.append(df); return np.array([[1 - self.p.get((r.src_zone, int(r.dst_port)), 0.0), self.p.get((r.src_zone, int(r.dst_port)), 0.0)] for r in df.itertuples()])


class Q(list):
    def put(self, x): self.append(x)


def ctl(K, mode="full"):
    a = C.Iash.__new__(C.Iash)
    a.policy = POL; a.match = PolicyMatcher(POL["policies"]); a.protected = set(POL["protected"]); a.th = POL["thresholds"]
    a.mode = mode; a.ml_confirm = K; a.hosts = TOPO["hosts"]; a.ml = Stub(); a.pd = pd; a.snap = {}; a.mitq = Q(); a.log_records = None
    a.reset(); return a


class DP:
    def __init__(self, i): self.id = i; self.ofproto = types.SimpleNamespace(OFPMPF_REPLY_MORE=1)


def stat(src, dst, proto, port, pk, du):
    m = dict(ipv4_src=src, ipv4_dst=dst, ip_proto={"tcp": 6, "udp": 17, "icmp": 1}[proto])
    if port is not None: m[("tcp" if proto == "tcp" else "udp") + "_dst"] = port
    return types.SimpleNamespace(cookie=C.CK_FWD, match=m, packet_count=pk, byte_count=pk * 100, duration_sec=int(du), duration_nsec=int((du % 1) * 1e9))


def poll(a, flows, dt=1.0):
    """One poll: advance the clock and deliver one flow-stats reply per ingress switch."""
    CLOCK[0] += dt; by = defaultdict(list)
    for f in flows: by[a.hosts[f[0]]["dpid"]].append(stat(*f))
    for d, body in by.items():
        a._stats(types.SimpleNamespace(msg=types.SimpleNamespace(datapath=DP(int(d)), xid=1, body=body, flags=0)))
    return [i for i in a.incidents]


def ml_incidents(a): return [(i["type"], i["src"], i["dst"], i["port"], i["action"]) for i in a.incidents if i["type"] == "ml_anomaly"]


def run_seq(K, probs, src=C1, port=80, rate=5, mode="full"):
    """probs: list per poll; None = the flow has no new packets in that poll.  Returns the poll index (1-based) of the first
    ml_anomaly incident or None, and the controller."""
    a = ctl(K, mode); zone = a.hosts[src]["zone"]; pk, du, first = 0, 0.0, None
    for n, p in enumerate(probs, 1):
        du += 1.0
        if p is not None: pk += rate; a.ml.p[(zone, port)] = p
        poll(a, [(src, SRV, "tcp", port, pk, du)])
        if first is None and ml_incidents(a): first = n
    return first, a


R = []
def case(name, got, want):
    ok = got == want; R.append(ok); print(f"{'PASS' if ok else 'FAIL'}  {name}: got {got!r}, expected {want!r}")


# allowed legitimate flow c1 -> server tcp/80 (no rule detector fires at 5 pkt/s)
a = ctl(1); case("policy: c1 -> server tcp/80 is allowed (so only the classifier can act)", a.match.expected(C1, SRV, "tcp", 80), "allow")
case("K=1: first positive poll triggers", run_seq(1, [0.9])[0], 1)
case("K=3: three positive polls in a row trigger on the third", run_seq(3, [0.9, 0.9, 0.9, 0.9])[0], 3)
case("K=3: two positives only -> no verdict", run_seq(3, [0.9, 0.9, 0.1, 0.1])[0], None)
case("K=3: a negative poll resets the counter", run_seq(3, [0.9, 0.9, 0.2, 0.9, 0.9, 0.9])[0], 6)
case("K=3: alternating positive/negative never triggers", run_seq(3, [0.9, 0.1] * 6)[0], None)
case("threshold: p = 0.5 counts as positive (K=3)", run_seq(3, [0.5, 0.5, 0.5])[0], 3)
case("threshold: p = 0.4999 is negative (K=3)", run_seq(3, [0.4999] * 6)[0], None)
case("K=3: a poll with no new packets neither counts nor resets", run_seq(3, [0.9, None, 0.9, 0.9])[0], 4)
case("K=5 (general K): triggers on the fifth positive", run_seq(5, [0.9] * 6)[0], 5)
f, a = run_seq(3, [0.9, 0.9, 0.9])
inc = a.incidents[0] if a.incidents else {}
case("verdict -> mitigation: incident raised for c1 and queued for the mitigation worker",
     (inc.get("type"), inc.get("src"), inc.get("status"), len(a.mitq), a.mitq[0]["act"] if a.mitq else None), ("ml_anomaly", C1, "MITIGATING", 1, inc.get("action")))
case("verdict carries the classifier probability", inc.get("ml_prob"), 0.9)
case("counter key is (switch, src, dst, proto, port)", sorted(a.ml_run), [(a.hosts[C1]["dpid"], C1, SRV, "tcp", 80)])
case("reset() clears the counters", (a.reset(), a.ml_run)[1], {})

# flow identity: positives on two different flows of the same source do not add up.  Both flows send packets in every
# poll; in each poll only one of them is scored positive.  (First version of this case let tcp/80 stay idle in poll 3;
# an idle poll is skipped, so tcp/80 still had three positive polls of its own and a verdict was correct.  The case was
# re-specified so that it tests flow identity only; the idle-poll behaviour is tested separately above.)
a = ctl(3); z = a.hosts[C1]["zone"]; pk = {80: 0, 443: 0}
for n, port in enumerate([80, 80, 443, 80, 443, 443], 1):
    for q in pk: a.ml.p[(z, q)] = 0.9 if q == port else 0.1; pk[q] += 5
    poll(a, [(C1, SRV, "tcp", q, pk[q], n) for q in pk])
case("flow identity: positives alternating between tcp/80 and tcp/443, both active -> no verdict with K=3", ml_incidents(a), [])
a = ctl(3); pk = {80: 0, 443: 0}
for n in range(1, 4):
    for q in pk: a.ml.p[(z, q)] = 0.9; pk[q] += 5
    poll(a, [(C1, SRV, "tcp", q, pk[q], n) for q in pk])
case("flow identity: two flows each positive three times -> one verdict per flow with K=3", sorted(x[3] for x in ml_incidents(a)), [80, 443])

# rule pre-emption: a UDP flood from the attacker is caught by the rule detector at the first poll whatever K is
for K in (1, 3):
    a = ctl(K); a.ml.p[(a.hosts[ATT]["zone"], 5001)] = 0.99
    poll(a, [(ATT, SRV, "udp", 5001, 500, 1.0)])
    case(f"rule pre-emption, K={K}: UDP flood -> rule incident at poll 1, no ml_anomaly", [i["type"] for i in a.incidents], ["udp_flood"])

# ml_only mode with K=3 on an attacker flow that no rule sees: the classifier alone acts on the third poll
f, a = run_seq(3, [0.95] * 4, src=ATT, port=80, mode="ml_only")
case("ml_only, K=3: attacker flow with no rule hit -> classifier verdict on poll 3", f, 3)

# what the confirm campaign's K=1 runs suggest: a single positive poll at flow start, then negative
case("K=1: one transient positive poll at flow start triggers", run_seq(1, [0.9, 0.1, 0.1, 0.1])[0], 1)
case("K=3: the same transient positive is ignored", run_seq(3, [0.9, 0.1, 0.1, 0.1])[0], None)

a = ctl(3); run = run_seq(3, [0.9])[1]
case("features passed to the model are the 18 deployed columns in order", list(run.ml.frames[0].columns), C.FEATURES)
print(f"\n{sum(R)}/{len(R)} cases passed"); sys.exit(0 if all(R) else 1)
