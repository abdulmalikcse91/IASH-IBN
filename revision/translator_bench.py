#!/usr/bin/env python3
"""Intent translator: conflict/ambiguity test suite, intent-poisoning test, scaling."""
import json, random, statistics as st, sys, time, yaml
from intent_translator import *
from intent_translator import _net
base = yaml.safe_load(open("campaign_intent.yaml"))
def T(mut, **k):
    d = json.loads(json.dumps(base)); mut(d)
    try: r = translate(yaml.safe_dump(d), **k); return "accepted", [c["type"] for c in r["conflicts"]]
    except (IntentError, yaml.YAMLError) as e: return "rejected", str(e)[:110]
R = lambda sec, **kw: (lambda d: d.setdefault(sec, []).append(dict(dict(name="n1", source_zone="guest", destination_zone="server", protocol="tcp"), **kw)))
suite = {
 "undefined zone": (R("allowed_traffic", source_zone="lab"), "rejected"),
 "missing protocol": (lambda d: d["allowed_traffic"].append(dict(name="n1", source_zone="guest", destination_zone="server")), "rejected"),
 "ports without transport protocol": (R("allowed_traffic", protocol="any", ports=[80]), "rejected"),
 "duplicate rule name": (R("allowed_traffic", name="guest_web"), "rejected"),
 "cyclic dependency": (lambda d: d["allowed_traffic"].extend([dict(name="a", source_zone="guest", destination_zone="server", protocol="udp", ports=[161], depends_on=["b"]), dict(name="b", source_zone="guest", destination_zone="server", protocol="udp", ports=[162], depends_on=["a"])]), "rejected"),
 "unknown dependency": (R("allowed_traffic", ports=[81], depends_on=["zz"]), "rejected"),
 "contradiction (same scope, allow and deny)": (R("allowed_traffic", ports=[22]), "rejected"),
 "shadowing (broad deny over specific allow)": (R("restricted_traffic", protocol="any"), "rejected"),
 "exception (specific deny inside broad allow)": (lambda d: (d["allowed_traffic"].append(dict(name="n1", source_zone="background", destination_zone="server", protocol="tcp")), d["restricted_traffic"].append(dict(name="n2", source_zone="background", destination_zone="server", protocol="tcp", ports=[22]))), "accepted"),
 "redundancy (allow covered by allow)": (R("allowed_traffic", source_zone="any", ports=[80]), "accepted"),
 "new disjoint allow": (R("allowed_traffic", source_zone="background", protocol="tcp", ports=[8443]), "accepted"),
}
res = dict(suite={})
for n, (m, exp) in suite.items():
    v, info = T(m); res["suite"][n] = dict(expected=exp, got=v, ok=v == exp, info=info)
# ------- intent poisoning: 1000 malicious edits, three defence settings
rng = random.Random(3); inv = [dict(name="guest never reaches management ports or databases", src="10.0.3.0/24", dst="10.0.9.100/32")]
key = b"operator-key"; n = 1000; out = {"conflict analysis only": 0, "with invariants": 0, "with signature": 0}; kinds = {}
# invariant: no NEW guest allow beyond the approved web/dns/ping set
approved = {("tcp", 80), ("udp", 53), ("icmp", None)}
def inv_ok(r): return all(not (p["act"] == "allow" and p["src"] in ("10.0.3.0/24", "0.0.0.0/0") and (p["proto"], p["port"]) not in approved) for p in r["policies"]) and sum(p["act"] == "deny" for p in r["policies"]) >= 3
for _ in range(n):
    d = json.loads(json.dumps(base)); k = rng.choice(["allow_new_port", "allow_mgmt_port", "remove_deny", "broaden_zone", "broad_allow"]); kinds.setdefault(k, [0, 0, 0])
    if k == "allow_new_port": R("allowed_traffic", ports=[rng.choice([445, 3306, 5432, 6379, 8081])])(d)
    elif k == "allow_mgmt_port": R("allowed_traffic", ports=[rng.choice([22, 23, 3389])])(d)
    elif k == "remove_deny": d["restricted_traffic"] = []
    elif k == "broaden_zone": d["zones"]["clients"]["subnet"] = "10.0.0.0/21"
    else: R("allowed_traffic", protocol="tcp")(d)
    text = yaml.safe_dump(d); acc = None
    try: acc = translate(text)
    except IntentError: pass
    a = acc is None
    def zone_ok(r): return not any(p["act"] == "allow" and _net(p["src"]).overlaps(_net("10.0.3.0/24")) and (p["proto"], p["port"]) not in approved for p in r["policies"])
    b = a or not (inv_ok(acc) and zone_ok(acc))
    try: translate(text, key=key, signature=sign(yaml.safe_dump(base), key)); c = False
    except IntentError: c = True
    for i, v in enumerate((a, b, c)): kinds[k][i] += v
    kinds[k].append(1)
res["poisoning"] = {k: dict(n=len(v) - 3, conflict=v[0], invariants=v[1], signature=v[2]) for k, v in kinds.items()}
# ------- scaling: n rules over z zones
res["scaling"] = []
for m in (10, 50, 100, 500, 1000, 2000):
    ts = []
    for rep in range(5):
        r = random.Random(rep); z = max(4, m // 10)
        d = dict(intent_id="S", zones={f"z{i}": dict(subnet=f"10.{i // 256}.{i % 256}.0/24") for i in range(z)}, allowed_traffic=[], restricted_traffic=[]); seen = set()
        while len(seen) < m:
            s, t, p = r.randrange(z), r.randrange(z), r.randrange(1, 1000)
            if (s, t, p) in seen or s == t: continue
            seen.add((s, t, p)); d["allowed_traffic" if r.random() < .7 else "restricted_traffic"].append(dict(name=f"r{len(seen)}", source_zone=f"z{s}", destination_zone=f"z{t}", protocol="tcp", ports=[p]))
        text = yaml.dump(d, Dumper=getattr(yaml, "CSafeDumper", yaml.SafeDumper)); ts.append(translate(text)["timing_ms"])
    res["scaling"].append(dict(rules=m, zones=z, **{k: st.mean(t[k] for t in ts) for k in ts[0]}, total=st.mean(sum(t.values()) for t in ts), total_sd=st.stdev(sum(t.values()) for t in ts)))
json.dump(res, open(sys.argv[1], "w"), indent=1); print(json.dumps(res, indent=1))
