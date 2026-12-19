#!/usr/bin/env python3
"""Intent translation T(.): schema check, parsing, compilation, conflict analysis.

Pipeline:  YAML text -> schema validation -> normalised AST -> rule expansion
           -> priority assignment -> conflict analysis -> deployable policy set P.

A document that fails the schema, is ambiguous, or contains an unresolvable
conflict is REJECTED (no partial deployment).
"""
from __future__ import annotations
import hashlib, hmac, ipaddress, json, sys, time
from collections import defaultdict
from dataclasses import dataclass, asdict, field
from typing import Any, Dict, List, Optional, Tuple
import yaml

PROTOCOLS = {"any", "icmp", "tcp", "udp"}
ACTIONS = {"allow", "deny", "limit", "isolate"}
CLASS_BASE = {"isolate": 400, "deny": 300, "limit": 200, "allow": 100}
RESTRICTIVENESS = {"isolate": 3, "deny": 2, "limit": 1, "allow": 0}
SECTIONS = {"allowed_traffic": "allow", "restricted_traffic": "deny",
            "limited_traffic": "limit", "isolated_traffic": "isolate"}


class IntentError(ValueError):
    """Raised when an intent document cannot be translated unambiguously."""


@dataclass(frozen=True)
class Policy:
    pid: str
    intent: str
    src: str            # CIDR
    dst: str            # CIDR
    proto: str
    port: Optional[int]  # None = any
    act: str
    priority: int
    depends_on: Tuple[str, ...] = ()

    @property
    def s(self): return _net(self.src)
    @property
    def d(self): return _net(self.dst)


_NETS: Dict[str, Any] = {}
def _net(c):
    n = _NETS.get(c)
    if n is None:
        n = _NETS[c] = ipaddress.ip_network(c, strict=False)
    return n


def validate_schema(doc: Any) -> None:
    if not isinstance(doc, dict):
        raise IntentError("root must be a mapping")
    for k in ("intent_id", "zones"):
        if not doc.get(k):
            raise IntentError(f"missing mandatory field '{k}'")
    for z, v in doc["zones"].items():
        if not isinstance(v, dict) or "subnet" not in v:
            raise IntentError(f"zone '{z}' has no subnet")
        try:
            ipaddress.ip_network(str(v["subnet"]), strict=False)
        except ValueError as e:
            raise IntentError(f"zone '{z}': {e}")
    names = set()
    for sec in SECTIONS:
        for r in doc.get(sec) or []:
            for k in ("name", "source_zone", "destination_zone", "protocol"):
                if k not in r:
                    raise IntentError(f"{sec}: rule lacks '{k}' (ambiguous intent)")
            if r["name"] in names:
                raise IntentError(f"duplicate rule name '{r['name']}'")
            names.add(r["name"])
            for k in ("source_zone", "destination_zone"):
                if r[k] not in doc["zones"]:
                    raise IntentError(f"rule '{r['name']}': undefined zone '{r[k]}' (ambiguous intent)")
            p = str(r["protocol"]).lower()
            if p not in PROTOCOLS:
                raise IntentError(f"rule '{r['name']}': unknown protocol '{p}'")
            ports = r.get("ports") or []
            if ports and p in ("icmp", "any"):
                raise IntentError(f"rule '{r['name']}': ports need tcp or udp (ambiguous intent)")
            for q in ports:
                if not (isinstance(q, int) and 0 < q < 65536):
                    raise IntentError(f"rule '{r['name']}': invalid port {q!r}")
    for sec in SECTIONS:
        for r in doc.get(sec) or []:
            for dep in r.get("depends_on") or []:
                if dep not in names:
                    raise IntentError(f"rule '{r['name']}': unknown dependency '{dep}'")


def _topological(rules: Dict[str, List[str]]) -> List[str]:
    state, out = {}, []
    def visit(n, chain):
        if state.get(n) == 2: return
        if state.get(n) == 1:
            raise IntentError("cyclic dependency: " + " -> ".join(chain + [n]))
        state[n] = 1
        for m in rules[n]: visit(m, chain + [n])
        state[n] = 2; out.append(n)
    for n in rules: visit(n, [])
    return out


def compile_policies(doc: Dict[str, Any]) -> List[Policy]:
    """priority = class base + specificity; specificity in [0, 99]."""
    ast = {}
    for sec, act in SECTIONS.items():
        for r in doc.get(sec) or []:
            ast[r["name"]] = (act, r)
    order = _topological({n: list(r.get("depends_on") or []) for n, (_, r) in ast.items()})
    out: List[Policy] = []
    for name in order:
        act, r = ast[name]
        src = str(_net(str(doc["zones"][r["source_zone"]]["subnet"])))
        dst = str(_net(str(doc["zones"][r["destination_zone"]]["subnet"])))
        proto = str(r["protocol"]).lower()
        for q in (r.get("ports") or [None]):
            spec = _net(src).prefixlen + _net(dst).prefixlen + (0 if proto == "any" else 15) + (20 if q else 0)
            out.append(Policy(f"P{len(out)+1:05d}", name, src, dst, proto, q, act,
                              CLASS_BASE[act] + spec, tuple(r.get("depends_on") or ())))
    return out


def _overlap(a: Policy, b: Policy) -> bool:
    return (a.s.overlaps(b.s) and a.d.overlaps(b.d)
            and (a.proto == b.proto or "any" in (a.proto, b.proto))
            and (a.port == b.port or a.port is None or b.port is None))


def _covers(a: Policy, b: Policy) -> bool:
    return (b.s.subnet_of(a.s) and b.d.subnet_of(a.d)
            and (a.proto == "any" or a.proto == b.proto)
            and (a.port is None or a.port == b.port))


def analyse_conflicts(pol: List[Policy]) -> List[Dict[str, str]]:
    """Classify overlapping pairs. Candidate pairs are bucketed by destination
    network so disjoint destinations are never compared."""
    buckets = defaultdict(list)
    for p in pol: buckets[p.dst].append(p)
    keys = list(buckets)
    out = []
    def check(a, b):
        if not _overlap(a, b): return
        hi, lo = (a, b) if a.priority >= b.priority else (b, a)
        if a.act == b.act:
            if _covers(hi, lo) or _covers(lo, hi):
                out.append(dict(type="redundancy", high=hi.pid, low=lo.pid, resolution="keep_both"))
            return
        if _covers(a, b) and _covers(b, a):
            out.append(dict(type="contradiction", high=hi.pid, low=lo.pid, resolution="reject"))
        elif _covers(hi, lo):
            out.append(dict(type="shadowing", high=hi.pid, low=lo.pid, resolution="reject"))
        elif _covers(lo, hi):
            out.append(dict(type="exception", high=hi.pid, low=lo.pid, resolution="specific_restrictive_wins"))
        else:
            out.append(dict(type="correlation", high=hi.pid, low=lo.pid, resolution="restrictive_wins"))
    for i, k in enumerate(keys):
        b = buckets[k]
        for x in range(len(b)):
            for y in range(x + 1, len(b)): check(b[x], b[y])
        for k2 in keys[i + 1:]:
            if _net(k).overlaps(_net(k2)):
                for p in b:
                    for q in buckets[k2]: check(p, q)
    return out


def check_invariants(pol: List[Policy], doc: Dict[str, Any]) -> List[str]:
    """Operator invariants that no intent update may violate (intent-poisoning guard)."""
    bad = []
    for inv in doc.get("_invariants") or []:
        s, d = _net(inv["src"]), _net(inv["dst"])
        for p in pol:
            if p.act == "allow" and p.s.overlaps(s) and p.d.overlaps(d):
                bad.append(f"{p.pid} ({p.intent}) allows traffic forbidden by invariant '{inv['name']}'")
    return bad


def sign(text: str, key: bytes) -> str:
    return hmac.new(key, text.encode(), hashlib.sha256).hexdigest()


def translate(text: str, *, invariants=None, signature=None, key=None, strict=True) -> Dict[str, Any]:
    t0 = time.perf_counter()
    if key is not None and not hmac.compare_digest(sign(text, key), signature or ""):
        raise IntentError("signature verification failed")
    doc = yaml.safe_load(text)
    validate_schema(doc)
    t1 = time.perf_counter()
    pol = compile_policies(doc)
    t2 = time.perf_counter()
    conf = analyse_conflicts(pol)
    t3 = time.perf_counter()
    if strict:
        rej = [c for c in conf if c["resolution"] == "reject"]
        if rej:
            ix = {p.pid: p.intent for p in pol}
            raise IntentError("unresolvable conflict: " + "; ".join(
                f"{c['type']} between '{ix[c['high']]}' and '{ix[c['low']]}'" for c in rej[:5]))
    if invariants:
        bad = check_invariants(pol, {"_invariants": invariants})
        if bad: raise IntentError("invariant violation: " + "; ".join(bad[:5]))
    return dict(intent_id=doc["intent_id"], policies=[asdict(p) for p in pol], conflicts=conf,
                thresholds=doc.get("thresholds", {}), protected=doc.get("protected", []),
                timing_ms=dict(parse=(t1-t0)*1e3, compile=(t2-t1)*1e3, conflicts=(t3-t2)*1e3))


class PolicyMatcher:
    """Expected action for a flow: highest priority match; UNSPECIFIED when none."""
    def __init__(self, policies):
        self.p = sorted((Policy(**{**q, "depends_on": tuple(q.get("depends_on", ()))}) for q in policies),
                        key=lambda r: -r.priority)
        self.cache = {}
    def expected(self, src, dst, proto, port):
        k = (src, dst, proto, port)
        if k in self.cache: return self.cache[k]
        s, d = ipaddress.ip_address(src), ipaddress.ip_address(dst)
        r = "unspecified"
        for p in self.p:
            if s in p.s and d in p.d and p.proto in ("any", proto) and p.port in (None, port):
                r = p.act; break
        self.cache[k] = r
        return r


if __name__ == "__main__":
    print(json.dumps(translate(open(sys.argv[1]).read()), indent=1))
