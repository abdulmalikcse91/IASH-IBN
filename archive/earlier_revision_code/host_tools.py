#!/usr/bin/env python3
"""Processes that run inside the Mininet hosts."""
import json, math, os, random, signal, socket, struct, subprocess, sys, threading, time
now = time.monotonic

def meter(out, net):
    """Ground-truth receiver-side counter: packets per source, 100 ms bins."""
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x800))
    code = subprocess.run(["tcpdump", "-ddd", "-s", "64", f"src net {net}"], capture_output=True, text=True).stdout.split("\n")
    ins = [tuple(map(int, l.split())) for l in code[1:] if l]
    import ctypes
    b = ctypes.create_string_buffer(b"".join(struct.pack("HBBI", *i) for i in ins))
    s.setsockopt(socket.SOL_SOCKET, 26, struct.pack("HL", len(ins), ctypes.addressof(b)))
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    cnt = {}; s.settimeout(0.2); stop = []
    signal.signal(signal.SIGTERM, lambda *a: stop.append(1))
    print("ready", flush=True)
    while not stop:
        try: d, ad = s.recvfrom(128)
        except (socket.timeout, InterruptedError): continue
        if ad[2] == 4: continue
        k = (int(now() * 10), socket.inet_ntoa(d[26:30])); cnt[k] = cnt.get(k, 0) + 1
    json.dump([[t / 10, ip, n] for (t, ip), n in sorted(cnt.items())], open(out, "w"))

def service(collect="0"):
    def tcp(p):
        s = socket.socket(); s.setsockopt(1, 2, 1); s.bind(("", p)); s.listen(256)
        while 1:
            c, _ = s.accept()
            try:
                c.settimeout(1); r = c.recv(256); n = int(r.split()[1]) if r[:3] == b"GET" else 200
                c.sendall(b"x" * n)
            except Exception: pass
            c.close()
    def udp(p):
        s = socket.socket(2, 2); s.bind(("", p))
        while 1:
            d, a = s.recvfrom(2048)
            if p == 53:
                try: s.sendto(d[:64] * 2, a)
                except OSError: pass
    def sink(p):                                          # upload sink, used only while collecting data
        s = socket.socket(); s.setsockopt(1, 2, 1)
        try: s.bind(("", p))
        except OSError: return
        s.listen(64)
        def eat(c):
            try:
                while c.recv(1 << 18): pass
            except OSError: pass
            c.close()
        while 1: threading.Thread(target=eat, args=(s.accept()[0],), daemon=True).start()
    if collect == "1": threading.Thread(target=sink, args=(5201,), daemon=True).start()
    for p in (80, 443, 8080): [threading.Thread(target=tcp, args=(p,), daemon=True).start() for _ in (0,)]
    for p in (53, 5001): threading.Thread(target=udp, args=(p,), daemon=True).start()
    print("ready", flush=True); time.sleep(1e6)

def get(ip, port, n=500, to=1.0):
    s = socket.socket(); s.settimeout(to)
    try:
        s.connect((ip, port)); s.sendall(b"GET %d \n" % n); got = 0
        while got < n:
            d = s.recv(65536)
            if not d: break
            got += len(d)
        return got >= n
    except OSError: return False
    finally: s.close()

def probe(ip):
    print("ready", flush=True)
    for _ in sys.stdin:
        t = now(); ok = get(ip, 80) and True
        print(json.dumps(dict(ok=bool(ok), ms=(now() - t) * 1e3)), flush=True)

def benign(ip, kind, seed, heavy):
    """Legitimate traffic. With heavy=1 a share of it is bursty on purpose, so that
    it overlaps the attack range in rate, flow count and SYN count."""
    r = random.Random(int(seed)); u = socket.socket(2, 2); heavy = heavy == "1"
    while 1:
        x = r.random()
        if kind == "clients":
            if heavy and x < .12:                         # parallel page load / API burst
                def many(m, gap):
                    for _ in range(m): get(ip, r.choice([80, 443, 8080]), r.randint(100, 4000), .5); time.sleep(gap)
                th = [threading.Thread(target=many, args=(r.randint(10, 60), r.uniform(0, .01))) for _ in range(r.randint(1, 4))]
                [t.start() for t in th]; [t.join() for t in th]
            elif heavy and x < .15: get(ip, r.choice([80, 8080]), int(math.exp(r.uniform(13, 17.5))), 8)   # bulk download 0.4-40 MB
            elif heavy and x < .18:
                s = socket.socket(); s.settimeout(1)                                                       # bulk upload
                try:
                    s.connect((ip, 5201)); e = now() + r.uniform(1, 4)
                    while now() < e: s.sendall(b"u" * 65536)
                except OSError: pass
                s.close()
            elif heavy and x < .24:                       # resolver burst
                for _ in range(r.randint(50, 600)): u.sendto(os.urandom(r.randint(30, 120)), (ip, 53)); time.sleep(r.uniform(.001, .008))
            elif x < .75: get(ip, r.choice([80, 443, 8080]), r.randint(100, 60000))
            elif x < .92: u.sendto(os.urandom(50), (ip, 53))
            else: subprocess.run(["ping", "-c", str(r.randint(1, 5)), "-i", "0.2", "-W", "1", ip], stdout=-3)
            time.sleep(r.expovariate(4 if heavy else 3))
        elif kind == "guest":
            if heavy and x < .05: subprocess.run(["ping", "-c", str(r.randint(50, 300)), "-i", str(round(r.uniform(.005, .02), 3)), "-W", "1", ip], stdout=-3)
            elif x < .7: get(ip, 80, r.randint(100, 20000))
            else: u.sendto(os.urandom(50), (ip, 53))
            time.sleep(r.expovariate(2))
        else:                                             # background telemetry / media stream
            rate = r.choice([20, 50, 110, 250, 450]) if heavy else 30; end = now() + r.uniform(1, 5)
            while now() < end: u.sendto(os.urandom(r.randint(60, 1200)), (ip, 5001)); time.sleep(1 / rate)
            time.sleep(r.uniform(.1, 1))

def attack(ip, typ, rate, dur, seed, port=None):
    """Attack generators; rate in packets/s. Floods use hping3."""
    rate, dur = float(rate), float(dur); us = max(1, int(1e6 / rate)); r = random.Random(int(seed)); end = now() + dur
    hp = {"icmp_flood": ["-1"], "syn_flood": ["-S", "-p", str(port or 80)], "udp_flood": ["--udp", "-p", str(port or 53), "-d", str(r.choice([32, 64, 256, 512])) if port else "64"]}
    if typ in hp: os.execvp("timeout", ["timeout", str(dur), "hping3", "-q", "-i", f"u{us}", *hp[typ], ip])
    ss = []
    def syn(p):
        s = socket.socket(); s.setblocking(False); s.connect_ex((ip, p)); ss.append(s)
        if len(ss) > 400: ss.pop(0).close()
    if typ == "port_scan":
        P = list(range(1, 1025)); r.shuffle(P); i = 0
        while now() < end: syn(P[i % 1024]); i += 1; time.sleep(1 / rate)
    elif typ == "unauthorized_access":
        while now() < end: syn(int(port or 6379)); time.sleep(1 / rate)
    elif typ == "intent_policy_violation":
        while now() < end: syn(int(port or 22)); time.sleep(1 / rate)
    elif typ == "repetition":                             # 24 attempts, each on a new service port
        for i in range(24):
            for _ in range(3): syn(7000 + i); time.sleep(.02)
            time.sleep(max(0, 1 / rate - .06))
        while now() < end: syn(7000 + r.randrange(24)); time.sleep(1 / rate)

def storm(ip, rate, dur):
    """Table-miss load: every packet opens a new flow (controller packet-in)."""
    u = socket.socket(2, 2); rate = float(rate); end = now() + float(dur); t = now(); i = 0
    while now() < end:
        i += 1; u.sendto(b"x", (ip, 1024 + i % 31000)); t += 1 / rate
        d = t - now()
        if d > 0: time.sleep(d)

if __name__ == "__main__": globals()[sys.argv[1]](*sys.argv[2:])
