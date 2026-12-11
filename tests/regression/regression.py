#!/usr/bin/env python3
"""
TEST-ONLY regression harness for the DNS Caching Resolver.

Usage: python3 regression.py <path/to/main.c> <output_dir>

1. Builds a Linux test binary from main.c through the Winsock shim
   (upstream "8.8.8.8:53" is redirected to a local fake server at 127.0.0.1:5353;
   the same redirection is applied to every version tested).
2. Starts a deterministic fake upstream DNS server.
3. Runs ~200 scripted client steps against the resolver on 127.0.0.1:5300,
   driving a virtual clock for TTL/expiry tests.
4. Records, per step: the exact response bytes the client receives and the
   full build/cache_status.json; plus the complete server console log.
"""
import os, re, sys, json, time, socket, struct, shutil, subprocess, threading

HERE = os.path.dirname(os.path.abspath(__file__))
UP_PORT = 5353
DNS_PORT = 5300


# ---------------------------------------------------------------- fake upstream
def enc_name(name):
    out = b""
    for label in name.strip(".").split("."):
        if label:
            out += bytes([len(label)]) + label.encode()
    return out + b"\x00"


def rr(name_bytes, rtype, ttl, rdata, rclass=1):
    return name_bytes + struct.pack("!HHIH", rtype, rclass, ttl, len(rdata)) + rdata


def parse_q(pkt):
    pos, labels = 12, []
    while pkt[pos] != 0:
        n = pkt[pos]
        labels.append(pkt[pos + 1:pos + 1 + n].decode("latin1"))
        pos += 1 + n
    pos += 1
    qtype, qclass = struct.unpack("!HH", pkt[pos:pos + 4])
    return ".".join(labels).lower(), qtype, qclass, pkt[12:pos + 4]


def build_response(query):
    qid = struct.unpack("!H", query[:2])[0]
    name, qtype, qclass, question = parse_q(query)
    ptr = b"\xc0\x0c"
    flags = 0x8180
    an, ns, ar = [], [], []
    counts = None
    h = sum(name.encode()) % 200 + 1

    m = re.match(r"ttl(\d+)\.", name)
    ttl = int(m.group(1)) if m else 300

    if name == "drop.test":
        return None
    if name == "nx.test":
        flags |= 3
    elif name == "servfail.test":
        flags |= 2
    elif name == "tc.test":
        flags |= 0x0200
        an.append(rr(ptr, 1, 300, bytes([10, 0, 0, 1])))
    elif name == "zero.test":
        an.append(rr(ptr, 1, 0, bytes([10, 0, 0, 2])))
    elif name == "noans.test":
        pass
    elif name == "badid.test":
        qid = (qid + 1) & 0xFFFF
        an.append(rr(ptr, 1, 300, bytes([10, 0, 0, 3])))
    elif name == "noqr.test":
        flags &= ~0x8000
        an.append(rr(ptr, 1, 300, bytes([10, 0, 0, 4])))
    elif name == "lie.test":
        an.append(rr(ptr, 1, 300, bytes([10, 0, 0, 5])))
        counts = (1, 300, 0, 0)
    elif name == "trunc.test":
        bad = ptr + struct.pack("!HHIH", 1, 1, 300, 50) + bytes([1, 2, 3, 4])
        an.append(bad)
    elif name == "authonly.test":
        soa = enc_name("ns.authonly.test") + enc_name("admin.authonly.test") + struct.pack("!IIIII", 1, 2, 3, 4, 60)
        ns.append(rr(ptr, 6, 60, soa))
    elif name == "multi.test":
        an.append(rr(ptr, 1, 300, bytes([10, 1, 0, 1])))
        an.append(rr(ptr, 1, 120, bytes([10, 1, 0, 2])))
        an.append(rr(ptr, 1, 600, bytes([10, 1, 0, 3])))
        ns.append(rr(ptr, 2, 1000, enc_name("ns1.multi.test")))
        ar.append(rr(enc_name("ns1.multi.test"), 1, 50, bytes([10, 1, 0, 53])))
    elif name == "cname.test":
        target = b"\x06target" + ptr  # target.cname.test via compression
        an.append(rr(ptr, 5, 200, target))
        # name pointing at the CNAME rdata: offset = 12 + len(question) + 2+10
        off = 12 + len(question) + 12
        an.append(rr(bytes([0xC0 | (off >> 8), off & 0xFF]), 1, 100, bytes([10, 2, 0, 1])))
    else:
        if qtype == 1:
            an.append(rr(ptr, 1, ttl, bytes([10, 9, h, 1]), qclass))
        elif qtype == 28:
            an.append(rr(ptr, 28, ttl, bytes([0x20, 0x01, 0x0d, 0xb8] + [0] * 11 + [h]), qclass))
        else:
            txt = b"hello"
            an.append(rr(ptr, qtype, ttl, bytes([len(txt)]) + txt, qclass))

    if counts is None:
        counts = (1, len(an), len(ns), len(ar))
    header = struct.pack("!HHHHHH", qid, flags, *counts)
    return header + question + b"".join(an + ns + ar)


def upstream_server(stop, log):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", UP_PORT))
    s.settimeout(0.2)
    while not stop.is_set():
        try:
            data, addr = s.recvfrom(4096)
        except socket.timeout:
            continue
        log.append(data.hex())
        resp = build_response(data)
        if resp is not None:
            s.sendto(resp, addr)
    s.close()


# ---------------------------------------------------------------- client steps
def query(name, qtype=1, qclass=1, qid=0x1234, raw_name=None):
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    nb = raw_name if raw_name is not None else enc_name(name)
    return header + nb + struct.pack("!HH", qtype, qclass)


def build_steps():
    s = []  # (label, packet or None, clock_advance, wait_seconds)
    add = lambda label, pkt, adv=0, wait=1.0: s.append((label, pkt, adv, wait))
    add("ps1 udp listener text", b"UDP listener test", wait=0.3)
    add("5-byte packet", b"\x00\x01\x02\x03\x04", wait=0.3)
    add("qdcount=0", struct.pack("!HHHHHH", 1, 0x100, 0, 0, 0, 0) + enc_name("x.test") + b"\x00\x01\x00\x01", wait=0.3)
    add("pointer loop", query("", raw_name=b"\xc0\x0c"), wait=0.3)
    add("label 64 long", query("", raw_name=b"\x40" + b"a" * 64 + b"\x00"), wait=0.3)
    add("name > 255", query("", raw_name=(b"\x3f" + b"b" * 63) * 4 + b"\x00"), wait=0.3)
    add("truncated question", struct.pack("!HHHHHH", 2, 0x100, 1, 0, 0, 0) + enc_name("example.com") + b"\x00", wait=0.3)
    add("example.com A miss", query("example.com", qid=0x1001))
    add("example.com A hit", query("example.com", qid=0x1002))
    add("EXAMPLE.COM A hit (case)", query("EXAMPLE.COM", qid=0x1003))
    add("example.com AAAA miss", query("example.com", 28, qid=0x1004))
    add("example.com AAAA hit", query("example.com", 28, qid=0x1005), adv=7)
    add("example.com TXT miss", query("example.com", 16, qid=0x1006))
    add("example.com A class CH miss", query("example.com", 1, 3, qid=0x1007))
    add("root '.' A", query("", raw_name=b"\x00", qid=0x1008))
    add("multi.test miss", query("multi.test", qid=0x2001))
    add("multi.test hit +10s", query("multi.test", qid=0x2002), adv=10)
    add("multi.test hit +39s", query("multi.test", qid=0x2003), adv=39)
    add("multi.test expired +1s", query("multi.test", qid=0x2004), adv=1)
    add("cname.test miss", query("cname.test", qid=0x3001))
    add("cname.test hit", query("cname.test", qid=0x3002), adv=5)
    for n in ["nx", "servfail", "tc", "zero", "noans", "lie", "trunc", "badid", "noqr"]:
        add(n + ".test miss #1", query(n + ".test", qid=0x4000))
        add(n + ".test miss #2 (not cached)", query(n + ".test", qid=0x4001), wait=0.5)
    add("drop.test upstream timeout", query("drop.test", qid=0x4100), wait=4.5)
    add("authonly.test miss", query("authonly.test", qid=0x5001))
    add("authonly.test hit", query("authonly.test", qid=0x5002), adv=20)
    add("ttl5.short.test miss", query("ttl5.short.test", qid=0x6001))
    add("ttl5.short.test hit +3", query("ttl5.short.test", qid=0x6002), adv=3)
    add("ttl5.short.test expired +2", query("ttl5.short.test", qid=0x6003), adv=2)
    add("ttl5.short.test hit again", query("ttl5.short.test", qid=0x6004))
    # fill + LRU eviction
    for i in range(135):
        add("fill e%d" % i, query("ttl9000.e%d.test" % i, qid=0x7000 + i), wait=1.0)
        if i == 60:
            add("touch example.com", query("example.com", qid=0x7f00))
    add("evicted early entry -> miss", query("ttl9000.e0.test", qid=0x7e00))
    add("recent entry -> hit", query("ttl9000.e130.test", qid=0x7e01))
    add("touched example.com", query("example.com", qid=0x7e02))
    add("big clock jump -> expiries", query("ttl9000.e100.test", qid=0x7e03), adv=8000)
    add("ttl9000 entry after 8000s hit", query("ttl9000.e101.test", qid=0x7e04))
    add("after 9000s expired", query("ttl9000.e102.test", qid=0x7e05), adv=1000)
    return s


def run(main_c, outdir):
    os.makedirs(outdir, exist_ok=True)
    work = os.path.join(outdir, "run")
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(os.path.join(work, "build"))
    src = open(main_c).read()
    src = src.replace('#define UPSTREAM_DNS "8.8.8.8"', '#define UPSTREAM_DNS "127.0.0.1"')
    src = re.sub(r"#define UPSTREAM_PORT 53\b", "#define UPSTREAM_PORT %d" % UP_PORT, src)
    test_c = os.path.join(outdir, "main_test.c")
    open(test_c, "w").write(src)
    binary = os.path.join(outdir, "resolver_linux")
    cc = subprocess.run(["gcc", "-Wall", "-Wextra", "-std=c11", "-D_DEFAULT_SOURCE",
                         "-D_POSIX_C_SOURCE=200809L", "-I", os.path.join(HERE, "shim"),
                         test_c, "-o", binary], capture_output=True, text=True)
    open(os.path.join(outdir, "linux_build.txt"), "w").write(cc.stdout + cc.stderr)
    if cc.returncode:
        print(cc.stderr); sys.exit(1)

    clock_file = os.path.join(outdir, "clock.txt")
    clock = 1795253000
    open(clock_file, "w").write(str(clock))

    stop, uplog = threading.Event(), []
    up = threading.Thread(target=upstream_server, args=(stop, uplog), daemon=True)
    up.start()

    env = dict(os.environ, SHIM_CLOCK_FILE=clock_file)
    logf = open(os.path.join(outdir, "server_stdout.txt"), "w")
    proc = subprocess.Popen(["stdbuf", "-oL", binary], cwd=work, env=env, stdout=logf, stderr=subprocess.STDOUT)
    time.sleep(0.5)

    results = []
    first_json = open(os.path.join(work, "build", "cache_status.json")).read()
    results.append({"step": "startup", "json": first_json})
    cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for label, pkt, adv, wait in build_steps():
        clock += adv
        open(clock_file, "w").write(str(clock))
        cli.sendto(pkt, ("127.0.0.1", DNS_PORT))
        cli.settimeout(wait)
        try:
            resp, _ = cli.recvfrom(4096)
            resp = resp.hex()
        except socket.timeout:
            resp = "NO RESPONSE"
        time.sleep(0.05)
        js = open(os.path.join(work, "build", "cache_status.json")).read()
        results.append({"step": label, "clock": clock, "response": resp, "json": js})

    # bind-conflict test: a second instance must fail to bind
    second = subprocess.run(["stdbuf", "-oL", binary], cwd=work, env=env, capture_output=True, text=True, timeout=10)
    results.append({"step": "second instance (port busy)", "stdout": second.stdout, "rc": second.returncode})

    proc.terminate(); proc.wait()
    logf.close()

    # missing build/ directory test
    nobuild = os.path.join(outdir, "nobuild")
    shutil.rmtree(nobuild, ignore_errors=True); os.makedirs(nobuild)
    p = subprocess.Popen(["stdbuf", "-oL", binary], cwd=nobuild, env=env, stdout=subprocess.PIPE, text=True)
    time.sleep(0.4)
    cli.sendto(query("example.com", qid=0x9999), ("127.0.0.1", DNS_PORT))
    cli.settimeout(2)
    try:
        r = cli.recvfrom(4096)[0].hex()
    except socket.timeout:
        r = "NO RESPONSE"
    time.sleep(0.2)
    p.terminate()
    out = p.communicate()[0]
    results.append({"step": "no build/ dir", "response": r, "stdout": out})

    stop.set(); up.join()
    results.append({"step": "upstream received", "packets": uplog})
    json.dump(results, open(os.path.join(outdir, "results.json"), "w"), indent=1)
    print("steps:", len(results), "| responses:", sum(1 for r in results if r.get("response") not in (None, "NO RESPONSE")),
          "| no-response:", sum(1 for r in results if r.get("response") == "NO RESPONSE"))


if __name__ == "__main__":
    run(os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2]))
