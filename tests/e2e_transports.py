"""End-to-end: C++ ajk_cli (Windows core) against the real Python AJK server, for every transport
(ws, xhttp, dns/dns2 x txt/dnskey, and dns/dns2 through a lossy, reordering UDP relay).

    g++ -std=c++17 -O2 -pthread -o ajk_cli ajk_cli.cpp ../core/*.cpp -lcrypto          # lock.cpp needs the OpenSSL headers; add -DAJK_WITH_TLS -lssl for TLS
    python3 e2e_transports.py ./ajk_cli /path/to/AJK-VPN                      # pip install cryptography

Env: ONLY=<substring> runs matching cases, BIG=<bytes> for ws/xhttp, DNSBIG=<bytes> for dns/dns2."""
import asyncio, hashlib, os, socket, struct, sys, tempfile, time
CLI = sys.argv[1]
SRV = sys.argv[2] if len(sys.argv) > 2 else os.environ.get("AJK_SERVER_DIR", "../../AJK-VPN")
sys.path.insert(0, SRV)
from ajk.db import DB
from ajk.link import Profile
from ajk.server import Server

SECRET = "test-secret-123456"

def free(kind):
    s = socket.socket(socket.AF_INET, kind); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p

async def echo(r, w):
    try:
        while d := await r.read(65536):
            w.write(d); await w.drain()
    finally:
        w.close()

async def cli(*args, timeout=60):
    p = await asyncio.create_subprocess_exec(CLI, *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    out, err = await asyncio.wait_for(p.communicate(), timeout)
    return p.returncode, out.decode(), err.decode()

async def socks(port, host_port):
    r, w = await asyncio.open_connection("127.0.0.1", port)
    w.write(b"\x05\x01\x00"); await r.readexactly(2)
    w.write(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + struct.pack(">H", host_port))
    rep = await asyncio.wait_for(r.readexactly(10), 30)
    assert rep[1] == 0, rep
    return r, w

async def run_case(name, link, echo_port, size):
    # 1) probe
    t0 = time.time()
    rc, out, err = await cli(link, "--probe", "127.0.0.1", str(echo_port))
    assert rc == 0 and "probe ok" in out, f"{name}: probe failed rc={rc} {out!r} {err!r}"
    probe = out.strip()
    # 2) local proxy + data
    p = await asyncio.create_subprocess_exec(CLI, link, "--port", "0", stdin=asyncio.subprocess.PIPE,
                                             stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    line = (await asyncio.wait_for(p.stdout.readline(), 10)).decode()
    port = int(line.split()[1])
    try:
        r, w = await socks(port, echo_port)
        blob = os.urandom(size)
        t1 = time.time()
        rd = asyncio.ensure_future(r.readexactly(len(blob)))
        w.write(blob); await w.drain()
        got = await asyncio.wait_for(rd, 120)
        dt = time.time() - t1
        assert hashlib.sha256(got).digest() == hashlib.sha256(blob).digest(), "data mismatch"
        w.close()
        async def one(i):
            r, w = await socks(port, echo_port)
            m = os.urandom(3000); w.write(m); assert await asyncio.wait_for(r.readexactly(3000), 60) == m; w.close()
        t2 = time.time()
        await asyncio.gather(*[one(i) for i in range(8)])
        par = time.time() - t2
        print(f"  {name:14s} OK  {probe:18s} | {size/1024:.0f} KB echo intact in {dt:.2f}s | 8 parallel tunnels {par:.2f}s")
    finally:
        try: p.stdin.close()
        except Exception: pass
        try: await asyncio.wait_for(p.wait(), 10)
        except Exception: p.kill()

async def main():
    tmp = tempfile.mkdtemp(prefix="ajkwin-")
    db = DB(os.path.join(tmp, "db.json"))
    ports = {k: free(socket.SOCK_STREAM) for k in ("both",)}
    ib_both = db.add_inbound({"remark": "ws+xhttp", "listen": "127.0.0.1", "port": ports["both"], "type": "both", "security": "none", "path": "/ajk"})
    dns = {}
    for typ in ("dns", "dns2"):
        for rec in ("txt", "dnskey"):
            port = free(socket.SOCK_DGRAM)
            host = "t.example.com" if typ == "dns" else ""
            ib = db.add_inbound({"remark": f"{typ}-{rec}", "listen": "127.0.0.1", "port": port, "type": typ, "security": "none", "host": host, "dns_type": rec})
            dns[(typ, rec)] = (port, ib["host"], ib["id"])
    for ib in db.data["inbounds"]:
        db.add_client({"inbound_id": ib["id"], "name": "t", "secret": SECRET})
    srv = Server({"allow_private": True}, db); await srv.start()
    for ib in db.data["inbounds"]:
        assert srv.listening(ib["id"]), (ib["remark"], srv.errors.get(ib["id"]))
    es = await asyncio.start_server(echo, "127.0.0.1", 0)
    ep = es.sockets[0].getsockname()[1]
    print("Transports (C++ client -> Python server):")
    big = int(os.environ.get("BIG", 2 * 1024 * 1024))
    pb = ports["both"]
    cases = []
    cases.append(("ws", Profile(SECRET, "127.0.0.1", pb, "ws", "none", "/ajk").to_link(), big))
    cases.append(("xhttp", Profile(SECRET, "127.0.0.1", pb, "xhttp", "none", "/ajk").to_link(), big))
    cases.append(("xhttp /ajk/", Profile(SECRET, "127.0.0.1", pb, "xhttp", "none", "/ajk/").to_link(), 200000))
    for (typ, rec), (port, host, iid) in dns.items():
        h = host if typ == "dns2" else "t.example.com"
        cases.append((f"{typ}/{rec}", Profile(SECRET, "127.0.0.1", port, typ, "none", "/ajk", h, "", False, typ.upper(), dns_type=rec).to_link(), int(os.environ.get("DNSBIG", 300000))))
    # lossy / reordering UDP relay in front of the dns2 + dns inbounds
    loop = asyncio.get_running_loop()
    import random
    class Relay(asyncio.DatagramProtocol):
        def __init__(self, target, loss, jitter): self.target, self.loss, self.jitter, self.peers = target, loss, jitter, {}
        def connection_made(self, t): self.t = t
        def datagram_received(self, data, addr):
            if random.random() < self.loss: return
            up = self.peers.get(addr)
            if up is None:
                up = self.peers[addr] = Up(self, addr)
                asyncio.ensure_future(loop.create_datagram_endpoint(lambda: up, remote_addr=self.target))
            def go():
                if up.t: up.t.sendto(data)
            loop.call_later(random.random() * self.jitter, go)
    class Up(asyncio.DatagramProtocol):
        def __init__(self, rel, addr): self.rel, self.addr, self.t = rel, addr, None
        def connection_made(self, t): self.t = t
        def datagram_received(self, data, _):
            if random.random() < self.rel.loss: return
            loop.call_later(random.random() * self.rel.jitter, lambda: self.rel.t.sendto(data, self.addr))
    lossy = []
    for (typ, rec), (port, host, iid) in list(dns.items()):
        if rec != "txt": continue
        lp = free(socket.SOCK_DGRAM)
        tr, _ = await loop.create_datagram_endpoint(lambda: Relay(("127.0.0.1", port), 0.05, 0.02), local_addr=("127.0.0.1", lp))
        lossy.append(tr)
        h = host if typ == "dns2" else "t.example.com"
        cases.append((f"{typ}/5%loss+jit", Profile(SECRET, "127.0.0.1", lp, typ, "none", "/ajk", h, "", False, typ.upper(), dns_type=rec).to_link(), 400000))
    only = os.environ.get("ONLY")
    for name, link, size in cases:
        if only and only not in name: continue
        await run_case(name, link, ep, size)
    await srv.stop()

asyncio.run(main())
