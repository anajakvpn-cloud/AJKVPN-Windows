# Reference AJK-MUX server (mirrors the AJK-VPN server src/server/mux.rs): raw TCP AJK channel, for tests/mux_test.cpp.
import asyncio, hmac, hashlib, struct, sys, os
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
SECRET = b"testsecret"; MAXP = 16384; HDR = 5; WINDOW = 1 << 20; MAX_DATA = MAXP - HDR
MODE = sys.argv[2] if len(sys.argv) > 2 else "mux"     # mux | old | freeze
def hk(key, salt, info):
    prk = hmac.new(salt, key, hashlib.sha256).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()
class Chan:
    def __init__(s, r, w, tx, rx): s.r, s.w, s.tx, s.rx, s.tn, s.rn = r, w, ChaCha20Poly1305(tx), ChaCha20Poly1305(rx), 0, 0
    def _n(s, c): return struct.pack("<Q", c) + b"\0\0\0\0"
    def seal(s, b): o = s.tx.encrypt(s._n(s.tn), b, None); s.tn += 1; return o
    async def send(s, d):
        out = b""
        for i in range(0, max(len(d), 1), MAXP):
            ch = d[i:i+MAXP]; out += s.seal(struct.pack(">H", len(ch))) + s.seal(ch)
        s.w.write(out); await s.w.drain()
    async def recv(s):
        h = await s.r.readexactly(18); l = s.rx.decrypt(s._n(s.rn), h, None); s.rn += 1
        n = struct.unpack(">H", l)[0]
        if n == 0: return b""
        b = await s.r.readexactly(n + 16); p = s.rx.decrypt(s._n(s.rn), b, None); s.rn += 1; return p
def fr(t, sid, body=b""): return bytes([t]) + struct.pack(">I", sid) + body
async def handle(r, w):
    hello = await r.readexactly(40); nonce = hello[:16]
    ch = Chan(r, w, hk(SECRET, nonce, b"AJK s2c"), hk(SECRET, nonce, b"AJK c2s"))
    cmd = await ch.recv()
    if cmd[1] != 3 or MODE == "old": w.close(); return
    await ch.send(b"\x00")
    out = asyncio.Queue(512); streams = {}
    async def writer():
        while True:
            f = await out.get()
            if MODE == "freeze" and frozen[0]: continue
            await ch.send(f)
    wt = asyncio.create_task(writer())
    async def tcp(sid, host, port, q, credit):
        try: tr, tw = await asyncio.wait_for(asyncio.open_connection(host, port), 10)
        except Exception: await out.put(fr(9, sid, b"\x01")); return
        await out.put(fr(9, sid, b"\x00"))
        async def down():
            while True:
                d = await tr.read(65536)
                if not d: break
                for i in range(0, len(d), MAX_DATA):
                    k = d[i:i+MAX_DATA]
                    while credit[0] < len(k): credit[1].clear(); await credit[1].wait()
                    credit[0] -= len(k); await out.put(fr(3, sid, k))
            await out.put(fr(4, sid))
        async def up():
            pend = 0
            while True:
                m = await q.get()
                if m is None: tw.write_eof(); return True
                tw.write(m); await tw.drain(); pend += len(m)
                if pend >= 65536: await out.put(fr(6, sid, struct.pack(">I", pend))); pend = 0
        dt = asyncio.create_task(down()); ut = asyncio.create_task(up())
        done, _ = await asyncio.wait({dt, ut}, return_when=asyncio.FIRST_COMPLETED)
        if dt in done: 
            try: await asyncio.wait_for(ut, 30)
            except Exception: pass
        elif ut.result(): await dt
        tw.close()
    async def udp(sid, host, port, q):
        loop = asyncio.get_running_loop()
        class P(asyncio.DatagramProtocol):
            def datagram_received(s, d, a): out.put_nowait(fr(3, sid, d)) if not out.full() else None
        tr, _ = await loop.create_datagram_endpoint(P, remote_addr=(host, port))
        await out.put(fr(9, sid, b"\x00"))
        while True:
            m = await q.get()
            if m is None: break
            tr.sendto(m)
    async def run(sid, coro):
        try: await coro
        finally:
            await out.put(fr(5, sid)); streams.pop(sid, None)
    frozen = [False]
    try:
        while True:
            m = await ch.recv()
            if not m: break
            t = m[0]; sid = struct.unpack(">I", m[1:5])[0]; body = m[5:]
            if t == 7:
                if MODE == "freeze" and body[:0] == b"" and frozen[0]: continue
                await out.put(fr(8, 0, body))
            elif t in (1, 2):
                port = struct.unpack(">H", body[:2])[0]; host = body[3:3+body[2]].decode()
                if host == "freeze.test": frozen[0] = True; continue
                q = asyncio.Queue(); credit = [WINDOW, asyncio.Event()]
                task = asyncio.create_task(run(sid, tcp(sid, host, port, q, credit) if t == 1 else udp(sid, host, port, q)))
                streams[sid] = (q, credit, task)
            elif t == 3 and sid in streams: streams[sid][0].put_nowait(body)
            elif t == 4 and sid in streams: streams[sid][0].put_nowait(None)
            elif t == 5 and sid in streams: streams.pop(sid)[2].cancel()
            elif t == 6 and sid in streams:
                c = streams[sid][1]; c[0] += struct.unpack(">I", body[:4])[0]; c[1].set()
    except Exception as e: pass
    finally:
        wt.cancel()
        for s in list(streams.values()): s[2].cancel()
        w.close()
async def main():
    port = int(sys.argv[1])
    srv = await asyncio.start_server(handle, "127.0.0.1", port)
    async with srv: await srv.serve_forever()
asyncio.run(main())
