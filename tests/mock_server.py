"""Minimal AJK server (WebSocket + framed ChaCha20-Poly1305) for testing the Windows client. Optional TLS."""
import asyncio, base64, hashlib, hmac, os, ssl, struct, sys, time
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

SECRET = b"test-secret"
GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
def nonce(n): return struct.pack("<Q", n) + b"\0\0\0\0"

class WS:
    def __init__(s, r, w): s.r, s.w, s.buf = r, w, b""
    async def frame(s):
        while True:
            h = await s.r.readexactly(2); op = h[0] & 15; ln = h[1] & 127
            if ln == 126: ln = struct.unpack(">H", await s.r.readexactly(2))[0]
            elif ln == 127: ln = struct.unpack(">Q", await s.r.readexactly(8))[0]
            mk = await s.r.readexactly(4) if h[1] & 128 else None
            d = await s.r.readexactly(ln)
            if mk: d = bytes(b ^ mk[i & 3] for i, b in enumerate(d))
            if op in (0, 1, 2): return d
            if op == 8: raise EOFError
    async def read(s, n):
        while len(s.buf) < n: s.buf += await s.frame()
        o, s.buf = s.buf[:n], s.buf[n:]; return o
    def write(s, d):
        n = len(d); f = bytes([0x82])
        f += bytes([n]) if n < 126 else b"\x7e" + struct.pack(">H", n) if n < 65536 else b"\x7f" + struct.pack(">Q", n)
        s.w.write(f + d)

async def handle(r, w):
    try:
        head = await r.readuntil(b"\r\n\r\n")
        key = [l.split(b":", 1)[1].strip() for l in head.split(b"\r\n") if l.lower().startswith(b"sec-websocket-key")][0]
        if not head.startswith(b"GET /ajk "): w.write(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"); await w.drain(); return
        acc = base64.b64encode(hashlib.sha1(key + GUID).digest())
        w.write(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + acc + b"\r\n\r\n")
        ws = WS(r, w)
        hello = await ws.read(40); nn, ts, tag = hello[:16], hello[16:24], hello[24:]
        exp = hmac.new(SECRET, b"AJK-auth" + nn + ts, "sha256").digest()[:16]
        if not hmac.compare_digest(exp, tag) or abs(struct.unpack(">Q", ts)[0] - time.time()) > 120: return
        c2s = ChaCha20Poly1305(HKDF(hashes.SHA256(), 32, nn, b"AJK c2s").derive(SECRET))
        s2c = ChaCha20Poly1305(HKDF(hashes.SHA256(), 32, nn, b"AJK s2c").derive(SECRET))
        rn = [0]; tn = [0]
        async def recv():
            l = c2s.decrypt(nonce(rn[0]), await ws.read(18), None); rn[0] += 1
            n = struct.unpack(">H", l)[0]
            if n == 0: return None
            d = c2s.decrypt(nonce(rn[0]), await ws.read(n + 16), None); rn[0] += 1; return d
        def send(d):
            for i in range(0, max(len(d), 1), 16384):
                p = d[i:i + 16384]
                ws.write(s2c.encrypt(nonce(tn[0]), struct.pack(">H", len(p)), None)); tn[0] += 1
                ws.write(s2c.encrypt(nonce(tn[0]), p, None)); tn[0] += 1
        cmd = await recv()
        assert cmd[0] == 1 and cmd[1] in (1, 2)
        atyp = cmd[2]
        if atyp == 1: host = ".".join(map(str, cmd[3:7])); o = 7
        elif atyp == 3: host = cmd[4:4 + cmd[3]].decode(); o = 4 + cmd[3]
        else: raise ValueError
        port = struct.unpack(">H", cmd[o:o + 2])[0]
        if cmd[1] == 2:                       # UDP: one frame = one datagram
            loop = asyncio.get_running_loop()
            q = asyncio.Queue()
            class P(asyncio.DatagramProtocol):
                def datagram_received(self, data, addr): q.put_nowait(data)
            try: tr, _ = await loop.create_datagram_endpoint(P, remote_addr=(host, port))
            except Exception: send(b"\x01"); await w.drain(); return
            send(b"\x00"); await w.drain()
            async def uup():
                while True:
                    d = await recv()
                    if d is None: return
                    tr.sendto(d)
            async def udown():
                while True:
                    d = await q.get(); send(d); await w.drain()
            t2 = asyncio.ensure_future(udown())
            try: await uup()
            finally: t2.cancel(); tr.close()
            return
        try: br, bw = await asyncio.open_connection(host, port)
        except Exception: send(b"\x01"); await w.drain(); return
        send(b"\x00"); await w.drain()
        async def up():
            while True:
                d = await recv()
                if d is None: bw.write_eof(); return
                bw.write(d); await bw.drain()
        async def down():
            while True:
                d = await br.read(16384)
                if not d: break
                send(d); await w.drain()
            ws.w.write(bytes([0x88, 0]))   # close
        await asyncio.gather(up(), down(), return_exceptions=True)
    except (EOFError, asyncio.IncompleteReadError, ConnectionError): pass
    except Exception as e: print("server error", repr(e), file=sys.stderr)
    finally:
        try: w.close()
        except Exception: pass

async def main(port, tls):
    ctx = None
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain("cert.pem", "key.pem")
    srv = await asyncio.start_server(handle, "127.0.0.1", port, ssl=ctx)
    print("READY", flush=True)
    async with srv: await srv.serve_forever()
asyncio.run(main(int(sys.argv[1]), len(sys.argv) > 2 and sys.argv[2] == "tls"))
