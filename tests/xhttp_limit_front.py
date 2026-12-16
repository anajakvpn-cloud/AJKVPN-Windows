"""HTTP/1.1 front for mock_server.py: AJK XHTTP (GET /x/<sid>, POST /x/<sid>/<seq>) -> AJK WebSocket. Like nginx
(keepalive_requests) it answers request number LIMIT with "Connection: close" and closes the connection.
python3 xhttp_limit_front.py <port> <mock_server port> <limit>"""
import asyncio, base64, os, struct, sys
PORT, BACK, LIMIT = map(int, sys.argv[1:4])
sessions, conns = {}, 0

async def session(sid):
    if sid not in sessions:
        fut = sessions[sid] = asyncio.get_running_loop().create_future()
        r, w = await asyncio.open_connection("127.0.0.1", BACK)
        w.write(b"GET /ajk HTTP/1.1\r\nHost: x\r\nSec-WebSocket-Key: " + base64.b64encode(os.urandom(16)) + b"\r\n\r\n")
        await r.readuntil(b"\r\n\r\n")
        fut.set_result((r, w))
    return await asyncio.shield(sessions[sid])

async def handle(r, w):
    global conns; conns += 1; n = 0
    print("connection", conns, flush=True)
    try:
        while True:
            head = (await r.readuntil(b"\r\n\r\n")).decode(); n += 1
            method, path = head.split()[:2]; parts = path.split("/")
            br, bw = await session(parts[2])
            if method == "GET":
                w.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                while True:
                    h = await br.readexactly(2); ln = h[1]
                    if ln == 126: ln = struct.unpack(">H", await br.readexactly(2))[0]
                    d = await br.readexactly(ln)
                    if h[0] & 15 == 8: return
                    w.write(b"%x\r\n" % len(d) + d + b"\r\n"); await w.drain()
            size = int([l for l in head.lower().split("\r\n") if l.startswith("content-length:")][0].split(":")[1])
            d = await r.readexactly(size)
            bw.write(b"\x82\x7f" + struct.pack(">Q", size) + d)
            last = n >= LIMIT
            w.write(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n" + (b"Connection: close\r\n" if last else b"") + b"\r\n"); await w.drain()
            if last: return
    except (asyncio.IncompleteReadError, ConnectionError): pass
    finally: w.close()

async def main():
    async with await asyncio.start_server(handle, "127.0.0.1", PORT) as s: await s.serve_forever()
asyncio.run(main())
