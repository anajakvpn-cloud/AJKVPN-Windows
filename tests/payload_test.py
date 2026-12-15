# Fake CDN front: answers the first (decoy) request itself, forwards the rest (the GET-RAY upgrade) to the AJK server.
import asyncio, subprocess, sys, os, socket, threading, http.server, urllib.request
os.chdir(os.path.dirname(os.path.abspath(__file__)))
async def front(r, w):
    head = await r.readuntil(b"\r\n\r\n")
    assert head.startswith(b"GET /cdn-cgi/trace"), head
    w.write(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfront"); await w.drain()
    second = await r.readuntil(b"\r\n\r\n")
    assert second.startswith(b"GET-RAY /ajk HTTP/1.1") and b"Sec-WebSocket-Key" in second, second
    br, bw = await asyncio.open_connection("127.0.0.1", 18080)
    bw.write(second.replace(b"GET-RAY", b"GET", 1)); await bw.drain()
    async def pipe(a, b):
        try:
            while d := await a.read(65536): b.write(d); await b.drain()
        except Exception: pass
        b.close()
    await asyncio.gather(pipe(r, bw), pipe(br, w))
async def main():
    srv = await asyncio.start_server(front, "127.0.0.1", 18081)
    async with srv: await srv.serve_forever()
threading.Thread(target=lambda: asyncio.run(main()), daemon=True).start()
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(s): s.send_response(200); s.send_header("Content-Length","2"); s.end_headers(); s.wfile.write(b"ok")
    def log_message(*a): pass
back = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H); bp = back.server_address[1]
threading.Thread(target=back.serve_forever, daemon=True).start()
srv = subprocess.Popen([sys.executable, "mock_server.py", "18080"], stdout=subprocess.PIPE); srv.stdout.readline()
link = "ajk://test-secret@127.0.0.1:18080?type=ws&security=none&path=%2Fajk&proxy=1#P"
# proxy=1 gives 127.0.0.1:80 -> point it at the fake front instead
link = link.replace("proxy=1", "proxy=127.0.0.1%3A18081&payload=" + __import__("urllib.parse").parse.quote("GET /cdn-cgi/trace HTTP/1.1[crlf]Host: 127.0.0.1[crlf][crlf]GET-RAY / HTTP/1.1[crlf]Host: [hostdomainvpscdn][crlf]Connection: AJK Upgrade[crlf]User-Agent:x [ua][crlf]Upgrade:websocket: AJK[crlf][crlf]"))
out = subprocess.run(["./ajk_cli", link, "--probe", "127.0.0.1", str(bp)], capture_output=True, text=True, timeout=30)
print(out.stdout.strip() or out.stderr.strip()); srv.kill()
sys.exit(0 if "probe ok" in out.stdout else 1)
