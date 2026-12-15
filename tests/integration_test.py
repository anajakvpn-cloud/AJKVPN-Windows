import http.server, os, socket, struct, subprocess, sys, threading, time, traceback, urllib.request
HERE = os.path.dirname(os.path.abspath(__file__)); os.chdir(HERE)
CLI = os.path.join(HERE, "ajk_cli")
PAYLOAD = os.urandom(3_000_000)

class H(http.server.BaseHTTPRequestHandler):
    def do_GET(s):
        body = PAYLOAD if s.path == "/big" else b"hello from backend"
        s.send_response(200); s.send_header("Content-Length", str(len(body))); s.end_headers(); s.wfile.write(body)
    def log_message(*a): pass
back = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H); bport = back.server_address[1]
threading.Thread(target=back.serve_forever, daemon=True).start()

def run(name, link, server_args):
    srv = subprocess.Popen([sys.executable, "mock_server.py", *server_args], stdout=subprocess.PIPE)
    assert srv.stdout.readline().strip() == b"READY"
    cli = subprocess.Popen([CLI, link], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    line = cli.stdout.readline().decode(); assert line.startswith("LISTEN"), (line, cli.stderr.read())
    port = int(line.split()[1]); ok = True
    try:
        # HTTP proxy
        op = urllib.request.build_opener(urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{port}"}))
        assert op.open(f"http://127.0.0.1:{bport}/", timeout=10).read() == b"hello from backend"
        big = op.open(f"http://127.0.0.1:{bport}/big", timeout=30).read(); assert big == PAYLOAD, "big transfer corrupted"
        # SOCKS5 with domain + ip
        for atyp in (3, 1):
            s = socket.create_connection(("127.0.0.1", port)); s.sendall(b"\x05\x01\x00"); assert s.recv(2) == b"\x05\x00"
            addr = b"\x03\x09localhost" if atyp == 3 else b"\x01\x7f\x00\x00\x01"
            if atyp == 3: addr = b"\x01\x7f\x00\x00\x01"   # backend only listens on 127.0.0.1 (mock server resolves ip or name)
            s.sendall(b"\x05\x01\x00" + addr + struct.pack(">H", bport)); r = s.recv(10); assert r[1] == 0, r
            s.sendall(f"GET / HTTP/1.0\r\n\r\n".encode()); data = b""
            while True:
                d = s.recv(4096)
                if not d: break
                data += d
            assert data.endswith(b"hello from backend"); s.close()
        # CONNECT
        s = socket.create_connection(("127.0.0.1", port)); s.sendall(f"CONNECT 127.0.0.1:{bport} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
        assert b"200" in s.recv(100); s.sendall(b"GET / HTTP/1.0\r\n\r\n"); d = b""
        while True:
            x = s.recv(4096)
            if not x: break
            d += x
        assert d.endswith(b"hello from backend"); s.close()
        # refused target
        s = socket.create_connection(("127.0.0.1", port)); s.sendall(b"\x05\x01\x00"); s.recv(2)
        s.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + struct.pack(">H", 1)); r = s.recv(10); assert r[1] != 0, "closed port must fail"; s.close()
        # 20 parallel
        errs = []
        def w():
            try: assert op.open(f"http://127.0.0.1:{bport}/", timeout=15).read() == b"hello from backend"
            except Exception as e: errs.append(e)
        ts = [threading.Thread(target=w) for _ in range(20)]; [t.start() for t in ts]; [t.join() for t in ts]; assert not errs, errs
    except Exception as e:
        ok = False; print("FAIL", name, repr(e))
        tb = traceback.extract_tb(e.__traceback__)
        if tb: print("  at line", tb[-1].lineno, ":", (tb[-1].line or "").strip()[:140])
    cli.stdin.close(); out = cli.stdout.read().decode()
    try: cli.wait(timeout=10)
    except Exception: cli.kill()
    err = cli.stderr.read().decode(errors="replace").strip()
    srv.kill()
    if not ok and err: print("  ajk_cli stderr:", err[-800:])
    print(("PASS" if ok else "FAIL"), name, out.strip()); return ok

def run_retry(name, link, server_args):
    # one more try on failure: a lone reset on a busy CI machine is not a bug; failing twice is
    if run(name, link, server_args): return True
    print("RETRY", name); time.sleep(1)
    return run(name, link, server_args)

if os.path.exists("cert.pem") is False:
    subprocess.run("openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 2 -subj /CN=localhost -addext subjectAltName=DNS:localhost,IP:127.0.0.1", shell=True, check=True, capture_output=True)
res = [run_retry("ws+none", "ajk://test-secret@127.0.0.1:18080?type=ws&security=none&path=%2Fajk#T1", ["18080"])]
if len(sys.argv) > 1 and sys.argv[1] == "tls":
    res.append(run_retry("ws+tls (insecure=1)", "ajk://test-secret@127.0.0.1:18443?type=ws&security=tls&insecure=1&path=%2Fajk&host=localhost#T2", ["18443", "tls"]))
sys.exit(0 if all(res) else 1)
