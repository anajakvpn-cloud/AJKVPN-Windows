# TCP echo on 9101, TCP "big download" on 9102 (sends N MB then closes), UDP echo on 9103
import asyncio, sys
async def echo(r, w):
    while True:
        d = await r.read(65536)
        if not d: break
        w.write(d); await w.drain()
    w.close()
async def big(r, w):
    line = await r.readline(); n = int(line) * 1024 * 1024; blk = bytes(range(256)) * 256
    while n > 0:
        k = min(n, len(blk)); w.write(blk[:k]); await w.drain(); n -= k
    w.close()
class U(asyncio.DatagramProtocol):
    def connection_made(s, t): s.t = t
    def datagram_received(s, d, a): s.t.sendto(d, a)
async def main():
    a = await asyncio.start_server(echo, "127.0.0.1", 9101); b = await asyncio.start_server(big, "127.0.0.1", 9102)
    await asyncio.get_running_loop().create_datagram_endpoint(U, local_addr=("127.0.0.1", 9103))
    await asyncio.sleep(10**9)
asyncio.run(main())
