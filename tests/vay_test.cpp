// VDNS tests: known-answer Noise handshake (same vectors as the phone's VayCryptoTest), DNS wire round trips, and an end-to-end run of
// the real client code (core/vaydns.cpp, included below to reach its internals) against an in-process VDNS server over UDP on
// 127.0.0.1: Noise responder + KCP + smux echo, with optional packet loss in both directions.
//   g++ -std=c++17 -O2 -pthread -I../core vay_test.cpp ../core/crypto.cpp ../core/vaycrypto.cpp ../core/net.cpp ../core/profile.cpp ../core/lock.cpp -o vay_test
#include "../core/vaydns.cpp"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cstdio>
#include <random>

using namespace ajk;
using namespace ajk::vay;

static int fails = 0;
static void check(bool ok, const char* name) { printf("%s %s\n", ok ? "ok  " : "FAIL", name); if (!ok) fails++; }
static Bytes unhex(const char* s) { Bytes b; for (size_t i = 0; s[i] && s[i + 1]; i += 2) { unsigned v; sscanf(s + i, "%2x", &v); b.push_back((uint8_t)v); } return b; }
static std::string hex(const Bytes& b) { std::string s; char t[3]; for (auto c : b) { snprintf(t, 3, "%02x", c); s += t; } return s; }

// ------------------------------------------------------------------------------------------------- Noise responder (test only)
struct NoiseResponder {
    Bytes sPriv, sPub, h, ck; std::unique_ptr<NoiseCipher> k;
    explicit NoiseResponder(const Bytes& priv) : sPriv(priv) {
        sPub.resize(32); x25519Public(sPriv.data(), sPub.data());
        std::string proto = "Noise_NK_25519_ChaChaPoly_BLAKE2s", pro = "dnstt 2020-04-13";
        h = blake2s(Bytes(proto.begin(), proto.end())); ck = h; mixHash(Bytes(pro.begin(), pro.end())); mixHash(sPub);
    }
    void mixHash(const Bytes& d) { h = blake2s(h, d); }
    void hkdf2(const Bytes& ikm, Bytes& o1, Bytes& o2) { Bytes t = hmacBlake2s(ck, ikm); o1 = hmacBlake2s(t, Bytes{1}); Bytes in2 = o1; in2.push_back(2); o2 = hmacBlake2s(t, in2); }
    void mixKey(const Bytes& ikm) { Bytes a, b; hkdf2(ikm, a, b); ck = a; k.reset(new NoiseCipher(b)); }
    // msg1 -> msg2 + (recv cipher, send cipher)
    bool handshake(const Bytes& m1, Bytes& m2, std::unique_ptr<NoiseCipher>& recv, std::unique_ptr<NoiseCipher>& send) {
        if (m1.size() < 32) return false;
        Bytes re(m1.begin(), m1.begin() + 32); mixHash(re);
        Bytes dh(32); x25519(sPriv.data(), re.data(), dh.data()); mixKey(dh);
        Bytes ct(m1.begin() + 32, m1.end());
        try { Bytes pt = k->open(h, ct); mixHash(ct); if (!pt.empty()) return false; } catch (...) { return false; }
        Bytes e(32); randomBytes(e.data(), 32); e[0] &= 248; e[31] = (uint8_t)((e[31] & 127) | 64);
        Bytes ePub(32); x25519Public(e.data(), ePub.data()); mixHash(ePub);
        x25519(e.data(), re.data(), dh.data()); mixKey(dh);
        Bytes c = k->seal(h, Bytes()); mixHash(c);
        m2 = ePub; m2.insert(m2.end(), c.begin(), c.end());
        Bytes o1, o2; hkdf2(Bytes(), o1, o2);
        recv.reset(new NoiseCipher(o1)); send.reset(new NoiseCipher(o2));
        return true;
    }
};

// ------------------------------------------------------------------------------------------------- in-process VDNS server
struct Server {
    std::string domain = "t.example.com"; int rtype = RR_TXT; int lossPct = 0;
    Bytes priv = unhex("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
    int fd = -1, port = 0; std::atomic<bool> stop{false}; std::thread rx, drv;
    std::mutex m;
    // one client (the tests use one)
    std::unique_ptr<Kcp> kcp; Bytes cid; std::deque<Bytes> outq; Bytes stream;       // decrypted? no: raw KCP stream bytes (Noise frames)
    std::unique_ptr<NoiseResponder> nr; std::unique_ptr<NoiseCipher> recvC, sendC; bool hs = false;
    Bytes plain;                                                                      // decrypted smux bytes
    std::map<uint32_t, uint32_t> consumed;
    std::chrono::steady_clock::time_point t0 = std::chrono::steady_clock::now();
    std::mt19937 rng{12345};
    Labels dom;
    uint64_t queries = 0, echoed = 0;

    int32_t now() { return (int32_t)std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count(); }
    bool drop() { return lossPct > 0 && (int)(rng() % 100) < lossPct; }

    void start() {
        dom = parseName(domain);
        fd = ::socket(AF_INET, SOCK_DGRAM, 0);
        sockaddr_in a{}; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); a.sin_port = 0;
        bind(fd, (sockaddr*)&a, sizeof a); socklen_t l = sizeof a; getsockname(fd, (sockaddr*)&a, &l); port = ntohs(a.sin_port);
        int big = 4 << 20; setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &big, sizeof big); setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &big, sizeof big);
        timeval tv{0, 100000}; setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        nr.reset(new NoiseResponder(priv));
        rx = std::thread([this] { rxLoop(); });
        drv = std::thread([this] { while (!stop) { { std::lock_guard<std::mutex> g(m); tick(); } std::this_thread::sleep_for(std::chrono::milliseconds(5)); } });
    }
    void shutdown() { stop = true; rx.join(); drv.join(); ::close(fd); }

    void tick() {                                        // lock held
        if (!kcp) return;
        kcp->update(now());
        for (auto& p : kcp->takeOutput()) outq.push_back(std::move(p));
        Bytes got; kcp->recvAll(got); stream.insert(stream.end(), got.begin(), got.end());
        while (stream.size() >= 2) {                     // Noise frames
            size_t n = (size_t)stream[0] << 8 | stream[1];
            if (stream.size() < 2 + n) break;
            Bytes msg(stream.begin() + 2, stream.begin() + 2 + (long)n); stream.erase(stream.begin(), stream.begin() + 2 + (long)n);
            if (!hs) {
                Bytes m2; if (!nr->handshake(msg, m2, recvC, sendC)) { fprintf(stderr, "server: handshake failed\n"); continue; }
                hs = true; sendMsg(m2);
            } else {
                try { Bytes pt = recvC->open(Bytes(), msg); plain.insert(plain.end(), pt.begin(), pt.end()); } catch (...) { fprintf(stderr, "server: bad noise msg\n"); }
            }
        }
        while (plain.size() >= 8) {                      // smux frames
            size_t len = plain[2] | ((size_t)plain[3] << 8);
            if (plain.size() < 8 + len) break;
            int cmd = plain[1]; uint32_t sid = le32(plain.data() + 4);
            Bytes d(plain.begin() + 8, plain.begin() + 8 + (long)len); plain.erase(plain.begin(), plain.begin() + 8 + (long)len);
            if (cmd == 2) {                              // PSH: count it, tell the sender, echo it
                consumed[sid] += (uint32_t)len;
                uint8_t u[8]; w32(u, consumed[sid]); w32(u + 4, 1 << 20); frame(4, sid, u, 8);
                frame(2, sid, d.data(), d.size()); echoed += len;
            }
        }
        if (outq.size() > OUT_QUEUE) outq.resize(OUT_QUEUE);
    }
    void frame(int cmd, uint32_t sid, const uint8_t* d, size_t len) {
        Bytes f(8 + len); f[0] = 2; f[1] = (uint8_t)cmd; f[2] = (uint8_t)len; f[3] = (uint8_t)(len >> 8); w32(f.data() + 4, sid); if (len) memcpy(f.data() + 8, d, len);
        for (size_t o = 0; o < f.size(); o += MAX_PLAIN) { size_t n = std::min((size_t)MAX_PLAIN, f.size() - o); sendMsg(sendC->seal(Bytes(), Bytes(f.begin() + (long)o, f.begin() + (long)(o + n)))); }
    }
    void sendMsg(const Bytes& m) { Bytes v(2 + m.size()); v[0] = (uint8_t)(m.size() >> 8); v[1] = (uint8_t)m.size(); memcpy(v.data() + 2, m.data(), m.size()); kcp->send(v.data(), v.size()); kcp->flushNow(now()); for (auto& p : kcp->takeOutput()) outq.push_back(std::move(p)); }

    void rxLoop() {
        Bytes buf(4096);
        while (!stop) {
            sockaddr_in from{}; socklen_t fl = sizeof from;
            ssize_t n = recvfrom(fd, buf.data(), buf.size(), 0, (sockaddr*)&from, &fl);
            if (n <= 0) continue;
            queries++;
            if (drop()) continue;
            Response q; Bytes raw; size_t qend;
            if (!decodeQuery(buf.data(), (size_t)n, raw, qend)) continue;
            Bytes resp;
            {
                std::lock_guard<std::mutex> g(m);
                if (raw.size() > 2) {
                    Bytes id(raw.begin(), raw.begin() + 2);
                    size_t l = raw[2];
                    if (raw.size() == 3 + l && l >= 24) {
                        if (!kcp) { cid = id; kcp.reset(new Kcp(le32(raw.data() + 3), 1000)); kcp->setWindow(2048, 2048); }
                        kcp->update(now()); kcp->input(raw.data() + 3, l); tick();
                    }
                }
                // answer: as many KCP packets as fit ~1100 bytes
                Bytes pl;
                while (!outq.empty() && pl.size() + 2 + outq.front().size() <= 1100) { Bytes& p = outq.front(); pl.push_back((uint8_t)(p.size() >> 8)); pl.push_back((uint8_t)p.size()); pl.insert(pl.end(), p.begin(), p.end()); outq.pop_front(); }
                resp = buildResponse(buf.data(), qend, pl);
            }
            if (drop()) continue;
            sendto(fd, resp.data(), resp.size(), 0, (sockaddr*)&from, fl);
        }
    }
    bool decodeQuery(const uint8_t* b, size_t n, Bytes& raw, size_t& qend) {
        try {
            Rd r(b, n); r.rd16(); r.rd16(); int qd = r.rd16(); r.rd16(); r.rd16(); r.rd16();
            if (qd != 1) return false;
            Labels name = r.name(); r.rd16(); r.rd16(); qend = r.p;
            Labels prefix; if (!suffixOk(name, dom, &prefix)) return false;
            Bytes joined; for (auto& l : prefix) joined.insert(joined.end(), l.begin(), l.end());
            return b32Decode(joined, raw);
        } catch (...) { return false; }
    }
    Bytes buildResponse(const uint8_t* q, size_t qend, const Bytes& pl) {
        Bytes o(q, q + qend);
        o[2] = 0x81; o[3] = 0x80; o[6] = 0; o[7] = pl.empty() ? 0 : 1; o[8] = o[9] = o[10] = o[11] = 0;
        if (pl.empty()) return o;
        o.push_back(0xc0); o.push_back(0x0c); u16(o, rtype); u16(o, 1); u16(o, 0); u16(o, 0); u16(o, 0);
        Bytes rd;
        if (rtype == RR_NULL) rd = pl;
        else { for (size_t i = 0; i < pl.size(); i += 255) { size_t c = std::min((size_t)255, pl.size() - i); rd.push_back((uint8_t)c); rd.insert(rd.end(), pl.begin() + (long)i, pl.begin() + (long)(i + c)); } }
        o[o.size() - 2] = (uint8_t)(rd.size() >> 8); o[o.size() - 1] = (uint8_t)rd.size();
        o.insert(o.end(), rd.begin(), rd.end());
        return o;
    }
};

static bool echoTest(Server& srv, const char* record, size_t bytes, int streams, const char* label) {
    Profile p; p.type = "vaydns"; p.address = "127.0.0.1"; p.port = srv.port; p.host = srv.domain; p.dnsType = record; p.pubkey = hex([&] { Bytes pub(32); x25519Public(srv.priv.data(), pub.data()); return pub; }());
    p.secret = "x";
    auto t0 = std::chrono::steady_clock::now();
    std::vector<std::thread> th; std::atomic<int> okc{0};
    for (int s = 0; s < streams; s++) th.emplace_back([&, s] {
        try {
            StreamPtr st = openVayDns(p);
            Bytes data(bytes); std::mt19937 r((unsigned)s + 7); for (auto& c : data) c = (uint8_t)r();
            std::thread w([&] { try { for (size_t o = 0; o < data.size(); o += 8192) st->write(data.data() + o, std::min<size_t>(8192, data.size() - o)); } catch (...) {} });
            Bytes back(bytes);
            bool ok = st->readExact(back.data(), back.size());
            w.join();
            if (ok && back == data) okc++;
            st->close();
        } catch (const std::exception& e) { printf("   stream %d error: %s\n", s, e.what()); }
    });
    for (auto& t : th) t.join();
    double sec = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    bool ok = okc == streams;
    printf("%s %s: %d stream(s) x %zu bytes echoed in %.2fs (%.1f Mbit/s each way), server saw %llu queries\n", ok ? "ok  " : "FAIL", label, streams, bytes, sec, bytes * streams * 8 / sec / 1e6, (unsigned long long)srv.queries);
    if (!ok) fails++;
    return ok;
}

int main() {
    setvbuf(stdout, nullptr, _IONBF, 0);
    // ---- Noise known answer (same vector as VayCryptoTest.noise_nk_handshake_vector)
    {
        Bytes serverPub = unhex("07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c"), e1 = unhex("65666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f8081828384");
        NoiseInitiator ini(serverPub, e1);
        check(hex(ini.firstMessage()) == "5714769d116bf76436ae74bc793d2c30ad1903c59ac5273805c7e2698b410c364f64b090a220e927b61e39259a6ea323", "noise: first message");
        std::unique_ptr<NoiseCipher> snd, rcv;
        ini.readSecond(unhex("4c29f4996985e80d247e80b70303824592ff9fbad74904ea7c3d2bda24e51c12e88babc84445d18e756fe0b4ddd9d13b"), snd, rcv);
        std::string m = "hello vaydns";
        check(hex(snd->seal(Bytes(), Bytes(m.begin(), m.end()))) == "84b82011261f467cfff1f359d0b8d517ef38495704f40b35369e1aa1", "noise: transport cipher after handshake");
    }
    // ---- DNS: query -> hand-made TXT answer -> payload; base32; record types
    {
        Labels dom = parseName("t.example.com");
        Bytes raw{1, 2, 3, 4, 5, 6, 7};
        Bytes q = buildQuery(0x1234, raw, dom, 101, 0, RR_TXT);
        check(q.size() > 12 && q[0] == 0x12 && q[1] == 0x34 && q[5] == 1, "dns: query header");
        Bytes pl{0, 3, 'a', 'b', 'c', 0, 2, 'x', 'y'};
        Bytes resp(q.begin(), q.end() - 11); resp[2] = 0x81; resp[3] = 0x80; resp[7] = 1; resp[11] = 0;
        resp.push_back(0xc0); resp.push_back(0x0c); u16(resp, RR_TXT); u16(resp, 1); u16(resp, 0); u16(resp, 0); u16(resp, 0);
        Bytes rd{(uint8_t)pl.size()}; rd.insert(rd.end(), pl.begin(), pl.end());
        resp[resp.size() - 2] = (uint8_t)(rd.size() >> 8); resp[resp.size() - 1] = (uint8_t)rd.size(); resp.insert(resp.end(), rd.begin(), rd.end());
        bool ok; Bytes got = decodeResponse(resp.data(), resp.size(), dom, RR_TXT, ok);
        check(ok && got == pl, "dns: TXT answer payload");
        check(recordType("") == RR_TXT && recordType("NULL") == RR_NULL && recordType(" caa ") == RR_CAA, "dns: record names");
        bool threw = false; try { recordType("bogus"); } catch (const IoError&) { threw = true; } check(threw, "dns: unknown record rejected");
        Bytes in(40); for (size_t i = 0; i < in.size(); i++) in[i] = (uint8_t)(i * 37);
        std::string e32 = b32Encode(in); Bytes back; check(b32Decode(Bytes(e32.begin(), e32.end()), back) && back == in, "dns: base32 round trip");
        // CNAME answer: payload hidden in the target name's labels
        std::string enc = b32Encode(Bytes{0, 4, 9, 8, 7, 6}); Labels target; target.push_back(enc); target.insert(target.end(), dom.begin(), dom.end());
        Bytes cq = buildQuery(7, raw, dom, 101, 0, RR_CNAME); Bytes cr(cq.begin(), cq.end() - 11); cr[2] = 0x81; cr[3] = 0x80; cr[7] = 1; cr[11] = 0;
        cr.push_back(0xc0); cr.push_back(0x0c); u16(cr, RR_CNAME); u16(cr, 1); u16(cr, 0); u16(cr, 0); Bytes tw = nameWire(target); u16(cr, (int)tw.size()); cr.insert(cr.end(), tw.begin(), tw.end());
        Bytes g2 = decodeResponse(cr.data(), cr.size(), dom, RR_CNAME, ok);
        check(ok && g2 == Bytes({0, 4, 9, 8, 7, 6}), "dns: CNAME answer payload");
        check(nameCapacity(dom, 253, 0) - 3 >= 25, "dns: KCP mtu for a normal domain");
    }
    // ---- end to end
    {
        Server s; s.start();
        echoTest(s, "txt", 200000, 1, "txt, clean link, 1 stream");
        s.shutdown(); resetVayDns();
    }
    {
        Server s; s.rtype = RR_NULL; s.start();
        echoTest(s, "null", 200000, 2, "null records, 2 parallel streams");
        s.shutdown(); resetVayDns();
    }
    {
        Server s; s.lossPct = 5; s.start();
        echoTest(s, "txt", 150000, 1, "txt, 5% loss each way (retransmit)");
        s.shutdown(); resetVayDns();
    }
    {
        Server s; s.start();
        echoTest(s, "txt", 3000000, 1, "txt, 3 MB bulk");
        s.shutdown(); resetVayDns();
    }
    printf(fails ? "FAILED (%d)\n" : "ALL OK\n", fails);
    return fails != 0;
}
