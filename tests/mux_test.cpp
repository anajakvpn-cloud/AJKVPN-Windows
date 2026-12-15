// Mux client test against the reference server (raw TCP AJK channel): ./mux_test <port> mux|old|freeze
#include "../core/mux.h"
#include "../core/grpc.h"
#include <chrono>
#include <cstdio>
#include <cstring>
#include <thread>
#include <vector>
using namespace ajk;
static int port_;
static void check(bool b, const char* m) { std::printf("%s  %s\n", b ? "ok  " : "FAIL", m); if (!b) std::exit(1); }
static MuxSessionPtr dial() {
    std::string err; SockPtr s = tcpConnect("127.0.0.1", port_, 3000, err);
    if (!s) throw IoError(err);
    auto t = std::make_shared<Tunnel>(std::make_shared<SockStream>(s), "testsecret");
    t->sendCommand(3, "0.0.0.0", 0, 0);
    return MuxSession::open(t, 3000);
}
static long long download(MuxPool& p, int mb) {
    auto st = p.open(false, "127.0.0.1", 9102);
    std::string req = std::to_string(mb) + "\n"; st->write((const uint8_t*)req.data(), req.size()); st->awaitStatus();
    long long n = 0; Bytes d;
    while (st->read(d)) { for (size_t i = 0; i < d.size(); i += 997) if (d[i] != (uint8_t)((n + i) & 0xff)) throw IoError("corrupt"); n += d.size(); }
    st->close(); return n;
}
int main(int argc, char** argv) {
    setvbuf(stdout, nullptr, _IONBF, 0);
    port_ = atoi(argv[1]); std::string mode = argv[2];
    if (mode == "old") {
        MuxPool p(dial, 4, 3000);
        for (int i = 0; i < 3; i++) { try { p.open(false, "127.0.0.1", 9101); } catch (const std::exception& e) { std::printf("  open %d: %s\n", i, e.what()); } }
        check(p.unsupported(), "old server detected as unsupported after 2 refusals");
        return 0;
    }
    if (mode == "freeze") {
        MuxPool p(dial, 1, 3000);
        auto m = p.open(false, "127.0.0.1", 9101); m->awaitStatus();
        m->write((const uint8_t*)"hi", 2); Bytes d; m->read(d); check(std::string(d.begin(), d.end()) == "hi", "echo before freeze");
        try { p.open(false, "freeze.test", 1); } catch (...) {}
        auto t0 = std::chrono::steady_clock::now(); std::string err;
        try { m->write((const uint8_t*)"x", 1); m->read(d); } catch (const std::exception& e) { err = e.what(); }
        long ms = (long)std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
        std::printf("  stream error after %ld ms: %s\n", ms, err.c_str());
        check(!err.empty() && ms < 12000, "frozen session detected, streams failed within 12 s");
        return 0;
    }
    MuxPool p(dial, 4, 10000);
    p.warm(); std::this_thread::sleep_for(std::chrono::milliseconds(300));
    check(p.sessions() == 1, "warm session ready");
    auto m = p.open(false, "127.0.0.1", 9101);
    m->write((const uint8_t*)"hello", 5); m->awaitStatus();
    Bytes d; m->read(d); check(std::string(d.begin(), d.end()) == "hello", "tcp echo (data pipelined before OK)");
    m->finish(); check(!m->read(d), "half close -> EOF"); m->close();
    auto bad = p.open(false, "127.0.0.1", 1);
    try { bad->awaitStatus(); check(false, "refused"); } catch (const std::exception& e) { check(strstr(e.what(), "remote connect failed") != nullptr, "refused target reported"); }
    auto t0 = std::chrono::steady_clock::now();
    long long got = download(p, 200);
    double s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    char msg[200]; std::snprintf(msg, sizeof msg, "200 MB download intact (%.0f Mbit/s)", 200 * 8.39 / s); check(got == 200LL << 20, msg);
    // upload echo through both windows
    {
        auto e = p.open(false, "127.0.0.1", 9101);
        Bytes blk(100000); for (size_t i = 0; i < blk.size(); i++) blk[i] = (uint8_t)(i * 7);
        std::atomic<long long> rx{0}; std::atomic<bool> okData{true};
        std::thread r([&] { Bytes x; long long pos = 0; try { while (e->read(x)) { for (auto c : x) { if (c != blk[pos % blk.size()]) okData = false; pos++; } rx = pos; } } catch (...) {} });
        for (int i = 0; i < 300; i++) e->write(blk.data(), blk.size());
        e->finish(); r.join();
        check(rx == 300LL * 100000 && okData, "30 MB upload echoed back intact");
        e->close();
    }
    {
        const int N = 24; std::vector<std::thread> th; std::atomic<long long> tot{0}; std::atomic<int> fails{0};
        t0 = std::chrono::steady_clock::now();
        for (int i = 0; i < N; i++) th.emplace_back([&] { try { tot += download(p, 20); } catch (...) { fails++; } });
        for (auto& x : th) x.join();
        s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
        std::snprintf(msg, sizeof msg, "%d parallel downloads intact over %d sessions (%.0f Mbit/s total)", N, p.sessions(), tot * 8 / 1e6 / s);
        check(fails == 0 && tot == (long long)N * (20LL << 20), msg);
        check(p.sessions() > 1 && p.sessions() <= 4, "load spread over several sessions (max 4)");
    }
    {
        auto u = p.open(true, "127.0.0.1", 9103);
        for (int i = 0; i < 20; i++) { std::string x = "dgram" + std::to_string(i); u->write((const uint8_t*)x.data(), x.size()); }
        int c = 0; for (int i = 0; i < 20; i++) { Bytes x; u->read(x); if (std::string(x.begin(), x.end()).rfind("dgram", 0) == 0) c++; }
        check(c == 20, "XUDP: 20 datagrams echoed"); u->close();
    }
    {
        auto h = p.open(false, "127.0.0.1", 9101); h->awaitStatus();
        p.killAll("network changed");
        std::string err; try { Bytes x; h->read(x); } catch (const std::exception& e) { err = e.what(); }
        check(err.find("network changed") != std::string::npos, "killAll fails live streams immediately");
        auto h2 = p.open(false, "127.0.0.1", 9101); h2->write((const uint8_t*)"again", 5); Bytes x; h2->read(x);
        check(std::string(x.begin(), x.end()) == "again", "new session after killAll");
    }
    {
        auto ses = dial();
        double best = 1e9; for (int i = 0; i < 4; i++) best = std::min(best, ses->rttMs(2000));
        std::snprintf(msg, sizeof msg, "PING/PONG round trip measured (%.2f ms on loopback)", best); check(best > 0 && best < 100, msg);
        ses->kill("done");
    }
    std::printf("ALL PASSED\n");
    std::_Exit(0);
}
