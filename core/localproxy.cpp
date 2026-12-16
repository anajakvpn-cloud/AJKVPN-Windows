#include "localproxy.h"
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <map>
#include <vector>

namespace ajk {

bool LocalProxy::start(std::shared_ptr<Client> client, int port, std::string& err) {
    stop();
    client_ = std::move(client);
    if (!lis_.listen("127.0.0.1", port, err)) return false;
    running_ = true;
    std::weak_ptr<LocalProxy> weak = weak_from_this();
    const bool owned = !weak.expired();            // false only for a proxy on the stack (tests/ajk_cli)
    acceptor_ = std::thread([this, weak, owned] {
        while (running_) {
            SockPtr c = lis_.accept();
            if (!c) break;
            std::shared_ptr<LocalProxy> self = owned ? weak.lock() : nullptr;
            if ((owned && !self) || !running_) { c->close(); break; }
            std::thread([this, self, c] { serve(c); }).detach();   // self keeps the proxy alive for this connection
        }
    });
    return true;
}

void LocalProxy::serve(SockPtr c) {
    { std::lock_guard<std::mutex> g(liveMu_); if (!running_) { c->close(); return; } socks_.insert(c); }
    try { handle(c); } catch (...) { c->close(); }
    std::lock_guard<std::mutex> g(liveMu_); socks_.erase(c);
}

void LocalProxy::stop() {
    if (!running_ && !acceptor_.joinable()) return;
    running_ = false;
    lis_.close();
    if (acceptor_.joinable()) {
        if (acceptor_.get_id() == std::this_thread::get_id()) acceptor_.detach();   // last reference dropped by the acceptor
        else acceptor_.join();
    }
    std::set<TunnelPtr> ts; std::set<SockPtr> cs;
    { std::lock_guard<std::mutex> g(liveMu_); ts = live_; cs = socks_; }
    for (auto& t : ts) t->close();                 // blocked relays wake up and finish
    for (auto& c : cs) c->close();
}

void LocalProxy::resetFlows() {
    std::set<TunnelPtr> all;
    { std::lock_guard<std::mutex> g(liveMu_); all = live_; }
    for (auto& t : all) t->close();
}

void LocalProxy::relay(SockPtr c, TunnelPtr t) {
    active_++;
    { std::lock_guard<std::mutex> g(liveMu_); live_.insert(t); }
    std::thread upThread([this, c, t] {
        uint8_t buf[16384];
        try {
            while (true) {
                long n = c->read(buf, sizeof buf);
                if (n <= 0) break;
                t->send(buf, (size_t)n); up_ += (uint64_t)n;
            }
            t->sendEof();
        } catch (...) { t->close(); }
    });
    try {
        Bytes data;
        while (t->recv(data)) {
            if (!c->writeAll(data.data(), data.size())) break;
            down_ += data.size();
        }
        c->shutdownWrite();
    } catch (...) {}
    // the browser closes its side once it has what it needs; give the uplink a moment, then tear down
    c->close(); t->close();
    upThread.join();
    { std::lock_guard<std::mutex> g(liveMu_); live_.erase(t); }
    active_--;
}

static bool readN(ISock& s, uint8_t* b, size_t n) { return s.readFully(b, n); }

namespace {
int64_t nowMs() { return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count(); }
// One UDP destination. Its packets are sent by its own thread: a flow whose tunnel is slow, stuck or still connecting can
// never hold up the others (before, one thread sent for all: a page's dead flow froze the game's packets too).
struct Flow {
    std::mutex m; std::condition_variable cv; TunnelPtr t; std::deque<Bytes> q;
    std::atomic<bool> dead{false}, done{false}; std::thread th;
    std::atomic<int64_t> last{nowMs()};                         // last packet either way (idle flows are closed)
    void push(Bytes&& d) {                                      // full queue: the oldest goes, a late game packet is worthless
        { std::lock_guard<std::mutex> g(m); if (q.size() >= 256) q.pop_front(); q.push_back(std::move(d)); }
        last = nowMs(); cv.notify_one();
    }
    void end() { { std::lock_guard<std::mutex> g(m); dead = true; } cv.notify_all(); }   // returns at once; the flow's threads close the tunnel
    void kill() { end(); TunnelPtr x; { std::lock_guard<std::mutex> g(m); x = t; } if (x) x->close(); if (th.joinable()) th.join(); }
};
}

void LocalProxy::udpAssociate(SockPtr c) {
    int port = 0;
    UdpPtr u = UdpSock::bindLocal(port);
    if (!u) { c->close(); return; }
    const uint8_t ok[10] = {5, 0, 0, 1, 127, 0, 0, 1, (uint8_t)(port >> 8), (uint8_t)port};
    c->writeAll(ok, 10);
    c->setReadTimeout(0);
    active_++;
    std::thread pump([this, u] {
        std::map<Bytes, std::shared_ptr<Flow>> flows;          // key = SOCKS5 UDP header (one per destination)
        Bytes buf(65536);
        long n;
        std::vector<std::shared_ptr<Flow>> ended;              // closed flows whose threads are still finishing: never waited for here
        auto drop = [&ended](const std::shared_ptr<Flow>& f) { f->end(); ended.push_back(f); };
        int64_t sweep = nowMs();
        while (running_ && (n = u->recv(buf.data(), buf.size(), 500)) >= 0) {
            // every 5 s: drop finished flows and ones idle for 3 min (a game keeps its flow busy; a closed page does not)
            if (nowMs() - sweep > 5000) {
                sweep = nowMs();
                for (auto it = flows.begin(); it != flows.end();) {
                    if (it->second->dead || sweep - it->second->last > 180000) { drop(it->second); it = flows.erase(it); }
                    else ++it;
                }
                for (size_t i = 0; i < ended.size();) {
                    if (ended[i]->done) { ended[i]->th.join(); ended[i] = ended.back(); ended.pop_back(); }
                    else i++;
                }
            }
            if (n == 0) continue;                              // recv timeout tick
            if (n < 10 || buf[2] != 0) continue;
            size_t alen = buf[3] == 1 ? 4 : buf[3] == 4 ? 16 : buf[3] == 3 ? 1 + (size_t)buf[4] : 0;
            size_t off = 4 + alen + 2;
            if (!alen || (size_t)n <= off || (size_t)n - off > 16384) continue;
            int dport = buf[off - 2] << 8 | buf[off - 1];
            if (dport != 53) {                                 // DNS always goes through
                if (!udpOn_) continue;                         // UDP switched off: games / calls / QUIC dropped
                if (dport == 443 && !allowQuic_) continue;     // drop QUIC so browsers stay on TCP (unless QUIC is allowed)
            }
            std::string host;
            if (buf[3] == 3) host.assign(buf.begin() + 5, buf.begin() + 4 + alen);
            else if (buf[3] == 1) host = std::to_string(buf[4]) + "." + std::to_string(buf[5]) + "." + std::to_string(buf[6]) + "." + std::to_string(buf[7]);
            else continue;                                     // IPv6 is not tunnelled
            Bytes key(buf.begin(), buf.begin() + off), data(buf.begin() + off, buf.begin() + n);
            auto it = flows.find(key);
            if (it != flows.end() && it->second->dead) { drop(it->second); flows.erase(it); it = flows.end(); }
            if (it != flows.end()) { it->second->push(std::move(data)); continue; }
            if (flows.size() >= 512 || ended.size() >= 512) continue;
            auto f = std::make_shared<Flow>();
            f->push(std::move(data));
            flows[key] = f;
            f->th = std::thread([this, u, f, key, host, dport] {
                TunnelPtr t; std::thread tx;
                try {
                    t = client_->openUdp(host, dport);
                    { std::lock_guard<std::mutex> g(f->m); f->t = t; }
                    { std::lock_guard<std::mutex> g(liveMu_); live_.insert(t); }        // a network change resets UDP flows too
                    tx = std::thread([this, f, t] {
                        try {
                            while (true) {
                                Bytes d;
                                {
                                    std::unique_lock<std::mutex> g(f->m);
                                    f->cv.wait(g, [&] { return f->dead || !f->q.empty(); });
                                    if (f->dead) break;
                                    d = std::move(f->q.front()); f->q.pop_front();
                                }
                                t->send(d.data(), d.size()); up_ += d.size();
                            }
                        } catch (...) {}
                        f->end(); t->close();                                           // wakes the receive loop below
                    });
                    Bytes in;
                    while (t->recv(in)) {
                        Bytes out(key);
                        out.insert(out.end(), in.begin(), in.end());
                        u->send(out.data(), out.size()); down_ += in.size();
                        f->last = nowMs();
                    }
                } catch (const std::exception& e) { if (!f->dead && onError) onError(e.what()); }
                f->end();
                if (t) t->close();
                if (tx.joinable()) tx.join();
                if (t) { std::lock_guard<std::mutex> g(liveMu_); live_.erase(t); }
                { std::lock_guard<std::mutex> g(f->m); f->t.reset(); }
                f->done = true;
            });
        }
        for (auto& kv : flows) ended.push_back(kv.second);
        for (auto& f : ended) f->end();
        for (auto& f : ended) f->kill();
    });
    uint8_t b;
    while (c->read(&b, 1) > 0) {}                              // association lives as long as this TCP connection
    u->close(); c->close();
    pump.join();
    active_--;
}

void LocalProxy::handle(SockPtr c) {
    try {
        c->setReadTimeout(30000);
        uint8_t first;
        if (c->read(&first, 1) != 1) { c->close(); return; }
        std::string host; int port = 0; std::string pending;   // pending = bytes to send into the tunnel first
        bool socks = first == 0x05, connectMethod = false;
        if (socks) {
            uint8_t nm; if (!readN(*c, &nm, 1)) { c->close(); return; }
            Bytes methods(nm); if (nm && !readN(*c, methods.data(), nm)) { c->close(); return; }
            const uint8_t ok[2] = {5, 0}; c->writeAll(ok, 2);
            uint8_t h[4]; if (!readN(*c, h, 4)) { c->close(); return; }
            if (h[1] != 1 && h[1] != 3) { const uint8_t r[10] = {5, 7, 0, 1, 0, 0, 0, 0, 0, 0}; c->writeAll(r, 10); c->close(); return; }
            if (h[3] == 1) { uint8_t a[4]; if (!readN(*c, a, 4)) { c->close(); return; } char b[32]; snprintf(b, sizeof b, "%d.%d.%d.%d", a[0], a[1], a[2], a[3]); host = b; }
            else if (h[3] == 3) { uint8_t l; if (!readN(*c, &l, 1)) { c->close(); return; } Bytes d(l); if (l && !readN(*c, d.data(), l)) { c->close(); return; } host.assign(d.begin(), d.end()); }
            else if (h[3] == 4) { uint8_t a[16]; if (!readN(*c, a, 16)) { c->close(); return; }
                char b[64]; b[0] = 0; std::string s; for (int i = 0; i < 16; i += 2) { snprintf(b, sizeof b, "%x", a[i] << 8 | a[i + 1]); s += b; if (i < 14) s += ":"; } host = s; }
            else { c->close(); return; }
            uint8_t p[2]; if (!readN(*c, p, 2)) { c->close(); return; }
            port = p[0] << 8 | p[1];
            if (h[1] == 3) { udpAssociate(c); return; }
        } else {
            std::string head(1, (char)first);
            uint8_t b;
            while (head.size() < 16384) {
                if (c->read(&b, 1) != 1) { c->close(); return; }
                head += (char)b;
                size_t n = head.size();
                if (n >= 4 && head.compare(n - 4, 4, "\r\n\r\n") == 0) break;
            }
            size_t sp1 = head.find(' '), sp2 = head.find(' ', sp1 + 1), eol = head.find("\r\n");
            if (sp1 == std::string::npos || sp2 == std::string::npos) { c->close(); return; }
            std::string method = head.substr(0, sp1), target = head.substr(sp1 + 1, sp2 - sp1 - 1), rest = head.substr(sp2, eol - sp2);
            std::string hp;
            if (method == "CONNECT") { connectMethod = true; hp = target; }
            else {
                size_t se = target.find("://");
                if (se == std::string::npos) { const char* r = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"; c->writeAll((const uint8_t*)r, strlen(r)); c->close(); return; }
                size_t ps = target.find('/', se + 3);
                hp = target.substr(se + 3, (ps == std::string::npos ? target.size() : ps) - se - 3);
                std::string path = ps == std::string::npos ? "/" : target.substr(ps);
                std::string tail = head.substr(eol);
                // force one request per connection (the target may differ next time)
                std::string lowTail = tail; for (auto& ch : lowTail) ch = (char)tolower((unsigned char)ch);
                size_t pc = lowTail.find("\r\nproxy-connection:");
                if (pc != std::string::npos) { size_t e = tail.find("\r\n", pc + 2); tail.erase(pc, e - pc); lowTail = tail; for (auto& ch : lowTail) ch = (char)tolower((unsigned char)ch); }
                size_t cn = lowTail.find("\r\nconnection:");
                if (cn != std::string::npos) { size_t e = tail.find("\r\n", cn + 2); tail.erase(cn, e - cn); }
                tail.insert(tail.size() - 4, "\r\nConnection: close");
                pending = method + " " + path + rest + tail;
            }
            size_t colon = hp.rfind(':');
            if (!hp.empty() && hp[0] == '[') { size_t e = hp.find(']'); host = hp.substr(1, e - 1); port = (e + 1 < hp.size() && hp[e + 1] == ':') ? atoi(hp.c_str() + e + 2) : 80; }
            else if (colon != std::string::npos) { host = hp.substr(0, colon); port = atoi(hp.c_str() + colon + 1); }
            else { host = hp; port = connectMethod ? 443 : 80; }
        }
        if (host.empty() || port <= 0) { c->close(); return; }
        c->setReadTimeout(0);

        TunnelPtr t;
        try {
            t = client_->openTcp(host, port);
            t->awaitConnected();
        } catch (const std::exception& e) {
            if (socks) { const uint8_t r[10] = {5, 5, 0, 1, 0, 0, 0, 0, 0, 0}; c->writeAll(r, 10); }
            else { const char* r = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"; c->writeAll((const uint8_t*)r, strlen(r)); }
            if (onError) onError(std::string(e.what()));
            if (t) t->close();
            c->close(); return;
        }
        if (socks) { const uint8_t r[10] = {5, 0, 0, 1, 0, 0, 0, 0, 0, 0}; c->writeAll(r, 10); }
        else if (connectMethod) { const char* r = "HTTP/1.1 200 Connection Established\r\n\r\n"; c->writeAll((const uint8_t*)r, strlen(r)); }
        else { t->send((const uint8_t*)pending.data(), pending.size()); up_ += pending.size(); }
        relay(c, t);
    } catch (const std::exception& e) {
        if (onError) onError(e.what());
        c->close();
    }
}

}  // namespace ajk
