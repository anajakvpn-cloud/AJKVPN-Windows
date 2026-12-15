#include "mux.h"
#include <chrono>
#include <cstring>

namespace ajk {

long long muxNowMs() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
}

static Bytes openBody(const std::string& host, int port) {
    if (host.empty() || host.size() > 255) throw IoError("bad host");
    Bytes b; b.push_back((uint8_t)(port >> 8)); b.push_back((uint8_t)port); b.push_back((uint8_t)host.size());
    b.insert(b.end(), host.begin(), host.end());
    return b;
}

// ================================================================================== stream
MuxStream::MuxStream(std::shared_ptr<MuxSession> s, uint32_t sid, bool udp)
    : s_(std::move(s)), sid_(sid), udp_(udp), credit_(MuxSession::WINDOW) {}

void MuxStream::awaitStatus() {
    std::unique_lock<std::mutex> l(m_);
    cv_.wait(l, [&] { return status_ >= 0 || lost_ || closed_ || rst_; });
    if (status_ == 0) return;
    if (status_ < 0 && (lost_ || closed_)) throw IoError(lost_ ? why_ : "stream closed");
    throw IoError(udp_ ? "remote udp failed" : "remote connect failed");
}

bool MuxStream::read(Bytes& out) {
    size_t grant = 0;
    {
        std::unique_lock<std::mutex> l(m_);
        cv_.wait(l, [&] { return !q_.empty() || lost_ || closed_ || fin_; });
        if (q_.empty()) {
            if (lost_) throw IoError(why_);
            if (closed_) throw IoError("stream closed");
            out.clear();
            return false;                                     // FIN
        }
        out = std::move(q_.front()); q_.pop_front();
        if (!udp_) {
            consumed_ += out.size();
            if (consumed_ >= (size_t)MuxSession::WINDOW / 4 || (q_.empty() && consumed_ >= 32768)) { grant = consumed_; consumed_ = 0; }
        }
    }
    if (grant) {
        uint8_t w[4] = {(uint8_t)(grant >> 24), (uint8_t)(grant >> 16), (uint8_t)(grant >> 8), (uint8_t)grant};
        try { s_->send(MuxSession::WND, sid_, w, 4); } catch (...) {}
    }
    return true;
}

void MuxStream::write(const uint8_t* d, size_t n) {
    if (udp_) {
        if (!n || n > (size_t)MuxSession::MAX_DATA) return;
        { std::lock_guard<std::mutex> l(m_); if (lost_ || closed_ || rst_) throw IoError(lost_ ? why_ : "stream closed"); }
        s_->send(MuxSession::DATA, sid_, d, n);
        return;
    }
    size_t off = 0;
    while (off < n) {
        size_t k;
        {
            std::unique_lock<std::mutex> l(m_);
            cv_.wait(l, [&] { return credit_ > 0 || lost_ || closed_ || rst_ || finSent_ || status_ > 0; });
            if (lost_) throw IoError(why_);
            if (closed_ || rst_ || finSent_) throw IoError("stream closed");
            if (status_ > 0) throw IoError("remote connect failed");
            k = (size_t)std::min<long long>(std::min<long long>((long long)(n - off), MuxSession::MAX_DATA), credit_);
            credit_ -= (long long)k;
        }
        s_->send(MuxSession::DATA, sid_, d + off, k);
        off += k;
    }
}

void MuxStream::finish() {
    { std::lock_guard<std::mutex> l(m_); if (finSent_ || closed_) return; finSent_ = true; }
    s_->send(MuxSession::FIN, sid_);
}

void MuxStream::close() {
    bool send;
    {
        std::lock_guard<std::mutex> l(m_);
        if (closed_) return;
        closed_ = true;
        send = !lost_ && !rst_;
        q_.clear();
    }
    cv_.notify_all();
    s_->forget(sid_);
    if (send) { try { s_->send(MuxSession::RST, sid_); } catch (...) {} }
}

void MuxStream::onData(Bytes&& d) {
    { std::lock_guard<std::mutex> l(m_); if (closed_) return; if (udp_ && q_.size() >= 512) return; q_.push_back(std::move(d)); }
    cv_.notify_all();
}
void MuxStream::onFin() { { std::lock_guard<std::mutex> l(m_); fin_ = true; } cv_.notify_all(); }
void MuxStream::onRst() { { std::lock_guard<std::mutex> l(m_); rst_ = true; fin_ = true; } cv_.notify_all(); }
void MuxStream::lost(const std::string& why) { { std::lock_guard<std::mutex> l(m_); lost_ = true; why_ = why; } cv_.notify_all(); }
void MuxStream::onWnd(uint32_t n) { if (!n) return; { std::lock_guard<std::mutex> l(m_); credit_ += n; } cv_.notify_all(); }
void MuxStream::onStatus(int st) { { std::lock_guard<std::mutex> l(m_); status_ = st; } cv_.notify_all(); }

// ================================================================================== session
MuxSessionPtr MuxSession::open(TunnelPtr t, int timeoutMs) {
    std::atomic<bool> done{false}, timedOut{false};
    std::mutex dm; std::condition_variable dcv;
    std::thread dog([&] {
        std::unique_lock<std::mutex> l(dm);
        if (!dcv.wait_for(l, std::chrono::milliseconds(timeoutMs), [&] { return done.load(); })) { timedOut = true; t->close(); }
    });
    bool ok = true;
    try { t->awaitConnected(); }                               // the server's [0] answer to the MUX command
    catch (...) { ok = false; }
    { std::lock_guard<std::mutex> l(dm); done = true; }
    dcv.notify_all();
    dog.join();
    if (!ok) {
        t->close();
        if (timedOut) throw IoError("mux handshake timed out");
        throw MuxUnsupported("server closed the mux request");   // older server: no MUX command
    }
    MuxSessionPtr s(new MuxSession(t));
    s->lastRx_ = s->lastTx_ = muxNowMs();
    // the reader keeps the session alive until it is killed (kill closes the tunnel, which ends the reader)
    s->rx_ = std::thread([s] { s->readLoop(); });
    s->rx_.detach();
    return s;
}

MuxSession::~MuxSession() { kill("mux session closed"); }

void MuxSession::readLoop() {
    try {
        Bytes f;
        while (!dead_) {
            if (!t_->recv(f)) { kill("server ended the mux session"); return; }
            lastRx_ = muxNowMs(); pingAt_ = 0;                   // any frame proves the session is alive
            if (f.size() < (size_t)HDR) continue;
            int type = f[0];
            uint32_t sid = (uint32_t)f[1] << 24 | (uint32_t)f[2] << 16 | (uint32_t)f[3] << 8 | f[4];
            if (type == PING) { try { send(PONG, 0, f.data() + HDR, f.size() - HDR); } catch (...) {} continue; }
            if (type == PONG) {
                if (f.size() >= (size_t)HDR + 8) {
                    uint64_t v = 0; for (int i = 0; i < 8; i++) v = v << 8 | f[HDR + i];
                    { std::lock_guard<std::mutex> l(m_); pongVal_ = v; }
                    pongCv_.notify_all();
                }
                continue;
            }
            std::shared_ptr<MuxStream> st;
            { std::lock_guard<std::mutex> l(m_); auto it = streams_.find(sid); if (it != streams_.end()) st = it->second; }
            if (!st) continue;
            switch (type) {
                case DATA: st->onData(Bytes(f.begin() + HDR, f.end())); break;
                case FIN: st->onFin(); break;
                case RST: st->onRst(); forget(sid); break;
                case WND: if (f.size() >= (size_t)HDR + 4) st->onWnd((uint32_t)f[5] << 24 | (uint32_t)f[6] << 16 | (uint32_t)f[7] << 8 | f[8]); break;
                case OK: st->onStatus(f.size() > (size_t)HDR ? f[HDR] : 1); break;
                default: break;
            }
        }
    } catch (const std::exception& e) {
        kill(std::string("mux session lost (") + e.what() + ")");
    } catch (...) { kill("mux session lost"); }
}

void MuxSession::kill(const std::string& why) {
    bool exp = false;
    if (!dead_.compare_exchange_strong(exp, true)) return;
    std::map<uint32_t, std::shared_ptr<MuxStream>> all;
    { std::lock_guard<std::mutex> l(m_); why_ = why; all.swap(streams_); }
    pongCv_.notify_all();
    t_->close();
    for (auto& kv : all) kv.second->lost(why);
}

std::string MuxSession::reason() { std::lock_guard<std::mutex> l(m_); return why_; }
int MuxSession::active() { std::lock_guard<std::mutex> l(m_); return (int)streams_.size(); }
long long MuxSession::quietMs() const { return muxNowMs() - lastRx_; }
long long MuxSession::sinceTxMs() const { return muxNowMs() - lastTx_; }
long long MuxSession::pingAgeMs() const { long long p = pingAt_; return p ? muxNowMs() - p : 0; }

void MuxSession::send(int type, uint32_t sid, const uint8_t* d, size_t n) {
    if (dead_) throw IoError(reason());
    Bytes f(HDR + n);
    f[0] = (uint8_t)type; f[1] = (uint8_t)(sid >> 24); f[2] = (uint8_t)(sid >> 16); f[3] = (uint8_t)(sid >> 8); f[4] = (uint8_t)sid;
    if (n) memcpy(f.data() + HDR, d, n);
    try { t_->send(f.data(), f.size()); }
    catch (const std::exception& e) { kill(std::string("mux session lost (") + e.what() + ")"); throw IoError(reason()); }
    lastTx_ = muxNowMs();
}

void MuxSession::ping() {
    long long z = 0;
    if (dead_ || !pingAt_.compare_exchange_strong(z, muxNowMs())) return;
    uint64_t v = (uint64_t)muxNowMs() | 1ull << 63;
    uint8_t b[8]; for (int i = 0; i < 8; i++) b[i] = (uint8_t)(v >> (56 - 8 * i));
    try { send(PING, 0, b, 8); } catch (...) {}
}

double MuxSession::rttMs(int timeoutMs) {
    static std::atomic<uint64_t> seq{1};
    uint64_t v = seq.fetch_add(1);
    uint8_t b[8]; for (int i = 0; i < 8; i++) b[i] = (uint8_t)(v >> (56 - 8 * i));
    auto t0 = std::chrono::steady_clock::now();
    send(PING, 0, b, 8);
    std::unique_lock<std::mutex> l(m_);
    if (!pongCv_.wait_for(l, std::chrono::milliseconds(timeoutMs), [&] { return pongVal_ == v || dead_.load(); })) throw IoError("ping timed out");
    if (pongVal_ != v) throw IoError(why_);
    return std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
}

MuxStreamPtr MuxSession::openStream(bool udp, const std::string& host, int port) {
    if (dead_) throw IoError(reason());
    Bytes body = openBody(host, port);
    MuxStreamPtr st;
    uint32_t sid;
    {
        std::lock_guard<std::mutex> l(m_);
        sid = ++nextId_;
        st = std::make_shared<MuxStream>(shared_from_this(), sid, udp);
        streams_[sid] = st;
    }
    try { send(udp ? OPEN_UDP : OPEN_TCP, sid, body.data(), body.size()); }
    catch (...) { forget(sid); throw; }
    return st;
}

void MuxSession::forget(uint32_t sid) { std::lock_guard<std::mutex> l(m_); streams_.erase(sid); }


// ================================================================================== pool
MuxPool::MuxPool(Dialer d, int maxSessions, int deadMs) : dialer_(std::move(d)), max_(std::max(1, std::min(16, maxSessions))), deadMs_(deadMs) {
    keeper_ = std::thread([this] {
        std::unique_lock<std::mutex> l(m_);
        while (!closed_) {
            cv_.wait_for(l, std::chrono::seconds(1));
            if (closed_) break;
            l.unlock();
            try { keep(); } catch (...) {}
            l.lock();
        }
    });
}

MuxPool::~MuxPool() {
    closed_ = true;
    cv_.notify_all();
    if (keeper_.joinable()) keeper_.join();
    killAll("closed");
    // wait for background dials to finish touching this object
    std::unique_lock<std::mutex> l(m_);
    cv_.wait_for(l, std::chrono::seconds(20), [&] { return dialing_ == 0; });
}

int MuxPool::sessions() {
    std::lock_guard<std::mutex> l(m_);
    int n = 0; for (auto& s : list_) if (s->alive()) n++;
    return n;
}

void MuxPool::keep() {
    std::vector<MuxSessionPtr> snap;
    { std::lock_guard<std::mutex> l(m_); snap = list_; }
    for (auto& s : snap) {
        if (!s->alive()) continue;
        if (s->pingAgeMs() > deadMs_) { s->kill("mux session timed out (no answer to ping)"); continue; }
        if (s->quietMs() > deadMs_ + 3000) { s->kill("mux session timed out"); continue; }
        if (s->quietMs() >= 3000) s->ping();
    }
    std::vector<MuxSessionPtr> drop;
    {
        std::lock_guard<std::mutex> l(m_);
        std::vector<MuxSessionPtr> keepList;
        int idle = 0;
        for (auto& s : list_) {
            if (!s->alive()) continue;
            if (s->active() == 0 && s->sinceTxMs() > 120000 && s->quietMs() > 4000 && ++idle > 1) { drop.push_back(s); continue; }
            keepList.push_back(s);
        }
        list_.swap(keepList);
    }
    for (auto& s : drop) s->kill("idle");
}

void MuxPool::refused() { std::lock_guard<std::mutex> l(m_); if (++refusals_ >= 2) unsupported_ = true; }

void MuxPool::warm() {
    { std::lock_guard<std::mutex> l(m_); if (closed_ || unsupported_ || !list_.empty() || dialing_ > 0) return; dialing_++; }
    background();
}

void MuxPool::background() {
    std::thread([this] {
        MuxSessionPtr s;
        try { s = dialer_(); }
        catch (const MuxUnsupported&) { refused(); }
        catch (...) { failUntil_ = muxNowMs() + 3000; }
        {
            std::lock_guard<std::mutex> l(m_);
            dialing_--;
            if (s) { refusals_ = 0; if (closed_ || unsupported_) s->kill("closed"); else list_.push_back(s); }
        }
        cv_.notify_all();
    }).detach();
}

MuxStreamPtr MuxPool::open(bool udp, const std::string& host, int port) {
    for (int attempt = 0; attempt < 3; attempt++) {
        MuxSessionPtr best; bool grow = false;
        {
            std::lock_guard<std::mutex> l(m_);
            if (closed_) throw IoError("closed");
            if (unsupported_) throw MuxUnsupported("mux not supported");
            int live = 0;
            for (auto& s : list_) {
                if (!s->alive()) continue;
                live++;
                int a = s->active();
                if (a >= 128) continue;
                if (!best || a < best->active()) best = s;
            }
            if ((!best || best->active() >= 6) && live + dialing_ < max_ && muxNowMs() >= failUntil_) { dialing_++; grow = true; }
        }
        if (!best) {
            if (!grow) {                                         // another connection is dialing: wait for it briefly
                std::unique_lock<std::mutex> l(m_);
                cv_.wait_for(l, std::chrono::seconds(15), [&] {
                    if (closed_ || dialing_ == 0) return true;
                    for (auto& s : list_) if (s->alive()) return true;
                    return false;
                });
                continue;
            }
            MuxSessionPtr fresh;
            try { fresh = dialer_(); }
            catch (const MuxUnsupported&) {
                { std::lock_guard<std::mutex> l(m_); dialing_--; } cv_.notify_all(); refused(); throw;
            } catch (...) {
                { std::lock_guard<std::mutex> l(m_); dialing_--; failUntil_ = muxNowMs() + 1500; } cv_.notify_all(); throw;
            }
            {
                std::lock_guard<std::mutex> l(m_);
                dialing_--; refusals_ = 0;
                if (!closed_) list_.push_back(fresh);
            }
            cv_.notify_all();
            if (closed_) { fresh->kill("closed"); throw IoError("closed"); }
            best = fresh;
        } else if (grow) {
            background();
        }
        try { return best->openStream(udp, host, port); } catch (...) {}
    }
    throw IoError("mux: no usable session");
}

void MuxPool::killAll(const std::string& why) {
    std::vector<MuxSessionPtr> all;
    { std::lock_guard<std::mutex> l(m_); all.swap(list_); failUntil_ = 0; }
    for (auto& s : all) s->kill(why);
}

}  // namespace ajk
