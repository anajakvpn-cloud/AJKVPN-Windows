// Xray XHTTP client for VLESS / VMess ("v2ray" type, net=xhttp). Port of core/V2XhttpStream.java of the Android app.
//   TLS   : HTTP/2 packet-up. GET {path}{sid} is the download, every upload packet is one POST {path}{sid}/{seq} (ALPN h2 needed).
//   plain : HTTP/1.1 stream-one. One chunked POST carries the upload, its chunked / raw response is the download.
//   Uploads move to a fresh connection before a server / CDN request limit is reached (one game packet = one POST, nginx closes
//   a connection after 1000 requests): the session id ties them together, so the tunnel and the server's UDP port stay the same.
// Presented as an ISock so the VLESS / VMess code (raw.h, vmess.h) runs on it like on TCP / WS / gRPC.
#include "net.h"
#include "stream.h"
#include "crypto.h"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <map>
#include <mutex>
#include <thread>
#include <vector>

namespace ajk {
namespace {

const char* UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

void hpInt(Bytes& b, size_t v, int prefixBits, int prefixSize) {
    const size_t max = ((size_t)1 << prefixSize) - 1;
    if (v < max) { b.push_back((uint8_t)(prefixBits | v)); return; }
    b.push_back((uint8_t)(prefixBits | max)); v -= max;
    while (v >= 128) { b.push_back((uint8_t)((v & 0x7f) | 0x80)); v >>= 7; }
    b.push_back((uint8_t)v);
}
void hpLit(Bytes& b, const std::string& name, const std::string& value) {     // literal without indexing, new name, no Huffman
    b.push_back(0x00); hpInt(b, name.size(), 0, 7); b.insert(b.end(), name.begin(), name.end());
    hpInt(b, value.size(), 0, 7); b.insert(b.end(), value.begin(), value.end());
}
void be32(Bytes& b, uint32_t v) { for (int i = 24; i >= 0; i -= 8) b.push_back((uint8_t)(v >> i)); }
uint32_t rd32(const uint8_t* p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
void h2frame(Bytes& out, uint8_t type, uint8_t flags, uint32_t sid, const uint8_t* d, size_t n) {
    out.push_back((uint8_t)(n >> 16)); out.push_back((uint8_t)(n >> 8)); out.push_back((uint8_t)n); out.push_back(type); out.push_back(flags);
    be32(out, sid & 0x7fffffff);
    if (n) out.insert(out.end(), d, d + n);
}

// ":status" from the first bytes of a HPACK block (static table 8..14 or literal); -1 if unknown
int statusOf(const uint8_t* p, size_t off, size_t end) {
    while (off < end && (p[off] & 0xE0) == 0x20) off++;                 // dynamic table size update
    if (off >= end) return -1;
    int c = p[off];
    if (c >= 0x88 && c <= 0x8e) { static const int st[] = {200, 204, 206, 304, 400, 404, 500}; return st[c - 0x88]; }
    if (((c & 0xC0) == 0x40 && (c & 0x3f) == 8) || ((c & 0xF0) == 0 && (c & 0x0f) == 8)) {
        if (off + 1 < end) {
            int l = p[off + 1];
            if (!(l & 0x80) && l == 3 && off + 5 <= end) { int v = 0; for (int i = 0; i < 3; i++) { char ch = (char)p[off + 2 + (size_t)i]; if (ch < '0' || ch > '9') return -1; v = v * 10 + (ch - '0'); } return v; }
        }
    }
    return -1;
}

std::string randomUuid() {
    uint8_t b[16]; randomBytes(b, 16);
    b[6] = (uint8_t)((b[6] & 0x0f) | 0x40); b[8] = (uint8_t)((b[8] & 0x3f) | 0x80);
    static const char* H = "0123456789abcdef"; std::string s;
    for (int i = 0; i < 16; i++) { if (i == 4 || i == 6 || i == 8 || i == 10) s += '-'; s += H[b[i] >> 4]; s += H[b[i] & 15]; }
    return s;
}

class V2Xhttp : public ISock, public std::enable_shared_from_this<V2Xhttp> {
public:
    ~V2Xhttp() override { close(); }

    static std::shared_ptr<V2Xhttp> open(const Profile& p) {
        std::string path = p.path.empty() ? "/" : p.path, query;
        size_t qi = path.find('?');
        if (qi != std::string::npos) { query = path.substr(qi); path = path.substr(0, qi); }
        if (path.empty() || path[0] != '/') path = "/" + path;
        if (path.back() != '/') path += "/";                            // Xray: "/xhttp" and "/xhttp/" are different routes there (404)
        std::string err;
        SockPtr raw = tcpConnect(p.address, p.port, 15000, err);
        if (!raw) throw IoError(err);
        auto x = std::shared_ptr<V2Xhttp>(new V2Xhttp());
        try {
            if (p.isTls()) {
                SockPtr s = tlsWrap(raw, p.serverName(), p.insecure, err, true);
                if (!s) throw IoError(err);
                x->s_ = s; x->h2_ = true; x->p_ = p;
                auto c = std::make_shared<Conn>(); c->s = s; c->down = true; x->up_ = c; x->conns_.push_back(c);
                x->path_ = path; x->query_ = query; x->sid_ = randomUuid();
                x->authority_ = p.hostHeader(); if (p.port != 443) x->authority_ += ":" + std::to_string(p.port);
                Bytes out = preface();
                Bytes hd = x->headers("GET", path + x->sid_ + query, nullptr, -1);
                h2frame(out, 1, 0x5, 1, hd.data(), hd.size());                          // END_HEADERS | END_STREAM
                if (!x->s_->writeAll(out.data(), out.size())) throw IoError("xhttp: connection closed");
                x->startReader(c);
                x->startUploader();
                // Xray starts uploading only after the download request got its response headers
                std::unique_lock<std::mutex> l(x->m_);
                bool got = x->cv_.wait_for(l, std::chrono::seconds(15), [&] { return x->getStatus_ >= 0 || !x->err_.empty() || x->eof_; });
                if (!x->err_.empty()) throw IoError(x->err_);
                if (!got) throw IoError("xhttp: no answer to the download request (server / CDN not routing this path, or no h2)");
                if (x->getStatus_ != 200) throw IoError("xhttp download request refused: HTTP " + (x->getStatus_ > 0 ? std::to_string(x->getStatus_) : std::string("?")));
            } else {
                x->s_ = raw; x->h2_ = false;
                std::string req = "POST " + path + query + " HTTP/1.1\r\nHost: " + p.hostHeader() + "\r\nUser-Agent: Mozilla/5.0\r\n" +
                                  "Content-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n";
                if (!x->s_->writeAll((const uint8_t*)req.data(), req.size())) throw IoError("xhttp: connection closed");
                x->s_->setReadTimeout(15000);
                std::string head;
                if (!readHttpHead(*x->s_, head)) throw IoError("xhttp: server closed the connection (wrong path?)");
                x->s_->setReadTimeout(0);
                std::string status = httpStatusLine(head);
                if (status.find(" 200") == std::string::npos) throw IoError("xhttp refused: " + status);
                std::string low = head; for (auto& c : low) c = (char)tolower((unsigned char)c);
                x->chunked_ = low.find("transfer-encoding: chunked") != std::string::npos;
                x->startReader(nullptr);
            }
        } catch (...) { x->close(); throw; }
        return x;
    }

    long read(uint8_t* buf, size_t n) override {
        std::unique_lock<std::mutex> l(m_);
        while (curOff_ >= cur_.size()) {
            if (inbox_.empty()) {
                if (closed_) return -1;
                if (eof_) { if (!err_.empty()) return -1; return 0; }
                if (timeoutMs_ > 0) { if (cv_.wait_for(l, std::chrono::milliseconds(timeoutMs_)) == std::cv_status::timeout && inbox_.empty() && !eof_) return -1; }
                else cv_.wait(l);
                continue;
            }
            cur_ = std::move(inbox_.front()); inbox_.pop_front(); curOff_ = 0;
            cv_.notify_all();
        }
        size_t k = std::min(n, cur_.size() - curOff_);
        memcpy(buf, cur_.data() + curOff_, k); curOff_ += k;
        return (long)k;
    }

    bool writeAll(const uint8_t* d, size_t n) override {
        if (closed_ || (eof_ && !err_.empty())) return false;
        if (!n) return true;
        try {
            if (h2_) {                                                  // queued: the uploader thread sends it at once, or merged if all slots are busy
                std::unique_lock<std::mutex> l(fcm_);
                if (!fc_.wait_for(l, std::chrono::seconds(30), [&] { return stopped() || outq_.size() < MAX_QUEUED; }) || stopped()) return false;
                outq_.insert(outq_.end(), d, d + n);
                l.unlock(); fc_.notify_all();
                return true;
            }
            char hex[24]; snprintf(hex, sizeof hex, "%zx\r\n", n);
            Bytes f(hex, hex + strlen(hex)); f.insert(f.end(), d, d + n); f.push_back('\r'); f.push_back('\n');
            std::lock_guard<std::mutex> l(w_);
            return s_->writeAll(f.data(), f.size());
        } catch (const IoError&) { return false; }
    }
    void shutdownWrite() override {}
    void setReadTimeout(int ms) override { timeoutMs_ = ms; }
    void close() override {
        if (h2_ && !closed_) {                                          // what was written just before goes out first
            std::unique_lock<std::mutex> l(fcm_);
            if (!outq_.empty()) fc_.wait_for(l, std::chrono::milliseconds(300), [&] { return stopped() || outq_.empty(); });
        }
        bool exp = false;
        if (!closed_.compare_exchange_strong(exp, true)) return;
        // never wait for a writer that is stuck on a dead path: closing the socket is what frees it
        if (!h2_ && s_ && w_.try_lock()) { const char* e = "0\r\n\r\n"; s_->writeAll((const uint8_t*)e, 5); w_.unlock(); }
        if (s_) s_->close();
        std::vector<ConnPtr> all;
        { std::lock_guard<std::mutex> l(fcm_); all = conns_; }
        for (auto& c : all) c->s->close();
        { std::lock_guard<std::mutex> l(m_); eof_ = true; }
        cv_.notify_all(); fc_.notify_all();
    }

private:
    V2Xhttp() {}
    SockPtr s_; bool h2_ = false, chunked_ = false;
    std::string path_, query_, sid_, authority_;
    std::mutex m_, w_, fcm_;
    std::condition_variable cv_, fc_;
    std::deque<Bytes> inbox_; Bytes cur_; size_t curOff_ = 0;
    bool eof_ = false; std::string err_; int getStatus_ = -1;
    std::atomic<bool> closed_{false};
    std::atomic<int> timeoutMs_{0};
    // HTTP/2. One connection carries the download (GET) and the first uploads, later uploads use their own connections.
    struct Packet { uint64_t seq = 0; Bytes d; int tries = 0; };
    struct Conn {
        SockPtr s; bool down = false;                                   // down: this one carries the download
        std::mutex w;                                                   // one frame group at a time
        // below: guarded by fcm_
        long long window = 65535; int maxInflight = 16, requests = 0;
        uint32_t nextStream = 3; std::map<uint32_t, Packet> inflight;
        bool away = false, dead = false;                                // GOAWAY received / connection gone
        bool usable() const { return !away && !dead && requests < HARD_LIMIT; }
    };
    using ConnPtr = std::shared_ptr<Conn>;
    static constexpr int SOFT_LIMIT = 500, HARD_LIMIT = 900;            // requests: prepare the next connection / stop using this one
    static constexpr size_t MAX_QUEUED = 262144, MAX_POST = 32768;
    Profile p_;
    ConnPtr up_, spare_; std::vector<ConnPtr> conns_;
    std::deque<Packet> retry_; Bytes outq_; uint64_t seq_ = 0;
    bool dialing_ = false; int dialFails_ = 0;
    std::atomic<bool> failed_{false};

    bool stopped() const { return closed_ || failed_; }
    static Bytes preface() {
        Bytes out; const char* pre = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        out.insert(out.end(), pre, pre + 24);
        const uint8_t st[] = {0, 2, 0, 0, 0, 0, 0, 4, 0, 0x40, 0, 0};                  // ENABLE_PUSH=0, INITIAL_WINDOW_SIZE=4MB
        h2frame(out, 4, 0, 0, st, sizeof st);
        const uint8_t wu[] = {0, 0x40, 0, 0};                                           // connection window +4MB
        h2frame(out, 8, 0, 0, wu, 4);
        return out;
    }

    Bytes headers(const std::string& method, const std::string& pathq, const char* contentType, long len) {
        Bytes b;
        hpLit(b, ":method", method); hpLit(b, ":scheme", "https"); hpLit(b, ":path", pathq); hpLit(b, ":authority", authority_);
        if (contentType) hpLit(b, "content-type", contentType);
        if (len >= 0) hpLit(b, "content-length", std::to_string(len));
        hpLit(b, "user-agent", UA);
        uint8_t r[2]; randomBytes(r, 2);
        size_t pad = 100 + (((size_t)r[0] << 8 | r[1]) % 901);                                  // Xray default xPaddingBytes 100-1000
        hpLit(b, "referer", "https://" + authority_ + pathq + (pathq.find('?') != std::string::npos ? "&" : "?") + "x_padding=" + std::string(pad, 'X'));
        return b;
    }

    // One upload packet = one POST {path}{sid}/{seq}, answers are not awaited. While every slot is busy new data is merged
    // into the next packet, so a game on a slow link sends fewer, larger POSTs instead of waiting in line.
    void startUploader() {
        auto self = std::static_pointer_cast<V2Xhttp>(shared_from_this());
        std::thread([self] { try { self->uploadLoop(); } catch (const std::exception& e) { self->failWith(e.what()); } }).detach();
    }
    void uploadLoop() {
        while (true) {
            ConnPtr c; Packet k; uint32_t sid = 0;
            {
                std::unique_lock<std::mutex> l(fcm_);
                fc_.wait(l, [&] { return stopped() || !outq_.empty() || !retry_.empty(); });
                if (stopped()) return;
                size_t len = 0;
                const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(20);
                while (true) {
                    if (stopped()) return;
                    len = retry_.empty() ? std::min(outq_.size(), MAX_POST) : retry_.front().d.size();   // may change while waiting
                    if (spare_ && spare_->dead) spare_.reset();
                    if (!up_->usable() || up_->requests >= SOFT_LIMIT) {
                        if (spare_) { ConnPtr old = up_; up_ = spare_; spare_.reset(); retire(old); }
                        else dialSpare();
                    }
                    if (up_->usable() && (int)up_->inflight.size() < up_->maxInflight && up_->window >= (long long)len) break;
                    if (fc_.wait_until(l, end) == std::cv_status::timeout) throw IoError("xhttp upload stall");
                }
                if (!retry_.empty()) { k = std::move(retry_.front()); retry_.pop_front(); }
                else { k.seq = seq_++; k.d.assign(outq_.begin(), outq_.begin() + (long)len); outq_.erase(outq_.begin(), outq_.begin() + (long)len); }
                k.tries++;
                c = up_; sid = c->nextStream; c->nextStream += 2; c->requests++; c->window -= (long long)len;
                c->inflight[sid] = k;
            }
            fc_.notify_all();                                                                    // room in outq_
            Bytes out, hd = headers("POST", path_ + sid_ + "/" + std::to_string(k.seq) + query_, "application/octet-stream", (long)k.d.size());
            h2frame(out, 1, 0x4, sid, hd.data(), hd.size());
            for (size_t pos = 0; pos < k.d.size();) { size_t n = std::min<size_t>(16384, k.d.size() - pos); h2frame(out, 0, pos + n >= k.d.size() ? 1 : 0, sid, k.d.data() + pos, n); pos += n; }
            bool ok; { std::lock_guard<std::mutex> l(c->w); ok = c->s->writeAll(out.data(), out.size()); }
            if (!ok) c->s->close();                                                              // its reader ends and hands the packets back
        }
    }
    // caller holds fcm_. An upload connection that is not used any more closes after its last answer.
    void retire(const ConnPtr& c) { if (!c->down && c != up_ && c != spare_ && c->inflight.empty()) c->s->close(); }
    // caller holds fcm_. The next upload connection is opened in the background: packets keep flowing on the current one meanwhile.
    void dialSpare() {
        if (dialing_) return;
        dialing_ = true;
        auto self = std::static_pointer_cast<V2Xhttp>(shared_from_this());
        const int wait = dialFails_ ? 500 : 0;
        std::thread([self, wait] {
            if (wait) std::this_thread::sleep_for(std::chrono::milliseconds(wait));
            std::string err; SockPtr s;
            if (!self->stopped()) s = tcpConnect(self->p_.address, self->p_.port, 8000, err);
            if (s) s = tlsWrap(s, self->p_.serverName(), self->p_.insecure, err, true);
            Bytes pre = preface();
            if (s && !s->writeAll(pre.data(), pre.size())) { s->close(); s.reset(); }
            ConnPtr c;
            {
                std::lock_guard<std::mutex> l(self->fcm_);
                self->dialing_ = false;
                if (s && !self->stopped()) { c = std::make_shared<Conn>(); c->s = s; c->nextStream = 1; self->spare_ = c; self->conns_.push_back(c); self->dialFails_ = 0; }
                else { if (s) s->close(); self->dialFails_++; }
            }
            if (c) self->startReader(c);
            self->fc_.notify_all();
        }).detach();
    }
    // caller holds fcm_. Packets the server did not take (GOAWAY, connection lost) are sent again in order; a packet that did
    // arrive is recognised by its number and dropped by the server.
    void handBack(const ConnPtr& c, uint32_t above) {
        for (auto it = c->inflight.upper_bound(above); it != c->inflight.end(); it = c->inflight.erase(it)) {
            if (it->second.tries >= 4) throw IoError("xhttp upload refused");
            auto at = std::find_if(retry_.begin(), retry_.end(), [&](const Packet& x) { return x.seq > it->second.seq; });
            retry_.insert(at, std::move(it->second));
        }
    }
    void sendRaw(const ConnPtr& c, const Bytes& f) { std::lock_guard<std::mutex> l(c->w); if (!closed_) c->s->writeAll(f.data(), f.size()); }
    void release(const ConnPtr& c, uint32_t sid) { { std::lock_guard<std::mutex> l(fcm_); c->inflight.erase(sid); retire(c); } fc_.notify_all(); }
    void failWith(const std::string& why) {
        { std::lock_guard<std::mutex> l(m_); if (err_.empty() && !closed_) err_ = why; eof_ = true; }
        { std::lock_guard<std::mutex> l(fcm_); failed_ = true; }
        cv_.notify_all(); fc_.notify_all();
    }
    void deliver(Bytes&& d) { { std::lock_guard<std::mutex> l(m_); inbox_.push_back(std::move(d)); } cv_.notify_all(); }
    void finishDown() { { std::lock_guard<std::mutex> l(m_); eof_ = true; } cv_.notify_all(); fc_.notify_all(); }
    void startReader(ConnPtr c) {
        auto self = std::static_pointer_cast<V2Xhttp>(shared_from_this());
        std::thread([self, c] { if (c) self->readLoopH2(c); else self->readLoopH1(); }).detach();
    }

    void windowUpdate(const ConnPtr& c, uint32_t sid, long long inc) { Bytes f; Bytes p; be32(p, (uint32_t)inc); h2frame(f, 8, 0, sid, p.data(), 4); sendRaw(c, f); }

    void readLoopH2(ConnPtr c) {
        try {
            long long pendingConn = 0, pendingStrm = 0;          // received, not yet given back as window
            auto flushWindows = [&](bool force) {
                if (pendingConn >= 262144 || (force && pendingConn > 0)) { windowUpdate(c, 0, pendingConn); pendingConn = 0; }
                if (pendingStrm >= 262144 || (force && pendingStrm > 0)) { windowUpdate(c, 1, pendingStrm); pendingStrm = 0; }
            };
            while (!closed_) {
                uint8_t h[9];
                if (!c->s->readFully(h, 9)) break;
                size_t len = (size_t)h[0] << 16 | (size_t)h[1] << 8 | h[2];
                uint8_t type = h[3], flags = h[4]; uint32_t sid = rd32(h + 5) & 0x7fffffff;
                const bool get = c->down && sid == 1;                                          // the download stream
                if (len > (1u << 20)) throw IoError("xhttp: oversized frame");
                Bytes pl(len);
                if (len && !c->s->readFully(pl.data(), len)) break;
                switch (type) {
                    case 0x0: {                                                                // DATA
                        if (len) {
                            size_t off = 0, pad = 0;
                            if (flags & 0x8) { if (!len) break; pad = pl[0]; off = 1; }
                            if (off + pad > len) throw IoError("xhttp: bad padding");
                            size_t dl = len - off - pad;
                            pendingConn += (long long)len;
                            if (get) { if (dl) deliver(Bytes(pl.begin() + (long)off, pl.begin() + (long)(off + dl))); pendingStrm += (long long)len; }
                            flushWindows(false);
                        }
                        if (get) { if (flags & 1) { flushWindows(true); finishDown(); return; } }
                        else if (flags & 1) release(c, sid);
                        break;
                    }
                    case 0x1: {                                                                // HEADERS
                        size_t off = 0, end = len;
                        if ((flags & 0x8) && len > 0) { end -= pl[0]; off = 1; }
                        if (flags & 0x20) off += 5;
                        int st = statusOf(pl.data(), off, end);
                        if (get) {
                            { std::lock_guard<std::mutex> l(m_); if (getStatus_ < 0) getStatus_ = st > 0 ? st : 0; }
                            cv_.notify_all();
                            if (flags & 1) { finishDown(); return; }
                        } else {
                            if (st > 0 && st != 200) throw IoError("xhttp upload refused: HTTP " + std::to_string(st));
                            if (flags & 1) release(c, sid);
                        }
                        break;
                    }
                    case 0x4:                                                                  // SETTINGS
                        if (!(flags & 1)) {
                            for (size_t i = 0; i + 6 <= pl.size(); i += 6) {
                                int id = pl[i] << 8 | pl[i + 1]; long long val = rd32(pl.data() + i + 2);
                                if (id == 0x3) { std::lock_guard<std::mutex> l(fcm_); c->maxInflight = (int)std::max<long long>(1, std::min<long long>(16, val - (c->down ? 1 : 0))); fc_.notify_all(); }
                            }
                            Bytes ack; h2frame(ack, 4, 1, 0, nullptr, 0); sendRaw(c, ack);
                        }
                        break;
                    case 0x6: if (!(flags & 1)) { Bytes f; h2frame(f, 6, 1, 0, pl.data(), pl.size()); sendRaw(c, f); } break;   // PING
                    case 0x7: {                                                                // GOAWAY: request limit / restart. Running streams
                        std::lock_guard<std::mutex> l(fcm_);                                     // (the download too) go on, uploads move to a new connection.
                        c->away = true;
                        handBack(c, pl.size() >= 4 ? rd32(pl.data()) & 0x7fffffff : 0);
                        if (c == up_ && !spare_) dialSpare();
                        retire(c); fc_.notify_all();
                        break;
                    }
                    case 0x8: if (pl.size() >= 4) { long long inc = rd32(pl.data()) & 0x7fffffff; if (sid == 0) { std::lock_guard<std::mutex> l(fcm_); c->window += inc; fc_.notify_all(); } } break;
                    case 0x3: {
                        uint32_t code = pl.size() >= 4 ? rd32(pl.data()) : 0xffffffffu;
                        if (!get && code == 0) { release(c, sid); break; }
                        if (!get && code == 7) {                                               // REFUSED_STREAM: not processed, safe to send again
                            std::lock_guard<std::mutex> l(fcm_);
                            auto it = c->inflight.find(sid);
                            if (it != c->inflight.end() && it->second.tries < 4) {
                                Packet k = std::move(it->second); c->inflight.erase(it);
                                retry_.insert(std::find_if(retry_.begin(), retry_.end(), [&](const Packet& x) { return x.seq > k.seq; }), std::move(k));
                            }
                            fc_.notify_all(); break;
                        }
                        throw IoError("xhttp rst_stream " + std::to_string((int)code) + " on stream " + std::to_string(sid));
                    }
                    default: break;
                }
            }
            if (c->down) { finishDown(); return; }
            // an upload connection ended (limit, idle timeout): its unanswered packets go out on the next one
            std::lock_guard<std::mutex> l(fcm_);
            c->dead = true; c->s->close();
            conns_.erase(std::remove(conns_.begin(), conns_.end(), c), conns_.end());
            if (!stopped()) handBack(c, 0);
            fc_.notify_all();
        } catch (const std::exception& e) { failWith(e.what()); }
    }

    void readLoopH1() {
        try {
            Bytes buf(65536); size_t pos = 0, len = 0;
            auto fill = [&]() -> bool { long r = s_->read(buf.data(), buf.size()); if (r <= 0) return false; pos = 0; len = (size_t)r; return true; };
            auto byte = [&]() -> int { if (pos == len && !fill()) return -1; return buf[pos++]; };
            auto line = [&](std::string& l) { l.clear(); while (true) { int c = byte(); if (c < 0) return false; if (c == '\n') return true; if (c != '\r') l.push_back((char)c); if (l.size() > 4096) return false; } };
            if (!chunked_) {
                while (!closed_) { if (pos == len && !fill()) break; deliver(Bytes(buf.begin() + (long)pos, buf.begin() + (long)len)); pos = len; }
                finishDown(); return;
            }
            std::string l;
            while (!closed_) {
                if (!line(l)) break;
                if (l.empty()) continue;
                size_t sc = l.find(';'); if (sc != std::string::npos) l.resize(sc);
                unsigned long sz; try { sz = std::stoul(l, nullptr, 16); } catch (...) { throw IoError("xhttp bad chunk"); }
                if (sz == 0) { while (line(l) && !l.empty()) {} break; }
                Bytes data(sz); size_t got = 0;
                while (got < sz) { if (pos == len && !fill()) throw IoError("xhttp: connection closed"); size_t k = std::min(sz - got, len - pos); memcpy(data.data() + got, buf.data() + pos, k); pos += k; got += k; }
                byte(); byte();                                                                 // CRLF
                deliver(std::move(data));
            }
            finishDown();
        } catch (const std::exception& e) { failWith(e.what()); }
    }
};

}  // namespace

SockPtr openV2Xhttp(const Profile& p) {
    auto x = V2Xhttp::open(p);
    return x;
}

}  // namespace ajk
