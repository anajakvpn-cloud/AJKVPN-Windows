// XHTTP transport client. Wire format matches ajk/transport.py (XHTTPClientStream):
//   downlink  GET  <path>/<sid>          -> one chunked 200 response that carries the server -> client bytes
//   uplink    POST <path>/<sid>/<seq>    -> sequential bodies (one keep-alive connection, each answered 200)
// <sid> = 16 hex chars chosen by the client. Optional TLS (security=tls). No proxy/payload (WS + None only).
#include "net.h"
#include "stream.h"
#include "crypto.h"
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <mutex>
#include <thread>

namespace ajk {
namespace {

const size_t MAX_BUF = 1 << 20;          // downlink backpressure
const size_t MAX_BATCH = 262144;         // uplink: small writes are merged up to this size
const size_t MAX_QUEUE = 32;             // uplink: writes waiting for the POST loop

// Small read buffer so chunk framing is not read one byte at a time (important with TLS).
class BufReader {
public:
    explicit BufReader(SockPtr s) : s_(std::move(s)), buf_(65536) {}
    int readByte() {
        if (pos_ == len_ && !fill()) return -1;
        return buf_[pos_++];
    }
    bool readN(uint8_t* out, size_t n) {
        while (n) {
            if (pos_ == len_ && !fill()) return false;
            size_t k = std::min(n, len_ - pos_);
            memcpy(out, buf_.data() + pos_, k); pos_ += k; out += k; n -= k;
        }
        return true;
    }
    bool readLine(std::string& line) {      // up to CRLF, without it
        line.clear();
        while (true) {
            int c = readByte();
            if (c < 0) return false;
            if (c == '\n') return true;
            if (c != '\r') line.push_back((char)c);
            if (line.size() > 4096) return false;
        }
    }
    // body bytes for a response with Content-Length n (or nothing)
    bool skip(size_t n) { uint8_t t[1024]; while (n) { size_t k = std::min(n, sizeof t); if (!readN(t, k)) return false; n -= k; } return true; }
private:
    bool fill() { long r = s_->read(buf_.data(), buf_.size()); if (r <= 0) return false; pos_ = 0; len_ = (size_t)r; return true; }
    SockPtr s_; Bytes buf_; size_t pos_ = 0, len_ = 0;
};

std::string hexId() {
    uint8_t b[8]; randomBytes(b, 8);
    static const char* H = "0123456789abcdef"; std::string s;
    for (uint8_t c : b) { s += H[c >> 4]; s += H[c & 15]; }
    return s;
}

class XhttpStream : public IStream {
public:
    explicit XhttpStream(const Profile& p) : p_(p), sid_(hexId()) {
        base_ = p_.path;
        while (!base_.empty() && base_.back() == '/') base_.pop_back();
        host_ = p_.hostHeader();
        down_ = std::thread([this] { downLoop(); });
        up_ = std::thread([this] { upLoop(); });
    }
    ~XhttpStream() override {
        close();
        if (down_.joinable()) down_.join();
        if (up_.joinable()) up_.join();
    }

    bool readExact(uint8_t* b, size_t n) override {
        std::unique_lock<std::mutex> lk(mu_);
        while (buf_.size() - off_ < n) {
            if (eof_ || closed_) break;
            cv_.wait(lk);
        }
        if (buf_.size() - off_ < n) {
            if (!err_.empty() && !closed_) throw IoError(err_);
            return false;
        }
        memcpy(b, buf_.data() + off_, n); off_ += n;
        if (off_ == buf_.size()) { buf_.clear(); off_ = 0; }
        else if (off_ > (1u << 20)) { buf_.erase(buf_.begin(), buf_.begin() + (long)off_); off_ = 0; }
        room_.notify_all();
        return true;
    }

    void write(const uint8_t* d, size_t n) override {
        if (!n) return;
        std::unique_lock<std::mutex> lk(mu_);
        while (upq_.size() >= MAX_QUEUE && !closed_ && !(eof_ && !err_.empty())) room_.wait(lk);
        if (closed_ || (eof_ && !err_.empty())) throw IoError(err_.empty() ? "connection closed" : err_);
        upq_.emplace_back(d, d + n);
        cv_.notify_all();
    }

    void close() override {
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (closeReq_) return;
            closeReq_ = true;
            upq_.emplace_back();                 // empty entry = "flush, then stop"
            cv_.notify_all();
        }
        // let the uplink flush what is pending (3 s at most), then cut everything
        {
            std::unique_lock<std::mutex> lk(mu_);
            cv_.wait_for(lk, std::chrono::seconds(3), [this] { return upDone_; });
            closed_ = true;
            cv_.notify_all(); room_.notify_all();
        }
        SockPtr a, b;
        { std::lock_guard<std::mutex> lk(sockMu_); a = downSock_; b = upSock_; }
        if (a) a->close();
        if (b) b->close();
    }

private:
    Profile p_;
    std::string sid_, base_, host_;
    std::thread down_, up_;
    std::mutex mu_, sockMu_;
    std::condition_variable cv_, room_;
    Bytes buf_; size_t off_ = 0;
    std::deque<Bytes> upq_;
    bool eof_ = false, closeReq_ = false, upDone_ = false;
    std::atomic<bool> closed_{false};
    std::string err_;
    SockPtr downSock_, upSock_;

    void fail(const std::string& why) {
        std::lock_guard<std::mutex> lk(mu_);
        if (err_.empty() && !closed_) err_ = why;
        eof_ = true;
        cv_.notify_all(); room_.notify_all();
    }

    SockPtr dial(bool down, std::string& err) {
        SockPtr raw = tcpConnect(p_.address, p_.port, 10000, err);
        if (!raw) return nullptr;
        SockPtr s = raw;
        if (p_.isTls()) { s = tlsWrap(raw, p_.serverName(), p_.insecure, err); if (!s) return nullptr; }
        std::lock_guard<std::mutex> lk(sockMu_);
        if (closed_) { s->close(); err = "closed"; return nullptr; }
        (down ? downSock_ : upSock_) = s;
        return s;
    }

    void downLoop() {
        try {
            std::string err;
            SockPtr s = dial(true, err);
            if (!s) { fail(err.empty() ? "XHTTP: cannot connect" : err); return; }
            std::string req = "GET " + base_ + "/" + sid_ + " HTTP/1.1\r\nHost: " + host_ +
                              "\r\nAccept: */*\r\nUser-Agent: Mozilla/5.0\r\nCache-Control: no-store\r\n\r\n";
            if (!s->writeAll((const uint8_t*)req.data(), req.size())) { fail("XHTTP downlink: connection closed"); return; }
            s->setReadTimeout(15000);
            std::string head;
            if (!readHttpHead(*s, head)) { fail("XHTTP downlink: server closed the connection (wrong path, or not an AJK XHTTP inbound?)"); return; }
            s->setReadTimeout(0);
            if (httpStatusLine(head).find(" 200") == std::string::npos) { fail("XHTTP downlink refused: " + httpStatusLine(head)); return; }
            BufReader r(s);
            std::string line;
            while (true) {
                if (!r.readLine(line)) break;
                size_t semi = line.find(';'); if (semi != std::string::npos) line.resize(semi);
                unsigned long size = 0;
                try { size = std::stoul(line, nullptr, 16); } catch (...) { fail("XHTTP downlink: bad chunk size"); return; }
                if (size == 0) break;
                Bytes data(size);
                uint8_t crlf[2];
                if (!r.readN(data.data(), size) || !r.readN(crlf, 2)) break;
                std::unique_lock<std::mutex> lk(mu_);
                buf_.insert(buf_.end(), data.begin(), data.end());
                cv_.notify_all();
                while (buf_.size() - off_ > MAX_BUF && !closed_) room_.wait(lk);
                if (closed_) break;
            }
        } catch (const std::exception& e) { fail(e.what()); return; }
        std::lock_guard<std::mutex> lk(mu_);
        eof_ = true; cv_.notify_all(); room_.notify_all();
    }

    void upLoop() {
        auto finish = [this] { std::lock_guard<std::mutex> lk(mu_); upDone_ = true; cv_.notify_all(); };
        try {
            std::string err;
            SockPtr s = dial(false, err);
            if (!s) { fail(err.empty() ? "XHTTP: cannot connect" : err); finish(); return; }
            auto r = std::make_unique<BufReader>(s);
            unsigned long long seq = 0;
            bool closing = false, lastOne = false;                   // lastOne: the server ends this connection after its answer
            // nginx / a CDN closes a connection after N requests (nginx: 1000) and a game needs that many in a few minutes:
            // go on over a new connection, the session id in the path keeps the tunnel (and the game's UDP port) the same
            auto redial = [&]() -> bool {
                s->close(); s = dial(false, err);
                if (!s) return false;
                r = std::make_unique<BufReader>(s); lastOne = false;
                return true;
            };
            while (!closing) {
                Bytes data;
                {
                    std::unique_lock<std::mutex> lk(mu_);
                    cv_.wait(lk, [this] { return !upq_.empty() || closed_; });
                    if (closed_ && upq_.empty()) break;
                    data = std::move(upq_.front()); upq_.pop_front();
                    if (data.empty()) break;                         // close marker
                    while (!upq_.empty() && data.size() < MAX_BATCH) {   // batch small writes
                        if (upq_.front().empty()) { closing = true; upq_.pop_front(); break; }
                        data.insert(data.end(), upq_.front().begin(), upq_.front().end()); upq_.pop_front();
                    }
                    room_.notify_all();
                }
                std::string head = "POST " + base_ + "/" + sid_ + "/" + std::to_string(seq) + " HTTP/1.1\r\nHost: " + host_ +
                                   "\r\nContent-Type: application/octet-stream\r\nContent-Length: " + std::to_string(data.size()) + "\r\n\r\n";
                Bytes req(head.begin(), head.end()); req.insert(req.end(), data.begin(), data.end());
                if (lastOne && !redial()) { fail(err.empty() ? "XHTTP uplink: connection closed" : err); break; }
                if (!s->writeAll(req.data(), req.size())) { fail("XHTTP uplink: connection closed"); break; }
                seq++;
                // answer: status line + headers (read with a 60 s patience), then drop the body
                std::string line, status; long clen = 0; bool first = true;
                s->setReadTimeout(60000);
                bool ok = true;
                while (true) {
                    if (!r->readLine(line)) { ok = false; break; }
                    if (first) { status = line; first = false; continue; }
                    if (line.empty()) break;
                    std::string low = line; for (auto& c : low) c = (char)tolower((unsigned char)c);
                    if (low.compare(0, 15, "content-length:") == 0) clen = atol(line.c_str() + 15);
                    if (low.compare(0, 11, "connection:") == 0 && low.find("close") != std::string::npos) lastOne = true;
                }
                s->setReadTimeout(0);
                if (!ok) { fail("XHTTP uplink: server did not answer"); break; }
                if (status.find(" 200") == std::string::npos) { fail("XHTTP uplink refused: " + status); break; }
                if (clen > 0 && !r->skip((size_t)clen)) { fail("XHTTP uplink: connection closed"); break; }
            }
        } catch (const std::exception& e) { fail(e.what()); }
        finish();
    }
};

}  // namespace

StreamPtr openXhttp(const Profile& p) { return std::make_shared<XhttpStream>(p); }

}  // namespace ajk

namespace ajk {
namespace {
class UpgradeStream : public IStream {
public:
    explicit UpgradeStream(SockPtr s) : s_(std::move(s)) {}
    bool readExact(uint8_t* b, size_t n) override { return s_->readFully(b, n); }
    void write(const uint8_t* d, size_t n) override {
        std::lock_guard<std::mutex> l(m_);
        if (!s_->writeAll(d, n)) throw IoError("httpupgrade closed");
    }
    void close() override { s_->close(); }
private:
    SockPtr s_; std::mutex m_;
};
}  // namespace

std::shared_ptr<ISock> upgradeSock(const Profile& p) {
    std::string err;
    SockPtr s = tcpConnect(p.address, p.port, 15000, err);
    if (s && p.isTls()) s = tlsWrap(s, p.serverName(), p.insecure, err);
    if (!s) throw IoError(err);
    std::string path = p.path.empty() || p.path[0] != '/' ? "/" + p.path : p.path;
    std::string req = "GET " + path + " HTTP/1.1\r\nHost: " + p.hostHeader() +
        "\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nUser-Agent: Mozilla/5.0\r\n\r\n";
    std::string head;
    s->setReadTimeout(15000);
    if (!s->writeAll((const uint8_t*)req.data(), req.size()) || !readHttpHead(*s, head)) throw IoError("httpupgrade: no answer");
    std::string status = httpStatusLine(head);
    if (status.find(" 101") == std::string::npos) throw IoError("httpupgrade refused: " + status);
    s->setReadTimeout(0);
    return s;
}
StreamPtr openHttpUpgrade(const Profile& p) { return std::make_shared<UpgradeStream>(upgradeSock(p)); }
}  // namespace ajk
