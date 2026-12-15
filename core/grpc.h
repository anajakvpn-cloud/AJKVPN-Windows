// gRPC ("gun": /Service/Tun, Hunk{bytes data=1}) over one HTTP/2 stream, h2 (TLS) or h2c. Port of core/GrpcStream.java.
#pragma once
#include "net.h"
#include "stream.h"
#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <mutex>

namespace ajk {

class GrpcSock : public ISock {
public:
    GrpcSock(SockPtr s, const Profile& p) : s_(std::move(s)) {
        std::string path = p.path;
        while (!path.empty() && path.back() == '/') path.pop_back();
        if (path.empty()) path = "//Tun";
        else {
            if (path[0] != '/') path = "/" + path;
            std::string low = path; for (auto& c : low) c = (char)tolower((unsigned char)c);
            auto ends = [&low](const std::string& e) { return low.size() >= e.size() && low.compare(low.size() - e.size(), e.size(), e) == 0; };
            if (!ends("/tun") && !ends("/tunmulti")) path += "/Tun";
        }
        std::string authority = p.hostHeader();
        if (p.port != (p.isTls() ? 443 : 80)) authority += ":" + std::to_string(p.port);
        const char* preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        if (!s_->writeAll((const uint8_t*)preface, 24)) throw IoError("gRPC: connection closed");
        frame(4, 0, 0, {0, 4, 0, 0x40, 0, 0});                     // our stream window: 4 MB
        window(0, (4u << 20) - 65535);
        Bytes h{0x83, (uint8_t)(p.isTls() ? 0x87 : 0x86)};         // :method POST, :scheme
        lit(h, ":path", path); lit(h, ":authority", authority);
        lit(h, "content-type", "application/grpc"); lit(h, "te", "trailers"); lit(h, "user-agent", "grpc-java-ajk/1.0");
        frame(1, 4, 1, h);                                         // END_HEADERS
    }
    ~GrpcSock() override { s_->close(); }

    long read(uint8_t* buf, size_t n) override {
        while (off_ >= out_.size()) { out_.clear(); off_ = 0; if (!pump()) { stop(); return 0; } }
        size_t k = std::min(n, out_.size() - off_);
        memcpy(buf, out_.data() + off_, k); off_ += k;
        return (long)k;
    }
    bool writeAll(const uint8_t* d, size_t n) override {
        std::lock_guard<std::mutex> one(send_);
        while (n) {
            const size_t c = std::min<size_t>(n, 16000);
            Bytes pb{0x0a};
            for (size_t v = c;; v >>= 7) { pb.push_back((uint8_t)((v & 127) | (v > 127 ? 128 : 0))); if (v <= 127) break; }
            pb.insert(pb.end(), d, d + c);
            Bytes msg{0}; be(msg, (uint32_t)pb.size()); msg.insert(msg.end(), pb.begin(), pb.end());
            {
                std::unique_lock<std::mutex> l(fc_);
                if (!cv_.wait_for(l, std::chrono::seconds(30), [&] { return dead_ || (conn_ >= (long long)msg.size() && strm_ >= (long long)msg.size()); }) || dead_) return false;
                conn_ -= (long long)msg.size(); strm_ -= (long long)msg.size();
            }
            if (!frame(0, 0, 1, msg)) return false;
            d += c; n -= c;
        }
        return true;
    }
    void shutdownWrite() override { frame(0, 1, 1, {}); }
    void close() override { stop(); s_->close(); }
    void setReadTimeout(int ms) override { s_->setReadTimeout(ms); }
private:
    static void be(Bytes& b, uint32_t v) { for (int i = 24; i >= 0; i -= 8) b.push_back((uint8_t)(v >> i)); }
    static uint32_t u32(const uint8_t* p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
    static void str(Bytes& b, const std::string& s) {           // HPACK string, no Huffman
        size_t n = s.size();
        if (n < 127) b.push_back((uint8_t)n);
        else { b.push_back(127); for (n -= 127; n >= 128; n >>= 7) b.push_back((uint8_t)((n & 127) | 128)); b.push_back((uint8_t)n); }
        b.insert(b.end(), s.begin(), s.end());
    }
    static void lit(Bytes& b, const std::string& k, const std::string& v) { b.push_back(0); str(b, k); str(b, v); }
    bool frame(uint8_t type, uint8_t flags, uint32_t id, const Bytes& d) {
        Bytes f{(uint8_t)(d.size() >> 16), (uint8_t)(d.size() >> 8), (uint8_t)d.size(), type, flags};
        be(f, id); f.insert(f.end(), d.begin(), d.end());
        std::lock_guard<std::mutex> l(w_);
        return s_->writeAll(f.data(), f.size());
    }
    void window(uint32_t id, uint32_t inc) { Bytes b; be(b, inc); frame(8, 0, id, b); }
    void stop() { { std::lock_guard<std::mutex> l(fc_); dead_ = true; } cv_.notify_all(); }
    bool pump() {                                               // one HTTP/2 frame; false = end of stream
        uint8_t h[9];
        if (!s_->readFully(h, 9)) return false;
        const size_t n = (size_t)h[0] << 16 | (size_t)h[1] << 8 | h[2];
        const uint8_t type = h[3], flags = h[4];
        const uint32_t id = u32(h + 5) & 0x7fffffff;
        if (n > (1u << 20)) return false;
        Bytes d(n);
        if (n && !s_->readFully(d.data(), n)) return false;
        if (type == 0) {
            if (n) { window(0, (uint32_t)n); window(1, (uint32_t)n); }
            size_t a = 0, b = n;
            if (flags & 8) { if (!n || (size_t)d[0] + 1 > n) return false; a = 1; b = n - d[0]; }
            msg_.insert(msg_.end(), d.begin() + a, d.begin() + b);
            while (msg_.size() >= 5) {
                const size_t len = u32(msg_.data() + 1);
                if (msg_[0] != 0 || len > (4u << 20)) return false;       // compressed or absurd
                if (msg_.size() < 5 + len) break;
                size_t i = 5; const size_t end = 5 + len;
                while (i < end && msg_[i] == 0x0a) {
                    size_t v = 0; int shift = 0; i++;
                    while (i < end && shift < 28) { uint8_t c = msg_[i++]; v |= (size_t)(c & 127) << shift; shift += 7; if (!(c & 128)) break; }
                    if (v > end - i) return false;
                    out_.insert(out_.end(), msg_.begin() + i, msg_.begin() + i + v); i += v;
                }
                msg_.erase(msg_.begin(), msg_.begin() + end);
            }
            return !(flags & 1) || !out_.empty();
        }
        if (type == 4 && !(flags & 1)) {
            { std::lock_guard<std::mutex> l(fc_);
              for (size_t i = 0; i + 6 <= n; i += 6) if (d[i] == 0 && d[i + 1] == 4) { long long w = u32(d.data() + i + 2); strm_ += w - initial_; initial_ = w; } }
            cv_.notify_all(); frame(4, 1, 0, {});
        } else if (type == 8 && n == 4) {
            { std::lock_guard<std::mutex> l(fc_); (id ? strm_ : conn_) += u32(d.data()) & 0x7fffffff; }
            cv_.notify_all();
        } else if (type == 6 && !(flags & 1)) frame(6, 1, 0, d);
        else if (type == 3 || type == 7 || (type == 1 && (flags & 1))) return false;
        return true;
    }
    SockPtr s_;
    std::mutex w_, send_, fc_;
    std::condition_variable cv_;
    long long conn_ = 65535, strm_ = 65535, initial_ = 65535;
    bool dead_ = false;
    Bytes msg_, out_;
    size_t off_ = 0;
};

// the AJK channel wants an IStream
class SockStream : public IStream {
public:
    explicit SockStream(SockPtr s) : s_(std::move(s)) {}
    bool readExact(uint8_t* b, size_t n) override { return s_->readFully(b, n); }
    void write(const uint8_t* d, size_t n) override { if (!s_->writeAll(d, n)) throw IoError("gRPC: connection closed"); }
    void close() override { s_->close(); }
private:
    SockPtr s_;
};

inline SockPtr openGrpc(const Profile& p) {
    std::string err;
    SockPtr s = tcpConnect(p.address, p.port, 15000, err);
    if (s && p.isTls()) s = tlsWrap(s, p.serverName(), p.insecure, err, true);
    if (!s) throw IoError(err);
    return std::make_shared<GrpcSock>(s, p);
}

}  // namespace ajk
