// SOCKS5 and VLESS: one server connection per flow, no AJK encryption.
#pragma once
#include "ajk.h"

namespace ajk {

class RawTunnel : public Tunnel {
public:
    RawTunnel(SockPtr s, bool ws) : c_(std::move(s)), ws_(ws) {}
    ~RawTunnel() override { c_->close(); }
    void send(const uint8_t* d, size_t n) override {
        std::lock_guard<std::mutex> l(m_);
        Bytes out(head_); head_.clear();                 // VLESS request goes out with the first data
        if (udp_) out.insert(out.end(), {(uint8_t)(n >> 8), (uint8_t)n});   // VLESS UDP: length prefix
        out.insert(out.end(), d, d + n);
        put(2, out);
    }
    void sendEof() override { if (!ws_) c_->shutdownWrite(); }
    void awaitConnected() override {}                    // VLESS replies only with the first downlink data
    void close() override { c_->close(); }
    bool recv(Bytes& out) override {
        if (!udp_) return stream(out);
        while (true) {
            if (dg_.size() >= 2) {
                size_t n = (size_t)dg_[0] << 8 | dg_[1];
                if (dg_.size() >= n + 2) { out.assign(dg_.begin() + 2, dg_.begin() + 2 + n); dg_.erase(dg_.begin(), dg_.begin() + 2 + n); return true; }
            }
            Bytes more;
            if (!stream(more)) return false;
            dg_.insert(dg_.end(), more.begin(), more.end());
        }
    }
    bool stream(Bytes& out) {
        while (true) {
            if (!fill(out)) return false;
            if (!vless_) return true;
            in_.insert(in_.end(), out.begin(), out.end());
            if (in_.size() < 2 || in_.size() < 2u + in_[1]) continue;
            out.assign(in_.begin() + 2 + in_[1], in_.end());
            vless_ = false;
            if (!out.empty()) return true;
        }
    }
    void vless(const std::string& uuid, const std::string& host, int port, int cmd) {
        udp_ = cmd == 2;
        std::string hex;
        for (char c : uuid) if (c != '-') hex += c;
        if (hex.size() != 32 || hex.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos) throw IoError("VLESS secret must be a UUID");
        head_ = {0};
        for (int i = 0; i < 32; i += 2) head_.push_back((uint8_t)std::stoi(hex.substr(i, 2), nullptr, 16));
        head_.insert(head_.end(), {0, (uint8_t)cmd, (uint8_t)(port >> 8), (uint8_t)port});
        address(head_, host, 2, 3);
        vless_ = true;
        std::lock_guard<std::mutex> l(m_);
        put(2, head_); head_.clear();                    // sent at once: some targets speak first
    }
    static void address(Bytes& b, const std::string& host, uint8_t domain, uint8_t v6) {
        uint8_t a[16];
        if (host.find(':') != std::string::npos && ajkPton6(host.c_str(), a)) { b.push_back(v6); b.insert(b.end(), a, a + 16); return; }
        if (host.size() > 255) throw IoError("host name too long");
        b.push_back(domain); b.push_back((uint8_t)host.size()); b.insert(b.end(), host.begin(), host.end());
    }
private:
    void put(uint8_t op, const Bytes& d) {               // caller holds m_
        Bytes f;
        if (ws_) {
            size_t n = d.size();
            f.push_back(0x80 | op);
            if (n < 126) f.push_back(0x80 | (uint8_t)n);
            else if (n < 65536) f.insert(f.end(), {0xFE, (uint8_t)(n >> 8), (uint8_t)n});
            else { f.push_back(0xFF); for (int i = 7; i >= 0; i--) f.push_back((uint8_t)((uint64_t)n >> (8 * i))); }
            uint8_t k[4]; randomBytes(k, 4); f.insert(f.end(), k, k + 4);
            for (size_t i = 0; i < n; i++) f.push_back(d[i] ^ k[i % 4]);
        } else f = d;
        if (!c_->writeAll(f.data(), f.size())) throw IoError("connection closed");
    }
    bool fill(Bytes& out) {
        if (!ws_) {
            out.resize(16384);
            long n = c_->read(out.data(), out.size());
            if (n <= 0) return false;
            out.resize((size_t)n); return true;
        }
        while (true) {
            uint8_t h[8];
            if (!c_->readFully(h, 2)) return false;
            uint8_t op = h[0] & 15; uint64_t n = h[1] & 127;
            int ext = n == 126 ? 2 : n == 127 ? 8 : 0;
            if (ext) { if (!c_->readFully(h, ext)) return false; n = 0; for (int i = 0; i < ext; i++) n = n << 8 | h[i]; }
            if (n > (1u << 24)) return false;
            out.resize((size_t)n);
            if (n && !c_->readFully(out.data(), (size_t)n)) return false;
            if (op == 8) return false;
            if (op == 9) { std::lock_guard<std::mutex> l(m_); put(10, out); continue; }
            if (op != 10 && n) return true;
        }
    }
    SockPtr c_; bool ws_, vless_ = false, udp_ = false; Bytes head_, in_, dg_; std::mutex m_;
};

inline TunnelPtr openSocks5(const Profile& p, const std::string& host, int port) {
    std::string err;
    SockPtr s = tcpConnect(p.address, p.port, 15000, err);
    if (!s) throw IoError(err);
    auto wr = [&](const Bytes& b) { if (!s->writeAll(b.data(), b.size())) throw IoError("SOCKS5 closed"); };
    auto rd = [&](size_t n) { Bytes b(n); if (n && !s->readFully(b.data(), n)) throw IoError("SOCKS5 closed"); return b; };
    s->setReadTimeout(15000);
    bool auth = !p.secret.empty();
    wr({5, 1, (uint8_t)(auth ? 2 : 0)});
    if (rd(2)[1] != (auth ? 2 : 0)) throw IoError("SOCKS5 login method refused");
    if (auth) {
        size_t c = p.secret.find(':');
        std::string u = p.secret.substr(0, c), pw = c == std::string::npos ? "" : p.secret.substr(c + 1);
        Bytes a{1, (uint8_t)u.size()}; a.insert(a.end(), u.begin(), u.end());
        a.push_back((uint8_t)pw.size()); a.insert(a.end(), pw.begin(), pw.end());
        wr(a);
        if (rd(2)[1] != 0) throw IoError("SOCKS5 wrong user name or password");
    }
    Bytes q{5, 1, 0}; RawTunnel::address(q, host, 3, 4); q.push_back((uint8_t)(port >> 8)); q.push_back((uint8_t)port);
    wr(q);
    Bytes r = rd(4);
    if (r[1] != 0) throw IoError("SOCKS5 connect failed");
    size_t len = r[3] == 1 ? 4 : r[3] == 4 ? 16 : rd(1)[0];
    rd(len + 2);
    s->setReadTimeout(0);
    return std::make_shared<RawTunnel>(s, false);
}

}  // namespace ajk
