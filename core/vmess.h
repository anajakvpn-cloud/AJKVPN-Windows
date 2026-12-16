// VMess AEAD client (AES-128-GCM chunks). Port of V2Conn in core/V2ray.kt. Runs on a RawTunnel (TCP / TLS / WS / HTTPUpgrade).
#pragma once
#include "raw.h"
#include <ctime>
#include <openssl/evp.h>

namespace ajk {

class VmessTunnel : public Tunnel {
public:
    VmessTunnel(std::shared_ptr<RawTunnel> t, const std::string& uuid, const std::string& host, int port, int cmd)
        : t_(std::move(t)), udp_(cmd == 2), key_(rnd(16)), iv_(rnd(16)) {
        rkey_ = cut(sha256(key_), 16); riv_ = cut(sha256(iv_), 16);
        std::string hex; for (char c : uuid) if (c != '-') hex += c;
        if (hex.size() != 32 || hex.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos) throw IoError("VMess secret must be a UUID");
        Bytes id; for (int i = 0; i < 32; i += 2) id.push_back((uint8_t)std::stoi(hex.substr(i, 2), nullptr, 16));
        verify_ = rnd(1)[0];
        Bytes h{1}; add(h, iv_); add(h, key_);
        add(h, {verify_, 1, 3, 0, (uint8_t)cmd, (uint8_t)(port >> 8), (uint8_t)port});
        RawTunnel::address(h, host, 2, 3);
        uint32_t f = 0x811c9dc5u; for (uint8_t b : h) f = (f ^ b) * 16777619u;
        be(h, f, 4);

        Bytes seed = id; add(seed, str("c48619fe-8f02-49e0-b9e9-edf763e17e21"));
        Bytes cmdKey(16); unsigned n = 0;
        if (!EVP_Digest(seed.data(), seed.size(), cmdKey.data(), &n, EVP_md5(), nullptr)) throw IoError("MD5 unavailable");
        Bytes a; be(a, (uint64_t)std::time(nullptr), 8); add(a, rnd(4));
        uint32_t crc = 0xffffffffu;
        for (uint8_t b : a) { crc ^= b; for (int i = 0; i < 8; i++) crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1))); }
        be(a, ~crc, 4);
        Bytes auth = ecb(cut(kdf(cmdKey, {str("AES Auth ID Encryption")}), 16), a);
        Bytes nonce = rnd(8);
        auto k = [&](const char* label, size_t len) { return cut(kdf(cmdKey, {str(label), auth, nonce}), len); };
        Bytes len; be(len, h.size(), 2);
        Bytes out = auth;
        add(out, gcm(true, k("VMess Header AEAD Key_Length", 16), k("VMess Header AEAD Nonce_Length", 12), len, auth));
        add(out, nonce);
        add(out, gcm(true, k("VMess Header AEAD Key", 16), k("VMess Header AEAD Nonce", 12), h, auth));
        t_->send(out.data(), out.size());
    }
    void send(const uint8_t* d, size_t n) override {
        std::lock_guard<std::mutex> l(m_);
        Bytes out;
        size_t at = 0;
        do {
            size_t c = udp_ ? n : std::min<size_t>(n - at, 8192);
            Bytes part = gcm(true, key_, chunkIv(iv_, sent_++)  /* 16-bit counter wraps, as in V2Ray / Xray: a game passes 65536 packets in minutes */, Bytes(d + at, d + at + c), {});
            be(out, part.size(), 2); add(out, part);
            at += c;
        } while (at < n);
        t_->send(out.data(), out.size());
    }
    void sendEof() override { send(nullptr, 0); }            // empty chunk = end of stream
    void awaitConnected() override {}
    void close() override { t_->close(); }
    bool recv(Bytes& out) override {
        Bytes x;
        if (!started_) {
            auto k = [&](const char* label, const Bytes& base, size_t len) { return cut(kdf(base, {str(label)}), len); };
            if (!take(18, x)) return false;
            Bytes l = gcm(false, k("AEAD Resp Header Len Key", rkey_, 16), k("AEAD Resp Header Len IV", riv_, 12), x, {});
            if (!take(((size_t)l.at(0) << 8 | l.at(1)) + 16, x)) return false;
            Bytes h = gcm(false, k("AEAD Resp Header Key", rkey_, 16), k("AEAD Resp Header IV", riv_, 12), x, {});
            if (h.empty() || h[0] != verify_) throw IoError("Bad VMess response");
            started_ = true;
        }
        if (!take(2, x)) return false;
        if (!take((size_t)x[0] << 8 | x[1], x)) return false;
        out = gcm(false, rkey_, chunkIv(riv_, got_++), x, {});
        return !out.empty();
    }
private:
    static Bytes str(const char* s) { return Bytes(s, s + std::char_traits<char>::length(s)); }
    static Bytes rnd(size_t n) { Bytes b(n); randomBytes(b.data(), n); return b; }
    static Bytes cut(Bytes b, size_t n) { b.resize(n); return b; }
    static void add(Bytes& a, const Bytes& b) { a.insert(a.end(), b.begin(), b.end()); }
    static void be(Bytes& b, uint64_t v, int n) { for (int i = n - 1; i >= 0; i--) b.push_back((uint8_t)(v >> (8 * i))); }
    static Bytes chunkIv(const Bytes& base, unsigned n) { Bytes v = cut(base, 12); v[0] = (uint8_t)(n >> 8); v[1] = (uint8_t)n; return v; }
    // VMess AEAD KDF: HMAC nested inside HMAC, innermost keyed "VMess AEAD KDF"
    static Bytes nested(const std::vector<Bytes>& keys, size_t depth, const Bytes& m) {
        if (!depth) return sha256(m);
        Bytes k = keys[depth - 1];
        if (k.size() > 64) k = nested(keys, depth - 1, k);
        k.resize(64);
        Bytes in = k, out = k;
        for (auto& b : in) b ^= 0x36;
        for (auto& b : out) b ^= 0x5c;
        add(in, m); add(out, nested(keys, depth - 1, in));
        return nested(keys, depth - 1, out);
    }
    static Bytes kdf(const Bytes& key, const std::vector<Bytes>& path) {
        std::vector<Bytes> keys{str("VMess AEAD KDF")};
        keys.insert(keys.end(), path.begin(), path.end());
        return nested(keys, keys.size(), key);
    }
    using Ctx = std::unique_ptr<EVP_CIPHER_CTX, void (*)(EVP_CIPHER_CTX*)>;
    static Bytes ecb(const Bytes& key, const Bytes& in) {     // one 16-byte block
        Ctx c(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
        Bytes out(32); int n = 0;
        if (!EVP_EncryptInit_ex(c.get(), EVP_aes_128_ecb(), nullptr, key.data(), nullptr) || !EVP_CIPHER_CTX_set_padding(c.get(), 0)
            || !EVP_EncryptUpdate(c.get(), out.data(), &n, in.data(), (int)in.size())) throw IoError("AES failed");
        return cut(out, 16);
    }
    static Bytes gcm(bool enc, const Bytes& key, const Bytes& iv, const Bytes& in, const Bytes& aad) {
        if (!enc && in.size() < 16) throw IoError("VMess decrypt failed");
        Ctx c(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
        const size_t body = enc ? in.size() : in.size() - 16;
        Bytes out(body + 16); int n = 0, tail = 0;
        bool ok = EVP_CipherInit_ex(c.get(), EVP_aes_128_gcm(), nullptr, key.data(), iv.data(), enc ? 1 : 0) == 1;
        if (ok && !aad.empty()) ok = EVP_CipherUpdate(c.get(), nullptr, &n, aad.data(), (int)aad.size()) == 1;
        n = 0;
        if (ok && body) ok = EVP_CipherUpdate(c.get(), out.data(), &n, in.data(), (int)body) == 1;
        if (ok && !enc) ok = EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_GCM_SET_TAG, 16, (void*)(in.data() + body)) == 1;
        ok = ok && EVP_CipherFinal_ex(c.get(), out.data() + n, &tail) == 1;
        if (ok && enc) ok = EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_GCM_GET_TAG, 16, out.data() + body) == 1;
        if (!ok) throw IoError("VMess decrypt failed");
        out.resize(enc ? body + 16 : body);
        return out;
    }
    bool take(size_t n, Bytes& out) {
        while (in_.size() < n) { Bytes m; if (!t_->recv(m)) return false; in_.insert(in_.end(), m.begin(), m.end()); }
        out.assign(in_.begin(), in_.begin() + n); in_.erase(in_.begin(), in_.begin() + n);
        return true;
    }
    std::shared_ptr<RawTunnel> t_;
    bool udp_, started_ = false;
    Bytes key_, iv_, rkey_, riv_, in_;
    uint8_t verify_ = 0;
    unsigned sent_ = 0, got_ = 0;
    std::mutex m_;
};

}  // namespace ajk
