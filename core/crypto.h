// AJK crypto primitives: SHA-256, HMAC-SHA256, HKDF-SHA256, ChaCha20-Poly1305 (RFC 8439).
// Portable C++17, no dependencies. Mirrors core/ChaCha20Poly1305.java and AjkChannel.java.
#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace ajk {

using Bytes = std::vector<uint8_t>;

Bytes sha256(const uint8_t* d, size_t n);
inline Bytes sha256(const Bytes& b) { return sha256(b.data(), b.size()); }
Bytes hmacSha256(const Bytes& key, const uint8_t* d, size_t n);
inline Bytes hmacSha256(const Bytes& key, const Bytes& d) { return hmacSha256(key, d.data(), d.size()); }
// HKDF-SHA256 (RFC 5869), a single 32-byte output block.
Bytes hkdf32(const Bytes& ikm, const Bytes& salt, const std::string& info);

Bytes sha1(const uint8_t* d, size_t n);
std::string base64Encode(const uint8_t* d, size_t n);
inline std::string base64Encode(const Bytes& b) { return base64Encode(b.data(), b.size()); }
bool base64Decode(const std::string& s, Bytes& out);   // accepts standard and url-safe, padding optional
std::string base64UrlEncode(const Bytes& b);
void randomBytes(uint8_t* p, size_t n);

class ChaCha20Poly1305 {
public:
    static constexpr size_t TAG = 16;
    explicit ChaCha20Poly1305(const Bytes& key32);
    // Nonce = 64-bit little-endian counter followed by 4 zero bytes. Returns ciphertext || tag.
    Bytes seal(uint64_t counter, const uint8_t* in, size_t len) const;
    // Input is ciphertext || tag. Returns false when authentication fails.
    bool open(uint64_t counter, const uint8_t* in, size_t len, Bytes& out) const;
private:
    uint32_t key_[8];
    uint8_t raw_[32];
    void block(uint64_t counter, uint32_t blockCounter, uint8_t out64[64]) const;
    void xorStream(uint64_t counter, uint32_t startBlock, const uint8_t* in, uint8_t* out, size_t len) const;
};

// ChaCha20-Poly1305 (RFC 8439) with associated data and an explicit 12-byte nonce (Noise / VDNS). Returns ciphertext || tag.
Bytes chachaPolySeal(const uint8_t key[32], const uint8_t nonce[12], const uint8_t* aad, size_t aadLen, const uint8_t* in, size_t n);
bool chachaPolyOpen(const uint8_t key[32], const uint8_t nonce[12], const uint8_t* aad, size_t aadLen, const uint8_t* in, size_t n, Bytes& out);

// X25519 (RFC 7748), BLAKE2s-256 and HMAC-BLAKE2s for the VDNS Noise_NK handshake (core/vaycrypto.cpp).
void x25519(const uint8_t k[32], const uint8_t u[32], uint8_t out[32]);
void x25519Public(const uint8_t priv[32], uint8_t out[32]);
Bytes blake2s(const Bytes& a, const Bytes& b = Bytes());
Bytes hmacBlake2s(const Bytes& key, const Bytes& data);

}  // namespace ajk
