#include <openssl/evp.h>
#include "crypto.h"
#include <algorithm>
#include <cstring>
#include <random>

#if defined(_WIN32)
  #define WIN32_LEAN_AND_MEAN
  #define NOMINMAX
  #include <windows.h>
  #include <bcrypt.h>
#else
  #include <fcntl.h>
  #include <unistd.h>
#endif

namespace ajk {

void randomBytes(uint8_t* p, size_t n) {
#if defined(_WIN32)
    if (BCryptGenRandom(nullptr, p, (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0) return;
#else
    int fd = ::open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        size_t got = 0;
        while (got < n) { ssize_t r = ::read(fd, p + got, n - got); if (r <= 0) break; got += (size_t)r; }
        ::close(fd);
        if (got == n) return;
    }
#endif
    std::random_device rd;
    for (size_t i = 0; i < n; i++) p[i] = (uint8_t)rd();
}

// ------------------------------------------------------------------ SHA-256
namespace {
inline uint32_t rotr(uint32_t x, int c) { return (x >> c) | (x << (32 - c)); }
const uint32_t K256[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};

struct Sha256 {
    uint32_t h[8]; uint64_t total = 0; uint8_t buf[64]; size_t fill = 0;
    Sha256() {
        const uint32_t init[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
        memcpy(h, init, sizeof h);
    }
    void compress(const uint8_t* p) {
        uint32_t w[64];
        for (int i = 0; i < 16; i++) w[i] = (uint32_t)p[i*4] << 24 | (uint32_t)p[i*4+1] << 16 | (uint32_t)p[i*4+2] << 8 | p[i*4+3];
        for (int i = 16; i < 64; i++) {
            uint32_t s0 = rotr(w[i-15], 7) ^ rotr(w[i-15], 18) ^ (w[i-15] >> 3);
            uint32_t s1 = rotr(w[i-2], 17) ^ rotr(w[i-2], 19) ^ (w[i-2] >> 10);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }
        uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
        for (int i = 0; i < 64; i++) {
            uint32_t S1 = rotr(e,6) ^ rotr(e,11) ^ rotr(e,25);
            uint32_t ch = (e & f) ^ (~e & g);
            uint32_t t1 = hh + S1 + ch + K256[i] + w[i];
            uint32_t S0 = rotr(a,2) ^ rotr(a,13) ^ rotr(a,22);
            uint32_t mj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + mj;
            hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
    }
    void update(const uint8_t* d, size_t n) {
        total += n;
        while (n > 0) {
            size_t k = std::min(n, (size_t)64 - fill);
            memcpy(buf + fill, d, k); fill += k; d += k; n -= k;
            if (fill == 64) { compress(buf); fill = 0; }
        }
    }
    Bytes finish() {
        uint64_t bits = total * 8;
        uint8_t pad = 0x80; update(&pad, 1);
        uint8_t z = 0; while (fill != 56) update(&z, 1);
        uint8_t len[8]; for (int i = 0; i < 8; i++) len[i] = (uint8_t)(bits >> (56 - 8 * i));
        update(len, 8);
        Bytes out(32);
        for (int i = 0; i < 8; i++) { out[i*4]=(uint8_t)(h[i]>>24); out[i*4+1]=(uint8_t)(h[i]>>16); out[i*4+2]=(uint8_t)(h[i]>>8); out[i*4+3]=(uint8_t)h[i]; }
        return out;
    }
};
}  // namespace

Bytes sha256(const uint8_t* d, size_t n) { Sha256 s; s.update(d, n); return s.finish(); }

Bytes hmacSha256(const Bytes& keyIn, const uint8_t* d, size_t n) {
    Bytes key = keyIn;
    if (key.empty()) key.assign(1, 0);             // Java's SecretKeySpec rejects empty keys; the client uses one zero byte
    if (key.size() > 64) key = sha256(key);
    key.resize(64, 0);
    Bytes ipad(64), opad(64);
    for (int i = 0; i < 64; i++) { ipad[i] = key[i] ^ 0x36; opad[i] = key[i] ^ 0x5c; }
    Sha256 in; in.update(ipad.data(), 64); in.update(d, n);
    Bytes ih = in.finish();
    Sha256 out; out.update(opad.data(), 64); out.update(ih.data(), ih.size());
    return out.finish();
}

Bytes hkdf32(const Bytes& ikm, const Bytes& salt, const std::string& info) {
    Bytes prk = hmacSha256(salt, ikm);
    Bytes in(info.begin(), info.end());
    in.push_back(1);
    return hmacSha256(prk, in);
}

// ------------------------------------------------------------------ SHA-1 (WebSocket accept key only)
Bytes sha1(const uint8_t* data, size_t n) {
    uint32_t h0=0x67452301,h1=0xEFCDAB89,h2=0x98BADCFE,h3=0x10325476,h4=0xC3D2E1F0;
    Bytes m(data, data + n);
    uint64_t bits = (uint64_t)n * 8;
    m.push_back(0x80);
    while (m.size() % 64 != 56) m.push_back(0);
    for (int i = 7; i >= 0; i--) m.push_back((uint8_t)(bits >> (8 * i)));
    auto rotl = [](uint32_t x, int c) { return (x << c) | (x >> (32 - c)); };
    for (size_t off = 0; off < m.size(); off += 64) {
        uint32_t w[80];
        for (int i = 0; i < 16; i++) w[i] = (uint32_t)m[off+i*4] << 24 | (uint32_t)m[off+i*4+1] << 16 | (uint32_t)m[off+i*4+2] << 8 | m[off+i*4+3];
        for (int i = 16; i < 80; i++) w[i] = rotl(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1);
        uint32_t a=h0,b=h1,c=h2,d=h3,e=h4;
        for (int i = 0; i < 80; i++) {
            uint32_t f, k;
            if (i < 20) { f = (b & c) | (~b & d); k = 0x5A827999; }
            else if (i < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1; }
            else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC; }
            else { f = b ^ c ^ d; k = 0xCA62C1D6; }
            uint32_t t = rotl(a, 5) + f + e + k + w[i];
            e = d; d = c; c = rotl(b, 30); b = a; a = t;
        }
        h0+=a; h1+=b; h2+=c; h3+=d; h4+=e;
    }
    Bytes out(20);
    uint32_t hs[5] = {h0,h1,h2,h3,h4};
    for (int i = 0; i < 5; i++) { out[i*4]=(uint8_t)(hs[i]>>24); out[i*4+1]=(uint8_t)(hs[i]>>16); out[i*4+2]=(uint8_t)(hs[i]>>8); out[i*4+3]=(uint8_t)hs[i]; }
    return out;
}

// ------------------------------------------------------------------ base64
std::string base64Encode(const uint8_t* d, size_t n) {
    static const char* T = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string s; s.reserve((n + 2) / 3 * 4);
    for (size_t i = 0; i < n; i += 3) {
        uint32_t b0 = d[i], b1 = i + 1 < n ? d[i+1] : 0, b2 = i + 2 < n ? d[i+2] : 0;
        s += T[b0 >> 2]; s += T[((b0 & 3) << 4) | (b1 >> 4)];
        s += i + 1 < n ? T[((b1 & 15) << 2) | (b2 >> 6)] : '=';
        s += i + 2 < n ? T[b2 & 63] : '=';
    }
    return s;
}

std::string base64UrlEncode(const Bytes& b) {
    std::string s = base64Encode(b);
    for (auto& c : s) { if (c == '+') c = '-'; else if (c == '/') c = '_'; }
    while (!s.empty() && s.back() == '=') s.pop_back();
    return s;
}

bool base64Decode(const std::string& in, Bytes& out) {
    out.clear();
    uint32_t buf = 0; int bits = 0;
    for (char ch : in) {
        int v;
        if (ch >= 'A' && ch <= 'Z') v = ch - 'A';
        else if (ch >= 'a' && ch <= 'z') v = ch - 'a' + 26;
        else if (ch >= '0' && ch <= '9') v = ch - '0' + 52;
        else if (ch == '+' || ch == '-') v = 62;
        else if (ch == '/' || ch == '_') v = 63;
        else if (ch == '=' || ch == '\r' || ch == '\n' || ch == ' ' || ch == '\t') continue;
        else return false;
        buf = (buf << 6) | (uint32_t)v; bits += 6;
        if (bits >= 8) { bits -= 8; out.push_back((uint8_t)((buf >> bits) & 0xff)); }
    }
    return true;
}

// ------------------------------------------------------------------ ChaCha20-Poly1305
namespace {
inline uint32_t le32(const uint8_t* p) { return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
inline uint32_t rotl32(uint32_t v, int c) { return (v << c) | (v >> (32 - c)); }
inline void qr(uint32_t* x, int a, int b, int c, int d) {
    x[a] += x[b]; x[d] = rotl32(x[d] ^ x[a], 16);
    x[c] += x[d]; x[b] = rotl32(x[b] ^ x[c], 12);
    x[a] += x[b]; x[d] = rotl32(x[d] ^ x[a], 8);
    x[c] += x[d]; x[b] = rotl32(x[b] ^ x[c], 7);
}

// Poly1305 (donna-style, 26-bit limbs)
struct Poly1305 {
    uint32_t r[5], h[5], pad[4]; uint8_t buf[16]; size_t fill = 0;
    explicit Poly1305(const uint8_t k[32]) {
        r[0] = (le32(k + 0)) & 0x3ffffff;
        r[1] = (le32(k + 3) >> 2) & 0x3ffff03;
        r[2] = (le32(k + 6) >> 4) & 0x3ffc0ff;
        r[3] = (le32(k + 9) >> 6) & 0x3f03fff;
        r[4] = (le32(k + 12) >> 8) & 0x00fffff;
        for (int i = 0; i < 5; i++) h[i] = 0;
        for (int i = 0; i < 4; i++) pad[i] = le32(k + 16 + 4 * i);
    }
    void blocks(const uint8_t* m, size_t n, uint32_t hibit) {
        const uint32_t r0=r[0], r1=r[1], r2=r[2], r3=r[3], r4=r[4];
        const uint32_t s1=r1*5, s2=r2*5, s3=r3*5, s4=r4*5;
        uint32_t h0=h[0],h1=h[1],h2=h[2],h3=h[3],h4=h[4];
        while (n >= 16) {
            h0 += (le32(m + 0)) & 0x3ffffff;
            h1 += (le32(m + 3) >> 2) & 0x3ffffff;
            h2 += (le32(m + 6) >> 4) & 0x3ffffff;
            h3 += (le32(m + 9) >> 6) & 0x3ffffff;
            h4 += (le32(m + 12) >> 8) | hibit;
            uint64_t d0 = (uint64_t)h0*r0 + (uint64_t)h1*s4 + (uint64_t)h2*s3 + (uint64_t)h3*s2 + (uint64_t)h4*s1;
            uint64_t d1 = (uint64_t)h0*r1 + (uint64_t)h1*r0 + (uint64_t)h2*s4 + (uint64_t)h3*s3 + (uint64_t)h4*s2;
            uint64_t d2 = (uint64_t)h0*r2 + (uint64_t)h1*r1 + (uint64_t)h2*r0 + (uint64_t)h3*s4 + (uint64_t)h4*s3;
            uint64_t d3 = (uint64_t)h0*r3 + (uint64_t)h1*r2 + (uint64_t)h2*r1 + (uint64_t)h3*r0 + (uint64_t)h4*s4;
            uint64_t d4 = (uint64_t)h0*r4 + (uint64_t)h1*r3 + (uint64_t)h2*r2 + (uint64_t)h3*r1 + (uint64_t)h4*r0;
            uint32_t c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffff;
            d1 += c; c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffff;
            d2 += c; c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffff;
            d3 += c; c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffff;
            d4 += c; c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffff;
            h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff; h1 += c;
            m += 16; n -= 16;
        }
        h[0]=h0; h[1]=h1; h[2]=h2; h[3]=h3; h[4]=h4;
    }
    void update(const uint8_t* m, size_t n) {
        if (fill) {
            size_t k = std::min(n, (size_t)16 - fill);
            memcpy(buf + fill, m, k); fill += k; m += k; n -= k;
            if (fill < 16) return;
            blocks(buf, 16, 1 << 24); fill = 0;
        }
        size_t full = n & ~(size_t)15;
        if (full) { blocks(m, full, 1 << 24); m += full; n -= full; }
        if (n) { memcpy(buf, m, n); fill = n; }
    }
    void finish(uint8_t tag[16]) {
        if (fill) {
            buf[fill++] = 1;
            while (fill < 16) buf[fill++] = 0;
            blocks(buf, 16, 0);
        }
        uint32_t h0=h[0],h1=h[1],h2=h[2],h3=h[3],h4=h[4];
        uint32_t c = h1 >> 26; h1 &= 0x3ffffff; h2 += c;
        c = h2 >> 26; h2 &= 0x3ffffff; h3 += c;
        c = h3 >> 26; h3 &= 0x3ffffff; h4 += c;
        c = h4 >> 26; h4 &= 0x3ffffff; h0 += c * 5;
        c = h0 >> 26; h0 &= 0x3ffffff; h1 += c;
        uint32_t g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffff;
        uint32_t g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffff;
        uint32_t g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffff;
        uint32_t g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffff;
        uint32_t g4 = h4 + c - (1u << 26);
        uint32_t mask = (g4 >> 31) - 1;
        g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
        mask = ~mask;
        h0 = (h0 & mask) | g0; h1 = (h1 & mask) | g1; h2 = (h2 & mask) | g2; h3 = (h3 & mask) | g3; h4 = (h4 & mask) | g4;
        uint32_t f0 = (h0 | (h1 << 26));
        uint32_t f1 = ((h1 >> 6) | (h2 << 20));
        uint32_t f2 = ((h2 >> 12) | (h3 << 14));
        uint32_t f3 = ((h3 >> 18) | (h4 << 8));
        uint64_t f = (uint64_t)f0 + pad[0]; f0 = (uint32_t)f;
        f = (uint64_t)f1 + pad[1] + (f >> 32); f1 = (uint32_t)f;
        f = (uint64_t)f2 + pad[2] + (f >> 32); f2 = (uint32_t)f;
        f = (uint64_t)f3 + pad[3] + (f >> 32); f3 = (uint32_t)f;
        uint32_t o[4] = {f0, f1, f2, f3};
        for (int i = 0; i < 4; i++) { tag[i*4]=(uint8_t)o[i]; tag[i*4+1]=(uint8_t)(o[i]>>8); tag[i*4+2]=(uint8_t)(o[i]>>16); tag[i*4+3]=(uint8_t)(o[i]>>24); }
    }
};

// RFC 8439 tag input with empty AAD: ciphertext | pad16 | le64(0) | le64(len)
void polyTag(const uint8_t otk[32], const uint8_t* ct, size_t n, uint8_t tag[16]) {
    Poly1305 p(otk);
    p.update(ct, n);
    static const uint8_t zeros[16] = {0};
    if (n % 16) p.update(zeros, 16 - n % 16);
    uint8_t lens[16] = {0};
    for (int i = 0; i < 8; i++) lens[8 + i] = (uint8_t)((uint64_t)n >> (8 * i));
    p.update(lens, 16);
    p.finish(tag);
}
}  // namespace

// ------------------------------------------------------------------ OpenSSL fast path
// Every byte of every AJK transport goes through ChaCha20-Poly1305. OpenSSL's version is assembly (AVX2 / AVX-512 / NEON),
// several times faster than the portable C below, which was the CPU ceiling of a single fast download. Output is identical
// (RFC 8439); the portable code stays as the fallback and for the self-test.
namespace {
bool evpSeal(const uint8_t key[32], const uint8_t nonce[12], const uint8_t* aad, size_t al, const uint8_t* in, size_t n, uint8_t* out) {
    EVP_CIPHER_CTX* c = EVP_CIPHER_CTX_new();
    if (!c) return false;
    int len = 0; bool ok =
        EVP_EncryptInit_ex(c, EVP_chacha20_poly1305(), nullptr, nullptr, nullptr) == 1 &&
        EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr) == 1 &&
        EVP_EncryptInit_ex(c, nullptr, nullptr, key, nonce) == 1 &&
        (al == 0 || EVP_EncryptUpdate(c, nullptr, &len, aad, (int)al) == 1) &&
        (n == 0 || EVP_EncryptUpdate(c, out, &len, in, (int)n) == 1) &&
        EVP_EncryptFinal_ex(c, out + n, &len) == 1 &&
        EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_GET_TAG, 16, out + n) == 1;
    EVP_CIPHER_CTX_free(c);
    return ok;
}
// 1 = authentic, 0 = bad tag, -1 = OpenSSL trouble (use the portable code)
int evpOpen(const uint8_t key[32], const uint8_t nonce[12], const uint8_t* aad, size_t al, const uint8_t* in, size_t n, const uint8_t tag[16], uint8_t* out) {
    EVP_CIPHER_CTX* c = EVP_CIPHER_CTX_new();
    if (!c) return -1;
    int len = 0; int r = -1;
    if (EVP_DecryptInit_ex(c, EVP_chacha20_poly1305(), nullptr, nullptr, nullptr) == 1 &&
        EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr) == 1 &&
        EVP_DecryptInit_ex(c, nullptr, nullptr, key, nonce) == 1 &&
        (al == 0 || EVP_DecryptUpdate(c, nullptr, &len, aad, (int)al) == 1) &&
        (n == 0 || EVP_DecryptUpdate(c, out, &len, in, (int)n) == 1) &&
        EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_TAG, 16, (void*)tag) == 1)
        r = EVP_DecryptFinal_ex(c, out + n, &len) == 1 ? 1 : 0;
    EVP_CIPHER_CTX_free(c);
    return r;
}
}  // namespace

ChaCha20Poly1305::ChaCha20Poly1305(const Bytes& k) {
    uint8_t kk[32] = {0};
    memcpy(kk, k.data(), std::min<size_t>(32, k.size()));
    for (int i = 0; i < 8; i++) key_[i] = le32(kk + i * 4);
    memcpy(raw_, kk, 32);
}

void ChaCha20Poly1305::block(uint64_t counter, uint32_t bc, uint8_t out[64]) const {
    uint32_t s[16] = {0x61707865, 0x3320646e, 0x79622d32, 0x6b206574};
    memcpy(s + 4, key_, 32);
    s[12] = bc; s[13] = (uint32_t)counter; s[14] = (uint32_t)(counter >> 32); s[15] = 0;
    uint32_t x[16]; memcpy(x, s, 64);
    for (int i = 0; i < 10; i++) {
        qr(x,0,4,8,12); qr(x,1,5,9,13); qr(x,2,6,10,14); qr(x,3,7,11,15);
        qr(x,0,5,10,15); qr(x,1,6,11,12); qr(x,2,7,8,13); qr(x,3,4,9,14);
    }
    for (int i = 0; i < 16; i++) {
        uint32_t v = x[i] + s[i];
        out[i*4]=(uint8_t)v; out[i*4+1]=(uint8_t)(v>>8); out[i*4+2]=(uint8_t)(v>>16); out[i*4+3]=(uint8_t)(v>>24);
    }
}

void ChaCha20Poly1305::xorStream(uint64_t counter, uint32_t startBlock, const uint8_t* in, uint8_t* out, size_t len) const {
    uint8_t ks[64];
    uint32_t bc = startBlock;
    for (size_t pos = 0; pos < len; pos += 64, bc++) {
        block(counter, bc, ks);
        size_t n = std::min<size_t>(64, len - pos);
        for (size_t i = 0; i < n; i++) out[pos + i] = in[pos + i] ^ ks[i];
    }
}

Bytes ChaCha20Poly1305::seal(uint64_t counter, const uint8_t* in, size_t len) const {
    Bytes out(len + TAG);
    uint8_t nonce[12] = {0};
    for (int i = 0; i < 8; i++) nonce[i] = (uint8_t)(counter >> (8 * i));
    if (len <= 0x7fffffff && evpSeal(raw_, nonce, nullptr, 0, in, len, out.data())) return out;
    uint8_t blk[64]; block(counter, 0, blk);
    if (len) xorStream(counter, 1, in, out.data(), len);
    polyTag(blk, out.data(), len, out.data() + len);
    return out;
}

bool ChaCha20Poly1305::open(uint64_t counter, const uint8_t* in, size_t len, Bytes& out) const {
    if (len < TAG) return false;
    size_t n = len - TAG;
    {
        uint8_t nonce[12] = {0};
        for (int i = 0; i < 8; i++) nonce[i] = (uint8_t)(counter >> (8 * i));
        Bytes tmp(n + 16);
        int r = n <= 0x7fffffff ? evpOpen(raw_, nonce, nullptr, 0, in, n, in + n, tmp.data()) : -1;
        if (r == 1) { tmp.resize(n); out.swap(tmp); return true; }
        if (r == 0) return false;
    }
    uint8_t blk[64]; block(counter, 0, blk);
    uint8_t tag[16]; polyTag(blk, in, n, tag);
    uint8_t diff = 0;
    for (size_t i = 0; i < TAG; i++) diff |= tag[i] ^ in[n + i];
    if (diff) return false;
    out.resize(n);
    if (n) xorStream(counter, 1, in, out.data(), n);
    return true;
}

// ------------------------------------------------------------------ ChaCha20-Poly1305 with AAD + 12-byte nonce (RFC 8439)
namespace {
void chachaBlock12(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter, uint8_t out[64]) {
    uint32_t s[16] = {0x61707865, 0x3320646e, 0x79622d32, 0x6b206574};
    for (int i = 0; i < 8; i++) s[4 + i] = le32(key + 4 * i);
    s[12] = counter;
    for (int i = 0; i < 3; i++) s[13 + i] = le32(nonce + 4 * i);
    uint32_t x[16]; memcpy(x, s, 64);
    for (int i = 0; i < 10; i++) {
        qr(x,0,4,8,12); qr(x,1,5,9,13); qr(x,2,6,10,14); qr(x,3,7,11,15);
        qr(x,0,5,10,15); qr(x,1,6,11,12); qr(x,2,7,8,13); qr(x,3,4,9,14);
    }
    for (int i = 0; i < 16; i++) {
        uint32_t v = x[i] + s[i];
        out[i*4]=(uint8_t)v; out[i*4+1]=(uint8_t)(v>>8); out[i*4+2]=(uint8_t)(v>>16); out[i*4+3]=(uint8_t)(v>>24);
    }
}
void chachaXor12(const uint8_t key[32], const uint8_t nonce[12], const uint8_t* in, uint8_t* out, size_t len) {
    uint8_t ks[64]; uint32_t bc = 1;
    for (size_t pos = 0; pos < len; pos += 64, bc++) {
        chachaBlock12(key, nonce, bc, ks);
        const size_t n = std::min<size_t>(64, len - pos);
        for (size_t i = 0; i < n; i++) out[pos + i] = in[pos + i] ^ ks[i];
    }
}
void aeadTag(const uint8_t otk[32], const uint8_t* aad, size_t al, const uint8_t* ct, size_t n, uint8_t tag[16]) {
    static const uint8_t zeros[16] = {0};
    Poly1305 p(otk);
    p.update(aad, al);
    if (al % 16) p.update(zeros, 16 - al % 16);
    p.update(ct, n);
    if (n % 16) p.update(zeros, 16 - n % 16);
    uint8_t lens[16];
    for (int i = 0; i < 8; i++) { lens[i] = (uint8_t)((uint64_t)al >> (8 * i)); lens[8 + i] = (uint8_t)((uint64_t)n >> (8 * i)); }
    p.update(lens, 16);
    p.finish(tag);
}
}  // namespace

Bytes chachaPolySeal(const uint8_t key[32], const uint8_t nonce[12], const uint8_t* aad, size_t al, const uint8_t* in, size_t n) {
    Bytes out(n + 16);
    if (n <= 0x7fffffff && evpSeal(key, nonce, aad, al, in, n, out.data())) return out;
    uint8_t blk[64]; chachaBlock12(key, nonce, 0, blk);
    if (n) chachaXor12(key, nonce, in, out.data(), n);
    aeadTag(blk, aad, al, out.data(), n, out.data() + n);
    return out;
}

bool chachaPolyOpen(const uint8_t key[32], const uint8_t nonce[12], const uint8_t* aad, size_t al, const uint8_t* in, size_t len, Bytes& out) {
    if (len < 16) return false;
    const size_t n = len - 16;
    {
        Bytes tmp(n + 16);
        int r = n <= 0x7fffffff ? evpOpen(key, nonce, aad, al, in, n, in + n, tmp.data()) : -1;
        if (r == 1) { tmp.resize(n); out.swap(tmp); return true; }
        if (r == 0) return false;
    }
    uint8_t blk[64]; chachaBlock12(key, nonce, 0, blk);
    uint8_t tag[16]; aeadTag(blk, aad, al, in, n, tag);
    uint8_t diff = 0;
    for (int i = 0; i < 16; i++) diff |= tag[i] ^ in[n + i];
    if (diff) return false;
    out.resize(n);
    if (n) chachaXor12(key, nonce, in, out.data(), n);
    return true;
}

}  // namespace ajk
