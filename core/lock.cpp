#include "lock.h"
#include <openssl/bio.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/x509.h>
#include <memory>
#include <mutex>

namespace ajk {
namespace lock {
namespace {

constexpr size_t SPKI_LEN = 91;           // X.509 DER of an uncompressed P-256 public key
const char* kInfo = "AJK-L2";

struct PkeyDel { void operator()(EVP_PKEY* p) const { EVP_PKEY_free(p); } };
struct CtxDel { void operator()(EVP_PKEY_CTX* p) const { EVP_PKEY_CTX_free(p); } };
struct CipherDel { void operator()(EVP_CIPHER_CTX* p) const { EVP_CIPHER_CTX_free(p); } };
using PkeyPtr = std::unique_ptr<EVP_PKEY, PkeyDel>;
using CtxPtr = std::unique_ptr<EVP_PKEY_CTX, CtxDel>;
using CipherPtr = std::unique_ptr<EVP_CIPHER_CTX, CipherDel>;

std::mutex g_mu;
PkeyPtr g_priv;
Bytes g_pubDer;

bool b64uDecode(const std::string& s, Bytes& out) { return base64Decode(s, out); }

// AES-256-GCM. Output of seal = ciphertext || 16 byte tag.
bool gcmSeal(const Bytes& key, const uint8_t nonce[12], const std::string& aad, const uint8_t* in, size_t n, Bytes& out) {
    CipherPtr c(EVP_CIPHER_CTX_new());
    if (!c) return false;
    out.assign(n + 16, 0);
    int len = 0, total = 0;
    if (EVP_EncryptInit_ex(c.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) return false;
    if (EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) != 1) return false;
    if (EVP_EncryptInit_ex(c.get(), nullptr, nullptr, key.data(), nonce) != 1) return false;
    if (EVP_EncryptUpdate(c.get(), nullptr, &len, (const uint8_t*)aad.data(), (int)aad.size()) != 1) return false;
    if (n && EVP_EncryptUpdate(c.get(), out.data(), &len, in, (int)n) != 1) return false;
    total = len;
    if (EVP_EncryptFinal_ex(c.get(), out.data() + total, &len) != 1) return false;
    total += len;
    if (EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_GCM_GET_TAG, 16, out.data() + n) != 1) return false;
    out.resize(n + 16);
    return true;
}
bool gcmOpen(const Bytes& key, const uint8_t nonce[12], const std::string& aad, const uint8_t* in, size_t n, std::string& plain) {
    if (n < 16) return false;
    size_t ct = n - 16;
    CipherPtr c(EVP_CIPHER_CTX_new());
    if (!c) return false;
    Bytes out(ct + 16);
    int len = 0, total = 0;
    if (EVP_DecryptInit_ex(c.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) return false;
    if (EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) != 1) return false;
    if (EVP_DecryptInit_ex(c.get(), nullptr, nullptr, key.data(), nonce) != 1) return false;
    if (EVP_DecryptUpdate(c.get(), nullptr, &len, (const uint8_t*)aad.data(), (int)aad.size()) != 1) return false;
    if (ct && EVP_DecryptUpdate(c.get(), out.data(), &len, in, (int)ct) != 1) return false;
    total = len;
    if (EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_GCM_SET_TAG, 16, (void*)(in + ct)) != 1) return false;
    if (EVP_DecryptFinal_ex(c.get(), out.data() + total, &len) != 1) return false;      // tag mismatch -> fails here
    total += len;
    plain.assign((const char*)out.data(), (size_t)total);
    return true;
}

Bytes spkiOf(EVP_PKEY* k) {
    unsigned char* p = nullptr;
    int n = i2d_PUBKEY(k, &p);
    Bytes b;
    if (n > 0 && p) b.assign(p, p + n);
    if (p) OPENSSL_free(p);
    return b;
}
PkeyPtr publicFromSpki(const uint8_t* d, size_t n) {
    const unsigned char* p = d;
    return PkeyPtr(d2i_PUBKEY(nullptr, &p, (long)n));
}
bool isP256(EVP_PKEY* k) { return k && EVP_PKEY_id(k) == EVP_PKEY_EC && EVP_PKEY_bits(k) == 256; }

// shared = ECDH(priv, peer) -> 32 byte key = HKDF-SHA256(shared, no salt, "AJK-L2")
bool deriveKey(EVP_PKEY* priv, EVP_PKEY* peer, Bytes& key) {
    CtxPtr c(EVP_PKEY_CTX_new(priv, nullptr));
    if (!c || EVP_PKEY_derive_init(c.get()) != 1 || EVP_PKEY_derive_set_peer(c.get(), peer) != 1) return false;
    size_t len = 0;
    if (EVP_PKEY_derive(c.get(), nullptr, &len) != 1 || len != 32) return false;
    Bytes shared(len);
    if (EVP_PKEY_derive(c.get(), shared.data(), &len) != 1 || len != 32) return false;
    key = hkdf32(shared, Bytes(32, 0), kInfo);          // empty salt = 32 zero bytes (RFC 5869 for SHA-256)
    return true;
}

// ---- L1 settings
#ifndef AJK_LOCK_KEY
#define AJK_LOCK_KEY ""
#endif
#ifndef AJK_LOCK_AAD
#define AJK_LOCK_AAD ""
#endif
#ifndef AJK_LOCK_LEGACY
#define AJK_LOCK_LEGACY 1
#endif
const char* kLegacySeed = "AJK-LOCKED-LINK-KEY-v1";
const char* kLegacyAad = "AJK-L1";
std::string g_seed, g_aad;
bool g_acceptLegacy = true, g_l1Init = false;
void initL1() {
    if (g_l1Init) return;
    g_l1Init = true;
    std::string s = AJK_LOCK_KEY, a = AJK_LOCK_AAD;
    g_seed = s.empty() ? kLegacySeed : s;
    g_aad = a.empty() ? kLegacyAad : a;
    g_acceptLegacy = AJK_LOCK_LEGACY != 0;
}
Bytes l1Key(const std::string& seed) { return sha256((const uint8_t*)seed.data(), seed.size()); }
}  // namespace

// ------------------------------------------------------------------ L2 device key
bool generateDeviceKey(std::string& privB64u, std::string& pubB64u) {
    CtxPtr kc(EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr));
    if (!kc || EVP_PKEY_keygen_init(kc.get()) != 1 || EVP_PKEY_CTX_set_ec_paramgen_curve_nid(kc.get(), NID_X9_62_prime256v1) != 1) return false;
    EVP_PKEY* raw = nullptr;
    if (EVP_PKEY_keygen(kc.get(), &raw) != 1 || !raw) return false;
    PkeyPtr k(raw);
    unsigned char* p = nullptr;
    int n = i2d_PrivateKey(k.get(), &p);
    if (n <= 0 || !p) return false;
    Bytes priv(p, p + n);
    OPENSSL_cleanse(p, (size_t)n);
    OPENSSL_free(p);
    Bytes pub = spkiOf(k.get());
    if (pub.size() != SPKI_LEN) return false;
    privB64u = base64UrlEncode(priv);
    pubB64u = base64UrlEncode(pub);
    std::lock_guard<std::mutex> g(g_mu);
    g_priv = std::move(k);
    g_pubDer = pub;
    return true;
}

bool loadDeviceKey(const std::string& privB64u, const std::string& pubB64u) {
    if (privB64u.empty() || pubB64u.empty()) return false;
    Bytes priv, pub;
    if (!b64uDecode(privB64u, priv) || !b64uDecode(pubB64u, pub) || pub.size() != SPKI_LEN) return false;
    const unsigned char* p = priv.data();
    PkeyPtr k(d2i_PrivateKey(EVP_PKEY_EC, nullptr, &p, (long)priv.size()));
    if (!isP256(k.get())) return false;
    if (spkiOf(k.get()) != pub) return false;                      // the pair must belong together
    std::lock_guard<std::mutex> g(g_mu);
    g_priv = std::move(k);
    g_pubDer = pub;
    return true;
}

std::string devicePublicKey() {
    std::lock_guard<std::mutex> g(g_mu);
    return g_pubDer.empty() ? std::string() : base64UrlEncode(g_pubDer);
}

bool decryptL2(const Bytes& all, std::string& plain, std::string& err) {
    PkeyPtr mine;
    { std::lock_guard<std::mutex> g(g_mu); if (g_priv) { EVP_PKEY_up_ref(g_priv.get()); mine.reset(g_priv.get()); } }
    if (!mine) { err = "no device key"; return false; }
    if (all.size() < SPKI_LEN + 12 + 16) { err = "Locked link is damaged"; return false; }
    PkeyPtr eph = publicFromSpki(all.data(), SPKI_LEN);
    if (!isP256(eph.get())) { err = "Locked link is damaged"; return false; }
    Bytes key;
    if (!deriveKey(mine.get(), eph.get(), key)) { err = "Locked link is for another device or damaged"; return false; }
    if (!gcmOpen(key, all.data() + SPKI_LEN, kInfo, all.data() + SPKI_LEN + 12, all.size() - SPKI_LEN - 12, plain)) {
        err = "Locked link is for another device or damaged"; return false;
    }
    return true;
}

bool encryptL2(const std::string& plain, const std::string& pubB64u, std::string& blobB64u) {
    Bytes pub;
    if (!b64uDecode(pubB64u, pub) || pub.size() != SPKI_LEN) return false;
    PkeyPtr dev = publicFromSpki(pub.data(), pub.size());
    if (!isP256(dev.get())) return false;
    CtxPtr kc(EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr));
    if (!kc || EVP_PKEY_keygen_init(kc.get()) != 1 || EVP_PKEY_CTX_set_ec_paramgen_curve_nid(kc.get(), NID_X9_62_prime256v1) != 1) return false;
    EVP_PKEY* raw = nullptr;
    if (EVP_PKEY_keygen(kc.get(), &raw) != 1 || !raw) return false;
    PkeyPtr eph(raw);
    Bytes key;
    if (!deriveKey(eph.get(), dev.get(), key)) return false;
    Bytes ephDer = spkiOf(eph.get());
    uint8_t nonce[12]; randomBytes(nonce, 12);
    Bytes ct;
    if (ephDer.size() != SPKI_LEN || !gcmSeal(key, nonce, kInfo, (const uint8_t*)plain.data(), plain.size(), ct)) return false;
    Bytes all = ephDer;
    all.insert(all.end(), nonce, nonce + 12);
    all.insert(all.end(), ct.begin(), ct.end());
    blobB64u = base64UrlEncode(all);
    return true;
}

// ------------------------------------------------------------------ L1
void configureL1(const std::string& seed, const std::string& aad, bool acceptLegacy) {
    std::lock_guard<std::mutex> g(g_mu);
    g_l1Init = true;
    g_seed = seed.empty() ? kLegacySeed : seed;
    g_aad = aad.empty() ? kLegacyAad : aad;
    g_acceptLegacy = acceptLegacy;
}

bool decryptL1(const Bytes& all, std::string& plain, std::string& err) {
    std::string seed, aad; bool legacy;
    { std::lock_guard<std::mutex> g(g_mu); initL1(); seed = g_seed; aad = g_aad; legacy = g_acceptLegacy; }
    if (all.size() < 12 + 16) { err = "Locked link is damaged"; return false; }
    if (gcmOpen(l1Key(seed), all.data(), aad, all.data() + 12, all.size() - 12, plain)) return true;
    bool custom = seed != kLegacySeed || aad != kLegacyAad;
    if (custom && legacy && gcmOpen(l1Key(kLegacySeed), all.data(), kLegacyAad, all.data() + 12, all.size() - 12, plain)) return true;
    err = custom ? "Locked link is not for this app (wrong key) or damaged" : "Locked link is damaged or not valid";
    return false;
}

std::string encryptL1(const std::string& plain) {
    std::string seed, aad;
    { std::lock_guard<std::mutex> g(g_mu); initL1(); seed = g_seed; aad = g_aad; }
    uint8_t nonce[12]; randomBytes(nonce, 12);
    Bytes ct;
    if (!gcmSeal(l1Key(seed), nonce, aad, (const uint8_t*)plain.data(), plain.size(), ct)) return std::string();
    Bytes all(nonce, nonce + 12);
    all.insert(all.end(), ct.begin(), ct.end());
    return base64UrlEncode(all);
}

}  // namespace lock
}  // namespace ajk
