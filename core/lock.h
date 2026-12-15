// Locked links: ajk://L2.<blob> (encrypted to THIS install's device key, seller needs no key from the app)
// and ajk://L1.<blob> (key built into the app). Same formats as the Android app (DeviceKey.java / Profile.java).
//
//   L2: ajk://L2.<base64url( ephemeralPublicKey X.509 DER [91] | nonce[12] | AES-256-GCM ciphertext + 16 byte tag )>
//       key = HKDF-SHA256( ikm = ECDH(P-256) shared secret, salt = none, info = "AJK-L2", 32 bytes ), AAD = "AJK-L2".
//   L1: ajk://L1.<base64url( nonce[12] | AES-256-GCM ciphertext + tag )>, key = SHA-256(seed), AAD = "AJK-L1".
#pragma once
#include "crypto.h"
#include <string>

namespace ajk {
namespace lock {

// ---- L2 device key (one P-256 key pair per install; the private part never leaves this PC)
// Makes a new key pair. Returns {private (SEC1 DER, base64url), public (X.509 DER, base64url)}.
bool generateDeviceKey(std::string& privB64u, std::string& pubB64u);
// Loads a saved key pair. false = unreadable (the caller then generates a new one).
bool loadDeviceKey(const std::string& privB64u, const std::string& pubB64u);
// Public key, base64url, 91 bytes decoded. Sent to the subscription URL (x-pubkey / {pubkey}). Empty until loaded.
std::string devicePublicKey();
// Decrypts the blob after "ajk://L2." (already base64url-decoded). false + err on failure.
bool decryptL2(const Bytes& all, std::string& plain, std::string& err);
// Encrypts a link to a device public key (what a seller's script does; used by the tests and the self-check).
bool encryptL2(const std::string& plain, const std::string& pubB64u, std::string& blobB64u);

// ---- L1 (built-in key)
// Developer-customisable like the phone app: define AJK_LOCK_KEY / AJK_LOCK_AAD (CMake -DAJK_LOCK_KEY=... -DAJK_LOCK_AAD=...)
// and AJK_LOCK_LEGACY=0 to refuse links made with the old default key. Empty = the old built-in key.
void configureL1(const std::string& seed, const std::string& aad, bool acceptLegacy);
bool decryptL1(const Bytes& all, std::string& plain, std::string& err);
std::string encryptL1(const std::string& plain);            // base64url blob (without "ajk://L1.")

}  // namespace lock
}  // namespace ajk
