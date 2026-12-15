// Linker stub for tests that do not need locked links (lets the core tests build where the OpenSSL headers are missing).
#include "../core/lock.h"
namespace ajk { namespace lock {
bool decryptL2(const Bytes&, std::string&, std::string& err) { err = "stub"; return false; }
bool decryptL1(const Bytes&, std::string&, std::string& err) { err = "stub"; return false; }
std::string encryptL1(const std::string&) { return ""; }
} }
