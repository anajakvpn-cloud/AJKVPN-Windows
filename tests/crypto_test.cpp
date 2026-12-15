#include "../core/crypto.h"
#include <cstdio>
#include <iostream>
#include <sstream>
using namespace ajk;
static Bytes unhex(const std::string& s) { Bytes b; if (s == "-") return b; for (size_t i = 0; i + 1 < s.size(); i += 2) b.push_back((uint8_t)std::stoi(s.substr(i, 2), nullptr, 16)); return b; }
static std::string hex(const Bytes& b) { static const char* h = "0123456789abcdef"; std::string s; for (auto c : b) { s += h[c >> 4]; s += h[c & 15]; } return s; }
int main() {
    std::string line; int ok = 0, bad = 0;
    while (std::getline(std::cin, line)) {
        std::istringstream is(line); std::string kind; is >> kind;
        bool pass = false;
        if (kind == "aead") {
            std::string k, pt, ct; uint64_t ctr; is >> k >> ctr >> pt >> ct;
            ChaCha20Poly1305 c(unhex(k)); Bytes p = unhex(pt);
            Bytes mine = c.seal(ctr, p.data(), p.size()); Bytes back;
            bool o = c.open(ctr, mine.data(), mine.size(), back);
            Bytes bad1 = mine; if (!bad1.empty()) bad1[0] ^= 1; Bytes tmp;
            pass = hex(mine) == ct && o && back == p && !c.open(ctr, bad1.data(), bad1.size(), tmp);
        } else if (kind == "hmac") {
            std::string k, d, h; is >> k >> d >> h; Bytes d2 = unhex(d);
            pass = hex(hmacSha256(unhex(k), d2)) == h;
        } else if (kind == "sha256") { std::string d, h; is >> d >> h; pass = hex(sha256(unhex(d))) == h; }
        else if (kind == "sha1") { std::string d, h; is >> d >> h; Bytes b = unhex(d); pass = hex(sha1(b.data(), b.size())) == h; }
        else if (kind == "hkdf") { std::string s, n, i, h; is >> s >> n >> i; is >> h; for (auto& c : i) if (c == '_') c = ' '; pass = hex(hkdf32(unhex(s), unhex(n), i)) == h; }
        else continue;
        if (pass) ok++; else { bad++; std::printf("FAIL: %s\n", line.substr(0, 60).c_str()); }
    }
    std::printf("crypto vectors: %d ok, %d failed\n", ok, bad);
    return bad ? 1 : 0;
}
