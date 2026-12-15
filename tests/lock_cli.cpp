// Test front end for locked links (L1 / L2). Build with OpenSSL headers, see lock_test.py.
//   lock_cli gen                          -> "<private> <public>"
//   lock_cli parse <priv> <pub> <link>    -> "name|address|port|type|lock|uuid"  (or "error: ...")
//   lock_cli seal <pub> <plain-link>      -> "ajk://L2.…"  (what a seller's script does)
//   lock_cli share <link>                 -> the share link of a profile (L1 for locked ones)
#include "../core/lock.h"
#include "../core/profile.h"
#include <cstdio>
#include <cstring>
using namespace ajk;
int main(int argc, char** argv) {
    if (argc < 2) return 2;
    std::string m = argv[1];
    if (m == "gen") { std::string a, b; if (!lock::generateDeviceKey(a, b)) return 1; std::printf("%s %s\n", a.c_str(), b.c_str()); return 0; }
    if (m == "seal" && argc > 3) { std::string out; if (!lock::encryptL2(argv[3], argv[2], out)) { std::printf("error: seal failed\n"); return 1; } std::printf("ajk://L2.%s\n", out.c_str()); return 0; }
    try {
        if (m == "parse" && argc > 4) {
            if (!lock::loadDeviceKey(argv[2], argv[3])) { std::printf("error: bad device key\n"); return 1; }
            Profile p = Profile::parse(argv[4]);
            std::printf("%s|%s|%d|%s|%d|%s|%s\n", p.name.c_str(), p.address.c_str(), p.port, p.type.c_str(), p.lock ? 1 : 0, p.bind.c_str(), p.secret.c_str());
            return 0;
        }
        if (m == "share" && argc > 2) { Profile p = Profile::parse(argv[2]); std::printf("%s\n", p.toShareLink().c_str()); return 0; }
    } catch (const std::exception& e) { std::printf("error: %s\n", e.what()); return 1; }
    return 2;
}
