// VDNS ("VayDNS"): KCP + Noise_NK + smux over DNS (UDP, DoT, DoH). Port of core/Vay*.kt of the Android app.
// One tunnel per server is shared by every connection; each connection is one smux stream.
#pragma once
#include "stream.h"

namespace ajk {

// Opens one smux stream through the (shared) VDNS tunnel of this profile; builds the tunnel on first use. Throws IoError.
StreamPtr openVayDns(const Profile& p);
// Closes every tunnel (disconnect / network change); the next open builds a fresh one.
void resetVayDns();

// Wire-format helpers, exposed for the tests (tests/vay_test.cpp).
namespace vay {
using Bytes = std::vector<uint8_t>;
std::vector<std::string> parseName(const std::string& s);
int recordType(const std::string& name);
Bytes buildQuery(int id, const Bytes& raw, const std::vector<std::string>& domain, int maxQnameLen, int maxLabels, int qtype);
Bytes decodeResponse(const uint8_t* b, size_t n, const std::vector<std::string>& domain, int rtype, bool& ok);
}  // namespace vay

}  // namespace ajk
