// Byte-stream abstraction used by the non-WebSocket transports (XHTTP, AJKDNS, AJKDNS2).
// The AJK channel (auth prefix + AEAD frames) runs unchanged on top of any of them.
#pragma once
#include "profile.h"
#include <cstdint>
#include <memory>
#include <stdexcept>

namespace ajk {

struct IoError : std::runtime_error { using std::runtime_error::runtime_error; };

class IStream {
public:
    virtual ~IStream() {}
    // Reads exactly n bytes. Returns false on EOF / closed stream. May throw IoError with a readable reason.
    virtual bool readExact(uint8_t* buf, size_t n) = 0;
    // Queues n bytes for the peer. Throws IoError when the stream is dead.
    virtual void write(const uint8_t* data, size_t n) = 0;
    // Safe from any thread; wakes blocked readers/writers.
    virtual void close() = 0;
};
using StreamPtr = std::shared_ptr<IStream>;

// XHTTP: uplink = ordered POST bodies, downlink = one chunked GET response (core/xhttp.cpp)
StreamPtr openXhttp(const Profile& p);
// AJKDNS / AJKDNS2: reliable TCP-over-DNS on UDP (core/dnstun.cpp)
StreamPtr openDns(const Profile& p);
// HTTPUpgrade: one "101 Switching Protocols" request, then raw bytes (core/xhttp.cpp)
class ISock;
std::shared_ptr<ISock> upgradeSock(const Profile& p);
StreamPtr openHttpUpgrade(const Profile& p);
// VLESS / VMess over XHTTP (net=xhttp): HTTP/2 packet-up with TLS, HTTP/1.1 stream-one without (core/v2xhttp.cpp)
std::shared_ptr<ISock> openV2Xhttp(const Profile& p);

}  // namespace ajk
