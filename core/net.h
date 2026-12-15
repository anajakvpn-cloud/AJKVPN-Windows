// Blocking socket layer (Winsock / BSD sockets) with optional TLS (OpenSSL). Thread-safe per direction.
#pragma once
#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace ajk {

class ISock {
public:
    virtual ~ISock() {}
    // >0 bytes read, 0 = EOF, <0 = error / timeout
    virtual long read(uint8_t* buf, size_t n) = 0;
    virtual bool writeAll(const uint8_t* buf, size_t n) = 0;
    virtual void shutdownWrite() = 0;
    virtual void close() = 0;                 // safe from any thread; wakes blocked readers
    virtual void setReadTimeout(int ms) = 0;  // 0 = none
    // read exactly n bytes
    bool readFully(uint8_t* buf, size_t n);
};
using SockPtr = std::shared_ptr<ISock>;

// All resolved addresses are tried, IPv4 first. Result is cached for 10 minutes.
SockPtr tcpConnect(const std::string& host, int port, int timeoutMs, std::string& err);
// IPv4 addresses of a host name (cached like tcpConnect does); empty + err when it does not resolve.
std::vector<std::string> resolveV4(const std::string& host, std::string& err);
// Fixes the addresses a name resolves to: no DNS lookup, no expiry. TUN mode pins the server (and proxy / resolver) so the
// tunnel's own sockets never depend on DNS that itself runs through the tunnel, and always go to the addresses that bypass it.
void pinHost(const std::string& host, const std::vector<std::string>& ips);
void unpinHost(const std::string& host);
// TLS over a socket made by tcpConnect. Returns nullptr (and err) on failure; the raw socket is closed then.
SockPtr tlsWrap(SockPtr raw, const std::string& sni, bool insecure, std::string& err, bool h2 = false);
bool tlsAvailable();
bool ajkPton6(const char* s, uint8_t* out);   // IPv6 literal -> 16 bytes

// Connected UDP socket (AJKDNS / AJKDNS2). Thread-safe: one thread may send while another receives.
class UdpSock {
public:
    ~UdpSock();
    // Resolves host (IPv4 first) and connects; nullptr + err on failure. Buffers are enlarged for high packet rates.
    static std::shared_ptr<UdpSock> connect(const std::string& host, int port, std::string& err);
    // Unconnected socket on 127.0.0.1 (SOCKS5 UDP relay): send() answers whoever recv() last heard from.
    static std::shared_ptr<UdpSock> bindLocal(int& port);
    bool send(const uint8_t* d, size_t n);
    // >0 bytes received, 0 = timeout, <0 = closed
    long recv(uint8_t* buf, size_t n, int timeoutMs);
    void close();
private:
    intptr_t fd_ = -1;
    bool local_ = false;
    std::atomic<int> peer_{0};          // port of the 127.0.0.1 client
    std::atomic<bool> closed_{false};
};
using UdpPtr = std::shared_ptr<UdpSock>;

// listening socket for the local proxy
class Listener {
public:
    ~Listener();
    bool listen(const std::string& addr, int port, std::string& err);   // port 0 = pick one
    SockPtr accept();                                                   // nullptr once closed
    int port() const { return port_; }
    void close();
private:
    std::atomic<intptr_t> fd_{-1};
    int port_ = 0;
};

// reads an HTTP head (up to and including the blank line), byte by byte so nothing extra is consumed
bool readHttpHead(ISock& s, std::string& head);
std::string httpStatusLine(const std::string& head);

}  // namespace ajk
