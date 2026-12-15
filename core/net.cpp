#include "net.h"
#include <chrono>
#include <cstring>
#include <map>
#include <thread>

#if defined(_WIN32)
  #define WIN32_LEAN_AND_MEAN
  #define NOMINMAX
  #include <winsock2.h>
  #include <ws2tcpip.h>
  #include <windows.h>
  #pragma comment(lib, "ws2_32.lib")
  typedef SOCKET sock_t;
  #define BADSOCK INVALID_SOCKET
  static inline void closeSock(sock_t s) { closesocket(s); }
  static inline int pollFd(sock_t s, short ev, int ms) { WSAPOLLFD p; p.fd = s; p.events = ev; p.revents = 0; int r = WSAPoll(&p, 1, ms); return r > 0 ? p.revents : r; }
  static inline void setNonBlock(sock_t s, bool nb) { u_long m = nb ? 1 : 0; ioctlsocket(s, FIONBIO, &m); }
  static inline int lastErr() { return WSAGetLastError(); }
  #define WOULDBLOCK(e) ((e) == WSAEWOULDBLOCK || (e) == WSAEINPROGRESS)
  #define POLLIN_ POLLRDNORM
  #define POLLOUT_ POLLWRNORM
  static struct WsaInit { WsaInit() { WSADATA d; WSAStartup(MAKEWORD(2, 2), &d); } } wsaInit;
  #define SEND_FLAGS 0
#else
  #include <arpa/inet.h>
  #include <errno.h>
  #include <fcntl.h>
  #include <netdb.h>
  #include <netinet/in.h>
  #include <netinet/tcp.h>
  #include <poll.h>
  #include <signal.h>
  #include <sys/socket.h>
  #include <unistd.h>
  typedef int sock_t;
  #define BADSOCK (-1)
  static inline void closeSock(sock_t s) { ::close(s); }
  static inline int pollFd(sock_t s, short ev, int ms) { pollfd p{s, ev, 0}; int r = ::poll(&p, 1, ms); return r > 0 ? p.revents : r; }
  static inline void setNonBlock(sock_t s, bool nb) { int f = fcntl(s, F_GETFL, 0); fcntl(s, F_SETFL, nb ? (f | O_NONBLOCK) : (f & ~O_NONBLOCK)); }
  static inline int lastErr() { return errno; }
  #define WOULDBLOCK(e) ((e) == EWOULDBLOCK || (e) == EAGAIN || (e) == EINPROGRESS || (e) == EINTR)
  #define POLLIN_ POLLIN
  #define POLLOUT_ POLLOUT
  #define SEND_FLAGS MSG_NOSIGNAL
#endif

namespace ajk {

bool ISock::readFully(uint8_t* buf, size_t n) {
    size_t got = 0;
    while (got < n) { long r = read(buf + got, n - got); if (r <= 0) return false; got += (size_t)r; }
    return true;
}

// ------------------------------------------------------------------ plain TCP
class TcpSock : public ISock {
public:
    explicit TcpSock(sock_t fd) : fd_(fd) { setNonBlock(fd_, true); }
    ~TcpSock() override { close(); if (fd_ != BADSOCK) closeSock(fd_); }
    sock_t fd() const { return fd_; }
    long read(uint8_t* b, size_t n) override {
        int waited = 0;
        while (!closed_) {
            long r = ::recv(fd_, (char*)b, (int)n, 0);
            if (r > 0) return r;
            if (r == 0) return 0;
            int e = lastErr();
            if (!WOULDBLOCK(e)) return -1;
            int ms = 200;
            pollFd(fd_, POLLIN_, ms);
            waited += ms;
            if (timeoutMs_ > 0 && waited >= timeoutMs_) return -1;
        }
        return -1;
    }
    bool writeAll(const uint8_t* b, size_t n) override {
        std::lock_guard<std::mutex> g(wl_);
        size_t off = 0;
        while (off < n) {
            if (closed_) return false;
            long r = ::send(fd_, (const char*)b + off, (int)(n - off), SEND_FLAGS);
            if (r > 0) { off += (size_t)r; continue; }
            int e = lastErr();
            if (r < 0 && WOULDBLOCK(e)) { pollFd(fd_, POLLOUT_, 200); continue; }
            return false;
        }
        return true;
    }
    void shutdownWrite() override {
#if defined(_WIN32)
        ::shutdown(fd_, SD_SEND);
#else
        ::shutdown(fd_, SHUT_WR);
#endif
    }
    void close() override {
        if (closed_.exchange(true)) return;
#if defined(_WIN32)
        ::shutdown(fd_, SD_BOTH);
#else
        ::shutdown(fd_, SHUT_RDWR);
#endif
    }
    void setReadTimeout(int ms) override { timeoutMs_ = ms; }
    bool closed() const { return closed_; }
private:
    sock_t fd_;
    std::atomic<bool> closed_{false};
    std::mutex wl_;
    int timeoutMs_ = 0;
};

namespace {
struct AddrEntry { std::vector<std::string> ips; std::chrono::steady_clock::time_point at; bool pinned = false; };
std::mutex g_addrMu;
std::map<std::string, AddrEntry> g_addr;

std::vector<std::string> resolve(const std::string& host, std::string& err) {
    std::string key = host;
    for (auto& c : key) c = (char)tolower((unsigned char)c);
    {
        std::lock_guard<std::mutex> g(g_addrMu);
        auto it = g_addr.find(key);
        if (it != g_addr.end() && (it->second.pinned || std::chrono::steady_clock::now() - it->second.at < std::chrono::minutes(10))) return it->second.ips;
    }
    addrinfo hints; memset(&hints, 0, sizeof hints);
    hints.ai_socktype = SOCK_STREAM; hints.ai_family = AF_UNSPEC;
    addrinfo* res = nullptr;
    int rc = getaddrinfo(host.c_str(), nullptr, &hints, &res);
    std::vector<std::string> v4, v6;
    if (rc == 0) {
        for (addrinfo* a = res; a; a = a->ai_next) {
            char buf[INET6_ADDRSTRLEN] = {0};
            if (a->ai_family == AF_INET) inet_ntop(AF_INET, &((sockaddr_in*)a->ai_addr)->sin_addr, buf, sizeof buf), v4.push_back(buf);
            else if (a->ai_family == AF_INET6) inet_ntop(AF_INET6, &((sockaddr_in6*)a->ai_addr)->sin6_addr, buf, sizeof buf), v6.push_back(buf);
        }
        freeaddrinfo(res);
    }
    v4.insert(v4.end(), v6.begin(), v6.end());
    std::lock_guard<std::mutex> g(g_addrMu);
    if (!v4.empty()) { g_addr[key] = AddrEntry{v4, std::chrono::steady_clock::now()}; return v4; }
    auto it = g_addr.find(key);
    if (it != g_addr.end()) return it->second.ips;          // stale beats nothing
    err = "cannot resolve server address";
    return v4;
}

sock_t connectOne(const std::string& ip, int port, int timeoutMs) {
    sockaddr_storage ss; memset(&ss, 0, sizeof ss); int len;
    int fam;
    if (inet_pton(AF_INET, ip.c_str(), &((sockaddr_in*)&ss)->sin_addr) == 1) {
        fam = AF_INET; ((sockaddr_in*)&ss)->sin_family = AF_INET; ((sockaddr_in*)&ss)->sin_port = htons((uint16_t)port); len = sizeof(sockaddr_in);
    } else if (inet_pton(AF_INET6, ip.c_str(), &((sockaddr_in6*)&ss)->sin6_addr) == 1) {
        fam = AF_INET6; ((sockaddr_in6*)&ss)->sin6_family = AF_INET6; ((sockaddr_in6*)&ss)->sin6_port = htons((uint16_t)port); len = sizeof(sockaddr_in6);
    } else return BADSOCK;
    sock_t s = ::socket(fam, SOCK_STREAM, 0);
    if (s == BADSOCK) return BADSOCK;
    setNonBlock(s, true);
    int one = 1;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char*)&one, sizeof one);
    setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, (const char*)&one, sizeof one);
    int r = ::connect(s, (sockaddr*)&ss, len);
    if (r != 0) {
        if (!WOULDBLOCK(lastErr())) { closeSock(s); return BADSOCK; }
        int ev = pollFd(s, POLLOUT_, timeoutMs);
        int soerr = 0; socklen_t sl = sizeof soerr;
        getsockopt(s, SOL_SOCKET, SO_ERROR, (char*)&soerr, &sl);
        if (ev <= 0 || soerr != 0) { closeSock(s); return BADSOCK; }
    }
    return s;
}
}  // namespace

SockPtr tcpConnect(const std::string& host, int port, int timeoutMs, std::string& err) {
    std::string h = host;
    if (h.size() > 2 && h.front() == '[' && h.back() == ']') h = h.substr(1, h.size() - 2);
    std::vector<std::string> ips = resolve(h, err);
    if (ips.empty()) return nullptr;
    for (size_t i = 0; i < ips.size(); i++) {
        sock_t s = connectOne(ips[i], port, i + 1 == ips.size() ? timeoutMs : std::min(timeoutMs, 4000));
        if (s != BADSOCK) return std::make_shared<TcpSock>(s);
    }
    { std::lock_guard<std::mutex> g(g_addrMu); std::string key = h; for (auto& c : key) c = (char)tolower((unsigned char)c);
      auto it = g_addr.find(key); if (it != g_addr.end() && !it->second.pinned) g_addr.erase(it); }
    err = "connection failed";
    return nullptr;
}

static std::string lowerKey(const std::string& host) {
    std::string k = host;
    if (k.size() > 2 && k.front() == '[' && k.back() == ']') k = k.substr(1, k.size() - 2);
    for (auto& c : k) c = (char)tolower((unsigned char)c);
    return k;
}
std::vector<std::string> resolveV4(const std::string& host, std::string& err) {
    std::vector<std::string> all = resolve(lowerKey(host), err), v4;
    for (auto& ip : all) { in_addr a; if (inet_pton(AF_INET, ip.c_str(), &a) == 1) v4.push_back(ip); }
    if (v4.empty() && err.empty()) err = "no IPv4 address for server";
    return v4;
}
void pinHost(const std::string& host, const std::vector<std::string>& ips) {
    std::lock_guard<std::mutex> g(g_addrMu);
    AddrEntry e; e.ips = ips; e.at = std::chrono::steady_clock::now(); e.pinned = true;
    g_addr[lowerKey(host)] = e;
}
void unpinHost(const std::string& host) {
    std::lock_guard<std::mutex> g(g_addrMu);
    auto it = g_addr.find(lowerKey(host));
    if (it != g_addr.end() && it->second.pinned) g_addr.erase(it);
}

// ------------------------------------------------------------------ UDP (AJKDNS)
UdpSock::~UdpSock() { close(); if (fd_ != -1) { closeSock((sock_t)fd_); fd_ = -1; } }
void UdpSock::close() { closed_ = true; }
UdpPtr UdpSock::connect(const std::string& host, int port, std::string& err) {
    std::string h = host;
    if (h.size() > 2 && h.front() == '[' && h.back() == ']') h = h.substr(1, h.size() - 2);
    std::vector<std::string> ips = resolve(h, err);
    if (ips.empty()) return nullptr;
    for (const auto& ip : ips) {
        sockaddr_storage ss; memset(&ss, 0, sizeof ss); int len, fam;
        if (inet_pton(AF_INET, ip.c_str(), &((sockaddr_in*)&ss)->sin_addr) == 1) {
            fam = AF_INET; ((sockaddr_in*)&ss)->sin_family = AF_INET; ((sockaddr_in*)&ss)->sin_port = htons((uint16_t)port); len = sizeof(sockaddr_in);
        } else if (inet_pton(AF_INET6, ip.c_str(), &((sockaddr_in6*)&ss)->sin6_addr) == 1) {
            fam = AF_INET6; ((sockaddr_in6*)&ss)->sin6_family = AF_INET6; ((sockaddr_in6*)&ss)->sin6_port = htons((uint16_t)port); len = sizeof(sockaddr_in6);
        } else continue;
        sock_t s = ::socket(fam, SOCK_DGRAM, 0);
        if (s == BADSOCK) continue;
        int big = 8 * 1024 * 1024;     // at full speed this is a high packet-rate stream: avoid silent kernel drops
        setsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char*)&big, sizeof big);
        setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char*)&big, sizeof big);
#if defined(_WIN32)
        { BOOL no = FALSE; DWORD ret = 0; WSAIoctl(s, _WSAIOW(IOC_VENDOR, 12), &no, sizeof no, nullptr, 0, &ret, nullptr, nullptr); }   // SIO_UDP_CONNRESET off: ICMP unreachable must not kill the socket
#endif
        if (::connect(s, (sockaddr*)&ss, len) != 0) { closeSock(s); continue; }
        setNonBlock(s, true);
        auto u = std::make_shared<UdpSock>();
        u->fd_ = (intptr_t)s;
        return u;
    }
    err = "cannot open UDP socket";
    return nullptr;
}
UdpPtr UdpSock::bindLocal(int& port) {
    sock_t s = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (s == BADSOCK) return nullptr;
    int big = 4 * 1024 * 1024;
    setsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char*)&big, sizeof big);
    setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char*)&big, sizeof big);
#if defined(_WIN32)
    { BOOL no = FALSE; DWORD ret = 0; WSAIoctl(s, _WSAIOW(IOC_VENDOR, 12), &no, sizeof no, nullptr, 0, &ret, nullptr, nullptr); }
#endif
    sockaddr_in a; memset(&a, 0, sizeof a);
    a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t l = sizeof a;
    if (::bind(s, (sockaddr*)&a, sizeof a) != 0 || getsockname(s, (sockaddr*)&a, &l) != 0) { closeSock(s); return nullptr; }
    port = ntohs(a.sin_port);
    setNonBlock(s, true);
    auto u = std::make_shared<UdpSock>();
    u->fd_ = (intptr_t)s; u->local_ = true;
    return u;
}
bool UdpSock::send(const uint8_t* d, size_t n) {
    if (closed_ || fd_ == -1) return false;
    if (local_) {
        sockaddr_in a; memset(&a, 0, sizeof a);
        a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); a.sin_port = htons((uint16_t)peer_.load());
        return ::sendto((sock_t)fd_, (const char*)d, (int)n, SEND_FLAGS, (sockaddr*)&a, sizeof a) == (long)n;
    }
    long r = ::send((sock_t)fd_, (const char*)d, (int)n, SEND_FLAGS);
    return r == (long)n;      // a full socket buffer just drops the query; the reliable layer resends
}
long UdpSock::recv(uint8_t* buf, size_t n, int timeoutMs) {
    if (closed_ || fd_ == -1) return -1;
    int ev = pollFd((sock_t)fd_, POLLIN_, timeoutMs);
    if (closed_) return -1;
    if (ev <= 0) return 0;
    long r;
    if (local_) {
        sockaddr_in from; socklen_t fl = sizeof from;
        r = ::recvfrom((sock_t)fd_, (char*)buf, (int)n, 0, (sockaddr*)&from, &fl);
        if (r > 0) peer_ = ntohs(from.sin_port);
    } else r = ::recv((sock_t)fd_, (char*)buf, (int)n, 0);
    if (r >= 0) return r;
    return 0;               // transient errors (e.g. ICMP port unreachable) are not fatal for UDP
}

// ------------------------------------------------------------------ listener
Listener::~Listener() { close(); }
bool Listener::listen(const std::string& addr, int port, std::string& err) {
    sock_t s = ::socket(AF_INET, SOCK_STREAM, 0);
    if (s == BADSOCK) { err = "socket() failed"; return false; }
    int one = 1;
#if !defined(_WIN32)
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char*)&one, sizeof one);
#endif
    sockaddr_in a; memset(&a, 0, sizeof a);
    a.sin_family = AF_INET; a.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, addr.c_str(), &a.sin_addr);
    if (::bind(s, (sockaddr*)&a, sizeof a) != 0 || ::listen(s, 128) != 0) {
        err = "cannot listen on the local port (port in use?)";
        closeSock(s); return false;
    }
    socklen_t l = sizeof a; getsockname(s, (sockaddr*)&a, &l);
    port_ = ntohs(a.sin_port);
    setNonBlock(s, true);
    fd_ = (intptr_t)s;
    return true;
}
SockPtr Listener::accept() {
    while (fd_ != -1) {
        sock_t s = (sock_t)fd_.load();
        int ev = pollFd(s, POLLIN_, 200);
        if (fd_ == -1) break;
        if (ev <= 0) continue;
        sock_t c = ::accept(s, nullptr, nullptr);
        if (c == BADSOCK) continue;
        int one = 1; setsockopt(c, IPPROTO_TCP, TCP_NODELAY, (const char*)&one, sizeof one);
        return std::make_shared<TcpSock>(c);
    }
    return nullptr;
}
void Listener::close() {
    intptr_t f = fd_.exchange(-1);
    if (f != -1) closeSock((sock_t)f);
}

bool readHttpHead(ISock& s, std::string& head) {
    head.clear();
    uint8_t b;
    while (head.size() < 16384) {
        long r = s.read(&b, 1);
        if (r <= 0) return false;
        head.push_back((char)b);
        size_t n = head.size();
        if (n >= 4 && head.compare(n - 4, 4, "\r\n\r\n") == 0) return true;
    }
    return false;
}
std::string httpStatusLine(const std::string& head) { size_t nl = head.find("\r\n"); return nl == std::string::npos ? head : head.substr(0, nl); }

// ------------------------------------------------------------------ TLS (OpenSSL)
#ifdef AJK_WITH_TLS
}  // namespace ajk
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#if defined(_WIN32)
  #include <wincrypt.h>
  #pragma comment(lib, "crypt32.lib")
#endif
namespace ajk {

namespace {
SSL_CTX* ctxFor(bool insecure) {
    static std::mutex mu; static SSL_CTX* secure = nullptr; static SSL_CTX* loose = nullptr;
    std::lock_guard<std::mutex> g(mu);
    SSL_CTX*& c = insecure ? loose : secure;
    if (c) return c;
    c = SSL_CTX_new(TLS_client_method());
    if (!c) return nullptr;
    SSL_CTX_set_min_proto_version(c, TLS1_2_VERSION);
    if (insecure) { SSL_CTX_set_verify(c, SSL_VERIFY_NONE, nullptr); return c; }
    SSL_CTX_set_verify(c, SSL_VERIFY_PEER, nullptr);
#if defined(_WIN32)
    // OpenSSL has no trust store on Windows: load the system ROOT + CA stores.
    X509_STORE* st = SSL_CTX_get_cert_store(c);
    const char* names[] = {"ROOT", "CA"};
    for (const char* nm : names) {
        HCERTSTORE hs = CertOpenSystemStoreA(0, nm);
        if (!hs) continue;
        PCCERT_CONTEXT cc = nullptr;
        while ((cc = CertEnumCertificatesInStore(hs, cc)) != nullptr) {
            const unsigned char* p = cc->pbCertEncoded;
            X509* x = d2i_X509(nullptr, &p, (long)cc->cbCertEncoded);
            if (x) { X509_STORE_add_cert(st, x); X509_free(x); }
        }
        CertCloseStore(hs, 0);
    }
#else
    SSL_CTX_set_default_verify_paths(c);
#endif
    return c;
}

class TlsSock : public ISock {
public:
    TlsSock(std::shared_ptr<TcpSock> raw, SSL* ssl) : raw_(std::move(raw)), ssl_(ssl) {}
    ~TlsSock() override { close(); std::lock_guard<std::mutex> g(mu_); if (ssl_) { SSL_free(ssl_); ssl_ = nullptr; } }
    bool handshake(std::string& err, int timeoutMs) {
        int waited = 0;
        while (true) {
            int r; int e;
            { std::lock_guard<std::mutex> g(mu_); r = SSL_connect(ssl_); e = r > 0 ? 0 : SSL_get_error(ssl_, r); }
            if (r > 0) return true;
            if (e == SSL_ERROR_WANT_READ) pollFd(raw_->fd(), POLLIN_, 100);
            else if (e == SSL_ERROR_WANT_WRITE) pollFd(raw_->fd(), POLLOUT_, 100);
            else {
                char buf[200] = {0}; unsigned long ec = ERR_get_error();
                if (ec) ERR_error_string_n(ec, buf, sizeof buf);
                err = std::string("TLS handshake failed: ") + buf; return false;
            }
            waited += 100;
            if (waited > timeoutMs) { err = "TLS handshake timed out"; return false; }
        }
    }
    long read(uint8_t* b, size_t n) override {
        int waited = 0;
        while (!raw_->closed()) {
            int r, e;
            { std::lock_guard<std::mutex> g(mu_); r = SSL_read(ssl_, b, (int)n); e = r > 0 ? 0 : SSL_get_error(ssl_, r); }
            if (r > 0) return r;
            if (e == SSL_ERROR_ZERO_RETURN) return 0;
            if (e == SSL_ERROR_WANT_READ) { pollFd(raw_->fd(), POLLIN_, 200); waited += 200; }
            else if (e == SSL_ERROR_WANT_WRITE) { pollFd(raw_->fd(), POLLOUT_, 50); }
            else return (e == SSL_ERROR_SYSCALL) ? 0 : -1;       // abrupt close without close_notify
            if (timeoutMs_ > 0 && waited >= timeoutMs_) return -1;
        }
        return -1;
    }
    bool writeAll(const uint8_t* b, size_t n) override {
        std::lock_guard<std::mutex> wg(wmu_);
        size_t off = 0;
        while (off < n) {
            if (raw_->closed()) return false;
            int r, e;
            { std::lock_guard<std::mutex> g(mu_); r = SSL_write(ssl_, b + off, (int)std::min<size_t>(n - off, 16384)); e = r > 0 ? 0 : SSL_get_error(ssl_, r); }
            if (r > 0) { off += (size_t)r; continue; }
            if (e == SSL_ERROR_WANT_READ) pollFd(raw_->fd(), POLLIN_, 20);
            else if (e == SSL_ERROR_WANT_WRITE) pollFd(raw_->fd(), POLLOUT_, 100);
            else return false;
        }
        return true;
    }
    void shutdownWrite() override { raw_->shutdownWrite(); }
    void close() override { raw_->close(); }
    void setReadTimeout(int ms) override { timeoutMs_ = ms; }
private:
    std::shared_ptr<TcpSock> raw_;
    SSL* ssl_;
    std::mutex mu_, wmu_;
    int timeoutMs_ = 0;
};
}  // namespace

bool tlsAvailable() { return true; }

SockPtr tlsWrap(SockPtr rawIn, const std::string& sni, bool insecure, std::string& err, bool h2) {
    auto raw = std::dynamic_pointer_cast<TcpSock>(rawIn);
    if (!raw) { err = "TLS needs a plain TCP socket"; return nullptr; }
    SSL_CTX* ctx = ctxFor(insecure);
    if (!ctx) { err = "TLS init failed"; raw->close(); return nullptr; }
    SSL* ssl = SSL_new(ctx);
    if (!ssl) { err = "TLS init failed"; raw->close(); return nullptr; }
    SSL_set_fd(ssl, (int)raw->fd());
    bool isIp = false;
    { unsigned char tmp[16]; isIp = inet_pton(AF_INET, sni.c_str(), tmp) == 1 || inet_pton(AF_INET6, sni.c_str(), tmp) == 1; }
    if (h2) { static const unsigned char alpn[] = {2, 'h', '2'}; SSL_set_alpn_protos(ssl, alpn, sizeof alpn); }
    if (!isIp) SSL_set_tlsext_host_name(ssl, sni.c_str());
    if (!insecure) {
        if (isIp) X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), sni.c_str());
        else SSL_set1_host(ssl, sni.c_str());
    }
    auto t = std::make_shared<TlsSock>(raw, ssl);
    if (!t->handshake(err, 15000)) { raw->close(); return nullptr; }
    return t;
}
#else
bool tlsAvailable() { return false; }
SockPtr tlsWrap(SockPtr raw, const std::string&, bool, std::string& err, bool) { if (raw) raw->close(); err = "this build has no TLS support"; return nullptr; }
#endif

}  // namespace ajk

namespace ajk {
bool ajkPton6(const char* s, uint8_t* out) { in6_addr a; if (inet_pton(AF_INET6, s, &a) != 1) return false; memcpy(out, &a, 16); return true; }
}
