// AJK-MUX (XTCP / XUDP): many app connections and UDP associations (QUIC included) inside a few long-lived AJK tunnels.
// Same wire format as the Android app (Mux.java) and the server (src/server/mux.rs):
//   AJK channel opened with command 3, the server answers [0]; then one frame per AJK message:
//   type(1) | stream id(4, BE) | body
//   1 OPEN_TCP / 2 OPEN_UDP  body = port(2) host_len(1) host -> 9 OK status(1)
//   3 DATA  4 FIN  5 RST  6 WND credit(4)  7 PING 8 bytes -> 8 PONG same bytes
// Flow control: each side may have WINDOW bytes of one TCP stream unacknowledged.
// Why: a new connection starts without any TCP / TLS / WebSocket handshake, and a tunnel that dies (network switch, NAT timeout,
// IP change) is noticed by ping within seconds, so every stream on it fails at once and the apps reconnect.
#pragma once
#include "ajk.h"
#include <condition_variable>
#include <deque>
#include <functional>
#include <map>
#include <thread>
#include <vector>

namespace ajk {

// The server closed the MUX request without an answer (older server): use one tunnel per connection.
struct MuxUnsupported : IoError { using IoError::IoError; };

class MuxSession;

class MuxStream {
public:
    MuxStream(std::shared_ptr<MuxSession> s, uint32_t sid, bool udp);
    ~MuxStream() { close(); }
    void awaitStatus();                         // throws IoError
    bool read(Bytes& out);                      // false at end of stream; throws when the session is lost
    void write(const uint8_t* d, size_t n);     // TCP: honours the window; UDP: one datagram
    void finish();                              // half close
    void close();
    // from the session reader (never block)
    void onData(Bytes&& d);
    void onFin();
    void onRst();
    void lost(const std::string& why);
    void onWnd(uint32_t n);
    void onStatus(int st);
    uint32_t id() const { return sid_; }
private:
    std::shared_ptr<MuxSession> s_;
    uint32_t sid_; bool udp_;
    std::mutex m_; std::condition_variable cv_;
    std::deque<Bytes> q_;
    int status_ = -1;
    bool fin_ = false, rst_ = false, lost_ = false, closed_ = false, finSent_ = false;
    std::string why_;
    long long credit_;
    size_t consumed_ = 0;
};
using MuxStreamPtr = std::shared_ptr<MuxStream>;

class MuxSession : public std::enable_shared_from_this<MuxSession> {
public:
    static constexpr int OPEN_TCP = 1, OPEN_UDP = 2, DATA = 3, FIN = 4, RST = 5, WND = 6, PING = 7, PONG = 8, OK = 9;
    static constexpr int WINDOW = 1024 * 1024;
    static constexpr int HDR = 5;
    static constexpr int MAX_DATA = 16384 - HDR;

    // `t` must already carry the MUX command. Throws MuxUnsupported when the server closes it without an answer.
    static std::shared_ptr<MuxSession> open(TunnelPtr t, int timeoutMs);
    ~MuxSession();
    bool alive() const { return !dead_; }
    int active();
    void kill(const std::string& why);
    std::string reason();
    void send(int type, uint32_t sid, const uint8_t* d = nullptr, size_t n = 0);   // throws IoError
    MuxStreamPtr openStream(bool udp, const std::string& host, int port);
    void forget(uint32_t sid);
    void ping();
    double rttMs(int timeoutMs);            // one PING / PONG round trip on the open session
    long long quietMs() const;
    long long sinceTxMs() const;
    long long pingAgeMs() const;            // 0 = no ping outstanding
private:
    explicit MuxSession(TunnelPtr t) : t_(std::move(t)) {}
    void readLoop();
    TunnelPtr t_;
    std::mutex m_;
    std::condition_variable pongCv_;
    std::map<uint32_t, std::shared_ptr<MuxStream>> streams_;
    uint32_t nextId_ = 0;
    std::atomic<bool> dead_{false};
    std::string why_ = "mux session closed";
    std::atomic<long long> lastRx_{0}, lastTx_{0}, pingAt_{0};
    uint64_t pongVal_ = 0;
    std::thread rx_;
};
using MuxSessionPtr = std::shared_ptr<MuxSession>;

class MuxPool {
public:
    using Dialer = std::function<MuxSessionPtr()>;
    MuxPool(Dialer d, int maxSessions, int deadMs);
    ~MuxPool();
    MuxStreamPtr open(bool udp, const std::string& host, int port);   // throws IoError / MuxUnsupported
    void warm();
    void killAll(const std::string& why);
    void setMax(int n) { max_ = std::max(1, std::min(16, n)); }
    bool unsupported() const { return unsupported_; }
    int sessions();
private:
    void keep();
    void background();
    void refused();
    Dialer dialer_;
    std::atomic<int> max_;
    int deadMs_;
    std::mutex m_;
    std::condition_variable cv_;
    std::vector<MuxSessionPtr> list_;
    int dialing_ = 0, refusals_ = 0;
    std::atomic<bool> closed_{false}, unsupported_{false};
    std::atomic<long long> failUntil_{0};
    std::thread keeper_;
};

// A mux stream behind the Tunnel interface the local proxy and TUN code already use.
class MuxTunnel : public Tunnel {
public:
    explicit MuxTunnel(MuxStreamPtr s) : s_(std::move(s)) {}
    ~MuxTunnel() override { s_->close(); }
    void send(const uint8_t* d, size_t n) override { s_->write(d, n); }
    void sendEof() override { s_->finish(); }
    bool recv(Bytes& out) override { if (!checked_) { s_->awaitStatus(); checked_ = true; } return s_->read(out); }
    void awaitConnected() override { if (!checked_) { s_->awaitStatus(); checked_ = true; } }
    void close() override { s_->close(); }
private:
    MuxStreamPtr s_;
    bool checked_ = false;
};

long long muxNowMs();

}  // namespace ajk
