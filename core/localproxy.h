// Local SOCKS5 + HTTP(S) proxy on 127.0.0.1 that relays every connection through an AJK tunnel.
#pragma once
#include "ajk.h"
#include <atomic>
#include <functional>
#include <mutex>
#include <set>
#include <thread>

namespace ajk {

// Always owned by a shared_ptr (make_shared): every connection thread holds a reference, so the proxy outlives the
// threads that use it. Before, switching servers destroyed it while browser connections were still running -> crash.
class LocalProxy : public std::enable_shared_from_this<LocalProxy> {
public:
    ~LocalProxy() { stop(); }
    bool start(std::shared_ptr<Client> client, int port, std::string& err);   // port 0 = pick a free one
    // Stops accepting and closes every open connection and tunnel (their threads end on their own). Port free on return.
    void stop();
    int port() const { return lis_.port(); }
    bool running() const { return running_; }
    uint64_t bytesUp() const { return up_; }
    uint64_t bytesDown() const { return down_; }
    int activeFlows() const { return active_; }
    std::function<void(const std::string&)> onError;     // called from worker threads
    // QUIC / HTTP3 (UDP 443) through the tunnel (XUDP over mux) instead of dropping it so browsers use TCP
    void setAllowQuic(bool on) { allowQuic_ = on; }
    // UDP through the tunnel (games, voice calls, QUIC). Off: only DNS (port 53); other UDP is dropped.
    void setUdp(bool on) { udpOn_ = on; }
    // Network changed: every running connection rides on a tunnel socket of the OLD path that is dead but would only fail after
    // minutes. Close them now so the apps reconnect at once over the new network.
    void resetFlows();
private:
    Listener lis_;
    std::shared_ptr<Client> client_;
    std::atomic<bool> running_{false};
    std::atomic<uint64_t> up_{0}, down_{0};
    std::atomic<int> active_{0};
    std::atomic<bool> allowQuic_{false};
    std::atomic<bool> udpOn_{true};
    std::mutex liveMu_;
    std::set<TunnelPtr> live_;
    std::set<SockPtr> socks_;                      // app connections being served (closed by stop())
    std::thread acceptor_;
    void serve(SockPtr c);
    void handle(SockPtr c);
    void relay(SockPtr c, TunnelPtr t);
    void udpAssociate(SockPtr c);
};

}  // namespace ajk
