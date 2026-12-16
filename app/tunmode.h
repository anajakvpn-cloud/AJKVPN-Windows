// Full-device "TUN mode": Wintun adapter + hev-socks5-tunnel (tun2socks as fallback) -> local SOCKS5 -> AJK tunnel, plus a DNS forwarder (UDP DNS from
// Windows -> TCP DNS through the AJK tunnel; AAAA answered empty so apps stay on IPv4) and bypass routes for the server.
// Windows only; on other platforms start() fails with a clear message. Qt-free so it can run on worker threads.
#pragma once
#include "../core/ajk.h"
#include <memory>
#include <string>

class TunSession {
public:
    TunSession();
    ~TunSession();
    // Blocking (call from a worker thread). Needs administrator rights, wintun.dll and hev-socks5-tunnel.exe (or tun2socks.exe) in exeDir.
    // On success traffic through the adapter has been tested end to end.
    bool start(std::shared_ptr<ajk::Client> client, int socksPort, const std::string& exeDir, std::string& err);
    void stop();
    // UDP for games: a quiet UDP session is kept for 3 min (default 1 min cut long pauses in a match)
    void setUdpGaming(bool on) { udpGaming_ = on; }
    // The PC moved to another network: re-create the server's bypass routes through the CURRENT real gateway / adapter.
    // Before, they stayed on the old one, so the tunnel's own traffic had no way out until the user reconnected.
    void refreshRoutes();
    // Checked every few seconds while connected (cheap, no waiting):
    bool engineRunning(std::string& log);   // false: the packet engine stopped by itself, log = the end of its log
    bool routesPresent();                   // false: Windows dropped a server bypass route (Wi-Fi / adapter reset) -> refreshRoutes()
    static bool isAdmin();
    static bool relaunchAsAdmin(const std::string& args = "--elevated --connect");   // UAC prompt; true if the elevated copy was started
    static bool filesPresent(const std::string& exeDir, std::string& missing);
    // After a crash: remove the bypass routes and the engine (hev-socks5-tunnel.exe / tun2socks.exe) a previous run left behind (needs administrator).
    static void cleanupStale();
private:
    bool startWith(bool hev, std::shared_ptr<ajk::Client> client, int socksPort, const std::string& exeDir, std::string& err);
    struct Impl;
    std::unique_ptr<Impl> d_;
    bool udpGaming_ = true;
};
