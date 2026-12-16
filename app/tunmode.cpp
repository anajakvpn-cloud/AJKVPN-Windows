#include "tunmode.h"
#include "../core/net.h"

#ifndef _WIN32
// ---------------------------------------------------------------- non-Windows stub (keeps the project buildable on Linux)
struct TunSession::Impl {};
TunSession::TunSession() {}
TunSession::~TunSession() {}
bool TunSession::start(std::shared_ptr<ajk::Client>, int, const std::string&, std::string& err) { err = "TUN mode is only available on Windows"; return false; }
bool TunSession::startWith(bool, std::shared_ptr<ajk::Client>, int, const std::string&, std::string& err) { err = "TUN mode is only available on Windows"; return false; }
void TunSession::stop() {}
void TunSession::refreshRoutes() {}
bool TunSession::engineRunning(std::string&) { return true; }
bool TunSession::routesPresent() { return true; }
bool TunSession::isAdmin() { return false; }
bool TunSession::relaunchAsAdmin(const std::string&) { return false; }
bool TunSession::filesPresent(const std::string&, std::string& missing) { missing = "Windows"; return false; }
void TunSession::cleanupStale() {}
#else
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <shellapi.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace {
const char* kTunName = "AJKVPN";
const char* kTunAddr = "10.77.0.2";
const char* kTunGw = "10.77.0.1";

std::wstring W(const std::string& s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    std::wstring w((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), &w[0], n);
    return w;
}

// Runs a command line hidden, returns the exit code and its combined output.
DWORD runHidden(const std::string& cmdline, std::string* out = nullptr) {
    SECURITY_ATTRIBUTES sa{sizeof sa, nullptr, TRUE};
    HANDLE rd = nullptr, wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return (DWORD)-1;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si{}; si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW; si.wShowWindow = SW_HIDE;
    si.hStdOutput = wr; si.hStdError = wr;
    PROCESS_INFORMATION pi{};
    std::wstring w = W(cmdline);
    BOOL ok = CreateProcessW(nullptr, &w[0], nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(wr);
    if (!ok) { CloseHandle(rd); return (DWORD)-1; }
    char buf[2048]; DWORD n;
    while (ReadFile(rd, buf, sizeof buf, &n, nullptr) && n) if (out) out->append(buf, n);
    CloseHandle(rd);
    WaitForSingleObject(pi.hProcess, 15000);
    DWORD code = 0; GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    return code;
}

std::string tailOf(const std::string& path, size_t maxBytes = 700) {
    HANDLE h = CreateFileW(W(path).c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return "";
    LARGE_INTEGER sz{}; GetFileSizeEx(h, &sz);
    LONGLONG start = sz.QuadPart > (LONGLONG)maxBytes ? sz.QuadPart - (LONGLONG)maxBytes : 0;
    LARGE_INTEGER pos; pos.QuadPart = start; SetFilePointerEx(h, pos, nullptr, FILE_BEGIN);
    std::string s(maxBytes, '\0'); DWORD n = 0; ReadFile(h, &s[0], (DWORD)maxBytes, &n, nullptr); s.resize(n);
    CloseHandle(h);
    return s;
}

bool fileExists(const std::string& p) { DWORD a = GetFileAttributesW(W(p).c_str()); return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY); }

std::string tempFile(const char* name) { char tmp[MAX_PATH]; DWORD n = GetTempPathA(MAX_PATH, tmp); return std::string(tmp, n) + name; }
std::string routesFile() { return tempFile("ajkvpn-tun-routes.txt"); }

// ---- IP Helper wrappers (no netsh / route.exe text parsing, no locale problems)
SOCKADDR_INET v4(const char* ip) { SOCKADDR_INET a{}; a.si_family = AF_INET; inet_pton(AF_INET, ip, &a.Ipv4.sin_addr); return a; }

bool addRoute(const NET_LUID& luid, NET_IFINDEX index, const SOCKADDR_INET& dest, UINT8 prefix, const SOCKADDR_INET& nextHop, ULONG metric, MIB_IPFORWARD_ROW2& made, DWORD& err) {
    MIB_IPFORWARD_ROW2 row; InitializeIpForwardEntry(&row);
    row.InterfaceLuid = luid; row.InterfaceIndex = index;
    row.DestinationPrefix.Prefix = dest; row.DestinationPrefix.PrefixLength = prefix;
    row.NextHop = nextHop;                                         // all zero = on-link
    row.Metric = metric; row.Protocol = MIB_IPPROTO_NETMGMT; row.Origin = NlroManual;
    row.ValidLifetime = 0xffffffff; row.PreferredLifetime = 0xffffffff;
    err = CreateIpForwardEntry2(&row);
    if (err == NO_ERROR || err == ERROR_OBJECT_ALREADY_EXISTS) { made = row; return true; }
    return false;
}

// Route one server address around the tunnel: same next hop / interface as the best current route to it.
bool bypassRoute(const std::string& ip, MIB_IPFORWARD_ROW2& made, std::string& why) {
    SOCKADDR_INET dest = v4(ip.c_str());
    MIB_IPFORWARD_ROW2 best{}; SOCKADDR_INET src{};
    DWORD r = GetBestRoute2(nullptr, 0, nullptr, &dest, 0, &best, &src);
    if (r != NO_ERROR) { why = "no route to the server (error " + std::to_string(r) + ")"; return false; }
    DWORD e = 0;
    if (!addRoute(best.InterfaceLuid, best.InterfaceIndex, dest, 32, best.NextHop, 1, made, e)) { why = "cannot add the bypass route (error " + std::to_string(e) + ")"; return false; }
    return true;
}

// Best route to `ip` that does NOT use the TUN adapter (longest prefix, then lowest route + interface metric). Used after a
// network change, when the TUN's two /1 routes would otherwise win.
bool bestRealRoute(const std::string& ip, const NET_LUID& tun, MIB_IPFORWARD_ROW2& out) {
    SOCKADDR_INET dest = v4(ip.c_str());
    uint32_t d = ntohl(dest.Ipv4.sin_addr.s_addr);
    PMIB_IPFORWARD_TABLE2 t = nullptr;
    if (GetIpForwardTable2(AF_INET, &t) != NO_ERROR || !t) return false;
    int bestLen = -1; ULONG bestMetric = 0xffffffff; bool found = false;
    for (ULONG i = 0; i < t->NumEntries; i++) {
        const MIB_IPFORWARD_ROW2& r = t->Table[i];
        if (r.InterfaceLuid.Value == tun.Value) continue;
        int len = r.DestinationPrefix.PrefixLength;
        if (len == 32 && r.DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr == dest.Ipv4.sin_addr.s_addr) continue;   // our own old bypass route
        uint32_t net = ntohl(r.DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr);
        uint32_t mask = len == 0 ? 0 : 0xffffffffu << (32 - len);
        if ((d & mask) != (net & mask)) continue;
        MIB_IPINTERFACE_ROW ir; InitializeIpInterfaceEntry(&ir); ir.Family = AF_INET; ir.InterfaceLuid = r.InterfaceLuid;
        if (GetIpInterfaceEntry(&ir) != NO_ERROR || !ir.Connected) continue;
        ULONG metric = r.Metric + ir.Metric;
        if (len > bestLen || (len == bestLen && metric < bestMetric)) { bestLen = len; bestMetric = metric; out = r; found = true; }
    }
    FreeMibTable(t);
    return found;
}

// A DNS question section: returns the end offset of the first question and its type (0 on a malformed packet).
bool parseQuestion(const std::string& q, size_t& qend, uint16_t& qtype) {
    if (q.size() < 17) return false;
    size_t i = 12;
    while (i < q.size() && (uint8_t)q[i] != 0) { if ((uint8_t)q[i] & 0xC0) return false; i += 1 + (uint8_t)q[i]; }
    if (i + 5 > q.size()) return false;
    qtype = (uint16_t)(((uint8_t)q[i + 1] << 8) | (uint8_t)q[i + 2]);
    qend = i + 5;
    return true;
}

// DNS over the AJK tunnel (TCP framing). Returns the reply without the 2-byte length.
bool dnsOverTunnel(ajk::Client& c, const char* ip, const std::string& q, std::string& resp) {
    try {
        auto t = c.openTcp(ip, 53);
        auto done = std::make_shared<std::atomic<bool>>(false);
        std::thread([t, done] {                                   // watchdog: never hang on a dead server
            for (int i = 0; i < 60 && !*done; i++) Sleep(100);
            if (!*done) t->close();
        }).detach();
        std::string f; f.push_back((char)(q.size() >> 8)); f.push_back((char)(q.size() & 255)); f += q;
        bool good = false;
        try {
            t->send((const uint8_t*)f.data(), f.size());
            std::string buf; ajk::Bytes b;
            while (t->recv(b)) {
                buf.append((const char*)b.data(), b.size());
                if (buf.size() >= 2) {
                    size_t L = ((size_t)(uint8_t)buf[0] << 8) | (uint8_t)buf[1];
                    if (buf.size() >= 2 + L) { resp = buf.substr(2, L); good = resp.size() >= 12; break; }
                }
            }
        } catch (...) {}
        *done = true; t->close();
        return good;
    } catch (...) { return false; }
}

// One plain HTTP request to 1.1.1.1:443 made by THIS process: it follows the routing table, so it goes
// Wintun -> hev-socks5-tunnel (or tun2socks) -> local SOCKS5 -> AJK tunnel. Cloudflare answers plain HTTP on 443 with a 400 page: any bytes back = it works.
bool trafficPasses(int timeoutMs) {
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return false;
    u_long nb = 1; ioctlsocket(s, FIONBIO, &nb);
    sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons(443); inet_pton(AF_INET, "1.1.1.1", &a.sin_addr);
    connect(s, (sockaddr*)&a, sizeof a);
    auto t0 = std::chrono::steady_clock::now();
    auto left = [&] { return timeoutMs - (int)std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count(); };
    bool ok = false;
    WSAPOLLFD p{}; p.fd = s; p.events = POLLWRNORM;
    if (WSAPoll(&p, 1, std::max(1, left())) > 0 && (p.revents & POLLWRNORM) && !(p.revents & (POLLERR | POLLHUP))) {
        const char* req = "GET / HTTP/1.0\r\nHost: 1.1.1.1\r\nConnection: close\r\n\r\n";
        send(s, req, (int)strlen(req), 0);
        while (left() > 0) {
            WSAPOLLFD r{}; r.fd = s; r.events = POLLRDNORM;
            int n = WSAPoll(&r, 1, std::min(left(), 500));
            if (n > 0) { char b[256]; int got = recv(s, b, sizeof b, 0); if (got > 0) { ok = true; break; } if (got == 0 || WSAGetLastError() != WSAEWOULDBLOCK) break; }
        }
    }
    closesocket(s);
    return ok;
}
}  // namespace

struct TunSession::Impl {
    HANDLE job = nullptr, proc = nullptr;
    std::atomic<bool> run{false};
    SOCKET udp = INVALID_SOCKET;
    std::thread dnsThread;
    std::shared_ptr<ajk::Client> client;
    std::vector<std::string> pinnedHosts;
    std::vector<std::string> bypassIps;
    std::vector<MIB_IPFORWARD_ROW2> routes;                       // every route this session made (deleted again in stop())
    std::vector<MIB_IPFORWARD_ROW2> bypassRows;                   // the server bypass routes (re-made after a network change)
    NET_LUID tunLuid{};
    std::mutex routeMu;
    std::mutex cacheMu;
    std::map<std::string, std::pair<std::chrono::steady_clock::time_point, std::string>> cache;
    std::atomic<int> inflight{0};
    std::string logPath;

    void dnsLoop() {
        std::vector<char> buf(4096);
        while (run) {
            sockaddr_in from{}; int fl = sizeof from;
            int n = recvfrom(udp, buf.data(), (int)buf.size(), 0, (sockaddr*)&from, &fl);
            if (n < 0) { if (!run) break; Sleep(20); continue; }
            if (n < 12 || inflight >= 96) continue;
            std::string q(buf.data(), (size_t)n);
            size_t qend = 0; uint16_t qt = 0;
            if (parseQuestion(q, qend, qt) && qt == 28) {         // AAAA: answer "no data" at once, so apps use IPv4 (all traffic is IPv4 through the tunnel)
                std::string r = q.substr(0, qend);
                r[2] = (char)(0x80 | (q[2] & 0x01));              // QR, RD copied
                r[3] = (char)0x80;                                // RA, NOERROR
                r[6] = r[7] = r[8] = r[9] = r[10] = r[11] = 0;    // no answer / authority / additional records
                sendto(udp, r.data(), (int)r.size(), 0, (sockaddr*)&from, sizeof from);
                continue;
            }
            inflight++;
            std::thread([this, q, from] { answer(q, from); inflight--; }).detach();
        }
    }
    void answer(const std::string& q, sockaddr_in from) {
        std::string key = q.substr(2), resp;
        auto now = std::chrono::steady_clock::now();
        {
            std::lock_guard<std::mutex> g(cacheMu);
            auto it = cache.find(key);
            if (it != cache.end() && now - it->second.first < std::chrono::seconds(60)) resp = it->second.second;
        }
        if (resp.empty()) {
            std::shared_ptr<ajk::Client> c = client;
            if (!c) return;
            if (!dnsOverTunnel(*c, "1.1.1.1", q, resp) && !dnsOverTunnel(*c, "8.8.8.8", q, resp)) return;
            if ((resp[3] & 0x0F) == 0) {
                std::lock_guard<std::mutex> g(cacheMu);
                if (cache.size() > 2048) cache.clear();
                cache[key] = {now, resp};
            }
        }
        resp[0] = q[0]; resp[1] = q[1];                           // transaction id of this query
        if (run) sendto(udp, resp.data(), (int)resp.size(), 0, (sockaddr*)&from, sizeof from);
    }
};

TunSession::TunSession() : d_(new Impl) {}
TunSession::~TunSession() { stop(); }

bool TunSession::isAdmin() {
    BOOL admin = FALSE; PSID grp = nullptr; SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    if (AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &grp)) {
        CheckTokenMembership(nullptr, grp, &admin); FreeSid(grp);
    }
    return admin != FALSE;
}

bool TunSession::relaunchAsAdmin(const std::string& args) {
    wchar_t exe[MAX_PATH]; GetModuleFileNameW(nullptr, exe, MAX_PATH);
    std::wstring wa = W(args);
    HINSTANCE r = ShellExecuteW(nullptr, L"runas", exe, wa.c_str(), nullptr, SW_SHOWNORMAL);
    return (INT_PTR)r > 32;
}

bool TunSession::filesPresent(const std::string& dir, std::string& missing) {
    missing.clear();
    if (!fileExists(dir + "\\wintun.dll")) missing = "wintun.dll";
    if (!fileExists(dir + "\\hev-socks5-tunnel.exe") && !fileExists(dir + "\\tun2socks.exe"))
        missing += std::string(missing.empty() ? "" : ", ") + "hev-socks5-tunnel.exe";
    return missing.empty();
}

void TunSession::cleanupStale() {
    if (!isAdmin()) return;
    std::string list = tailOf(routesFile(), 8192);
    size_t pos = 0;
    while (pos < list.size()) {
        size_t e = list.find('\n', pos); if (e == std::string::npos) e = list.size();
        std::string ip = list.substr(pos, e - pos);
        while (!ip.empty() && (ip.back() == '\r' || ip.back() == ' ')) ip.pop_back();
        if (!ip.empty() && ip.find_first_not_of("0123456789.") == std::string::npos) runHidden("route delete " + ip + " mask 255.255.255.255");
        pos = e + 1;
    }
    DeleteFileW(W(routesFile()).c_str());
    runHidden("taskkill /F /IM hev-socks5-tunnel.exe");
    runHidden("taskkill /F /IM tun2socks.exe");
}

// hev-socks5-tunnel first (C + lwIP: lowest latency, least CPU per Mbps). If it cannot start or moves no traffic
// (an old Windows 7 without the needed updates ...), the whole setup is redone with tun2socks when it is shipped too.
bool TunSession::start(std::shared_ptr<ajk::Client> client, int socksPort, const std::string& exeDir, std::string& err) {
    bool hev = fileExists(exeDir + "\\hev-socks5-tunnel.exe"), t2s = fileExists(exeDir + "\\tun2socks.exe");
    if (hev) {
        if (startWith(true, client, socksPort, exeDir, err)) return true;
        if (!t2s) return false;
        std::string hevErr = err;
        err.clear();
        if (startWith(false, client, socksPort, exeDir, err)) return true;
        err = "hev-socks5-tunnel: " + hevErr + " | tun2socks: " + err;
        return false;
    }
    return startWith(false, client, socksPort, exeDir, err);
}

bool TunSession::startWith(bool hev, std::shared_ptr<ajk::Client> client, int socksPort, const std::string& exeDir, std::string& err) {
    stop();
    Impl& d = *d_;
    d.client = client;
    if (!isAdmin()) { err = "TUN mode needs administrator rights"; return false; }
    std::string missing;
    if (!filesPresent(exeDir, missing)) { err = "TUN mode needs " + missing + " next to AJKVPN.exe (run scripts\\fetch-tun-deps.ps1)"; return false; }
    WSADATA wd; WSAStartup(MAKEWORD(2, 2), &wd);
    cleanupStale();                                                  // leftovers of a crashed run (routes, a stray tun2socks.exe)

    // 1. Every address this client dials (server, its HTTP proxy, a custom AJKDNS resolver) is resolved ONCE now, pinned (no later DNS
    //    lookup can ever go through the tunnel itself) and routed around the tunnel, or its traffic would loop back into it.
    const ajk::Profile& p = client->profile();
    std::vector<std::string> hosts{p.address};
    if (p.hasProxy() && !p.proxyHost().empty()) hosts.push_back(p.proxyHost());
    if (p.isDnsLike()) {
        std::string dh; int dp = 0;
        if (p.dnsTarget(dh, dp) && dh != p.address) hosts.push_back(dh);
    }
    if (p.isVayDns()) { std::string vh = p.vayTargetHost(); if (!vh.empty() && vh != p.address) hosts.push_back(vh); }   // VDNS resolver (UDP / DoT / DoH host)
    std::string rf;
    for (auto& h : hosts) {
        std::string why;
        std::vector<std::string> ips = ajk::resolveV4(h, why);
        if (ips.empty()) { err = "TUN mode needs an IPv4 address for the server"; stop(); return false; }
        ajk::pinHost(h, ips);
        d.pinnedHosts.push_back(h);
        for (auto& ip : ips) {
            bool dup = false; for (auto& x : d.bypassIps) if (x == ip) dup = true;
            if (dup) continue;
            MIB_IPFORWARD_ROW2 made{};
            if (!bypassRoute(ip, made, why)) { err = why; stop(); return false; }
            d.routes.push_back(made); d.bypassRows.push_back(made); d.bypassIps.push_back(ip); rf += ip + "\n";
        }
    }
    if (d.bypassIps.empty()) { err = "No route to the server (are you online?)"; stop(); return false; }
    { HANDLE f = CreateFileW(W(routesFile()).c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
      if (f != INVALID_HANDLE_VALUE) { DWORD n; WriteFile(f, rf.data(), (DWORD)rf.size(), &n, nullptr); CloseHandle(f); } }

    // 2. the packet engine (killed automatically if this app dies: job object)
    const std::string engine = hev ? "hev-socks5-tunnel" : "tun2socks";
    d.logPath = tempFile(hev ? "ajkvpn-hev.log" : "ajkvpn-tun2socks.log");
    SECURITY_ATTRIBUTES sa{sizeof sa, nullptr, TRUE};
    HANDLE log = CreateFileW(W(d.logPath).c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    STARTUPINFOW si{}; si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW; si.wShowWindow = SW_HIDE;
    si.hStdOutput = log; si.hStdError = log;
    PROCESS_INFORMATION pi{};
    std::string cmd;
    if (hev) {
        // hev reads a YAML file. MTU 8500 (hev's own default): ~6x fewer packets per MB through Wintun and lwIP.
        // 4 MB Wintun ring: no dropped packets in a burst at full line speed. SOCKS5 pipeline: greeting + CONNECT in
        // one write, no local round trips per new connection. UDP through UDP ASSOCIATE (games, calls); a quiet UDP
        // session lives 3 min with the gaming switch on (a pause in a match), 1 min otherwise.
        std::string yml =
            std::string("tunnel:\n") +
            "  name: " + kTunName + "\n"
            "  mtu: 8500\n"
            "socks5:\n"
            "  port: " + std::to_string(socksPort) + "\n"
            "  address: 127.0.0.1\n"
            "  udp: 'udp'\n"
            "  pipeline: true\n"
            "misc:\n"
            "  task-stack-size: 86016\n"
            "  wintun-ring-capacity: 4194304\n"
            "  tcp-buffer-size: 262144\n"
            "  udp-recv-buffer-size: 1048576\n"
            "  udp-copy-buffer-nums: 32\n"
            "  connect-timeout: 10000\n"
            "  udp-read-write-timeout: " + std::string(udpGaming_ ? "180000" : "60000") + "\n"
            "  log-level: warn\n";
        std::string cfg = tempFile("ajkvpn-hev.yml");
        HANDLE f = CreateFileW(W(cfg).c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (f == INVALID_HANDLE_VALUE) { err = "Cannot write " + cfg; if (log != INVALID_HANDLE_VALUE) CloseHandle(log); stop(); return false; }
        DWORD n = 0; WriteFile(f, yml.data(), (DWORD)yml.size(), &n, nullptr); CloseHandle(f);
        cmd = "\"" + exeDir + "\\hev-socks5-tunnel.exe\" \"" + cfg + "\"";
    } else {
        cmd = "\"" + exeDir + "\\tun2socks.exe\" -device tun://" + kTunName + " -proxy socks5://127.0.0.1:" + std::to_string(socksPort) + " -loglevel info"
              // tun2socks' TCP stack (gVisor) has small default buffers: 4 MB send / receive + auto-tuning for full speed
              + " -tcp-sndbuf 4MB -tcp-rcvbuf 4MB -tcp-auto-tuning"
              + (udpGaming_ ? " -udp-timeout 3m" : "");
    }
    std::wstring wc = W(cmd), wdir = W(exeDir);
    // above normal priority: a busy PC (a game, a browser) does not delay the packets -> steadier ping
    BOOL ok = CreateProcessW(nullptr, &wc[0], nullptr, nullptr, TRUE, CREATE_NO_WINDOW | ABOVE_NORMAL_PRIORITY_CLASS, nullptr, wdir.c_str(), &si, &pi);
    if (log != INVALID_HANDLE_VALUE) CloseHandle(log);
    if (!ok) { err = "Could not start " + engine + ".exe (error " + std::to_string(GetLastError()) + ")"; stop(); return false; }
    CloseHandle(pi.hThread);
    d.proc = pi.hProcess;
    d.job = CreateJobObjectW(nullptr, nullptr);
    if (d.job) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION jl{}; jl.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(d.job, JobObjectExtendedLimitInformation, &jl, sizeof jl);
        AssignProcessToJobObject(d.job, d.proc);
    }

    // 3. wait for the Wintun adapter to exist AND be up (a leftover adapter of a crashed run exists but stays down until the engine opens it)
    NET_LUID luid{}; NET_IFINDEX idx = 0; bool up = false;
    for (int i = 0; i < 150 && !up; i++) {
        if (WaitForSingleObject(d.proc, 0) == WAIT_OBJECT_0) { err = engine + " stopped: " + tailOf(d.logPath); stop(); return false; }
        if (ConvertInterfaceAliasToLuid(W(kTunName).c_str(), &luid) == NO_ERROR && ConvertInterfaceLuidToIndex(&luid, &idx) == NO_ERROR && idx) {
            MIB_IF_ROW2 row{}; row.InterfaceLuid = luid;
            if (GetIfEntry2(&row) == NO_ERROR && row.OperStatus == IfOperStatusUp) up = true;
        }
        if (!up) Sleep(100);
    }
    if (!up) { err = "The TUN adapter did not come up: " + tailOf(d.logPath); stop(); return false; }
    d.tunLuid = luid;

    // 4. address, metric, routes (two /1 routes beat the default route without touching it), DNS
    MIB_UNICASTIPADDRESS_ROW ar; InitializeUnicastIpAddressEntry(&ar);
    ar.InterfaceLuid = luid; ar.Address = v4(kTunAddr); ar.OnLinkPrefixLength = 24; ar.DadState = IpDadStatePreferred;
    DWORD r = CreateUnicastIpAddressEntry(&ar);
    if (r != NO_ERROR && r != ERROR_OBJECT_ALREADY_EXISTS) {
        std::string n = std::string("\"") + kTunName + "\"";
        if (runHidden("netsh interface ip set address name=" + n + " static " + kTunAddr + " 255.255.255.0") != 0) { err = "Cannot set the TUN adapter address (error " + std::to_string(r) + ")"; stop(); return false; }
    }
    MIB_IPINTERFACE_ROW ir; InitializeIpInterfaceEntry(&ir); ir.Family = AF_INET; ir.InterfaceLuid = luid;
    if (GetIpInterfaceEntry(&ir) == NO_ERROR) { ir.UseAutomaticMetric = FALSE; ir.Metric = 1; ir.SitePrefixLength = 0; SetIpInterfaceEntry(&ir); }
    {
        SOCKADDR_INET gw = v4(kTunGw); MIB_IPFORWARD_ROW2 made{}; DWORD e = 0;
        bool a = addRoute(luid, idx, v4("0.0.0.0"), 1, gw, 1, made, e); if (a) d.routes.push_back(made);
        bool b = a && addRoute(luid, idx, v4("128.0.0.0"), 1, gw, 1, made, e); if (b) d.routes.push_back(made);
        if (!a || !b) { err = "Cannot add the tunnel routes (error " + std::to_string(e) + ")"; stop(); return false; }
    }
    { std::string n = std::string("\"") + kTunName + "\"";
      if (runHidden("netsh interface ipv4 set dnsservers name=" + n + " source=static address=" + kTunAddr + " validate=no") != 0)
          runHidden("netsh interface ip set dns name=" + n + " static " + kTunAddr + " validate=no"); }

    // 5. DNS forwarder on the TUN address
    d.udp = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons(53); inet_pton(AF_INET, kTunAddr, &a.sin_addr);
    bool bound = false;
    for (int i = 0; i < 50 && !bound; i++) { if (bind(d.udp, (sockaddr*)&a, sizeof a) == 0) bound = true; else Sleep(100); }   // the address may need a moment
    if (!bound) { err = "Cannot start the DNS forwarder on " + std::string(kTunAddr) + ":53 (port 53 is in use?)"; stop(); return false; }
    d.run = true;
    d.dnsThread = std::thread([&d] { d.dnsLoop(); });
    runHidden("ipconfig /flushdns");

    // 6. end-to-end test: a real request through the adapter. Better a clear error now than a "connected" tunnel that moves nothing.
    bool passes = false;
    for (int i = 0; i < 2 && !passes; i++) passes = trafficPasses(9000);
    if (!passes) {
        err = "The TUN adapter is up but no traffic passes through the tunnel. " + engine + " log (" + d.logPath + "): " + tailOf(d.logPath, 500);
        stop(); return false;
    }
    return true;
}

void TunSession::refreshRoutes() {
    if (!d_) return;
    Impl& d = *d_;
    std::lock_guard<std::mutex> g(d.routeMu);
    if (!d.run) return;
    for (auto& old : d.bypassRows) {
        DeleteIpForwardEntry2(&old);
        for (auto it = d.routes.begin(); it != d.routes.end(); ++it)
            if (memcmp(&it->DestinationPrefix, &old.DestinationPrefix, sizeof old.DestinationPrefix) == 0 && it->InterfaceLuid.Value == old.InterfaceLuid.Value) { d.routes.erase(it); break; }
    }
    d.bypassRows.clear();
    for (auto& ip : d.bypassIps) {
        MIB_IPFORWARD_ROW2 best{}, made{}; DWORD e = 0;
        if (!bestRealRoute(ip, d.tunLuid, best)) continue;            // offline right now: the next change will try again
        if (addRoute(best.InterfaceLuid, best.InterfaceIndex, v4(ip.c_str()), 32, best.NextHop, 1, made, e)) { d.routes.push_back(made); d.bypassRows.push_back(made); }
    }
}

bool TunSession::engineRunning(std::string& log) {
    if (!d_ || !d_->run || !d_->proc) return true;
    if (WaitForSingleObject(d_->proc, 0) != WAIT_OBJECT_0) return true;
    DWORD code = 0; GetExitCodeProcess(d_->proc, &code);
    log = "exit code " + std::to_string(code) + ": " + tailOf(d_->logPath, 300);
    return false;
}

bool TunSession::routesPresent() {
    if (!d_ || !d_->run) return true;
    Impl& d = *d_;
    std::unique_lock<std::mutex> g(d.routeMu, std::try_to_lock);
    if (!g.owns_lock()) return true;                                  // being re-made right now
    if (d.bypassRows.size() < d.bypassIps.size()) return false;       // one could not be made last time (offline)
    for (const auto& made : d.bypassRows) {
        MIB_IPFORWARD_ROW2 r; InitializeIpForwardEntry(&r);
        r.InterfaceLuid = made.InterfaceLuid; r.InterfaceIndex = made.InterfaceIndex;
        r.DestinationPrefix = made.DestinationPrefix; r.NextHop = made.NextHop;
        DWORD e = GetIpForwardEntry2(&r);
        if (e == ERROR_NOT_FOUND || e == ERROR_FILE_NOT_FOUND) return false;
    }
    return true;
}

void TunSession::stop() {
    if (!d_) return;
    Impl& d = *d_;
    d.run = false;
    if (d.udp != INVALID_SOCKET) { closesocket(d.udp); d.udp = INVALID_SOCKET; }
    if (d.dnsThread.joinable()) d.dnsThread.join();
    { std::lock_guard<std::mutex> g(d.routeMu);
      for (auto it = d.routes.rbegin(); it != d.routes.rend(); ++it) DeleteIpForwardEntry2(&*it);
      d.routes.clear(); d.bypassRows.clear(); }
    d.bypassIps.clear();
    DeleteFileW(W(routesFile()).c_str());
    if (d.proc) { TerminateProcess(d.proc, 0); WaitForSingleObject(d.proc, 3000); CloseHandle(d.proc); d.proc = nullptr; }
    if (d.job) { CloseHandle(d.job); d.job = nullptr; }
    for (auto& h : d.pinnedHosts) ajk::unpinHost(h);
    d.pinnedHosts.clear();
    d.client.reset();
    if (d.proc == nullptr && !d.logPath.empty()) runHidden("ipconfig /flushdns");
}
#endif
