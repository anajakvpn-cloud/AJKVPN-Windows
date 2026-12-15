// One AJK server entry and the ajk:// link format. Port of core/Profile.java.
#pragma once
#include <stdexcept>
#include <string>
#include <vector>

namespace ajk {

struct LinkError : std::runtime_error { using std::runtime_error::runtime_error; };

struct Profile {
    std::string secret, address = "", type = "ws", security = "none", path = "/ajk", host, sni, hostcdn, proxy, payload,
                resolver, dnsType = "txt", name = "AJK", bind,
                proto = "vless", net = "tcp", pubkey;
    int port = 80;
    bool insecure = false, lock = false, notice = false;
    long long exp = 0;

    bool isTls() const { return security == "tls"; }
    bool isDns() const { return type == "dns"; }
    bool isDns2() const { return type == "dns2"; }
    bool isDnsLike() const { return isDns() || isDns2(); }
    bool isVayDns() const { return type == "vaydns"; }          // "vdns" in the app and in links
    bool isSocks5() const { return type == "socks5"; }
    bool isExpired() const;
    bool hasProxy() const;
    bool proxyAllowed() const { return type == "ws" && security == "none"; }
    std::string proxyHost() const;
    int proxyPort() const;
    // Host header / :authority. No host in the link but TLS with an SNI: the SNI is used (vless grpc / ws / xhttp ...), like the phone.
    std::string hostHeader() const { return !host.empty() ? host : (isTls() && !sni.empty()) ? sni : address; }
    std::string serverName() const { return !sni.empty() ? sni : !host.empty() ? host : address; }
    std::string uid() const;                       // AJK-XXXX-XXXX-XXXX-XXXX
    // Empty = this build can connect with the entry, else the reason (SOCKS5 upstream and notice entries only).
    std::string unsupportedReason() const;
    // (host, port) the AJKDNS / AJKDNS2 client sends its UDP queries to: the custom resolver if set, else address:port.
    bool dnsTarget(std::string& host, int& port) const;
    // Where the VDNS client sends its queries: "host[:port]" (UDP), "tls://host[:port]" (DoT) or "https://host/path" (DoH).
    std::string vayTarget() const;
    // Host name / address of that target, for the TUN bypass route (empty if it cannot be parsed).
    std::string vayTargetHost() const;

    void validate();                               // throws LinkError
    bool isAutoProxy() const;
    std::string toLink(bool compact = false) const;
    std::string toShareLink() const;           // plain compact link, or ajk://L1.… for a locked profile
    static Profile parse(const std::string& link); // throws LinkError

    static std::string autoProxy(const std::string& address);
    static std::string autoPayload(const std::string& address);
};

// Finds every ajk:// link in free text (one per line or separated by spaces).
std::vector<std::string> extractLinks(const std::string& text);
std::string pctDecode(const std::string& s, bool plusIsSpace);
std::string pctEncode(const std::string& s, const std::string& safe, bool plus);

}  // namespace ajk
