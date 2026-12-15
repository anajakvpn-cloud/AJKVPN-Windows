#include "profile.h"
#include "crypto.h"
#include "lock.h"
#include <algorithm>
#include <ctime>
#include <map>

namespace ajk {

static std::string lower(std::string s) { for (auto& c : s) c = (char)tolower((unsigned char)c); return s; }
static std::string trim(const std::string& s) {
    size_t a = s.find_first_not_of(" \t\r\n"), b = s.find_last_not_of(" \t\r\n");
    return a == std::string::npos ? "" : s.substr(a, b - a + 1);
}
static bool isHex(char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }

std::string pctDecode(const std::string& s, bool plus) {
    std::string o;
    for (size_t i = 0; i < s.size(); i++) {
        if (s[i] == '%' && i + 2 < s.size() + 0 && isHex(s[i + 1]) && isHex(s[i + 2])) { o += (char)std::stoi(s.substr(i + 1, 2), nullptr, 16); i += 2; }
        else if (s[i] == '+' && plus) o += ' ';
        else o += s[i];
    }
    return o;
}
std::string pctEncode(const std::string& s, const std::string& safe, bool plus) {
    std::string o; static const char* H = "0123456789ABCDEF";
    for (unsigned char c : s) {
        if (isalnum(c) || c == '_' || c == '.' || c == '-' || c == '~' || safe.find((char)c) != std::string::npos) o += (char)c;
        else if (plus && c == ' ') o += '+';
        else { o += '%'; o += H[c >> 4]; o += H[c & 15]; }
    }
    return o;
}

bool Profile::isExpired() const { return exp > 0 && (long long)time(nullptr) >= exp; }
bool Profile::hasProxy() const { return !trim(proxy).empty(); }

std::string Profile::proxyHost() const {
    std::string x = trim(proxy);
    if (!x.empty() && x[0] == '[') { size_t e = x.find(']'); return e != std::string::npos ? x.substr(1, e - 1) : x.substr(1); }
    size_t c = x.rfind(':');
    return c != std::string::npos ? x.substr(0, c) : x;
}
int Profile::proxyPort() const {
    std::string x = trim(proxy);
    size_t c = x.rfind(':');
    if (c == std::string::npos || (!x.empty() && x.back() == ']')) return 80;
    try { return std::stoi(trim(x.substr(c + 1))); } catch (...) { return -1; }
}

static std::string hostLit(const std::string& a0) {
    std::string a = trim(a0);
    return a.find(':') != std::string::npos && (a.empty() || a[0] != '[') ? "[" + a + "]" : a;
}
std::string Profile::autoProxy(const std::string& a) { return hostLit(a) + ":80"; }
std::string Profile::autoPayload(const std::string& a) {
    std::string h = hostLit(a);
    return "GET /cdn-cgi/trace HTTP/1.1[crlf]Host: " + h + "[crlf][crlf]GET-RAY / HTTP/1.1[crlf]Host: [hostdomainvpscdn][crlf]"
           "Connection: AJK Upgrade[crlf]User-Agent:https://" + h + "/ [ua][crlf]Upgrade:websocket: AJK[crlf][crlf]";
}
bool Profile::isAutoProxy() const { return hasProxy() && trim(proxy) == autoProxy(address) && trim(payload) == autoPayload(address); }

std::string Profile::uid() const {
    static const char* B32 = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    Bytes d = sha256((const uint8_t*)secret.data(), secret.size());
    std::string s = "AJK";
    for (int g = 0; g < 16; g++) {
        if (g % 4 == 0) s += '-';
        int bit = 75 - 5 * g, v = 0;
        for (int b = 0; b < 5; b++) { int pos = bit + b, idx = 9 - pos / 8; v |= ((d[idx] >> (pos % 8)) & 1) << b; }
        s += B32[v];
    }
    return s;
}

std::string Profile::unsupportedReason() const {
    if (type == "v2ray" && ((proto != "vless" && proto != "vmess") || (net != "tcp" && net != "ws" && net != "httpupgrade" && net != "grpc" && net != "xhttp" && net != "splithttp")))
        return "V2RAY connects with VLESS or VMess over TCP, WS, HTTPUPGRADE, gRPC or XHTTP only";
    if (notice) return "This entry is only a notice";
    return "";
}

static bool splitHostPort(const std::string& value, int defPort, std::string& host, int& port) {
    std::string x = trim(value);
    if (x.empty()) return false;
    std::string p;
    if (x[0] == '[') {
        size_t e = x.find(']'); if (e == std::string::npos) return false;
        host = x.substr(1, e - 1);
        std::string rest = x.substr(e + 1);
        if (!rest.empty()) { if (rest[0] != ':') return false; p = rest.substr(1); }
    } else if (x.find(':') != std::string::npos && x.find(':') == x.rfind(':')) {
        size_t c = x.find(':'); host = x.substr(0, c); p = x.substr(c + 1);
    } else host = x;
    host = trim(host);
    if (host.empty() || host.find(' ') != std::string::npos) return false;
    port = defPort;
    if (!trim(p).empty()) { try { port = std::stoi(trim(p)); } catch (...) { return false; } }
    return port >= 1 && port <= 65535;
}

bool Profile::dnsTarget(std::string& h, int& p) const {
    if (!trim(resolver).empty() && splitHostPort(resolver, 53, h, p)) return true;
    h = trim(address); p = port;
    return !h.empty() && p >= 1 && p <= 65535;
}

std::string Profile::vayTarget() const {
    std::string r = trim(resolver);
    if (!r.empty()) return r;
    return (address.find(':') != std::string::npos && address[0] != '[' ? "[" + address + "]" : address) + ":" + std::to_string(port);
}
std::string Profile::vayTargetHost() const {
    std::string t = vayTarget(), l = lower(t);
    if (l.rfind("https://", 0) == 0) { std::string r = t.substr(8); size_t s = r.find('/'); if (s != std::string::npos) r = r.substr(0, s); t = r; }
    else if (l.rfind("tls://", 0) == 0 || l.rfind("dot://", 0) == 0) t = t.substr(6);
    else if (l.rfind("tcp-tls://", 0) == 0) t = t.substr(10);
    std::string h; int p;
    return splitHostPort(t, 53, h, p) ? h : std::string();
}

static bool validUuid(const std::string& s0) {
    std::string h; for (char c : trim(s0)) if (c != '-') h += c;
    return h.size() == 32 && std::all_of(h.begin(), h.end(), isHex);
}

void Profile::validate() {
    if (type == "vdns") type = "vaydns";                    // "vdns" is the app name of this transport
    if (!isSocks5() && trim(secret).empty()) throw LinkError("Secret is empty");
    if (isVayDns()) {
        std::string h; int p;
        if (splitHostPort(address, port, h, p)) { address = h; port = p; }
        std::string rv = trim(resolver), lo = lower(rv);
        if (rv.empty()) resolver.clear();
        else if (lo.rfind("https://", 0) == 0) resolver = rv;                                  // DoH
        else {
            std::string pre;
            if (lo.rfind("tls://", 0) == 0 || lo.rfind("dot://", 0) == 0) { pre = "tls://"; rv = rv.substr(6); }   // DoT
            std::string rh; int rp;
            if (!splitHostPort(rv, pre.empty() ? 53 : 853, rh, rp)) throw LinkError("Resolver must be host:port, tls://host:853 or https://host/dns-query");
            resolver = pre + (rh.find(':') != std::string::npos ? "[" + rh + "]" : rh) + ":" + std::to_string(rp);
        }
    } else if (isDnsLike()) {                                                                   // "8.8.8.8:53" typed into the address field
        std::string h; int p;
        if (splitHostPort(address, port, h, p)) { address = h; port = p; }
        std::string rv = isDns() ? trim(resolver) : std::string();                              // dns2: no custom DNS
        if (rv.empty()) resolver.clear();
        else {
            std::string rh; int rp;
            if (!splitHostPort(rv, 53, rh, rp)) throw LinkError("Resolver must be host:port (e.g. 8.8.8.8:53 or ipvps:53)");
            resolver = (rh.find(':') != std::string::npos ? "[" + rh + "]" : rh) + ":" + std::to_string(rp);
        }
    } else resolver.clear();
    if (trim(address).empty()) throw LinkError("Address is empty");
    if (port < 1 || port > 65535) throw LinkError("Port must be 1-65535");
    bool known = false;
    for (const char* t : {"ws", "xhttp", "grpc", "httpupgrade", "dns", "dns2", "vaydns", "socks5", "v2ray"}) known = known || type == t;
    if (!known) throw LinkError("Type must be ws, xhttp, grpc, httpupgrade, dns, dns2, vdns, socks5 or v2ray");
    if (type == "v2ray") {
        if (!validUuid(secret)) throw LinkError("V2RAY needs a UUID");
        if (proto != "vless" && proto != "vmess") throw LinkError("V2RAY protocol must be vless or vmess");
        if (net != "tcp" && net != "ws" && net != "grpc" && net != "httpupgrade" && net != "xhttp" && net != "splithttp") throw LinkError("V2RAY transport must be tcp, ws, grpc, httpupgrade or xhttp");
    }
    if (security != "none" && security != "tls") throw LinkError("Security must be none or tls");
    std::string dt = lower(trim(dnsType));
    if (isVayDns()) {
        static const char* kinds[] = {"txt", "null", "cname", "ns", "mx", "srv", "a", "aaaa", "caa"};
        if (dt.empty()) dt = "txt";
        bool ok = false; for (const char* k : kinds) ok = ok || dt == k;
        if (!ok) throw LinkError("VDNS record must be txt, null, cname, ns, mx, srv, a, aaaa or caa");
        dnsType = dt;
    }
    else if (dt == "null" || dt == "raw" || dt == "10") dnsType = "null";
    else if (dt == "txt" || dt == "text" || dt == "16" || dt.empty()) dnsType = "txt";
    else if (dt == "dnskey" || dt == "key" || dt == "48") dnsType = "dnskey";
    else throw LinkError("DNS record must be txt, dnskey or null");
    if (isDns() && security != "none") throw LinkError("DNS transport requires security None");
    if (isDns() && trim(host).empty()) throw LinkError("DNS transport needs Host = delegated zone (e.g. t.example.com)");
    if (isDns2()) {
        if (security != "none") throw LinkError("AJKDNS2 transport requires security None");
        std::string t = lower(trim(host));
        bool ok = t.size() >= 3 && t.size() <= 16 && std::all_of(t.begin(), t.end(), [](char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'); });
        if (!ok) throw LinkError("AJKDNS2 transport needs Host = tag (3-16 lowercase letters/digits)");
        host = t;
    }
    if (isVayDns()) {
        if (security != "none") throw LinkError("VDNS transport requires security None");
        std::string d = lower(trim(host));
        while (!d.empty() && d.back() == '.') d.pop_back();
        bool ok = !d.empty() && d.find('.') != std::string::npos && d.front() != '.' && d.find("..") == std::string::npos;
        for (char ch : d) if (!(isalnum((unsigned char)ch) || ch == '_' || ch == '-' || ch == '.')) ok = false;
        if (!ok) throw LinkError("VDNS transport needs Host = tunnel domain (e.g. t.example.com)");
        host = d;
        pubkey = lower(trim(pubkey));
        if (pubkey.size() != 64 || !std::all_of(pubkey.begin(), pubkey.end(), isHex)) throw LinkError("VDNS transport needs the server public key (64 hex characters, pubkey= in the link)");
    } else pubkey.clear();
    // TLS with an SNI but no host: the host is filled from the SNI (ws / xhttp / grpc / httpupgrade, ajk and v2ray alike), like the phone
    if (isTls() && trim(host).empty() && !trim(sni).empty()) host = trim(sni);
    if (isTls() && trim(sni).empty() && !trim(host).empty()) sni = trim(host);       // and the other way round: host typed, SNI empty
    if (path.empty() || path[0] != '/') path = "/" + path;
    if (trim(name).empty()) name = "AJK";
    proxy = trim(proxy);
    if (!proxy.empty()) {
        if (!proxyAllowed()) throw LinkError("Proxy works only with WS + None (not XHTTP, not TLS)");
        if (proxyHost().empty()) throw LinkError("Proxy host is empty (use host:port)");
        int pp = proxyPort();
        if (pp < 1 || pp > 65535) throw LinkError("Proxy port must be 1-65535");
    }
}

std::string Profile::toShareLink() const {
    if (!lock) return toLink(true);
    std::string blob = lock::encryptL1(toLink(true));         // no host / secret visible
    if (blob.empty()) throw LinkError("cannot lock link");
    return "ajk://L1." + blob;
}

std::string Profile::toLink(bool compact) const {
    bool autoP = compact && isAutoProxy();
    std::string s = "ajk://" + pctEncode(secret, "", false) + "@";
    s += address.find(':') != std::string::npos ? "[" + address + "]" : address;
    s += ":" + std::to_string(port) + "?type=" + type + "&security=" + security;
    if (!isSocks5()) s += "&path=" + pctEncode(path, "", true);
    if (isDnsLike() || isVayDns()) s += "&dns_type=" + pctEncode(dnsType, "", true);
    if (isDns() && !resolver.empty()) s += "&resolver=" + pctEncode(resolver, "", true);
    if (!host.empty() && !isSocks5()) s += "&host=" + pctEncode(host, "", true);
    if (!sni.empty()) s += "&sni=" + pctEncode(sni, "", true);
    if (!hostcdn.empty()) s += "&hostcdn=" + pctEncode(hostcdn, "", true);
    if (autoP) s += "&proxy=1";
    else {
        if (!proxy.empty()) s += "&proxy=" + pctEncode(proxy, "", true);
        if (!payload.empty()) s += "&payload=" + pctEncode(payload, "", true);
    }
    if (type == "v2ray") s += "&proto=" + proto + "&net=" + net;
    if (isVayDns()) {
        if (!pubkey.empty()) s += "&pubkey=" + pctEncode(pubkey, "", true);
        if (!resolver.empty()) s += "&resolver=" + pctEncode(resolver, "", true);
    }
    if (insecure) s += "&insecure=1";
    if (lock) s += "&lock=1";
    if (exp > 0) s += "&exp=" + std::to_string(exp);
    if (notice) s += "&notice=1";
    if (!bind.empty()) s += "&uuid=" + pctEncode(bind, "", true);
    s += "#" + pctEncode(name, "/", false);
    return s;
}

static bool flag(const std::string& v) { std::string x = lower(trim(v)); return x == "1" || x == "true" || x == "on" || x == "yes"; }

Profile Profile::parse(const std::string& link) {
    std::string s = trim(link);
    if (lower(s.substr(0, 8)) == "vless://") {            // rewrite to the ajk form: type -> net, type=v2ray
        std::string body = s.substr(8), frag;
        size_t h = body.find('#'); if (h != std::string::npos) { frag = body.substr(h); body = body.substr(0, h); }
        size_t q = body.find('?');
        std::string query = q == std::string::npos ? "" : "&" + body.substr(q + 1);
        body = body.substr(0, q);
        if (query.find("security=reality") != std::string::npos) throw LinkError("REALITY is not supported (only no security or TLS)");   // flow=xtls-rprx-* is ignored: plain VLESS, like the phone
        size_t t = query.find("&type="); if (t != std::string::npos) query.replace(t, 6, "&net=");
        size_t sn = query.find("&serviceName=");
        if (sn != std::string::npos && query.find("&path=") == std::string::npos) query.replace(sn, 13, "&path=");
        if (query.find("&path=") == std::string::npos) query += "&path=%2F";
        s = "ajk://" + body + "?type=v2ray&proto=vless" + query + frag;
    }
    if (lower(s.substr(0, 8)) == "vmess://") {            // base64 JSON (v2rayN format)
        Bytes raw;
        if (!base64Decode(s.substr(8, s.find('#') == std::string::npos ? std::string::npos : s.find('#') - 8), raw)) throw LinkError("Damaged vmess link");
        const std::string j(raw.begin(), raw.end());
        auto val = [&j](const std::string& k) -> std::string {
            size_t i = j.find("\"" + k + "\"");
            if (i == std::string::npos || (i = j.find(':', i + k.size() + 2)) == std::string::npos) return "";
            i = j.find_first_not_of(" \t\r\n", i + 1);
            if (i == std::string::npos) return "";
            if (j[i] != '"') return trim(j.substr(i, j.find_first_of(",}", i) - i));
            std::string o;
            for (i++; i < j.size() && j[i] != '"'; i++) { if (j[i] == '\\' && i + 1 < j.size()) i++; o += j[i]; }
            return o;
        };
        Profile p;
        p.type = "v2ray"; p.proto = "vmess";
        p.secret = val("id"); p.address = lower(val("add")); p.host = val("host"); p.sni = val("sni");
        p.net = val("net").empty() ? "tcp" : val("net");
        p.path = val("path").empty() ? "/" : val("path");
        p.security = val("tls") == "tls" ? "tls" : "none";
        try { p.port = std::stoi(val("port")); } catch (...) { throw LinkError("Bad port in vmess link"); }
        p.name = val("ps").empty() ? "VMess" : val("ps");
        p.validate();
        return p;
    }
    if (s.size() < 7 || lower(s.substr(0, 6)) != "ajk://") throw LinkError("Not an ajk:// link");
    s = s.substr(6);
    if (s.rfind("L2.", 0) == 0 || s.rfind("L1.", 0) == 0) {           // locked link: decrypt, then parse the plain link inside
        bool l2 = s[1] == '2';
        std::string blob = s.substr(3);
        size_t cut = blob.find('#'); if (cut != std::string::npos) blob = blob.substr(0, cut);
        Bytes raw; std::string plain, why;
        if (!base64Decode(trim(blob), raw)) throw LinkError("Locked link is damaged");
        if (l2) { if (!lock::decryptL2(raw, plain, why)) throw LinkError(why.empty() ? "Locked link is for another device or damaged" : why); }
        else if (!lock::decryptL1(raw, plain, why)) throw LinkError(why);
        std::string pl = lower(trim(plain));
        if (pl.rfind("ajk://l1.", 0) == 0 || pl.rfind("ajk://l2.", 0) == 0) throw LinkError("Locked link is not valid");
        return parse(plain);
    }
    std::string frag, query;
    size_t h = s.find('#'); if (h != std::string::npos) { frag = s.substr(h + 1); s = s.substr(0, h); }
    size_t q = s.find('?'); if (q != std::string::npos) { query = s.substr(q + 1); s = s.substr(0, q); }
    size_t sl = s.find('/'); if (sl != std::string::npos) s = s.substr(0, sl);
    size_t at = s.rfind('@');
    if (at == std::string::npos || (at == 0 && lower(query).find("type=socks5") == std::string::npos)) throw LinkError("Link has no secret (SECRET@host:port)");
    std::string user = s.substr(0, at), hostPort = s.substr(at + 1);
    if (!hostPort.empty() && hostPort[0] == '[' && hostPort.find(']') == std::string::npos) hostPort = hostPort.substr(1);
    std::string hostName, portStr;
    if (!hostPort.empty() && hostPort[0] == '[') {
        size_t e = hostPort.find(']');
        if (e == std::string::npos) throw LinkError("Bad IPv6 address");
        hostName = hostPort.substr(1, e - 1);
        std::string rest = hostPort.substr(e + 1);
        if (!rest.empty() && rest[0] == ':') portStr = rest.substr(1);
    } else {
        size_t c = hostPort.rfind(':');
        if (c != std::string::npos) { hostName = hostPort.substr(0, c); portStr = hostPort.substr(c + 1); } else hostName = hostPort;
    }
    if (hostName.empty()) throw LinkError("Link has no host");

    Profile p;
    p.secret = pctDecode(user, false);
    p.address = lower(hostName);
    std::map<std::string, std::string> m;
    size_t pos = 0;
    while (pos <= query.size() && !query.empty()) {
        size_t amp = query.find('&', pos); if (amp == std::string::npos) amp = query.size();
        std::string kv = query.substr(pos, amp - pos);
        size_t eq = kv.find('=');
        if (eq != std::string::npos) { std::string k = pctDecode(kv.substr(0, eq), true); if (!m.count(k)) m[k] = pctDecode(kv.substr(eq + 1), true); }
        pos = amp + 1;
    }
    auto get = [&](const char* k, const std::string& d = "") { auto it = m.find(k); return it == m.end() ? d : it->second; };
    p.dnsType = "txt";
    for (const char* k : {"dns_type", "dnsrecord", "record", "qtype"}) if (m.count(k)) { p.dnsType = m[k]; break; }
    p.security = get("security", "none");
    p.type = get("type", "ws");
    if (lower(p.type) == "vdns") p.type = "vaydns";                    // "vdns" is the app name of this transport
    if (trim(portStr).empty()) p.port = (p.isDnsLike() || p.isVayDns()) ? 53 : p.isSocks5() ? 1080 : p.security == "tls" ? 443 : 80;
    else { try { p.port = std::stoi(trim(portStr)); } catch (...) { throw LinkError("Bad port: " + portStr); } }
    p.path = get("path", "/ajk");
    p.host = get("host"); p.sni = get("sni"); p.hostcdn = get("hostcdn");
    p.resolver = trim(get("resolver")); p.proxy = trim(get("proxy")); p.payload = get("payload");
    if (flag(p.proxy)) { p.proxy = autoProxy(p.address); if (trim(p.payload).empty()) p.payload = autoPayload(p.address); }
    p.insecure = flag(get("insecure", "0"));
    p.lock = flag(get("lock", "0"));
    try { p.exp = m.count("exp") ? std::stoll(trim(m["exp"])) : 0; } catch (...) { p.exp = 0; }
    p.notice = flag(get("notice", "0"));
    p.bind = trim(get("uuid")); for (auto& c : p.bind) c = (char)toupper((unsigned char)c);
    p.proto = get("proto", "vless"); p.net = get("net", "tcp"); p.pubkey = trim(get("pubkey"));
    std::string nm = pctDecode(frag, false);
    p.name = nm.empty() ? "AJK" : nm;
    p.validate();
    return p;
}

std::vector<std::string> extractLinks(const std::string& text) {
    std::vector<std::string> out;
    std::string low = lower(text);
    size_t pos = 0;
    while ((pos = std::min({low.find("ajk://", pos), low.find("vless://", pos), low.find("vmess://", pos)})) != std::string::npos) {
        size_t e = pos;
        while (e < text.size() && !isspace((unsigned char)text[e]) && text[e] != '"' && text[e] != '\'' && text[e] != '<' && text[e] != '>') e++;
        out.push_back(text.substr(pos, e - pos));
        pos = e;
    }
    return out;
}

}  // namespace ajk
