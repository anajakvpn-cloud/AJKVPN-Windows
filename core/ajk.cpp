#include "ajk.h"
#include "raw.h"
#include "vmess.h"
#include "grpc.h"
#include "vaydns.h"
#include "mux.h"
#include <chrono>
#include <cstring>
#include <ctime>
#include <thread>

namespace ajk {

static std::mutex g_devMu; static std::string g_devId, g_devName;
void setDevice(const std::string& id, const std::string& name) {
    std::lock_guard<std::mutex> g(g_devMu);
    bool okId = id.size() >= 8 && id.size() <= 40;
    for (char c : id) if (!(isalnum((unsigned char)c) || c == '.' || c == '_' || c == '-')) okId = false;
    g_devId = okId ? id : "";
    std::string n;
    for (unsigned char c : name) if (c >= 32 && c != 127) n += (char)c;
    while (n.size() > 40) n.pop_back();
    g_devName = n;
}

static const int MAX_PAYLOAD = 16384;

// ------------------------------------------------------------------ command encoding
static bool parseIPv4(const std::string& s, uint8_t out[4]) {
    int part = 0, val = 0, digits = 0;
    for (size_t i = 0; i <= s.size(); i++) {
        if (i == s.size() || s[i] == '.') {
            if (!digits || part > 3) return false;
            out[part++] = (uint8_t)val; val = 0; digits = 0;
        } else if (s[i] >= '0' && s[i] <= '9') { val = val * 10 + (s[i] - '0'); digits++; if (val > 255 || digits > 3) return false; }
        else return false;
    }
    return part == 4;
}

static bool parseV6(const std::string& h, uint8_t* b) {
    // literal only, no DNS: use the socket layer's resolver-free pton
    return ajkPton6(h.c_str(), b);
}

static Bytes encodeCommand(int cmd, const std::string& host, int port, int cc) {
    Bytes o; o.push_back(1); o.push_back((uint8_t)cmd);
    uint8_t ip4[4];
    if (parseIPv4(host, ip4)) { o.push_back(1); o.insert(o.end(), ip4, ip4 + 4); }
    else if (host.find(':') != std::string::npos) {
        // IPv6 literal: expand with inet_pton
        std::string h = host; if (h.size() > 2 && h.front() == '[') h = h.substr(1, h.size() - 2);
        uint8_t b[16] = {0};
        bool ok = false;
        ok = parseV6(h, b);
        if (!ok) throw IoError("bad IPv6 literal");
        o.push_back(4); o.insert(o.end(), b, b + 16);
    } else {
        if (host.size() > 255) throw IoError("host too long");
        o.push_back(3); o.push_back((uint8_t)host.size()); o.insert(o.end(), host.begin(), host.end());
    }
    o.push_back((uint8_t)(port >> 8)); o.push_back((uint8_t)port);
    std::string id, nm;
    { std::lock_guard<std::mutex> g(g_devMu); id = g_devId; nm = g_devName; }
    std::string dev = "127.0.0.1";    // this device's own IP; the server only logs it
    int ccv = (cc >= 1 && cc <= 4) ? cc : 0;   // 1 BBR, 2 CUBIC, 3 BBR v2, 4 BBR v3
    o.push_back(0xCC); o.push_back((uint8_t)ccv);
    o.push_back(0xDD); o.push_back((uint8_t)dev.size()); o.insert(o.end(), dev.begin(), dev.end());
    if (!id.empty()) { o.push_back(0xEE); o.push_back((uint8_t)id.size()); o.insert(o.end(), id.begin(), id.end()); }
    if (!nm.empty()) { o.push_back(0xEF); o.push_back((uint8_t)nm.size()); o.insert(o.end(), nm.begin(), nm.end()); }
    return o;
}

// ------------------------------------------------------------------ Tunnel = AJK channel over a WebSocket
Tunnel::Tunnel(SockPtr ws, const std::string& secret) : s_(std::move(ws)) { init(secret); }
Tunnel::Tunnel(StreamPtr st, const std::string& secret) : st_(std::move(st)) { init(secret); }
void Tunnel::init(const std::string& secret) {
    Bytes key(secret.begin(), secret.end());
    Bytes nonce(16); randomBytes(nonce.data(), 16);
    uint64_t now = (uint64_t)time(nullptr);
    uint8_t ts[8]; for (int i = 0; i < 8; i++) ts[i] = (uint8_t)(now >> (8 * (7 - i)));
    Bytes msg; const char* a = "AJK-auth"; msg.insert(msg.end(), a, a + 8);
    msg.insert(msg.end(), nonce.begin(), nonce.end()); msg.insert(msg.end(), ts, ts + 8);
    Bytes tag = hmacSha256(key, msg);
    prefix_ = nonce; prefix_.insert(prefix_.end(), ts, ts + 8); prefix_.insert(prefix_.end(), tag.begin(), tag.begin() + 16);
    tx_.reset(new ChaCha20Poly1305(hkdf32(key, nonce, "AJK c2s")));
    rx_.reset(new ChaCha20Poly1305(hkdf32(key, nonce, "AJK s2c")));
}
Tunnel::~Tunnel() { close(); }
void Tunnel::close() { if (st_) st_->close(); if (s_) s_->close(); }

void Tunnel::wsWrite(const uint8_t* d, size_t n) {
    if (st_) { st_->write(d, n); return; }          // plain stream transports carry the bytes as they are
    // one masked binary frame
    Bytes f; f.reserve(n + 14);
    f.push_back(0x82);
    if (n < 126) f.push_back((uint8_t)(0x80 | n));
    else if (n < 65536) { f.push_back(0x80 | 126); f.push_back((uint8_t)(n >> 8)); f.push_back((uint8_t)n); }
    else { f.push_back(0x80 | 127); for (int i = 7; i >= 0; i--) f.push_back((uint8_t)((uint64_t)n >> (8 * i))); }
    uint8_t mk[4]; randomBytes(mk, 4);
    f.insert(f.end(), mk, mk + 4);
    size_t base = f.size(); f.resize(base + n);
    for (size_t i = 0; i < n; i++) f[base + i] = d[i] ^ mk[i & 3];
    std::lock_guard<std::mutex> g(wsMu_);
    if (!s_->writeAll(f.data(), f.size())) throw IoError("connection closed");
}

bool Tunnel::wsFill() {
    while (true) {
        uint8_t h[2];
        if (!s_->readFully(h, 2)) return false;
        int op = h[0] & 0x0f; uint64_t ln = h[1] & 0x7f;
        if (ln == 126) { uint8_t e[2]; if (!s_->readFully(e, 2)) return false; ln = (uint64_t)e[0] << 8 | e[1]; }
        else if (ln == 127) { uint8_t e[8]; if (!s_->readFully(e, 8)) return false; ln = 0; for (int i = 0; i < 8; i++) ln = ln << 8 | e[i]; }
        if (ln > (1u << 24)) throw IoError("ws frame too large");
        uint8_t mk[4] = {0}; bool masked = (h[1] & 0x80) != 0;
        if (masked && !s_->readFully(mk, 4)) return false;
        Bytes data((size_t)ln);
        if (ln && !s_->readFully(data.data(), (size_t)ln)) return false;
        if (masked) for (size_t i = 0; i < data.size(); i++) data[i] ^= mk[i & 3];
        if (op == 0 || op == 1 || op == 2) { if (data.empty()) continue; cur_ = std::move(data); curOff_ = 0; return true; }
        if (op == 8) return false;
        if (op == 9) {   // ping -> pong
            Bytes f; f.push_back(0x8A); f.push_back((uint8_t)(0x80 | data.size()));
            uint8_t m2[4]; randomBytes(m2, 4); f.insert(f.end(), m2, m2 + 4);
            for (size_t i = 0; i < data.size(); i++) f.push_back(data[i] ^ m2[i & 3]);
            std::lock_guard<std::mutex> g(wsMu_); s_->writeAll(f.data(), f.size());
        }
    }
}

bool Tunnel::readExact(uint8_t* b, size_t n) {
    if (st_) return st_->readExact(b, n);
    size_t done = 0;
    while (done < n) {
        if (curOff_ >= cur_.size() && !wsFill()) return false;
        size_t k = std::min(n - done, cur_.size() - curOff_);
        memcpy(b + done, cur_.data() + curOff_, k); curOff_ += k; done += k;
    }
    return true;
}

void Tunnel::send(const uint8_t* d, size_t len) {
    std::lock_guard<std::mutex> g(txMu_);
    Bytes out;
    if (!prefix_.empty()) { out = prefix_; prefix_.clear(); }
    size_t pos = 0;
    while (pos < len) {
        size_t n = std::min<size_t>(MAX_PAYLOAD, len - pos);
        uint8_t hdr[2] = {(uint8_t)(n >> 8), (uint8_t)n};
        Bytes a = tx_->seal(txn_++, hdr, 2);
        Bytes b = tx_->seal(txn_++, d + pos, n);
        out.insert(out.end(), a.begin(), a.end()); out.insert(out.end(), b.begin(), b.end());
        pos += n;
    }
    if (!out.empty()) wsWrite(out.data(), out.size());
}
void Tunnel::sendEof() {
    std::lock_guard<std::mutex> g(txMu_);
    Bytes out;
    if (!prefix_.empty()) { out = prefix_; prefix_.clear(); }
    uint8_t z[2] = {0, 0};
    Bytes a = tx_->seal(txn_++, z, 2);
    out.insert(out.end(), a.begin(), a.end());
    wsWrite(out.data(), out.size());
}
void Tunnel::sendCommand(int cmd, const std::string& host, int port, int cc) {
    Bytes c = encodeCommand(cmd, host, port, cc);
    send(c.data(), c.size());
}

bool Tunnel::recv(Bytes& out) {
    uint8_t hdr[2 + 16];
    if (!readExact(hdr, sizeof hdr)) throw IoError("connection closed");
    Bytes l;
    if (!rx_->open(rxn_++, hdr, sizeof hdr, l)) throw IoError("bad frame (authentication failed)");
    size_t n = (size_t)l[0] << 8 | l[1];
    if (n == 0) { out.clear(); return false; }
    Bytes body(n + 16);
    if (!readExact(body.data(), body.size())) throw IoError("connection closed");
    if (!rx_->open(rxn_++, body.data(), body.size(), out)) throw IoError("bad frame (authentication failed)");
    if (!statusChecked_) {   // first payload is the connect status
        if (out.size() != 1 || out[0] != 0) throw IoError("remote connect failed");
        statusChecked_ = true;
        return recv(out);
    }
    return true;
}
void Tunnel::awaitConnected() {
    if (statusChecked_) return;
    uint8_t hdr[2 + 16];
    if (!readExact(hdr, sizeof hdr)) throw IoError("closed");
    Bytes l;
    if (!rx_->open(rxn_++, hdr, sizeof hdr, l)) throw IoError("bad frame (authentication failed)");
    size_t n = (size_t)l[0] << 8 | l[1];
    Bytes body(n + 16), out;
    if (!readExact(body.data(), body.size())) throw IoError("closed");
    if (!rx_->open(rxn_++, body.data(), body.size(), out)) throw IoError("bad frame (authentication failed)");
    if (out.size() != 1 || out[0] != 0) throw IoError("remote connect failed");
    statusChecked_ = true;
}

// ------------------------------------------------------------------ payload injector
static std::string replaceAll(std::string s, const std::string& a, const std::string& b) {
    size_t p = 0; while ((p = s.find(a, p)) != std::string::npos) { s.replace(p, a.size(), b); p += b.size(); } return s;
}
static const char* DEFAULT_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36";
static const std::string SPLIT_MARK = std::string("\0SPLIT\0", 7);

std::string renderPayload(const Profile& p, const std::string& tmpl, const std::string& wsKey) {
    std::string t = replaceAll(replaceAll(replaceAll(replaceAll(tmpl, "\r\n", "\n"), "\r", "\n"), "\\r\\n", "\n"), "\\n", "\n");
    t = replaceAll(t, "\n", "\r\n");
    std::string out;
    for (size_t i = 0; i < t.size();) {
        if (t[i] == '[') {
            size_t e = t.find(']', i);
            if (e != std::string::npos && e > i + 1) {
                std::string k = t.substr(i + 1, e - i - 1); bool word = true;
                for (char c : k) if (!(isalpha((unsigned char)c) || c == '_')) word = false;
                if (word) {
                    for (auto& c : k) c = (char)tolower((unsigned char)c);
                    std::string v; bool known = true;
                    if (k == "crlf") v = "\r\n"; else if (k == "cr") v = "\r"; else if (k == "lf") v = "\n";
                    else if (k == "split") v = SPLIT_MARK; else if (k == "host") v = p.hostHeader();
                    else if (k == "hostcdn" || k == "hostdomainvpscdn") v = p.hostcdn.empty() ? p.hostHeader() : p.hostcdn;
                    else if (k == "path") v = p.path; else if (k == "port") v = std::to_string(p.port);
                    else if (k == "protocol") v = "HTTP/1.1"; else if (k == "ua") v = DEFAULT_UA; else if (k == "key") v = wsKey;
                    else known = false;
                    if (known) { out += v; i = e + 1; continue; }
                }
            }
        }
        out += t[i++];
    }
    return out;
}

struct Plan { std::vector<std::string> parts; int requests = 0; bool handshake = false; std::string key; };

static std::string headerName(const std::string& line) {
    size_t c = line.find(':'); if (c == std::string::npos || c == 0) return "";
    std::string n = line.substr(0, c); size_t a = n.find_first_not_of(" \t"), b = n.find_last_not_of(" \t");
    n = a == std::string::npos ? "" : n.substr(a, b - a + 1);
    for (auto& ch : n) ch = (char)tolower((unsigned char)ch);
    return n;
}

static Plan buildPlan(const Profile& p, const std::string& wsKey, bool allowHandshake) {
    std::string text = renderPayload(p, p.payload, wsKey);
    std::string full; std::vector<size_t> cuts;
    size_t pos = 0;
    while (true) {
        size_t m = text.find(SPLIT_MARK, pos);
        if (m == std::string::npos) { full += text.substr(pos); break; }
        full += text.substr(pos, m - pos); cuts.push_back(full.size()); pos = m + SPLIT_MARK.size();
    }
    auto endsWith = [](const std::string& s, const char* x) { size_t n = strlen(x); return s.size() >= n && s.compare(s.size() - n, n, x) == 0; };
    if (!endsWith(full, "\r\n\r\n")) full += endsWith(full, "\r\n") ? "\r\n" : "\r\n\r\n";
    std::vector<std::string> heads; pos = 0;
    while (pos < full.size()) {
        size_t e = full.find("\r\n\r\n", pos);
        if (e == std::string::npos) { heads.push_back(full.substr(pos)); break; }
        heads.push_back(full.substr(pos, e - pos)); pos = e + 4;
    }
    Plan pl; pl.key = wsKey;
    for (auto& h : heads) {   // request line: METHOD SP target SP HTTP/x
        size_t nl = h.find("\r\n"); std::string first = nl == std::string::npos ? h : h.substr(0, nl);
        size_t a = first.find(' '), b = first.rfind(' ');
        if (a != std::string::npos && b != a && first.compare(b + 1, 5, "HTTP/") == 0 && isalpha((unsigned char)first[0])) pl.requests++;
    }
    if (allowHandshake && !wsKey.empty() && !heads.empty()) {
        std::string last = heads.back();
        bool up = false;
        { size_t ls = 0; bool firstLine = true;
          while (ls <= last.size()) {
              size_t e = last.find("\r\n", ls); if (e == std::string::npos) e = last.size();
              std::string line = last.substr(ls, e - ls);
              if (!firstLine && headerName(line) == "upgrade") { std::string v = line.substr(line.find(':') + 1); for (auto& c : v) c = (char)tolower((unsigned char)c); if (v.find("websocket") != std::string::npos) up = true; }
              firstLine = false; ls = e + 2; } }
        if (up) {
            pl.handshake = true;
            std::string nlast; bool hasKey = false, hasVer = false; size_t ls = 0; bool firstLine = true;
            while (ls <= last.size()) {
                size_t e = last.find("\r\n", ls); if (e == std::string::npos) e = last.size();
                std::string line = last.substr(ls, e - ls);
                if (firstLine) {
                    size_t a = line.find(' '), b = line.find(' ', a == std::string::npos ? 0 : a + 1);
                    if (a != std::string::npos && b != std::string::npos && line.substr(a + 1, b - a - 1) == "/") line = line.substr(0, a + 1) + p.path + line.substr(b);
                } else {
                    std::string n = headerName(line);
                    if (n == "sec-websocket-key") { hasKey = true; std::string v = line.substr(line.find(':') + 1); size_t x = v.find_first_not_of(" \t"); pl.key = x == std::string::npos ? "" : v.substr(x); }
                    if (n == "sec-websocket-version") hasVer = true;
                }
                if (!firstLine) nlast += "\r\n";
                nlast += line; firstLine = false; ls = e + 2;
            }
            if (!hasKey) nlast += "\r\nSec-WebSocket-Key: " + wsKey;
            if (!hasVer) nlast += "\r\nSec-WebSocket-Version: 13";
            size_t start = full.size() - 4 - last.size();
            full = full.substr(0, start) + nlast + "\r\n\r\n";
            while (!cuts.empty() && cuts.back() > start) cuts.pop_back();
        }
    }
    size_t from = 0;
    for (size_t c : cuts) if (c > from && c <= full.size()) { pl.parts.push_back(full.substr(from, c - from)); from = c; }
    if (from < full.size()) pl.parts.push_back(full.substr(from));
    return pl;
}

static bool payloadBlank(const Profile& p) { return p.payload.find_first_not_of(" \t\r\n") == std::string::npos; }

// ------------------------------------------------------------------ dial + websocket
static void skipBody(ISock& s, const std::string& head) {
    std::string st = httpStatusLine(head);
    if (st.find(" 204") != std::string::npos || st.find(" 304") != std::string::npos || st.find(" 100") != std::string::npos) return;
    std::string lower = head; for (auto& c : lower) c = (char)tolower((unsigned char)c);
    uint8_t buf[4096];
    auto drop = [&](long long n) { while (n > 0) { long r = s.read(buf, (size_t)std::min<long long>(n, sizeof buf)); if (r <= 0) throw IoError("connection closed during HTTP body"); n -= r; } };
    if (lower.find("transfer-encoding: chunked") != std::string::npos) {
        auto line = [&]() { std::string l; uint8_t b; while (true) { if (s.read(&b, 1) <= 0) throw IoError("connection closed"); if (b == '\n') break; if (b != '\r') l += (char)b; } return l; };
        while (true) {
            std::string l = line(); size_t semi = l.find(';'); if (semi != std::string::npos) l = l.substr(0, semi);
            long sz = 0; try { sz = std::stol(l, nullptr, 16); } catch (...) { throw IoError("bad chunk size from proxy"); }
            if (sz == 0) { while (!line().empty()) {} break; }
            drop(sz + 2);
        }
        return;
    }
    size_t c = lower.find("content-length:");
    if (c != std::string::npos) drop(atoll(head.c_str() + c + 15));
}

SockPtr Client::dial(const std::string& wsKey, std::string& headOut, std::string& keyOut) {
    std::string err;
    auto secure = [&](SockPtr raw) -> SockPtr {
        if (!p_.isTls()) return raw;
        SockPtr t = tlsWrap(raw, p_.serverName(), p_.insecure, err);
        if (!t) throw IoError(err);
        return t;
    };
    if (!p_.hasProxy()) {
        SockPtr raw = tcpConnect(p_.address, p_.port, 10000, err);
        if (!raw) throw IoError(err);
        return secure(raw);
    }
    SockPtr raw = tcpConnect(p_.proxyHost(), p_.proxyPort(), 10000, err);
    if (!raw) throw IoError(err);
    try {
        if (payloadBlank(p_)) {   // HTTP CONNECT through the proxy
            std::string target = (p_.address.find(':') != std::string::npos ? "[" + p_.address + "]" : p_.address) + ":" + std::to_string(p_.port);
            std::string req = "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\nProxy-Connection: keep-alive\r\nUser-Agent: Mozilla/5.0\r\n\r\n";
            raw->writeAll((const uint8_t*)req.data(), req.size());
            raw->setReadTimeout(15000);
            std::string h; if (!readHttpHead(*raw, h)) throw IoError("proxy closed the connection");
            raw->setReadTimeout(0);
            std::string st = httpStatusLine(h); size_t sp = st.find(' ');
            if (sp == std::string::npos || st.size() <= sp + 1 || st[sp + 1] != '2') throw IoError("proxy refused CONNECT: " + st);
            return secure(raw);
        }
        Plan plan = buildPlan(p_, wsKey, !wsKey.empty() && !p_.isTls());
        for (size_t i = 0; i < plan.parts.size(); i++) {
            raw->writeAll((const uint8_t*)plan.parts[i].data(), plan.parts[i].size());
            if (i + 1 < plan.parts.size()) std::this_thread::sleep_for(std::chrono::milliseconds(150));
        }
        raw->setReadTimeout(15000);
        int front = plan.handshake ? plan.requests - 1 : plan.requests;
        std::string last;
        for (int i = 0; i < front; i++) {
            std::string h; if (!readHttpHead(*raw, h)) throw IoError("proxy closed the connection");
            if (httpStatusLine(h).find(" 101") != std::string::npos) { if (plan.handshake) last = h; break; }
            skipBody(*raw, h);
        }
        if (plan.handshake && last.empty()) { if (!readHttpHead(*raw, last)) throw IoError("proxy closed the connection"); }
        raw->setReadTimeout(0);
        headOut = last; keyOut = plan.key;
        return secure(raw);
    } catch (...) { raw->close(); throw; }
}

SockPtr Client::openWs() {
    uint8_t kb[16]; randomBytes(kb, 16);
    std::string key = base64Encode(kb, 16), head, keyUsed = key;
    SockPtr s = dial(key, head, keyUsed);
    try {
        if (head.empty()) {
            std::string host = p_.hostHeader();
            std::string req = "GET " + p_.path + " HTTP/1.1\r\nHost: " + host + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " + key +
                              "\r\nSec-WebSocket-Version: 13\r\nOrigin: " + std::string(p_.isTls() ? "https://" : "http://") + host +
                              "\r\nPragma: no-cache\r\nCache-Control: no-cache\r\nUser-Agent: Mozilla/5.0\r\n\r\n";
            if (!s->writeAll((const uint8_t*)req.data(), req.size())) throw IoError("connection closed");
            s->setReadTimeout(15000);
            if (!readHttpHead(*s, head)) throw IoError("Server closed the connection (wrong path, or not an AJK server?)");
            s->setReadTimeout(0);
            keyUsed = key;
        }
        if (httpStatusLine(head).find(" 101") == std::string::npos) throw IoError("websocket upgrade refused: " + httpStatusLine(head));
        std::string acc = keyUsed + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
        Bytes sh = sha1((const uint8_t*)acc.data(), acc.size());
        if (head.find(base64Encode(sh)) == std::string::npos) throw IoError("bad websocket accept key");
        return s;
    } catch (...) { s->close(); throw; }
}

Client::Client(const Profile& p) : p_(p) { p_.validate(); }

TunnelPtr Client::open(const std::string& host, int port, int cmd) {
    std::string why = p_.unsupportedReason();
    if (!why.empty()) throw IoError(why);
    if (p_.isSocks5()) {
        if (cmd == 2) throw IoError("UDP through a SOCKS5 server is not supported yet");
        return openSocks5(p_, host, port);
    }
    if (p_.type == "v2ray") {
        SockPtr s;
        if (p_.net == "grpc") s = openGrpc(p_);
        else if (p_.net == "ws") s = openWs();
        else if (p_.net == "httpupgrade") s = upgradeSock(p_);
        else if (p_.net == "xhttp" || p_.net == "splithttp") s = openV2Xhttp(p_);
        else {
            std::string err;
            s = tcpConnect(p_.address, p_.port, 15000, err);
            if (s && p_.isTls()) s = tlsWrap(s, p_.serverName(), p_.insecure, err);
            if (!s) throw IoError(err);
        }
        auto r = std::make_shared<RawTunnel>(s, p_.net == "ws");
        if (p_.proto == "vmess") return std::make_shared<VmessTunnel>(r, p_.secret, host, port, cmd);
        r->vless(p_.secret, host, port, cmd);
        return r;
    }
    if (auto m = muxPool()) {
        if (!m->unsupported()) {
            try { return std::make_shared<MuxTunnel>(m->open(cmd == 2, host, port)); }
            catch (...) { /* no mux session right now (or an older server): one tunnel for this connection */ }
        }
    }
    TunnelPtr t = channel();
    try { t->sendCommand(cmd, host, port, cc_); } catch (...) { t->close(); throw; }
    return t;
}

TunnelPtr Client::channel() {
    if (p_.type == "grpc") return std::make_shared<Tunnel>(std::make_shared<SockStream>(openGrpc(p_)), p_.secret);
    if (p_.type == "xhttp") return std::make_shared<Tunnel>(openXhttp(p_), p_.secret);
    if (p_.type == "httpupgrade") return std::make_shared<Tunnel>(openHttpUpgrade(p_), p_.secret);
    if (p_.isDnsLike()) return std::make_shared<Tunnel>(openDns(p_), p_.secret);
    if (p_.isVayDns()) return std::make_shared<Tunnel>(openVayDns(p_), p_.secret);
    return std::make_shared<Tunnel>(openWs(), p_.secret);
}

// ------------------------------------------------------------------ mux
Client::~Client() { std::shared_ptr<MuxPool> m; { std::lock_guard<std::mutex> l(muxMu_); m.swap(mux_); } }

bool Client::muxable() const { return !(p_.isSocks5() || p_.type == "v2ray" || p_.isVayDns()); }   // VDNS has its own smux

std::shared_ptr<MuxPool> Client::muxPool() { std::lock_guard<std::mutex> l(muxMu_); return mux_; }

bool Client::muxActive() { auto m = muxPool(); return m && !m->unsupported(); }

void Client::setMux(bool on, int sessions) {
    std::lock_guard<std::mutex> l(muxMu_);
    if (!on || !muxable()) { mux_.reset(); return; }
    if (mux_) { mux_->setMax(sessions); return; }
    const bool slow = p_.isDnsLike();
    Client* self = this;                        // the pool never outlives this client (owned by it)
    mux_ = std::make_shared<MuxPool>([self, slow]() -> MuxSessionPtr {
        TunnelPtr t = self->channel();
        try { t->sendCommand(3, "0.0.0.0", 0, self->cc_); } catch (...) { t->close(); throw; }
        return MuxSession::open(t, slow ? 20000 : 10000);
    }, sessions, slow ? 25000 : 8000);
    mux_->warm();                               // first mux tunnel ready before the first app connection
}

void Client::resetConnections() {
    if (auto m = muxPool()) { m->killAll("network changed"); m->warm(); }
    if (p_.isVayDns()) resetVayDns();
}

long Client::latency(int timeoutMs) {
    if (muxable()) {
        try {
            TunnelPtr t = channel();
            try { t->sendCommand(3, "0.0.0.0", 0, cc_); } catch (...) { t->close(); throw; }
            MuxSessionPtr s = MuxSession::open(t, timeoutMs);
            struct Kill { MuxSessionPtr s; ~Kill() { s->kill("latency test done"); } } k{s};
            std::atomic<bool> done{false};
            std::thread dog([&] { for (int i = 0; i < timeoutMs / 50 && !done; i++) std::this_thread::sleep_for(std::chrono::milliseconds(50)); if (!done) s->kill("Server did not answer in time"); });
            try {
                MuxStreamPtr st = s->openStream(false, "1.1.1.1", 443);
                st->awaitStatus();                       // end to end: the server reaches the internet
                st->close();
                double best = 1e18;
                for (int i = 0; i < 4; i++) best = std::min(best, s->rttMs(timeoutMs));
                done = true; dog.join();
                return std::max(1L, (long)(best + 0.5));
            } catch (...) { done = true; dog.join(); throw; }
        } catch (const MuxUnsupported&) {
            // older server: measured the old way below
        }
    }
    long full = probe("1.1.1.1", 443, timeoutMs);
    if (!(p_.isDnsLike() || p_.isVayDns())) {               // a TCP connect is exactly one round trip
        const std::string h = p_.hasProxy() ? p_.proxyHost() : p_.address;
        const int port = p_.hasProxy() ? p_.proxyPort() : p_.port;
        long best = -1;
        for (int i = 0; i < 3; i++) {
            std::string err;
            auto t0 = std::chrono::steady_clock::now();
            SockPtr s = tcpConnect(h, port, 3000, err);
            if (!s) continue;
            long ms = (long)std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
            s->close();
            if (best < 0 || ms < best) best = ms;
        }
        if (best >= 0) return std::max(1L, std::min(best, full));
    }
    if (p_.isVayDns()) {                                    // VDNS: a second check over the already open tunnel
        try { return std::max(1L, std::min(full, probe("1.1.1.1", 443, timeoutMs))); } catch (...) {}
    }
    return std::max(1L, full);
}

long Client::probe(const std::string& host, int port, int timeoutMs) {
    auto t0 = std::chrono::steady_clock::now();
    TunnelPtr t = openTcp(host, port);
    std::atomic<bool> done{false};
    std::thread dog([&] { for (int i = 0; i < timeoutMs / 50 && !done; i++) std::this_thread::sleep_for(std::chrono::milliseconds(50)); if (!done) t->close(); });
    std::string failure;
    try { t->awaitConnected(); }
    catch (const IoError& e) {
        failure = std::string(e.what()).find("closed") != std::string::npos ? "Server closed the connection (wrong secret, path, or PC clock?)"
                                                                            : std::string("Server did not answer in time (") + e.what() + ")";
    }
    done = true; dog.join(); t->close();
    if (!failure.empty()) throw IoError(failure);
    return (long)std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
}

}  // namespace ajk
