// VDNS client tunnel, DNS (UDP / DoT / DoH) -> KCP -> Noise NK -> smux. Port of core/VayDnsMsg.kt, VayKcp.kt, VayCrypto.kt, VayTunnel.kt.
// Wire compatible with the VayDNS server of the AJK panel (and with net2share/vaydns): same framing, same constants.
#include "vaydns.h"
#include "crypto.h"
#include "net.h"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <cstdlib>
#include <deque>
#include <functional>
#include <map>
#include <mutex>
#include <thread>

namespace ajk {
namespace vay {
namespace {

// ================================================================================== tunables (see docs/VAYDNS.md)
const size_t RBUF_HIGH = 1024 * 1024;
const size_t OUT_QUEUE = 4096;            // must stay above the KCP send window or bursts get dropped and retransmitted
const int KCP_SND_WINDOW = 1024;          // upstream packets (~120 payload bytes each: bound by the DNS name length)
const int KCP_RCV_WINDOW = 2048;          // downstream packets (~1.1 KB each); advertised to the server
const int DEFAULT_MAX_QNAME = 253;
const int CLIENT_ID_LEN = 2;
const int NONCE_LEN = 4;
const int POLL_LIMIT = 64;
const int POLL_CREDITS = 3;               // queries released per data response: ramps the queries in flight up fast
const int INIT_POLL_MS = 500;
const int MAX_POLL_MS = 10000;
const int IDLE_TIMEOUT_MS = 30000;
const int KEEPALIVE_MS = 2000;
const int TUNNEL_IDLE_MS = 45000;         // no stream open for this long: the shared tunnel is closed (frees the sockets + threads)
const int HANDSHAKE_TIMEOUT_MS = 15000;
// Nothing at all (not even a KCP ack for our 2 s keepalive) for this long: the tunnel is dead (network switch, resolver dropped
// us, NAT gone). Before, only a keepalive WRITE checked the idle time, and that write blocks forever once the KCP send window is
// full of unacknowledged packets -- exactly what a dead path causes -- so the VPN had to be reconnected.
const int DEAD_MS = 20000;
const int MAX_PLAIN = 4096;               // Noise message plaintext limit

[[noreturn]] void fail(const std::string& m) { throw IoError(m); }
struct TimeoutError : IoError { using IoError::IoError; };
// The shared tunnel is full: NOT a reason to close it (that dropped every connection of every app).
struct TooManyStreams : IoError { using IoError::IoError; };

inline int32_t diff(int32_t a, int32_t b) { return (int32_t)((uint32_t)a - (uint32_t)b); }
inline uint32_t le32(const uint8_t* p) { return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
inline void w32(uint8_t* p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }

// ================================================================================== DNS wire format
const int RR_A = 1, RR_NS = 2, RR_CNAME = 5, RR_NULL = 10, RR_MX = 15, RR_TXT = 16, RR_AAAA = 28, RR_SRV = 33, RR_OPT = 41, RR_CAA = 257;
const char* B32 = "abcdefghijklmnopqrstuvwxyz234567";

std::string lowerS(std::string s) { for (auto& c : s) c = (char)tolower((unsigned char)c); return s; }

std::string b32Encode(const Bytes& d) {
    std::string s; s.reserve((d.size() * 8 + 4) / 5);
    uint32_t buf = 0; int bits = 0;
    for (uint8_t x : d) {
        buf = (buf << 8) | x; bits += 8;
        while (bits >= 5) { bits -= 5; s += B32[(buf >> bits) & 31]; }
        buf &= (1u << bits) - 1;
    }
    if (bits > 0) s += B32[(buf << (5 - bits)) & 31];
    return s;
}
bool b32Decode(const Bytes& s, Bytes& out) {
    out.clear(); out.reserve(s.size() * 5 / 8);
    uint32_t buf = 0; int bits = 0;
    for (uint8_t c0 : s) {
        char c = (char)tolower(c0); int v;
        if (c >= 'a' && c <= 'z') v = c - 'a'; else if (c >= '2' && c <= '7') v = c - '2' + 26; else return false;
        buf = (buf << 5) | (uint32_t)v; bits += 5;
        if (bits >= 8) { bits -= 8; out.push_back((uint8_t)((buf >> bits) & 0xff)); buf &= (1u << bits) - 1; }
    }
    return true;
}

typedef std::vector<std::string> Labels;   // each label = raw bytes

void checkName(const Labels& labels) {
    size_t total = 1;
    for (auto& l : labels) {
        if (l.empty()) fail("name contains a zero-length label");
        if (l.size() > 63) fail("name contains a label longer than 63 octets");
        total += 1 + l.size();
    }
    if (total > 255) fail("name is longer than 255 octets");
}
Bytes nameWire(const Labels& n) {
    Bytes o;
    for (auto& l : n) { o.push_back((uint8_t)l.size()); o.insert(o.end(), l.begin(), l.end()); }
    o.push_back(0);
    return o;
}
int domainLen(const Labels& d) { int t = 0; for (auto& l : d) t += 1 + (int)l.size(); return t; }

void u16(Bytes& o, int v) { o.push_back((uint8_t)(v >> 8)); o.push_back((uint8_t)v); }

struct Rd {
    const uint8_t* b; size_t n; size_t p = 0;
    Rd(const uint8_t* b_, size_t n_) : b(b_), n(n_) {}
    int u8() { if (p >= n) fail("short"); return b[p++]; }
    int rd16() { int h = u8(); return (h << 8) | u8(); }
    Bytes take(size_t k) { if (p + k > n) fail("short"); Bytes r(b + p, b + p + k); p += k; return r; }
    Labels name() {
        Labels labels; int ptrs = 0; long back = -1;
        while (true) {
            int t = u8();
            int kind = t & 0xc0;
            if (kind == 0x00) { int len = t & 0x3f; if (len == 0) break; Bytes x = take((size_t)len); labels.emplace_back(x.begin(), x.end()); }
            else if (kind == 0xc0) {
                size_t off = (size_t)(((t & 0x3f) << 8) | u8());
                if (back < 0) back = (long)p;
                if (++ptrs > 10) fail("too many compression pointers");
                if (off >= n) fail("bad pointer");
                p = off;
            } else fail("reserved label type");
        }
        if (back >= 0) p = (size_t)back;
        checkName(labels);
        return labels;
    }
};

struct Answer { Labels name; int type; Bytes data; };
struct Response { int flags = 0; std::vector<Answer> answers; int rcode() const { return flags & 0xf; } };

Response parseResponse(const uint8_t* buf, size_t len) {
    Rd r(buf, len);
    r.rd16();
    Response resp; resp.flags = r.rd16();
    int qd = r.rd16(), an = r.rd16(), ns = r.rd16(), ar = r.rd16();
    for (int i = 0; i < qd; i++) { r.name(); r.rd16(); r.rd16(); }
    for (int i = 0; i < an + ns + ar; i++) {
        Labels name = r.name();
        int type = r.rd16();
        r.rd16(); r.rd16(); r.rd16();                 // class, ttl hi, ttl lo
        size_t rdlen = (size_t)r.rd16(), start = r.p;
        if (start + rdlen > len) fail("short rdata");
        Bytes data; bool have = false;
        int hdr = (type == RR_MX && rdlen > 2) ? 2 : (type == RR_SRV && rdlen > 6) ? 6 : ((type == RR_CNAME || type == RR_NS) && rdlen > 0) ? 0 : -1;
        if (hdr >= 0) {
            try {
                Bytes h = r.take((size_t)hdr);
                Labels n2 = r.name();
                Bytes w = nameWire(n2);
                data = h; data.insert(data.end(), w.begin(), w.end());
                r.p = start + rdlen; have = true;
            } catch (const IoError&) { r.p = start; have = false; }
        }
        if (!have) data = r.take(rdlen);
        if (i < an) resp.answers.push_back({name, type, data});
    }
    return resp;
}

bool suffixOk(const Labels& name, const Labels& domain, Labels* prefix) {
    if (name.size() < domain.size()) return false;
    size_t split = name.size() - domain.size();
    for (size_t i = 0; i < domain.size(); i++) if (lowerS(name[split + i]) != lowerS(domain[i])) return false;
    if (prefix) prefix->assign(name.begin(), name.begin() + (long)split);
    return true;
}
bool fromName(const Bytes& data, const Labels& domain, Bytes& out) {
    Labels labels; size_t i = 0;
    while (true) {
        if (i >= data.size()) return false;
        size_t n = data[i++];
        if (n == 0) break;
        if (n > 63 || i + n > data.size()) return false;
        labels.emplace_back(data.begin() + (long)i, data.begin() + (long)(i + n)); i += n;
    }
    Labels prefix;
    if (!suffixOk(labels, domain, &prefix)) return false;
    Bytes joined;
    for (auto& l : prefix) joined.insert(joined.end(), l.begin(), l.end());
    return b32Decode(joined, out);
}
bool decodeMulti(const std::vector<Bytes>& chunks, Bytes& out) {
    Bytes all; for (auto& c : chunks) all.insert(all.end(), c.begin(), c.end());
    if (all.size() < 2) return false;
    size_t n = (size_t)all[0] << 8 | all[1];
    if (all.size() < 2 + n) return false;
    out.assign(all.begin() + 2, all.begin() + 2 + (long)n);
    return true;
}
bool decodeTxt(const Bytes& p0, Bytes& out) {
    out.clear(); size_t p = 0;
    while (true) {
        if (p >= p0.size()) return false;
        size_t n = p0[p++];
        if (p + n > p0.size()) return false;
        out.insert(out.end(), p0.begin() + (long)p, p0.begin() + (long)(p + n));
        p += n;
        if (p >= p0.size()) break;
    }
    return true;
}

// Downstream payload of a response; false when it is not a usable answer (also for error rcodes: forged / failed).
bool payload(const Response& resp, const Labels& domain, int rtype, Bytes& out) {
    if (!(resp.flags & 0x8000)) return false;
    if (resp.rcode() != 0) return false;
    if (resp.answers.empty()) return false;
    if (rtype == RR_A || rtype == RR_AAAA) {
        std::vector<Bytes> chunks;
        for (auto& a : resp.answers) { if (a.type != rtype) return false; chunks.push_back(a.data); }
        return decodeMulti(chunks, out);
    }
    if (resp.answers.size() != 1) return false;
    const Answer& a = resp.answers[0];
    if (!suffixOk(a.name, domain, nullptr) || a.type != rtype) return false;
    const Bytes& d = a.data;
    switch (rtype) {
        case RR_NULL: out = d; return true;
        case RR_CAA: { if (d.size() < 2 || d.size() < 2u + d[1]) return false; out.assign(d.begin() + 2 + d[1], d.end()); return true; }
        case RR_CNAME: case RR_NS: return fromName(d, domain, out);
        case RR_MX: return d.size() >= 2 && fromName(Bytes(d.begin() + 2, d.end()), domain, out);
        case RR_SRV: return d.size() >= 6 && fromName(Bytes(d.begin() + 6, d.end()), domain, out);
        default: return decodeTxt(d, out);
    }
}

int nameCapacity(const Labels& domain, int maxQ, int maxLabels) {
    int mq = (maxQ <= 0 || maxQ > 253) ? 253 : maxQ;
    int dom = domainLen(domain);
    if (mq <= dom) return 0;
    int cap = (mq - dom) * 63 / 64;
    if (maxLabels > 0 && cap > maxLabels * 63) cap = maxLabels * 63;
    return cap * 5 / 8;
}

}  // namespace

// ---- exposed
Labels parseName(const std::string& s) {
    size_t a = s.find_first_not_of(" \t\r\n"), b = s.find_last_not_of(" \t\r\n");
    std::string t = a == std::string::npos ? "" : s.substr(a, b - a + 1);
    while (!t.empty() && t.back() == '.') t.pop_back();
    Labels labels;
    if (t.empty()) return labels;
    size_t pos = 0;
    while (true) { size_t d = t.find('.', pos); labels.push_back(t.substr(pos, d == std::string::npos ? std::string::npos : d - pos)); if (d == std::string::npos) break; pos = d + 1; }
    checkName(labels);
    return labels;
}

int recordType(const std::string& name) {
    std::string n = lowerS(name);
    size_t a = n.find_first_not_of(" \t"), b = n.find_last_not_of(" \t");
    n = a == std::string::npos ? "" : n.substr(a, b - a + 1);
    if (n.empty() || n == "txt") return RR_TXT;
    if (n == "cname") return RR_CNAME;
    if (n == "null") return RR_NULL;
    if (n == "a") return RR_A;
    if (n == "aaaa") return RR_AAAA;
    if (n == "mx") return RR_MX;
    if (n == "ns") return RR_NS;
    if (n == "srv") return RR_SRV;
    if (n == "caa") return RR_CAA;
    fail("VDNS record must be txt, null, cname, ns, mx, srv, a, aaaa or caa");
}

Bytes buildQuery(int id, const Bytes& raw, const Labels& domain, int maxQ, int maxLabels, int qtype) {
    int mq = (maxQ <= 0 || maxQ > 253) ? 253 : maxQ;
    int dom = domainLen(domain);
    if (mq <= dom) fail("domain too long for max-qname-len");
    int cap = (mq - dom) * 63 / 64;
    if (maxLabels > 0 && cap > maxLabels * 63) cap = maxLabels * 63;
    std::string enc = b32Encode(raw);
    if ((int)enc.size() > cap) enc.resize((size_t)cap);
    Labels labels;
    for (size_t i = 0; i < enc.size(); i += 63) labels.push_back(enc.substr(i, 63));
    labels.insert(labels.end(), domain.begin(), domain.end());
    checkName(labels);
    Bytes o; o.reserve(64 + enc.size());
    u16(o, id); u16(o, 0x0100); u16(o, 1); u16(o, 0); u16(o, 0); u16(o, 1);
    Bytes nw = nameWire(labels); o.insert(o.end(), nw.begin(), nw.end());
    u16(o, qtype); u16(o, 1);
    o.push_back(0); u16(o, RR_OPT); u16(o, 4096); u16(o, 0); u16(o, 0); u16(o, 0);     // root name, OPT, class=4096, ttl=0, rdlen=0
    return o;
}

Bytes decodeResponse(const uint8_t* b, size_t n, const Labels& domain, int rtype, bool& ok) {
    Bytes out; ok = false;
    try { ok = payload(parseResponse(b, n), domain, rtype, out); } catch (const IoError&) { ok = false; }
    return out;
}

namespace {

// ================================================================================== KCP (xtaci/kcp-go compatible, as VayDNS uses it)
// Stream mode, nodelay=0, 10 ms interval, congestion window off, early retransmit. Pure state machine; NOT thread-safe.
class Kcp {
public:
    static constexpr int OVERHEAD = 24;
    static constexpr int INTERVAL = 10;
    Kcp(uint32_t conv, int mtu0) : conv_(conv) { mtu_ = std::max(mtu0, OVERHEAD + 1); mss_ = mtu_ - OVERHEAD; buffer_.resize((size_t)mtu_); }
    int state = 0;

    void setWindow(int snd, int rcv) { if (snd > 0) sndWnd_ = snd; if (rcv > 0) rcvWnd_ = std::max(rcv, WND_RCV); }
    int waitSnd() const { return (int)(sndBuf_.size() + sndQueue_.size()); }
    int sndWindow() const { return sndWnd_; }
    bool hasReadable() const { return !rcvQueue_.empty(); }
    bool busy() const { return !sndBuf_.empty() || !sndQueue_.empty() || !acklist_.empty() || probe_ != 0 || rmtWnd_ == 0; }

    void send(const uint8_t* d, size_t len) {
        if (!len) return;
        if (!sndQueue_.empty() && sndQueue_.back().data.size() < (size_t)mss_) {
            Seg& last = sndQueue_.back();
            size_t n = std::min((size_t)mss_ - last.data.size(), len);
            last.data.insert(last.data.end(), d, d + n); d += n; len -= n;
        }
        while (len > 0) {
            size_t n = std::min((size_t)mss_, len);
            Seg s; s.data.assign(d, d + n);
            sndQueue_.push_back(std::move(s));
            d += n; len -= n;
        }
    }

    size_t recvAll(Bytes& dst) {
        bool fastRecover = (int)rcvQueue_.size() >= rcvWnd_;
        size_t n = 0;
        while (!rcvQueue_.empty()) { Bytes& x = rcvQueue_.front().data; n += x.size(); dst.insert(dst.end(), x.begin(), x.end()); rcvQueue_.pop_front(); }
        moveReady();
        if ((int)rcvQueue_.size() < rcvWnd_ && fastRecover) probe_ |= ASK_TELL;
        return n;
    }

    bool input(const uint8_t* data, size_t size) {
        if (size < (size_t)OVERHEAD) return false;
        size_t p = 0; bool flag = false; int32_t maxack = 0, latestTs = 0;
        while (size - p >= (size_t)OVERHEAD) {
            uint32_t cv = le32(data + p);
            if (cv != conv_) return false;
            int cmd = data[p + 4], frg = data[p + 5];
            int wnd = data[p + 6] | (data[p + 7] << 8);
            int32_t ts = (int32_t)le32(data + p + 8), sn = (int32_t)le32(data + p + 12), una = (int32_t)le32(data + p + 16);
            int32_t len = (int32_t)le32(data + p + 20);
            p += OVERHEAD;
            if (len < 0 || size - p < (size_t)len) return false;
            if (cmd != CMD_PUSH && cmd != CMD_ACK && cmd != CMD_WASK && cmd != CMD_WINS) return false;
            rmtWnd_ = wnd;
            parseUna(una); shrinkBuf();
            if (cmd == CMD_ACK) {
                if (diff(current_, ts) >= 0) updateAck(diff(current_, ts));
                parseAck(sn); shrinkBuf();
                if (!flag) { flag = true; maxack = sn; latestTs = ts; }
                else if (diff(sn, maxack) > 0) { maxack = sn; latestTs = ts; }
            } else if (cmd == CMD_PUSH) {
                if (diff(sn, rcvNxt_ + rcvWnd_) < 0) {
                    acklist_.push_back({sn, ts});
                    if (diff(sn, rcvNxt_) >= 0) {
                        Seg s; s.cmd = cmd; s.frg = frg; s.wnd = wnd; s.ts = ts; s.sn = sn; s.una = una;
                        s.data.assign(data + p, data + p + len);
                        parseData(std::move(s));
                    }
                }
            } else if (cmd == CMD_WASK) probe_ |= ASK_TELL;
            p += (size_t)len;
        }
        if (flag) parseFastack(maxack, latestTs);
        return true;
    }

    void update(int32_t now) {
        current_ = now;
        if (!updated_) { updated_ = true; tsFlush_ = now; }
        int32_t slap = diff(now, tsFlush_);
        if (slap >= 10000 || slap < -10000) { tsFlush_ = now; slap = 0; }
        if (slap >= 0) {
            tsFlush_ += INTERVAL;
            if (diff(now, tsFlush_) >= 0) tsFlush_ = now + INTERVAL;
            flush();
        }
    }
    void flushNow(int32_t now) {
        current_ = now;
        if (!updated_) { updated_ = true; tsFlush_ = now + INTERVAL; }
        flush();
    }
    std::vector<Bytes> takeOutput() { std::vector<Bytes> r; r.swap(out_); return r; }

private:
    struct Seg { int cmd = 0, frg = 0, wnd = 0; int32_t ts = 0, sn = 0, una = 0, resendts = 0, rto = 0, fastack = 0, xmit = 0; Bytes data; };
    struct Ack { int32_t sn, ts; };
    static constexpr int CMD_PUSH = 81, CMD_ACK = 82, CMD_WASK = 83, CMD_WINS = 84, ASK_SEND = 1, ASK_TELL = 2, WND_RCV = 128, RTO_MIN = 100,
                         RTO_DEF = 200, RTO_MAX = 60000, PROBE_INIT = 7000, PROBE_LIMIT = 120000, DEAD_LINK = 20;

    uint32_t conv_; int mtu_, mss_;
    int32_t sndUna_ = 0, sndNxt_ = 0, rcvNxt_ = 0;
    int rxRttval_ = 0, rxSrtt_ = 0, rxRto_ = RTO_DEF;
    int sndWnd_ = 32, rcvWnd_ = WND_RCV, rmtWnd_ = WND_RCV, probe_ = 0;
    int32_t current_ = 0, tsFlush_ = INTERVAL, tsProbe_ = 0; int probeWait_ = 0;
    bool updated_ = false;
    std::deque<Seg> sndQueue_, rcvQueue_, sndBuf_, rcvBuf_;
    std::vector<Ack> acklist_;
    Bytes buffer_; size_t bufLen_ = 0;
    std::vector<Bytes> out_;

    void moveReady() {
        while (!rcvBuf_.empty()) {
            Seg& f = rcvBuf_.front();
            if (f.sn == rcvNxt_ && (int)rcvQueue_.size() < rcvWnd_) { rcvQueue_.push_back(std::move(f)); rcvBuf_.pop_front(); rcvNxt_++; }
            else break;
        }
    }
    void updateAck(int rtt) {
        if (rxSrtt_ == 0) { rxSrtt_ = rtt; rxRttval_ = rtt / 2; }
        else { int delta = std::abs(rtt - rxSrtt_); rxRttval_ = (3 * rxRttval_ + delta) / 4; rxSrtt_ = std::max((7 * rxSrtt_ + rtt) / 8, 1); }
        int rto = rxSrtt_ + std::max((int)INTERVAL, 4 * rxRttval_);
        rxRto_ = std::min(std::max(rto, (int)RTO_MIN), (int)RTO_MAX);
    }
    void shrinkBuf() { sndUna_ = sndBuf_.empty() ? sndNxt_ : sndBuf_.front().sn; }
    void parseAck(int32_t sn) {
        if (diff(sn, sndUna_) < 0 || diff(sn, sndNxt_) >= 0) return;
        for (size_t i = 0; i < sndBuf_.size(); i++) if (sndBuf_[i].sn == sn) { sndBuf_.erase(sndBuf_.begin() + (long)i); break; }
    }
    void parseUna(int32_t una) { while (!sndBuf_.empty() && diff(una, sndBuf_.front().sn) > 0) sndBuf_.pop_front(); }
    void parseFastack(int32_t sn, int32_t ts) {
        if (diff(sn, sndUna_) < 0 || diff(sn, sndNxt_) >= 0) return;
        for (auto& s : sndBuf_) {
            if (diff(sn, s.sn) < 0) break;
            if (sn != s.sn && diff(s.ts, ts) <= 0) s.fastack++;
        }
    }
    void parseData(Seg&& seg) {
        int32_t sn = seg.sn;
        if (diff(sn, rcvNxt_ + rcvWnd_) >= 0 || diff(sn, rcvNxt_) < 0) return;
        size_t insertAt = 0; bool repeat = false;
        for (long i = (long)rcvBuf_.size() - 1; i >= 0; i--) {
            int32_t s = rcvBuf_[(size_t)i].sn;
            if (s == sn) { repeat = true; break; }
            if (diff(sn, s) > 0) { insertAt = (size_t)i + 1; break; }
        }
        if (!repeat) rcvBuf_.insert(rcvBuf_.begin() + (long)insertAt, std::move(seg));
        moveReady();
    }
    int wndUnused() const { return std::min(std::max(rcvWnd_ - (int)rcvQueue_.size(), 0), 0xffff); }
    void flushBuffer() { if (bufLen_ > 0) { out_.emplace_back(buffer_.begin(), buffer_.begin() + (long)bufLen_); bufLen_ = 0; } }
    void push(int cmd, int frg, int wnd, int32_t ts, int32_t sn, int32_t una, const uint8_t* d, size_t n) {
        size_t total = OVERHEAD + n;
        if (bufLen_ + total > (size_t)mtu_) flushBuffer();
        if (total > buffer_.size()) buffer_.resize(std::max(total, (size_t)mtu_));
        uint8_t* b = buffer_.data() + bufLen_;
        w32(b, conv_); b[4] = (uint8_t)cmd; b[5] = (uint8_t)frg; b[6] = (uint8_t)wnd; b[7] = (uint8_t)(wnd >> 8);
        w32(b + 8, (uint32_t)ts); w32(b + 12, (uint32_t)sn); w32(b + 16, (uint32_t)una); w32(b + 20, (uint32_t)n);
        if (n) memcpy(b + OVERHEAD, d, n);
        bufLen_ += total;
    }
    void flush() {
        if (!updated_) return;
        const int32_t cur = current_;
        const int wnd = wndUnused();
        for (auto& a : acklist_) push(CMD_ACK, 0, wnd, a.ts, a.sn, rcvNxt_, nullptr, 0);
        acklist_.clear();
        if (rmtWnd_ == 0) {
            if (probeWait_ == 0) { probeWait_ = PROBE_INIT; tsProbe_ = cur + probeWait_; }
            else if (diff(cur, tsProbe_) >= 0) {
                if (probeWait_ < PROBE_INIT) probeWait_ = PROBE_INIT;
                probeWait_ += probeWait_ / 2;
                if (probeWait_ > PROBE_LIMIT) probeWait_ = PROBE_LIMIT;
                tsProbe_ = cur + probeWait_; probe_ |= ASK_SEND;
            }
        } else { tsProbe_ = 0; probeWait_ = 0; }
        if (probe_ & ASK_SEND) push(CMD_WASK, 0, wnd, 0, 0, rcvNxt_, nullptr, 0);
        if (probe_ & ASK_TELL) push(CMD_WINS, 0, wnd, 0, 0, rcvNxt_, nullptr, 0);
        probe_ = 0;

        const int cwnd = std::min(sndWnd_, rmtWnd_);
        int newSegs = 0;
        while (diff(sndNxt_, sndUna_ + cwnd) < 0 && !sndQueue_.empty()) {
            Seg s = std::move(sndQueue_.front()); sndQueue_.pop_front();
            s.cmd = CMD_PUSH; s.wnd = wnd; s.ts = cur; s.sn = sndNxt_; sndNxt_++;
            s.una = rcvNxt_; s.resendts = cur; s.rto = rxRto_; s.fastack = 0; s.xmit = 0;
            sndBuf_.push_back(std::move(s)); newSegs++;
        }
        const int rtomin = rxRto_ >> 3;
        for (auto& s : sndBuf_) {
            bool need = false;
            if (s.xmit == 0) { need = true; s.xmit++; s.rto = rxRto_; s.resendts = cur + s.rto + rtomin; }
            else if (diff(cur, s.resendts) >= 0) { need = true; s.xmit++; s.rto += rxRto_; s.resendts = cur + s.rto; }
            else if (s.fastack > 0 && newSegs == 0) { need = true; s.xmit++; s.fastack = 0; s.rto = rxRto_; s.resendts = cur + s.rto; }
            if (need) {
                s.ts = cur; s.wnd = wnd; s.una = rcvNxt_;
                push(s.cmd, s.frg, s.wnd, s.ts, s.sn, s.una, s.data.data(), s.data.size());
                if (s.xmit >= DEAD_LINK) state = -1;
            }
        }
        flushBuffer();
    }
};

// ================================================================================== blocking, thread-safe KCP byte stream
class KcpConn : public std::enable_shared_from_this<KcpConn> {
public:
    static std::shared_ptr<KcpConn> make(uint32_t conv, int mtu, int snd, int rcv) {
        std::shared_ptr<KcpConn> k(new KcpConn(conv, mtu, snd, rcv));
        k->kcp_.setWindow(snd, rcv);
        auto self = k;
        std::thread([self] { self->driver(); }).detach();
        return k;
    }
    bool closed() const { return closed_; }
    void close() { std::lock_guard<std::mutex> l(m_); closeLocked(); }
    // milliseconds since the last valid KCP packet (data or ack) from the server
    long long quietMs() const { return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - lastInput_.load()).count(); }
    void kick() { std::lock_guard<std::mutex> l(m_); cv_.notify_all(); }

    void input(const Bytes& pkt) {
        std::lock_guard<std::mutex> l(m_);
        kcp_.update(now());
        if (!kcp_.input(pkt.data(), pkt.size())) return;
        lastInput_ = std::chrono::steady_clock::now();
        drain(); cv_.notify_all();
    }
    // Next outgoing datagram; waits up to timeoutMs or until extra() holds. false on timeout / close / extra.
    template <class F> bool awaitOut(int timeoutMs, F extra, Bytes& out) {
        auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
        std::unique_lock<std::mutex> l(m_);
        while (outQ_.empty() && !closed_ && !extra()) { if (cv_.wait_until(l, until) == std::cv_status::timeout) break; }
        if (outQ_.empty()) return false;
        out = std::move(outQ_.front()); outQ_.pop_front();
        return true;
    }
    // -1 closed; -2 timeout (timeoutMs > 0); else bytes read (>= 1)
    int read(uint8_t* b, size_t len, int timeoutMs) {
        auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
        std::unique_lock<std::mutex> l(m_);
        while (true) {
            if (rpos_ >= rb_.size() && kcp_.hasReadable()) { rb_.clear(); rpos_ = 0; drain(); }
            if (rpos_ < rb_.size()) {
                size_t n = std::min(len, rb_.size() - rpos_);
                memcpy(b, rb_.data() + rpos_, n); rpos_ += n;
                if (rpos_ == rb_.size()) { rb_.clear(); rpos_ = 0; }
                if (rb_.size() - rpos_ < RBUF_HIGH && kcp_.hasReadable()) drain();      // reopen the receive window
                cv_.notify_all();
                return (int)n;
            }
            if (closed_) return -1;
            if (timeoutMs > 0) { if (cv_.wait_until(l, until) == std::cv_status::timeout && rpos_ >= rb_.size() && !kcp_.hasReadable() && !closed_) return -2; }
            else cv_.wait(l);
        }
    }
    void readFully(uint8_t* b, size_t len, int timeoutMs) {
        auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
        size_t o = 0;
        while (o < len) {
            int t = 0;
            if (timeoutMs > 0) {
                t = (int)std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count();
                if (t <= 0) throw TimeoutError("vdns read timeout");
            }
            int n = read(b + o, len - o, t);
            if (n == -2) throw TimeoutError("vdns read timeout");
            if (n < 0) fail("vdns: connection closed");
            o += (size_t)n;
        }
    }
    // Queues bytes for reliable delivery; blocks while the send window is full.
    void write(const uint8_t* d, size_t len) {
        std::unique_lock<std::mutex> l(m_);
        while (true) {
            if (closed_) fail("vdns: connection closed");
            if (kcp_.waitSnd() < kcp_.sndWindow()) { kcp_.send(d, len); kcp_.flushNow(now()); drain(); cv_.notify_all(); return; }
            cv_.wait_for(l, std::chrono::milliseconds(100));
        }
    }
private:
    KcpConn(uint32_t conv, int mtu, int, int) : kcp_(conv, mtu), start_(std::chrono::steady_clock::now()) {}
    int32_t now() const { return (int32_t)(uint32_t)std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start_).count(); }
    void closeLocked() { closed_ = true; cv_.notify_all(); }
    void driver() {
        while (true) {
            std::unique_lock<std::mutex> l(m_);
            if (closed_) break;
            kcp_.update(now()); drain();
            if (kcp_.state < 0) closeLocked();
            if (!closed_) cv_.wait_for(l, std::chrono::milliseconds(kcp_.busy() ? 10 : 250));
        }
    }
    void drain() {                                           // lock held
        bool any = false;
        for (auto& p : kcp_.takeOutput()) { if (outQ_.size() < OUT_QUEUE) outQ_.push_back(std::move(p)); any = true; }
        if (rb_.size() - rpos_ < RBUF_HIGH && kcp_.hasReadable()) {
            if (rpos_ == rb_.size()) { rb_.clear(); rpos_ = 0; }
            else if (rpos_ > (1u << 16) && rpos_ * 2 > rb_.size()) { rb_.erase(rb_.begin(), rb_.begin() + (long)rpos_); rpos_ = 0; }
            kcp_.recvAll(rb_);
            any = true;
        }
        if (any) cv_.notify_all();
    }
    Kcp kcp_;
    std::mutex m_; std::condition_variable cv_;
    Bytes rb_; size_t rpos_ = 0;
    std::deque<Bytes> outQ_;
    std::chrono::steady_clock::time_point start_;
    std::atomic<bool> closed_{false};
    std::atomic<std::chrono::steady_clock::time_point> lastInput_{std::chrono::steady_clock::now()};
};
typedef std::shared_ptr<KcpConn> KcpPtr;

// ================================================================================== Noise_NK_25519_ChaChaPoly_BLAKE2s (dnstt prologue)
struct NoiseCipher {
    uint8_t key[32]; uint64_t n = 0;
    explicit NoiseCipher(const Bytes& k) { memcpy(key, k.data(), 32); }
    void nonce(uint8_t v[12]) const { memset(v, 0, 12); for (int i = 0; i < 8; i++) v[4 + i] = (uint8_t)(n >> (8 * i)); }
    Bytes seal(const Bytes& ad, const Bytes& pt) { uint8_t nc[12]; nonce(nc); Bytes r = chachaPolySeal(key, nc, ad.data(), ad.size(), pt.data(), pt.size()); n++; return r; }
    Bytes open(const Bytes& ad, const Bytes& ct) {
        uint8_t nc[12]; nonce(nc); Bytes out;
        if (!chachaPolyOpen(key, nc, ad.data(), ad.size(), ct.data(), ct.size(), out)) fail("noise: message authentication failed");
        n++; return out;
    }
};

class NoiseInitiator {
public:
    NoiseInitiator(const Bytes& serverPub, const Bytes& e = Bytes()) : serverPub_(serverPub) {
        if (e.size() == 32) e_ = e; else { e_.resize(32); randomBytes(e_.data(), 32); e_[0] &= 248; e_[31] = (uint8_t)((e_[31] & 127) | 64); }
        const std::string proto = "Noise_NK_25519_ChaChaPoly_BLAKE2s", pro = "dnstt 2020-04-13";
        h_ = blake2s(Bytes(proto.begin(), proto.end())); ck_ = h_;
        mixHash(Bytes(pro.begin(), pro.end())); mixHash(serverPub_);
    }
    Bytes firstMessage() {
        Bytes ePub(32); x25519Public(e_.data(), ePub.data());
        mixHash(ePub);
        Bytes dh(32); x25519(e_.data(), serverPub_.data(), dh.data());
        mixKey(dh);
        Bytes m = ePub, c = encHash(Bytes());
        m.insert(m.end(), c.begin(), c.end());
        return m;
    }
    // <- e, ee : (send cipher, receive cipher)
    void readSecond(const Bytes& msg, std::unique_ptr<NoiseCipher>& send, std::unique_ptr<NoiseCipher>& recv) {
        if (msg.size() < 32) fail("noise: short handshake message");
        Bytes re(msg.begin(), msg.begin() + 32);
        mixHash(re);
        Bytes dh(32); x25519(e_.data(), re.data(), dh.data());
        mixKey(dh);
        if (!decHash(Bytes(msg.begin() + 32, msg.end())).empty()) fail("noise: unexpected server payload");
        Bytes o1, o2; hkdf2(Bytes(), o1, o2);
        send.reset(new NoiseCipher(o1)); recv.reset(new NoiseCipher(o2));
    }
private:
    Bytes serverPub_, e_, ck_, h_; std::unique_ptr<NoiseCipher> k_;
    void mixHash(const Bytes& d) { h_ = blake2s(h_, d); }
    void hkdf2(const Bytes& ikm, Bytes& o1, Bytes& o2) {
        Bytes t = hmacBlake2s(ck_, ikm);
        o1 = hmacBlake2s(t, Bytes{1});
        Bytes in2 = o1; in2.push_back(2);
        o2 = hmacBlake2s(t, in2);
    }
    void mixKey(const Bytes& ikm) { Bytes o1, o2; hkdf2(ikm, o1, o2); ck_ = o1; k_.reset(new NoiseCipher(o2)); }
    Bytes encHash(const Bytes& pt) { Bytes ct = k_ ? k_->seal(h_, pt) : pt; mixHash(ct); return ct; }
    Bytes decHash(const Bytes& ct) { Bytes pt = k_ ? k_->open(h_, ct) : ct; mixHash(ct); return pt; }
};

bool unhex32(const std::string& s0, Bytes& out) {
    size_t a = s0.find_first_not_of(" \t\r\n"), b = s0.find_last_not_of(" \t\r\n");
    std::string s = a == std::string::npos ? "" : s0.substr(a, b - a + 1);
    if (s.size() != 64) return false;
    out.clear();
    for (size_t i = 0; i < 64; i += 2) {
        int v = 0;
        for (int k = 0; k < 2; k++) { char c = s[i + (size_t)k]; int d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; if (d < 0) return false; v = v * 16 + d; }
        out.push_back((uint8_t)v);
    }
    return true;
}

// ---- Noise transport framing on top of KCP: 16-bit length + ciphertext, at most 4096 plaintext bytes per message
Bytes readMsg(KcpConn& kcp, int timeoutMs) {
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
    auto left = [&]() -> int { return timeoutMs <= 0 ? 0 : std::max(1, (int)std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count()); };
    uint8_t l[2]; kcp.readFully(l, 2, left());
    Bytes m((size_t)l[0] << 8 | l[1]);
    if (!m.empty()) kcp.readFully(m.data(), m.size(), left());
    return m;
}
void writeMsg(KcpConn& kcp, const Bytes& m) {
    Bytes v(2 + m.size());
    v[0] = (uint8_t)(m.size() >> 8); v[1] = (uint8_t)m.size();
    if (!m.empty()) memcpy(v.data() + 2, m.data(), m.size());
    kcp.write(v.data(), v.size());
}

class NoiseIn {
public:
    NoiseIn(KcpPtr k, std::unique_ptr<NoiseCipher> c) : kcp_(std::move(k)), c_(std::move(c)) {}
    void readFully(uint8_t* out, size_t len) {
        size_t o = 0;
        while (o < len) {
            if (pos_ >= buf_.size()) { buf_ = c_->open(Bytes(), readMsg(*kcp_, 0)); pos_ = 0; continue; }
            size_t n = std::min(len - o, buf_.size() - pos_);
            memcpy(out + o, buf_.data() + pos_, n); pos_ += n; o += n;
        }
    }
private:
    KcpPtr kcp_; std::unique_ptr<NoiseCipher> c_; Bytes buf_; size_t pos_ = 0;
};
class NoiseOut {
public:
    NoiseOut(KcpPtr k, std::unique_ptr<NoiseCipher> c) : kcp_(std::move(k)), c_(std::move(c)) {}
    void write(const uint8_t* d, size_t len) {
        size_t o = 0;
        while (o < len) { size_t n = std::min((size_t)MAX_PLAIN, len - o); writeMsg(*kcp_, c_->seal(Bytes(), Bytes(d + o, d + o + n))); o += n; }
    }
private:
    KcpPtr kcp_; std::unique_ptr<NoiseCipher> c_;
};

// ================================================================================== smux v2
class SmuxStream;
class SmuxSession : public std::enable_shared_from_this<SmuxSession> {
public:
    static constexpr int VERSION = 2, CMD_SYN = 0, CMD_FIN = 1, CMD_PSH = 2, CMD_NOP = 3, CMD_UPD = 4;
    static constexpr int MAX_STREAM_BUFFER = 1024 * 1024;       // per-stream receive window; bounds one stream to window / RTT
    static constexpr int MAX_FRAME = MAX_PLAIN - 8;             // header + payload fill exactly one Noise message
    static constexpr int INITIAL_PEER_WINDOW = 65536;
    // Same as the server (AJK-VPN src/vaydns/smux.rs). 256 was filled right after connecting (every app reconnects at once) and the
    // server answered new streams with FIN at once: the latency test of the connected server showed "Timeout".
    static constexpr int MAX_STREAMS = 2048;

    static std::shared_ptr<SmuxSession> make(KcpPtr kcp, std::unique_ptr<NoiseIn> in, std::unique_ptr<NoiseOut> out) {
        std::shared_ptr<SmuxSession> s(new SmuxSession(std::move(kcp), std::move(in), std::move(out)));
        auto a = s, b = s;
        std::thread([a] { try { a->recvLoop(); } catch (...) {} a->close(); }).detach();
        std::thread([b] { try { b->keepaliveLoop(); } catch (...) {} b->close(); }).detach();
        auto c = s;
        std::thread([c] { c->watchdogLoop(); c->close(); }).detach();
        return s;
    }
    bool isClosed() const { return closed_; }
    size_t streamCount() { std::lock_guard<std::mutex> l(sm_); return streams_.size(); }
    void close();
    void writeFrame(int cmd, uint32_t sid, const uint8_t* d, size_t len) {
        if (closed_) fail("vdns: session closed");
        Bytes f(8 + len);
        f[0] = VERSION; f[1] = (uint8_t)cmd; f[2] = (uint8_t)len; f[3] = (uint8_t)(len >> 8);
        w32(f.data() + 4, sid);
        if (len) memcpy(f.data() + 8, d, len);
        try { std::lock_guard<std::mutex> l(wm_); out_->write(f.data(), f.size()); } catch (const IoError&) { close(); throw; }
    }
    void forget(uint32_t id) { std::lock_guard<std::mutex> l(sm_); streams_.erase(id); lastBusy_ = std::chrono::steady_clock::now(); }
    std::shared_ptr<SmuxStream> openStream();
private:
    SmuxSession(KcpPtr k, std::unique_ptr<NoiseIn> i, std::unique_ptr<NoiseOut> o)
        : kcp_(std::move(k)), in_(std::move(i)), out_(std::move(o)), lastRecv_(std::chrono::steady_clock::now()), lastBusy_(lastRecv_.load()) {}
    void recvLoop();
    void keepaliveLoop() {
        while (!closed_) {
            std::this_thread::sleep_for(std::chrono::milliseconds(KEEPALIVE_MS));
            if (closed_) return;
            writeFrame(CMD_NOP, 0, nullptr, 0);
            auto now = std::chrono::steady_clock::now();
            if (std::chrono::duration_cast<std::chrono::milliseconds>(now - lastRecv_.load()).count() > IDLE_TIMEOUT_MS) return;
            if (streamCount() == 0 && std::chrono::duration_cast<std::chrono::milliseconds>(now - lastBusy_.load()).count() > TUNNEL_IDLE_MS) return;
        }
    }
    // Independent of the writers (which can block on a full send window): closes a tunnel that hears nothing.
    void watchdogLoop() {
        while (!closed_) {
            std::this_thread::sleep_for(std::chrono::seconds(1));
            if (kcp_->quietMs() > DEAD_MS || kcp_->closed()) return;
        }
    }
    KcpPtr kcp_; std::unique_ptr<NoiseIn> in_; std::unique_ptr<NoiseOut> out_;
    std::mutex sm_, wm_;
    std::map<uint32_t, std::shared_ptr<SmuxStream>> streams_;
    std::atomic<uint32_t> nextId_{1};
    std::atomic<bool> closed_{false};
    std::atomic<std::chrono::steady_clock::time_point> lastRecv_, lastBusy_;
};

class SmuxStream : public std::enable_shared_from_this<SmuxStream> {
public:
    SmuxStream(uint32_t id, std::shared_ptr<SmuxSession> s) : id_(id), sess_(std::move(s)) {}
    void wake() { std::lock_guard<std::mutex> l(m_); fin_ = true; rc_.notify_all(); wc_.notify_all(); }
    void push(Bytes&& d) { std::lock_guard<std::mutex> l(m_); chunks_.push_back(std::move(d)); rc_.notify_all(); }
    void finish() { std::lock_guard<std::mutex> l(m_); fin_ = true; rc_.notify_all(); }
    void update(uint32_t consumed, uint32_t window) { std::lock_guard<std::mutex> l(m_); peerConsumed_ = consumed; peerWindow_ = window; wc_.notify_all(); }

    // Reads at least one byte; -1 when the peer closed or the session ended.
    int read(uint8_t* b, size_t len) {
        if (!len) return 0;
        uint32_t notify = 0; bool send = false; int got = 0;
        {
            std::unique_lock<std::mutex> l(m_);
            while (true) {
                if (curPos_ >= cur_.size() && !chunks_.empty()) { cur_ = std::move(chunks_.front()); chunks_.pop_front(); curPos_ = 0; }
                if (curPos_ < cur_.size()) {
                    size_t n = std::min(len, cur_.size() - curPos_);
                    memcpy(b, cur_.data() + curPos_, n); curPos_ += n;
                    got = (int)n; numRead_ += (uint32_t)n; incr_ += (uint32_t)n;
                    if (incr_ >= (uint32_t)SmuxSession::MAX_STREAM_BUFFER / 4 || numRead_ == (uint32_t)n) { notify = numRead_; send = true; incr_ = 0; }
                    break;
                }
                if (fin_ || closed_ || sess_->isClosed()) return -1;
                rc_.wait_for(l, std::chrono::milliseconds(500));
            }
        }
        if (send) {
            uint8_t u[8]; w32(u, notify); w32(u + 4, (uint32_t)SmuxSession::MAX_STREAM_BUFFER);
            try { sess_->writeFrame(SmuxSession::CMD_UPD, id_, u, 8); } catch (const IoError&) {}
        }
        return got;
    }
    // Writes everything, honouring the peer's window.
    void write(const uint8_t* b, size_t len) {
        while (len > 0) {
            size_t take = 0;
            {
                std::unique_lock<std::mutex> l(m_);
                while (true) {
                    if (closed_ || sess_->isClosed()) fail("vdns: stream closed");
                    int64_t inflight = (int64_t)(uint32_t)(numWritten_ - peerConsumed_);
                    if ((int32_t)(numWritten_ - peerConsumed_) < 0) fail("vdns: bad window");
                    int64_t win = (int64_t)peerWindow_ - inflight;
                    if (win > 0) { take = (size_t)std::min<int64_t>(win, (int64_t)len); break; }
                    wc_.wait_for(l, std::chrono::seconds(1));
                }
            }
            size_t o = 0;
            while (o < take) {
                size_t n = std::min((size_t)SmuxSession::MAX_FRAME, take - o);
                sess_->writeFrame(SmuxSession::CMD_PSH, id_, b + o, n);
                { std::lock_guard<std::mutex> l(m_); numWritten_ += (uint32_t)n; }
                o += n;
            }
            b += take; len -= take;
        }
    }
    void close() {
        bool exp = false;
        if (!closed_.compare_exchange_strong(exp, true)) return;
        sess_->forget(id_);
        try { sess_->writeFrame(SmuxSession::CMD_FIN, id_, nullptr, 0); } catch (const IoError&) {}
        wake();
    }
private:
    uint32_t id_; std::shared_ptr<SmuxSession> sess_;
    std::mutex m_; std::condition_variable rc_, wc_;
    std::deque<Bytes> chunks_; Bytes cur_; size_t curPos_ = 0;
    uint32_t numRead_ = 0, incr_ = 0, numWritten_ = 0, peerConsumed_ = 0, peerWindow_ = SmuxSession::INITIAL_PEER_WINDOW;
    bool fin_ = false; std::atomic<bool> closed_{false};
};

void SmuxSession::close() {
    bool exp = false;
    if (!closed_.compare_exchange_strong(exp, true)) return;
    std::map<uint32_t, std::shared_ptr<SmuxStream>> all;
    { std::lock_guard<std::mutex> l(sm_); all.swap(streams_); }
    for (auto& kv : all) kv.second->wake();
    kcp_->close();
}
std::shared_ptr<SmuxStream> SmuxSession::openStream() {
    if (closed_) fail("vdns: session closed");
    std::shared_ptr<SmuxStream> st;
    uint32_t sid;
    // full (all apps reconnect at once right after connecting): wait a moment for a free slot instead of failing
    for (int i = 0; ; i++) {
        { std::lock_guard<std::mutex> l(sm_); if (streams_.size() < (size_t)MAX_STREAMS) break; }
        if (closed_) fail("vdns: session closed");
        if (i >= 150) throw TooManyStreams("vdns: too many streams");
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    {
        std::lock_guard<std::mutex> l(sm_);
        sid = nextId_.fetch_add(2) + 2;
        st = std::make_shared<SmuxStream>(sid, shared_from_this());
        streams_[sid] = st;
        lastBusy_ = std::chrono::steady_clock::now();
    }
    try { writeFrame(CMD_SYN, sid, nullptr, 0); } catch (const IoError&) { std::lock_guard<std::mutex> l(sm_); streams_.erase(sid); throw; }
    return st;
}
void SmuxSession::recvLoop() {
    uint8_t hdr[8];
    while (!closed_) {
        in_->readFully(hdr, 8);
        lastRecv_ = std::chrono::steady_clock::now();
        if (hdr[0] != VERSION) return;
        int cmd = hdr[1]; size_t len = hdr[2] | ((size_t)hdr[3] << 8); uint32_t sid = le32(hdr + 4);
        std::shared_ptr<SmuxStream> st;
        { std::lock_guard<std::mutex> l(sm_); auto it = streams_.find(sid); if (it != streams_.end()) st = it->second; }
        switch (cmd) {
            case CMD_NOP: case CMD_SYN: break;
            case CMD_FIN: if (st) st->finish(); break;
            case CMD_PSH: { Bytes d(len); if (len) in_->readFully(d.data(), len); if (st) st->push(std::move(d)); break; }
            case CMD_UPD: { uint8_t u[8]; in_->readFully(u, 8); if (st) st->update(le32(u), le32(u + 4)); break; }
            default: return;
        }
    }
}

// ================================================================================== DNS links
class VayLink {
public:
    virtual ~VayLink() {}
    virtual void send(const Bytes& q) = 0;
    virtual void close() = 0;
};
typedef std::function<void(const Bytes&)> RespFn;
typedef std::function<void()> FailFn;

bool splitHostPort(const std::string& s0, int def, std::string& host, int& port) {
    size_t a = s0.find_first_not_of(" \t"), b = s0.find_last_not_of(" \t");
    std::string x = a == std::string::npos ? "" : s0.substr(a, b - a + 1);
    if (x.empty()) return false;
    port = def;
    try {
        if (x[0] == '[') { size_t e = x.find(']'); if (e == std::string::npos) return false; host = x.substr(1, e - 1); std::string t = x.substr(e + 1); if (!t.empty() && t[0] == ':') port = std::stoi(t.substr(1)); return !host.empty(); }
        if (std::count(x.begin(), x.end(), ':') == 1) { size_t i = x.find(':'); host = x.substr(0, i); port = std::stoi(x.substr(i + 1)); return !host.empty(); }
    } catch (...) { return false; }
    host = x; return true;
}

class UdpLink : public VayLink {
public:
    UdpLink(const std::string& host, int port, RespFn onResp, FailFn onFail) : onFail_(onFail) {
        std::string err;
        sock_ = UdpSock::connect(host, port, err);
        if (!sock_) fail(err.empty() ? "cannot open UDP socket" : err);
        auto s = sock_; auto closed = closed_; auto fl = onFail;
        std::thread([s, closed, onResp, fl] {
            Bytes buf(4096);
            while (!*closed) {
                long n = s->recv(buf.data(), buf.size(), 200);
                if (n > 0) onResp(Bytes(buf.begin(), buf.begin() + n));
                else if (n < 0) { if (!*closed) fl(); break; }
            }
        }).detach();
    }
    void send(const Bytes& q) override { sock_->send(q.data(), q.size()); }
    void close() override { *closed_ = true; sock_->close(); }
private:
    UdpPtr sock_; std::shared_ptr<std::atomic<bool>> closed_ = std::make_shared<std::atomic<bool>>(false); FailFn onFail_;
};

class DotLink : public VayLink {
public:
    DotLink(const std::string& host, int port, RespFn onResp, FailFn onFail) {
        std::string err;
        SockPtr raw = tcpConnect(host, port, 10000, err);
        if (!raw) fail(err);
        sock_ = tlsWrap(raw, host, false, err);
        if (!sock_) fail(err);                                   // certificate + host name are verified by the TLS layer
        auto s = sock_; auto closed = closed_;
        std::thread([s, closed, onResp, onFail] {
            try {
                while (!*closed) {
                    uint8_t l[2]; if (!s->readFully(l, 2)) break;
                    Bytes b((size_t)l[0] << 8 | l[1]);
                    if (!b.empty() && !s->readFully(b.data(), b.size())) break;
                    onResp(b);
                }
            } catch (...) {}
            if (!*closed) onFail();
        }).detach();
    }
    void send(const Bytes& q) override {
        Bytes f(2 + q.size()); f[0] = (uint8_t)(q.size() >> 8); f[1] = (uint8_t)q.size(); memcpy(f.data() + 2, q.data(), q.size());
        if (!sock_->writeAll(f.data(), f.size()) && !*closed_) { *closed_ = true; }
    }
    void close() override { *closed_ = true; sock_->close(); }
private:
    SockPtr sock_; std::shared_ptr<std::atomic<bool>> closed_ = std::make_shared<std::atomic<bool>>(false);
};

// DoH (RFC 8484, POST application/dns-message): 16 workers, each with its own keep-alive HTTPS connection.
class DohLink : public VayLink {
public:
    DohLink(const std::string& url, RespFn onResp, FailFn onFail) {
        if (url.compare(0, 8, "https://") != 0) fail("DoH resolver must be an https:// URL");
        std::string rest = url.substr(8);
        size_t sl = rest.find('/');
        std::string hp = sl == std::string::npos ? rest : rest.substr(0, sl);
        path_ = sl == std::string::npos ? "/dns-query" : rest.substr(sl);
        if (!splitHostPort(hp, 443, host_, port_)) fail("bad DoH URL");
        st_ = std::make_shared<State>(); st_->onResp = onResp; st_->onFail = onFail;
        // first connection now, so a wrong host / certificate fails the connect instead of silently timing out
        std::string err; SockPtr s = dial(err);
        if (!s) fail(err);
        for (int i = 0; i < WORKERS; i++) {
            auto st = st_; std::string host = host_, path = path_; int port = port_;
            SockPtr first = i == 0 ? s : nullptr;
            std::thread([st, host, path, port, first] { worker(st, host, path, port, first); }).detach();
        }
    }
    void send(const Bytes& q) override {
        std::lock_guard<std::mutex> l(st_->m);
        if (st_->q.size() >= 64) st_->q.pop_front();          // drop the oldest query when saturated
        st_->q.push_back(q); st_->cv.notify_one();
    }
    void close() override { std::lock_guard<std::mutex> l(st_->m); st_->closed = true; st_->q.clear(); st_->cv.notify_all(); }
private:
    static constexpr int WORKERS = 16;
    struct State { std::mutex m; std::condition_variable cv; std::deque<Bytes> q; bool closed = false; std::atomic<int> fails{0}; RespFn onResp; FailFn onFail; };
    std::shared_ptr<State> st_; std::string host_, path_; int port_ = 443;
    SockPtr dial(std::string& err) { SockPtr raw = tcpConnect(host_, port_, 10000, err); return raw ? tlsWrap(raw, host_, false, err) : nullptr; }
    static SockPtr dialS(const std::string& host, int port, std::string& err) { SockPtr raw = tcpConnect(host, port, 10000, err); return raw ? tlsWrap(raw, host, false, err) : nullptr; }

    static bool exchange(SockPtr& s, const std::string& host, const std::string& path, const Bytes& q, Bytes& body) {
        std::string head = "POST " + path + " HTTP/1.1\r\nHost: " + host + "\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: " +
                           std::to_string(q.size()) + "\r\nConnection: keep-alive\r\n\r\n";
        Bytes req(head.begin(), head.end()); req.insert(req.end(), q.begin(), q.end());
        if (!s->writeAll(req.data(), req.size())) return false;
        s->setReadTimeout(15000);
        std::string h;
        if (!readHttpHead(*s, h)) return false;
        std::string low = lowerS(h);
        bool ok = httpStatusLine(h).find(" 200") != std::string::npos;
        body.clear();
        if (low.find("transfer-encoding: chunked") != std::string::npos) {
            auto line = [&]() { std::string l; uint8_t c; while (true) { if (s->read(&c, 1) <= 0) throw IoError("closed"); if (c == '\n') break; if (c != '\r') l += (char)c; } return l; };
            while (true) {
                std::string l = line(); size_t sc = l.find(';'); if (sc != std::string::npos) l.resize(sc);
                size_t sz = (size_t)std::stoul(l, nullptr, 16);
                if (sz == 0) { while (!line().empty()) {} break; }
                Bytes d(sz + 2); if (!s->readFully(d.data(), d.size())) return false;
                body.insert(body.end(), d.begin(), d.begin() + (long)sz);
            }
        } else {
            size_t c = low.find("content-length:");
            if (c == std::string::npos) return false;
            size_t n = (size_t)atoll(h.c_str() + c + 15);
            if (n > (1u << 20)) return false;
            body.resize(n);
            if (n && !s->readFully(body.data(), n)) return false;
        }
        return ok;
    }
    static void worker(std::shared_ptr<State> st, std::string host, std::string path, int port, SockPtr s) {
        while (true) {
            Bytes q;
            {
                std::unique_lock<std::mutex> l(st->m);
                while (st->q.empty() && !st->closed) st->cv.wait_for(l, std::chrono::seconds(1));
                if (st->closed) break;
                q = std::move(st->q.front()); st->q.pop_front();
            }
            try {
                if (!s) { std::string err; s = dialS(host, port, err); if (!s) throw IoError(err); }
                Bytes body;
                if (exchange(s, host, path, q, body)) { st->fails = 0; st->onResp(body); }
                else { s->close(); s.reset(); if (++st->fails > 200) { st->onFail(); break; } }
            } catch (...) {
                if (s) s->close();
                s.reset();
                { std::lock_guard<std::mutex> l(st->m); if (st->closed) break; }
                if (++st->fails > 200) { st->onFail(); break; }
            }
        }
        if (s) s->close();
    }
};

// ================================================================================== tunnel
class Tunnel {
public:
    std::shared_ptr<SmuxSession> session; KcpPtr kcp; std::unique_ptr<VayLink> link;
    bool alive() const { return !session->isClosed(); }
    void close() { session->close(); kcp->close(); link->close(); }

    // target: "host[:port]" (UDP), "tls://host[:port]" (DoT) or "https://host/path" (DoH)
    static std::shared_ptr<Tunnel> connect(const std::string& domainStr, const std::string& recordStr, const std::string& pubHex, const std::string& target) {
        Labels domain = parseName(domainStr);
        int rtype = recordType(recordStr);
        Bytes pub; if (!unhex32(pubHex, pub)) fail("VDNS public key must be 64 hex characters");
        int cap = nameCapacity(domain, DEFAULT_MAX_QNAME, 0);
        int mtu = cap - (CLIENT_ID_LEN + 1);
        if (mtu < 25) fail("VDNS domain too long: KCP MTU would be " + std::to_string(mtu));
        Bytes cid(CLIENT_ID_LEN); randomBytes(cid.data(), cid.size());
        uint8_t cv[4]; randomBytes(cv, 4);
        KcpPtr kcp = KcpConn::make(le32(cv), mtu, KCP_SND_WINDOW, KCP_RCV_WINDOW);
        auto polls = std::make_shared<std::atomic<int>>(0);
        auto failure = [kcp] { kcp->close(); };

        RespFn onResp = [kcp, polls, domain, rtype](const Bytes& b) {
            bool ok; Bytes pl = decodeResponse(b.data(), b.size(), domain, rtype, ok);
            if (!ok) return;
            size_t p = 0; bool any = false;
            while (p + 2 <= pl.size()) {
                size_t l = (size_t)pl[p] << 8 | pl[p + 1];
                if (p + 2 + l > pl.size()) break;
                kcp->input(Bytes(pl.begin() + (long)p + 2, pl.begin() + (long)(p + 2 + l)));
                p += 2 + l; any = true;
            }
            if (any) { for (int i = 0; i < POLL_CREDITS; i++) if (polls->load() < POLL_LIMIT) polls->fetch_add(1); kcp->kick(); }     // ramp the queries in flight up while data flows
        };

        std::unique_ptr<VayLink> link;
        try {
            std::string low = lowerS(target), h; int pt;
            if (low.compare(0, 8, "https://") == 0) link.reset(new DohLink(target, onResp, failure));
            else if (low.compare(0, 6, "tls://") == 0 || low.compare(0, 6, "dot://") == 0 || low.compare(0, 10, "tcp-tls://") == 0) {
                if (!splitHostPort(target.substr(target.find("://") + 3), 853, h, pt)) fail("bad DoT resolver");
                link.reset(new DotLink(h, pt, onResp, failure));
            } else {
                if (!splitHostPort(target, 53, h, pt)) fail("bad resolver");
                link.reset(new UdpLink(h, pt, onResp, failure));
            }
        } catch (...) { kcp->close(); throw; }

        // sender: one KCP packet per query, plus polls so the server can send us data
        VayLink* lp = link.get();
        auto lifetime = std::make_shared<std::atomic<bool>>(true);   // sender must not touch the link after the tunnel is gone
        std::thread([kcp, polls, cid, domain, rtype, lp, lifetime] {
            int delay = INIT_POLL_MS;
            try {
                while (!kcp->closed()) {
                    Bytes pkt;
                    bool got = kcp->awaitOut(delay, [&] { return polls->load() > 0; }, pkt);
                    bool timer = !got && polls->load() == 0;
                    if (polls->load() > 0 && !timer) polls->fetch_sub(1);
                    delay = timer ? std::min(delay * 2, MAX_POLL_MS) : INIT_POLL_MS;
                    if (kcp->closed()) break;
                    Bytes raw;
                    if (got && !pkt.empty()) { raw = cid; raw.push_back((uint8_t)pkt.size()); raw.insert(raw.end(), pkt.begin(), pkt.end()); }
                    else { raw = cid; Bytes nonce(NONCE_LEN); randomBytes(nonce.data(), nonce.size()); raw.insert(raw.end(), nonce.begin(), nonce.end()); }
                    uint8_t idb[2]; randomBytes(idb, 2);
                    if (!lifetime->load()) break;
                    lp->send(buildQuery(idb[0] << 8 | idb[1], raw, domain, DEFAULT_MAX_QNAME, 0, rtype));
                }
            } catch (...) {}
            kcp->close();
        }).detach();

        auto t = std::make_shared<Tunnel>();
        t->kcp = kcp; t->link = std::move(link); t->lifetime = lifetime;
        // Noise handshake, then smux
        try {
            NoiseInitiator ini(pub);
            writeMsg(*kcp, ini.firstMessage());
            Bytes m2 = readMsg(*kcp, HANDSHAKE_TIMEOUT_MS);
            std::unique_ptr<NoiseCipher> snd, rcv;
            ini.readSecond(m2, snd, rcv);
            t->session = SmuxSession::make(kcp, std::unique_ptr<NoiseIn>(new NoiseIn(kcp, std::move(rcv))), std::unique_ptr<NoiseOut>(new NoiseOut(kcp, std::move(snd))));
            return t;
        } catch (const TimeoutError&) {
            t->shutdownRaw();
            fail("VDNS: handshake timed out (check the domain, the public key, the NS record and UDP 53)");
        } catch (const IoError&) { t->shutdownRaw(); throw; }
    }
    void shutdownRaw() { lifetime->store(false); kcp->close(); if (link) link->close(); }
    ~Tunnel() { if (lifetime) lifetime->store(false); }
    std::shared_ptr<std::atomic<bool>> lifetime;
};

std::mutex g_tm;
std::map<std::string, std::shared_ptr<Tunnel>> g_tunnels;

std::string targetOf(const Profile& p) {
    std::string r = p.resolver;
    size_t a = r.find_first_not_of(" \t"), b = r.find_last_not_of(" \t");
    r = a == std::string::npos ? "" : r.substr(a, b - a + 1);
    if (!r.empty()) return r;
    std::string ad = p.address.find(':') != std::string::npos && p.address[0] != '[' ? "[" + p.address + "]" : p.address;
    return ad + ":" + std::to_string(p.port);
}

class VayStream : public IStream {
public:
    explicit VayStream(std::shared_ptr<SmuxStream> s) : s_(std::move(s)) {}
    ~VayStream() override { s_->close(); }
    bool readExact(uint8_t* b, size_t n) override {
        size_t o = 0;
        while (o < n) { int r = s_->read(b + o, n - o); if (r < 0) return false; o += (size_t)r; }
        return true;
    }
    void write(const uint8_t* d, size_t n) override { s_->write(d, n); }
    void close() override { s_->close(); }
private:
    std::shared_ptr<SmuxStream> s_;
};

}  // namespace
}  // namespace vay

std::string vayDnsTarget(const Profile& p) { return vay::targetOf(p); }

StreamPtr openVayDns(const Profile& p) {
    using namespace vay;
    const std::string target = targetOf(p);
    const std::string key = p.host + "|" + p.pubkey + "|" + p.dnsType + "|" + target;
    for (int attempt = 0; attempt < 2; attempt++) {
        std::shared_ptr<Tunnel> t;
        {
            std::lock_guard<std::mutex> l(g_tm);
            auto it = g_tunnels.find(key);
            if (it != g_tunnels.end() && it->second->alive()) t = it->second;
            else {
                if (it != g_tunnels.end()) { it->second->close(); g_tunnels.erase(it); }
                t = Tunnel::connect(p.host, p.dnsType, p.pubkey, target);
                g_tunnels[key] = t;
            }
        }
        try { return std::make_shared<VayStream>(t->session->openStream()); }
        catch (const TooManyStreams&) { throw; }                 // busy, not broken: keep the tunnel for everyone else
        catch (const IoError&) {
            if (t->alive()) throw;                                // never tear down a tunnel that still works
            { std::lock_guard<std::mutex> l(g_tm); auto it = g_tunnels.find(key); if (it != g_tunnels.end() && it->second == t) g_tunnels.erase(it); }
            t->close();
            if (attempt == 1) throw;
        }
    }
    throw IoError("VDNS: cannot open stream");
}

void resetVayDns() {
    std::vector<std::shared_ptr<vay::Tunnel>> all;
    { std::lock_guard<std::mutex> l(vay::g_tm); for (auto& kv : vay::g_tunnels) all.push_back(kv.second); vay::g_tunnels.clear(); }
    for (auto& t : all) t->close();
}

}  // namespace ajk
