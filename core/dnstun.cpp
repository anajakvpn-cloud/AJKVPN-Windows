// AJKDNS (type=dns) and AJKDNS2 (type=dns2) client transport: reliable TCP-over-DNS on UDP.
// Wire-compatible port of the client side of ajk/dns.py + ajk/dns2.py (same packet header, same TXT / DNSKEY
// codec, same ACK + SACK + RACK + poll-pipeline engine).
//
//   packet   sid(4) seq(4) ack(4) flags(1) data            flags: 1 DATA, 2 ACK, 4 FIN, 8 SACK
//   query    <base32(packet) in 60-char labels>.t.<zone>              (AJKDNS,  needs the NS-delegated zone)
//            <base32(packet) in 60-char labels>.<tag>.<decoy domain>  (AJKDNS2, needs nothing but ip:port + tag)
//   answer   TXT "base64(packet)"  or  DNSKEY(flags 256, proto 3, alg 253) with base64(packet) as key
#include "net.h"
#include "stream.h"
#include "crypto.h"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <map>
#include <mutex>
#include <random>
#include <thread>
#include <unordered_map>
#include <unordered_set>

namespace ajk {
namespace {

// ---- constants (identical to ajk/dns.py)
const int SID_LEN = 4, QTYPE_TXT = 16, QTYPE_DNSKEY = 48, QTYPE_NULL = 10, DNSKEY_PROTOCOL = 3, DNSKEY_ALGORITHM = 253;
const int EDNS_SIZE = 1232;
const double WINDOW = 1024, CWND0 = 48, CWND_MIN = 16.0;
const double RTO0 = 0.30, RTO_MIN = 0.10, RTO_MAX = 1.5;
const double POLL_EVERY = 0.05, PIPE_MAX = 1536, PIPE0 = 24, HOLD = 0.25;
const size_t BURST = 48;
const int MAX_RETRIES = 24;
const double STALE = 300;
const size_t LATE_MAX = 4096;
const double LOSS_CUT = 0.04, CA_GAIN = 0.25;
const size_t SACK_BLOCKS = 40;
const uint8_t F_DATA = 1, F_ACK = 2, F_FIN = 4, F_SACK = 8;
enum { S_INFL = 0, S_SACK = 1, S_LOST = 2 };

const char* const FAKE_HOSTS[] = {"googleapis.com", "gstatic.com", "cloudflare.com", "akamaiedge.net", "fastly.net",
                                  "msedge.net", "amazonaws.com", "office.net", "apple.com", "icloud.com"};
const int N_FAKE = 10;

double nowS() { return std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count(); }

std::string lowerStr(std::string s) { for (auto& c : s) c = (char)tolower((unsigned char)c); return s; }

// ---- codec helpers
std::string base32Lower(const Bytes& raw) {
    static const char* A = "abcdefghijklmnopqrstuvwxyz234567";
    std::string out; uint32_t acc = 0; int bits = 0;
    for (uint8_t b : raw) {
        acc = (acc << 8) | b; bits += 8;
        while (bits >= 5) { out += A[(acc >> (bits - 5)) & 31]; bits -= 5; }
    }
    if (bits) out += A[(acc << (5 - bits)) & 31];
    return out;
}

void encName(Bytes& out, const std::string& name) {
    size_t i = 0;
    while (i < name.size()) {
        size_t d = name.find('.', i); if (d == std::string::npos) d = name.size();
        size_t n = d - i;
        if (n) { if (n > 63) throw IoError("DNS label too long"); out.push_back((uint8_t)n); out.insert(out.end(), name.begin() + (long)i, name.begin() + (long)d); }
        i = d + 1;
    }
    out.push_back(0);
}

Bytes makeQuery(uint16_t txid, const std::string& qname, int qtype) {
    Bytes q;
    uint8_t h[12] = {(uint8_t)(txid >> 8), (uint8_t)txid, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1};   // RD, 1 question, 1 additional (EDNS0 OPT)
    q.insert(q.end(), h, h + 12);
    encName(q, qname);
    q.push_back(0); q.push_back((uint8_t)qtype); q.push_back(0); q.push_back(1);
    uint8_t opt[11] = {0, 0, 41, (uint8_t)(EDNS_SIZE >> 8), (uint8_t)EDNS_SIZE, 0, 0, 0, 0, 0, 0};
    q.insert(q.end(), opt, opt + 11);
    return q;
}

// advance past a (possibly compressed) name
bool skipName(const uint8_t* d, size_t len, size_t& off) {
    int guard = 0;
    while (true) {
        if (off >= len || ++guard > 64) return false;
        uint8_t n = d[off];
        if ((n & 0xC0) == 0xC0) { off += 2; return off <= len; }
        off += 1;
        if (n == 0) return true;
        off += n;
    }
}

// first AJKDNS answer payload (the base64 text of one packet), empty if none
std::string parseAnswer(const uint8_t* d, size_t len, int want) {
    if (len < 12) return "";
    uint16_t flags = (uint16_t)(d[2] << 8 | d[3]), qd = (uint16_t)(d[4] << 8 | d[5]), an = (uint16_t)(d[6] << 8 | d[7]);
    if (!(flags & 0x8000) || an < 1) return "";
    size_t off = 12;
    for (int i = 0; i < qd; i++) { if (!skipName(d, len, off)) return ""; off += 4; }
    for (int i = 0; i < an; i++) {
        if (!skipName(d, len, off) || off + 10 > len) return "";
        int typ = d[off] << 8 | d[off + 1];
        size_t rdlen = (size_t)(d[off + 8] << 8 | d[off + 9]);
        off += 10;
        size_t end = std::min(off + rdlen, len);
        if (typ == QTYPE_TXT && want == QTYPE_TXT && off < end) {
            std::string joined; size_t o = off;
            while (o < end) { size_t n = d[o]; if (o + 1 + n > end) break; joined.append((const char*)d + o + 1, n); o += 1 + n; }
            if (!joined.empty()) return joined;
        }
        if (typ == QTYPE_DNSKEY && want == QTYPE_DNSKEY && off + 4 < end && d[off + 2] == DNSKEY_PROTOCOL && d[off + 3] == DNSKEY_ALGORITHM)
            return std::string((const char*)d + off + 4, end - off - 4);
        if (typ == QTYPE_NULL && want == QTYPE_NULL && off < end)       // raw packet bytes, no base64
            return std::string((const char*)d + off, end - off);
        off = end;
    }
    return "";
}

Bytes mkpkt(const uint8_t* sid, int64_t seq, int64_t ack, uint8_t flags, const uint8_t* data = nullptr, size_t n = 0) {
    Bytes p(13 + n);
    memcpy(p.data(), sid, 4);
    uint32_t s = (uint32_t)seq, a = (uint32_t)ack;
    for (int i = 0; i < 4; i++) { p[4 + i] = (uint8_t)(s >> (24 - 8 * i)); p[8 + i] = (uint8_t)(a >> (24 - 8 * i)); }
    p[12] = flags;
    if (n) memcpy(p.data() + 13, data, n);
    return p;
}

int maxChunkZone(const std::string& zone, int cap = 120) {
    int budget = 250 - (int)zone.size() - 3;
    for (int d = cap; d > 0; d--) { int b = ((13 + d) * 8 + 4) / 5; if (b + (b + 59) / 60 - 1 <= budget) return d; }
    return 16;
}
int maxChunkTag(const std::string& tag, int cap = 120) {
    size_t longest = 0; for (int i = 0; i < N_FAKE; i++) longest = std::max(longest, strlen(FAKE_HOSTS[i]));
    int budget = 250 - (int)tag.size() - ((int)longest + 2) - 2;
    for (int d = cap; d > 0; d--) { int b = ((13 + d) * 8 + 4) / 5; if (b + (b + 59) / 60 - 1 <= budget) return d; }
    return 16;
}

// ------------------------------------------------------------------------------------------------ session
struct Rec { Bytes data; double sent = 0; int tries = 0; int state = S_INFL; };

class DnsStream : public IStream {
public:
    DnsStream(const Profile& p, UdpPtr udp) : udp_(std::move(udp)), rng_((uint32_t)nowS() ^ 0x9e3779b9u) {
        dns2_ = p.isDns2();
        qtype_ = lowerStr(p.dnsType) == "dnskey" ? QTYPE_DNSKEY : lowerStr(p.dnsType) == "null" ? QTYPE_NULL : QTYPE_TXT;
        std::string z = lowerStr(p.host);
        if (dns2_) { name_ = z; chunk_ = maxChunkTag(z); }
        else {
            size_t a = z.find_first_not_of('.'), b = z.find_last_not_of('.');
            name_ = a == std::string::npos ? "" : z.substr(a, b - a + 1);
            chunk_ = maxChunkZone(name_);
        }
        randomBytes(sid_, SID_LEN);
        double now = nowS();
        minRttAt_ = lastAck_ = epStart_ = lastRx_ = now;
        txidNext_ = (uint16_t)rng_();
        pipe_ = std::min(PIPE0, PIPE_MAX); cwnd_ = std::min(CWND0, WINDOW); ssthresh_ = WINDOW;
        rx_.reserve(1 << 16);
        recvT_ = std::thread([this] { recvLoop(); });
        pumpT_ = std::thread([this] { pumpLoop(); });
    }
    ~DnsStream() override {
        close();
        stop_ = true;
        if (recvT_.joinable()) recvT_.join();
        if (pumpT_.joinable()) pumpT_.join();
    }

    bool readExact(uint8_t* b, size_t n) override {
        std::unique_lock<std::mutex> lk(mu_);
        while (rx_.size() - rxOff_ < n) {
            if (eof_ || dead_ || closed_) break;
            cv_.wait_for(lk, std::chrono::seconds(2));
        }
        if (rx_.size() - rxOff_ < n) return false;
        memcpy(b, rx_.data() + rxOff_, n); rxOff_ += n;
        if (rxOff_ == rx_.size()) { rx_.clear(); rxOff_ = 0; }
        else if (rxOff_ > (1u << 20)) { rx_.erase(rx_.begin(), rx_.begin() + (long)rxOff_); rxOff_ = 0; }
        cv_.notify_all();        // a writer may be waiting for window space
        return true;
    }

    void write(const uint8_t* d, size_t n) override {
        for (size_t i = 0; i < n; i += (size_t)chunk_) {
            size_t k = std::min((size_t)chunk_, n - i);
            std::unique_lock<std::mutex> lk(mu_);
            while (queued() >= (int64_t)cwnd_ + 16 && !dead_ && !eof_ && !closed_) cv_.wait_for(lk, std::chrono::seconds(2));
            if (dead_ || eof_ || closed_) throw IoError("connection closed");
            enqueue(d + i, k);
            for (auto& pkt : due(BURST)) sendPkt(pkt, -1);
        }
    }

    void close() override {
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (closed_) return;
            closed_ = true;
            if (!finSent_ && !dead_) { finSent_ = true; sendPkt(mkpkt(sid_, txNext_, rxNext_, F_ACK | F_FIN), -1); }
            cv_.notify_all();
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));   // let the FIN leave before the socket goes
        udp_->close();
    }

private:
    UdpPtr udp_;
    std::mt19937 rng_;
    bool dns2_ = false;
    int qtype_ = QTYPE_TXT, chunk_ = 16;
    std::string name_;                 // zone (dns) or tag (dns2)
    uint8_t sid_[SID_LEN];
    std::thread recvT_, pumpT_;
    std::atomic<bool> stop_{false};
    std::mutex mu_;
    std::condition_variable cv_;

    // sender
    std::unordered_map<int64_t, Rec> pending_;
    int64_t una_ = 0, sndNew_ = 0, txNext_ = 0, inflight_ = 0, nsack_ = 0, hiSack_ = -1;
    std::deque<int64_t> rtq_;
    double cwnd_ = 0, ssthresh_ = 0;
    double srtt_ = -1, rttvar_ = 0, minRtt_ = -1, minRttAt_ = 0, rttFast_ = -1;
    double lastAck_ = 0, lastScan_ = 0, lastProbe_ = 0, rackSent_ = 0, lastSpur_ = 0;
    int backoff_ = 0, reoN_ = 0, dups_ = 0; int64_t dupAck_ = -1;
    bool sackPeer_ = false;
    double epStart_ = 0; int64_t epAcked_ = 0, epLost_ = 0;
    std::deque<double> rates_;
    // receiver
    int64_t rxNext_ = 0;
    std::map<int64_t, Bytes> late_;
    Bytes rx_; size_t rxOff_ = 0;
    bool eof_ = false, dead_ = false, finSent_ = false, closed_ = false;
    double lastRx_ = 0, lastDataRx_ = 0, lastPoll_ = 0;
    // polls
    std::unordered_map<uint16_t, double> polls_;
    std::deque<uint16_t> pollOrder_;
    uint16_t txidNext_ = 0;
    double pollMin_ = -1, pollMinAt_ = 0, pollRtt_ = -1, pipe_ = 0, pipePeak_ = 0, peakT_ = 0, winT0_ = 0, ratePrev_ = 0;
    int64_t winCnt_ = 0;

    // ---------------------------------------------------------------- io
    void sendPkt(const Bytes& pkt, int txid) {
        std::string b32 = base32Lower(pkt), q;
        for (size_t i = 0; i < b32.size(); i += 60) { q += b32.substr(i, 60); q += '.'; }
        if (dns2_) { q += name_; q += '.'; q += FAKE_HOSTS[rng_() % N_FAKE]; }
        else { q += "t."; q += name_; }
        try {
            Bytes m = makeQuery(txid < 0 ? (uint16_t)rng_() : (uint16_t)txid, q, qtype_);
            udp_->send(m.data(), m.size());
        } catch (...) {}
    }

    void recvLoop() {
        std::vector<uint8_t> buf(8192);
        while (!stop_) {
            long n = udp_->recv(buf.data(), buf.size(), 50);
            if (n < 0) break;
            if (n < 12) continue;
            std::string txt = parseAnswer(buf.data(), (size_t)n, qtype_);
            if (txt.empty()) continue;
            Bytes raw;
            if (qtype_ == QTYPE_NULL) raw.assign(txt.begin(), txt.end());
            else if (!base64Decode(txt, raw)) continue;
            if (raw.size() < 13) continue;
            if (memcmp(raw.data(), sid_, SID_LEN) != 0) continue;
            uint32_t seq = (uint32_t)raw[4] << 24 | raw[5] << 16 | raw[6] << 8 | raw[7];
            uint32_t ack = (uint32_t)raw[8] << 24 | raw[9] << 16 | raw[10] << 8 | raw[11];
            uint8_t flags = raw[12];
            Bytes data(raw.begin() + 13, raw.end());
            int txid = buf[0] << 8 | buf[1];
            std::lock_guard<std::mutex> lk(mu_);
            onPacket(seq, ack, flags, data);
            afterAnswer(flags, txid);
        }
    }

    void pumpLoop() {
        while (!stop_) {
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
            std::lock_guard<std::mutex> lk(mu_);
            if (closed_ || dead_) { if (dead_) cv_.notify_all(); continue; }
            clientPump();
        }
    }

    // ---------------------------------------------------------------- receive
    void onPacket(int64_t seq, int64_t ack, uint8_t flags, const Bytes& data) {
        if (dead_) return;
        double now = nowS();
        Bytes sack;
        if ((flags & F_SACK) && !(flags & F_DATA)) { sack = data; sackPeer_ = true; }
        if (ack || !sack.empty()) onAck(ack, sack, now);
        if (flags & F_DATA) {
            lastDataRx_ = now;
            if (seq == rxNext_) {
                rx_.insert(rx_.end(), data.begin(), data.end());
                rxNext_ = (rxNext_ + 1) & 0xFFFFFFFFLL;
                while (true) { auto it = late_.find(rxNext_); if (it == late_.end()) break; rx_.insert(rx_.end(), it->second.begin(), it->second.end()); late_.erase(it); rxNext_ = (rxNext_ + 1) & 0xFFFFFFFFLL; }
            } else if (seq > rxNext_ && late_.size() < LATE_MAX) late_[seq] = data;
        }
        if (flags & F_FIN) eof_ = true;
        lastRx_ = now;
        cv_.notify_all();
    }

    // ---------------------------------------------------------------- sender engine
    int64_t queued() const { return (int64_t)pending_.size() - nsack_; }
    void enqueue(const uint8_t* d, size_t n) { Rec r; r.data.assign(d, d + n); pending_[txNext_++] = std::move(r); }

    void spurious(double now) { reoN_ = std::min(6, reoN_ + 1); lastSpur_ = now; }
    void got(const Rec& rec, double now, std::vector<double>& samples) {
        if (rec.tries == 1) { samples.push_back(rec.sent); if (rec.sent > rackSent_) rackSent_ = rec.sent; }
        else if (now - rec.sent < 0.5 * (minRtt_ < 0 ? 0.0 : minRtt_)) spurious(now);
    }
    void rttSample(double r) {
        if (r < 0) return;
        if (srtt_ < 0) { srtt_ = r; rttvar_ = r / 2; }
        else { rttvar_ = 0.75 * rttvar_ + 0.25 * std::fabs(srtt_ - r); srtt_ = 0.875 * srtt_ + 0.125 * r; }
        rttFast_ = rttFast_ < 0 ? r : 0.7 * rttFast_ + 0.3 * r;
        double now = nowS();
        if (minRtt_ < 0 || r < minRtt_ || now - minRttAt_ > 10.0) { minRtt_ = r; minRttAt_ = now; }
    }
    double qdelay() const { return (rttFast_ < 0 || minRtt_ < 0) ? 0.0 : std::max(0.0, rttFast_ - minRtt_); }
    double rto() const {
        double base = srtt_ < 0 ? RTO0 : std::max(RTO_MIN, std::min(RTO_MAX, srtt_ + std::max(4 * rttvar_, 0.02) + 0.03));
        return std::min(RTO_MAX * 2, base * (double)(1 << backoff_));
    }
    double pto() const { return srtt_ >= 0 ? std::max(0.02, 2 * srtt_ + 0.008) : 0.2; }
    double reo() const {
        double base = (minRtt_ < 0 ? 0.02 : minRtt_) / 4.0;
        return std::min(std::max(0.004, base * (1 + reoN_)), std::max(0.02, srtt_ < 0 ? 0.02 : srtt_));
    }

    bool onAck(int64_t ack, const Bytes& sack, double now) {
        int64_t newly = 0; std::vector<double> samples;
        int64_t top = std::min(ack, sndNew_);
        if (top > una_) {
            for (int64_t s = una_; s < top; s++) {
                auto it = pending_.find(s); if (it == pending_.end()) continue;
                Rec rec = std::move(it->second); pending_.erase(it);
                if (rec.state == S_INFL) { inflight_--; newly++; got(rec, now, samples); }
                else if (rec.state == S_LOST) { newly++; spurious(now); }
                else nsack_--;
            }
            una_ = top;
        }
        if (!sack.empty()) {
            int64_t pos = ack;
            for (size_t i = 0; i + 1 < sack.size(); i += 2) {
                int64_t start = pos + sack[i], end = start + sack[i + 1]; pos = end;
                for (int64_t s = std::max(start, una_); s < std::min(end, sndNew_); s++) {
                    auto it = pending_.find(s); if (it == pending_.end() || it->second.state == S_SACK) continue;
                    Rec& rec = it->second;
                    if (rec.state == S_INFL) { inflight_--; got(rec, now, samples); } else spurious(now);
                    rec.state = S_SACK; nsack_++; newly++;
                    if (s > hiSack_) hiSack_ = s;
                }
            }
        }
        if (!samples.empty()) {
            if (sackPeer_) for (double t : samples) rttSample(now - t);
            else rttSample(now - *std::max_element(samples.begin(), samples.end()));
        }
        if (newly) {
            lastAck_ = now; backoff_ = 0; epAcked_ += newly; dups_ = 0;
            if ((double)(inflight_ + newly) >= 0.5 * cwnd_) {
                double qd = qdelay(), base = minRtt_ < 0 ? 0.0 : minRtt_;
                if (cwnd_ < ssthresh_) { if (qd > std::max(0.008, base * 0.25)) ssthresh_ = cwnd_; else cwnd_ = std::min(WINDOW, cwnd_ + (double)newly); }
                else if (qd <= std::max(0.02, base * 0.5)) cwnd_ = std::min(WINDOW, cwnd_ + (double)newly * CA_GAIN);
            }
        } else if (sack.empty() && inflight_) dupAckFast(ack, now);
        if (!sack.empty()) detectLoss(now);
        epoch(now);
        if (newly > 0) cv_.notify_all();
        return newly > 0;
    }

    void dupAckFast(int64_t ack, double now) {
        auto it = pending_.find(una_);
        if (it == pending_.end() || it->second.state != S_INFL || ack != una_) return;
        if (ack == dupAck_) {
            dups_++;
            if (dups_ >= 3 && now - it->second.sent >= std::max(0.04, 1.1 * (srtt_ < 0 ? RTO0 : srtt_) + 0.02)) {
                it->second.state = S_LOST; inflight_--; rtq_.push_back(una_); epLost_++; dups_ = 0;
            }
        } else { dupAck_ = ack; dups_ = 1; }
    }

    void detectLoss(double now) {
        if (hiSack_ <= una_ || rackSent_ <= 0.0 || now - lastScan_ < 0.002) return;
        lastScan_ = now;
        double lim = rackSent_ - reo();
        for (int64_t s = una_; s < hiSack_; s++) {
            auto it = pending_.find(s);
            if (it == pending_.end() || it->second.state != S_INFL) continue;
            Rec& rec = it->second;
            if (rec.sent > lim) { if (rec.tries == 1) break; continue; }
            rec.state = S_LOST; inflight_--; rtq_.push_back(s); epLost_++;
        }
    }

    void epoch(double now) {
        double dt = now - epStart_;
        if (dt < std::max(0.03, srtt_ < 0 ? RTO0 : srtt_)) return;
        if (reoN_ && now - lastSpur_ > 20 * (srtt_ < 0 ? RTO0 : srtt_) + 1.0) { reoN_--; lastSpur_ = now; }
        int64_t tot = epAcked_ + epLost_;
        if (epAcked_ >= 8) { rates_.push_back((double)epAcked_ / dt); if (rates_.size() > 6) rates_.pop_front(); }
        double base = minRtt_ < 0 ? 0.0 : minRtt_;
        if (tot >= 20 && (double)epLost_ / (double)tot > LOSS_CUT) {
            double rate = (double)epLost_ / (double)tot;
            cwnd_ = std::max(CWND_MIN, cwnd_ * (1.0 - std::min(0.5, rate))); ssthresh_ = cwnd_;
        } else if (!rates_.empty() && qdelay() > std::max(0.012, base * 0.3)) {
            double bdp = *std::max_element(rates_.begin(), rates_.end()) * base;
            double target = std::max(CWND_MIN, bdp * 1.3 + 4);
            if (cwnd_ > target) cwnd_ = std::max(target, cwnd_ * 0.7);
            ssthresh_ = std::min(ssthresh_, cwnd_);
        }
        epStart_ = now; epAcked_ = 0; epLost_ = 0;
    }

    void probe(double now) {
        std::vector<std::pair<double, int64_t>> oldest;
        for (int64_t s = una_; s < sndNew_; s++) { auto it = pending_.find(s); if (it != pending_.end() && it->second.state == S_INFL) oldest.push_back({it->second.sent, s}); }
        std::sort(oldest.begin(), oldest.end());
        if (oldest.size() > 4) oldest.resize(4);
        for (auto& o : oldest) { pending_[o.second].state = S_LOST; inflight_--; rtq_.push_front(o.second); }
        lastProbe_ = now;
    }

    void onRto(double now) {
        for (int64_t s = una_; s < sndNew_; s++) { auto it = pending_.find(s); if (it != pending_.end() && it->second.state == S_INFL) { it->second.state = S_LOST; inflight_--; rtq_.push_back(s); } }
        backoff_ = std::min(backoff_ + 1, 4);
        lastAck_ = now;
        ssthresh_ = std::max(CWND_MIN, cwnd_ * 0.8);
        cwnd_ = std::max(CWND_MIN, cwnd_ * 0.4);
    }

    Bytes pktFor(int64_t seq, const Rec& rec) { return mkpkt(sid_, seq, rxNext_, F_DATA | F_ACK, rec.data.data(), rec.data.size()); }

    std::vector<Bytes> due(size_t limit) {
        std::vector<Bytes> out;
        if (dead_) return out;
        double now = nowS();
        if (inflight_ > 0) {
            double idle = now - lastAck_;
            if (idle >= rto()) onRto(now);
            else if (idle >= pto() && now - lastProbe_ >= pto() && rtq_.empty()) probe(now);
        }
        if (hiSack_ > una_) detectLoss(now);
        while (!rtq_.empty() && out.size() < limit) {
            int64_t s = rtq_.front();
            auto it = pending_.find(s);
            if (it == pending_.end() || it->second.state != S_LOST) { rtq_.pop_front(); continue; }
            if ((double)inflight_ >= cwnd_ && inflight_ > 0) break;
            rtq_.pop_front();
            Rec& rec = it->second;
            if (rec.tries >= MAX_RETRIES) { dead_ = true; eof_ = true; cv_.notify_all(); return out; }
            if (inflight_ == 0) lastAck_ = now;
            rec.state = S_INFL; rec.sent = now; rec.tries++; inflight_++;
            out.push_back(pktFor(s, rec));
        }
        while (sndNew_ < txNext_ && (double)inflight_ < cwnd_ && out.size() < limit) {
            int64_t s = sndNew_;
            Rec& rec = pending_[s];
            if (inflight_ == 0) lastAck_ = now;
            rec.state = S_INFL; rec.sent = now; rec.tries = 1; inflight_++; sndNew_++;
            out.push_back(pktFor(s, rec));
        }
        return out;
    }

    // ---------------------------------------------------------------- polls (client keeps the downlink moving)
    Bytes sackPayload() const {
        Bytes out;
        if (late_.empty()) return out;
        int64_t pos = rxNext_, start = -1, prev = -1; size_t blocks = 0;
        for (auto& kv : late_) {
            int64_t s = kv.first;
            if (start >= 0 && s == prev + 1 && prev - start < 254) { prev = s; continue; }
            if (start >= 0) {
                out.push_back((uint8_t)(start - pos)); out.push_back((uint8_t)(prev - start + 1));
                pos = prev + 1; blocks++;
                if (blocks >= SACK_BLOCKS) return out;
            }
            if (s - pos > 255) return out;
            start = prev = s;
        }
        if (start >= 0) { out.push_back((uint8_t)(start - pos)); out.push_back((uint8_t)(prev - start + 1)); }
        return out;
    }
    Bytes ackOnly() {
        Bytes sack = sackPayload();
        if (!sack.empty()) return mkpkt(sid_, txNext_, rxNext_, F_ACK | F_SACK, sack.data(), sack.size());
        return mkpkt(sid_, txNext_, rxNext_, F_ACK);
    }
    size_t pollsOut() {
        double now = nowS(), rtt = pollRtt_ < 0 ? 0.15 : pollRtt_;
        bool busy = now - lastDataRx_ < 0.5;
        double lim = now - (busy ? (2 * rtt + 0.06) : (HOLD + 2 * rtt + 0.1));
        while (!pollOrder_.empty()) {
            uint16_t k = pollOrder_.front();
            auto it = polls_.find(k);
            if (it == polls_.end()) { pollOrder_.pop_front(); continue; }
            if (it->second >= lim) break;
            polls_.erase(it); pollOrder_.pop_front();
        }
        return polls_.size();
    }
    void poll() {
        txidNext_ = (uint16_t)((txidNext_ + 1) & 0xFFFF);
        polls_[txidNext_] = nowS(); pollOrder_.push_back(txidNext_);
        sendPkt(ackOnly(), txidNext_);
    }

    void clientPump() {
        double now = nowS();
        for (auto& pkt : due(BURST)) sendPkt(pkt, -1);
        if (now - lastDataRx_ > 2.0) pipe_ = std::min(PIPE0, PIPE_MAX);
        if (now - lastPoll_ >= POLL_EVERY && pollsOut() < 2) { lastPoll_ = now; poll(); }
        else if (!late_.empty() && now - lastPoll_ >= 0.02 && pollsOut() < 2) { lastPoll_ = now; poll(); }
        if (now - lastRx_ > STALE) { dead_ = true; eof_ = true; cv_.notify_all(); }
    }

    void afterAnswer(uint8_t flags, int txid) {
        double now = nowS(), t0 = -1;
        auto it = polls_.find((uint16_t)txid);
        if (it != polls_.end()) { t0 = it->second; polls_.erase(it); }
        if (t0 >= 0 && (flags & F_DATA)) {     // held polls would measure the hold, not the path
            double r = now - t0;
            pollRtt_ = pollRtt_ < 0 ? r : 0.9 * pollRtt_ + 0.1 * std::min(r, 2 * pollRtt_ + 0.05);
            if (pollMin_ < 0 || r < pollMin_ || now - pollMinAt_ > 10.0) { pollMin_ = r; pollMinAt_ = now; }
        }
        if (dead_) return;
        for (auto& pkt : due(BURST)) sendPkt(pkt, -1);
        if (flags & F_DATA) {
            lastPoll_ = now;
            winCnt_++;
            double span = now - winT0_;
            if (span >= std::max(0.02, pollMin_ < 0 ? 0.05 : pollMin_)) {
                double rate = (double)winCnt_ / span, best = std::max(rate, 0.8 * ratePrev_);
                ratePrev_ = rate; winT0_ = now; winCnt_ = 0;
                double pm = pollMin_ < 0 ? 0.05 : pollMin_, tgt = 1.6 * best * pm + 16.0;
                pipePeak_ = std::max(tgt, pipePeak_ * std::pow(0.5, (now - peakT_) / 4.0));
                peakT_ = now;
                pipe_ = std::min(PIPE_MAX, std::max(std::min(PIPE0, PIPE_MAX), std::max(tgt, 0.6 * pipePeak_)));
            }
            int want = std::max(0, (int)pipe_ - (int)pollsOut());
            for (int i = 0; i < want; i++) poll();
        }
        if (!late_.empty() && pollsOut() < 1) poll();    // a hole: tell the sender what we do have
    }
};

}  // namespace

StreamPtr openDns(const Profile& p) {
    std::string host; int port = p.port;
    if (!p.dnsTarget(host, port)) throw IoError("bad DNS resolver address");
    std::string err;
    UdpPtr u = UdpSock::connect(host, port, err);
    if (!u) throw IoError(err);
    return std::make_shared<DnsStream>(p, u);
}

}  // namespace ajk
