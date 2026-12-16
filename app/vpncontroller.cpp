#include "vpncontroller.h"
#include "sysproxy.h"
#include "vaydns.h"
#include "redact.h"
#include <QCoreApplication>
#include <QDateTime>
#include <QNetworkInterface>
#include <QDir>
#include <QFile>
#include <QTextStream>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <netioapi.h>
#endif
#include <QMetaObject>
#include <QPointer>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <mutex>
#include <thread>

VpnController::VpnController() {
    revealTimer_.setSingleShot(true);
    connect(&revealTimer_, &QTimer::timeout, this, &VpnController::revealNext);
    statsTimer_.setInterval(1000);
    connect(&statsTimer_, &QTimer::timeout, this, [this] {
        quint64 u = bytesUp(), d = bytesDown();
        upSpeed_ = double(u - lastUp_); downSpeed_ = double(d - lastDown_);
        lastUp_ = u; lastDown_ = d;
        emit statsUpdated();
    });
    // Every 3 s while connected: did the PC move to another network or get another address? Before, nothing noticed it, so the
    // tunnel sockets (and in TUN mode the server's bypass route) stayed on the dead old path until the user reconnected.
    netTimer_.setInterval(3000);
    // Also a stall check (like the Android app): nothing came back for 15 s while apps only trickled out retries (4-64 KB:
    // lookups, connection attempts) = the path is dead although Windows reported no change -> same rebuild. A real upload
    // sends far more and is never cut.
    connect(&netTimer_, &QTimer::timeout, this, [this] {
        if (state_ != Connected) { wdUp_ = wdDown_ = -1; wdSince_ = 0; return; }
        // Only the adapter that carries the internet traffic counts (its default route outside the VPN adapter). Before,
        // every adapter did: a virtual one (Wi-Fi Direct, Hyper-V / WSL, VirtualBox, Bluetooth, another VPN) coming or going
        // reset every connection - a game's UDP flow too ("no internet" / Roblox error 277 after a few minutes).
        // A new signature must last 2 checks (6 s), and offline -> back on the SAME network resets nothing.
        QString sig = networkSignature();
        if (sig.isEmpty()) { pendSig_.clear(); pendN_ = 0; }                 // offline: keep the last network, wait
        else if (netSig_.isEmpty()) { netSig_ = sig; pendN_ = 0; }          // first look after connecting
        else if (sig == netSig_) { pendSig_.clear(); pendN_ = 0; }
        else {
            if (sig != pendSig_) { pendSig_ = sig; pendN_ = 0; }
            if (++pendN_ >= 2) {
                logNet("network changed: [" + netSig_ + "] -> [" + sig + "]");
                netSig_ = sig; pendSig_.clear(); pendN_ = 0;
                wdSince_ = 0; networkChanged(); return;
            }
        }
        if (!checkTun(!sig.isEmpty())) return;
        qint64 up = (qint64)bytesUp(), down = (qint64)bytesDown(), now = QDateTime::currentMSecsSinceEpoch();
        if (wdDown_ >= 0 && down == wdDown_ && up > wdUp_) {
            if (!wdSince_) { wdSince_ = now; wdUpAt_ = wdUp_; }
            else if (now - wdSince_ >= 15000 && up - wdUpAt_ >= 4 * 1024 && up - wdUpAt_ <= 64 * 1024) {
                logNet("stall: nothing received for 15 s while " + QString::number(up - wdUpAt_) + " bytes went out");
                wdSince_ = 0; networkChanged();
            }
        } else if (down != wdDown_) {
            wdSince_ = 0;
        }
        wdUp_ = up; wdDown_ = down;
    });
}

// The adapter that carries the internet traffic: the best default route that is not on our TUN adapter, with its
// gateway and IPv4 addresses. Empty while offline. Other adapters (virtual, Bluetooth, other VPNs) do not count.
QString VpnController::networkSignature() {
#ifdef _WIN32
    PMIB_IPFORWARD_TABLE2 t = nullptr;
    if (GetIpForwardTable2(AF_INET, &t) != NO_ERROR || !t) return QString();
    NET_LUID tun{};
    bool haveTun = ConvertInterfaceAliasToLuid(L"AJKVPN", &tun) == NO_ERROR;
    ULONG best = ~0UL; NET_LUID luid{}; IN_ADDR gw{}; bool found = false;
    for (ULONG i = 0; i < t->NumEntries; i++) {
        const MIB_IPFORWARD_ROW2& r = t->Table[i];
        if (r.DestinationPrefix.PrefixLength != 0) continue;                   // default routes only
        if (haveTun && r.InterfaceLuid.Value == tun.Value) continue;
        MIB_IPINTERFACE_ROW ir; InitializeIpInterfaceEntry(&ir); ir.Family = AF_INET; ir.InterfaceLuid = r.InterfaceLuid;
        if (GetIpInterfaceEntry(&ir) != NO_ERROR || !ir.Connected) continue;
        ULONG m = r.Metric + ir.Metric;
        if (!found || m < best) { best = m; luid = r.InterfaceLuid; gw = r.NextHop.Ipv4.sin_addr; found = true; }
    }
    FreeMibTable(t);
    if (!found) return QString();
    char g[INET_ADDRSTRLEN] = {0};
    inet_ntop(AF_INET, &gw, g, sizeof g);
    QStringList a;
    PMIB_UNICASTIPADDRESS_TABLE at = nullptr;
    if (GetUnicastIpAddressTable(AF_INET, &at) == NO_ERROR && at) {
        for (ULONG j = 0; j < at->NumEntries; j++) {
            if (at->Table[j].InterfaceLuid.Value != luid.Value) continue;
            char s[INET_ADDRSTRLEN] = {0};
            inet_ntop(AF_INET, &at->Table[j].Address.Ipv4.sin_addr, s, sizeof s);
            if (QString(s).startsWith("169.254.")) continue;
            a << QString(s);
        }
        FreeMibTable(at);
    }
    if (a.isEmpty()) return QString();
    a.sort();
    return QString::number((qulonglong)luid.Value) + " gw " + QString(g) + " " + a.join(",");
#else
    QStringList parts;
    for (const QNetworkInterface& i : QNetworkInterface::allInterfaces()) {
        auto f = i.flags();
        if (!(f & QNetworkInterface::IsUp) || !(f & QNetworkInterface::IsRunning) || (f & QNetworkInterface::IsLoopBack)) continue;
        if (i.humanReadableName() == "AJKVPN" || i.name() == "AJKVPN") continue;
        QStringList a;
        for (const QNetworkAddressEntry& e : i.addressEntries()) {
            QHostAddress h = e.ip();
            if (h.protocol() != QAbstractSocket::IPv4Protocol || h.isLoopback()) continue;
            QString s = h.toString();
            if (s.startsWith("10.77.0.") || s.startsWith("169.254.")) continue;
            a << s;
        }
        if (a.isEmpty()) continue;
        a.sort();
        parts << i.name() + "=" + a.join(",");
    }
    parts.sort();
    return parts.join(";");
#endif
}

// Every reset of the tunnel connections, with its reason: %TEMP%\ajkvpn-net.log (kept small).
void VpnController::logNet(const QString& line) {
    QFile f(QDir::tempPath() + "/ajkvpn-net.log");
    if (f.size() > 256 * 1024) f.remove();
    if (!f.open(QIODevice::Append | QIODevice::Text)) return;
    QTextStream(&f) << QDateTime::currentDateTime().toString("yyyy-MM-dd HH:mm:ss") << "  " << line << "\n";
}

// TUN mode: the packet engine must run and the server's bypass route must exist. Before, nobody looked: the app went on
// showing "Connected" while the PC had no internet until the user reconnected.
bool VpnController::checkTun(bool online) {
    if (!tun_) return true;
    std::string log;
    if (!tun_->engineRunning(log)) {
        const QString id = activeId_;
        const qint64 now = QDateTime::currentMSecsSinceEpoch();
        logNet("packet engine stopped, " + QString::fromStdString(log).simplified());
        while (!engineRestarts_.isEmpty() && now - engineRestarts_.first() > 10 * 60 * 1000) engineRestarts_.removeFirst();
        if (engineRestarts_.size() >= 5) {                                   // it keeps dying: say so instead of a loop
            engineRestarts_.clear();
            disconnectNow();
            setState(Error, "The TUN packet engine keeps stopping. See %TEMP%\\ajkvpn-net.log");
            return false;
        }
        engineRestarts_ << now;
        emit message("The packet engine stopped - reconnecting");
        connectTo(id);
        return false;
    }
    if (online && !tun_->routesPresent()) {
        logNet("the server's bypass route was missing: made again");
        auto t = tun_;
        std::thread([t] { t->refreshRoutes(); }).detach();                   // open connections go on over the restored route
    }
    return true;
}

void VpnController::networkChanged() {
    qint64 now = QDateTime::currentMSecsSinceEpoch();
    if (now - lastNetReset_ < 3000) return;
    lastNetReset_ = now;
    auto c = client_; auto p = proxy_; auto t = tun_;
    std::thread([c, p, t] {
        if (t) t->refreshRoutes();          // TUN: the server's bypass route follows the NEW gateway / adapter
        if (c) c->resetConnections();       // mux tunnels + VDNS tunnel of the old path dropped now
        if (p) p->resetFlows();             // running connections reset so the apps reconnect at once
    }).detach();
    emit message("Network changed - reconnecting the tunnel");
}

void VpnController::setState(State s, const QString& err) {
    state_ = s; error_ = redactEndpoints(err);
    if (s == Connected) { statsTimer_.start(); clock_.start(); lastUp_ = lastDown_ = 0; upSpeed_ = downSpeed_ = 0; }
    else { statsTimer_.stop(); upSpeed_ = downSpeed_ = 0; }
    emit stateChanged();
}

void VpnController::toggle() {
    if (state_ == Connected || state_ == Connecting) { disconnectNow(); return; }
    auto* e = Store::instance().selected();
    if (!e) { emit message(Store::instance().servers.isEmpty() ? "Add a server first" : "Select a server first"); return; }
    connectTo(e->id);
}

void VpnController::connectTo(const QString& id) {
    auto* e = Store::instance().find(id);
    if (!e) return;
    if (e->profile.notice) { emit message("This entry is only a notice"); return; }
    if (e->profile.isExpired()) { emit message("This server has expired"); return; }
    std::string why = e->profile.unsupportedReason();
    if (!why.empty()) { setState(Error, QString::fromStdString(why)); return; }
    bool wantTun = Store::instance().settings.tunMode;
    if (wantTun && !TunSession::isAdmin()) {
        if (TunSession::relaunchAsAdmin()) { emit message("Restarting as administrator for TUN mode…"); QCoreApplication::quit(); return; }
        setState(Error, "TUN mode needs administrator rights (UAC was cancelled)"); return;
    }
    if (state_ == Connected || state_ == Connecting) {
        // switch while connected: the old session is closed in the background (the window stays responsive)
        netTimer_.stop(); netSig_.clear();
        teardownAsync(std::move(tun_), std::move(proxy_), std::move(client_), true);
        tun_.reset(); proxy_.reset(); client_.reset();
        SysProxy::restore();
    }
    activeId_ = id;
    int attempt = ++attempt_;
    std::shared_future<void> before = lastTeardown_;
    setState(Connecting);
    ajk::Profile prof = e->profile;
    int cc = Store::instance().settings.congestion, port = Store::instance().settings.localPort;
    // no mux (one tunnel per connection). UDP switch on (default): games, calls and QUIC go through; off: DNS only
    const bool udp = Store::instance().settings.udp;
    bool mux = false, quic = udp;
    int muxN = Store::instance().settings.muxSessions;
    QPointer<VpnController> self(this);
    QString exeDir = QCoreApplication::applicationDirPath().replace('/', '\\');
    std::atomic<int>* current = &attempt_;              // the controller is a process-wide singleton
    std::thread([self, attempt, id, prof, cc, port, wantTun, exeDir, mux, muxN, quic, udp, before, current]() {
        QString err; std::shared_ptr<ajk::LocalProxy> lp; std::shared_ptr<TunSession> tun; std::shared_ptr<ajk::Client> client;
        if (before.valid()) before.wait();             // the old server's port / TUN adapter / VDNS tunnel are released
        if (current->load() != attempt) return;        // clicked another server meanwhile
        // the local port / TUN adapter are taken by one session at a time (the server check before runs in parallel)
        static std::mutex startMu;
        std::unique_lock<std::mutex> g(startMu, std::defer_lock);
        try {
            client = std::make_shared<ajk::Client>(prof);
            client->setCongestion(cc);
            client->setMux(mux, muxN);                         // XTCP / XUDP: app connections share a few warm tunnels
            client->probe("1.1.1.1", 443, 12000);              // real handshake first: bad secret / path / clock -> clear error
            g.lock();
            if (current->load() != attempt) return;
            lp = std::make_shared<ajk::LocalProxy>();
            lp->setUdp(udp);
            lp->setAllowQuic(quic);                            // QUIC / HTTP3 through the tunnel instead of dropping it
            std::string e2;
            bool ok = lp->start(client, port, e2);
            // a superseded attempt may still hold the port for a moment (it is closed right after): retry up to 3 s
            for (int i = 0; !ok && port != 0 && i < 30 && current->load() == attempt; i++) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
                e2.clear(); ok = lp->start(client, port, e2);
            }
            if (!ok) { err = QString::fromStdString(e2); lp.reset(); }
            else if (wantTun) {
                tun = std::make_shared<TunSession>();
                tun->setUdpGaming(udp);
                if (!tun->start(client, lp->port(), exeDir.toStdString(), e2)) { err = QString::fromStdString(e2); tun.reset(); lp->stop(); lp.reset(); }
            }
        } catch (const std::exception& ex) { err = ex.what(); if (lp) lp->stop(); lp.reset(); }
        if (current->load() != attempt) {               // superseded while starting: close it here, before the next one starts
            if (tun) tun->stop();
            if (lp) lp->stop();
            return;
        }
        if (!self) return;
        QMetaObject::invokeMethod(self.data(), [self, attempt, id, client, lp, tun, err]() { if (self) self->finishConnect(attempt, id, client, lp, tun, err); }, Qt::QueuedConnection);
    }).detach();
}

void VpnController::finishConnect(int attempt, const QString& id, std::shared_ptr<ajk::Client> c, std::shared_ptr<ajk::LocalProxy> p, std::shared_ptr<TunSession> tun, const QString& err) {
    if (attempt != attempt_) { teardownAsync(tun, p, c, false); return; }   // user cancelled or switched meanwhile
    if (!p) { activeId_.clear(); setState(Error, err); emit message(err); return; }
    proxy_ = p; tun_ = tun; client_ = c;
    netSig_ = networkSignature(); pendSig_.clear(); pendN_ = 0;
    netTimer_.start();
    auto& st = Store::instance().settings;
    if (st.setSystemProxy && !tun) SysProxy::enable(QString("127.0.0.1:%1").arg(p->port()), st.bypass);
    activeId_ = id;
    setState(Connected);
    emit message("Connected");
}

void VpnController::disconnectNow() {
    bool was = state_ == Connected || state_ == Connecting;
    attempt_++;
    netTimer_.stop(); netSig_.clear();
    teardownAsync(std::move(tun_), std::move(proxy_), std::move(client_), true);   // routes + adapter, proxy, VDNS: in the background
    tun_.reset(); proxy_.reset(); client_.reset();
    SysProxy::restore();
    activeId_.clear();
    setState(Idle);
    if (was) emit message("Disconnected");
}

void VpnController::applyUdp(bool on) {
    if (proxy_) { proxy_->setUdp(on); proxy_->setAllowQuic(on); }
}

void VpnController::teardownAsync(std::shared_ptr<TunSession> t, std::shared_ptr<ajk::LocalProxy> p, std::shared_ptr<ajk::Client> c, bool vdns) {
    if (!t && !p && !c && !vdns) return;
    auto done = std::make_shared<std::promise<void>>();
    std::shared_future<void> before = lastTeardown_;
    lastTeardown_ = done->get_future().share();
    std::thread([t, p, c, vdns, done, before]() mutable {
        if (before.valid()) before.wait();
        try {
            if (t) t->stop();                              // routes + adapter first, then the local proxy
            if (p) p->stop();                              // open connections closed; their threads end and free it
            if (vdns) ajk::resetVayDns();                  // drop the shared VDNS tunnel (sockets + threads)
        } catch (...) {}
        t.reset(); p.reset(); c.reset();
        done->set_value();
    }).detach();
}

// Shown latency = the real round trip on an open connection (like a speed test), after an end-to-end check of the server.
// Before: the whole setup (4-6 round trips) was timed and cut by 60 %, so a 50 ms link showed 200-300 ms or a made-up value.

void VpnController::testLatency(const QString& id) {
    auto* e = Store::instance().find(id);
    if (!e || e->profile.notice) return;                       // text entry ("Subscription expired"): nothing to test
    if (e->pingMs == ServerEntry::PING_TESTING) return;        // already queued / running
    e->pingMs = ServerEntry::PING_TESTING;
    emit pingChanged(id);
    pingQueue_.enqueue(id);
    pumpPings();
}

// Latency tests run 8 at a time (a long list used to open hundreds of sockets and threads at once).
void VpnController::pumpPings() {
    while (pingRunning_ < 8 && !pingQueue_.isEmpty()) {
        QString id = pingQueue_.dequeue();
        auto* e = Store::instance().find(id);
        if (!e) { if (!revealTimer_.isActive()) revealTimer_.start(0); continue; }   // removed while queued
        pingRunning_++;
        ajk::Profile prof = e->profile;
        QPointer<VpnController> self(this);
        // the connected server shares its tunnel with every app (right after connecting all of them reconnect at once):
        // one busy moment is not a dead server, so it gets one more try before "Timeout"
        const bool mine = state_ == Connected && id == activeId_;
        std::thread([self, id, prof, mine]() {
            int ms = ServerEntry::PING_FAILED;
            if (prof.unsupportedReason().empty() && !prof.isExpired()) {
                for (int attempt = 0; attempt < (mine ? 2 : 1) && ms == ServerEntry::PING_FAILED; attempt++) {
                    if (attempt) std::this_thread::sleep_for(std::chrono::milliseconds(1500));
                    try { ajk::Client c(prof); ms = (int)std::max(1L, c.latency(mine ? 10000 : 6000)); }
                    catch (...) { ms = ServerEntry::PING_FAILED; }
                }
            }
            if (!self) return;
            QMetaObject::invokeMethod(self.data(), [self, id, ms]() {
                if (!self) return;
                self->pingRunning_--;
                self->pingDone(id, ms);
                self->pumpPings();
            }, Qt::QueuedConnection);
        }).detach();
    }
}

void VpnController::testAll(const QStringList& screenOrder) {
    auto& s = Store::instance();
    if (s.servers.isEmpty()) { emit message("Add a server first"); return; }
    if (batchRunning()) return;
    // listed servers first (screen order), then the ones that are not on the list (closed subscription folders)
    QStringList ids = screenOrder;
    for (auto* e : s.visible()) if (!screenOrder.contains(e->id)) ids << e->id;
    reveal_.clear(); held_.clear();
    for (const QString& id : ids) {
        auto* e = s.find(id);
        if (!e || e->profile.notice) continue;
        batch_.insert(id);
        if (screenOrder.contains(id)) reveal_ << id;
        if (e->pingMs == ServerEntry::PING_TESTING) continue;       // already on its way
        e->pingMs = ServerEntry::PING_TESTING;
        pingQueue_.enqueue(id);
        emit pingChanged(id);
    }
    if (batch_.isEmpty()) return;
    const int mine = state_ == Connected ? pingQueue_.indexOf(activeId_) : -1;
    if (mine > 0) pingQueue_.move(mine, 0);                          // the connected server is tested first
    emit message("Testing latency…");
    emit batchChanged(true);
    revealTimer_.start(380);                                         // every spinner is seen before the first result
    pumpPings();
}

void VpnController::pingDone(const QString& id, int ms) {
    if (reveal_.contains(id)) {                                      // shown when its turn comes
        held_.insert(id, ms);
        if (!revealTimer_.isActive()) revealTimer_.start(0);
        return;
    }
    showPing(id, ms);
    if (batch_.remove(id) && batch_.isEmpty()) emit batchChanged(false);
}

void VpnController::showPing(const QString& id, int ms) {
    if (auto* e = Store::instance().find(id)) { e->pingMs = ms; Store::instance().saveSoon(); }
    emit pingChanged(id);
}

// One result per step, strictly from the top; a server further down that answered first waits.
void VpnController::revealNext() {
    bool shown = false;
    while (!reveal_.isEmpty() && !shown) {
        const QString id = reveal_.first();
        auto* e = Store::instance().find(id);
        const bool gone = !e || e->pingMs != ServerEntry::PING_TESTING;    // deleted or edited meanwhile
        if (!gone && !held_.contains(id)) break;
        reveal_.removeFirst(); batch_.remove(id);
        if (!gone) { showPing(id, held_.value(id)); shown = true; }
        held_.remove(id);
    }
    if (shown && !reveal_.isEmpty()) revealTimer_.start(130);
    if (reveal_.isEmpty()) {                                          // hidden ones that were deleted never report back
        for (const QString& id : QStringList(batch_.values())) if (!Store::instance().find(id)) batch_.remove(id);
        if (batch_.isEmpty()) emit batchChanged(false);
    }
}
