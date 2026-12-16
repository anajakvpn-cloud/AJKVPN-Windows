// Connection state machine: probe the server, start the local proxy, switch the Windows system proxy.
#pragma once
#include "../core/localproxy.h"
#include "store.h"
#include "tunmode.h"
#include <QElapsedTimer>
#include <QHash>
#include <QList>
#include <QSet>
#include <QStringList>
#include <QObject>
#include <QQueue>
#include <QTimer>
#include <atomic>
#include <future>
#include <memory>

class VpnController : public QObject {
    Q_OBJECT
public:
    enum State { Idle, Connecting, Connected, Error };
    static VpnController& instance() { static VpnController v; return v; }
    State state() const { return state_; }
    QString error() const { return error_; }
    QString activeId() const { return activeId_; }
    qint64 connectedSecs() const { return state_ == Connected ? clock_.elapsed() / 1000 : 0; }
    quint64 bytesUp() const { return proxy_ ? proxy_->bytesUp() : 0; }
    quint64 bytesDown() const { return proxy_ ? proxy_->bytesDown() : 0; }
    double speedUp() const { return upSpeed_; }
    double speedDown() const { return downSpeed_; }
    int localPort() const { return proxy_ ? proxy_->port() : 0; }

    void connectTo(const QString& id);
    void disconnectNow();
    void toggle();
    void testLatency(const QString& id);
    void testAll(const QStringList& screenOrder = QStringList());   // results of the listed servers are shown one by one
    bool batchRunning() const { return !batch_.isEmpty(); }
signals:
    void stateChanged();
    void statsUpdated();
    void pingChanged(const QString& id);
    void batchChanged(bool running);             // "test all" started / every result is shown
    void message(const QString& text);
private:
    VpnController();
    State state_ = Idle;
    QString error_, activeId_;
    std::shared_ptr<ajk::LocalProxy> proxy_;
    std::shared_ptr<TunSession> tun_;
    std::shared_ptr<ajk::Client> client_;
    // network change watch: another adapter / another IPv4 address (Wi-Fi <-> LAN <-> hotspot, DHCP renew, sleep / wake)
    QTimer netTimer_;
    qint64 wdUp_ = -1, wdDown_ = -1, wdUpAt_ = 0, wdSince_ = 0;   // stall watchdog (see the constructor)
    QString netSig_, pendSig_;                   // current network / a new one seen but not yet confirmed
    int pendN_ = 0;
    qint64 lastNetReset_ = 0;
    QList<qint64> engineRestarts_;               // when the packet engine had to be started again
    bool checkTun(bool online);                  // false: the session is being rebuilt
    static QString networkSignature();
    static void logNet(const QString& line);
    void networkChanged();
    QElapsedTimer clock_;
    QTimer statsTimer_;
    quint64 lastUp_ = 0, lastDown_ = 0;
    double upSpeed_ = 0, downSpeed_ = 0;
    std::atomic<int> attempt_{0};
    // Teardown of the previous session runs on a worker thread (closing many connections + removing TUN routes froze the
    // window on a server switch). Each teardown waits for the one before; a new connect waits for the last one, so the
    // local port and the TUN adapter are free before the next server takes them.
    std::shared_future<void> lastTeardown_;
public:
    void applyUdp(bool on);                                // UDP switch changed while connected
private:
    void teardownAsync(std::shared_ptr<TunSession> t, std::shared_ptr<ajk::LocalProxy> p, std::shared_ptr<ajk::Client> c, bool vdns);
    QQueue<QString> pingQueue_;
    int pingRunning_ = 0;
    void pumpPings();
    // "test all": finished results wait in held_ until their turn in reveal_ (the screen order)
    QSet<QString> batch_;                        // not shown yet
    QStringList reveal_;
    QHash<QString, int> held_;
    QTimer revealTimer_;
    void pingDone(const QString& id, int ms);
    void showPing(const QString& id, int ms);
    void revealNext();
    void setState(State s, const QString& err = QString());
    void finishConnect(int attempt, const QString& id, std::shared_ptr<ajk::Client> c, std::shared_ptr<ajk::LocalProxy> p, std::shared_ptr<TunSession> tun, const QString& err);
};
