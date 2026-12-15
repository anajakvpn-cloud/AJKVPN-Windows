// Servers, groups and subscriptions, saved as JSON in %APPDATA%/AJKVPN/store.json.
#pragma once
#include "../core/lock.h"
#include "../core/profile.h"
#include <QJsonArray>
#include <QJsonObject>
#include <QList>
#include <QObject>
#include <QString>
#include <QTimer>

struct ServerEntry {
    QString id;
    ajk::Profile profile;
    static constexpr int PING_NONE = -1, PING_FAILED = -2, PING_TESTING = -3;
    int pingMs = PING_NONE;          // shown latency in ms (already -60 %), or one of the PING_* states
    QString groupId, subId;
};
struct ServerGroup { QString id, name; };
struct SubscriptionInfo {
    QString id, url, name, groupId;
    QString pin;                                  // SHA-256 of the self-signed certificate seen on first use ("allow self-signed")
    qint64 lastOk = 0, expire = 0;                // lastOk = unix seconds of the last good download
    bool encrypted = false, allowSelfSigned = false, expired = false, collapsed = false;
};
struct ImportResult { int added = 0, duplicates = 0, invalid = 0, wrongDevice = 0; QString firstError; };

struct AppSettings {
    int localPort = 10808;
    // first install: TUN mode on (the app runs as administrator) and the Windows system proxy off; an existing install keeps its choice
    bool setSystemProxy = false, startMinimized = false, closeToTray = true, autoConnect = false, startWithWindows = false, tunMode = true;
    int congestion = 1;              // 0 server default, 1 BBR, 2 CUBIC, 3 BBR v2, 4 BBR v3
    bool mux = false;                // AJK-MUX (XTCP / XUDP): off, every app connection gets its own tunnel
    int muxSessions = 4;             // parallel mux tunnels: 2, 4 or 8
    bool quic = false;               // QUIC (UDP 443) through the tunnel instead of dropping it (follows udp)
    bool udp = true;                 // UDP through the VPN: games, voice calls, QUIC. Off = DNS only
    QString bypass = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.2*;172.30.*;172.31.*;192.168.*;<local>";
};

class Store : public QObject {
    Q_OBJECT
public:
    static Store& instance() { static Store s; return s; }
    QList<ServerEntry> servers;
    QList<ServerGroup> groups;
    QList<SubscriptionInfo> subs;
    QString selectedId, currentGroup;     // currentGroup empty = All
    AppSettings settings;
    QString deviceUuid;                   // AJK-XXXX-XXXX-XXXX-XXXX, shown in About; links can be bound to it (&uuid=)

    void load();
    void save();
    void saveSoon();                       // debounced save (800 ms): many latency results / clicks write the file once
    ServerEntry* find(const QString& id);
    ServerEntry* selected() { return find(selectedId); }
    ServerEntry& add(const ajk::Profile& p, bool select = false, const QString& groupId = QString(), bool top = true);   // top: new server goes first in the list
    void remove(const QString& id);
    ServerGroup* group(const QString& id);
    ServerGroup& addGroup(const QString& name);
    void renameGroup(const QString& id, const QString& name);
    void removeGroup(const QString& id);
    bool isSubGroup(const QString& id) const;
    void moveToGroup(const QStringList& ids, const QString& groupId);
    int count(const QString& groupId) const;
    QList<ServerEntry*> visible();
    QString uniqueName(const QString& name) const;
    bool allowedHere(const ajk::Profile& p) const { return p.bind.empty() || p.bind == deviceUuid.toStdString(); }
    bool groupExists(const QString& name) const;
    void removeSubscription(const QString& subId);
    // While a Batch lives, changed() is held back and sent once at the end (a subscription update touches many things).
    struct Batch { Batch(); ~Batch(); };
    void notify();
    ImportResult importText(const QString& text, const QString& subId = QString(), qint64 defaultExp = 0, const QString& groupId = QString(), bool top = true);   // top: new imports go first (a subscription passes false and places them itself)
    QString exportAll() const;
    bool hasNewLinks(const QString& text) const;
    static QString newId();
    SubscriptionInfo* sub(const QString& id);
signals:
    void changed();
private:
    Store() {}
    int batch_ = 0; bool dirty_ = false;
    QTimer* saveTimer_ = nullptr;
    QString dkPriv_, dkPub_;
    friend struct Batch;
};
