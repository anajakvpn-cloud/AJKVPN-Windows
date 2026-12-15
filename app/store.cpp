#include "store.h"
#include <QDir>
#include <QFile>
#include <QJsonDocument>
#include <QRandomGenerator>
#include <QRegularExpression>
#include <QSaveFile>
#include <QStandardPaths>
#include <QUuid>
#include <set>
#ifdef Q_OS_WIN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <wincrypt.h>
#endif

// store.json holds server secrets, subscription URLs and the device private key: encrypted for this Windows user (DPAPI),
// like SecureStore.kt on the phone. A plain JSON file of an older version is still read, then saved encrypted.
static const QByteArray kSealed("AJKS1\n");
static QByteArray seal(const QByteArray& plain) {
#ifdef Q_OS_WIN
    DATA_BLOB in{(DWORD)plain.size(), (BYTE*)plain.constData()}, out{0, nullptr};
    if (CryptProtectData(&in, L"AJKVPN", nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) {
        QByteArray r = kSealed + QByteArray((const char*)out.pbData, (int)out.cbData);
        LocalFree(out.pbData); return r;
    }
#endif
    return plain;
}
static QByteArray unseal(const QByteArray& raw) {
    if (!raw.startsWith(kSealed)) return raw;
#ifdef Q_OS_WIN
    DATA_BLOB in{(DWORD)(raw.size() - kSealed.size()), (BYTE*)raw.constData() + kSealed.size()}, out{0, nullptr};
    if (CryptUnprotectData(&in, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) {
        QByteArray r((const char*)out.pbData, (int)out.cbData);
        LocalFree(out.pbData); return r;
    }
#endif
    return QByteArray();
}

QString Store::newId() { return QUuid::createUuid().toString(QUuid::WithoutBraces).left(12); }

static QString storePath() {
    QString dir = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
    QDir().mkpath(dir);
    return dir + "/store.json";
}
static QString newDeviceUuid() {
    static const char* B32 = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    QString s = "AJK";
    for (int g = 0; g < 16; g++) { if (g % 4 == 0) s += '-'; s += B32[QRandomGenerator::global()->bounded(32)]; }
    return s;
}

void Store::load() {
    QFile f(storePath());
    QJsonObject o;
    bool fresh = !f.exists();                                        // first install: no store.json yet
    if (f.open(QIODevice::ReadOnly)) {
        QByteArray raw = f.readAll(), plain = unseal(raw);
        if (plain.isEmpty() && !raw.isEmpty()) { f.close(); QFile::remove(storePath() + ".bak"); QFile::copy(storePath(), storePath() + ".bak"); }   // unreadable: keep a copy
        o = QJsonDocument::fromJson(plain).object();
    }
    servers.clear(); groups.clear(); subs.clear();
    deviceUuid = o["device"].toString();
    if (deviceUuid.isEmpty()) deviceUuid = newDeviceUuid();
    for (auto v : o["groups"].toArray()) { auto g = v.toObject(); groups.append({g["id"].toString(), g["name"].toString()}); }
    // this install's own key pair for L2 locked links (ajk://L2.…); made once, the seller's script encrypts to the public part
    dkPriv_ = o["dkpriv"].toString(); dkPub_ = o["dkpub"].toString();
    if (!ajk::lock::loadDeviceKey(dkPriv_.toStdString(), dkPub_.toStdString())) {
        std::string a, b;
        if (ajk::lock::generateDeviceKey(a, b)) { dkPriv_ = QString::fromStdString(a); dkPub_ = QString::fromStdString(b); }
    }
    for (auto v : o["subs"].toArray()) {
        auto s = v.toObject(); SubscriptionInfo i;
        i.id = s["id"].toString(); i.url = s["url"].toString(); i.name = s["name"].toString(); i.groupId = s["group"].toString();
        i.lastOk = (qint64)s["lastOk"].toDouble(); i.expire = (qint64)s["expire"].toDouble(); i.encrypted = s["enc"].toBool(); i.allowSelfSigned = s["self"].toBool();
        i.pin = s["pin"].toString(); i.expired = s["expired"].toBool(); i.collapsed = s["collapsed"].toBool();
        if (i.lastOk > 100000000000LL) i.lastOk /= 1000;           // tolerate milliseconds
        subs.append(i);
    }
    for (auto v : o["servers"].toArray()) {
        auto s = v.toObject();
        try {
            ServerEntry e; e.profile = ajk::Profile::parse(s["link"].toString().toStdString());
            e.id = s["id"].toString(); e.groupId = s["group"].toString(); e.subId = s["sub"].toString(); e.pingMs = s["ping"].toInt(ServerEntry::PING_NONE); if (e.pingMs == ServerEntry::PING_TESTING) e.pingMs = ServerEntry::PING_NONE;
            if (e.id.isEmpty()) e.id = newId();
            servers.append(e);
        } catch (...) {}
    }
    selectedId = o["selected"].toString(); currentGroup = o["curGroup"].toString();
    auto st = o["settings"].toObject();
    settings.localPort = st["port"].toInt(10808); settings.setSystemProxy = st["sysproxy"].toBool(false);
    settings.startMinimized = st["minimized"].toBool(false); settings.closeToTray = st["tray"].toBool(true);
    settings.autoConnect = st["auto"].toBool(false); settings.startWithWindows = st["boot"].toBool(false);
    settings.tunMode = st["tun"].toBool(true); settings.congestion = st["cc"].toInt(1); if (settings.congestion < 0 || settings.congestion > 4) settings.congestion = 1; settings.bypass = st["bypass"].toString(settings.bypass);
    // Mux and QUIC are no longer offered (like the Android app): old saved values are ignored
    settings.mux = false; settings.muxSessions = st["muxN"].toInt(4); settings.quic = false; settings.udp = st["udp"].toBool(true);
    if (settings.muxSessions != 2 && settings.muxSessions != 4 && settings.muxSessions != 8) settings.muxSessions = 4;
    if (fresh) { settings.tunMode = true; settings.setSystemProxy = false; save(); }
    if (settings.tunMode) settings.setSystemProxy = false;           // TUN and the system proxy are never on together
    if (!find(selectedId)) selectedId.clear();
    if (!currentGroup.isEmpty() && !group(currentGroup)) currentGroup.clear();
}

void Store::save() {
    QJsonObject o; o["device"] = deviceUuid; o["dkpriv"] = dkPriv_; o["dkpub"] = dkPub_;
    QJsonArray ga, sa, va;
    for (auto& g : groups) ga.append(QJsonObject{{"id", g.id}, {"name", g.name}});
    for (auto& s : subs) sa.append(QJsonObject{{"id", s.id}, {"url", s.url}, {"name", s.name}, {"group", s.groupId}, {"lastOk", (double)s.lastOk}, {"expire", (double)s.expire}, {"enc", s.encrypted}, {"self", s.allowSelfSigned}, {"pin", s.pin}, {"expired", s.expired}, {"collapsed", s.collapsed}});
    for (auto& e : servers) va.append(QJsonObject{{"id", e.id}, {"link", QString::fromStdString(e.profile.toLink(false))}, {"group", e.groupId}, {"sub", e.subId}, {"ping", e.pingMs == ServerEntry::PING_TESTING ? ServerEntry::PING_NONE : e.pingMs}});
    o["groups"] = ga; o["subs"] = sa; o["servers"] = va; o["selected"] = selectedId; o["curGroup"] = currentGroup;
    o["settings"] = QJsonObject{{"port", settings.localPort}, {"sysproxy", settings.setSystemProxy}, {"minimized", settings.startMinimized}, {"tray", settings.closeToTray},
                                {"auto", settings.autoConnect}, {"boot", settings.startWithWindows}, {"tun", settings.tunMode}, {"cc", settings.congestion}, {"bypass", settings.bypass},
                                {"mux", settings.mux}, {"muxN", settings.muxSessions}, {"quic", settings.quic}, {"udp", settings.udp}};
    QSaveFile f(storePath());
    if (f.open(QIODevice::WriteOnly)) { f.write(seal(QJsonDocument(o).toJson(QJsonDocument::Compact))); f.commit(); }
}

ServerEntry* Store::find(const QString& id) { if (id.isEmpty()) return nullptr; for (auto& e : servers) if (e.id == id) return &e; return nullptr; }
SubscriptionInfo* Store::sub(const QString& id) { for (auto& s : subs) if (s.id == id) return &s; return nullptr; }
ServerGroup* Store::group(const QString& id) { if (id.isEmpty()) return nullptr; for (auto& g : groups) if (g.id == id) return &g; return nullptr; }

ServerEntry& Store::add(const ajk::Profile& p, bool select, const QString& groupId, bool top) {
    ServerEntry e; e.id = newId(); e.profile = p; e.groupId = groupId.isEmpty() ? currentGroup : groupId;
    int at = top ? 0 : servers.size();
    servers.insert(at, e);
    if (select || selectedId.isEmpty()) selectedId = e.id;
    save(); notify();
    return servers[at];
}
void Store::remove(const QString& id) {
    for (int i = 0; i < servers.size(); i++) if (servers[i].id == id) { servers.removeAt(i); break; }
    if (selectedId == id) selectedId = servers.isEmpty() ? QString() : servers.first().id;
    save(); notify();
}
ServerGroup& Store::addGroup(const QString& name) { groups.append({newId(), name}); save(); notify(); return groups.last(); }
void Store::renameGroup(const QString& id, const QString& name) { if (auto* g = group(id)) g->name = name; save(); notify(); }
void Store::removeGroup(const QString& id) {
    for (int i = 0; i < groups.size(); i++) if (groups[i].id == id) { groups.removeAt(i); break; }
    for (auto& e : servers) if (e.groupId == id) e.groupId.clear();
    if (currentGroup == id) currentGroup.clear();
    save(); notify();
}
bool Store::isSubGroup(const QString& id) const { if (id.isEmpty()) return false; for (auto& s : subs) if (s.groupId == id) return true; return false; }
void Store::moveToGroup(const QStringList& ids, const QString& gid) {
    for (auto& e : servers) if (ids.contains(e.id) && e.subId.isEmpty()) e.groupId = gid;
    save(); notify();
}
int Store::count(const QString& gid) const { if (gid.isEmpty()) return servers.size(); int n = 0; for (auto& e : servers) if (e.groupId == gid) n++; return n; }
QList<ServerEntry*> Store::visible() {
    QList<ServerEntry*> v;
    for (auto& e : servers) if (currentGroup.isEmpty() || e.groupId == currentGroup) v.append(&e);
    return v;
}
QString Store::uniqueName(const QString& name) const {
    // "AJK" taken -> "AJK (1)", "AJK (2)" ...; an already numbered name ("AJK (1)") counts up from its base
    QString n = name.trimmed(); if (n.isEmpty()) n = "AJK";
    auto taken = [&](const QString& x) { for (auto& e : servers) if (QString::fromStdString(e.profile.name).trimmed().compare(x, Qt::CaseInsensitive) == 0) return true; return false; };
    if (!taken(n)) return n;
    QString base = n; base.remove(QRegularExpression("\\s*\\(\\d+\\)$")); if (base.isEmpty()) base = n;
    for (int i = 1; i < 100000; i++) { QString c = QString("%1 (%2)").arg(base).arg(i); if (!taken(c)) return c; }
    return n;
}
bool Store::hasNewLinks(const QString& text) const {
    std::set<std::string> known;
    for (auto& e : servers) known.insert(e.profile.toLink(false));
    for (auto& l : ajk::extractLinks(text.toStdString())) {
        try { ajk::Profile p = ajk::Profile::parse(l); if (allowedHere(p) && !known.count(p.toLink(false))) return true; } catch (...) {}
    }
    return false;
}
ImportResult Store::importText(const QString& text, const QString& subId, qint64 defaultExp, const QString& groupId, bool top) {
    ImportResult r; std::set<std::string> batch; int topAt = 0;
    Batch hold;
    for (auto& l : ajk::extractLinks(text.toStdString())) {
        try {
            ajk::Profile p = ajk::Profile::parse(l);
            if (!allowedHere(p)) { r.invalid++; r.wrongDevice++; continue; }                // link made for another device ID
            if (!batch.insert(p.toLink(false)).second) { r.duplicates++; continue; }       // the same link twice in one text counts once
            if (p.exp == 0 && defaultExp > 0) p.exp = defaultExp;                           // header expiry only fills links without exp=
            p.name = uniqueName(QString::fromStdString(p.name)).toStdString();
            ServerEntry e; e.id = newId(); e.profile = p; e.subId = subId; e.groupId = groupId.isEmpty() ? currentGroup : groupId;
            if (top) servers.insert(topAt++, e); else servers.append(e);       // imported order is kept, the whole batch lands at the top
            if (selectedId.isEmpty()) selectedId = e.id;
            r.added++;
        } catch (const std::exception& ex) { r.invalid++; if (r.firstError.isEmpty()) r.firstError = ex.what(); }
    }
    save(); notify();
    return r;
}
QString Store::exportAll() const {
    QStringList l;
    for (auto& e : servers) if (!e.profile.lock && !e.profile.notice) l << QString::fromStdString(e.profile.toLink(true));
    return l.join("\n");
}

Store::Batch::Batch() { Store::instance().batch_++; }
Store::Batch::~Batch() { auto& s = Store::instance(); if (--s.batch_ == 0 && s.dirty_) { s.dirty_ = false; emit s.changed(); } }
void Store::notify() { if (batch_ > 0) dirty_ = true; else emit changed(); }
bool Store::groupExists(const QString& name) const { for (auto& g : groups) if (g.name.compare(name.trimmed(), Qt::CaseInsensitive) == 0) return true; return false; }
void Store::removeSubscription(const QString& subId) {
    Batch b;
    QString gid;
    for (int i = subs.size() - 1; i >= 0; i--) if (subs[i].id == subId) { gid = subs[i].groupId; subs.removeAt(i); }
    for (int k = servers.size() - 1; k >= 0; k--) if (servers[k].subId == subId) servers.removeAt(k);
    if (!gid.isEmpty()) removeGroup(gid);                         // the folder goes with its servers
    if (!find(selectedId)) selectedId = servers.isEmpty() ? QString() : servers.first().id;
    save(); notify();
}

void Store::saveSoon() {
    if (!saveTimer_) { saveTimer_ = new QTimer(this); saveTimer_->setSingleShot(true); connect(saveTimer_, &QTimer::timeout, this, [this] { save(); }); }
    saveTimer_->start(800);
}
