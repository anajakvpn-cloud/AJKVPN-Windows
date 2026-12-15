#include "subscription.h"
#include "vpncontroller.h"
#include "../core/crypto.h"
#include "../core/lock.h"
#include <QCryptographicHash>
#include <QDateTime>
#include <QLocale>
#include <QNetworkProxy>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QPointer>
#include <QRegularExpression>
#include <QSslCertificate>
#include <QSysInfo>
#include <QUrl>
#include <QUrlQuery>

static const int kMaxBytes = 2 * 1024 * 1024;
static const qint64 kAutoSec = 60 * 60, kRetrySec = 5 * 60, kRecheckSec = 15 * 60;

static bool isLocked(const std::string& l) {
    std::string h = l.substr(0, 9);
    for (auto& c : h) c = (char)tolower((unsigned char)c);
    return h == "ajk://l1." || h == "ajk://l2.";
}
static bool isExpiredMsg(const QString& m) { return m.startsWith("Server says", Qt::CaseInsensitive) && m.contains("expired", Qt::CaseInsensitive); }
static qint64 nowSec() { return QDateTime::currentSecsSinceEpoch(); }

// ------------------------------------------------------------------ text helpers
QString SubscriptionManager::fmtDate(qint64 sec) { return QLocale::c().toString(QDateTime::fromSecsSinceEpoch(sec), "d MMM yyyy"); }
QString SubscriptionManager::expiredText(qint64 e) { return QString("Subscription expired") + (e > 1 ? " · " + fmtDate(e) : QString()); }
QString SubscriptionManager::relative(qint64 exp) {
    qint64 diff = exp - nowSec(), days = qAbs(diff) / 86400;
    if (diff > 0 && days >= 2) return QString("in %1 days").arg(days);
    if (diff > 0 && days == 1) return "tomorrow";
    if (diff <= 0 && days >= 1) return days == 1 ? QString("yesterday") : QString("%1 days ago").arg(days);
    return "today";
}
QString SubscriptionManager::expiryLine(const SubscriptionInfo& s) {
    if (s.expire <= 0) return QString();
    bool expired = s.expired || nowSec() >= s.expire;
    return QString(expired ? "Expired " : "Expires ") + fmtDate(s.expire) + " · " + relative(s.expire);
}
QString SubscriptionManager::validUrl(const QString& u) {
    QString x = u.trimmed();
    bool ok = x.startsWith("https://", Qt::CaseInsensitive) && x.size() > 10 && !x.contains(' ');
    return ok ? x : QString();
}
QString SubscriptionManager::urlIn(const QString& text) {
    QString t = text.trimmed();
    if (t.isEmpty() || t.contains(' ') || t.contains('\n') || t.contains('\t')) return QString();
    return validUrl(t);
}
bool SubscriptionManager::sameUrl(const QString& a, const QString& b) {
    auto norm = [](const QString& u) {
        QString x = u.trimmed(); x.replace("{hwid}", Store::instance().deviceUuid, Qt::CaseInsensitive); x = x.section('#', 0, 0);
        int i = x.indexOf("://");
        if (i > 0) { int e = i + 3; while (e < x.size() && x[e] != '/' && x[e] != '?') e++; x = x.left(e).toLower() + x.mid(e); }
        x.replace("/?", "?"); while (x.endsWith('/')) x.chop(1);
        return x;
    };
    return norm(a) == norm(b);
}
QString SubscriptionManager::deepLink(const QString& text) {
    QString t = text.trimmed();
    QRegularExpression re("^ajk://(sub|install-sub)\\?", QRegularExpression::CaseInsensitiveOption);
    if (!re.match(t).hasMatch()) return QString();
    for (const QString& kv : t.section('?', 1).section('#', 0, 0).split('&'))
        if (kv.startsWith("url=", Qt::CaseInsensitive)) return validUrl(QUrl::fromPercentEncoding(kv.mid(4).toUtf8()));
    return QString();
}
QString SubResult::summary() const {
    if (expired) return SubscriptionManager::expiredText(expire);
    QString m = added == 1 ? QString("1 server imported") : QString("%1 servers imported").arg(added);
    if (expire > 0) m += " · expires " + SubscriptionManager::fmtDate(expire);
    if (encrypted) m += " · encrypted";
    return m;
}

// ------------------------------------------------------------------ download
// Core protect (ProtectedGet.kt): while connected the download goes THROUGH the tunnel first, then directly. Certificate
// problems and an answer of the panel itself ("Server says: …") end the search; only a failed route moves on.
enum { kRouteDefault, kRouteTunnel, kRouteDirect };
void SubscriptionManager::fetch(const QString& url, bool insecure, const QString& pin, std::function<void(FetchOut)> done) {
    auto& v = VpnController::instance();
    QList<int> routes;
    if (v.state() == VpnController::Connected && v.localPort() > 0) routes << kRouteTunnel << kRouteDirect;
    else routes << kRouteDefault << kRouteDirect;        // system proxy first, then without any proxy (a stale / broken one)
    fetchRoute(url, insecure, pin, routes, QString(), done);
}
void SubscriptionManager::fetchRoute(const QString& urlIn_, bool insecure, const QString& pin, QList<int> routes, QString firstError, std::function<void(FetchOut)> done) {
    const int route = routes.takeFirst();
    auto& st = Store::instance();
    QString u = urlIn_.trimmed();
    u.replace("{hwid}", QString::fromUtf8(QUrl::toPercentEncoding(st.deviceUuid)), Qt::CaseInsensitive);
    u.replace("{pubkey}", QString::fromStdString(ajk::lock::devicePublicKey()), Qt::CaseInsensitive);
    QUrl url(u);
    if (!url.isValid() || url.scheme() != "https") { FetchOut o; o.error = "Enter a valid https:// subscription URL (plain http:// is not allowed)"; done(o); return; }
    QNetworkRequest rq(url);
    rq.setRawHeader("User-Agent", "AJKVPN/1.3.4 (Windows)");
    rq.setRawHeader("Accept", "text/plain, */*");
    rq.setRawHeader("x-hwid", st.deviceUuid.toUtf8());
    rq.setRawHeader("x-pubkey", QByteArray::fromStdString(ajk::lock::devicePublicKey()));          // the seller's script encrypts links (ajk://L2.…) to it
    rq.setRawHeader("x-device-os", "Windows");
    rq.setRawHeader("x-device-os-version", QSysInfo::productVersion().toUtf8());
    rq.setRawHeader("x-device-model", QSysInfo::machineHostName().toUtf8());
    rq.setRawHeader("x-app-version", "1.3.4");
    rq.setTransferTimeout(20000);
    rq.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::NoLessSafeRedirectPolicy);
    // HTTP/1.1 only: Qt 6 uses HTTP/2 by default, and a stream reset / GOAWAY from a CDN or panel ended the download at once
    // with "Operation canceled". A subscription is one small text file: HTTP/2 brings nothing here.
    rq.setAttribute(QNetworkRequest::Http2AllowedAttribute, false);
    auto* nam = new QNetworkAccessManager(this);              // one per attempt: its own proxy, no reused connections
    if (route == kRouteTunnel) nam->setProxy(QNetworkProxy(QNetworkProxy::HttpProxy, "127.0.0.1", (quint16)VpnController::instance().localPort()));
    else if (route == kRouteDirect) nam->setProxy(QNetworkProxy::NoProxy);
    QNetworkReply* r = nam->get(rq);
    r->setReadBufferSize(kMaxBytes + 1);
    auto seen = std::make_shared<QString>();
    auto changed = std::make_shared<bool>(false);
    if (insecure) {
        // self-signed mode: any certificate is accepted on first use, then its SHA-256 is pinned and must stay the same
        connect(r, &QNetworkReply::sslErrors, r, [r, pin, seen, changed](const QList<QSslError>&) {
            QList<QSslCertificate> chain = r->sslConfiguration().peerCertificateChain();
            if (chain.isEmpty()) return;
            QString fp = QString::fromLatin1(chain.first().digest(QCryptographicHash::Sha256).toHex());
            if (!pin.isEmpty() && fp != pin) { *changed = true; return; }
            *seen = fp;
            r->ignoreSslErrors();
        });
    }
    auto next = [this, urlIn_, insecure, pin, routes, firstError, done](const FetchOut& o) {
        bool final_ = o.ok || o.sslTrust || o.error.startsWith("Server says") || o.error.contains("certificate", Qt::CaseInsensitive);
        if (!final_ && !routes.isEmpty()) { fetchRoute(urlIn_, insecure, pin, routes, firstError.isEmpty() ? o.error : firstError, done); return; }
        FetchOut out = o;
        if (!final_ && !firstError.isEmpty()) out.error = firstError;
        done(out);
    };
    connect(r, &QNetworkReply::finished, this, [r, nam, insecure, pin, seen, changed, next]() {
        nam->deleteLater();                                   // owns the reply
        FetchOut o;
        int code = r->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        if (code == 0) {
            QNetworkReply::NetworkError e = r->error();
            bool ssl = e == QNetworkReply::SslHandshakeFailedError;
            if (ssl) {
                o.sslTrust = !(insecure && !pin.isEmpty());
                o.error = *changed || (insecure && !pin.isEmpty()) ? "The server's certificate changed — it may not be your server"
                                                                   : "Certificate not trusted (self-signed server). Turn on “Allow self-signed certificate”.";
            } else {
                QString es = r->errorString();
                if (e == QNetworkReply::OperationCanceledError) es = "Download interrupted (the connection was closed)";
                o.error = (es.isEmpty() ? QString("Download failed") : es) + QString(" [%1]").arg((int)e);   // code: tells the cause apart
            }
            next(o); return;
        }
        QByteArray raw = r->readAll();
        if (raw.size() > kMaxBytes) { o.error = "Subscription is too large"; next(o); return; }
        QString text = QString::fromUtf8(raw);
        if (code < 200 || code > 299) {
            // the script may explain itself (device limit reached, expired, ...): show its short plain-text reason
            QString why = text.trimmed().section('\n', 0, 0).trimmed().left(160);
            o.error = (!why.isEmpty() && !text.contains('<')) ? "Server says: " + why : QString("HTTP %1").arg(code);
            next(o); return;
        }
        for (const QString& part : QString::fromUtf8(r->rawHeader("Subscription-Userinfo")).split(';')) {
            QRegularExpressionMatch m = QRegularExpression("expire\\s*=\\s*(\\d+)", QRegularExpression::CaseInsensitiveOption).match(part);
            if (m.hasMatch()) o.f.expire = m.captured(1).toLongLong();
        }
        QString title = QString::fromUtf8(r->rawHeader("Profile-Title")).trimmed();
        if (title.startsWith("base64:", Qt::CaseInsensitive)) {
            ajk::Bytes d; title = ajk::base64Decode(title.mid(7).toStdString(), d) ? QString::fromUtf8((const char*)d.data(), (int)d.size()) : QString();
        }
        o.f.title = title.left(40);
        o.f.fp = *seen;
        if (!text.contains("ajk://", Qt::CaseInsensitive)) {           // the whole body may be base64
            ajk::Bytes dec;
            if (ajk::base64Decode(raw.trimmed().toStdString(), dec)) text = QString::fromUtf8((const char*)dec.data(), (int)dec.size());
        }
        o.f.body = text;
        o.ok = true;
        next(o);
    });
}

// ------------------------------------------------------------------ preview -> commit
void SubscriptionManager::preview(const QString& urlIn_, bool insecure, std::function<void(SubPreview)> done) {
    QString u = validUrl(urlIn_);
    SubPreview bad; bad.url = urlIn_.trimmed(); bad.insecure = insecure;
    if (u.isEmpty()) { bad.error = "Enter a valid https:// subscription URL (plain http:// is not allowed)"; done(bad); return; }
    SubscriptionInfo* old = nullptr;
    for (auto& s : Store::instance().subs) if (sameUrl(s.url, u)) old = &s;
    bool ins = insecure || (old && old->allowSelfSigned);
    QString pin = old ? old->pin : QString();
    bool existing = old != nullptr;
    QPointer<SubscriptionManager> self(this);
    fetch(u, ins, pin, [self, u, ins, pin, existing, done](FetchOut o) {
        if (!self) return;
        SubPreview pv; pv.url = u; pv.insecure = ins; pv.existing = existing;
        if (!o.ok) { pv.error = o.error; pv.sslTrust = o.sslTrust; done(pv); return; }
        pv.title = o.f.title; pv.headerExpire = o.f.expire; pv.fingerprint = o.f.fp; pv.body = o.f.body;
        auto links = ajk::extractLinks(o.f.body.toStdString());
        if (links.empty()) { pv.error = "No ajk:// links in this subscription"; pv.expire = o.f.expire; done(pv); return; }
        qint64 maxExp = 0;
        for (auto& l : links) {
            if (isLocked(l)) pv.encrypted = true;
            try {
                ajk::Profile p = ajk::Profile::parse(l);
                if (!Store::instance().allowedHere(p)) { pv.invalid++; pv.wrongDevice++; continue; }
                if (p.exp > maxExp) maxExp = p.exp;
                if (p.notice) pv.notice++; else pv.servers++;
            } catch (...) { pv.invalid++; }
        }
        pv.expire = o.f.expire > 0 ? o.f.expire : maxExp;
        pv.expired = (pv.servers == 0 && pv.notice > 0) || (pv.expire > 0 && nowSec() >= pv.expire);
        if (pv.servers == 0 && pv.notice == 0) pv.error = pv.wrongDevice > 0 ? "These links are locked to another device HWID" : "No valid server in this subscription";
        if (pv.error.isEmpty()) self->held_[u.toLower()] = std::make_shared<SubPreview>(pv);
        done(pv);
    });
}

SubResult SubscriptionManager::commit(const SubPreview& pv) {
    SubResult r;
    auto it = held_.find(pv.url.toLower());
    if (pv.url.isEmpty() || it == held_.end()) { r.error = pv.error.isEmpty() ? QString("Nothing to add") : pv.error; return r; }
    std::shared_ptr<SubPreview> h = it.value(); held_.erase(it);
    Fetched f; f.body = h->body; f.title = h->title; f.fp = h->fingerprint; f.expire = h->headerExpire;
    auto& st = Store::instance();
    for (auto& s : st.subs) if (sameUrl(s.url, pv.url)) {
        SubscriptionInfo copy = s; if (pv.insecure) copy.allowSelfSigned = true;
        return applyFetched(copy, false, f);
    }
    SubscriptionInfo sub; sub.id = Store::newId(); sub.url = pv.url; sub.name = pv.name.trimmed();
    sub.allowSelfSigned = pv.insecure && pv.url.startsWith("https", Qt::CaseInsensitive);
    return applyFetched(sub, true, f);
}

QString SubscriptionManager::uniqueGroupName(const QString& base) const {
    QString b = base.trimmed(); if (b.isEmpty()) b = "Subscription";
    auto& st = Store::instance();
    if (!st.groupExists(b)) return b;
    for (int n = 1;; n++) { QString c = QString("%1 (%2)").arg(b).arg(n); if (!st.groupExists(c)) return c; }
}

SubResult SubscriptionManager::applyFetched(SubscriptionInfo sub, bool isNew, const Fetched& f) {
    SubResult res;
    auto& st = Store::instance();
    if (sub.allowSelfSigned && sub.pin.isEmpty() && !f.fp.isEmpty()) sub.pin = f.fp;            // trust on first use
    if (ajk::extractLinks(f.body.toStdString()).empty()) { res.error = "No ajk:// links in this subscription"; return res; }
    Store::Batch hold;
    if (sub.name.isEmpty()) sub.name = f.title.isEmpty() ? QString("Subscription") : f.title;
    QString keepSelected; if (auto* cur = st.selected()) if (cur->subId == sub.id) keepSelected = QString::fromStdString(cur->profile.toLink(false));
    QList<ServerEntry> old; for (auto& e : st.servers) if (e.subId == sub.id) old.append(e);
    int at = 0; if (!isNew) for (int i = 0; i < st.servers.size(); i++) if (st.servers[i].subId == sub.id) { at = i; break; }
    for (int i = st.servers.size() - 1; i >= 0; i--) if (st.servers[i].subId == sub.id) st.servers.removeAt(i);
    // every subscription gets its own folder (reused on update, re-created if the user deleted it); it follows the subscription by id,
    // so renaming the folder never creates a second one. A NEW subscription never reuses a folder name: "A" exists -> "A (1)"
    ServerGroup* existing = nullptr;
    if (!isNew) {
        existing = st.group(sub.groupId);
        if (!existing) for (auto& g : st.groups) {
            bool usedByOther = false; for (auto& o : st.subs) if (o.id != sub.id && o.groupId == g.id) usedByOther = true;
            if (g.name.compare(sub.name, Qt::CaseInsensitive) == 0 && !usedByOther) { existing = &g; break; }
        }
    }
    QString gid, gname; bool createdGroup = false;
    if (existing) { gid = existing->id; gname = existing->name; }
    else { auto& g = st.addGroup(uniqueGroupName(sub.name)); gid = g.id; gname = g.name; createdGroup = true; }
    sub.groupId = gid; sub.name = gname;
    const int before = st.servers.size();
    ImportResult r = st.importText(f.body, sub.id, f.expire, gid, false);
    if (r.added == 0) {                                  // nothing usable (all bound to another device, or invalid): keep what the user had
        for (int i = 0; i < old.size(); i++) st.servers.insert(qMin<int>(at + i, st.servers.size()), old[i]);
        if (createdGroup) st.removeGroup(gid);
        st.save();
        res.invalid = r.invalid; res.wrongDevice = r.wrongDevice; res.expire = f.expire;
        res.error = r.wrongDevice > 0 ? "These links are locked to another device HWID" : "No valid server in this subscription";
        return res;
    }
    for (int i = 0; i < r.added && at < before; i++) st.servers.move(before + i, at + i);
    if (createdGroup && isNew) st.groups.move(st.groups.size() - 1, 0);          // a new subscription folder is first in the bar
    sub.lastOk = nowSec();
    int notices = 0, mine = 0; qint64 maxExp = 0;
    for (auto& e : st.servers) if (e.subId == sub.id) { mine++; if (e.profile.notice) notices++; maxExp = qMax<qint64>(maxExp, e.profile.exp); }
    sub.encrypted = false; for (auto& l : ajk::extractLinks(f.body.toStdString())) if (isLocked(l)) { sub.encrypted = true; break; }
    sub.expired = mine > 0 && notices == mine;
    sub.expire = f.expire > 0 ? f.expire : maxExp;       // end date: the script's header, else the latest date written in the links
    if (SubscriptionInfo* have = st.sub(sub.id)) *have = sub; else st.subs.append(sub);
    if (!keepSelected.isEmpty()) for (auto& e : st.servers) if (e.subId == sub.id && QString::fromStdString(e.profile.toLink(false)) == keepSelected) { st.selectedId = e.id; break; }
    // the text entry "Subscription expired" is never the selected server while a real one exists
    auto* cur = st.find(st.selectedId);
    if (!cur || cur->profile.notice) { st.selectedId.clear(); for (auto& e : st.servers) if (!e.profile.notice) { st.selectedId = e.id; break; } if (st.selectedId.isEmpty() && !st.servers.isEmpty()) st.selectedId = st.servers.first().id; }
    st.currentGroup = gid;                               // the folder opens, like the phone
    st.save(); st.notify();
    res.added = r.added; res.removed = old.size(); res.invalid = r.invalid; res.wrongDevice = r.wrongDevice;
    res.expire = sub.expire; res.expired = sub.expired; res.encrypted = sub.encrypted;
    return res;
}

// ------------------------------------------------------------------ update / expiry
void SubscriptionManager::update(const QString& subId, std::function<void(SubResult)> done, bool announce) {
    auto* s = Store::instance().sub(subId);
    if (!s) return;
    if (done) waiting_[subId].append(done);
    if (announce) announce_.insert(subId);
    if (updating_.contains(subId)) return;                       // already downloading: share its result
    updating_.insert(subId);
    emit busyChanged();
    QString url = s->url, pin = s->pin; bool ins = s->allowSelfSigned;
    QPointer<SubscriptionManager> self(this);
    fetch(url, ins, pin, [self, subId, ins, pin](FetchOut o) {
        if (!self) return;
        self->updating_.remove(subId);
        const bool announce = self->announce_.remove(subId);
        const auto waiting = self->waiting_.take(subId);
        auto* sub = Store::instance().sub(subId);
        if (!sub) { emit self->busyChanged(); return; }
        SubResult r;
        if (!o.ok) {
            // an older script answers an expired subscription with 403 "Subscription expired": show the same text entry
            if (isExpiredMsg(o.error)) r = self->markExpired(subId);
            else { r.error = o.error; r.sslTrust = o.sslTrust && !(ins && !pin.isEmpty()); }
        } else r = self->applyFetched(*sub, false, o.f);
        if (announce) {
            auto* now = Store::instance().sub(subId);
            QString msg = !r.error.isEmpty() ? r.error : r.expired ? expiredText(r.expire)
                          : QString("%1 updated · %2 server%3").arg(now ? now->name : QString()).arg(r.added).arg(r.added == 1 ? "" : "s");
            emit self->updated(subId, msg);
        }
        emit self->busyChanged();
        for (const auto& w : waiting) w(r);
    });
}

SubResult SubscriptionManager::markExpired(const QString& subId) {
    SubResult r;
    auto& st = Store::instance();
    auto* sub = st.sub(subId);
    if (!sub) { r.error = "Subscription not found"; return r; }
    Store::Batch hold;
    QList<ServerEntry> old; qint64 exp = sub->expire;
    int at = 0; for (int i = 0; i < st.servers.size(); i++) if (st.servers[i].subId == subId) { at = i; break; }
    for (auto& e : st.servers) if (e.subId == subId) { old.append(e); if (exp <= 0) exp = qMax<qint64>(exp, e.profile.exp); }
    for (int i = st.servers.size() - 1; i >= 0; i--) if (st.servers[i].subId == subId) st.servers.removeAt(i);
    QString gid = st.group(sub->groupId) ? sub->groupId : QString();
    QString name = QString::fromLatin1(QUrl::toPercentEncoding(expiredText(exp)));
    try {
        ajk::Profile p = ajk::Profile::parse(QString("ajk://expired@expired.invalid:80?type=ws&security=none&path=%2Fajk&lock=1&notice=1&exp=%1#%2").arg(exp > 0 ? exp : 1).arg(name).toStdString());
        ServerEntry e; e.id = Store::newId(); e.profile = p; e.subId = subId; e.groupId = gid;
        st.servers.insert(qMin<int>(at, st.servers.size()), e);
    } catch (...) {}
    sub->expire = exp; sub->expired = true;
    auto* cur = st.find(st.selectedId);
    if (!cur || cur->profile.notice) { st.selectedId.clear(); for (auto& e : st.servers) if (!e.profile.notice) { st.selectedId = e.id; break; } if (st.selectedId.isEmpty() && !st.servers.isEmpty()) st.selectedId = st.servers.first().id; }
    st.save(); st.notify();
    r.removed = old.size(); r.expire = exp; r.expired = true; r.encrypted = sub->encrypted;
    return r;
}

void SubscriptionManager::autoUpdate() {
    qint64 now = nowSec();
    QStringList due;
    for (auto& s : Store::instance().subs) {
        qint64 tried = now - lastTry_.value(s.id, 0);
        bool passed = s.expire > 0 && now >= s.expire;
        bool recheck = s.expired && tried >= kRecheckSec;
        bool hourly = !s.expired && now - s.lastOk >= kAutoSec && tried >= kRetrySec;
        if ((passed && !s.expired && tried >= 60) || recheck || hourly) due << s.id;
    }
    for (const QString& id : due) {
        lastTry_[id] = now;
        auto* s = Store::instance().sub(id); if (!s) continue;
        bool wasExpired = s->expired, passed = s->expire > 0 && now >= s->expire;
        QPointer<SubscriptionManager> self(this);
        update(id, [self, id, wasExpired, passed](SubResult r) {
            if (!self) return;
            if (r.error.isEmpty()) { if (wasExpired != r.expired) emit self->updated(id, r.expired ? expiredText(r.expire) : QString("Subscription renewed")); }   // silent unless it just expired / was renewed
            else {
                // "Server says: Device limit reached" etc. is not an expiry: leave the list alone
                bool other = r.error.startsWith("Server says", Qt::CaseInsensitive) && !r.error.contains("expired", Qt::CaseInsensitive);
                if (!wasExpired && passed && !other) { SubResult m = self->markExpired(id); emit self->updated(id, expiredText(m.expire)); }
            }
        }, false);
    }
}

void SubscriptionManager::start() {
    timer_.setInterval(60 * 1000);
    connect(&timer_, &QTimer::timeout, this, [this] { autoUpdate(); });
    timer_.start();
    QTimer::singleShot(3000, this, [this] { autoUpdate(); });
}
