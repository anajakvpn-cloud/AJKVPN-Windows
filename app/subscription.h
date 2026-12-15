// Subscription URLs: download a list of ajk:// links (plain, base64 or locked L1/L2), preview, add as a folder, keep fresh.
// Port of Subscription.kt (same headers, same expiry / device-limit / locked-link behaviour).
#pragma once
#include "store.h"
#include <QHash>
#include <QNetworkAccessManager>
#include <QObject>
#include <QSet>
#include <QTimer>
#include <functional>
#include <memory>

// What a subscription contains, shown before it is added. Nothing is saved until add().
struct SubPreview {
    QString url, name, title, error, body, fingerprint;
    int servers = 0, invalid = 0, wrongDevice = 0, notice = 0;
    qint64 expire = 0;                                 // unix seconds, 0 = no date given
    bool encrypted = false, expired = false, existing = false, insecure = false;
    bool sslTrust = false;                             // true = certificate not trusted: offer "Allow self-signed certificate"
    qint64 headerExpire = 0;
    int count() const { return servers; }
};

struct SubResult {
    int added = 0, removed = 0, invalid = 0, wrongDevice = 0;
    qint64 expire = 0;
    QString error;
    bool expired = false, encrypted = false, sslTrust = false;
    QString summary() const;
};

class SubscriptionManager : public QObject {
    Q_OBJECT
public:
    static SubscriptionManager& instance() { static SubscriptionManager s; return s; }

    // Downloads and reads it; nothing is added yet. Always calls done() on the UI thread.
    void preview(const QString& url, bool insecure, std::function<void(SubPreview)> done);
    // Adds a previewed subscription (own folder, or updates the one with the same URL). No second download.
    SubResult commit(const SubPreview& pv);
    // Re-download one subscription: its old servers are replaced by the new list.
    void update(const QString& subId, std::function<void(SubResult)> done = nullptr, bool announce = true);
    // Servers of an expired subscription become the single red text entry "Subscription expired · date".
    SubResult markExpired(const QString& subId);
    // Called by the timer: hourly update, a re-check of expired ones, and the ones whose end date just passed.
    void autoUpdate();
    void start();                                      // 60 s timer + first run after 3 s

    static QString validUrl(const QString& u);         // empty = not a valid https URL, else the trimmed URL
    static bool sameUrl(const QString& a, const QString& b);
    static QString deepLink(const QString& text);      // ajk://sub?url=… -> the subscription URL, else empty
    bool isUpdating(const QString& subId) const { return updating_.contains(subId); }
    static QString urlIn(const QString& text);         // the URL when text is just one http(s):// URL
    static QString fmtDate(qint64 sec);                // "12 Dec 2026"
    static QString expiredText(qint64 exp);            // "Subscription expired · 12 Dec 2026"
    static QString relative(qint64 exp);               // "in 41 days" / "tomorrow" / "today" / "3 days ago"
    static QString expiryLine(const SubscriptionInfo& s);   // "Expires 12 Dec 2026 · in 41 days" (empty = no date)
signals:
    void busyChanged();                                          // an update started / ended (spinning buttons)
    void updated(const QString& subId, const QString& text);     // text = toast message ("" = nothing to say)
private:
    SubscriptionManager() {}
    struct Fetched { QString body, title, fp; qint64 expire = 0; };
    struct FetchOut { bool ok = false; Fetched f; QString error; bool sslTrust = false; };
    QNetworkAccessManager net_;
    QTimer timer_;
    QHash<QString, qint64> lastTry_;
    QSet<QString> updating_, announce_;
    QHash<QString, QList<std::function<void(SubResult)>>> waiting_;
    void fetchRoute(const QString& url, bool insecure, const QString& pin, QList<int> routes, QString firstError, std::function<void(FetchOut)> done);
    QHash<QString, std::shared_ptr<SubPreview>> held_;            // previews waiting for commit(), by URL (lower case)
    void fetch(const QString& url, bool insecure, const QString& pin, std::function<void(FetchOut)> done);
    SubResult applyFetched(SubscriptionInfo sub, bool isNew, const Fetched& f);
    QString uniqueGroupName(const QString& base) const;
};
