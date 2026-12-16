#include "dialogs.h"
#include "flags.h"
#include "qr.h"
#include "l10n.h"
#include <QFileDialog>
#include <QStandardPaths>
#include "sysproxy.h"
#include "theme.h"
#include "vpncontroller.h"
#include "widgets.h"
#include <algorithm>
#include <QApplication>
#include <QClipboard>
#include <QDesktopServices>
#include <QFormLayout>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QPainter>
#include <QSignalBlocker>
#include <QScrollArea>
#include <QPointer>
#include <QStyle>
#include <QMessageBox>
#include <QMouseEvent>
#include <QDateTime>
#include <QLocale>
#include <QFile>
#include <QButtonGroup>
#include <QParallelAnimationGroup>
#include <QPropertyAnimation>
#include <QEvent>
#include <QRegularExpression>
#include <QFontDatabase>
#include <QUrl>
#include <QVBoxLayout>

static QLabel* mkLabel(const QString& t, const char* role = nullptr) {
    auto* l = new QLabel(L10n::t(t)); if (role) l->setProperty("role", role); l->setWordWrap(true); return l;
}
static QPushButton* mkBtn(const QString& t, const char* kind = nullptr) {
    auto* b = new QPushButton(L10n::t(t)); if (kind) b->setProperty("kind", kind); b->setCursor(Qt::PointingHandCursor); return b;
}
static QWidget* field(const QString& label, QWidget* w) {
    auto* box = new QWidget; auto* v = new QVBoxLayout(box); v->setContentsMargins(0, 0, 0, 0); v->setSpacing(5);
    v->addWidget(mkLabel(label, "muted")); v->addWidget(w); return box;
}

// Smooth entrance for every dialog: fades in while sliding up a little (and the same for the pop-up look of the phone's sheets).
class DialogEntrance : public QObject {
public:
    explicit DialogEntrance(QDialog* d) : QObject(d), d_(d) { d->installEventFilter(this); d->setWindowOpacity(0.0); }
    bool eventFilter(QObject* o, QEvent* e) override {
        if (o == d_ && e->type() == QEvent::Show && !done_) {
            done_ = true;
            QPoint end = d_->pos();
            d_->move(end + QPoint(0, 22));
            auto* g = new QParallelAnimationGroup(d_);
            auto* fade = new QPropertyAnimation(d_, "windowOpacity"); fade->setDuration(220); fade->setStartValue(0.0); fade->setEndValue(1.0); fade->setEasingCurve(QEasingCurve::OutCubic);
            auto* slide = new QPropertyAnimation(d_, "pos"); slide->setDuration(300); slide->setStartValue(end + QPoint(0, 22)); slide->setEndValue(end); slide->setEasingCurve(QEasingCurve::OutBack);
            g->addAnimation(fade); g->addAnimation(slide);
            g->start(QAbstractAnimation::DeleteWhenStopped);
        }
        return QObject::eventFilter(o, e);
    }
private:
    QDialog* d_; bool done_ = false;
};
void polishDialog(QDialog* d) { new DialogEntrance(d); }

QDialog* makeDialogBase(QWidget* parent, const QString& title, int width) {
    auto* d = new QDialog(parent); d->setWindowTitle(title); d->setMinimumWidth(width); d->setModal(true);
    d->setAttribute(Qt::WA_DeleteOnClose); polishDialog(d);
    return d;
}

// ------------------------------------------------------------------ Edit server
ServerEditDialog::ServerEditDialog(QWidget* parent, const QString& id) : QDialog(parent), id_(id) {
    setWindowTitle(L10n::t(id.isEmpty() ? "Add server" : "Edit server")); setMinimumWidth(520); setModal(true);
    setAttribute(Qt::WA_DeleteOnClose); polishDialog(this);
    ajk::Profile p;
    if (auto* e = Store::instance().find(id)) p = e->profile;
    name_ = new QLineEdit(QString::fromStdString(p.name)); address_ = new QLineEdit(QString::fromStdString(p.address));
    secret_ = new QLineEdit(QString::fromStdString(p.secret)); secret_->setEchoMode(QLineEdit::Password);
    path_ = new QLineEdit(QString::fromStdString(p.path)); host_ = new QLineEdit(QString::fromStdString(p.host));
    sni_ = new QLineEdit(QString::fromStdString(p.sni)); hostcdn_ = new QLineEdit(QString::fromStdString(p.hostcdn));
    proxy_ = new QLineEdit(QString::fromStdString(p.proxy));
    port_ = new QSpinBox; port_->setRange(1, 65535); port_->setValue(p.port); port_->setButtonSymbols(QAbstractSpinBox::NoButtons);
    type_ = new QComboBox; type_->addItem(L("WS"), "ws"); type_->addItem(L("XHTTP"), "xhttp"); type_->addItem(L("DNS"), "dns"); type_->addItem(L("DNS2"), "dns2");
    for (const char* t : {"grpc", "httpupgrade", "vaydns", "socks5", "v2ray"}) type_->addItem(t, t);     // same names as the phone
    dnsRec_ = new QComboBox; dnsRec_->addItem(L("TXT (default)"), "txt"); dnsRec_->addItem(L("DNSKEY (private)"), "dnskey"); dnsRec_->addItem(L("NULL (raw, fastest)"), "null");
    dnsRec_->setCurrentIndex(std::max(0, dnsRec_->findData(QString::fromStdString(p.dnsType))));
    resolver_ = new QLineEdit(QString::fromStdString(p.resolver)); resolver_->setPlaceholderText(L10n::t("custom DNS resolver: 1.1.1.1:53, tls://1.1.1.1:853 or https://dns.example/dns-query (VDNS)"));
    prevType_ = QString::fromStdString(p.type);
    type_->setCurrentIndex(std::max(0, type_->findData(QString::fromStdString(p.type))));
    security_ = new QComboBox; security_->addItem(L("None"), "none"); security_->addItem(L("TLS"), "tls");
    security_->setCurrentIndex(p.isTls() ? 1 : 0);
    insecure_ = new ToggleSwitch("Allow invalid certificate"); insecure_->setChecked(p.insecure);
    proxyOn_ = new ToggleSwitch("Proxy"); proxyOn_->setChecked(p.hasProxy());
    payload_ = new QPlainTextEdit(QString::fromStdString(p.payload)); payload_->setFixedHeight(96); payload_->setPlaceholderText(L10n::t("GET / HTTP/1.1[crlf]Host: [host][crlf]..."));
    error_ = mkLabel("", "error"); error_->hide();
    lastAddress_ = address_->text();

    auto* root = new QVBoxLayout(this); root->setContentsMargins(24, 22, 24, 20); root->setSpacing(12);
    root->addWidget(mkLabel(windowTitle(), "h2"));
    root->addWidget(field("Name", name_));
    auto* ap = new QHBoxLayout; ap->setSpacing(10);
    addrField_ = field("Address", address_); ap->addWidget(addrField_, 1); auto* pf = field("Port", port_); pf->setFixedWidth(100); ap->addWidget(pf);
    root->addLayout(ap);
    root->addWidget(field("Secret", secret_));
    auto* ts = new QHBoxLayout; ts->setSpacing(10);
    type_->setParent(this); type_->hide();
    family_ = new QComboBox; family_->addItems({"AJK", "DNS", "SOCKS5", "V2RAY"}); network_ = new QComboBox;
    auto nets = [this](int f) {
        network_->clear();
        if (f == 0) { network_->addItem(L("WS"), "ws"); network_->addItem(L("XHTTP"), "xhttp"); network_->addItem(L("gRPC"), "grpc"); network_->addItem(L("HTTPUPGRADE"), "httpupgrade"); }
        else if (f == 1) { network_->addItem(L("DNS"), "dns"); network_->addItem(L("DNS2"), "dns2"); network_->addItem(L("VDNS"), "vaydns"); }
    };
    auto pick = [this] {
        int f = family_->currentIndex();
        QString t = f == 2 ? "socks5" : f == 3 ? "v2ray" : network_->currentData().toString();
        netField_->setVisible(f < 2);
        type_->setCurrentIndex(type_->findData(t));
    };
    int fam = p.type == "socks5" ? 2 : p.type == "v2ray" ? 3 : (p.isDnsLike() || p.type == "vaydns") ? 1 : 0;
    family_->setCurrentIndex(fam); nets(fam);
    network_->setCurrentIndex(std::max(0, network_->findData(QString::fromStdString(p.type))));
    ts->addWidget(field("Transport", family_), 1); netField_ = field("Network", network_); netField_->setVisible(fam < 2); ts->addWidget(netField_, 1);
    connect(family_, &QComboBox::currentIndexChanged, this, [nets, pick](int f) { nets(f); pick(); });
    connect(network_, &QComboBox::currentIndexChanged, this, [pick] { pick(); }); ts->addWidget(field("Security", security_), 1);
    root->addLayout(ts);
    proto_ = new QComboBox; proto_->addItem(L("VLESS"), "vless"); proto_->addItem(L("VMESS"), "vmess");
    v2net_ = new QComboBox; v2net_->addItem(L("TCP"), "tcp"); v2net_->addItem(L("WS"), "ws"); v2net_->addItem(L("gRPC"), "grpc"); v2net_->addItem(L("HTTPUPGRADE"), "httpupgrade"); v2net_->addItem(L("XHTTP"), "xhttp");
    proto_->setCurrentIndex(std::max(0, proto_->findData(QString::fromStdString(p.proto))));
    v2net_->setCurrentIndex(std::max(0, v2net_->findData(QString::fromStdString(p.net))));
    v2Box_ = new QWidget; auto* vl = new QHBoxLayout(v2Box_); vl->setContentsMargins(0, 0, 0, 0); vl->setSpacing(10);
    vl->addWidget(field("Protocol", proto_), 1); vl->addWidget(field("Network", v2net_), 1); root->addWidget(v2Box_);
    pubkey_ = new QLineEdit(QString::fromStdString(p.pubkey)); pubkey_->setPlaceholderText(L10n::t("64 hex characters"));
    pubField_ = field("Server public key", pubkey_); root->addWidget(pubField_);
    auto* ph = new QHBoxLayout; ph->setSpacing(10);
    ph->addWidget(field("Path", path_), 1);
    hostLabel_ = nullptr;
    ph->addWidget(field("Host", host_), 1);
    root->addLayout(ph);
    dnsBox_ = new QWidget; auto* dl = new QVBoxLayout(dnsBox_); dl->setContentsMargins(0, 0, 0, 0); dl->setSpacing(10);
    dl->addWidget(field("DNS record", dnsRec_));
    customDns_ = new ToggleSwitch("Custom DNS resolver"); customDns_->setChecked(!p.resolver.empty());
    dl->addWidget(customDns_); dl->addWidget(resolver_);
    root->addWidget(dnsBox_);
    tlsBox_ = new QWidget; auto* tl = new QVBoxLayout(tlsBox_); tl->setContentsMargins(0, 0, 0, 0); tl->setSpacing(10);
    tl->addWidget(field("SNI (optional)", sni_)); tl->addWidget(insecure_);
    root->addWidget(tlsBox_);
    root->addWidget(proxyOn_);
    proxyBox_ = new QWidget; auto* pl = new QVBoxLayout(proxyBox_); pl->setContentsMargins(0, 0, 0, 0); pl->setSpacing(10);
    pl->addWidget(field("Proxy (host:port)", proxy_)); pl->addWidget(field("Payload", payload_)); pl->addWidget(field("CDN host (for [hostcdn])", hostcdn_));
    root->addWidget(proxyBox_);
    root->addWidget(error_);
    auto* bt = new QHBoxLayout; bt->addStretch();
    auto* cancel = mkBtn("Cancel"); auto* ok = mkBtn("Save", "primary"); bt->addWidget(cancel); bt->addWidget(ok);
    root->addLayout(bt);
    connect(cancel, &QPushButton::clicked, this, &QDialog::reject);
    connect(ok, &QPushButton::clicked, this, &ServerEditDialog::save);
    connect(type_, &QComboBox::currentIndexChanged, this, [this] {
        // keep the port sensible when the transport family changes (DNS = UDP/53, the others 80/443)
        QString t = type_->currentData().toString();
        bool nowDns = t == "dns" || t == "dns2" || t == "vaydns", wasDns = prevType_ == "dns" || prevType_ == "dns2" || prevType_ == "vaydns";
        if (nowDns && !wasDns && (port_->value() == 80 || port_->value() == 443)) port_->setValue(53);
        else if (!nowDns && wasDns && port_->value() == 53) port_->setValue(security_->currentData().toString() == "tls" ? 443 : 80);
        prevType_ = t;
        syncUi();
    });
    connect(security_, &QComboBox::currentIndexChanged, this, [this] { syncUi(); autoHost(); });
    connect(sni_, &QLineEdit::textChanged, this, [this] { autoHost(); });
    connect(host_, &QLineEdit::textEdited, this, [this] {      // host typed, SNI empty (or still the value filled from the host): SNI follows
        if (security_->currentData().toString() != "tls") return;
        QString h = host_->text().trimmed(), cur = sni_->text().trimmed(), last = sni_->property("autoHost").toString();
        if (h.isEmpty() || (!cur.isEmpty() && cur != last)) return;
        QSignalBlocker b(sni_); sni_->setText(h); sni_->setProperty("autoHost", h);
    });
    connect(customDns_, &QCheckBox::toggled, this, [this](bool on) { syncUi(); if (on) resolver_->setFocus(); });
    connect(proxyOn_, &QCheckBox::toggled, this, [this](bool on) {
        if (on && proxy_->text().trimmed().isEmpty()) {            // fill in the automatic proxy + payload from the address
            std::string a = address_->text().trimmed().toStdString();
            proxy_->setText(QString::fromStdString(ajk::Profile::autoProxy(a))); payload_->setPlainText(QString::fromStdString(ajk::Profile::autoPayload(a)));
        }
        syncUi();
    });
    connect(address_, &QLineEdit::textChanged, this, [this] { onAddressChanged(); });
    syncUi();
}

void ServerEditDialog::onAddressChanged() {
    // values that are still the automatic ones follow the address; hand-edited ones stay
    std::string oldA = lastAddress_.trimmed().toStdString(), newA = address_->text().trimmed().toStdString();
    if (proxyOn_->isChecked()) {
        if (proxy_->text().trimmed().toStdString() == ajk::Profile::autoProxy(oldA)) proxy_->setText(QString::fromStdString(ajk::Profile::autoProxy(newA)));
        if (payload_->toPlainText().trimmed().toStdString() == ajk::Profile::autoPayload(oldA)) payload_->setPlainText(QString::fromStdString(ajk::Profile::autoPayload(newA)));
    }
    lastAddress_ = address_->text();
}

// TLS + SNI typed and the host empty (or still the value filled in from the previous SNI): the host follows the SNI.
void ServerEditDialog::autoHost() {
    if (security_->currentData().toString() != "tls") return;
    QString sni = sni_->text().trimmed(), cur = host_->text().trimmed(), last = host_->property("autoSni").toString();
    if (sni.isEmpty() || (!cur.isEmpty() && cur != last)) return;
    host_->setText(sni); host_->setProperty("autoSni", sni);
}

void ServerEditDialog::syncUi() {
    QString t = type_->currentData().toString();
    bool dns = t == "dns" || t == "dns2" || t == "vaydns", dns2 = t == "dns2";
    {   // VDNS offers the extra record types of the phone (cname, ns, mx, srv, a, aaaa, caa); AJKDNS keeps txt / dnskey / null
        QString cur = dnsRec_->currentData().toString();
        bool vay = t == "vaydns";
        QStringList want = vay ? QStringList{"txt", "null", "cname", "ns", "mx", "srv", "a", "aaaa", "caa"} : QStringList{"txt", "dnskey", "null"};
        bool same = dnsRec_->count() == want.size();
        for (int i = 0; same && i < want.size(); i++) same = dnsRec_->itemData(i).toString() == want[i];
        if (!same) {
            QSignalBlocker b(dnsRec_); dnsRec_->clear();
            for (const QString& w : want) dnsRec_->addItem(L10n::t(w == "txt" ? "TXT (default)" : w == "null" ? "NULL (raw, fastest)" : w == "dnskey" ? "DNSKEY (private)" : w.toUpper()), w);
            int ix = dnsRec_->findData(cur); dnsRec_->setCurrentIndex(ix < 0 ? 0 : ix);
        }
    }
    v2Box_->setVisible(t == "v2ray"); pubField_->setVisible(t == "vaydns");
    if (t == "socks5" && security_->currentIndex() != 0) security_->setCurrentIndex(0);
    if (dns) { if (security_->currentIndex() != 0) security_->setCurrentIndex(0); }
    security_->setEnabled(!dns && t != "socks5");                                   // "DNS transport requires security None"
    bool tls = security_->currentData().toString() == "tls";
    tlsBox_->setVisible(tls);
    path_->parentWidget()->setVisible(!dns && t != "socks5");
    host_->parentWidget()->setVisible(t != "socks5");
    dnsBox_->setVisible(dns);
    bool customOn = customDns_->isChecked();
    customDns_->setVisible(t == "dns" || t == "vaydns");                            // custom DNS: dns only, not dns2
    resolver_->setVisible(t == "dns" || t == "vaydns");
    resolver_->setEnabled(customOn); resolver_->setStyleSheet(customOn ? QString() : "color: rgba(128,128,128,160);");
    // labels and hints change with the transport, same texts as the phone
    if (auto* l = addrField_->findChild<QLabel*>()) l->setText(L10n::t(dns2 ? "Server address" : t == "dns" ? "Resolver address" : "Address"));
    address_->setPlaceholderText(L10n::t(dns2 ? "server IP (dialled directly, e.g. 203.0.113.10)" : t == "dns" ? "DNS resolver (IP / domain, e.g. ipvps)" : "example.com"));
    host_->setPlaceholderText(L10n::t(dns2 ? "local tag, e.g. 4pfmxecr (not a domain, no NS needed)" : t == "dns" ? "t.example.com (NS delegated)" : "CDN / fronting"));
    if (auto* l = host_->parentWidget()->findChild<QLabel*>()) l->setText(L10n::t(dns2 ? "Tag" : t == "dns" ? "DNS zone" : "Host"));
    bool proxyOk = t == "ws" && !tls;
    proxyOn_->setVisible(proxyOk);
    if (!proxyOk) proxyOn_->setChecked(false);
    proxyBox_->setVisible(false);                                 // like the phone: only the Proxy on/off switch; proxy, payload and CDN host are filled from the address (a saved custom value is kept)
    adjustSize();
}

void ServerEditDialog::save() {
    try {
        ajk::Profile p;
        p.name = name_->text().trimmed().toStdString(); p.address = address_->text().trimmed().toStdString();
        p.port = port_->value(); p.secret = secret_->text().toStdString();
        p.type = type_->currentData().toString().toStdString(); p.security = security_->currentData().toString().toStdString();
        p.path = path_->text().trimmed().toStdString(); p.host = host_->text().trimmed().toStdString();
        p.sni = sni_->text().trimmed().toStdString(); p.insecure = insecure_->isChecked();
        if (proxyOn_->isChecked()) { p.proxy = proxy_->text().trimmed().toStdString(); p.payload = payload_->toPlainText().toStdString(); p.hostcdn = hostcdn_->text().trimmed().toStdString(); }
        p.dnsType = dnsRec_->currentData().toString().toStdString();
        p.proto = proto_->currentData().toString().toStdString(); p.net = v2net_->currentData().toString().toStdString();
        if (p.type == "vaydns") p.pubkey = pubkey_->text().trimmed().toStdString();
        p.resolver = ((p.type == "dns" || p.type == "vaydns") && customDns_->isChecked()) ? resolver_->text().trimmed().toStdString() : std::string();
        if (auto* e = Store::instance().find(id_)) { p.exp = e->profile.exp; p.bind = e->profile.bind; p.lock = e->profile.lock; p.notice = e->profile.notice; }
        p.validate();
        auto& st = Store::instance();
        if (auto* e = st.find(id_)) { e->profile = p; e->pingMs = ServerEntry::PING_NONE; savedId_ = id_; st.save(); emit st.changed(); }
        else savedId_ = st.add(p, true).id;
        accept();
    } catch (const std::exception& ex) { error_->setText(L10n::t(QString::fromUtf8(ex.what()))); error_->show(); }
}

// ------------------------------------------------------------------ Subscription
// Like the phone sheet: paste the URL, Import downloads and adds it at once as its own folder; saved subscriptions are listed below.
SubscriptionDialog::SubscriptionDialog(QWidget* parent) : QDialog(parent) {
    setWindowTitle(L10n::t("Import subscription")); setMinimumWidth(540); setModal(true); setAttribute(Qt::WA_DeleteOnClose); polishDialog(this);
    url_ = new QLineEdit; url_->setPlaceholderText(L10n::t("https://example.com/sub/…"));
    self_ = new ToggleSwitch("Allow self-signed certificate");
    status_ = mkLabel("", "muted"); status_->hide();
    fetchBtn_ = mkBtn("Import", "primary");
    auto* root = new QVBoxLayout(this); root->setContentsMargins(24, 22, 24, 20); root->setSpacing(12);
    root->addWidget(mkLabel("Import subscription", "h2"));
    root->addWidget(mkLabel("Paste the subscription URL from your provider. The folder name is taken from the subscription automatically.", "muted"));
    root->addWidget(url_);
    root->addWidget(self_);
    root->addWidget(mkLabel("For panels with their own HTTPS certificate. It is pinned on first use.", "muted"));
    root->addWidget(status_);
    list_ = new QWidget; new QVBoxLayout(list_); static_cast<QVBoxLayout*>(list_->layout())->setContentsMargins(0, 0, 0, 0);
    root->addWidget(list_);
    auto* bt = new QHBoxLayout; bt->addStretch();
    auto* close = mkBtn("Close"); auto* paste = mkBtn("Paste");
    bt->addWidget(close); bt->addWidget(paste); bt->addWidget(fetchBtn_); root->addLayout(bt);
    connect(close, &QPushButton::clicked, this, &QDialog::reject);
    connect(paste, &QPushButton::clicked, this, [this] {
        QString t = SubscriptionManager::urlIn(QApplication::clipboard()->text());
        if (t.isEmpty()) { status_->setProperty("role", "error"); status_->style()->polish(status_); status_->setText(L("Clipboard has no https:// URL")); status_->show(); return; }
        url_->setText(t); doFetch();                                  // paste = import right away
    });
    connect(fetchBtn_, &QPushButton::clicked, this, &SubscriptionDialog::doFetch);
    connect(url_, &QLineEdit::returnPressed, this, &SubscriptionDialog::doFetch);
    QString clip = SubscriptionManager::urlIn(QApplication::clipboard()->text());
    if (!clip.isEmpty()) url_->setText(clip);
    rebuildList();
}

void SubscriptionDialog::doFetch() {
    if (busy_) return;
    QString u = SubscriptionManager::validUrl(url_->text());
    auto setStatus = [this](const QString& t, bool err) { status_->setProperty("role", err ? "error" : "muted"); status_->style()->unpolish(status_); status_->style()->polish(status_); status_->setText(L10n::t(t)); status_->show(); };
    if (u.isEmpty()) { setStatus("Enter a valid https:// subscription URL (plain http:// is not allowed)", true); return; }
    busy_ = true; fetchBtn_->setText(L("Downloading…")); fetchBtn_->setEnabled(false); status_->hide();
    QPointer<SubscriptionDialog> self(this);
    SubscriptionManager::instance().preview(u, self_->isChecked(), [self, setStatus](SubPreview p) {
        if (!self) return;
        self->busy_ = false; self->fetchBtn_->setText(L("Import")); self->fetchBtn_->setEnabled(true);
        if (!p.error.isEmpty()) {
            if (p.sslTrust) self->self_->setChecked(true);                // offer the fix: just press Import again
            setStatus(p.error, true); return;
        }
        SubResult r = SubscriptionManager::instance().commit(p);     // added at once from the downloaded text, no second download
        if (!r.error.isEmpty()) { setStatus(r.error, true); return; }
        emit self->finishedWith(r.summary());
        self->accept();
    });
}

void SubscriptionDialog::rebuildList() {
    auto* l = static_cast<QVBoxLayout*>(list_->layout());
    while (QLayoutItem* it = l->takeAt(0)) { delete it->widget(); delete it; }
    auto& st = Store::instance();
    if (st.subs.isEmpty()) return;
    l->addWidget(mkLabel("Saved subscriptions", "muted"));
    for (const auto& s : st.subs) {
        auto* row = new QFrame; row->setObjectName("panel"); auto* h = new QHBoxLayout(row); h->setContentsMargins(14, 10, 10, 10);
        int n = 0; for (auto& e : st.servers) if (e.subId == s.id) n++;
        QString gname = st.group(s.groupId) ? st.group(s.groupId)->name : s.name;
        QString upd = L10n::t(s.lastOk <= 0 ? QString("never updated") : "updated " + QLocale::c().toString(QDateTime::fromSecsSinceEpoch(s.lastOk), "d MMM HH:mm"));
        QString html = "<b>" + Flags::toHtml(gname, 14) + "</b><br><span style='font-size:9pt'>" + L10n::t(n == 1 ? QString("1 server") : QString("%1 servers").arg(n)) + " · " + upd + "</span>";
        QString ex = SubscriptionManager::expiryLine(s);
        if (!ex.isEmpty()) {
            bool expired = s.expired || QDateTime::currentSecsSinceEpoch() >= s.expire;
            html += QString("<br><span style='font-size:9pt;%1'>%2</span>").arg(expired ? "color:#ef4444;" : "").arg(L10n::t(ex));
        }
        auto* lab = mkLabel(html); h->addWidget(lab, 1);
        auto* up = mkBtn("Update", "ghost"); auto* del = mkBtn("Delete", "danger");
        h->addWidget(up); h->addWidget(del); l->addWidget(row);
        QString id = s.id;
        connect(up, &QPushButton::clicked, this, [this, id, up] {
            up->setEnabled(false); QPointer<SubscriptionDialog> self(this);
            SubscriptionManager::instance().update(id, [self](SubResult) { if (self) self->rebuildList(); });
        });
        connect(del, &QPushButton::clicked, this, [this, id, gname, n] {
            if (!L10n::confirm(this, "Delete subscription?", QString("“%1” will be removed together with its %2 and its folder. This can’t be undone.").arg(gname).arg(n == 1 ? QString("1 server") : QString("%1 servers").arg(n)))) return;
            Store::instance().removeSubscription(id);
            emit finishedWith("Subscription deleted"); rebuildList();
        });
    }
}

// ------------------------------------------------------------------ Settings
SettingsDialog::SettingsDialog(QWidget* parent) : QDialog(parent) {
    setWindowTitle(L10n::t("Settings")); setMinimumWidth(500); setModal(true); setAttribute(Qt::WA_DeleteOnClose); polishDialog(this);
    auto& st = Store::instance();
    auto* port = new QSpinBox; port->setRange(1024, 65535); port->setValue(st.settings.localPort); port->setButtonSymbols(QAbstractSpinBox::NoButtons);
    auto* sys = new ToggleSwitch("Set Windows system proxy while connected"); sys->setChecked(st.settings.setSystemProxy);
    auto* tun = new ToggleSwitch("TUN mode: tunnel the whole PC (the app runs as administrator; Wintun + hev-socks5-tunnel)"); tun->setChecked(st.settings.tunMode);
    auto* boot = new ToggleSwitch("Start with Windows"); boot->setChecked(st.settings.startWithWindows);
    auto* mini = new ToggleSwitch("Start minimized to tray"); mini->setChecked(st.settings.startMinimized);
    auto* tray = new ToggleSwitch("Keep running in the tray when the window is closed"); tray->setChecked(st.settings.closeToTray);
    auto* autoc = new ToggleSwitch("Connect automatically on start"); autoc->setChecked(st.settings.autoConnect);
    // Congestion control: one row + compact picker, like the phone apps. Shown order -> value sent to the server
    // (0 server default, 1 BBR, 2 CUBIC, 3 BBR v2, 4 BBR v3).
    static const int kCcOrder[] = {0, 1, 3, 4, 2};
    const QList<ChoiceRow::Option> ccOpts = {
        {"Default", "Server's own setting"},
        {"BBR", "Best on lossy / mobile links"},
        {"BBR v2", "Stability and congestion handling"},
        {"BBR v3", "High speed, lower latency"},
        {"CUBIC", "Classic, steady on clean links"},
    };
    int ccSel = 1;
    for (int i = 0; i < 5; i++) if (kCcOrder[i] == st.settings.congestion) ccSel = i;
    auto* cc = new ChoiceRow("Congestion control", ccOpts, ccSel);
    auto* udp = new ToggleSwitch("UDP: games, voice calls and QUIC through the VPN"); udp->setChecked(st.settings.udp);
    auto* bypass = new QLineEdit(st.settings.bypass);
    connect(tun, &QCheckBox::toggled, this, [sys](bool on) { if (on) sys->setChecked(false); sys->setEnabled(!on); });     // TUN replaces the system proxy
    if (tun->isChecked()) { sys->setChecked(false); sys->setEnabled(false); }
    auto* root = new QVBoxLayout(this); root->setContentsMargins(24, 22, 24, 20); root->setSpacing(12);
    root->addWidget(mkLabel("Settings", "h2"));
    root->addWidget(field("Local proxy port (SOCKS5 + HTTP on 127.0.0.1)", port));
    root->addWidget(tun); root->addWidget(mkLabel("With TUN mode on, the Windows system proxy stays off: every app goes through the tunnel.", "muted")); root->addWidget(sys); root->addWidget(field("Addresses that skip the proxy", bypass));
    root->addWidget(cc);
    { auto* note = mkLabel("BBR v2 / v3 need a server kernel that has them; otherwise the server uses BBR.", "muted"); note->setStyleSheet("font-size: 8.5pt;"); root->addWidget(note); }
    root->addWidget(udp);
    { auto* note = mkLabel("Off: only DNS goes over UDP; games and calls that need UDP stop working. Games need TUN mode (they ignore the system proxy).", "muted");
      note->setWordWrap(true); note->setStyleSheet("font-size: 8.5pt;"); root->addWidget(note); }
    root->addWidget(boot); root->addWidget(mini); root->addWidget(tray); root->addWidget(autoc);
    auto* bt = new QHBoxLayout; bt->addStretch(); auto* cancel = mkBtn("Cancel"); auto* ok = mkBtn("Save", "primary"); bt->addWidget(cancel); bt->addWidget(ok); root->addLayout(bt);
    connect(cancel, &QPushButton::clicked, this, &QDialog::reject);
    connect(ok, &QPushButton::clicked, this, [=] {
        auto& s = Store::instance();
        s.settings.localPort = port->value(); s.settings.tunMode = tun->isChecked(); s.settings.setSystemProxy = !s.settings.tunMode && sys->isChecked(); s.settings.startWithWindows = boot->isChecked();
        s.settings.startMinimized = mini->isChecked(); s.settings.closeToTray = tray->isChecked(); s.settings.autoConnect = autoc->isChecked();
        s.settings.congestion = kCcOrder[std::clamp(cc->selected(), 0, 4)]; s.settings.bypass = bypass->text().trimmed();
        s.settings.mux = false;                            // no mux (one tunnel per connection)
        s.settings.udp = udp->isChecked(); s.settings.quic = s.settings.udp;   // UDP on: QUIC (UDP 443) goes through too
        VpnController::instance().applyUdp(s.settings.udp);   // connected: takes effect at once
        SysProxy::setStartWithWindows(s.settings.startWithWindows, QApplication::applicationFilePath());
        s.save(); accept();
    });
}

// ------------------------------------------------------------------ Theme picker
namespace {
class Swatch : public QWidget {
public:
    Swatch(const Palette& p, bool sel, QWidget* parent) : QWidget(parent), p_(p), sel_(sel) { setFixedSize(132, 78); setCursor(Qt::PointingHandCursor); }
    std::function<void()> onClick;
protected:
    void mousePressEvent(QMouseEvent*) override { if (onClick) onClick(); }
    void paintEvent(QPaintEvent*) override {
        QPainter g(this); g.setRenderHint(QPainter::Antialiasing);
        QRectF r = QRectF(rect()).adjusted(2, 2, -2, -2);
        g.setBrush(p_.bg); g.setPen(QPen(sel_ ? p_.a : QColor(128, 128, 128, 70), sel_ ? 2.5 : 1)); g.drawRoundedRect(r, 14, 14);
        QLinearGradient gr(r.left() + 12, r.top() + 12, r.right() - 12, r.top() + 12); gr.setColorAt(0, p_.a); gr.setColorAt(1, p_.b);
        g.setPen(Qt::NoPen); g.setBrush(gr); g.drawRoundedRect(QRectF(r.left() + 12, r.top() + 12, r.width() - 24, 20), 8, 8);
        g.setBrush(p_.card); g.drawRoundedRect(QRectF(r.left() + 12, r.top() + 38, r.width() - 24, 12), 6, 6);
        g.setPen(p_.tx); QFont f = font(); f.setPointSizeF(8.5); f.setBold(true); g.setFont(f);
        g.drawText(QRectF(r.left() + 12, r.bottom() - 22, r.width() - 24, 18), Qt::AlignLeft | Qt::AlignVCenter, L10n::theme(p_.name) + (sel_ ? "  ✓" : ""));
    }
private:
    Palette p_; bool sel_;
};
}

ThemeDialog::ThemeDialog(QWidget* parent) : QDialog(parent) {
    setWindowTitle(L10n::t("Theme")); setModal(true); setAttribute(Qt::WA_DeleteOnClose); polishDialog(this);
    auto* root = new QVBoxLayout(this); root->setContentsMargins(24, 22, 24, 20); root->setSpacing(14);
    root->addWidget(mkLabel("Theme", "h2"));
    auto* grid = new QGridLayout; grid->setSpacing(12);
    int i = 0; QList<Swatch*> all;
    for (const auto& p : Themes::instance().all()) {
        auto* s = new Swatch(p, p.id == Themes::instance().selectedId(), this);
        QString id = p.id;
        s->onClick = [this, id] { Themes::instance().select(id); QTimer::singleShot(120, this, &QDialog::accept); };
        grid->addWidget(s, i / 4, i % 4); i++;
    }
    root->addLayout(grid);
    auto* close = mkBtn("Close"); connect(close, &QPushButton::clicked, this, &QDialog::reject);
    auto* bt = new QHBoxLayout; bt->addStretch(); bt->addWidget(close); root->addLayout(bt);
}

// ------------------------------------------------------------------ Language
LanguageDialog::LanguageDialog(QWidget* parent) : QDialog(parent) {
    setWindowTitle(L("Language")); setModal(true); setMinimumWidth(320); setAttribute(Qt::WA_DeleteOnClose); polishDialog(this);
    auto* root = new QVBoxLayout(this); root->setContentsMargins(22, 20, 22, 22); root->setSpacing(12);
    root->addWidget(mkLabel("Language", "h2"));
    auto* box = new QFrame; box->setObjectName("soft"); auto* v = new QVBoxLayout(box); v->setContentsMargins(6, 6, 6, 6); v->setSpacing(4);
    for (bool km : {true, false}) {
        auto* row = new LangRow(km, true);
        connect(row, &QAbstractButton::clicked, this, [this, km] { L10n::setKhmer(km); accept(); });
        v->addWidget(row);
    }
    root->addWidget(box);
}

// ------------------------------------------------------------------ About / Share
AboutDialog::AboutDialog(QWidget* parent) : QDialog(parent) {
    setWindowTitle(L10n::t("About")); setMinimumWidth(460); setModal(true); setAttribute(Qt::WA_DeleteOnClose); polishDialog(this);
    auto* root = new QVBoxLayout(this); root->setContentsMargins(26, 24, 26, 20); root->setSpacing(10);
    root->addWidget(mkLabel("AJKVPN for Windows", "title"));
    root->addWidget(mkLabel("Version 1.3.6 · client for the AJK protocol (ajk:// links)", "muted"));
    root->addWidget(mkLabel("Connects through your AJK server over WS, XHTTP, DNS or DNS2 (+ TLS, + HTTP proxy/payload), as a local SOCKS5/HTTP proxy or for the whole PC (TUN mode). Locked links (ajk://L1. / ajk://L2.) and subscription locks work like on the phone. Not audited; do not rely on it where your safety depends on it.", ""));
    root->addWidget(new HwidCard(Store::instance().deviceUuid));
    auto* docs = mkBtn("Developer docs — own subscription script, device limit, expiry, expired text, lock encryption", "ghost");
    connect(docs, &QPushButton::clicked, this, [this] { (new DocsDialog(this))->show(); });
    root->addWidget(docs);
    root->addWidget(mkLabel("Flag icons: Twemoji © Twitter and contributors (CC-BY 4.0)", "muted"));
    auto* close = mkBtn("Close", "primary"); connect(close, &QPushButton::clicked, this, &QDialog::accept);
    auto* bt = new QHBoxLayout; bt->addStretch(); bt->addWidget(close); root->addLayout(bt);
}

// The developer docs (with the PHP example): the same text file as the phone app, a Qt resource here.
DocsDialog::DocsDialog(QWidget* parent) : QDialog(parent) {
    setWindowTitle(L10n::t("Subscription docs")); setModal(true); setAttribute(Qt::WA_DeleteOnClose); polishDialog(this); resize(760, 640);
    QFile f(":/docs/subscription_docs.txt");
    QString text = f.open(QIODevice::ReadOnly) ? QString::fromUtf8(f.readAll()) : L("Subscription docs are not available.");
    auto* root = new QVBoxLayout(this); root->setContentsMargins(24, 22, 24, 20); root->setSpacing(12);
    root->addWidget(mkLabel("Subscription docs", "h2"));
    auto* box = new QPlainTextEdit(text); box->setReadOnly(true); box->setLineWrapMode(QPlainTextEdit::NoWrap);
    QFont mono = QFontDatabase::systemFont(QFontDatabase::FixedFont); mono.setPointSizeF(9.5); box->setFont(mono);
    root->addWidget(box, 1);
    auto* close = mkBtn("Close"); auto* copy = mkBtn("Copy", "primary");
    connect(close, &QPushButton::clicked, this, &QDialog::reject);
    connect(copy, &QPushButton::clicked, this, [text, copy] { QApplication::clipboard()->setText(text); copy->setText(L("Copied")); });
    auto* bt = new QHBoxLayout; bt->addStretch(); bt->addWidget(close); bt->addWidget(copy); root->addLayout(bt);
}

// Same options as the phone's share sheet: Lock (receiver sees only name, expiry date and UID), UUID lock, Expire date.
ShareDialog::ShareDialog(QWidget* parent, const ajk::Profile& profile) : QDialog(parent), profile_(profile) {
    setWindowTitle(L10n::t("Share server")); setMinimumWidth(540); setModal(true); setAttribute(Qt::WA_DeleteOnClose); polishDialog(this);
    auto* root = new QVBoxLayout(this); root->setContentsMargins(24, 22, 24, 20); root->setSpacing(12);
    root->addWidget(mkLabel("Share server", "h2"));
    // QR code of the link below (scan it with AJKVPN on a phone): white card so every scanner reads it, also in dark themes
    qr_ = new QLabel; qr_->setAlignment(Qt::AlignCenter); qr_->setFixedSize(260, 260);
    qr_->setStyleSheet("background:#ffffff; border-radius:16px;");
    root->addWidget(qr_, 0, Qt::AlignHCenter);
    box_ = new QPlainTextEdit; box_->setReadOnly(true); box_->setFixedHeight(110);
    QFont mono = QFontDatabase::systemFont(QFontDatabase::FixedFont); mono.setPointSizeF(9.5); box_->setFont(mono);
    root->addWidget(box_);
    lock_ = new ToggleSwitch("Lock — receiver sees only name, expiry date and UID");
    uuidOn_ = new ToggleSwitch("UUID lock — only this device UUID can import (off = any device)");
    expOn_ = new ToggleSwitch("Expire date — link stops working after the time you set");
    uuid_ = new QLineEdit; uuid_->setPlaceholderText(L10n::t("AJK-XXXX-XXXX-XXXX-XXXX")); uuid_->setFont(mono);
    // amount: round - / + buttons around the number (the default spin arrows looked bad); unit: pills like the phone's segmented control
    amount_ = new QSpinBox; amount_->setRange(0, 100000); amount_->setValue(30); amount_->setButtonSymbols(QAbstractSpinBox::NoButtons);
    amount_->setAlignment(Qt::AlignCenter); amount_->setFixedWidth(90);
    auto roundBtn = [](const QString& t) { auto* b = new QPushButton(t); b->setProperty("kind", "chip"); b->setCursor(Qt::PointingHandCursor); b->setFixedSize(38, 38); b->setStyleSheet("padding:0; border-radius:19px; font-size:15pt; font-weight:700;"); b->setAutoRepeat(true); b->setAutoRepeatInterval(60); return b; };
    auto* minus = roundBtn("−"); auto* plus = roundBtn("+");
    connect(minus, &QPushButton::clicked, this, [this] { amount_->setValue(amount_->value() - 1); });
    connect(plus, &QPushButton::clicked, this, [this] { amount_->setValue(amount_->value() + 1); });
    unitGroup_ = new QButtonGroup(this);
    expBox_ = new QWidget; auto* ev = new QVBoxLayout(expBox_); ev->setContentsMargins(0, 0, 0, 0); ev->setSpacing(8);
    auto* eh = new QHBoxLayout; eh->setSpacing(8); eh->addWidget(minus); eh->addWidget(amount_); eh->addWidget(plus); eh->addStretch(); ev->addLayout(eh);
    auto* uh = new QHBoxLayout; uh->setSpacing(8);
    const char* names[4] = {"Min", "Hour", "Day", "Month"};   // translated below
    for (int i = 0; i < 4; i++) { auto* b = new QPushButton(L(names[i])); b->setProperty("kind", "chip"); b->setCheckable(true); b->setCursor(Qt::PointingHandCursor); b->setChecked(i == 2); unitGroup_->addButton(b, i); uh->addWidget(b); }
    uh->addStretch(); ev->addLayout(uh);
    root->addWidget(lock_); root->addWidget(uuidOn_); root->addWidget(uuid_); root->addWidget(expOn_); root->addWidget(expBox_);
    auto* close = mkBtn("Close"); auto* copy = mkBtn("Copy link", "primary");
    auto* saveQr = mkBtn("Save QR"); auto* copyQr = mkBtn("Copy QR");
    auto* bt = new QHBoxLayout; bt->addWidget(saveQr); bt->addWidget(copyQr); bt->addStretch(); bt->addWidget(close); bt->addWidget(copy); root->addLayout(bt);
    connect(copyQr, &QPushButton::clicked, this, [this] {
        QImage img = qr::encode(link_, 10, 3);
        if (img.isNull()) return;
        QApplication::clipboard()->setImage(img);
        copyQrDone_ = true; rebuild();
    });
    connect(saveQr, &QPushButton::clicked, this, [this] {
        QImage img = qr::encode(link_, 12, 3);
        if (img.isNull()) return;
        QString name = QString::fromStdString(profile_.name).trimmed();
        name.replace(QRegularExpression("[\\\\/:*?\"<>|]+"), " ");
        if (name.isEmpty()) name = "AJKVPN";
        QString f = QFileDialog::getSaveFileName(this, L("Save QR code"), QStandardPaths::writableLocation(QStandardPaths::PicturesLocation) + "/" + name + " QR.png", L("PNG picture") + " (*.png)");
        if (!f.isEmpty()) img.save(f, "PNG");
    });
    connect(close, &QPushButton::clicked, this, &QDialog::reject);
    connect(copy, &QPushButton::clicked, this, [this] { QApplication::clipboard()->setText(link_); accept(); });
    auto upd = [this] { rebuild(); };
    connect(lock_, &QCheckBox::toggled, this, upd); connect(uuidOn_, &QCheckBox::toggled, this, upd); connect(expOn_, &QCheckBox::toggled, this, upd);
    connect(uuid_, &QLineEdit::textChanged, this, upd);
    connect(amount_, QOverload<int>::of(&QSpinBox::valueChanged), this, upd);
    connect(unitGroup_, &QButtonGroup::idClicked, this, upd);
    rebuild();
}

void ShareDialog::rebuild() {
    uuidOn_->setVisible(lock_->isChecked());
    uuid_->setVisible(lock_->isChecked() && uuidOn_->isChecked());
    expBox_->setVisible(expOn_->isChecked());
    ajk::Profile q = profile_;
    q.lock = lock_->isChecked();
    QString u = uuid_->text().trimmed().toUpper();
    q.bind = (q.lock && uuidOn_->isChecked() && QRegularExpression("^AJK(-[A-Z2-9]{4}){4}$").match(u).hasMatch()) ? u.toStdString() : std::string();   // off = any device can import
    static const qint64 unitSecs[4] = {60, 3600, 86400, 30 * 86400};
    q.exp = (expOn_->isChecked() && amount_->value() > 0) ? QDateTime::currentSecsSinceEpoch() + (qint64)amount_->value() * unitSecs[std::max(0, unitGroup_->checkedId())] : 0;
    try { link_ = QString::fromStdString(q.toShareLink()); } catch (const std::exception& e) { link_ = QString("cannot lock link: ") + e.what(); }   // locked = encrypted ajk://L1.…
    box_->setPlainText(link_);
    QImage img = link_.startsWith("cannot") ? QImage() : qr::encode(link_, 8, 2);
    if (img.isNull()) { qr_->setPixmap(QPixmap()); qr_->setText(L("Link too long for a QR code")); qr_->setStyleSheet("background:#ffffff; border-radius:16px; color:#555;"); }
    else {
        qr_->setText(QString());
        qr_->setPixmap(QPixmap::fromImage(img.scaled(236, 236, Qt::KeepAspectRatio, Qt::FastTransformation)));   // Fast: sharp squares
    }
    if (copyQrDone_) { qr_->setToolTip(L("QR copied: paste it into a chat")); copyQrDone_ = false; }
    adjustSize();
}
