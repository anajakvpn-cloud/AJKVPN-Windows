#include "mainwindow.h"
#include "l10n.h"
#include "flags.h"
#include "dialogs.h"
#include "qr.h"
#include "subscription.h"
#include "sysproxy.h"
#include "vpncontroller.h"
#include <QAction>
#include <QApplication>
#include <QClipboard>
#include <QCloseEvent>
#include <QDateTime>
#include <QHBoxLayout>
#include <QInputDialog>
#include <QMenu>
#include <QMessageBox>
#include <QPainter>
#include <QPixmap>
#include <QScrollBar>
#include <QScrollArea>
#include <QStyle>
#include <QGraphicsOpacityEffect>
#include <QPropertyAnimation>
#include <QTimer>
#include <QVBoxLayout>
#include <memory>

static QLabel* lbl(const QString& t, const char* role = nullptr) { auto* l = new QLabel(t); if (role) l->setProperty("role", role); return l; }
static QString fmtSpeed(double b) { return b < 1024 ? QString("%1 B/s").arg(b, 0, 'f', 0) : b < 1048576 ? QString("%1 KB/s").arg(b / 1024, 0, 'f', 1) : QString("%1 MB/s").arg(b / 1048576, 0, 'f', 2); }
static QString fmtBytes(double b) { return b < 1024 ? QString("%1 B").arg(b, 0, 'f', 0) : b < 1048576 ? QString("%1 KB").arg(b / 1024, 0, 'f', 1) : b < 1073741824 ? QString("%1 MB").arg(b / 1048576, 0, 'f', 1) : QString("%1 GB").arg(b / 1073741824, 0, 'f', 2); }

// A widget that keeps its English text, so a language change can re-fill it.
template <class W> static W* tr_(W* w, const char* en) { w->setProperty("en", QString(en)); w->setText(L(en)); return w; }

static QIcon appIcon() { return QIcon(":/icons/ajkvpn.png"); }

// Tray icon for a VPN state: the logo, plus a dot at the bottom right - green connected, amber connecting, red error.
// Off: the plain logo. Built at the sizes Windows asks for (100 % to 300 % display scaling).
static QIcon trayIcon(int state) {
    static QIcon cache[4];
    if (state < 0 || state > 3) state = 0;
    if (!cache[state].isNull()) return cache[state];
    const QPixmap base(":/icons/ajkvpn.png");
    QIcon icon;
    for (int sz : {16, 20, 24, 32, 40, 48, 64}) {
        QPixmap pm(sz, sz);
        pm.fill(Qt::transparent);
        QPainter p(&pm);
        p.setRenderHint(QPainter::Antialiasing); p.setRenderHint(QPainter::SmoothPixmapTransform);
        p.drawPixmap(QRect(0, 0, sz, sz), base);
        if (state != VpnController::Idle) {
            QColor c = state == VpnController::Connected ? QColor("#22C55E") : state == VpnController::Connecting ? QColor("#F59E0B") : QColor("#EF4444");
            const qreal d = sz * 0.50, ring = qMax<qreal>(1.0, sz / 14.0);
            QRectF r(sz - d - 0.5, sz - d - 0.5, d, d);
            p.setPen(Qt::NoPen);
            p.setBrush(Qt::white); p.drawEllipse(r);                                  // white ring: visible on dark and light taskbars
            p.setBrush(c); p.drawEllipse(r.adjusted(ring, ring, -ring, -ring));
        }
        p.end();
        icon.addPixmap(pm);
    }
    cache[state] = icon;
    return icon;
}

MainWindow::MainWindow() {
    setWindowTitle("AJKVPN"); setWindowIcon(appIcon()); resize(1120, 720); setMinimumSize(820, 640);
    buildUi();
    auto& th = Themes::instance();
    connect(&th, &Themes::changed, this, [this] { applyTheme(); });
    applyTheme();
    connect(&L10n::events(), &L10n::Signals::changed, this, [this] { retranslate(); });
    auto& st = Store::instance(); auto& vpn = VpnController::instance();
    connect(&st, &Store::changed, this, [this] { refresh(); });
    connect(&vpn, &VpnController::stateChanged, this, [this] {
        auto& v = VpnController::instance();
        power_->setMode(v.state() == VpnController::Connected ? ConnectButton::On : v.state() == VpnController::Connecting ? ConnectButton::Busy : ConnectButton::Off);
        for (auto* c : grid_->live()) c->setActive(c->id() == v.activeId() && v.state() == VpnController::Connected);
        renderStatus();
        logo_->setAngry(v.state() == VpnController::Error);
        trayToggle_->setText(L(v.state() == VpnController::Idle || v.state() == VpnController::Error ? "Connect" : "Disconnect"));
        updateTray();
        if (v.state() == VpnController::Error) showToast(v.error());
    });
    connect(&vpn, &VpnController::statsUpdated, this, [this] { renderStatus(); });
    connect(&vpn, &VpnController::pingChanged, this, [this](const QString& id) { if (auto* c = grid_->card(id)) if (auto* e = Store::instance().find(id)) c->setPing(e->pingMs); });
    testSpin_ = new QTimer(this); testSpin_->setInterval(30);
    connect(testSpin_, &QTimer::timeout, this, [this] { testBtn_->setIcon(spinnerIcon(Themes::instance().current().a)); });
    connect(&vpn, &VpnController::batchChanged, this, [this](bool running) {
        if (running) { testSpin_->start(); testBtn_->setIcon(spinnerIcon(Themes::instance().current().a)); }
        else { testSpin_->stop(); testBtn_->setIcon(navIcon("bolt", Themes::instance().current().a)); }
    });
    connect(&vpn, &VpnController::message, this, [this](const QString& m) { showToast(m); });
    connect(&SubscriptionManager::instance(), &SubscriptionManager::updated, this, [this](const QString&, const QString& m) { refresh(); if (!m.isEmpty()) showToast(m); });

    connect(&SubscriptionManager::instance(), &SubscriptionManager::busyChanged, this, [this] { applyList(); });

    // tray
    tray_ = new QSystemTrayIcon(appIcon(), this);
    auto* menu = new QMenu(this);
    auto* show = menu->addAction(L("Open AJKVPN")); trayShow_ = show; connect(show, &QAction::triggered, this, [this] { showNormal(); raise(); activateWindow(); });
    trayToggle_ = menu->addAction(L("Connect")); connect(trayToggle_, &QAction::triggered, this, [] { VpnController::instance().toggle(); });
    menu->addSeparator();
    auto* q = menu->addAction(L("Quit")); trayQuit_ = q; connect(q, &QAction::triggered, this, [this] { quit(); });
    tray_->setContextMenu(menu); tray_->setToolTip("AJKVPN");
    connect(tray_, &QSystemTrayIcon::activated, this, [this](QSystemTrayIcon::ActivationReason r) { if (r == QSystemTrayIcon::Trigger || r == QSystemTrayIcon::DoubleClick) { showNormal(); raise(); activateWindow(); } });
    tray_->show();
    updateTray();
    // Windows lost the icon (explorer restarted, taskbar not ready at login): add it again. geometry() is empty when
    // Windows does not have the icon. At most once a minute (an icon hidden under "^" can also report empty).
    auto* trayCheck = new QTimer(this); trayCheck->setInterval(10000);
    connect(trayCheck, &QTimer::timeout, this, [this] {
        if (!QSystemTrayIcon::isSystemTrayAvailable()) return;
        const qint64 now = QDateTime::currentMSecsSinceEpoch();
        if ((!tray_->isVisible() || tray_->geometry().isEmpty()) && now - trayReAdded_ > 60000) {
            trayReAdded_ = now;
            tray_->hide(); tray_->show(); updateTray();
        }
    });
    trayCheck->start();
    // started with Windows: the taskbar may not be up yet, then the icon never appeared. Try again for 2 minutes.
    if (!QSystemTrayIcon::isSystemTrayAvailable()) {
        auto* retry = new QTimer(this); retry->setInterval(2000);
        auto tries = std::make_shared<int>(0);
        connect(retry, &QTimer::timeout, this, [this, retry, tries] {
            if (QSystemTrayIcon::isSystemTrayAvailable() || ++*tries > 60) { tray_->hide(); tray_->show(); updateTray(); retry->deleteLater(); }
        });
        retry->start();
    }

    auto* clipTimer = new QTimer(this); clipTimer->setInterval(1500);
    connect(clipTimer, &QTimer::timeout, this, [this] { if (isActiveWindow()) checkClipboard(); });
    clipTimer->start();
    connect(qApp, &QApplication::applicationStateChanged, this, [this](Qt::ApplicationState s) { if (s == Qt::ApplicationActive) checkClipboard(); });
    retranslate();
    refresh(true);
}

QPushButton* MainWindow::nav(const QString& text, std::function<void()> fn, const QString& icon) {
    auto* b = new QPushButton("  " + L10n::t(text)); b->setProperty("en", text); b->setProperty("nav", true); b->setProperty("icon_name", icon); b->setIconSize(QSize(22, 22));
    b->setIcon(navIcon(icon, Themes::instance().current().a)); b->setProperty("kind", "nav"); b->setCursor(Qt::PointingHandCursor);
    connect(b, &QPushButton::clicked, this, [fn] { fn(); });
    navButtons_.append(b);
    return b;
}

void MainWindow::buildUi() {
    auto* root = new QWidget; root->setObjectName("root"); setCentralWidget(root);
    auto* h = new QHBoxLayout(root); h->setContentsMargins(0, 0, 0, 0); h->setSpacing(0);

    // ---- sidebar (the phone's drawer)
    auto* side = new QFrame; side->setObjectName("sidebar"); side->setFixedWidth(250);
    auto* sv = new QVBoxLayout(side); sv->setContentsMargins(16, 22, 16, 16); sv->setSpacing(2);
    auto* brand = new QHBoxLayout; brand->setSpacing(12);
    logo_ = new LogoWidget;
    auto* bt = new QVBoxLayout; bt->setSpacing(0); bt->addWidget(lbl("AJKVPN", "h2")); bt->addWidget(tr_(lbl("", "muted"), "AJK protocol client"));
    brand->addWidget(logo_); brand->addLayout(bt); brand->addStretch();
    sv->addLayout(brand); sv->addSpacing(18);
    sv->addWidget(nav("Servers", [this] { Store::instance().currentGroup.clear(); Store::instance().saveSoon(); rebuildChips(); refresh(true); }, "servers"));
    sv->addWidget(nav("Add server", [this] { editServer(QString()); }, "add"));
    sv->addWidget(nav("Import from clipboard", [this] { importClipboard(); }, "clipboard"));
    sv->addWidget(nav("Scan QR code", [this] { scanQr(); }, "qr"));
    sv->addWidget(nav("Import subscription URL", [this] { auto* d = new SubscriptionDialog(this); connect(d, &SubscriptionDialog::finishedWith, this, [this](const QString& m) { refresh(true); showToast(m); }); d->show(); }, "globe"));
    sv->addWidget(nav("New group", [this] { createGroup(); }, "folder"));
    sv->addWidget(nav("Test all latency", [this] { testAllPings(); }, "bolt"));
    testBtn_ = navButtons_.last();
    sv->addStretch();
    sv->addWidget(new HwidCard(Store::instance().deviceUuid)); sv->addSpacing(8);
    langRow_ = new LangRow(L10n::khmer(), false);
    connect(langRow_, &QAbstractButton::clicked, this, [this] { (new LanguageDialog(this))->show(); });
    sv->addWidget(langRow_);
    sv->addWidget(nav("Theme", [this] { (new ThemeDialog(this))->show(); }, "palette"));
    sv->addWidget(nav("Settings", [this] { auto* d = new SettingsDialog(this); connect(d, &QDialog::accepted, this, [this] { showToast("Saved · reconnect to apply"); }); d->show(); }, "sliders"));
    sv->addWidget(nav("About", [this] { (new AboutDialog(this))->show(); }, "info"));
    h->addWidget(side);

    // ---- right column
    auto* right = new QWidget; right->setObjectName("content"); auto* rv = new QVBoxLayout(right); rv->setContentsMargins(0, 0, 0, 0); rv->setSpacing(0);
    auto* head = new QWidget; auto* hh = new QHBoxLayout(head); hh->setContentsMargins(28, 22, 28, 8); hh->setSpacing(10);
    auto* tcol = new QVBoxLayout; tcol->setSpacing(0); title_ = lbl("Servers", "title"); statusLabel_ = lbl("", "muted"); tcol->addWidget(title_); tcol->addWidget(statusLabel_);
    hh->addLayout(tcol); hh->addStretch();
    search_ = new QLineEdit; search_->setProperty("enPh", "Search servers"); search_->setFixedWidth(240); search_->setClearButtonEnabled(true);
    connect(search_, &QLineEdit::textChanged, this, [this] { applyList(); });
    hh->addWidget(search_);
    auto* paste = new QPushButton; tr_(paste, "Paste"); paste->setCursor(Qt::PointingHandCursor); connect(paste, &QPushButton::clicked, this, [this] { importClipboard(); });
    auto* add = new QPushButton; tr_(add, "+ Add"); add->setProperty("kind", "primary"); add->setCursor(Qt::PointingHandCursor); connect(add, &QPushButton::clicked, this, [this] { editServer(QString()); });
    auto* grp = new QPushButton; tr_(grp, "New group"); grp->setCursor(Qt::PointingHandCursor); connect(grp, &QPushButton::clicked, this, [this] { createGroup(); });
    auto* scanB = new QPushButton; tr_(scanB, "Scan QR"); scanB->setCursor(Qt::PointingHandCursor); connect(scanB, &QPushButton::clicked, this, [this] { scanQr(); });
    hh->addWidget(paste); hh->addWidget(scanB); hh->addWidget(grp); hh->addWidget(add);
    rv->addWidget(head);

    clipBanner_ = new QFrame; clipBanner_->setObjectName("panel"); auto* cb = new QHBoxLayout(clipBanner_); cb->setContentsMargins(16, 10, 10, 10);
    clipText_ = lbl(""); auto* ci = new QPushButton; tr_(ci, "Import"); ci->setProperty("kind", "primary"); auto* cx = new QPushButton; tr_(cx, "Dismiss"); cx->setProperty("kind", "ghost");
    cb->addWidget(clipText_, 1); cb->addWidget(cx); cb->addWidget(ci);
    connect(ci, &QPushButton::clicked, this, [this] { importClipboard(true); });
    connect(cx, &QPushButton::clicked, this, [this] { clipBanner_->hide(); });
    auto* cbw = new QWidget; auto* cbl = new QVBoxLayout(cbw); cbl->setContentsMargins(28, 4, 28, 4); cbl->addWidget(clipBanner_); clipBanner_->hide();
    rv->addWidget(cbw);

    chipBar_ = new QScrollArea; static_cast<QScrollArea*>(chipBar_)->setWidgetResizable(true); static_cast<QScrollArea*>(chipBar_)->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    static_cast<QScrollArea*>(chipBar_)->setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff); chipBar_->setFixedHeight(50);
    chipHost_ = new QWidget; chipHost_->setObjectName("content"); new QHBoxLayout(chipHost_);
    static_cast<QScrollArea*>(chipBar_)->setWidget(chipHost_); chipBar_->hide();
    auto* cw = new QWidget; auto* cl = new QVBoxLayout(cw); cl->setContentsMargins(28, 0, 28, 0); cl->addWidget(chipBar_); rv->addWidget(cw);
    subInfo_ = lbl("", "muted");
    subUpdate_ = new SpinButton; subUpdate_->hide(); connect(subUpdate_, &QAbstractButton::clicked, this, [this] { updateSub(folderSub_); });
    auto* sr = new QHBoxLayout; sr->setContentsMargins(32, 2, 28, 2); sr->addWidget(subInfo_, 1); sr->addWidget(subUpdate_, 0, Qt::AlignRight); rv->addLayout(sr);
    subInfo_->hide();

    stack_ = new QStackedWidget;
    scroll_ = new QScrollArea; scroll_->setWidgetResizable(true); scroll_->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    listHost_ = new QWidget; listHost_->setObjectName("content"); auto* lv = new QVBoxLayout(listHost_); lv->setContentsMargins(28, 8, 28, 24);
    grid_ = new CardGrid(listHost_); lv->addWidget(grid_); lv->addStretch();
    grid_->setHandlers([this](QWidget* p) { return makeCard(p); }, [this](ServerCard* c, const QString& id) { bindCard(c, id); });
    // only the cards on screen exist: tell the grid what part of it is visible (on scroll and on resize)
    syncViewport_ = [this] {
        int top = scroll_->verticalScrollBar()->value() - grid_->mapTo(listHost_, QPoint(0, 0)).y();
        grid_->setViewport(top, scroll_->viewport()->height());
    };
    scroll_->setWidget(listHost_); stack_->addWidget(scroll_);
    connect(scroll_->verticalScrollBar(), &QScrollBar::valueChanged, this, [this] { syncViewport_(); });
    emptyState_ = new QWidget; auto* ev = new QVBoxLayout(emptyState_); ev->setAlignment(Qt::AlignCenter); ev->setSpacing(10);
    auto* big = new QLabel("A"); big->setAlignment(Qt::AlignCenter); big->setFixedSize(84, 84); big->setObjectName("bigA");
    ev->addWidget(big, 0, Qt::AlignHCenter); auto* e1 = lbl("", "h2"); tr_(e1, "No servers yet"); e1->setAlignment(Qt::AlignCenter); ev->addWidget(e1);
    auto* e2 = lbl("", "muted"); tr_(e2, "Copy an ajk:// link or a subscription URL, then import it."); e2->setAlignment(Qt::AlignCenter); ev->addWidget(e2);
    auto* e3 = new QPushButton; tr_(e3, "Import from clipboard"); e3->setProperty("kind", "primary"); e3->setCursor(Qt::PointingHandCursor); connect(e3, &QPushButton::clicked, this, [this] { importClipboard(); });
    ev->addWidget(e3, 0, Qt::AlignHCenter);
    auto* e4 = new QPushButton; tr_(e4, "Scan QR code"); e4->setCursor(Qt::PointingHandCursor); connect(e4, &QPushButton::clicked, this, [this] { scanQr(); });
    ev->addWidget(e4, 0, Qt::AlignHCenter);
    stack_->addWidget(emptyState_);
    rv->addWidget(stack_, 1);

    // ---- footer: selected server + power button
    auto* foot = new QFrame; foot->setObjectName("footer"); foot->setFixedHeight(100);
    auto* fh = new QHBoxLayout(foot); fh->setContentsMargins(28, 10, 28, 10); fh->setSpacing(16);
    auto* fc = new QVBoxLayout; fc->setSpacing(2); serverName_ = lbl("", "h2"); serverSub_ = lbl("", "muted"); fc->addStretch(); fc->addWidget(serverName_); fc->addWidget(serverSub_); fc->addStretch();
    fh->addLayout(fc, 1);
    power_ = new ConnectButton; connect(power_, &QAbstractButton::clicked, this, [] { VpnController::instance().toggle(); });
    fh->addWidget(power_);
    rv->addWidget(foot);
    h->addWidget(right, 1);
    toast_ = new Toast(this);
}

// Language switched: fixed texts from their English keys, then everything that is filled from data.
void MainWindow::retranslate() {
    for (auto* w : findChildren<QWidget*>()) {
        const QString en = w->property("en").toString();
        if (!en.isEmpty()) {
            const QString text = (w->property("nav").toBool() ? QString("  ") : QString()) + L10n::t(en);
            if (auto* b = qobject_cast<QPushButton*>(w)) b->setText(text);
            else if (auto* l = qobject_cast<QLabel*>(w)) l->setText(text);
        }
        const QString ph = w->property("enPh").toString();
        if (!ph.isEmpty()) if (auto* e = qobject_cast<QLineEdit*>(w)) e->setPlaceholderText(L10n::t(ph));
    }
    langRow_->setKm(L10n::khmer());
    auto& v = VpnController::instance();
    power_->setMode(power_->mode());
    trayShow_->setText(L("Open AJKVPN")); trayQuit_->setText(L("Quit"));
    trayToggle_->setText(L(v.state() == VpnController::Idle || v.state() == VpnController::Error ? "Connect" : "Disconnect"));
    lastClip_.clear(); if (clipBanner_->isVisible()) checkClipboard();
    applyList();
    for (auto* c : grid_->live()) c->update();
    toast_->hide();
}

// Servers in the order they are on screen, so the results appear one by one from the top.
void MainWindow::testAllPings() {
    auto& v = VpnController::instance();
    if (v.batchRunning()) return;                                 // the first run is still showing its results
    QStringList order;
    for (const QString& id : grid_->ids()) if (!id.startsWith("sub:")) order << id;
    v.testAll(order);
    grid_->waterfall();
}

void MainWindow::applyTheme() {
    const Palette& p = Themes::instance().current();
    qApp->setStyleSheet(buildStyleSheet(p));
    // the big "A" of the empty state
    emptyState_->findChild<QLabel*>("bigA")->setStyleSheet(QString("background: qlineargradient(x1:0,y1:0,x2:1,y2:1, stop:0 %1, stop:1 %2); color: white; font-size: 34pt; font-weight: 800; border-radius: 26px;").arg(p.a.name(), p.b.name()));
    for (auto* c : grid_->live()) c->update();
    for (auto* b : navButtons_) { b->setIcon(navIcon(b->property("icon_name").toString(), p.a)); b->style()->unpolish(b); b->style()->polish(b); }
}

void MainWindow::showEvent(QShowEvent* e) {
    QMainWindow::showEvent(e); toast_->relayout();
    if (!shownOnce_) {                                               // first time on screen: the cards fall in, like the phone
        shownOnce_ = true;
        QTimer::singleShot(60, this, [this] { grid_->relayout(); grid_->waterfall(); });
    }
}
void MainWindow::resizeEvent(QResizeEvent* e) { QMainWindow::resizeEvent(e); if (grid_) { grid_->relayout(); if (syncViewport_) syncViewport_(); } toast_->relayout(); }
void MainWindow::showToast(const QString& t, const QString& a, std::function<void()> f) { toast_->show(t, a, f); }

ServerCard* MainWindow::makeCard(QWidget* parent) {
    auto* c = new ServerCard(parent);
    connect(c, &ServerCard::clicked, this, [this](const QString& id) { select(id); });
    connect(c, &ServerCard::updateRequested, this, [this](const QString& id) { updateSub(id.mid(4)); });
    connect(c, &ServerCard::doubleClicked, this, [this](const QString& id) { select(id); VpnController::instance().connectTo(id); });
    connect(c, &ServerCard::editRequested, this, [this](const QString& id) { editServer(id); });
    connect(c, &ServerCard::shareRequested, this, [this](const QString& id) { shareServer(id); });
    connect(c, &ServerCard::deleteRequested, this, [this](const QString& id) { deleteServer(id); });
    connect(c, &ServerCard::pingRequested, this, [](const QString& id) { VpnController::instance().testLatency(id); });
    connect(c, &ServerCard::menuRequested, this, [this](const QString& id, const QPoint& p) { cardMenu(id, p); });
    return c;
}

void MainWindow::bindCard(ServerCard* c, const QString& id) {
    auto& st = Store::instance(); auto& v = VpnController::instance();
    if (id.startsWith("sub:")) {
        const QString sid = id.mid(4);
        auto* s = st.sub(sid); if (!s) { c->hide(); return; }
        int n = 0; for (auto& x : st.servers) if (x.subId == sid) n++;
        auto* g = st.group(s->groupId);
        const bool expired = s->expired || (s->expire > 0 && QDateTime::currentSecsSinceEpoch() >= s->expire);
        c->setHeader(id, g ? g->name : s->name, n, SubscriptionManager::expiryLine(*s), expired, s->collapsed,
                     SubscriptionManager::instance().isUpdating(sid), toggled_ == sid);
        if (toggled_ == sid) toggled_.clear();
        return;
    }
    auto* e = st.find(id);
    if (!e) { c->hide(); return; }
    QString gname; if (st.currentGroup.isEmpty() && !st.sub(e->subId)) if (auto* g = st.group(e->groupId)) gname = g->name;
    c->setData(*e, gname, id == st.selectedId, id == v.activeId() && v.state() == VpnController::Connected);
}

// Folder change / list refresh. animate = the phone's folder animation: old cards drop away, the new ones fall in one by one.
void MainWindow::refresh(bool animate) {
    if (animate && grid_->isVisible()) grid_->switchFolder([this] { scroll_->verticalScrollBar()->setValue(0); applyList(); });
    else applyList();
}

void MainWindow::applyList() {
    auto& st = Store::instance(); auto& v = VpnController::instance();
    QString q = search_->text().trimmed().toLower();
    QStringList ids; QSet<QString> boxed, done;
    const bool inAll = st.currentGroup.isEmpty();
    const auto vis = st.visible();
    auto matches = [&q](const ServerEntry* e) { return q.isEmpty() || QString::fromStdString(e->profile.name).toLower().contains(q) || QString::fromStdString(e->profile.address).toLower().contains(q); };
    for (auto* e : vis) {
        auto* sub = inAll ? st.sub(e->subId) : nullptr;
        if (!sub) { if (matches(e)) ids << e->id; continue; }
        if (done.contains(sub->id)) continue;                    // one container per subscription, where its first server is
        done.insert(sub->id);
        QStringList members; for (auto* m : vis) if (m->subId == sub->id && matches(m)) members << m->id;
        if (members.isEmpty()) continue;
        ids << "sub:" + sub->id;
        if (!sub->collapsed || !q.isEmpty()) for (const QString& m : members) { ids << m; boxed.insert(m); }
    }
    Q_UNUSED(v);
    grid_->setIds(ids, boxed);
    if (syncViewport_) { syncViewport_(); QTimer::singleShot(0, this, [this] { syncViewport_(); }); }     // the scroll range follows one event later
    rebuildChips();
    QString gname; if (auto* g = st.group(st.currentGroup)) gname = g->name;
    title_->setTextFormat(Qt::RichText);
    title_->setText(gname.isEmpty() ? L("Servers").toHtmlEscaped() : Flags::toHtml(gname, 22));
    stack_->setCurrentIndex(st.servers.isEmpty() ? 1 : 0);
    // under the folder bar: the end date of the open subscription folder (the only place it is shown)
    subInfo_->hide(); folderSub_.clear();
    if (!st.currentGroup.isEmpty()) for (auto& s : st.subs) if (s.groupId == st.currentGroup) {
        folderSub_ = s.id;
        QString l = SubscriptionManager::expiryLine(s);
        if (!l.isEmpty()) {
            bool expired = s.expired || (s.expire > 0 && QDateTime::currentSecsSinceEpoch() >= s.expire);
            subInfo_->setText(L10n::t(l)); subInfo_->setStyleSheet(expired ? "color: #ef4444;" : QString()); subInfo_->show();
        }
    }
    subUpdate_->setVisible(!folderSub_.isEmpty());
    subUpdate_->setBusy(SubscriptionManager::instance().isUpdating(folderSub_));
    renderStatus();
}

void MainWindow::toggleSub(const QString& subId) {
    auto* s = Store::instance().sub(subId); if (!s) return;
    s->collapsed = !s->collapsed; toggled_ = subId;
    Store::instance().saveSoon(); applyList();
}

void MainWindow::updateSub(const QString& subId) {
    auto& m = SubscriptionManager::instance();
    if (subId.isEmpty() || m.isUpdating(subId)) return;
    showToast("Updating subscription…");
    m.update(subId);
}

void MainWindow::rebuildChips() {
    auto& st = Store::instance();
    auto* l = static_cast<QHBoxLayout*>(chipHost_->layout());
    chipBar_->setVisible(!st.groups.isEmpty());
    if (st.groups.isEmpty()) { chipIds_.clear(); chips_.clear(); while (QLayoutItem* it = l->takeAt(0)) { if (it->widget()) it->widget()->deleteLater(); delete it; } return; }
    QStringList ids{QString()}; for (auto& g : st.groups) ids << g.id;
    bool wasHidden = chips_.isEmpty();
    bool rebuilt = ids != chipIds_;
    if (rebuilt) {                                                  // same as the phone: rebuild only when the list of folders changed
        QStringList old = chipIds_; chipIds_ = ids; chips_.clear();
        while (QLayoutItem* it = l->takeAt(0)) { if (it->widget()) it->widget()->deleteLater(); delete it; }
        l->setContentsMargins(0, 0, 0, 0); l->setSpacing(2);
        for (const QString& gid : ids) {
            auto* b = new FolderChip(gid);
            connect(b, &QAbstractButton::clicked, this, [this, gid] {
                auto& s = Store::instance();
                if (s.currentGroup == gid) { grid_->waterfall(); return; }          // same folder again: replay the cascade
                s.currentGroup = gid; s.save(); rebuildChips(); refresh(true);
            });
            connect(b, &FolderChip::menuRequested, this, [this](const QString& g, const QPoint& p) { groupMenu(g, p); });
            l->addWidget(b); chips_.append(b);
            if (!old.isEmpty() && !old.contains(gid)) QTimer::singleShot(0, b, [b] { b->pop(); });          // a new folder pops in
        }
        l->addStretch();
    }
    QString prevSel = chipSel_; chipSel_ = st.currentGroup;
    for (auto* b : chips_) {
        QString gid = b->gid();
        b->bind(gid.isEmpty() ? L("All") : (st.group(gid) ? st.group(gid)->name : QString()), st.count(gid), gid == st.currentGroup);
        if (!rebuilt && prevSel != chipSel_ && gid == st.currentGroup) b->pop();          // the picked pill pops
    }
    // scroll the picked pill to the middle, smoothly
    QTimer::singleShot(0, this, [this] {
        auto* sa = static_cast<QScrollArea*>(chipBar_);
        for (auto* b : chips_) if (b->gid() == Store::instance().currentGroup) {
            int target = std::max(0, b->x() + b->width() / 2 - sa->viewport()->width() / 2);
            auto* an = new QPropertyAnimation(sa->horizontalScrollBar(), "value", sa); an->setDuration(260); an->setEasingCurve(QEasingCurve::OutCubic);
            an->setStartValue(sa->horizontalScrollBar()->value()); an->setEndValue(target); an->start(QAbstractAnimation::DeleteWhenStopped);
        }
    });
    if (wasHidden && rebuilt) QTimer::singleShot(30, this, [this] {          // the bar appears: pills fall in one after another
        int i = 0; for (auto* b : chips_) { auto* fx = new QGraphicsOpacityEffect(b); fx->setOpacity(0); b->setGraphicsEffect(fx);
            auto* a = new QPropertyAnimation(fx, "opacity", b); a->setDuration(420); a->setStartValue(0.0); a->setEndValue(1.0);
            connect(a, &QPropertyAnimation::finished, b, [b] { b->setGraphicsEffect(nullptr); });
            QTimer::singleShot(i * 45, b, [a] { a->start(QAbstractAnimation::DeleteWhenStopped); }); i++; }
    });
}

void MainWindow::renderStatus() {
    auto& st = Store::instance(); auto& v = VpnController::instance();
    auto* sel = st.selected();
    serverName_->setTextFormat(Qt::RichText);
    serverName_->setText(sel ? Flags::toHtml(QString::fromStdString(sel->profile.name), 18) : L("No server selected").toHtmlEscaped());
    serverSub_->clear(); serverSub_->hide();   // footer shows only the server name: no IP:port and no transport label (ws, dns, dns2, xhttp)
    QString s;
    switch (v.state()) {
        case VpnController::Idle: s = "Not connected"; break;
        case VpnController::Connecting: s = "Connecting…"; break;
        case VpnController::Error: s = "Error · " + v.error(); break;
        case VpnController::Connected: {
            qint64 t = v.connectedSecs();
            // live speeds, then the total data used by this connection (sent + received)
            s = QString("Connected · %1:%2:%3 · ↑ %4  ↓ %5 · Total %6").arg(t / 3600, 2, 10, QChar('0')).arg(t / 60 % 60, 2, 10, QChar('0')).arg(t % 60, 2, 10, QChar('0'))
                    .arg(fmtSpeed(v.speedUp()), fmtSpeed(v.speedDown()), fmtBytes((double)v.bytesUp() + (double)v.bytesDown()));
            if (!st.settings.setSystemProxy) s += QString(" · proxy 127.0.0.1:%1").arg(v.localPort());
        }
    }
    s = L10n::t(s);
    statusLabel_->setText(s);
    updateTrayTip();
}

// Tooltip: state, server, time. Windows shows at most 127 characters, so no speeds / proxy here.
void MainWindow::updateTrayTip() {
    if (!tray_) return;
    auto& v = VpnController::instance();
    QString tip;
    switch (v.state()) {
        case VpnController::Idle: tip = L("Not connected"); break;
        case VpnController::Connecting: tip = L("Connecting…"); break;
        case VpnController::Error: tip = L10n::t("Error · " + v.error()); break;
        case VpnController::Connected: {
            qint64 t = v.connectedSecs();
            tip = L("Connected") + QString(" · %1:%2:%3 · ").arg(t / 3600, 2, 10, QChar('0')).arg(t / 60 % 60, 2, 10, QChar('0')).arg(t % 60, 2, 10, QChar('0'))
                + L10n::t("Total " + fmtBytes((double)v.bytesUp() + (double)v.bytesDown()));
        }
    }
    if (v.state() == VpnController::Connected || v.state() == VpnController::Connecting) {
        if (auto* e = Store::instance().find(v.activeId())) {
            QString n = QString::fromStdString(e->profile.name).simplified();
            if (n.size() > 48) n = n.left(46) + "…";
            tip += "\n" + n;
        }
    }
    tip = "AJKVPN · " + tip;
    if (tip.size() > 120) tip = tip.left(118) + "…";
    if (tray_->toolTip() != tip) tray_->setToolTip(tip);
}

// Icon + a short Windows notification when the VPN comes up or goes down while the window is not in front.
void MainWindow::updateTray() {
    if (!tray_) return;
    auto& v = VpnController::instance();
    const int st = v.state();
    tray_->setIcon(trayIcon(st));
    updateTrayTip();
    if (st == lastTrayState_) return;
    const int was = lastTrayState_;
    lastTrayState_ = st;
    if (was < 0 || isActiveWindow() || !QSystemTrayIcon::supportsMessages()) return;
    QString name;
    if (auto* e = Store::instance().find(v.activeId())) name = QString::fromStdString(e->profile.name).simplified();
    if (st == VpnController::Connected)
        tray_->showMessage("AJKVPN", L("Connected") + (name.isEmpty() ? QString() : " · " + name), trayIcon(st), 3000);
    else if (st == VpnController::Idle && was == VpnController::Connected)
        tray_->showMessage("AJKVPN", L("Not connected"), trayIcon(st), 2500);
    else if (st == VpnController::Error)
        tray_->showMessage("AJKVPN", L10n::t("Error · " + v.error()), trayIcon(st), 4000);
}

void MainWindow::select(const QString& id) {
    auto& st = Store::instance();
    if (id.startsWith("sub:")) { toggleSub(id.mid(4)); return; }
    if (auto* e = st.find(id)) if (e->profile.notice) {              // the red text entry: look at the subscription again right away
        QString sid = e->subId;
        if (!sid.isEmpty()) { showToast("Checking subscription…"); SubscriptionManager::instance().update(sid); }
        return;
    }
    st.selectedId = id; st.saveSoon();
    for (auto* c : grid_->live()) c->setSelected(c->id() == id);
    grid_->wave(id);                                                 // the picked card pulses, a ripple runs through its neighbours
    renderStatus();
    auto& v = VpnController::instance();
    if (v.state() == VpnController::Connected && v.activeId() != id) v.connectTo(id);   // switch live while connected
}

void MainWindow::editServer(const QString& id) {
    if (auto* e = Store::instance().find(id)) if (e->profile.lock) { showToast("Locked servers cannot be edited"); return; }
    auto* d = new ServerEditDialog(this, id);
    connect(d, &QDialog::accepted, this, [this] { showToast("Saved"); });
    d->show();
}

void MainWindow::shareServer(const QString& id) {
    auto* e = Store::instance().find(id); if (!e) return;
    (new ShareDialog(this, e->profile))->show();
}

void MainWindow::deleteServer(const QString& id) {
    auto& st = Store::instance(); auto& v = VpnController::instance();
    auto* e = st.find(id); if (!e) return;
    if (v.activeId() == id && (v.state() == VpnController::Connected || v.state() == VpnController::Connecting)) { showToast("Disconnect before deleting this server"); return; }
    ServerEntry copy = *e;
    if (copy.pingMs == ServerEntry::PING_TESTING) copy.pingMs = ServerEntry::PING_NONE;   // Undo must not bring back a stuck spinner
    int pos = 0; for (int i = 0; i < st.servers.size(); i++) if (st.servers[i].id == id) pos = i;
    QString name = QString::fromStdString(copy.profile.name);
    st.remove(id);
    showToast("Deleted " + name, "Undo", [this, copy, pos] {
        auto& s2 = Store::instance(); s2.servers.insert(std::min(pos, (int)s2.servers.size()), copy); if (s2.selectedId.isEmpty()) s2.selectedId = copy.id; s2.save(); emit s2.changed();
    });
}

void MainWindow::duplicateServer(const QString& id) {
    auto& st = Store::instance(); auto* e = st.find(id); if (!e) return;
    ajk::Profile p = e->profile; p.name = st.uniqueName(QString::fromStdString(p.name)).toStdString();
    st.add(p, false, e->groupId, false); showToast("Duplicated");
}

void MainWindow::cardMenu(const QString& id, const QPoint& pos) {
    auto& st = Store::instance();
    if (id.startsWith("sub:")) { if (auto* s = st.sub(id.mid(4))) groupMenu(s->groupId, pos); return; }
    auto* e = st.find(id); if (!e) return;
    QMenu m(this);
    m.addAction(L("Connect"), this, [this, id] { select(id); VpnController::instance().connectTo(id); });
    m.addAction(L("Test latency"), this, [id] { VpnController::instance().testLatency(id); });
    m.addSeparator();
    if (!e->profile.lock) {
        m.addAction(L("Edit"), this, [this, id] { editServer(id); });
        m.addAction(L("Share / QR code"), this, [this, id] { shareServer(id); });
        m.addAction(L("Copy link"), this, [this, id] { if (auto* x = Store::instance().find(id)) { QApplication::clipboard()->setText(QString::fromStdString(x->profile.toShareLink())); showToast("Copied to clipboard"); } });
        m.addAction(L("Duplicate"), this, [this, id] { duplicateServer(id); });
    }
    if (e->subId.isEmpty() && !st.groups.isEmpty()) {
        auto* mv = m.addMenu(L("Move to group"));
        for (auto& g : st.groups) { if (st.isSubGroup(g.id)) continue; QString gid = g.id, gn = g.name; mv->addAction(gn, this, [this, id, gid, gn] { auto& s = Store::instance(); QString old = s.find(id) ? s.find(id)->groupId : QString(); s.moveToGroup({id}, gid); showToast("Moved to " + gn, "Undo", [id, old] { Store::instance().moveToGroup({id}, old); }); }); }
        if (!e->groupId.isEmpty()) mv->addAction(L("No group"), this, [this, id] { Store::instance().moveToGroup({id}, QString()); showToast("Removed from group"); });
    }
    m.addSeparator();
    auto* del = m.addAction(L("Delete"), this, [this, id] { deleteServer(id); });
    Q_UNUSED(del);
    m.exec(pos);
}

void MainWindow::groupMenu(const QString& gid, const QPoint& pos) {
    auto& st = Store::instance(); auto* g = st.group(gid); if (!g) return;
    QMenu m(this);
    bool sub = st.isSubGroup(gid);
    if (sub) {
        QString sid; for (auto& s : st.subs) if (s.groupId == gid) sid = s.id;
        m.addAction(L("Update subscription"), this, [this, sid] { updateSub(sid); });
    }
    m.addAction(L("Rename"), this, [this, gid] {
        auto* gg = Store::instance().group(gid); if (!gg) return; bool ok = false;
        QString n = L10n::askText(this, "Rename group", "Name", gg->name, &ok).trimmed();
        if (ok && !n.isEmpty()) Store::instance().renameGroup(gid, n);
    });
    m.addAction(L(sub ? "Delete subscription" : "Delete group"), this, [this, gid, sub] {
        auto& s = Store::instance(); auto* gg = s.group(gid); if (!gg) return; ServerGroup copy = *gg; QString name = copy.name;
        if (sub) {
            QString sid; for (auto& x : s.subs) if (x.groupId == gid) sid = x.id;
            int cnt = 0; for (auto& e : s.servers) if (e.subId == sid) cnt++;
            if (!L10n::confirm(this, "Delete subscription?", QString("“%1” will be removed together with its %2 and its folder. This can’t be undone.").arg(name).arg(cnt == 1 ? QString("1 server") : QString("%1 servers").arg(cnt)))) return;
            s.removeSubscription(sid); showToast("Subscription deleted"); return;
        }
        QStringList members; for (auto& e : s.servers) if (e.groupId == gid) members << e.id;
        s.removeGroup(gid);
        showToast("Deleted group " + name, "Undo", [copy, members] { auto& s2 = Store::instance(); s2.groups.append(copy); s2.moveToGroup(members, copy.id); });
    });
    m.exec(pos);
}

void MainWindow::createGroup() {
    bool ok = false;
    QString n = L10n::askText(this, "New group", "Group name", "", &ok).trimmed();
    if (!ok || n.isEmpty()) return;
    auto& st = Store::instance();
    for (auto& g : st.groups) if (g.name.compare(n, Qt::CaseInsensitive) == 0) { showToast("A group with this name exists"); return; }
    auto& g = st.addGroup(n); st.currentGroup = g.id; st.save(); refresh(true);
    showToast("Group " + n + " created");
}

void MainWindow::checkClipboard() {
    QString t = QApplication::clipboard()->text();
    if (t == lastClip_) return;
    lastClip_ = t;
    bool sub = !SubscriptionManager::urlIn(t).isEmpty() || !SubscriptionManager::deepLink(t).isEmpty();
    if (Store::instance().hasNewLinks(t) || sub) { clipText_->setText(L(sub ? "Subscription URL found in clipboard" : "Link found in clipboard")); clipBanner_->show(); } else clipBanner_->hide();
}

void MainWindow::scanQr() {
    auto* d = new QrScanDialog(this);
    connect(d, &QrScanDialog::found, this, [this](const QString& t) { importText(t); });
    d->show();
}

void MainWindow::importClipboard(bool) {
    QString t = QApplication::clipboard()->text().trimmed();
    if (t.isEmpty()) {                       // a copied QR code picture (screenshot, Telegram "Copy image") works too
        QStringList codes = qr::decode(QApplication::clipboard()->image());
        if (!codes.isEmpty()) { clipBanner_->hide(); importText(codes.join('\n')); return; }
        showToast("Clipboard is empty — copy an ajk:// link, a subscription URL or a QR code picture first"); return;
    }
    clipBanner_->hide();
    importText(t);
}

void MainWindow::handleLink(const QString& text) { showNormal(); raise(); activateWindow(); importText(text); }

void MainWindow::importText(const QString& t) {
    QString url = SubscriptionManager::deepLink(t);
    if (url.isEmpty() && !t.contains("ajk://", Qt::CaseInsensitive)) url = SubscriptionManager::urlIn(t);
    if (!url.isEmpty()) {            // a subscription URL: added at once as its own folder
        showToast("Downloading subscription…");
        SubscriptionManager::instance().preview(url, false, [this, url](SubPreview p) {
            if (!p.error.isEmpty()) {
                if (p.sslTrust) SubscriptionManager::instance().preview(url, true, [this](SubPreview p2) {   // offer the fix: pinned on first use
                    if (!p2.error.isEmpty()) { showToast(p2.error); return; }
                    auto r = SubscriptionManager::instance().commit(p2); refresh(true); showToast(r.error.isEmpty() ? r.summary() : r.error);
                });
                else showToast(p.error);
                return;
            }
            auto r = SubscriptionManager::instance().commit(p);
            refresh(true); showToast(r.error.isEmpty() ? r.summary() : r.error);
        });
        return;
    }
    auto r = Store::instance().importText(t);
    if (r.added > 0) { refresh(true); showToast(r.added == 1 ? "Server imported" : QString("%1 servers imported").arg(r.added)); }
    else if (r.wrongDevice > 0) showToast("These links are locked to another device HWID");
    else if (r.invalid > 0) showToast(r.firstError.isEmpty() ? "No valid ajk:// link found" : r.firstError);
    else showToast("No valid ajk:// link found");
}

void MainWindow::closeEvent(QCloseEvent* e) {
    if (!quitting_ && Store::instance().settings.closeToTray) {
        e->ignore();
        if (tray_->isVisible() && QSystemTrayIcon::isSystemTrayAvailable()) {
            hide();
            if (!Store::instance().settings.startMinimized) tray_->showMessage("AJKVPN", L("Still running in the tray."), trayIcon(VpnController::instance().state()), 2500);
        } else {
            showMinimized();   // no tray icon right now: stay on the taskbar instead of quitting (which dropped the VPN)
        }
        return;
    }
    quit(); e->accept();
}

void MainWindow::quit() {
    quitting_ = true;
    VpnController::instance().disconnectNow();      // restores the Windows proxy settings
    Store::instance().save();
    qApp->quit();
}
