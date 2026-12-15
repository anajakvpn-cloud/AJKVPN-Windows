#include "mainwindow.h"
#include "subscription.h"
#include "sysproxy.h"
#include "tunmode.h"
#include "vpncontroller.h"
#include "../core/ajk.h"
#include <QApplication>
#include <QLocalServer>
#include <QLocalSocket>
#include <QSysInfo>
#include <QThread>
#include <QTimer>

#ifdef Q_OS_WIN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

static const char* kServerName = "AJKVPN-single-instance";

#ifdef Q_OS_WIN
// AJKVPN runs as administrator (TUN mode), the taskbar (explorer) as the user. Windows drops messages from the lower
// level: "TaskbarCreated" (explorer restarted: add your tray icon again) and the tray icon's clicks. Without this the
// icon vanished for good after explorer restarted (login, updates, a crash). Let them through for the whole process.
static void allowTaskbarMessages() {
    ChangeWindowMessageFilter(RegisterWindowMessageW(L"TaskbarCreated"), MSGFLT_ADD);
    for (UINT m = WM_APP; m < WM_APP + 0x200; m++) ChangeWindowMessageFilter(m, MSGFLT_ADD);   // Qt's tray callback message
    for (UINT m : {WM_COMMAND, WM_CONTEXTMENU, WM_LBUTTONUP, WM_LBUTTONDBLCLK, WM_RBUTTONUP, WM_MOUSEMOVE}) ChangeWindowMessageFilter(m, MSGFLT_ADD);
}
#endif

int main(int argc, char** argv) {
    QApplication app(argc, argv);
    app.setApplicationName("AJKVPN"); app.setOrganizationName("AJKVPN"); app.setApplicationVersion("1.3.4");
    app.setQuitOnLastWindowClosed(false);
    QFont f = app.font(); f.setPointSizeF(10); app.setFont(f);

    // argv: "ajk://…" links (protocol handler / "open with") and --minimized
    QStringList links; bool minimized = false, elevated = false, connectNow = false;
    for (int i = 1; i < argc; i++) { QString a = QString::fromLocal8Bit(argv[i]); if (a == "--minimized") minimized = true; else if (a == "--elevated") elevated = true; else if (a == "--connect") connectNow = true; else links << a; }
    QString payload = links.join("\n");

    // one instance only: hand the link to the running window
    if (elevated) {                                                // relaunched as admin: wait for the old instance to exit
        for (int i = 0; i < 40; i++) { QLocalSocket t; t.connectToServer(kServerName); if (!t.waitForConnected(100)) break; t.abort(); QThread::msleep(150); }
    }
    QLocalSocket probe; probe.connectToServer(kServerName);
    if (probe.waitForConnected(300)) { probe.write(payload.toUtf8()); probe.flush(); probe.waitForBytesWritten(500); return 0; }
    QLocalServer::removeServer(kServerName);
    QLocalServer server; server.listen(kServerName);

    if (SysProxy::isActiveFromLastRun()) SysProxy::restore();      // a previous run died while the proxy was on
    Store::instance().load();
    // TUN mode (the default) needs administrator rights: start the app elevated right away, once (UAC). Cancelled = carry on without.
    if (Store::instance().settings.tunMode && !elevated && !TunSession::isAdmin()) {
        QStringList a; a << "--elevated"; if (minimized) a << "--minimized"; if (connectNow) a << "--connect"; for (const QString& l : links) a << ("\"" + l + "\"");
        if (TunSession::relaunchAsAdmin(a.join(' ').toStdString())) return 0;
    }
    if (Store::instance().settings.tunMode) TunSession::cleanupStale();   // routes / tun2socks left by a crashed run
    ajk::setDevice(Store::instance().deviceUuid.toStdString(), QSysInfo::machineHostName().toStdString());
    Themes::instance();

#ifdef Q_OS_WIN
    allowTaskbarMessages();
#endif
    MainWindow w;
    QObject::connect(&server, &QLocalServer::newConnection, &w, [&]() {
        QLocalSocket* c = server.nextPendingConnection();
        QObject::connect(c, &QLocalSocket::readyRead, &w, [&w, c]() { QString t = QString::fromUtf8(c->readAll()).trimmed(); w.handleLink(t); c->deleteLater(); });
        QTimer::singleShot(400, c, [&w, c]() { if (c->bytesAvailable() == 0) { w.showNormal(); w.raise(); w.activateWindow(); } });
    });
    QObject::connect(&app, &QApplication::aboutToQuit, []() { VpnController::instance().disconnectNow(); });

    if (!(minimized || Store::instance().settings.startMinimized)) w.show();
    SubscriptionManager::instance().start();
    if (!payload.trimmed().isEmpty()) QTimer::singleShot(200, &w, [&w, payload]() { w.handleLink(payload); });
    if (connectNow || Store::instance().settings.autoConnect) QTimer::singleShot(600, []() { if (Store::instance().selected()) VpnController::instance().toggle(); });
    return app.exec();
}
