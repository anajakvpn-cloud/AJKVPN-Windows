#include "sysproxy.h"
#include <QSettings>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <wininet.h>
#pragma comment(lib, "wininet.lib")
static const char* kKey = "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
static void notifyChange() {
    InternetSetOptionW(nullptr, INTERNET_OPTION_SETTINGS_CHANGED, nullptr, 0);
    InternetSetOptionW(nullptr, INTERNET_OPTION_REFRESH, nullptr, 0);
}
#endif

namespace SysProxy {
static QSettings& mine() { static QSettings s("AJKVPN", "sysproxy"); return s; }

bool enable(const QString& hostPort, const QString& bypass) {
#ifdef _WIN32
    QSettings reg(kKey, QSettings::NativeFormat);
    if (!mine().value("active", false).toBool()) {            // keep the user's own settings only the first time
        mine().setValue("prevEnable", reg.value("ProxyEnable", 0).toInt());
        mine().setValue("prevServer", reg.value("ProxyServer", "").toString());
        mine().setValue("prevOverride", reg.value("ProxyOverride", "").toString());
        mine().setValue("prevAutoConfig", reg.value("AutoConfigURL", "").toString());
    }
    mine().setValue("active", true); mine().sync();
    reg.setValue("ProxyServer", hostPort);
    reg.setValue("ProxyOverride", bypass);
    reg.setValue("ProxyEnable", 1);
    reg.remove("AutoConfigURL");
    reg.sync();
    notifyChange();
    return true;
#else
    Q_UNUSED(hostPort); Q_UNUSED(bypass);
    return false;
#endif
}

void restore() {
#ifdef _WIN32
    if (!mine().value("active", false).toBool()) return;
    QSettings reg(kKey, QSettings::NativeFormat);
    reg.setValue("ProxyEnable", mine().value("prevEnable", 0).toInt());
    reg.setValue("ProxyServer", mine().value("prevServer", "").toString());
    reg.setValue("ProxyOverride", mine().value("prevOverride", "").toString());
    QString ac = mine().value("prevAutoConfig", "").toString();
    if (!ac.isEmpty()) reg.setValue("AutoConfigURL", ac);
    reg.sync();
    notifyChange();
#endif
    mine().setValue("active", false); mine().sync();
}

bool isActiveFromLastRun() { return mine().value("active", false).toBool(); }

void setStartWithWindows(bool on, const QString& exePath) {
#ifdef _WIN32
    QSettings run("HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", QSettings::NativeFormat);
    if (on) run.setValue("AJKVPN", "\"" + QString(exePath).replace('/', '\\') + "\" --minimized");
    else run.remove("AJKVPN");
#else
    Q_UNUSED(on); Q_UNUSED(exePath);
#endif
}
}  // namespace SysProxy
