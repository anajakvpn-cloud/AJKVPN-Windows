// Windows system proxy (Internet Settings) switch; no-op on other platforms.
#pragma once
#include <QString>
namespace SysProxy {
bool enable(const QString& hostPort, const QString& bypass);   // remembers the previous settings
void restore();                                                // puts the previous settings back
bool isActiveFromLastRun();                                    // true if a previous run died with the proxy still on
void setStartWithWindows(bool on, const QString& exePath);
}
