#pragma once
// Strips IP addresses, host names and ports from text that is shown to the user
// (toasts, status line), so errors never reveal the server endpoint.
// e.g. "connect to 127.0.0.0:443 failed" -> "connect to server failed"
#include <QRegularExpression>
#include <QString>
#include <QStringList>

inline QString redactEndpoints(QString s) {
    static const QRegularExpression ipv6(R"(\[[0-9a-fA-F:.]+\](:\d{1,5})?)");
    static const QRegularExpression ipv4(R"(\b\d{1,3}(\.\d{1,3}){3}(:\d{1,5})?\b)");
    static const QRegularExpression domain(
        R"(\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+([A-Za-z]{2,24})(:\d{1,5})?\b)");
    static const QRegularExpression hostPort(R"(\b[A-Za-z0-9][A-Za-z0-9_-]{1,62}:\d{2,5}\b)");

    s.replace(ipv6, "server");
    s.replace(ipv4, "server");

    // host names, but leave file names (AJKVPN.exe, wintun.dll ...) and documentation examples alone
    static const QStringList fileExt = {"exe", "dll", "ps1", "txt", "json", "png", "ico", "cmd", "md", "bat", "sys", "log"};
    QString out; int last = 0;
    auto it = domain.globalMatch(s);
    while (it.hasNext()) {
        auto m = it.next();
        QString tld = m.captured(1).toLower(), whole = m.captured(0).toLower();
        if (fileExt.contains(tld) || whole.contains("example.")) continue;
        out += s.mid(last, m.capturedStart() - last) + "server";
        last = m.capturedEnd();
    }
    out += s.mid(last);
    s = out;

    s.replace(hostPort, "server");
    s.replace(QRegularExpression(R"((server)(\s*[:,]?\s*server)+)"), "server");   // collapse "server server"
    return s;
}
