#include "l10n.h"
#include "strings_km.h"
#include <QHash>
#include <QInputDialog>
#include <QLocale>
#include <QMessageBox>
#include <QPushButton>
#include <QRegularExpression>
#include <QSettings>
#include <QVector>
#include <algorithm>

namespace L10n {
namespace {
struct Pattern { QRegularExpression rx; QString km; int weight; };

int& state() { static int s = -1; return s; }

const QHash<QString, QString>& table() {
    static const QHash<QString, QString> m = [] {
        QHash<QString, QString> h;
        for (const auto& p : kKhmer) h.insert(QString::fromUtf8(p.en), QString::fromUtf8(p.km));
        return h;
    }();
    return m;
}

// Keys with %s / %d match texts that were already filled in ("Moved to Work").
const QVector<Pattern>& patterns() {
    static const QVector<Pattern> v = [] {
        QVector<Pattern> out;
        static const QRegularExpression hole("%[sd]");
        for (const auto& p : kKhmer) {
            const QString en = QString::fromUtf8(p.en);
            if (!en.contains(hole)) continue;
            QString rx = "\\A"; int last = 0, weight = 0;
            auto it = hole.globalMatch(en);
            while (it.hasNext()) {
                auto m = it.next();
                const QString lit = en.mid(last, m.capturedStart() - last);
                rx += QRegularExpression::escape(lit) + (m.captured() == "%d" ? "(\\d+)" : "(.+?)");
                weight += lit.size(); last = m.capturedEnd();
            }
            rx += QRegularExpression::escape(en.mid(last)) + "\\z";
            weight += en.size() - last;
            if (weight == 0) continue;
            out.push_back({QRegularExpression(rx, QRegularExpression::DotMatchesEverythingOption), QString::fromUtf8(p.km), weight});
        }
        std::stable_sort(out.begin(), out.end(), [](const Pattern& a, const Pattern& b) { return a.weight > b.weight; });
        return out;
    }();
    return v;
}

// "12 Dec 2026" -> "12 ធ្នូ 2026"
QString dates(const QString& s) {
    static const char* en[12] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    static const QRegularExpression rx("\\b(\\d{1,2}) (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\\b");
    QString out; int last = 0;
    auto it = rx.globalMatch(s);
    while (it.hasNext()) {
        auto m = it.next();
        int i = 0; while (i < 11 && m.captured(2) != QLatin1String(en[i])) i++;
        out += s.mid(last, m.capturedStart() - last) + m.captured(1) + " " + QString::fromUtf8(kMonths[i]);
        last = m.capturedEnd();
    }
    return out + s.mid(last);
}

// a value inside a pattern: counts and dates are translated, names typed by the user are left alone
QString value(const QString& s) {
    static const QRegularExpression count("\\A\\d+ servers?\\z");
    if (count.match(s).hasMatch()) return t(s);
    return dates(s);
}
}

Signals& events() { static Signals s; return s; }

bool khmer() {
    if (state() < 0) {
        const QString v = QSettings("AJKVPN", "ui").value("lang").toString();
        state() = v.isEmpty() ? (QLocale::system().language() == QLocale::Khmer) : (v == "km");
    }
    return state() == 1;
}

void setKhmer(bool on) {
    if (on == khmer()) return;
    state() = on ? 1 : 0;
    QSettings("AJKVPN", "ui").setValue("lang", on ? "km" : "en");
    emit events().changed();
}

QString t(const QString& s) {
    if (!khmer() || s.isEmpty()) return s;
    const auto it = table().constFind(s);
    if (it != table().constEnd()) return it.value();
    static const QString dot = QString::fromUtf8(" · ");
    if (s.contains(dot)) {
        QStringList parts = s.split(dot);
        for (auto& p : parts) p = t(p);
        return parts.join(dot);
    }
    for (const auto& p : patterns()) {
        const auto m = p.rx.match(s);
        if (!m.hasMatch()) continue;
        static const QRegularExpression hole("%[sd]");
        QString out; int last = 0, n = 1;
        auto h = hole.globalMatch(p.km);
        while (h.hasNext()) {
            auto x = h.next();
            out += p.km.mid(last, x.capturedStart() - last) + value(m.captured(n++));
            last = x.capturedEnd();
        }
        return out + p.km.mid(last);
    }
    return dates(s);
}

QString theme(const QString& name) {
    if (khmer()) for (const auto& p : kThemes) if (name == QLatin1String(p.en)) return QString::fromUtf8(p.km);
    return name;
}

bool confirm(QWidget* parent, const QString& title, const QString& text) {
    QMessageBox box(QMessageBox::Question, t(title), t(text), QMessageBox::Yes | QMessageBox::No, parent);
    box.button(QMessageBox::Yes)->setText(t("Yes"));
    box.button(QMessageBox::No)->setText(t("No"));
    box.setDefaultButton(QMessageBox::No);
    return box.exec() == QMessageBox::Yes;
}

QString askText(QWidget* parent, const QString& title, const QString& label, const QString& value, bool* ok) {
    QInputDialog d(parent);
    d.setWindowTitle(t(title)); d.setLabelText(t(label)); d.setTextValue(value);
    d.setOkButtonText(t("OK")); d.setCancelButtonText(t("Cancel"));
    *ok = d.exec() == QDialog::Accepted;
    return d.textValue();
}
}
