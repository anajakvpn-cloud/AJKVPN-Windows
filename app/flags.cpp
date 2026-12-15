#include "flags.h"
#include <QPainter>
#include <QPixmap>
#include <QFontMetrics>
#include <QHash>
#include <QFile>
#include <algorithm>
#include <QVector>

namespace Flags {
namespace {
struct Seg { QString text; QString cc; };   // cc non-empty = a flag (lower-case ISO code)
inline bool isRI(char32_t u) { return u >= 0x1F1E6 && u <= 0x1F1FF; }

QVector<Seg> split(const QString& s) {
    QVector<Seg> out; QString cur;
    const QVector<uint> u = s.toUcs4();
    for (int i = 0; i < u.size(); i++) {
        if (u[i] == 0x1F3F4) {                                      // England / Scotland / Wales: black flag + tag letters
            QString code; int j = i + 1;
            while (j < u.size() && u[j] >= 0xE0020 && u[j] <= 0xE007E) code += QChar(ushort(u[j++] - 0xE0000));
            if (j < u.size() && u[j] == 0xE007F && QFile::exists(":/flags/" + code + ".png")) {
                if (!cur.isEmpty()) { out.push_back({cur, QString()}); cur.clear(); }
                out.push_back({QString(), code}); i = j; continue;
            }
        }
        if (i + 1 < u.size() && isRI(u[i]) && isRI(u[i + 1])) {
            QString cc; cc += QChar('a' + (u[i] - 0x1F1E6)); cc += QChar('a' + (u[i + 1] - 0x1F1E6));
            if (QFile::exists(":/flags/" + cc + ".png")) {
                if (!cur.isEmpty()) { out.push_back({cur, QString()}); cur.clear(); }
                out.push_back({QString(), cc}); i++; continue;
            }
        }
        cur += QString::fromUcs4(reinterpret_cast<const char32_t*>(&u[i]), 1);
    }
    if (!cur.isEmpty()) out.push_back({cur, QString()});
    return out;
}
const QPixmap& pix(const QString& cc) {
    static QHash<QString, QPixmap> cache;
    auto it = cache.find(cc);
    if (it == cache.end()) it = cache.insert(cc, QPixmap(":/flags/" + cc + ".png"));
    return it.value();
}
QSize flagSize(const QFontMetrics& fm, const QString& cc) {
    int h = qMax(10, int(fm.ascent() * 0.95)); const QPixmap& p = pix(cc);
    int w = p.isNull() ? h * 4 / 3 : qRound(double(h) * p.width() / p.height());
    return QSize(w, h);
}
}

bool hasFlag(const QString& s) { for (auto& g : split(s)) if (!g.cc.isEmpty()) return true; return false; }

QString toHtml(const QString& s, int h) {
    QString o;
    for (auto& g : split(s)) {
        if (g.cc.isEmpty()) o += g.text.toHtmlEscaped();
        else o += QString("<img src=\":/flags/%1.png\" height=\"%2\"> ").arg(g.cc).arg(h);
    }
    return o;
}

int width(const QString& s, const QFont& f) {
    QFontMetrics fm(f); int w = 0;
    for (auto& g : split(s)) w += g.cc.isEmpty() ? fm.horizontalAdvance(g.text) : flagSize(fm, g.cc).width() + fm.horizontalAdvance(' ');
    return w;
}

void draw(QPainter& g, const QRect& r, const QString& s, Qt::Alignment al) {
    QFontMetrics fm(g.font()); const QVector<Seg> segs = split(s);
    g.setRenderHint(QPainter::SmoothPixmapTransform);
    if (std::none_of(segs.begin(), segs.end(), [](const Seg& x) { return !x.cc.isEmpty(); })) {   // no flag: plain text, as before
        g.drawText(r, al, fm.elidedText(s, Qt::ElideRight, r.width())); return;
    }
    const int sp = fm.horizontalAdvance(' '), ell = fm.horizontalAdvance(QChar(0x2026));
    int x = r.left(); bool cut = false;
    for (const Seg& sg : segs) {
        if (sg.cc.isEmpty()) {
            int w = fm.horizontalAdvance(sg.text);
            if (x + w <= r.right() + 1) { g.drawText(QRect(x, r.top(), w + 2, r.height()), Qt::AlignVCenter | Qt::AlignLeft, sg.text); x += w; }
            else { g.drawText(QRect(x, r.top(), r.right() - x + 1, r.height()), Qt::AlignVCenter | Qt::AlignLeft, fm.elidedText(sg.text, Qt::ElideRight, qMax(0, r.right() - x + 1))); cut = true; break; }
        } else {
            QSize fs = flagSize(fm, sg.cc);
            if (x + fs.width() > r.right() + 1) { cut = true; break; }
            int y = r.top() + (r.height() - fs.height()) / 2;
            g.drawPixmap(QRect(x, y, fs.width(), fs.height()), pix(sg.cc)); x += fs.width() + sp;
        }
    }
    Q_UNUSED(cut); Q_UNUSED(ell); Q_UNUSED(al);
}
}
