#pragma once
// Flag emoji (regional-indicator pairs such as the Cambodia flag) are not drawn by Windows fonts: they show up as the letters "KH".
// These helpers replace every flag by a bundled PNG (resources :/flags/xx.png), so server names look the same on every PC.
#include <QString>
#include <QRect>
#include <QFont>
class QPainter;

namespace Flags {
bool hasFlag(const QString& s);
QString toHtml(const QString& s, int heightPx);                                     // for QLabel (RichText): escapes the text, flags become <img>
int width(const QString& s, const QFont& f);                                        // pixel width when drawn with draw()
void draw(QPainter& g, const QRect& r, const QString& s, Qt::Alignment al = Qt::AlignVCenter | Qt::AlignLeft);   // one line, elided with "…" if too long
}
