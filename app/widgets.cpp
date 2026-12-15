#include "widgets.h"
#include "flags.h"
#include "l10n.h"
#include "redact.h"
#include <algorithm>
#include <QSet>
#include <QHash>
#include <QContextMenuEvent>
#include <QApplication>
#include <QHBoxLayout>
#include <QVBoxLayout>
#include <QMenu>
#include <QWidgetAction>
#include <QClipboard>
#include <QFontDatabase>
#include <QFontMetrics>
#include <QLinearGradient>
#include <QMouseEvent>
#include <QPainter>
#include <QPainterPath>
#include <cmath>

// Same text as the phone card tag: ws, xhttp, dns, dnskey, dns2, dns2key, socks5
QString transportLabel(const ajk::Profile& p) {
    bool key = p.dnsType == "dnskey";
    if (p.type == "xhttp" || p.type == "grpc" || p.type == "httpupgrade") return QString::fromStdString(p.type);
    if (p.type == "v2ray") return "V2RAY";
    if (p.type == "vaydns") return "vdns";
    if (p.type == "socks5") return "socks5";
    if (p.type == "dns") return key ? "dnskey" : "dns";
    if (p.type == "dns2") return key ? "dns2key" : "dns2";
    return "ws";
}
QIcon navIcon(const QString& name, const QColor& col) {
    const int S = 24; const qreal dpr = 2.0;
    QPixmap pm(int(S * dpr), int(S * dpr)); pm.setDevicePixelRatio(dpr); pm.fill(Qt::transparent);
    QPainter g(&pm); g.setRenderHint(QPainter::Antialiasing);
    QPen pen(col, 1.8, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin); g.setPen(pen); g.setBrush(Qt::NoBrush);
    auto dot = [&](qreal x, qreal y, qreal r) { g.setBrush(col); g.setPen(Qt::NoPen); g.drawEllipse(QPointF(x, y), r, r); g.setPen(pen); g.setBrush(Qt::NoBrush); };
    if (name == "servers") {
        g.drawRoundedRect(QRectF(3.5, 4, 17, 6.5), 2.2, 2.2); g.drawRoundedRect(QRectF(3.5, 13.5, 17, 6.5), 2.2, 2.2); dot(7.5, 7.25, 1); dot(7.5, 16.75, 1);
    } else if (name == "add") {
        g.drawEllipse(QPointF(12, 12), 8.5, 8.5); g.drawLine(QPointF(12, 8), QPointF(12, 16)); g.drawLine(QPointF(8, 12), QPointF(16, 12));
    } else if (name == "clipboard") {
        g.drawRoundedRect(QRectF(5, 5, 14, 16), 2.4, 2.4); g.drawRoundedRect(QRectF(9, 2.8, 6, 4.4), 1.6, 1.6);
        g.drawLine(QPointF(8.5, 12), QPointF(15.5, 12)); g.drawLine(QPointF(8.5, 16), QPointF(13.5, 16));
    } else if (name == "globe") {
        g.drawEllipse(QPointF(12, 12), 8.5, 8.5); g.drawEllipse(QPointF(12, 12), 3.8, 8.5); g.drawLine(QPointF(3.5, 12), QPointF(20.5, 12));
    } else if (name == "folder") {
        QPainterPath p; p.moveTo(3.5, 7); p.lineTo(3.5, 18); p.quadTo(3.5, 19.5, 5, 19.5); p.lineTo(19, 19.5); p.quadTo(20.5, 19.5, 20.5, 18); p.lineTo(20.5, 9.5);
        p.quadTo(20.5, 8, 19, 8); p.lineTo(12, 8); p.lineTo(10, 5.5); p.lineTo(5, 5.5); p.quadTo(3.5, 5.5, 3.5, 7); g.drawPath(p);
        g.drawLine(QPointF(12, 11.5), QPointF(12, 16)); g.drawLine(QPointF(9.8, 13.8), QPointF(14.2, 13.8));
    } else if (name == "bolt") {
        QPainterPath p; p.moveTo(13, 3); p.lineTo(6, 13.5); p.lineTo(11.5, 13.5); p.lineTo(10.5, 21); p.lineTo(18, 10); p.lineTo(12.5, 10); p.closeSubpath(); g.drawPath(p);
    } else if (name == "copy") {
        g.drawRoundedRect(QRectF(9, 9, 11.5, 11.5), 2.4, 2.4);
        QPainterPath p; p.moveTo(6.5, 15); p.lineTo(6, 15); p.quadTo(3.5, 15, 3.5, 12.5); p.lineTo(3.5, 6); p.quadTo(3.5, 3.5, 6, 3.5); p.lineTo(12.5, 3.5); p.quadTo(15, 3.5, 15, 6); p.lineTo(15, 6.5); g.drawPath(p);
    } else if (name == "palette") {
        QPainterPath p; p.moveTo(12, 3.5); p.cubicTo(6.5, 3.5, 3.5, 7.5, 3.5, 11.5); p.cubicTo(3.5, 16.5, 7.5, 20.5, 12, 20.5); p.cubicTo(13.8, 20.5, 14.5, 19.3, 14, 18); p.cubicTo(13.3, 16.3, 14.5, 15, 16.3, 15); p.lineTo(18.2, 15);
        p.cubicTo(19.8, 15, 20.5, 13.9, 20.5, 12.5); p.cubicTo(20.5, 7.5, 16.8, 3.5, 12, 3.5); g.drawPath(p);
        dot(8, 11, 1.2); dot(11.5, 7.8, 1.2); dot(15.8, 9.6, 1.2);
    } else if (name == "sliders") {
        g.drawLine(QPointF(4, 7), QPointF(20, 7)); g.drawLine(QPointF(4, 12), QPointF(20, 12)); g.drawLine(QPointF(4, 17), QPointF(20, 17));
        QColor bg = Themes::instance().current().card; g.setBrush(bg);
        g.drawEllipse(QPointF(9, 7), 2.2, 2.2); g.drawEllipse(QPointF(15.5, 12), 2.2, 2.2); g.drawEllipse(QPointF(8, 17), 2.2, 2.2);
    } else if (name == "qr") {
        g.drawRoundedRect(QRectF(3.5, 3.5, 6.5, 6.5), 1.5, 1.5); g.drawRoundedRect(QRectF(14, 3.5, 6.5, 6.5), 1.5, 1.5); g.drawRoundedRect(QRectF(3.5, 14, 6.5, 6.5), 1.5, 1.5);
        dot(6.75, 6.75, 1.1); dot(17.25, 6.75, 1.1); dot(6.75, 17.25, 1.1);
        dot(14.5, 14.5, 1.1); dot(19.5, 14.5, 1.1); dot(17, 17, 1.1); dot(14.5, 19.5, 1.1); dot(19.5, 19.5, 1.1);
    } else if (name == "info") {
        g.drawEllipse(QPointF(12, 12), 8.5, 8.5); g.drawLine(QPointF(12, 11), QPointF(12, 16.5)); dot(12, 7.8, 1.1);
    }
    g.end();
    return QIcon(pm);
}

static QString rgba(const QColor& c, int a) { return QString("rgba(%1,%2,%3,%4)").arg(c.red()).arg(c.green()).arg(c.blue()).arg(a); }

// One clock for every spinner, so they all turn together.
static qreal spinAngle() {
    static QElapsedTimer t = [] { QElapsedTimer x; x.start(); return x; }();
    return (t.elapsed() % 800) * 360.0 / 800;
}
static void drawSpinner(QPainter& g, const QPointF& c, qreal radius, const QColor& col, qreal pen) {
    const QRectF r(c.x() - radius, c.y() - radius, radius * 2, radius * 2);
    QColor track = col; track.setAlphaF(0.22);
    g.setBrush(Qt::NoBrush);
    g.setPen(QPen(track, pen)); g.drawEllipse(r);
    g.setPen(QPen(col, pen, Qt::SolidLine, Qt::RoundCap)); g.drawArc(r, int(-spinAngle() * 16), 100 * 16);
}
QIcon spinnerIcon(const QColor& col) {
    QPixmap pm(48, 48); pm.setDevicePixelRatio(2.0); pm.fill(Qt::transparent);
    QPainter g(&pm); g.setRenderHint(QPainter::Antialiasing);
    drawSpinner(g, QPointF(12, 12), 7.5, col, 2.2);
    g.end();
    return QIcon(pm);
}

QString buildStyleSheet(const Palette& p) {
    QString bg = p.bg.name(), card = p.card.name(), card2 = p.card2.name(), tx = p.tx.name(), mut = p.mut.name(), a = p.a.name(), b = p.b.name();
    QString line = rgba(p.tx, p.dark ? 28 : 36);
    QString s = QString(R"(
QWidget { color: %1; font-family: "Segoe UI Variable", "Segoe UI", "Leelawadee UI", "Khmer UI", "Noto Sans Khmer", sans-serif; font-size: 10pt; }
QMainWindow, QDialog { background: %2; }
QWidget#root, QWidget#content { background: %2; }
QFrame#sidebar { background: %3; border-right: 1px solid %6; }
QFrame#footer { background: %3; border-top: 1px solid %6; }
QFrame#panel { background: %3; border: 1px solid %6; border-radius: 14px; }
QFrame#soft { background: %5; border: none; border-radius: 16px; }
QLabel { background: transparent; }
QLabel[role="muted"] { color: %4; }
QLabel[role="title"] { font-size: 17pt; font-weight: 700; }
QLabel[role="h2"] { font-size: 12pt; font-weight: 700; }
QLabel[role="error"] { color: #ef4444; }
QLabel#toast { background: %1; color: %2; border-radius: 18px; padding: 10px 20px; font-weight: 600; }
QPushButton { background: %5; border: 1px solid %6; border-radius: 10px; padding: 8px 16px; font-weight: 600; }
QPushButton:hover { background: %7; }
QPushButton:pressed { background: %6; }
QPushButton:disabled { color: %4; }
QPushButton[kind="primary"] { border: none; color: white; background: qlineargradient(x1:0,y1:0,x2:1,y2:1, stop:0 %8, stop:1 %9); }
QPushButton[kind="primary"]:hover { background: qlineargradient(x1:0,y1:0,x2:1,y2:1, stop:0 %9, stop:1 %8); }
QPushButton[kind="danger"] { color: #ef4444; }
QPushButton[kind="ghost"] { background: transparent; border: none; }
QPushButton[kind="ghost"]:hover { background: %5; }
QPushButton[kind="nav"] { background: transparent; border: none; text-align: left; padding: 8px 16px; border-radius: 12px; font-weight: 600; }
QPushButton[kind="nav"]:hover { background: %5; }
QPushButton[kind="nav"][active="true"] { background: %5; color: %8; }
QPushButton[kind="chip"] { background: %3; border: 1px solid %6; border-radius: 15px; padding: 6px 14px; }
QPushButton[kind="chip"]:checked { color: white; border: none; background: qlineargradient(x1:0,y1:0,x2:1,y2:1, stop:0 %8, stop:1 %9); }
QLineEdit, QPlainTextEdit, QTextEdit, QSpinBox, QComboBox { background: %5; border: 1px solid %6; border-radius: 10px; padding: 8px 10px; selection-background-color: %8; selection-color: white; }
QLineEdit:focus, QPlainTextEdit:focus, QSpinBox:focus, QComboBox:focus { border: 1px solid %8; }
QComboBox::drop-down { border: none; width: 26px; }
QComboBox QAbstractItemView { background: %3; border: 1px solid %6; selection-background-color: %7; selection-color: %1; outline: none; padding: 4px; }
QCheckBox { background: transparent; }
QMenu { background: %3; border: 1px solid %6; border-radius: 12px; padding: 6px; }
QMenu::item { padding: 8px 22px 8px 16px; border-radius: 8px; }
QMenu::item:selected { background: %5; }
QMenu::separator { height: 1px; background: %6; margin: 5px 8px; }
QScrollArea { border: none; background: transparent; }
QScrollBar:vertical { background: transparent; width: 10px; margin: 2px; }
QScrollBar::handle:vertical { background: %6; border-radius: 4px; min-height: 30px; }
QScrollBar::handle:vertical:hover { background: %4; }
QScrollBar::add-line, QScrollBar::sub-line { height: 0; width: 0; }
QScrollBar:horizontal { height: 0; }
QToolTip { background: %3; color: %1; border: 1px solid %6; padding: 6px; border-radius: 8px; }
QMessageBox { background: %2; }
)").arg(tx, bg, card, mut, card2, line, rgba(p.tx, p.dark ? 22 : 14), a, b);
    return s;
}

// ------------------------------------------------------------------ ConnectButton
ConnectButton::ConnectButton(QWidget* parent) : QAbstractButton(parent) {
    setFixedSize(sizeHint()); setCursor(Qt::PointingHandCursor); setFocusPolicy(Qt::StrongFocus);
    setToolTip(L("Connect to the selected server")); setAccessibleName("Connect");
    anim_ = new QVariantAnimation(this);
    anim_->setStartValue(0.0); anim_->setEndValue(1.0); anim_->setLoopCount(-1);
    connect(anim_, &QVariantAnimation::valueChanged, this, [this](const QVariant& v) { phase_ = v.toReal(); update(); });
    connect(&Themes::instance(), &Themes::changed, this, [this] { update(); });
}
void ConnectButton::setMode(Mode m) {
    mode_ = m;
    anim_->stop();
    if (m == On) { anim_->setDuration(1800); anim_->start(); }
    else if (m == Busy) { anim_->setDuration(900); anim_->start(); }
    else phase_ = 0;
    setToolTip(L(m == On ? "Disconnect" : m == Busy ? "Cancel" : "Connect to the selected server"));
    setAccessibleName(m == On ? "Disconnect" : m == Busy ? "Cancel connecting" : "Connect");
    update();
}
void ConnectButton::paintEvent(QPaintEvent*) {
    QPainter g(this); g.setRenderHint(QPainter::Antialiasing);
    const Palette& pal = Themes::instance().current();
    const bool dis = !isEnabled(), down = isDown();
    QRectF r = QRectF(rect()).adjusted(8, 8, -8, -8);            // 8 px margin: room for the pulse rings and the shadow
    if (down) r.adjust(1.5, 1.5, -1.5, -1.5);
    const qreal rad = r.height() / 2;

    QColor c1 = pal.a, c2 = pal.b;
    if (mode_ == On) {
        if (hover_ && !dis) { c1 = QColor(248, 113, 113); c2 = QColor(220, 38, 38); }   // "Disconnect"
        else { c1 = QColor(52, 211, 120); c2 = QColor(22, 163, 74); }
    } else if (hover_ && !down && !dis) { c1 = c1.lighter(112); c2 = c2.lighter(112); }
    if (mode_ == Busy) { c1.setAlphaF(0.88); c2.setAlphaF(0.88); }
    if (dis) { c1.setAlphaF(0.35); c2.setAlphaF(0.35); }

    if (mode_ == On && !hover_) {                                 // green pulse rings
        for (int i = 0; i < 2; i++) {
            qreal t = std::fmod(phase_ + i * 0.5, 1.0);
            QColor ring(34, 197, 94); ring.setAlphaF(0.50 * (1 - t));
            qreal grow = t * 7.0;
            g.setPen(QPen(ring, 2)); g.setBrush(Qt::NoBrush);
            g.drawRoundedRect(r.adjusted(-grow, -grow, grow, grow), rad + grow, rad + grow);
        }
    }
    QPainterPath path; path.addRoundedRect(r, rad, rad);
    QPainterPath shadow; shadow.addRoundedRect(r.translated(0, 2.5), rad, rad);
    g.fillPath(shadow, QColor(0, 0, 0, pal.dark ? 70 : 38));
    QLinearGradient grad(r.topLeft(), r.bottomRight()); grad.setColorAt(0, c1); grad.setColorAt(1, c2);
    g.fillPath(path, grad);
    if (hasFocus() && !dis) { QColor fc = pal.tx; fc.setAlphaF(0.55); g.setPen(QPen(fc, 1.6)); g.setBrush(Qt::NoBrush); g.drawRoundedRect(r.adjusted(-3, -3, 3, 3), rad + 3, rad + 3); }

    QString text = L(mode_ == On ? (hover_ ? "Disconnect" : "Connected") : mode_ == Busy ? (hover_ ? "Cancel" : "Connecting…") : "Connect");
    QFont f = font(); f.setPointSizeF(11.5); f.setBold(true); g.setFont(f);
    QFontMetrics fm(f);
    const int iconW = 20, gap = 10, tw = fm.horizontalAdvance(text);
    const qreal x0 = r.center().x() - (iconW + gap + tw) / 2.0;
    QPointF ic(x0 + iconW / 2.0, r.center().y());
    QColor fg = Qt::white; if (dis) fg.setAlphaF(0.7);
    g.setPen(QPen(fg, 2.4, Qt::SolidLine, Qt::RoundCap)); g.setBrush(Qt::NoBrush);
    if (mode_ == Busy) {                                          // spinner arc
        g.drawArc(QRectF(ic.x() - 8, ic.y() - 8, 16, 16), int(-phase_ * 360 * 16), 270 * 16);
    } else {                                                      // power glyph
        g.drawArc(QRectF(ic.x() - 8, ic.y() - 7, 16, 16), 125 * 16, -250 * 16);
        g.drawLine(QPointF(ic.x(), ic.y() - 10), QPointF(ic.x(), ic.y() - 1));
    }
    g.setPen(fg);
    g.drawText(QRectF(x0 + iconW + gap, r.top(), tw + 6, r.height()), Qt::AlignVCenter | Qt::AlignLeft, text);
}

// ------------------------------------------------------------------ ToggleSwitch
ToggleSwitch::ToggleSwitch(const QString& text, QWidget* parent) : QCheckBox(L10n::t(text), parent) {
    setCursor(Qt::PointingHandCursor);
    QSizePolicy sp(QSizePolicy::Preferred, QSizePolicy::Preferred); sp.setHeightForWidth(true); setSizePolicy(sp);
    anim_ = new QVariantAnimation(this); anim_->setDuration(150); anim_->setEasingCurve(QEasingCurve::InOutQuad);
    connect(anim_, &QVariantAnimation::valueChanged, this, [this](const QVariant& v) { pos_ = v.toReal(); update(); });
    connect(this, &QAbstractButton::toggled, this, [this](bool on) { anim_->stop(); anim_->setStartValue(pos_); anim_->setEndValue(on ? 1.0 : 0.0); anim_->start(); });
    connect(&Themes::instance(), &Themes::changed, this, [this] { update(); });
    pos_ = isChecked() ? 1.0 : 0.0;
}
int ToggleSwitch::heightForWidth(int w) const {
    if (text().isEmpty()) return kTrackH + 8;
    QRect tr = fontMetrics().boundingRect(QRect(0, 0, std::max(40, w - kTrackW - kGap), 10000), Qt::TextWordWrap | Qt::AlignLeft, text());
    return std::max(kTrackH + 8, tr.height() + 8);
}
QSize ToggleSwitch::sizeHint() const {
    int tw = text().isEmpty() ? 0 : fontMetrics().horizontalAdvance(text()) + kGap;
    return QSize(kTrackW + tw + 4, kTrackH + 8);
}
QSize ToggleSwitch::minimumSizeHint() const { return QSize(kTrackW + 4, kTrackH + 8); }
void ToggleSwitch::paintEvent(QPaintEvent*) {
    QPainter g(this); g.setRenderHint(QPainter::Antialiasing);
    const Palette& pal = Themes::instance().current();
    if (anim_->state() != QAbstractAnimation::Running) pos_ = isChecked() ? 1.0 : 0.0;   // also covers setChecked() before show
    const bool dis = !isEnabled();
    if (dis) g.setOpacity(0.45);
    QRectF tr(2, (height() - kTrackH) / 2.0, kTrackW, kTrackH);
    QPainterPath track; track.addRoundedRect(tr, kTrackH / 2.0, kTrackH / 2.0);
    QColor off = pal.tx; off.setAlphaF(pal.dark ? (hover_ ? 0.32 : 0.24) : (hover_ ? 0.30 : 0.22));
    g.fillPath(track, off);
    if (pos_ > 0.001) {                                           // accent gradient fades in with the knob
        QLinearGradient gr(tr.topLeft(), tr.topRight()); gr.setColorAt(0, pal.a); gr.setColorAt(1, pal.b);
        g.setOpacity((dis ? 0.45 : 1.0) * pos_); g.fillPath(track, gr); g.setOpacity(dis ? 0.45 : 1.0);
    }
    const qreal d = kTrackH - 6, kx = tr.left() + 3 + (kTrackW - 6 - d) * pos_;
    g.setPen(Qt::NoPen);
    g.setBrush(QColor(0, 0, 0, 45)); g.drawEllipse(QRectF(kx, tr.top() + 3 + 1.2, d, d));      // knob shadow
    g.setBrush(Qt::white); g.drawEllipse(QRectF(kx, tr.top() + 3, d, d));
    if (hasFocus()) { QColor fc = pal.a; fc.setAlphaF(0.7); g.setPen(QPen(fc, 1.8)); g.setBrush(Qt::NoBrush); g.drawRoundedRect(tr.adjusted(-2, -2, 2, 2), kTrackH / 2.0 + 2, kTrackH / 2.0 + 2); }
    if (!text().isEmpty()) {
        g.setPen(pal.tx);
        g.drawText(QRectF(tr.right() + kGap, 0, width() - tr.right() - kGap, height()), Qt::AlignVCenter | Qt::AlignLeft | Qt::TextWordWrap, text());
    }
}

// ------------------------------------------------------------------ ServerCard
static const QColor kOk(34, 197, 94), kWarn(245, 158, 11), kBad(239, 68, 68);

ServerCard::ServerCard(QWidget* parent) : QWidget(parent) {
    setMouseTracking(true); setCursor(Qt::PointingHandCursor);
    setFixedHeight(kHeight);
    hoverAnim_ = new QVariantAnimation(this); hoverAnim_->setDuration(140);
    connect(hoverAnim_, &QVariantAnimation::valueChanged, this, [this](const QVariant& v) { hoverAmt_ = v.toReal(); update(); });
    barAnim_ = new QVariantAnimation(this); barAnim_->setDuration(380); barAnim_->setStartValue(0.0); barAnim_->setEndValue(1.0);
    QEasingCurve oc(QEasingCurve::OutBack); oc.setOvershoot(2.5); barAnim_->setEasingCurve(oc);          // the selection marker grows in with an overshoot
    connect(barAnim_, &QVariantAnimation::valueChanged, this, [this](const QVariant& v) { barAmt_ = v.toReal(); update(); });
    spinAnim_ = new QVariantAnimation(this); spinAnim_->setDuration(1000); spinAnim_->setStartValue(0.0); spinAnim_->setEndValue(360.0); spinAnim_->setLoopCount(-1);
    connect(spinAnim_, &QVariantAnimation::valueChanged, this, [this](const QVariant& v) { spin_ = v.toReal(); update(); });
    chevAnim_ = new QVariantAnimation(this); chevAnim_->setDuration(220); chevAnim_->setEasingCurve(QEasingCurve::OutQuad);
    connect(chevAnim_, &QVariantAnimation::valueChanged, this, [this](const QVariant& v) { chev_ = v.toReal(); update(); });
    pingTimer_.setInterval(30);
    connect(&pingTimer_, &QTimer::timeout, this, [this] { update(pingRect()); });
    popAnim_ = new QVariantAnimation(this); popAnim_->setDuration(320); popAnim_->setStartValue(0.0); popAnim_->setEndValue(1.0);
    QEasingCurve pc(QEasingCurve::OutBack); pc.setOvershoot(3.0); popAnim_->setEasingCurve(pc);
    connect(popAnim_, &QVariantAnimation::valueChanged, this, [this](const QVariant& v) { popAmt_ = v.toReal(); update(); });
    connect(&Themes::instance(), &Themes::changed, this, [this] { update(); });
}

void ServerCard::syncPingSpin() {
    if (!header_ && !notice_ && ping_ == ServerEntry::PING_TESTING) { if (!pingTimer_.isActive()) pingTimer_.start(); }
    else pingTimer_.stop();
}
void ServerCard::popPing() { popAnim_->stop(); popAmt_ = 0; popAnim_->start(); }
void ServerCard::setPing(int ms) {
    if (ping_ == ms) return;
    const bool arrived = ping_ == ServerEntry::PING_TESTING;
    ping_ = ms; syncPingSpin();
    if (arrived) popPing(); else { popAnim_->stop(); popAmt_ = 1; }
    update();
}
QString ServerCard::pingText() const {
    if (ping_ == ServerEntry::PING_TESTING) return QString();                       // a spinner instead
    if (ping_ == ServerEntry::PING_FAILED) return L("Timeout");
    return ping_ >= 0 ? QString("%1 ms").arg(ping_) : L("Test");
}

// the refresh arrow of ic_refresh.xml, turned by angle degrees around c
static void drawRefresh(QPainter& g, const QPointF& c, qreal angle, const QColor& col) {
    g.save(); g.translate(c); g.rotate(angle); g.scale(0.85, 0.85);
    g.setPen(QPen(col, 2.2, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin)); g.setBrush(Qt::NoBrush);
    g.drawArc(QRectF(-8, -8, 16, 16), 45 * 16, 315 * 16);
    g.drawPolyline(QPolygonF{QPointF(8, -8), QPointF(8, -3.5), QPointF(3.5, -3.5)});
    g.restore();
}

void ServerCard::setHeader(const QString& id, const QString& name, int count, const QString& expLine, bool expired, bool collapsed, bool updating, bool animateChevron) {
    pingTimer_.stop(); popAnim_->stop(); popAmt_ = 1;
    header_ = true; id_ = id; name_ = name; count_ = count; expLine_ = expLine; expired_ = expired; updating_ = updating;
    locked_ = notice_ = selected_ = active_ = false; hover_ = -1; setToolTip(QString());
    const qreal want = collapsed ? -90 : 0;
    if (animateChevron) { chevAnim_->stop(); chevAnim_->setStartValue(collapsed ? 0.0 : -90.0); chevAnim_->setEndValue(want); chev_ = collapsed ? 0 : -90; chevAnim_->start(); }
    else if (chevAnim_->state() != QAbstractAnimation::Running) chev_ = want;
    if (updating && spinAnim_->state() != QAbstractAnimation::Running) spinAnim_->start();
    if (!updating) { spinAnim_->stop(); spin_ = 0; }
    update();
}

void ServerCard::paintHeader(QPainter& g) {
    const Palette& pal = Themes::instance().current();
    if (hoverAmt_ > 0) { QColor h = pal.a; h.setAlphaF(0.08 * hoverAmt_); g.setPen(Qt::NoPen); g.setBrush(h); g.drawRoundedRect(rect().adjusted(2, 2, -2, -2), 14, 14); }
    QRectF box(12, (height() - 40) / 2.0, 40, 40);
    QLinearGradient gr(box.topLeft(), box.bottomRight()); gr.setColorAt(0, pal.a); gr.setColorAt(1, pal.b);
    g.setPen(Qt::NoPen); g.setBrush(gr); g.drawRoundedRect(box, 12, 12);
    g.save(); g.translate(box.topLeft() + QPointF(10, 10)); g.scale(20.0 / 24, 20.0 / 24);          // ic_inbox
    g.setPen(QPen(Qt::white, 2, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin)); g.setBrush(Qt::NoBrush);
    g.drawPolyline(QPolygonF{QPointF(22, 12), QPointF(16, 12), QPointF(14, 15), QPointF(10, 15), QPointF(8, 12), QPointF(2, 12)});
    g.drawPolygon(QPolygonF{QPointF(5.5, 5), QPointF(2, 12), QPointF(2, 19), QPointF(3, 20), QPointF(21, 20), QPointF(22, 19), QPointF(22, 12), QPointF(18.5, 5), QPointF(17, 4), QPointF(7, 4)});
    g.restore();
    const int x = 64, w = std::max(10, width() - x - 90);
    const bool exp = !expLine_.isEmpty();
    QFont f = font(); f.setPointSizeF(11.5); f.setBold(true); g.setFont(f); g.setPen(pal.tx);
    Flags::draw(g, QRect(x, exp ? 12 : 20, w, 22), name_);
    QFont f2 = font(); f2.setPointSizeF(9); g.setFont(f2); g.setPen(pal.mut);
    g.drawText(QRect(x, exp ? 35 : 43, w, 17), Qt::AlignVCenter, L10n::t(count_ == 1 ? QString("SUB · 1 server") : QString("SUB · %1 servers").arg(count_)));
    if (exp) { f2.setBold(true); g.setFont(f2); g.setPen(expired_ ? kBad : pal.mut); g.drawText(QRect(x, 53, w, 17), Qt::AlignVCenter, QFontMetrics(f2).elidedText(L10n::t(expLine_), Qt::ElideRight, w)); }
    QRect ur = updateRect();
    if (hover_ == 0) { QColor hb = pal.a; hb.setAlphaF(0.18); g.setPen(Qt::NoPen); g.setBrush(hb); g.drawEllipse(ur.adjusted(3, 3, -3, -3)); }
    drawRefresh(g, QRectF(ur).center(), spin_, pal.a);
    g.save(); g.translate(width() - 24, height() / 2.0); g.rotate(chev_);
    g.setPen(QPen(pal.mut, 2.2, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin)); g.setBrush(Qt::NoBrush);
    g.drawPolyline(QPolygonF{QPointF(-5, -2.5), QPointF(0, 2.5), QPointF(5, -2.5)});
    g.restore();
}

QString ServerCard::shortName(const QString& n) {            // folder name on the card: at most 5 letters, then "..."
    QString t = n.trimmed().replace('\n', ' ');
    return t.size() <= 5 ? t : t.left(5) + "...";
}

void ServerCard::setData(const ServerEntry& e, const QString& groupName, bool selected, bool active) {
    const auto& p = e.profile;
    const bool arrived = !header_ && id_ == e.id && ping_ == ServerEntry::PING_TESTING && e.pingMs != ServerEntry::PING_TESTING;
    if (id_ != e.id) { popAnim_->stop(); popAmt_ = 1; }
    header_ = updating_ = false; spinAnim_->stop(); chevAnim_->stop();
    id_ = e.id; name_ = QString::fromStdString(p.name);
    locked_ = p.lock; expired_ = p.isExpired(); notice_ = p.notice;
    unsupported_ = !p.unsupportedReason().empty();
    type_ = transportLabel(p);
    group_ = groupName; ping_ = e.pingMs; active_ = active;
    detail_ = notice_ ? QString("Renew it, then update the subscription") : QString();   // translated when painted
    setToolTip(unsupported_ ? L10n::t(QString::fromStdString(p.unsupportedReason())) : notice_ ? L("Click to check the subscription now") : QString());
    selected_ = selected; barAmt_ = 1; barAnim_->stop();         // the grow-in only plays from setSelected() (a real pick)
    hover_ = -1;
    syncPingSpin(); if (arrived) popPing();
    update();
}
void ServerCard::setSelected(bool s) {
    if (s == selected_) return;
    selected_ = s;
    if (s) { barAmt_ = 0; barAnim_->stop(); barAnim_->start(); } else barAmt_ = 1;
    update();
}
void ServerCard::hoverTo(qreal v) { hoverAnim_->stop(); hoverAnim_->setStartValue(hoverAmt_); hoverAnim_->setEndValue(v); hoverAnim_->start(); }

QRect ServerCard::iconRect(int i) const { return QRect(width() - 12 - 32 * (3 - i), 10, 30, 30); }
QRect ServerCard::pingRect() const {
    QFont f = font(); f.setPointSizeF(9); f.setBold(true);
    QFontMetrics fm(f);
    int left = selected_ ? 26 : 20, x = left;
    QFont tf = font(); tf.setPointSizeF(8.5); QFontMetrics tm(tf);
    if (!locked_) x += tm.horizontalAdvance(type_) + 18 + 6;
    if (!group_.isEmpty()) { QFont gf = font(); gf.setPointSizeF(8.5); x += 14 + QFontMetrics(gf).horizontalAdvance(shortName(group_)) + 10; }
    if (active_) x += tm.horizontalAdvance(L("on")) + 14 + 6;
    return QRect(x, height() - 12 - 22, ping_ == ServerEntry::PING_TESTING ? 34 : fm.horizontalAdvance(pingText()) + 16, 22);
}
int ServerCard::hit(const QPoint& p) const {
    if (header_) return updateRect().contains(p) ? 0 : -1;
    for (int i = 0; i < 3; i++) { if (locked_ && i < 2) continue; if (iconRect(i).contains(p)) return i; }
    if (!notice_ && pingRect().contains(p)) return 3;
    return -1;
}
void ServerCard::mouseMoveEvent(QMouseEvent* e) { int h = hit(e->pos()); if (h != hover_) { hover_ = h; update(); } }
void ServerCard::mousePressEvent(QMouseEvent* e) {
    if (e->button() != Qt::LeftButton) return;
    const QString id = id_;                    // a click may re-fill this pooled card
    if (header_) { if (hit(e->pos()) != 0) emit clicked(id); else if (!updating_) emit updateRequested(id); return; }
    switch (hit(e->pos())) {
        case 0: emit editRequested(id_); return;
        case 1: emit shareRequested(id_); return;
        case 2: emit deleteRequested(id_); return;
        case 3: emit pingRequested(id_); return;
    }
    emit clicked(id_);
}
void ServerCard::mouseDoubleClickEvent(QMouseEvent* e) { if (!header_ && hit(e->pos()) < 0 && !notice_) emit doubleClicked(id_); }
void ServerCard::contextMenuEvent(QContextMenuEvent* e) { emit menuRequested(id_, e->globalPos()); }

void ServerCard::paintEvent(QPaintEvent*) {
    if (alpha_ <= 0.003) return;
    QPainter g(this); g.setRenderHint(QPainter::Antialiasing);
    const Palette& pal = Themes::instance().current();
    g.setOpacity(alpha_);
    if (scale_ != 1.0) { QPointF c(width() / 2.0, height() / 2.0); g.translate(c); g.scale(scale_, scale_); g.translate(-c); }
    if (header_) { paintHeader(g); return; }
    QRectF r = QRectF(rect()).adjusted(1, 1, -1, -1);
    QPainterPath path; path.addRoundedRect(r, 14, 14);
    g.fillPath(path, Palette::mix(pal.card, pal.card2, hoverAmt_ * 0.55));
    if (selected_) {                                             // gradient wash like the phone cards
        QLinearGradient gr(r.topLeft(), r.bottomRight());
        QColor a = pal.a, b = pal.b; a.setAlphaF(pal.dark ? 0.30 : 0.20); b.setAlphaF(pal.dark ? 0.18 : 0.12);
        gr.setColorAt(0, a); gr.setColorAt(1, b);
        g.fillPath(path, gr);
        g.setPen(QPen(pal.a, 1.4)); g.setBrush(Qt::NoBrush); g.drawPath(path);
        QLinearGradient bar(r.left(), r.top(), r.left(), r.bottom()); bar.setColorAt(0, pal.a); bar.setColorAt(1, pal.b);
        qreal bh = (r.height() - 40) * std::max(0.0, barAmt_), cy = r.center().y();
        g.setPen(Qt::NoPen); g.setBrush(bar); g.drawRoundedRect(QRectF(r.left() + 7, cy - bh / 2, 4, bh), 2, 2);
    } else {
        QColor edge = pal.tx; edge.setAlphaF(pal.dark ? 0.07 : 0.10); g.setPen(QPen(edge, 1)); g.setBrush(Qt::NoBrush); g.drawPath(path);
    }
    const int left = selected_ ? 26 : 20;
    QFont f = font(); f.setPointSizeF(11.5); f.setBold(true); g.setFont(f);
    g.setPen((expired_ || notice_) ? kBad : pal.tx);
    int textRight = width() - 12 - 32 * (locked_ ? 1 : 3) - 6;
    Flags::draw(g, QRect(left, 10, textRight - left, 24), name_);   // flag emoji drawn as images (Windows fonts have none)
    QFont f2 = font(); f2.setPointSizeF(9);
    if (notice_) { g.setFont(f2); g.setPen(pal.mut); g.drawText(QRect(left, 34, width() - left - 16, 18), Qt::AlignVCenter, QFontMetrics(f2).elidedText(L10n::t(detail_), Qt::ElideMiddle, width() - left - 16)); }

    // second row: [transport] [folder] [on] [latency]
    const int rowY = height() - 12 - 22;
    int x = left;
    QFont tf = font(); tf.setPointSizeF(8.5); g.setFont(tf);
    QFontMetrics tm(tf);
    if (!locked_) {                                              // locked servers hide transport / edit / share, like the phone
        int w = tm.horizontalAdvance(type_) + 18;
        g.setPen(Qt::NoPen); g.setBrush(pal.card2); g.drawRoundedRect(QRect(x, rowY, w, 22), 8, 8);
        QColor tb = pal.tx; tb.setAlphaF(0.08); g.setBrush(tb); g.drawRoundedRect(QRect(x, rowY, w, 22), 8, 8);
        g.setPen(pal.mut); g.drawText(QRect(x, rowY, w, 22), Qt::AlignCenter, type_);
        x += w + 6;
    }
    if (!group_.isEmpty()) {                                     // folder icon + name (All view only)
        g.setPen(Qt::NoPen); g.setBrush(pal.a);
        g.drawRoundedRect(QRectF(x + 1, rowY + 6.5, 10, 8), 2, 2); g.drawRoundedRect(QRectF(x + 1, rowY + 4.5, 5, 3), 1.2, 1.2);
        g.setPen(pal.mut); QString sn = shortName(group_);
        g.drawText(QRect(x + 14, rowY, tm.horizontalAdvance(sn) + 4, 22), Qt::AlignVCenter | Qt::AlignLeft, sn);
        x += 14 + tm.horizontalAdvance(sn) + 10;
    }
    if (active_) {
        const QString on = L("on");
        int w = tm.horizontalAdvance(on) + 14;
        g.setPen(Qt::NoPen); g.setBrush(pal.card2); g.drawRoundedRect(QRect(x, rowY, w, 22), 8, 8);
        g.setPen(kOk); g.drawText(QRect(x, rowY, w, 22), Qt::AlignCenter, on);
        x += w + 6;
    }
    if (!notice_) {
        QRect pr = pingRect();
        QColor col = pal.mut;
        if (ping_ == ServerEntry::PING_FAILED) col = kBad;
        else if (ping_ >= 0) col = ping_ < 400 ? kOk : ping_ < 1000 ? kWarn : kBad;
        if (hover_ == 3) { QColor hb = col; hb.setAlphaF(0.16); g.setPen(Qt::NoPen); g.setBrush(hb); g.drawRoundedRect(pr, 10, 10); }
        QFont pf = font(); pf.setPointSizeF(9); pf.setBold(true); g.setFont(pf); g.setPen(col);
        if (ping_ == ServerEntry::PING_TESTING) drawSpinner(g, QRectF(pr).center(), 6.5, pal.a, 2.0);
        else if (popAmt_ >= 1.0 && popAnim_->state() != QAbstractAnimation::Running) g.drawText(pr, Qt::AlignCenter, pingText());
        else {                                                  // the new value grows and fades in with a small overshoot
            g.save();
            const QPointF c = QRectF(pr).center(); const qreal k = 0.5 + 0.5 * popAmt_;
            g.translate(c); g.scale(k, k); g.translate(-c);
            g.setOpacity(alpha_ * std::clamp(popAmt_, 0.0, 1.0));
            g.drawText(pr.adjusted(-8, 0, 8, 0), Qt::AlignCenter, pingText());
            g.restore();
        }
    }

    // action icons: edit, share (not on locked servers), delete. Always there like on the phone, brighter under the mouse.
    for (int i = 0; i < 3; i++) {
        if (locked_ && i < 2) continue;
        QRect ir = iconRect(i);
        g.setOpacity(alpha_ * (0.55 + 0.45 * hoverAmt_));
        if (hover_ == i) { QColor hb = i == 2 ? kBad : pal.a; hb.setAlphaF(0.18); g.setPen(Qt::NoPen); g.setBrush(hb); g.drawRoundedRect(ir, 9, 9); }
        QColor ic = i == 2 ? (hover_ == 2 ? kBad : pal.mut) : (hover_ == i ? pal.a : pal.mut);
        g.setPen(QPen(ic, 1.7, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin)); g.setBrush(Qt::NoBrush);
        QPointF c = ir.center();
        if (i == 0) {
            QPainterPath pp; pp.moveTo(c.x() - 6, c.y() + 6); pp.lineTo(c.x() - 6, c.y() + 2); pp.lineTo(c.x() + 3, c.y() - 7); pp.lineTo(c.x() + 7, c.y() - 3); pp.lineTo(c.x() - 2, c.y() + 6); pp.closeSubpath(); g.drawPath(pp);
        } else if (i == 1) {
            g.setBrush(ic); g.drawEllipse(QPointF(c.x() - 5, c.y()), 2.2, 2.2); g.drawEllipse(QPointF(c.x() + 5, c.y() - 5), 2.2, 2.2); g.drawEllipse(QPointF(c.x() + 5, c.y() + 5), 2.2, 2.2);
            g.drawLine(QPointF(c.x() - 5, c.y()), QPointF(c.x() + 5, c.y() - 5)); g.drawLine(QPointF(c.x() - 5, c.y()), QPointF(c.x() + 5, c.y() + 5));
        } else {
            g.drawLine(QPointF(c.x() - 6, c.y() - 4), QPointF(c.x() + 6, c.y() - 4)); g.drawLine(QPointF(c.x() - 2, c.y() - 7), QPointF(c.x() + 2, c.y() - 7));
            QPainterPath tp; tp.moveTo(c.x() - 4.5, c.y() - 4); tp.lineTo(c.x() - 3.5, c.y() + 7); tp.lineTo(c.x() + 3.5, c.y() + 7); tp.lineTo(c.x() + 4.5, c.y() - 4); g.drawPath(tp);
        }
    }
}

// ------------------------------------------------------------------ CardGrid
static QEasingCurve fallCurve() {                                // PathInterpolator(0.2, 0.9, 0.3, 1) of Anim.kt
    QEasingCurve c(QEasingCurve::BezierSpline);
    c.addCubicBezierSegment(QPointF(0.2, 0.9), QPointF(0.3, 1.0), QPointF(1.0, 1.0));
    return c;
}
static qreal overshoot(qreal t, qreal tension) { t -= 1; return t * t * ((tension + 1) * t + tension) + 1; }   // OvershootInterpolator
static qreal decel(qreal t) { return 1 - (1 - t) * (1 - t); }

CardGrid::CardGrid(QWidget* parent) : QWidget(parent) {
    timer_.setInterval(16); timer_.setTimerType(Qt::PreciseTimer);
    connect(&timer_, &QTimer::timeout, this, [this] { tick(); });
    swapTimer_.setSingleShot(true);
    connect(&swapTimer_, &QTimer::timeout, this, [this] { auto f = pendingSwap_; pendingSwap_ = nullptr; if (f) f(); });
    setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Fixed);
}

QPoint CardGrid::posOf(int i) const { return i >= 0 && i < geo_.size() ? geo_[i].topLeft() : QPoint(); }

void CardGrid::release(ServerCard* c) {
    items_.erase(std::remove_if(items_.begin(), items_.end(), [c](const Item& x) { return x.c == c; }), items_.end());
    c->setAnim(1, 1); c->hide();
    for (auto it = live_.begin(); it != live_.end(); ++it) if (it.value() == c) { live_.erase(it); break; }
    idx_.remove(c);
    pool_.append(c);
}
void CardGrid::releaseAll() { for (auto* c : QList<ServerCard*>(live_.values())) release(c); }

void CardGrid::setIds(const QStringList& ids, const QSet<QString>& boxed) {
    if (ids == ids_ && boxed == boxed_) { refreshCards(); return; }                   // same list: only re-fill the cards
    timer_.stop(); items_.clear();
    releaseAll();
    ids_ = ids; boxed_ = boxed;
    relayout(); update();
}

void CardGrid::refreshCards() {
    if (!bind_) return;
    for (auto it = live_.begin(); it != live_.end(); ++it) bind_(it.value(), it.key());
}

void CardGrid::setViewport(int top, int height) {
    if (top == vpTop_ && height == vpH_) return;
    vpTop_ = top; vpH_ = std::max(1, height);
    updateVisible();
}

void CardGrid::relayout() {
    int w = width() > 0 ? width() : parentWidget() ? parentWidget()->width() : 340;
    cols_ = std::max(1, (w + spacing_) / (340 + spacing_));
    cw_ = (w - (cols_ - 1) * spacing_) / cols_;
    // plain cards flow in columns; a subscription header takes a full row, its servers sit inset on the panel under it
    const int h = ServerCard::kHeight, rowH = h + spacing_, inset = 10;
    geo_.resize(ids_.size());
    int col = 0, y = 0; bool prev = false;
    for (int i = 0; i < ids_.size(); i++) {
        const bool head = ids_[i].startsWith("sub:"), in = boxed_.contains(ids_[i]);
        if ((head || in != prev) && col) { col = 0; y += rowH; }
        prev = in;
        if (head) { geo_[i] = QRect(0, y, w, h); y += rowH; continue; }
        const int bw = in ? (w - 2 * inset - (cols_ - 1) * spacing_) / cols_ : cw_;
        geo_[i] = QRect((in ? inset : 0) + col * (bw + spacing_), y, bw, h);
        if (++col == cols_) { col = 0; y += rowH; }
    }
    contentH_ = ids_.isEmpty() ? 0 : (col ? y + h : y - spacing_) + (prev ? 10 : 0);
    if (height() != contentH_) setFixedHeight(contentH_);
    for (auto it = idx_.begin(); it != idx_.end(); ++it) { it.key()->resize(geo_[it.value()].size()); if (items_.isEmpty()) it.key()->move(posOf(it.value())); }
    updateVisible(); update();
}

void CardGrid::paintEvent(QPaintEvent*) {
    QPainter g(this); g.setRenderHint(QPainter::Antialiasing);
    const Palette& p = Themes::instance().current();
    for (int i = 0; i < ids_.size(); i++) {
        if (!ids_[i].startsWith("sub:")) continue;
        int e = i; while (e + 1 < ids_.size() && boxed_.contains(ids_[e + 1])) e++;
        if (e == i) continue;                                    // folded: header only
        QRectF r(0.5, geo_[i].top() + 0.5, width() - 1, geo_[e].bottom() - geo_[i].top() + 9);
        QLinearGradient gr(r.topLeft(), r.bottomRight());
        QColor a = p.a, b = p.b, line = p.a; a.setAlphaF(0.16); b.setAlphaF(0.07); line.setAlphaF(0.28);
        gr.setColorAt(0, a); gr.setColorAt(1, b);
        g.setPen(QPen(line, 1)); g.setBrush(gr); g.drawRoundedRect(r, 20, 20);
    }
}

void CardGrid::updateVisible() {
    int n = ids_.size();
    if (!make_ || !bind_ || geo_.size() != n) return;
    const int margin = 2 * (ServerCard::kHeight + spacing_);
    int first = 0; while (first < n && geo_[first].bottom() < vpTop_ - margin) first++;
    int last = first; while (last < n && geo_[last].top() <= vpTop_ + vpH_ + margin) last++;     // [first, last)
    for (auto* c : QList<ServerCard*>(idx_.keys())) { int i = idx_.value(c); if (i < first || i >= last) release(c); }
    for (int i = first; i < last; i++) {
        const QString& id = ids_[i];
        if (live_.contains(id)) continue;
        ServerCard* c = pool_.isEmpty() ? make_(this) : pool_.takeLast();
        bind_(c, id);
        live_[id] = c; idx_[c] = i;
        c->resize(geo_[i].size()); c->move(posOf(i)); c->setAnim(1, 1); c->show();
    }
}

void CardGrid::place(ServerCard* c, qreal dy, qreal alpha, qreal scale) {
    c->move(posOf(idx_.value(c)) + QPoint(0, (int)std::lround(dy)));
    c->setAnim(alpha, scale);
}

QList<ServerCard*> CardGrid::liveSorted() const {
    QList<ServerCard*> v = idx_.keys();
    std::sort(v.begin(), v.end(), [this](ServerCard* a, ServerCard* b) { return idx_.value(a) < idx_.value(b); });
    return v;
}

void CardGrid::startItems(const QList<Item>& items) {
    items_ = items;
    clock_.start();
    if (!timer_.isActive()) timer_.start();
}

void CardGrid::settle() {
    timer_.stop(); items_.clear();
    for (auto* c : idx_.keys()) place(c, 0, 1, 1);
}

void CardGrid::waterfall(int startDelay) {
    settle();
    QList<Item> it; int i = 0;
    for (auto* c : liveSorted()) {
        if (c->y() + c->height() < vpTop_ || c->y() > vpTop_ + vpH_) continue;           // off screen: nothing to animate
        it.append({c, In, startDelay + std::min(i, 14) * 55, 480, 0}); place(c, -26, 0, 0.94); i++;
    }
    if (!it.isEmpty()) startItems(it);
}

void CardGrid::switchFolder(std::function<void()> swap) {
    swapTimer_.stop();
    QList<Item> it; int i = 0;
    for (auto* c : liveSorted()) {
        if (c->y() + c->height() < vpTop_ || c->y() > vpTop_ + vpH_) continue;
        it.append({c, Out, std::min(i, 7) * 28, 170, 0}); i++;
    }
    pendingSwap_ = [this, swap] { settle(); swap(); waterfall(0); };
    if (it.isEmpty()) { auto f = pendingSwap_; pendingSwap_ = nullptr; f(); return; }
    startItems(it);
    swapTimer_.start(std::min((int)it.size(), 8) * 28 + 170);
}

void CardGrid::wave(const QString& centerId) {
    ServerCard* ctr = live_.value(centerId);
    if (!ctr || (!items_.isEmpty() && items_.first().kind != Wave)) return;           // never fight a folder animation
    int cpos = idx_.value(ctr);
    QList<Item> it;
    for (auto* c : idx_.keys()) { int d = std::abs(idx_.value(c) - cpos); if (d <= 8) it.append({c, Wave, d * 40, d == 0 ? 460 : 560, d}); }
    startItems(it);
}

void CardGrid::tick() {
    qint64 el = clock_.elapsed();
    static const QEasingCurve fall = fallCurve();
    bool alive = false;
    for (const Item& x : items_) {
        qint64 t = el - x.delay;
        if (t < 0) { alive = true; if (x.kind == In) place(x.c, -26, 0, 0.94); continue; }
        qreal p = std::min(1.0, (qreal)t / x.dur);
        if (p < 1.0) alive = true;
        switch (x.kind) {
            case In: { qreal e = fall.valueForProgress(p); place(x.c, -26 * (1 - e), e, 0.94 + 0.06 * e); break; }
            case Out: place(x.c, 16 * p * p, 1 - p * p, 1); break;
            case Wave:
                if (x.dist == 0) {                               // picked card: dips to 0.965 and springs back
                    qreal s = p < 0.25 ? 1 - 0.035 * decel(p / 0.25) : 0.965 + 0.035 * overshoot((p - 0.25) / 0.75, 3.0);
                    place(x.c, 0, 1, s);
                } else {                                         // neighbours: dip by amp, spring back with overshoot
                    qreal amp = 8 * (1 - x.dist * 0.09);
                    qreal dy = p < 0.3 ? amp * decel(p / 0.3) : amp * (1 - overshoot((p - 0.3) / 0.7, 2.6));
                    place(x.c, dy, 1, 1);
                }
                break;
        }
    }
    if (!alive) {
        bool wasOut = !items_.isEmpty() && items_.first().kind == Out;
        if (wasOut) { timer_.stop(); items_.clear(); return; }       // rows stay faded until the swap runs
        settle();
    }
}

// ------------------------------------------------------------------ FolderChip
FolderChip::FolderChip(const QString& gid, QWidget* parent) : QAbstractButton(parent), gid_(gid) {
    setCursor(Qt::PointingHandCursor); setFocusPolicy(Qt::StrongFocus); setCheckable(false);
    popAnim_ = new QVariantAnimation(this); popAnim_->setDuration(340); popAnim_->setStartValue(0.88); popAnim_->setEndValue(1.0);
    QEasingCurve oc(QEasingCurve::OutBack); oc.setOvershoot(3.0); popAnim_->setEasingCurve(oc);
    connect(popAnim_, &QVariantAnimation::valueChanged, this, [this](const QVariant& v) { scale_ = v.toReal(); update(); });
    connect(&Themes::instance(), &Themes::changed, this, [this] { update(); });
}
void FolderChip::bind(const QString& label, int count, bool on) {
    if (label == label_ && count == count_ && on == on_) return;
    label_ = label; count_ = count; on_ = on;
    updateGeometry(); update();
}
void FolderChip::pop() { popAnim_->stop(); popAnim_->start(); }
QSize FolderChip::sizeHint() const {
    QFont f = font(); f.setPointSizeF(10); f.setBold(true);
    QFontMetrics fm(f); QFont cf = font(); cf.setPointSizeF(9); QFontMetrics cm(cf);
    int lw = std::min(150, fm.horizontalAdvance(label_));
    return QSize(12 + 15 + 7 + lw + 6 + cm.horizontalAdvance(QString::number(count_)) + 13 + 12, 34 + 10);     // + room for the glow
}
void FolderChip::paintEvent(QPaintEvent*) {
    QPainter g(this); g.setRenderHint(QPainter::Antialiasing);
    const Palette& pal = Themes::instance().current();
    QRectF full = QRectF(rect());
    QRectF r(full.left() + 6, full.top() + 3, full.width() - 12, 34);
    qreal sc = scale_ * (pressed_ ? 0.95 : 1.0);
    g.translate(full.center()); g.scale(sc, sc); g.translate(-full.center());
    const qreal rad = r.height() / 2;                                // radius 99dp on the phone = a full pill
    QPainterPath path; path.addRoundedRect(r, rad, rad);
    if (on_) {
        for (int i = 3; i >= 1; i--) {                               // soft glow under the picked pill
            QColor gl = pal.a; gl.setAlphaF(0.13 * (4 - i) / 3.0);
            QPainterPath gp; gp.addRoundedRect(r.adjusted(-i * 1.4, -i * 0.6 + 2, i * 1.4, i * 1.8 + 2), rad + i, rad + i); g.fillPath(gp, gl);
        }
        QLinearGradient gr(r.topLeft(), r.bottomRight()); gr.setColorAt(0, pal.a); gr.setColorAt(1, pal.b);
        g.fillPath(path, gr);
    } else {
        QColor bg = Palette::mix(pal.card, pal.card2, hover_ ? 0.6 : 0.0);
        g.fillPath(path, bg);
    }
    QColor fg = on_ ? QColor(Qt::white) : pal.tx, ic = on_ ? QColor(Qt::white) : pal.a, cc = on_ ? QColor(255, 255, 255, 205) : pal.mut;
    qreal x = r.left() + 12, cy = r.center().y();
    g.setPen(QPen(ic, 1.6, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin)); g.setBrush(Qt::NoBrush);
    if (gid_.isEmpty()) { for (int a = 0; a < 2; a++) for (int b = 0; b < 2; b++) g.drawRoundedRect(QRectF(x + a * 8, cy - 7.5 + b * 8, 6.5, 6.5), 1.6, 1.6); }     // grid
    else {                                                           // folder
        QPainterPath fp; fp.moveTo(x, cy - 5); fp.lineTo(x + 5.5, cy - 5); fp.lineTo(x + 7.5, cy - 3); fp.lineTo(x + 15, cy - 3); fp.lineTo(x + 15, cy + 6.5); fp.lineTo(x, cy + 6.5); fp.closeSubpath(); g.drawPath(fp);
    }
    QFont f = font(); f.setPointSizeF(10); f.setBold(true); g.setFont(f); g.setPen(fg);
    QFontMetrics fm(f);
    x += 15 + 7;
    int labW = std::min(150, Flags::width(label_, f));
    Flags::draw(g, QRect(qRound(x), qRound(r.top()), labW + 2, qRound(r.height())), label_);
    x += labW + 6;
    QFont cf = font(); cf.setPointSizeF(9); g.setFont(cf); g.setPen(cc);
    g.drawText(QRectF(x, r.top(), 60, r.height()), Qt::AlignVCenter | Qt::AlignLeft, QString::number(count_));
    if (hasFocus()) { QColor fcol = pal.a; fcol.setAlphaF(0.7); g.setPen(QPen(fcol, 1.6)); g.setBrush(Qt::NoBrush); g.drawRoundedRect(r.adjusted(-2, -2, 2, 2), rad + 2, rad + 2); }
}

// ------------------------------------------------------------------ SpinButton
SpinButton::SpinButton(QWidget* parent) : QAbstractButton(parent) {
    setCursor(Qt::PointingHandCursor);
    anim_ = new QVariantAnimation(this); anim_->setDuration(1000); anim_->setStartValue(0.0); anim_->setEndValue(360.0); anim_->setLoopCount(-1);
    connect(anim_, &QVariantAnimation::valueChanged, this, [this](const QVariant& v) { angle_ = v.toReal(); update(); });
    connect(&Themes::instance(), &Themes::changed, this, [this] { update(); });
}
void SpinButton::setBusy(bool b) {
    if (b == busy_) return;
    busy_ = b; setEnabled(!b);
    if (b) anim_->start(); else { anim_->stop(); angle_ = 0; }
    update();
}
void SpinButton::paintEvent(QPaintEvent*) {
    QPainter g(this); g.setRenderHint(QPainter::Antialiasing);
    const Palette& p = Themes::instance().current();
    if (busy_) g.setOpacity(0.55);
    QColor bg = p.a; bg.setAlphaF(isDown() ? 0.28 : underMouse() ? 0.22 : 0.14);
    g.setPen(Qt::NoPen); g.setBrush(bg); g.drawRoundedRect(rect(), height() / 2.0, height() / 2.0);
    drawRefresh(g, QPointF(22, height() / 2.0), angle_, p.a);
    QFont f = font(); f.setPointSizeF(9.5); f.setBold(true); g.setFont(f); g.setPen(p.a);
    g.drawText(rect().adjusted(38, 0, -6, 0), Qt::AlignVCenter, L(busy_ ? "Updating…" : "Update"));
}

// ------------------------------------------------------------------ HwidCard
HwidCard::HwidCard(const QString& id, QWidget* parent) : QAbstractButton(parent), id_(id) {
    setFixedHeight(50); setCursor(Qt::PointingHandCursor); setToolTip(id_);
    connect(this, &QAbstractButton::clicked, this, [this] {
        QApplication::clipboard()->setText(id_); copied_ = true; update();
        QTimer::singleShot(1400, this, [this] { copied_ = false; update(); });
    });
    connect(&Themes::instance(), &Themes::changed, this, [this] { update(); });
    connect(&L10n::events(), &L10n::Signals::changed, this, [this] { update(); });
}
void HwidCard::paintEvent(QPaintEvent*) {
    QPainter g(this); g.setRenderHint(QPainter::Antialiasing);
    const Palette& p = Themes::instance().current();
    QColor bg = p.a; bg.setAlphaF(underMouse() ? 0.16 : 0.09);
    g.setPen(Qt::NoPen); g.setBrush(bg); g.drawRoundedRect(rect(), 12, 12);
    QFont f = font(); f.setPointSizeF(8); f.setBold(true); g.setFont(f); g.setPen(p.mut);
    g.drawText(QRect(12, 6, width() - 48, 16), Qt::AlignVCenter, copied_ ? L("HWID copied") : QString("HWID"));
    QFont mono = QFontDatabase::systemFont(QFontDatabase::FixedFont); mono.setPointSizeF(8.5); g.setPen(p.tx);
    for (qreal s = 8.5; s >= 6.5; s -= 0.5) { mono.setPointSizeF(s); if (QFontMetrics(mono).horizontalAdvance(id_) <= width() - 44) break; }
    g.setFont(mono);
    g.drawText(QRect(12, 24, width() - 44, 18), Qt::AlignVCenter, QFontMetrics(mono).elidedText(id_, Qt::ElideMiddle, width() - 44));
    navIcon("copy", p.a).paint(&g, QRect(width() - 28, (height() - 18) / 2, 18, 18));
}

// ------------------------------------------------------------------ LangRow
LangRow::LangRow(bool km, bool chooser, QWidget* parent) : QAbstractButton(parent), km_(km), chooser_(chooser) {
    setFixedHeight(chooser ? 52 : 40); setCursor(Qt::PointingHandCursor); setFocusPolicy(Qt::StrongFocus);
    connect(&Themes::instance(), &Themes::changed, this, [this] { update(); });
}
void LangRow::paintEvent(QPaintEvent*) {
    QPainter g(this); g.setRenderHint(QPainter::Antialiasing); g.setRenderHint(QPainter::SmoothPixmapTransform);
    const Palette& p = Themes::instance().current();
    const bool picked = chooser_ && km_ == L10n::khmer();
    QColor bg = p.a; bg.setAlphaF(picked ? 0.15 : (underMouse() || hasFocus()) ? 0.08 : 0.0);
    g.setPen(Qt::NoPen); g.setBrush(bg); g.drawRoundedRect(rect(), 12, 12);
    static const QPixmap kh(":/flags/kh.png"), gb(":/flags/gb.png");
    g.drawPixmap(QRect(14, (height() - 20) / 2, 28, 20), km_ ? kh : gb);
    QFont f = font(); f.setPointSizeF(10.5); f.setBold(true); g.setFont(f); g.setPen(p.tx);
    g.drawText(QRect(54, 0, width() - 90, height()), Qt::AlignVCenter, km_ ? QString::fromUtf8("ខ្មែរ") : QString("English"));
    if (picked) {                                                 // check dot
        const QPointF c(width() - 24, height() / 2.0);
        g.setPen(Qt::NoPen); g.setBrush(p.a); g.drawEllipse(c, 9, 9);
        g.setPen(QPen(Qt::white, 2, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin)); g.setBrush(Qt::NoBrush);
        g.drawPolyline(QPolygonF{c + QPointF(-4, 0), c + QPointF(-1.2, 3), c + QPointF(4.2, -3)});
    } else if (!chooser_) {                                       // the menu row: a small chevron
        const QPointF c(width() - 20, height() / 2.0);
        g.setPen(QPen(p.mut, 2, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
        g.drawPolyline(QPolygonF{c + QPointF(-2.5, -5), c + QPointF(2.5, 0), c + QPointF(-2.5, 5)});
    }
}

// ------------------------------------------------------------------ Toast
Toast::Toast(QWidget* parent) : QLabel(parent) {
    setObjectName("toast"); setAlignment(Qt::AlignCenter);
    fx_ = new QGraphicsOpacityEffect(this); fx_->setOpacity(0); setGraphicsEffect(fx_);
    fade_ = new QPropertyAnimation(fx_, "opacity", this); fade_->setDuration(220);
    hideTimer_.setSingleShot(true);
    connect(&hideTimer_, &QTimer::timeout, this, [this] { fadeTo(0); });
    connect(fade_, &QPropertyAnimation::finished, this, [this] { if (fx_->opacity() < 0.01) QLabel::hide(); });
    QLabel::hide();
}
void Toast::fadeTo(qreal v) { fade_->stop(); fade_->setStartValue(fx_->opacity()); fade_->setEndValue(v); fade_->start(); }
void Toast::relayout() {
    if (!parentWidget()) return;
    adjustSize();
    move((parentWidget()->width() - width()) / 2, parentWidget()->height() - height() - 118);
}
void Toast::show(const QString& rawText, const QString& action, std::function<void()> onAction) {
    const QString text = L10n::t(redactEndpoints(rawText));      // never show IP / host / port in a toast
    hasAction_ = !action.isEmpty(); action_ = onAction;
    const QString act = L10n::khmer() ? L10n::t(action) : action.toUpper();
    if (Flags::hasFlag(text)) {
        setTextFormat(Qt::RichText);
        setText(Flags::toHtml(text, 16) + (hasAction_ ? "&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;" + act.toHtmlEscaped() : QString()));
    } else {
        setTextFormat(Qt::PlainText);
        setText(hasAction_ ? text + "     " + act : text);
    }
    setCursor(hasAction_ ? Qt::PointingHandCursor : Qt::ArrowCursor);
    relayout(); QLabel::show(); raise(); fadeTo(1);
    hideTimer_.start(hasAction_ ? 5000 : 2400);
}
void Toast::mousePressEvent(QMouseEvent*) {
    if (hasAction_ && action_) { auto a = action_; action_ = nullptr; hasAction_ = false; fadeTo(0); a(); }
    else fadeTo(0);
}


// ------------------------------------------------------------------ ChoiceRow
namespace {
// Click on a picker row (QWidgetAction widgets get no triggered() of their own).
class ClickFilter : public QObject {
public:
    ClickFilter(QObject* parent, std::function<void()> f) : QObject(parent), f_(std::move(f)) {}
protected:
    bool eventFilter(QObject* o, QEvent* e) override {
        if (e->type() == QEvent::MouseButtonRelease) { f_(); return true; }
        return QObject::eventFilter(o, e);
    }
private:
    std::function<void()> f_;
};
QString rgbaCss(const QColor& c, int alpha) { return QString("rgba(%1,%2,%3,%4)").arg(c.red()).arg(c.green()).arg(c.blue()).arg(alpha); }
}

ChoiceRow::ChoiceRow(const QString& title, const QList<Option>& options, int selected, QWidget* parent)
    : QFrame(parent), opts_(options), sel_(std::clamp(selected, 0, std::max(0, int(options.size()) - 1))) {
    setObjectName("soft");                                   // the rounded card2 row of the theme
    setCursor(Qt::PointingHandCursor);
    auto* h = new QHBoxLayout(this); h->setContentsMargins(14, 11, 12, 11); h->setSpacing(10);
    auto* v = new QVBoxLayout; v->setSpacing(1);
    auto* t = new QLabel(L10n::t(title)); t->setStyleSheet("font-weight: 700; font-size: 10.5pt;");
    desc_ = new QLabel; desc_->setProperty("role", "muted");
    t->setAttribute(Qt::WA_TransparentForMouseEvents); desc_->setAttribute(Qt::WA_TransparentForMouseEvents);
    v->addWidget(t); v->addWidget(desc_);
    h->addLayout(v, 1);
    pill_ = new QPushButton; pill_->setCursor(Qt::PointingHandCursor); pill_->setFixedHeight(32);
    connect(pill_, &QPushButton::clicked, this, [this] { pick(); });
    h->addWidget(pill_, 0, Qt::AlignVCenter);
    connect(&Themes::instance(), &Themes::changed, this, [this] { refresh(); });
    refresh();
}

void ChoiceRow::refresh() {
    if (opts_.isEmpty()) return;
    const Palette& p = Themes::instance().current();
    desc_->setText(L10n::t(opts_[sel_].second));
    pill_->setText(L10n::t(opts_[sel_].first) + QString::fromUtf8("  \u25BE"));
    pill_->setStyleSheet(QString(
        "QPushButton { background: %1; color: %2; border: none; border-radius: 16px; padding: 0 12px 0 15px; font-weight: 700; }"
        "QPushButton:hover { background: %3; }").arg(rgbaCss(p.a, p.dark ? 56 : 32), p.a.name(), rgbaCss(p.a, p.dark ? 80 : 48)));
}

void ChoiceRow::mousePressEvent(QMouseEvent* e) {
    if (e->button() == Qt::LeftButton) { pick(); return; }
    QFrame::mousePressEvent(e);
}

void ChoiceRow::pick() {
    const Palette& p = Themes::instance().current();
    QMenu m(this);
    m.setMinimumWidth(270);
    int chosen = -1;
    for (int i = 0; i < opts_.size(); i++) {
        const bool on = i == sel_;
        auto* w = new QFrame; w->setObjectName("choiceItem"); w->setAttribute(Qt::WA_Hover); w->setCursor(Qt::PointingHandCursor);
        w->setStyleSheet(on ? QString("QFrame#choiceItem { background: %1; border-radius: 10px; }").arg(rgbaCss(p.a, p.dark ? 56 : 30))
                            : QString("QFrame#choiceItem { border-radius: 10px; } QFrame#choiceItem:hover { background: %1; }").arg(p.card2.name()));
        auto* h = new QHBoxLayout(w); h->setContentsMargins(12, 8, 10, 8); h->setSpacing(10);
        auto* v = new QVBoxLayout; v->setSpacing(1);
        auto* t = new QLabel(L10n::t(opts_[i].first));
        t->setStyleSheet(QString("font-weight: 700; font-size: 10.5pt; color: %1; background: transparent;").arg(on ? p.a.name() : p.tx.name()));
        auto* d = new QLabel(L10n::t(opts_[i].second));
        d->setStyleSheet(QString("font-size: 8.5pt; color: %1; background: transparent;").arg(p.mut.name()));
        auto* ck = new QLabel(on ? QString::fromUtf8("\u2713") : QString()); ck->setFixedWidth(18); ck->setAlignment(Qt::AlignCenter);
        ck->setStyleSheet(QString("font-weight: 700; font-size: 12pt; color: %1; background: transparent;").arg(p.a.name()));
        for (QLabel* l : {t, d, ck}) l->setAttribute(Qt::WA_TransparentForMouseEvents);
        v->addWidget(t); v->addWidget(d);
        h->addLayout(v, 1); h->addWidget(ck);
        auto* act = new QWidgetAction(&m); act->setDefaultWidget(w); m.addAction(act);
        w->installEventFilter(new ClickFilter(w, [&m, &chosen, i] { chosen = i; m.close(); }));
    }
    QPoint at = pill_->mapToGlobal(QPoint(pill_->width(), pill_->height() + 6));
    at.rx() -= m.sizeHint().width();
    m.exec(at);
    if (chosen >= 0 && chosen != sel_) { sel_ = chosen; refresh(); emit changed(sel_); }
}
