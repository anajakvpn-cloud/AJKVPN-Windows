// Sidebar header logo: the phone's neon eye-glow loop (logo_anim.xml) and its angry mood on a failed connect (LogoMood.kt).
#pragma once
#include <QElapsedTimer>
#include <QPainter>
#include <QPainterPath>
#include <QTimer>
#include <QWidget>
#include <cmath>

class LogoWidget : public QWidget {
public:
    explicit LogoWidget(QWidget* parent = nullptr) : QWidget(parent) {
        setFixedSize(56, 56);
        for (int i = 0; i < 9; i++) frames_[i] = QImage(QString(":/logo/%1.png").arg(i)).convertToFormat(QImage::Format_ARGB32);
        tick_.setInterval(30);
        connect(&tick_, &QTimer::timeout, this, [this] { step(); });
        clock_.start();
    }
    void setAngry(bool a) {
        if (a == angry_) return;
        angry_ = a; since_ = clock_.elapsed();
        if (a) {                                            // eyes open, staring, tinted red
            red_ = frames_[8].copy();
            for (int y = 0; y < red_.height(); y++) {
                QRgb* l = reinterpret_cast<QRgb*>(red_.scanLine(y));
                for (int x = 0; x < red_.width(); x++) {
                    const int r = qRed(l[x]), g = qGreen(l[x]), b = qBlue(l[x]);
                    l[x] = qRgba(qMin(255, int(.50 * r + .55 * g + .45 * b + 40)), int(.05 * r + .10 * g + .08 * b), int(.06 * r + .10 * g + .10 * b), qAlpha(l[x]));
                }
            }
        }
        update();
    }
protected:
    void showEvent(QShowEvent*) override { tick_.start(); }
    void hideEvent(QHideEvent*) override { tick_.stop(); }   // hidden / minimised: no CPU
    void paintEvent(QPaintEvent*) override {
        QPainter g(this); g.setRenderHint(QPainter::Antialiasing); g.setRenderHint(QPainter::SmoothPixmapTransform);
        const qint64 t = clock_.elapsed() - since_;
        qreal dx = 0;
        if (angry_ && t < 520) dx = 4 * (1 - t / 520.0) * std::sin(t / 520.0 * 8 * 3.14159265);       // the "grr" shake
        const QRectF r(6 + dx, 6, 44, 44);
        QPainterPath clip; clip.addRoundedRect(r, 12, 12);
        g.save(); g.setClipPath(clip);
        g.drawImage(r, frames_[frame_]);
        if (fade_ < 1) { g.setOpacity(1 - fade_); g.drawImage(r, frames_[prev_]); g.setOpacity(1); }
        if (tint_ > 0 && !red_.isNull()) { g.setOpacity(tint_); g.drawImage(r, red_); }
        g.restore();
        if (tint_ <= 0) return;
        const qreal wave = 0.5 - 0.5 * std::cos(t / 420.0 * 3.14159265);                                // 0..1..0 throb
        QColor ring(255, 43, 78); ring.setAlphaF(tint_ * (1 - 0.55 * wave));
        g.setPen(QPen(ring, 2)); g.setBrush(Qt::NoBrush); g.drawRoundedRect(r.adjusted(-2, -2, 2, 2), 14, 14);
        const qreal s = tint_ * (1 + 0.22 * wave) * 18.0 / 24;                                          // anger mark, top right
        g.translate(r.right() - 3, r.top() + 4); g.scale(s, s); g.translate(-12, -12);
        QPainterPath m;
        m.moveTo(10, 3); m.quadTo(10.4, 10, 3, 10.2);   m.moveTo(14, 3); m.quadTo(13.6, 10, 21, 10.2);
        m.moveTo(10, 21); m.quadTo(10.4, 14, 3, 13.8);  m.moveTo(14, 21); m.quadTo(13.6, 14, 21, 13.8);
        g.setPen(QPen(Qt::white, 5, Qt::SolidLine, Qt::RoundCap)); g.drawPath(m);
        g.setPen(QPen(QColor(255, 43, 78), 2.8, Qt::SolidLine, Qt::RoundCap)); g.drawPath(m);
    }
private:
    void step() {
        const qreal oldTint = tint_, oldFade = fade_;
        tint_ = qBound(0.0, tint_ + (angry_ ? 0.1 : -0.1), 1.0);      // 300 ms tint
        fade_ = qMin(1.0, fade_ + 0.5);
        bool changed = false;
        if (!angry_) {
            static const int order[16] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 7, 6, 5, 4, 3, 2, 1};
            static const int ms[16] = {420, 110, 110, 110, 110, 110, 110, 110, 1100, 95, 95, 95, 95, 95, 95, 95};
            if (clock_.elapsed() - frameAt_ >= ms[pos_]) {
                pos_ = (pos_ + 1) % 16; prev_ = frame_; frame_ = order[pos_]; fade_ = 0; frameAt_ = clock_.elapsed(); changed = true;
            }
        }
        if (changed || angry_ || tint_ != oldTint || fade_ != oldFade) update();
    }
    QImage frames_[9], red_;
    QTimer tick_;
    QElapsedTimer clock_;
    qint64 since_ = 0, frameAt_ = 0;
    int pos_ = 0, frame_ = 0, prev_ = 0;
    qreal tint_ = 0, fade_ = 1;
    bool angry_ = false;
};
