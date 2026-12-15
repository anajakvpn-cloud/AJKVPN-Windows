// 13 colour themes (same table as the Android app) with a 350 ms cross-fade.
#pragma once
#include <QColor>
#include <QObject>
#include <QSettings>
#include <QString>
#include <QVariantAnimation>
#include <vector>

struct Palette {
    QString id, name;
    QColor bg, card, card2, tx, mut, a, b;
    bool dark = true;
    static QColor mix(const QColor& x, const QColor& y, qreal t) {
        return QColor::fromRgbF(x.redF() + (y.redF() - x.redF()) * t, x.greenF() + (y.greenF() - x.greenF()) * t, x.blueF() + (y.blueF() - x.blueF()) * t);
    }
    Palette mixed(const Palette& o, qreal t) const {
        Palette p = o;
        p.bg = mix(bg, o.bg, t); p.card = mix(card, o.card, t); p.card2 = mix(card2, o.card2, t);
        p.tx = mix(tx, o.tx, t); p.mut = mix(mut, o.mut, t); p.a = mix(a, o.a, t); p.b = mix(b, o.b, t);
        return p;
    }
};

class Themes : public QObject {
    Q_OBJECT
public:
    static Themes& instance() { static Themes t; return t; }
    const std::vector<Palette>& all() const { return all_; }
    const Palette& current() const { return cur_; }
    QString selectedId() const { return selected_; }
    void select(const QString& id, bool animate = true) {
        const Palette* to = nullptr;
        for (const auto& p : all_) if (p.id == id) to = &p;
        if (!to) return;
        selected_ = to->id;
        QSettings("AJKVPN", "ui").setValue("theme", selected_);
        if (anim_) anim_->stop();
        Palette from = cur_, target = *to;
        if (!animate) { cur_ = target; emit changed(); return; }
        if (!anim_) anim_ = new QVariantAnimation(this);
        anim_->disconnect();
        anim_->setDuration(350); anim_->setStartValue(0.0); anim_->setEndValue(1.0);
        connect(anim_, &QVariantAnimation::valueChanged, this, [this, from, target](const QVariant& v) { cur_ = from.mixed(target, v.toReal()); emit changed(); });
        connect(anim_, &QVariantAnimation::finished, this, [this, target]() { cur_ = target; emit changed(); });
        anim_->start();
    }
signals:
    void changed();
private:
    Themes() {
        auto p = [&](const char* id, const char* name, const char* bg, const char* card, const char* card2, const char* tx, const char* mut, const char* a, const char* b, bool dark) {
            all_.push_back(Palette{id, name, QColor(bg), QColor(card), QColor(card2), QColor(tx), QColor(mut), QColor(a), QColor(b), dark});
        };
        p("midnight", "Midnight", "#0b0f1a", "#141a2b", "#1a2238", "#eef1fb", "#8791b1", "#7c5cff", "#22d3ee", true);
        p("ocean", "Ocean", "#08141f", "#0f2233", "#15304a", "#e9f5ff", "#7fa3bd", "#0ea5e9", "#2dd4bf", true);
        p("sunset", "Sunset", "#1a0f14", "#261820", "#33202b", "#fff1ec", "#b98d94", "#ff6b6b", "#ffb347", true);
        p("forest", "Forest", "#0a1410", "#11211a", "#183027", "#ecfaf2", "#82a894", "#22c55e", "#84cc16", true);
        p("rose", "Rose", "#190d17", "#251425", "#331c33", "#ffeef8", "#b48aa8", "#ec4899", "#fb7185", true);
        p("aurora", "Aurora", "#0a1020", "#121a33", "#1a2447", "#eef2ff", "#8b98c9", "#10b981", "#6366f1", true);
        p("lavender", "Lavender", "#14111f", "#1e1930", "#292242", "#f3efff", "#9d92c4", "#a78bfa", "#e879f9", true);
        p("amoled", "AMOLED", "#000000", "#0e0e10", "#17171a", "#ffffff", "#8a8a93", "#8b5cf6", "#06b6d4", true);
        p("slate", "Slate", "#0f1115", "#181b21", "#21252d", "#eceff4", "#8c94a3", "#5b6b85", "#7b93b8", true);
        p("light", "Light", "#f2f4fb", "#ffffff", "#eef1fb", "#141a2b", "#6b7597", "#7c5cff", "#22d3ee", false);
        p("cloud", "Cloud", "#eef6ff", "#ffffff", "#e3effd", "#0f2a43", "#607b96", "#2563eb", "#06b6d4", false);
        p("peach", "Peach", "#fff4ee", "#ffffff", "#ffe9de", "#3b1f14", "#94705f", "#ff7a45", "#ff4d8d", false);
        p("mint", "Mint", "#eefaf4", "#ffffff", "#def5e9", "#12332a", "#5f8a78", "#10b981", "#06b6d4", false);
        selected_ = QSettings("AJKVPN", "ui").value("theme", "light").toString();   // first install: Light, like the phone app
        cur_ = all_[9];
        for (const auto& x : all_) if (x.id == selected_) cur_ = x;
        selected_ = cur_.id;
    }
    std::vector<Palette> all_;
    Palette cur_;
    QString selected_;
    QVariantAnimation* anim_ = nullptr;
};
