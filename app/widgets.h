// Custom-painted widgets: server card, connect button, toggle switch, toast, and the themed stylesheet.
#pragma once
#include "store.h"
#include "theme.h"
#include <QAbstractButton>
#include <QFrame>
#include <QPair>
#include <QList>
#include <QIcon>
#include <QCheckBox>
#include <QGraphicsOpacityEffect>
#include <QLabel>
#include <QPropertyAnimation>
#include <QPushButton>
#include <QTimer>
#include <QVariantAnimation>
#include <QWidget>
#include <QMouseEvent>
#include <QEnterEvent>
#include <QResizeEvent>
#include <QElapsedTimer>
#include <QMap>
#include <QHash>
#include <QSet>
#include <QVector>
#include <functional>

class QPainter;
QString buildStyleSheet(const Palette& p);
QString transportLabel(const ajk::Profile& p);
QIcon spinnerIcon(const QColor& color);                       // one frame of the loading ring (all spinners turn in step)
QIcon navIcon(const QString& name, const QColor& color);      // clean line icons of the sidebar (servers, add, clipboard, link, folder, bolt, copy, palette, sliders, info)

// The big Connect / Disconnect button of the footer: a labelled pill with a power glyph (idle), a spinner
// (connecting, click = cancel) and a green "Connected" state that turns red on hover ("Disconnect").
class ConnectButton : public QAbstractButton {
    Q_OBJECT
public:
    enum Mode { Off, Busy, On };
    explicit ConnectButton(QWidget* parent = nullptr);
    void setMode(Mode m);
    Mode mode() const { return mode_; }
    QSize sizeHint() const override { return QSize(212, 64); }
    QSize minimumSizeHint() const override { return sizeHint(); }
protected:
    void paintEvent(QPaintEvent*) override;
    void enterEvent(QEnterEvent*) override { hover_ = true; update(); }
    void leaveEvent(QEvent*) override { hover_ = false; update(); }
    void changeEvent(QEvent* e) override { QAbstractButton::changeEvent(e); if (e->type() == QEvent::EnabledChange) update(); }
private:
    Mode mode_ = Off;
    bool hover_ = false;
    qreal phase_ = 0;                 // 0..1 pulse / spinner phase
    QVariantAnimation* anim_;
};

// iOS-style on/off switch (track + sliding knob + wrapped label). Drop-in replacement for QCheckBox:
// same API and signals (toggled, setChecked, isChecked), painted by hand because a stylesheet cannot draw a knob.
class ToggleSwitch : public QCheckBox {
    Q_OBJECT
public:
    explicit ToggleSwitch(const QString& text = QString(), QWidget* parent = nullptr);
    QSize sizeHint() const override;
    QSize minimumSizeHint() const override;
    bool hasHeightForWidth() const override { return !text().isEmpty(); }
    int heightForWidth(int w) const override;
protected:
    void paintEvent(QPaintEvent*) override;
    bool hitButton(const QPoint& pos) const override { return rect().contains(pos); }
    void enterEvent(QEnterEvent*) override { hover_ = true; update(); }
    void leaveEvent(QEvent*) override { hover_ = false; update(); }
    void changeEvent(QEvent* e) override { QCheckBox::changeEvent(e); if (e->type() == QEvent::EnabledChange) update(); }
private:
    qreal pos_ = 0;                   // 0 = off, 1 = on (animated)
    bool hover_ = false;
    QVariantAnimation* anim_;
    static constexpr int kTrackW = 42, kTrackH = 24, kGap = 12;
};

// One server card, painted like the phone's card: name, (notice text), [transport tag] [folder] [on] [latency], edit / share / delete.
// It never moves or fades by itself: CardGrid drives position, opacity and scale so a whole list animates from ONE timer.
class ServerCard : public QWidget {
    Q_OBJECT
public:
    static constexpr int kHeight = 84;
    explicit ServerCard(QWidget* parent = nullptr);
    void setData(const ServerEntry& e, const QString& groupName, bool selected, bool active);
    // subscription container header (item_sub_header.xml): icon box, name, "SUB · N servers", end date, update button, chevron
    void setHeader(const QString& id, const QString& name, int count, const QString& expLine, bool expired, bool collapsed, bool updating, bool animateChevron);
    QString id() const { return id_; }
    bool isNotice() const { return notice_; }
    void setSelected(bool s);
    void setActive(bool a) { if (active_ != a) { active_ = a; update(); } }
    void setPing(int ms);
    void setAnim(qreal alpha, qreal scale) { alpha_ = alpha; scale_ = scale; update(); }
signals:
    void clicked(const QString& id);
    void updateRequested(const QString& id);
    void doubleClicked(const QString& id);
    void editRequested(const QString& id);
    void shareRequested(const QString& id);
    void deleteRequested(const QString& id);
    void pingRequested(const QString& id);
    void menuRequested(const QString& id, const QPoint& globalPos);
protected:
    void paintEvent(QPaintEvent*) override;
    void mouseMoveEvent(QMouseEvent*) override;
    void mousePressEvent(QMouseEvent*) override;
    void mouseDoubleClickEvent(QMouseEvent*) override;
    void contextMenuEvent(QContextMenuEvent*) override;
    void enterEvent(QEnterEvent*) override { hoverTo(1); }
    void leaveEvent(QEvent*) override { hover_ = -1; hoverTo(0); }
    void showEvent(QShowEvent* e) override { QWidget::showEvent(e); syncPingSpin(); }
    void hideEvent(QHideEvent* e) override { QWidget::hideEvent(e); pingTimer_.stop(); }
    QSize sizeHint() const override { return QSize(340, kHeight); }
private:
    QString id_, name_, type_, group_, detail_, tip_;
    bool selected_ = false, active_ = false, locked_ = false, expired_ = false, notice_ = false, unsupported_ = false;
    int ping_ = -1;
    qreal popAmt_ = 1;                // latency value popping in after the spinner
    QTimer pingTimer_;                // repaints the latency spinner while testing
    QVariantAnimation* popAnim_;
    void syncPingSpin();
    void popPing();
    QString pingText() const;
    int hover_ = -1;                  // hovered: 0 edit, 1 share, 2 delete, 3 latency
    qreal hoverAmt_ = 0, barAmt_ = 1, alpha_ = 1, scale_ = 1;
    QVariantAnimation *hoverAnim_, *barAnim_;
    void hoverTo(qreal v);
    bool header_ = false, updating_ = false;
    int count_ = 0;
    QString expLine_;
    qreal spin_ = 0, chev_ = 0;
    QVariantAnimation *spinAnim_, *chevAnim_;
    QRect updateRect() const { return QRect(width() - 82, (height() - 40) / 2, 40, 40); }
    void paintHeader(QPainter& g);
    QRect iconRect(int i) const;
    QRect pingRect() const;
    int hit(const QPoint& p) const;
    static QString shortName(const QString& n);
};

// Folder pill of the folder bar, painted like the phone's GroupChips.Chip: fully rounded, gradient + glow when picked,
// icon (grid for "All", folder for a group), name and count, shrinks a little while pressed, pops when picked.
class FolderChip : public QAbstractButton {
    Q_OBJECT
public:
    explicit FolderChip(const QString& gid, QWidget* parent = nullptr);
    QString gid() const { return gid_; }
    void bind(const QString& label, int count, bool on);
    void pop();                                       // scale 0.88 -> 1 with an overshoot
    void setScale(qreal s) { scale_ = s; update(); }
    QSize sizeHint() const override;
    QSize minimumSizeHint() const override { return sizeHint(); }
signals:
    void menuRequested(const QString& gid, const QPoint& globalPos);
protected:
    void paintEvent(QPaintEvent*) override;
    void contextMenuEvent(QContextMenuEvent* e) override { if (!gid_.isEmpty()) emit menuRequested(gid_, e->globalPos()); }
    void mousePressEvent(QMouseEvent* e) override { pressed_ = true; update(); QAbstractButton::mousePressEvent(e); }
    void mouseReleaseEvent(QMouseEvent* e) override { pressed_ = false; update(); QAbstractButton::mouseReleaseEvent(e); }
    void enterEvent(QEnterEvent*) override { hover_ = true; update(); }
    void leaveEvent(QEvent*) override { hover_ = false; pressed_ = false; update(); }
private:
    QString gid_, label_;
    int count_ = 0;
    bool on_ = false, hover_ = false, pressed_ = false;
    qreal scale_ = 1.0;
    QVariantAnimation* popAnim_;
};

// The card list. Only the cards that can be seen (plus a row or two) exist as widgets, taken from a pool and re-filled while
// you scroll, so 5000 servers cost the same as 20. Cards are placed by hand (no layout).
// Motion like the phone app (Anim.kt): folder change = old cards drop away, then the new ones fall in one after another
// (waterfall); picking a card = it pulses and a ripple runs through its neighbours (wave). One 16 ms timer drives all of it.
class CardGrid : public QWidget {
    Q_OBJECT
public:
    using Factory = std::function<ServerCard*(QWidget* parent)>;
    using Binder = std::function<void(ServerCard*, const QString& id)>;
    explicit CardGrid(QWidget* parent = nullptr);
    void setHandlers(Factory make, Binder bind) { make_ = std::move(make); bind_ = std::move(bind); }
    // The ids to show, in order. Same ids as before = the cards are only re-filled.
    void setIds(const QStringList& ids, const QSet<QString>& boxed = QSet<QString>());
    const QStringList& ids() const { return ids_; }    // in screen order
    // Which part of the grid is on screen (grid coordinates). Call on every scroll / resize.
    void setViewport(int top, int height);
    ServerCard* card(const QString& id) const { return live_.value(id); }
    const QHash<QString, ServerCard*>& live() const { return live_; }
    void refreshCards();                               // re-fill the visible cards (selection, ping, theme ...)
    void relayout();
    void waterfall(int startDelay = 0);                // cards fall in one after another
    void switchFolder(std::function<void()> swap);     // drop away, swap(), fall in
    void wave(const QString& centerId);                // ripple from the picked card
    QSize sizeHint() const override { return QSize(340, contentH_); }
    QSize minimumSizeHint() const override { return QSize(340, contentH_); }
protected:
    void resizeEvent(QResizeEvent*) override { relayout(); }
    void paintEvent(QPaintEvent*) override;            // the tinted panel behind each open subscription
private:
    QSet<QString> boxed_;
    QVector<QRect> geo_;
    enum Kind { In, Out, Wave };
    struct Item { ServerCard* c; Kind kind; int delay, dur, dist; };
    Factory make_; Binder bind_;
    QStringList ids_;
    QHash<QString, ServerCard*> live_;
    QHash<ServerCard*, int> idx_;
    QList<ServerCard*> pool_;
    QList<Item> items_;
    QTimer timer_, swapTimer_;
    QElapsedTimer clock_;
    std::function<void()> pendingSwap_;
    int cols_ = 1, cw_ = 340, contentH_ = 0, spacing_ = 14, vpTop_ = 0, vpH_ = 2400;
    QPoint posOf(int i) const;
    void updateVisible();
    void release(ServerCard* c);
    void releaseAll();
    void tick();
    void settle();
    void place(ServerCard* c, qreal dy, qreal alpha, qreal scale);
    QList<ServerCard*> liveSorted() const;
    void startItems(const QList<Item>& items);
};

// "Update subscription" pill of an open subscription folder: the arrow spins while it downloads.
class SpinButton : public QAbstractButton {
    Q_OBJECT
public:
    explicit SpinButton(QWidget* parent = nullptr);
    void setBusy(bool b);
    QSize sizeHint() const override { return QSize(126, 32); }
protected:
    void paintEvent(QPaintEvent*) override;
private:
    bool busy_ = false;
    qreal angle_ = 0;
    QVariantAnimation* anim_;
};

// Small HWID card: caption, the id on one monospace line, a copy icon. Tap copies.
class HwidCard : public QAbstractButton {
    Q_OBJECT
public:
    explicit HwidCard(const QString& id, QWidget* parent = nullptr);
    QSize sizeHint() const override { return QSize(214, 50); }
    QSize minimumSizeHint() const override { return QSize(180, 50); }
protected:
    void paintEvent(QPaintEvent*) override;
    void enterEvent(QEnterEvent*) override { update(); }
    void leaveEvent(QEvent*) override { update(); }
private:
    QString id_;
    bool copied_ = false;
};

// A language: flag, name and (in the chooser) a soft tint plus a check dot when it is the current one.
class LangRow : public QAbstractButton {
    Q_OBJECT
public:
    LangRow(bool km, bool chooser, QWidget* parent = nullptr);
    void setKm(bool km) { km_ = km; update(); }
    QSize sizeHint() const override { return QSize(214, chooser_ ? 52 : 40); }
protected:
    void paintEvent(QPaintEvent*) override;
    void enterEvent(QEnterEvent*) override { update(); }
    void leaveEvent(QEvent*) override { update(); }
private:
    bool km_, chooser_;
};

class Toast : public QLabel {
    Q_OBJECT
public:
    explicit Toast(QWidget* parent);
    void show(const QString& text, const QString& action = QString(), std::function<void()> onAction = nullptr);
    void relayout();
protected:
    void mousePressEvent(QMouseEvent*) override;
private:
    QGraphicsOpacityEffect* fx_;
    QPropertyAnimation* fade_;
    QTimer hideTimer_;
    std::function<void()> action_;
    bool hasAction_ = false;
    void fadeTo(qreal v);
};


// Settings row like the phone apps: title + description of the current choice on the left, the choice in an accent pill
// (name + chevron) on the right. Click: a compact themed picker under the pill, one row per option (title + description),
// a check on the current one.
class ChoiceRow : public QFrame {
    Q_OBJECT
public:
    using Option = QPair<QString, QString>;   // title, description (English; translated with L10n)
    ChoiceRow(const QString& title, const QList<Option>& options, int selected, QWidget* parent = nullptr);
    int selected() const { return sel_; }
signals:
    void changed(int index);
protected:
    void mousePressEvent(QMouseEvent* e) override;
private:
    void refresh();
    void pick();
    QList<Option> opts_;
    int sel_ = 0;
    QLabel* desc_ = nullptr;
    QPushButton* pill_ = nullptr;
};
