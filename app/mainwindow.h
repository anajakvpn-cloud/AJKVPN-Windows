#pragma once
#include "store.h"
#include "widgets.h"
#include "logowidget.h"
#include <QGridLayout>
#include <QLineEdit>
#include <QMainWindow>
#include <QMap>
#include <QPushButton>
#include <QScrollArea>
#include <QStackedWidget>
#include <QSystemTrayIcon>

class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    MainWindow();
    void showToast(const QString& text, const QString& action = QString(), std::function<void()> onAction = nullptr);
    void handleLink(const QString& text);           // from the command line / second instance
    bool quitting() const { return quitting_; }
protected:
    void closeEvent(QCloseEvent*) override;
    void resizeEvent(QResizeEvent*) override;
    void showEvent(QShowEvent*) override;
private:
    QWidget* listHost_; CardGrid* grid_; QScrollArea* scroll_; QStackedWidget* stack_;
    QWidget *chipBar_, *chipHost_, *clipBanner_, *emptyState_;
    QLabel *title_, *statusLabel_, *serverName_, *serverSub_, *subInfo_, *clipText_;
    QLineEdit* search_;
    ConnectButton* power_;
    LogoWidget* logo_;
    SpinButton* subUpdate_;
    QString folderSub_, toggled_;
    Toast* toast_;
    QSystemTrayIcon* tray_ = nullptr;
    QAction *trayToggle_, *trayShow_ = nullptr, *trayQuit_ = nullptr;
    LangRow* langRow_ = nullptr;
    QPushButton* testBtn_ = nullptr;
    QList<QPushButton*> navButtons_;
    QString lastClip_;
    QStringList chipIds_;
    QList<FolderChip*> chips_;
    QString chipSel_;
    std::function<void()> syncViewport_;
    bool shownOnce_ = false;
    bool quitting_ = false;

    void buildUi();
    QPushButton* nav(const QString& text, std::function<void()> fn, const QString& icon);
    void refresh(bool animate = false);
    void rebuildChips();
    void toggleSub(const QString& subId);
    void updateSub(const QString& subId);
    void applyList();                                // cards, title, folder expiry line for the current folder (no animation)
    void renderStatus();
    void updateTray();                  // tray icon with a state dot, tooltip, connect / disconnect notification
    void updateTrayTip();
    int lastTrayState_ = -1;
    qint64 trayReAdded_ = 0;
    void checkClipboard();
    ServerCard* makeCard(QWidget* parent);
    void bindCard(ServerCard* c, const QString& id);
    void select(const QString& id);
    void editServer(const QString& id);
    void shareServer(const QString& id);
    void deleteServer(const QString& id);
    void duplicateServer(const QString& id);
    void cardMenu(const QString& id, const QPoint& pos);
    void groupMenu(const QString& gid, const QPoint& pos);
    void createGroup();
    void scanQr();
    void importClipboard(bool fromBanner = false);
    void importText(const QString& text);
    void applyTheme();
    void retranslate();
    void testAllPings();
    QTimer* testSpin_ = nullptr;
    void quit();
};
