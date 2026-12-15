// Dialogs (the phone app's bottom sheets): edit server, subscription import, settings, theme, about.
#pragma once
#include "store.h"
#include "subscription.h"
#include <QButtonGroup>
#include <QCheckBox>
#include <QComboBox>
#include <QDialog>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSpinBox>

QDialog* makeDialogBase(QWidget* parent, const QString& title, int width = 480);

class QComboBox;
class ServerEditDialog : public QDialog {
    QComboBox *family_ = nullptr, *network_ = nullptr, *proto_ = nullptr, *v2net_ = nullptr;
    class QLineEdit* pubkey_ = nullptr;
    QWidget *netField_ = nullptr, *v2Box_ = nullptr, *pubField_ = nullptr;
    Q_OBJECT
public:
    // id empty = new server
    ServerEditDialog(QWidget* parent, const QString& id);
    QString savedId() const { return savedId_; }
private:
    QString id_, savedId_, lastAddress_;
    QLineEdit *name_, *address_, *secret_, *path_, *host_, *sni_, *proxy_, *hostcdn_, *resolver_;
    QSpinBox* port_;
    QComboBox *type_, *security_, *dnsRec_;
    QString prevType_;
    QCheckBox *insecure_, *proxyOn_;
    QPlainTextEdit* payload_;
    QLabel *error_, *hostLabel_;
    QWidget *proxyBox_, *tlsBox_, *dnsBox_, *addrField_;
    QCheckBox* customDns_;
    void syncUi();
    void autoHost();
    void onAddressChanged();
    void save();
};

class SubscriptionDialog : public QDialog {
    Q_OBJECT
public:
    explicit SubscriptionDialog(QWidget* parent);
signals:
    void finishedWith(const QString& message);
private:
    QLineEdit* url_; bool busy_ = false;
    QCheckBox* self_;
    QLabel* status_;
    QPushButton* fetchBtn_;
    QWidget* list_ = nullptr;
    void doFetch();
    void rebuildList();
};

class SettingsDialog : public QDialog {
    Q_OBJECT
public:
    explicit SettingsDialog(QWidget* parent);
};

class ThemeDialog : public QDialog {
    Q_OBJECT
public:
    explicit ThemeDialog(QWidget* parent);
};

// Language chooser: both languages on one soft rounded surface.
class LanguageDialog : public QDialog {
    Q_OBJECT
public:
    explicit LanguageDialog(QWidget* parent);
};

class AboutDialog : public QDialog {
    Q_OBJECT
public:
    explicit AboutDialog(QWidget* parent);
};

class DocsDialog : public QDialog {
    Q_OBJECT
public:
    explicit DocsDialog(QWidget* parent);
};

class ShareDialog : public QDialog {
    Q_OBJECT
public:
    ShareDialog(QWidget* parent, const ajk::Profile& profile);
private:
    ajk::Profile profile_;
    QString link_;
    QLabel* qr_ = nullptr;
    bool copyQrDone_ = false;
    QPlainTextEdit* box_;
    QCheckBox *lock_, *uuidOn_, *expOn_;
    QLineEdit* uuid_;
    QSpinBox* amount_;
    QButtonGroup* unitGroup_;
    QWidget* expBox_;
    void rebuild();
};
