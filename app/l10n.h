// Khmer / English. The English text in the code is the key; Khmer is looked up only when it is shown.
#pragma once
#include <QObject>
#include <QString>

class QWidget;

namespace L10n {

class Signals : public QObject {
    Q_OBJECT
signals:
    void changed();
};
Signals& events();

bool khmer();
void setKhmer(bool on);                 // saved for the next start
QString t(const QString& english);      // the text in the chosen language (unknown text stays as it is)
QString theme(const QString& name);     // theme names have their own table ("Light" is also the torch button)

// Qt's own dialog buttons are English: these show them in the chosen language.
bool confirm(QWidget* parent, const QString& title, const QString& text);
QString askText(QWidget* parent, const QString& title, const QString& label, const QString& value, bool* ok);

}

inline QString L(const char* english) { return L10n::t(QString::fromUtf8(english)); }
