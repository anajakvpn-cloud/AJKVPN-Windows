#pragma once
// QR codes: make one for a link (share) and read them from the screen, a picture or the clipboard (import).
// Encoder and decoder: zxing-cpp (Apache-2.0), fetched by CMake at configure time.
#include <QDialog>
#include <QImage>
#include <QStringList>

class QLabel;

namespace qr {
/// Black-on-white QR code, `module` pixels per square, `quiet` squares of white border. Null image when the text is too long.
QImage encode(const QString& text, int module = 8, int quiet = 2);
/// Every QR code found in the picture (also light-on-dark ones).
QStringList decode(const QImage& img);
}

class QrScanDialog : public QDialog {
    Q_OBJECT
public:
    explicit QrScanDialog(QWidget* parent);
signals:
    void found(const QString& text);      // one or more codes, one per line
protected:
    void dragEnterEvent(QDragEnterEvent* e) override;
    void dropEvent(QDropEvent* e) override;
private:
    void scanScreen();
    void openImage();
    void pasteImage();
    bool use(const QImage& img, const QString& from);
    QLabel* status_;
};
