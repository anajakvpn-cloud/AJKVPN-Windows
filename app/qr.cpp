#include "qr.h"
#include "l10n.h"
#include <QApplication>
#include <QClipboard>
#include <QDragEnterEvent>
#include <QDropEvent>
#include <QFileDialog>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QLabel>
#include <QMimeData>
#include <QPainter>
#include <QPushButton>
#include <QScreen>
#include <QStandardPaths>
#include <QThread>
#include <QTimer>
#include <QUrl>
#include <QVBoxLayout>
#include <QWindow>

#include "BarcodeFormat.h"
#include "BitMatrix.h"
#include "CharacterSet.h"
#include "MultiFormatWriter.h"
#include "ReadBarcode.h"

namespace qr {

QImage encode(const QString& text, int module, int quiet) {
    if (text.isEmpty()) return QImage();
    try {
        ZXing::MultiFormatWriter w(ZXing::BarcodeFormat::QRCode);
        w.setEncoding(ZXing::CharacterSet::UTF8);
        w.setMargin(0);
        ZXing::BitMatrix m = w.encode(text.toStdWString(), 0, 0);      // 0 x 0: one pixel per square
        const int n = m.width(), side = (n + 2 * quiet) * module;
        QImage img(side, side, QImage::Format_RGB32);
        img.fill(Qt::white);
        QPainter p(&img);
        p.setPen(Qt::NoPen); p.setBrush(Qt::black);
        for (int y = 0; y < m.height(); y++)
            for (int x = 0; x < n; x++)
                if (m.get(x, y)) p.drawRect((x + quiet) * module, (y + quiet) * module, module, module);
        return img;
    } catch (...) {
        return QImage();                                              // too long for a QR code
    }
}

static QStringList read(const QImage& gray) {
    ZXing::ImageView iv(gray.constBits(), gray.width(), gray.height(), ZXing::ImageFormat::Lum, (int)gray.bytesPerLine());
    ZXing::ReaderOptions o;
    o.setFormats(ZXing::BarcodeFormat::QRCode);
    o.setTryHarder(true);
    o.setTryRotate(true);
    QStringList out;
    for (auto& r : ZXing::ReadBarcodes(iv, o))
        if (r.isValid()) { QString t = QString::fromStdString(r.text()).trimmed(); if (!t.isEmpty() && !out.contains(t)) out << t; }
    return out;
}

QStringList decode(const QImage& src) {
    if (src.isNull()) return {};
    QImage g = src.convertToFormat(QImage::Format_Grayscale8);
    QStringList r = read(g);
    if (r.isEmpty()) { g.invertPixels(); r = read(g); }               // white code on a dark background
    if (r.isEmpty() && (src.width() > 2400 || src.height() > 2400)) {  // very big screenshot: try a smaller copy too
        QImage s = src.scaled(src.size() / 2, Qt::KeepAspectRatio, Qt::SmoothTransformation).convertToFormat(QImage::Format_Grayscale8);
        r = read(s);
    }
    return r;
}

} // namespace qr

void polishDialog(QDialog* d);      // dialogs.cpp: entrance animation shared by every dialog
static QLabel* mkLabel(const QString& t, const char* role = nullptr) {
    auto* l = new QLabel(L10n::t(t)); if (role) l->setProperty("role", role); l->setWordWrap(true); return l;
}
static QPushButton* mkBtn(const QString& t, const char* kind = nullptr) {
    auto* b = new QPushButton(L10n::t(t)); if (kind) b->setProperty("kind", kind); b->setCursor(Qt::PointingHandCursor); return b;
}

// ------------------------------------------------------------------ scan dialog
QrScanDialog::QrScanDialog(QWidget* parent) : QDialog(parent) {
    setWindowTitle(L10n::t("Scan QR code")); setMinimumWidth(460); setModal(true); setAttribute(Qt::WA_DeleteOnClose); setAcceptDrops(true);
    polishDialog(this);
    auto* root = new QVBoxLayout(this); root->setContentsMargins(24, 22, 24, 20); root->setSpacing(12);
    root->addWidget(mkLabel("Scan QR code", "h2"));
    auto* hint = mkLabel("Open the QR code on this PC (browser, Telegram, a photo...) and press Scan screen. "
                         "You can also pick a picture, paste a copied picture, or drop a picture here.", "muted");
    hint->setWordWrap(true); root->addWidget(hint);
    status_ = mkLabel("", "muted"); status_->setWordWrap(true); status_->hide(); root->addWidget(status_);
    auto* scan = mkBtn("Scan screen", "primary"); auto* open = mkBtn("Open image…"); auto* paste = mkBtn("Paste image"); auto* close = mkBtn("Close");
    for (auto* b : {scan, open, paste, close}) b->setCursor(Qt::PointingHandCursor);
    auto* row = new QHBoxLayout; row->setSpacing(8); row->addWidget(scan); row->addWidget(open); row->addWidget(paste); row->addStretch(); row->addWidget(close);
    root->addLayout(row);
    connect(scan, &QPushButton::clicked, this, [this] { scanScreen(); });
    connect(open, &QPushButton::clicked, this, [this] { openImage(); });
    connect(paste, &QPushButton::clicked, this, [this] { pasteImage(); });
    connect(close, &QPushButton::clicked, this, &QDialog::reject);
}

bool QrScanDialog::use(const QImage& img, const QString& from) {
    QStringList r = qr::decode(img);
    if (r.isEmpty()) {
        status_->setText(L10n::t("No QR code found " + from + ". Make the QR code bigger on the screen and try again."));
        status_->show(); adjustSize();
        return false;
    }
    emit found(r.join('\n'));
    accept();
    return true;
}

void QrScanDialog::scanScreen() {
    // hide our windows for a moment so they do not cover the QR code
    QWidget* top = parentWidget() ? parentWidget()->window() : nullptr;
    bool topVisible = top && top->isVisible() && !top->isMinimized();
    hide(); if (topVisible) top->hide();
    QTimer::singleShot(350, this, [this, top, topVisible] {
        QStringList all;
        for (QScreen* s : QGuiApplication::screens()) {
            QImage shot = s->grabWindow(0).toImage();
            for (const QString& t : qr::decode(shot)) if (!all.contains(t)) all << t;
        }
        if (topVisible) { top->show(); top->raise(); }
        show(); raise(); activateWindow();
        if (all.isEmpty()) {
            status_->setText(L("No QR code found on the screen. Open it bigger (not covered by other windows) and press Scan screen again."));
            status_->show(); adjustSize();
            return;
        }
        emit found(all.join('\n'));
        accept();
    });
}

void QrScanDialog::openImage() {
    QString f = QFileDialog::getOpenFileName(this, L("Open QR code picture"), QStandardPaths::writableLocation(QStandardPaths::PicturesLocation),
                                             L("Pictures") + " (*.png *.jpg *.jpeg *.bmp *.gif *.webp);;" + L("All files") + " (*)");
    if (f.isEmpty()) return;
    QImage img(f);
    if (img.isNull()) { status_->setText(L("Cannot open this picture.")); status_->show(); return; }
    use(img, "in this picture");
}

void QrScanDialog::pasteImage() {
    QImage img = QApplication::clipboard()->image();
    if (img.isNull()) { status_->setText(L("The clipboard has no picture. Copy the QR code picture (or press Win+Shift+S), then Paste image.")); status_->show(); adjustSize(); return; }
    use(img, "in the copied picture");
}

void QrScanDialog::dragEnterEvent(QDragEnterEvent* e) {
    if (e->mimeData()->hasImage() || e->mimeData()->hasUrls()) e->acceptProposedAction();
}

void QrScanDialog::dropEvent(QDropEvent* e) {
    const QMimeData* m = e->mimeData();
    if (m->hasImage()) { use(qvariant_cast<QImage>(m->imageData()), "in the dropped picture"); return; }
    for (const QUrl& u : m->urls()) { QImage img(u.toLocalFile()); if (!img.isNull()) { use(img, "in the dropped picture"); return; } }
}
