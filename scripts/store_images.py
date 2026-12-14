"""Draw the store pictures that don't come from the app's screens.

    QT_QPA_PLATFORM=offscreen python scripts/store_images.py

Writes, under fastlane/metadata/android/en-US/images/:
- icon.png: the app icon, 512 x 512 (the listing's size)
- featureGraphic.png: the banner at the top of the F-Droid listing, 1024 x 500

Phone screenshots come from android/scripts/store_screenshots.py on an emulator.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "fastlane" / "metadata" / "android" / "en-US" / "images"

TITLE = "Secure File Encryptor"
TAGLINE = "Lock files with a password, on your phone."


def main() -> int:
    sys.path.insert(0, str(ROOT / "src"))
    from PySide6.QtCore import QRectF, Qt
    from PySide6.QtGui import QColor, QFont, QGuiApplication, QImage, QLinearGradient, QPainter

    from sfe.gui.icons import APP_ICON_SVG, render_svg

    app = QGuiApplication.instance() or QGuiApplication(sys.argv[:1])  # noqa: F841 (needed for fonts)
    OUT.mkdir(parents=True, exist_ok=True)
    icon = APP_ICON_SVG.encode()
    render_svg(icon, 512, 1.0).toImage().convertToFormat(QImage.Format_ARGB32).save(str(OUT / "icon.png"))

    banner = QImage(1024, 500, QImage.Format_RGB32)
    p = QPainter(banner)
    p.setRenderHint(QPainter.Antialiasing)
    p.setRenderHint(QPainter.TextAntialiasing)
    bg = QLinearGradient(0, 0, 1024, 500)
    bg.setColorAt(0, QColor("#2A2F5E"))
    bg.setColorAt(1, QColor("#151833"))
    p.fillRect(banner.rect(), bg)
    p.drawImage(QRectF(80, 130, 240, 240), render_svg(icon, 240, 1.0).toImage())
    title = QFont()
    title.setPixelSize(56)
    title.setWeight(QFont.Weight.Bold)
    p.setFont(title)
    p.setPen(QColor("#FFFFFF"))
    p.drawText(QRectF(360, 150, 640, 130), Qt.AlignLeft | Qt.AlignBottom | Qt.TextWordWrap, TITLE)
    sub = QFont()
    sub.setPixelSize(28)
    p.setFont(sub)
    p.setPen(QColor("#C9CDF5"))
    p.drawText(QRectF(360, 292, 640, 90), Qt.AlignLeft | Qt.AlignTop | Qt.TextWordWrap, TAGLINE)
    p.end()
    banner.save(str(OUT / "featureGraphic.png"))
    print(f"store pictures written to {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
