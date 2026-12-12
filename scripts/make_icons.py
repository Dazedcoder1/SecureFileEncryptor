"""Render the app icon to PNG/ICO/ICNS for packaging.

QT_QPA_PLATFORM=offscreen python scripts/make_icons.py build/icons
"""

from __future__ import annotations

import sys
from pathlib import Path


def main() -> int:
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "build/icons")
    out.mkdir(parents=True, exist_ok=True)
    from PySide6.QtGui import QGuiApplication, QImageWriter

    app = QGuiApplication(sys.argv[:1])  # noqa: F841 - needed for rendering
    from sfe.gui.icons import APP_ICON_SVG, render_svg

    data = APP_ICON_SVG.encode()
    (out / "icon.svg").write_bytes(data)
    for size in (16, 32, 48, 64, 128, 256, 512, 1024):
        render_svg(data, size, 1.0).save(str(out / f"icon-{size}.png"))
    render_svg(data, 256, 1.0).save(str(out / "icon.png"))
    formats = {bytes(f).decode() for f in QImageWriter.supportedImageFormats()}
    if "ico" in formats:
        render_svg(data, 256, 1.0).save(str(out / "icon.ico"))
    if "icns" in formats:
        render_svg(data, 1024, 1.0).save(str(out / "icon.icns"))
    print(
        f"icons written to {out} ({'ico' in formats and 'ico' or 'no ico'}, {'icns' in formats and 'icns' or 'no icns'})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
