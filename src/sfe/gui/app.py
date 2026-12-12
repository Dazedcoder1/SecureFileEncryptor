"""Desktop app entry point."""

from __future__ import annotations

import logging
import logging.handlers
import sys
import traceback
from pathlib import Path

from PySide6.QtCore import QThread
from PySide6.QtGui import QFont, QFontDatabase
from PySide6.QtWidgets import QApplication, QMessageBox

from sfe import APP_ID, APP_NAME, ORGANIZATION, __version__
from sfe.gui import icons, theme
from sfe.storage.settings import SettingsStore, app_data_dir

logger = logging.getLogger("sfe")


def _setup_logging(data_dir: Path) -> None:
    handler = logging.handlers.RotatingFileHandler(
        data_dir / "app.log", maxBytes=1_000_000, backupCount=2, encoding="utf-8"
    )
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    root.addHandler(handler)


def _excepthook(exc_type, exc, tb) -> None:
    logger.critical("Unhandled error:\n%s", "".join(traceback.format_exception(exc_type, exc, tb)))
    app = QApplication.instance()
    if app is not None and QThread.currentThread() is app.thread():
        QMessageBox.critical(None, APP_NAME, "Something went wrong. Details were saved in the app log.")


def _pick_font(app: QApplication) -> None:
    families = set(QFontDatabase.families())
    for name in ("Inter", "Segoe UI Variable", "Segoe UI", "SF Pro Text", ".AppleSystemUIFont", "Cantarell", "Ubuntu"):
        if name in families:
            font = QFont(name)
            font.setPointSizeF(10.5 if sys.platform != "darwin" else 13)
            app.setFont(font)
            return


def build_window(settings: SettingsStore, data_dir: Path):
    from sfe.gui.main_window import MainWindow

    return MainWindow(settings, data_dir)


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv if argv is None else argv)
    data_dir = app_data_dir()
    _setup_logging(data_dir)
    sys.excepthook = _excepthook

    app = QApplication(argv)
    app.setApplicationName(APP_ID)
    app.setApplicationDisplayName(APP_NAME)
    app.setApplicationVersion(__version__)
    app.setOrganizationName(ORGANIZATION)
    app.setWindowIcon(icons.app_icon())
    _pick_font(app)

    settings = SettingsStore(data_dir)
    theme.hub.set(app, theme.resolve(settings.settings.theme))
    window = build_window(settings, data_dir)

    def follow_system(*_args) -> None:
        if settings.settings.theme == "system":
            theme.hub.set(app, theme.resolve("system"))

    try:
        app.styleHints().colorSchemeChanged.connect(follow_system)
    except AttributeError:
        pass

    files = [Path(a) for a in argv[1:] if not a.startswith("-")]
    if files:
        window.route_paths(files)
    window.show()
    logger.info("%s %s started", APP_NAME, __version__)
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
