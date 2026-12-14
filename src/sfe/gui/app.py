"""Desktop app entry point."""

from __future__ import annotations

import logging
import logging.handlers
import sys
import traceback
from pathlib import Path

from PySide6.QtCore import QEvent, QObject, QThread
from PySide6.QtGui import QFont, QFontDatabase
from PySide6.QtWidgets import QApplication, QMessageBox

from sfe import APP_ID, APP_NAME, ORGANIZATION, __version__, i18n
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
        QMessageBox.critical(None, APP_NAME, i18n.tr("Something went wrong. Details were saved in the app log."))


def _pick_font(app: QApplication) -> None:
    families = set(QFontDatabase.families())
    for name in ("Inter", "Segoe UI Variable", "Segoe UI", "SF Pro Text", ".AppleSystemUIFont", "Cantarell", "Ubuntu"):
        if name in families:
            font = QFont(name)
            font.setPointSizeF(10.5 if sys.platform != "darwin" else 13)
            app.setFont(font)
            return


def parse_args(args: list[str]) -> tuple[str | None, list[Path]]:
    """``[--encrypt | --decrypt] [--] PATH...`` from the right-click menus, or plain paths from "Open with"."""
    if "--" in args:
        cut = args.index("--")
        options, rest = args[:cut], args[cut + 1 :]
    else:
        options, rest = args, []
    mode = "encrypt" if "--encrypt" in options else "decrypt" if "--decrypt" in options else None
    paths = [a for a in options if not a.startswith("-")] + rest
    return mode, [Path(a).absolute() for a in paths]


class FileOpenFilter(QObject):
    """macOS sends Finder's "Open" and "Open With" as events, not as arguments."""

    def __init__(self) -> None:
        super().__init__()
        self.window = None
        self.waiting: list[Path] = []

    def eventFilter(self, obj, event) -> bool:  # noqa: N802
        if event.type() == QEvent.Type.FileOpen and event.file():
            path = Path(event.file())
            if self.window is None:
                self.waiting.append(path)
            else:
                self.window.open_for(None, [path])
            return True
        return False

    def attach(self, window) -> None:
        self.window = window
        if self.waiting:
            window.open_for(None, self.waiting)
            self.waiting = []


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
    opened = FileOpenFilter()
    app.installEventFilter(opened)

    mode, files = parse_args(argv[1:])
    from sfe.gui.single import claim_or_forward, server_name

    listener = claim_or_forward(server_name(), mode, files)
    if listener is None:
        logger.info("Handed %d item(s) to the window that is already open", len(files))
        return 0

    settings = SettingsStore(data_dir)
    i18n.install(app, settings.settings.language)
    theme.hub.set(app, theme.resolve(settings.settings.theme))
    window = build_window(settings, data_dir)

    def follow_system(*_args) -> None:
        if settings.settings.theme == "system":
            theme.hub.set(app, theme.resolve("system"))

    try:
        app.styleHints().colorSchemeChanged.connect(follow_system)
    except AttributeError:
        pass

    def bring_up(mode: str | None, paths: list[Path]) -> None:
        window.open_for(mode, paths)
        if window.isMinimized():
            window.showNormal()
        window.show()
        window.raise_()
        window.activateWindow()

    listener.received.connect(bring_up)
    opened.attach(window)
    if files or mode:
        window.open_for(mode, files)
    window.show()
    logger.info("%s %s started", APP_NAME, __version__)
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
