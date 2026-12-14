"""Application window: sidebar navigation and the four pages."""

from __future__ import annotations

import logging
from pathlib import Path

from PySide6.QtCore import QByteArray, Qt, QTimer, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QApplication,
    QButtonGroup,
    QFrame,
    QHBoxLayout,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from sfe import APP_NAME, __version__
from sfe.core import jobs
from sfe.gui import icons, theme
from sfe.gui import widgets as w
from sfe.gui.pages.activity_page import ActivityPage
from sfe.gui.pages.crypto_page import CryptoPage, is_encrypted
from sfe.gui.pages.keys_page import KeysPage
from sfe.gui.pages.rooms_page import RoomsPage
from sfe.gui.pages.settings_page import SettingsPage
from sfe.gui.update_check import UpdateChecker
from sfe.i18n import N_, tr, trn
from sfe.storage.history import History, HistoryError
from sfe.storage.keyring import Keyring
from sfe.storage.settings import SettingsStore

logger = logging.getLogger(__name__)

PAGE_ENCRYPT, PAGE_DECRYPT, PAGE_KEYS, PAGE_ROOMS, PAGE_ACTIVITY, PAGE_SETTINGS = range(6)
_NAV = (
    (N_("Encrypt"), "lock"),
    (N_("Decrypt"), "unlock"),
    (N_("Keys"), "key"),
    (N_("Rooms"), "rooms"),
    (N_("Activity"), "clock"),
    (N_("Settings"), "settings"),
)


class MainWindow(QMainWindow):
    def __init__(self, settings: SettingsStore, data_dir: Path) -> None:
        super().__init__()
        self.settings = settings
        self.data_dir = data_dir
        self.history: History | None = None
        self._open_history()

        self.setWindowTitle(APP_NAME)
        self.setWindowIcon(icons.app_icon())
        self.setMinimumSize(940, 640)
        self.resize(1160, 760)
        self.setAcceptDrops(True)

        central = QWidget()
        central.setObjectName("Content")
        outer = QHBoxLayout(central)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        self.setCentralWidget(central)

        outer.addWidget(self._build_sidebar())
        self.stack = QStackedWidget()
        outer.addWidget(self.stack, 1)

        self.keyring = Keyring(data_dir)
        self.encrypt_page = CryptoPage(jobs.ENCRYPT, settings, self.keyring)
        self.decrypt_page = CryptoPage(jobs.DECRYPT, settings, self.keyring)
        self.keys_page = KeysPage(settings, self.keyring)
        self.rooms_page = RoomsPage(settings)
        self.activity_page = ActivityPage(settings, self.history)
        self.updates = UpdateChecker(settings)
        self.updates.done.connect(self._update_found)
        self.settings_page = SettingsPage(settings, self.updates)
        pages = (
            self.encrypt_page,
            self.decrypt_page,
            self.keys_page,
            self.rooms_page,
            self.activity_page,
            self.settings_page,
        )
        for page in pages:
            self.stack.addWidget(page)

        for page in (self.encrypt_page, self.decrypt_page):
            page.drop.paths_dropped.connect(self.route_paths)
            page.busy_changed.connect(self._busy_changed)
            page.batch_finished.connect(self._record)
            page.manage_keys.connect(lambda: self.go(PAGE_KEYS))
            page.save_signer.connect(self._save_signer)
            self.keys_page.keys_changed.connect(page.reload_keys)
        self.activity_page.open_settings.connect(lambda: self.go(PAGE_SETTINGS))
        self.settings_page.theme_changed.connect(self.apply_theme)
        self.settings_page.settings_changed.connect(self._settings_changed)

        if settings.settings.window_geometry:
            self.restoreGeometry(QByteArray.fromBase64(settings.settings.window_geometry.encode()))
        self.go(PAGE_ENCRYPT)
        # The optional update check (off by default) waits until the window is up.
        QTimer.singleShot(3000, self.updates.check_if_due)

    def _save_signer(self, text: str) -> None:
        self.go(PAGE_KEYS)
        self.keys_page.add_contact_from(text)

    # ---------------------------------------------------------------- sidebar
    def _build_sidebar(self) -> QWidget:
        side = QFrame()
        side.setObjectName("Sidebar")
        side.setFixedWidth(232)
        lay = QVBoxLayout(side)
        lay.setContentsMargins(16, 20, 16, 16)
        lay.setSpacing(4)

        brand = QHBoxLayout()
        brand.setSpacing(10)
        logo = w.label()
        logo.setPixmap(icons.render_svg(icons.APP_ICON_SVG.encode(), 36))
        brand.addWidget(logo)
        names = QVBoxLayout()
        names.setSpacing(0)
        names.addWidget(w.label("Secure File", "Brand"))
        names.addWidget(w.label("Encryptor Pro", "BrandSub"))
        brand.addLayout(names, 1)
        lay.addLayout(brand)
        lay.addSpacing(22)

        self.nav = QButtonGroup(self)
        self.nav.setExclusive(True)
        self._nav_buttons: list[QPushButton] = []
        for index, (text, _icon_name) in enumerate(_NAV):
            btn = QPushButton("  " + tr(text))
            btn.setObjectName("NavButton")
            btn.setCheckable(True)
            btn.setCursor(Qt.PointingHandCursor)
            btn.clicked.connect(lambda _=False, i=index: self.go(i))
            self.nav.addButton(btn, index)
            self._nav_buttons.append(btn)
            lay.addWidget(btn)
        theme.hub.subscribe(self._retint_nav)
        self.nav.idToggled.connect(lambda *_: self._retint_nav(theme.current()))

        lay.addStretch(1)
        self.update_btn = QPushButton()
        self.update_btn.setObjectName("Ghost")
        self.update_btn.setCursor(Qt.PointingHandCursor)
        self.update_btn.clicked.connect(self._open_update)
        self.update_btn.hide()
        lay.addWidget(self.update_btn, 0, Qt.AlignLeft)
        theme.hub.subscribe(lambda p: self.update_btn.setIcon(icons.icon("open", p.accent, 18)))
        self.theme_btn = QPushButton()
        self.theme_btn.setObjectName("Ghost")
        self.theme_btn.setCursor(Qt.PointingHandCursor)
        self.theme_btn.clicked.connect(self._toggle_theme)
        lay.addWidget(self.theme_btn, 0, Qt.AlignLeft)
        theme.hub.subscribe(self._retint_theme_btn)
        foot = w.label(tr("Version {version}", version=__version__) + "  ·  AES-256-GCM", "SidebarFoot")
        lay.addWidget(foot)
        return side

    def _retint_nav(self, p: theme.Palette) -> None:
        for btn, (_text, name) in zip(self._nav_buttons, _NAV, strict=False):
            btn.setIcon(icons.icon(name, p.accent if btn.isChecked() else p.muted, 20))

    def _retint_theme_btn(self, p: theme.Palette) -> None:
        dark = p.name == "dark"
        self.theme_btn.setText("  " + (tr("Light mode") if dark else tr("Dark mode")))
        self.theme_btn.setIcon(icons.icon("sun" if dark else "moon", p.muted, 18))

    def _update_found(self, release) -> None:
        if release is not None:
            self.update_btn.setText("  " + tr("Version {version} is out", version=release.version))
            self.update_btn.setToolTip(tr("Opens the release page on GitHub"))
        self.update_btn.setVisible(release is not None)

    def _open_update(self) -> None:
        if self.updates.latest is not None:
            QDesktopServices.openUrl(QUrl(self.updates.latest.page))

    # ------------------------------------------------------------- navigation
    def go(self, index: int) -> None:
        self.stack.setCurrentIndex(index)
        self._nav_buttons[index].setChecked(True)
        if index == PAGE_ACTIVITY:
            self.activity_page.reload()

    def open_for(self, mode: str | None, paths: list[Path]) -> None:
        """Files from a right-click menu ("encrypt" / "decrypt") or from "Open with" (None)."""
        paths = [p for p in paths if p.exists()]
        if mode == "encrypt":
            self.go(PAGE_ENCRYPT)
            self.encrypt_page.add_paths(paths)
        elif mode == "decrypt":
            self.go(PAGE_DECRYPT)
            encrypted = [p for p in paths if is_encrypted(p)]
            self.decrypt_page.add_paths(encrypted)
            skipped = len(paths) - len(encrypted)
            if skipped:
                self.decrypt_page.banner.show_message(
                    "info",
                    trn("{n} item was not added", "{n} items were not added", skipped),
                    tr("Only files encrypted with this app can be decrypted."),
                )
        elif paths:
            self.route_paths(paths)

    def route_paths(self, paths: list[Path]) -> None:
        """Send encrypted files to Decrypt and everything else to Encrypt."""
        paths = [p for p in paths if p.exists()]
        to_decrypt = [p for p in paths if is_encrypted(p)]
        to_encrypt = [p for p in paths if p not in to_decrypt]
        if to_encrypt:
            self.encrypt_page.add_paths(to_encrypt)
        if to_decrypt:
            self.decrypt_page.add_paths(to_decrypt)
        if to_decrypt and not to_encrypt:
            self.go(PAGE_DECRYPT)
        elif to_encrypt:
            self.go(PAGE_ENCRYPT)
            if to_decrypt:
                n = len(to_decrypt)
                self.encrypt_page.banner.show_message(
                    "info",
                    trn("{n} encrypted file was added to Decrypt", "{n} encrypted files were added to Decrypt", n),
                    tr("Already-encrypted files go to the Decrypt list automatically."),
                )

    def dragEnterEvent(self, event) -> None:  # noqa: N802
        if event.mimeData().hasUrls():
            event.acceptProposedAction()

    def dropEvent(self, event) -> None:  # noqa: N802
        paths = [Path(u.toLocalFile()) for u in event.mimeData().urls() if u.isLocalFile()]
        if paths:
            event.acceptProposedAction()
            self.route_paths(paths)

    # ------------------------------------------------------------------ theme
    def apply_theme(self, key: str) -> None:
        theme.hub.set(QApplication.instance(), theme.resolve(key))

    def _toggle_theme(self) -> None:
        new = "light" if theme.current().name == "dark" else "dark"
        self.settings.update(theme=new)
        for btn in self.settings_page.theme_group.buttons():
            btn.setChecked(btn.text().lower() == new)
        self.apply_theme(new)

    # ---------------------------------------------------------------- history
    def _open_history(self) -> None:
        if not self.settings.settings.keep_history:
            self.history = None
            return
        try:
            self.history = History(self.data_dir)
            self.history.prune(self.settings.settings.history_limit)
        except HistoryError as exc:
            logger.warning("%s", exc)
            self.history = None

    def _settings_changed(self) -> None:
        if not self.settings.settings.check_updates:
            self.update_btn.hide()
        had = self.history is not None
        self._open_history()
        if had != (self.history is not None):
            self.activity_page.set_history(self.history)
        for page in (self.encrypt_page, self.decrypt_page):
            if not page.is_busy():
                page.apply_settings()

    def _record(self, mode: str, summary: jobs.BatchSummary) -> None:
        if self.history is None:
            return
        try:
            for o in summary.outcomes:
                self.history.add(mode, o.source.name, o.size_bytes, o.ok, o.message)
        except HistoryError as exc:
            logger.warning("%s", exc)

    # ------------------------------------------------------------------ busy
    def _busy_changed(self, _busy: bool) -> None:
        busy = self.encrypt_page.is_busy() or self.decrypt_page.is_busy()
        self.settings_page.setEnabled(not busy)
        self.keys_page.setEnabled(not busy)

    def closeEvent(self, event) -> None:  # noqa: N802
        if self.encrypt_page.is_busy() or self.decrypt_page.is_busy():
            answer = QMessageBox.question(
                self, APP_NAME, tr("An operation is still running. Cancel it and quit? Unfinished files are removed.")
            )
            if answer != QMessageBox.Yes:
                event.ignore()
                return
            for page in (self.encrypt_page, self.decrypt_page):
                if page._worker is not None:  # noqa: SLF001
                    page._worker.cancel()  # noqa: SLF001
            for thread in self.findChildren(type(self.thread())):
                thread.wait(5000)
        elif self.rooms_page.is_busy():
            answer = QMessageBox.question(self, APP_NAME, tr("A room is open. Leave the room and quit?"))
            if answer != QMessageBox.Yes:
                event.ignore()
                return
        self.rooms_page.shutdown()
        self.settings.update(window_geometry=bytes(self.saveGeometry().toBase64()).decode())
        super().closeEvent(event)
