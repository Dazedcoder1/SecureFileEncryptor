"""Settings page, with the About section at the bottom."""

from __future__ import annotations

import logging
import sys
from pathlib import Path

from PySide6.QtCore import Qt, QUrl, Signal
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QButtonGroup,
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from sfe import APP_NAME, HOMEPAGE, PRIVACY_POLICY, __version__, i18n
from sfe.core.kdf import SecurityLevel, argon2_available, default_params
from sfe.gui import widgets as w
from sfe.gui.update_check import UpdateChecker
from sfe.i18n import message, tr
from sfe.storage.settings import SettingsStore


class SettingsPage(QScrollArea):
    theme_changed = Signal(str)
    settings_changed = Signal()

    def __init__(self, settings: SettingsStore, updates: UpdateChecker | None = None) -> None:
        super().__init__()
        self.settings = settings
        self.updates = updates or UpdateChecker(settings)
        self.setWidgetResizable(True)
        inner = QWidget()
        inner.setObjectName("Content")
        self.setWidget(inner)
        root = QVBoxLayout(inner)
        root.setContentsMargins(36, 30, 36, 28)
        root.setSpacing(16)
        root.addWidget(w.label(tr("Settings"), "PageTitle"))
        root.addWidget(w.label(tr("Changes are saved right away."), "PageSubtitle"))
        s = settings.settings

        # Appearance
        card = self._card(root, tr("APPEARANCE"))
        row = QHBoxLayout()
        row.addWidget(w.label(tr("Theme")), 1)
        self.theme_group = QButtonGroup(self)
        for key, text in (("system", tr("System")), ("light", tr("Light")), ("dark", tr("Dark"))):
            b = QPushButton(text)
            b.setObjectName("Segment")
            b.setCheckable(True)
            b.setCursor(Qt.PointingHandCursor)
            b.setChecked(s.theme == key)
            b.clicked.connect(lambda _=False, k=key: self._set_theme(k))
            self.theme_group.addButton(b)
            row.addWidget(b)
        card.body.addLayout(row)
        row = QHBoxLayout()
        text = QVBoxLayout()
        text.setSpacing(2)
        text.addWidget(w.label(tr("Language")))
        self.language_note = w.label(tr("Restart the app to see the new language."), "Small", wrap=True)
        self.language_note.hide()
        text.addWidget(self.language_note)
        row.addLayout(text, 1)
        self.language = QComboBox()
        for code, name in i18n.LANGUAGES.items():
            self.language.addItem(name, code)
        self.language.addItem(tr("Same as system"), i18n.SYSTEM)
        self.language.setCurrentIndex(max(0, self.language.findData(s.language)))
        self.language.currentIndexChanged.connect(self._language_changed)
        row.addWidget(self.language)
        card.body.addLayout(row)

        # Security
        card = self._card(root, tr("SECURITY"))
        row = QHBoxLayout()
        text = QVBoxLayout()
        text.setSpacing(2)
        text.addWidget(w.label(tr("Key strength for new files")))
        self.kdf_detail = w.label("", "Small", wrap=True)
        text.addWidget(self.kdf_detail)
        row.addLayout(text, 1)
        self.level = QComboBox()
        self.level.addItem(tr("Standard"), SecurityLevel.STANDARD.value)
        self.level.addItem(tr("High"), SecurityLevel.HIGH.value)
        self.level.setCurrentIndex(0 if s.security_level == "standard" else 1)
        self.level.currentIndexChanged.connect(self._level_changed)
        row.addWidget(self.level)
        card.body.addLayout(row)
        self._update_kdf_detail()
        card.body.addWidget(
            w.label(
                tr(
                    "Files are encrypted with AES-256-GCM. Your password goes through a memory-hard key derivation, "
                    "which makes guessing it very slow for an attacker. Files already encrypted keep their own settings."
                ),
                "Small",
                wrap=True,
            )
        )

        # Saving
        card = self._card(root, tr("SAVING"))
        row = QHBoxLayout()
        text = QVBoxLayout()
        text.setSpacing(2)
        text.addWidget(w.label(tr("Default save location")))
        self.output_label = w.label("", "Small")
        text.addWidget(self.output_label)
        row.addLayout(text, 1)
        choose = QPushButton(tr("Choose…"))
        choose.clicked.connect(self._choose_output)
        row.addWidget(choose)
        self.reset_output = QPushButton(tr("Use original folder"))
        self.reset_output.clicked.connect(lambda: self._save(output_dir=""))
        row.addWidget(self.reset_output)
        card.body.addLayout(row)
        row = QHBoxLayout()
        row.addWidget(w.label(tr("If a file with the same name exists")), 1)
        self.overwrite = QComboBox()
        self.overwrite.addItem(tr("Keep both"), False)
        self.overwrite.addItem(tr("Replace it"), True)
        self.overwrite.setCurrentIndex(1 if s.overwrite else 0)
        self.overwrite.currentIndexChanged.connect(lambda i: self._save(overwrite=bool(self.overwrite.itemData(i))))
        row.addWidget(self.overwrite)
        card.body.addLayout(row)
        self.hide_names = w.ToggleRow(tr("Hide file names by default"), tr("New encrypted files get random names."))
        self.hide_names.setChecked(s.hide_names)
        self.hide_names.toggled.connect(lambda on: self._save(hide_names=on))
        card.body.addWidget(self.hide_names)

        # Privacy
        card = self._card(root, tr("PRIVACY"))
        self.keep_history = w.ToggleRow(
            tr("Keep activity history"),
            tr("Saves the name, size and result of each item on this computer. Off by default."),
        )
        self.keep_history.setChecked(s.keep_history)
        self.keep_history.toggled.connect(lambda on: self._save(keep_history=on))
        card.body.addWidget(self.keep_history)
        self.check_updates = w.ToggleRow(
            tr("Tell me about new versions"),
            tr(
                "Once a day the app asks GitHub for the newest version number. "
                "Nothing about you or your files is sent. Off by default."
            ),
        )
        self.check_updates.setChecked(s.check_updates)
        self.check_updates.toggled.connect(self._updates_toggled)
        card.body.addWidget(self.check_updates)
        row = QHBoxLayout()
        self.update_status = w.label("", "Small", wrap=True)
        row.addWidget(self.update_status, 1)
        self.check_now = QPushButton(tr("Check now"))
        self.check_now.clicked.connect(self._check_now)
        row.addWidget(self.check_now)
        self.open_release = w.icon_button(tr("Open release page"), "open", role="accent")
        self.open_release.clicked.connect(self._open_release)
        row.addWidget(self.open_release)
        card.body.addLayout(row)
        self.updates.done.connect(self._update_done)
        self.updates.failed.connect(self._update_failed)
        self._show_update_state()

        # Right-click menu
        card = self._card(root, tr("RIGHT-CLICK MENU"))
        card.body.addWidget(
            w.label(
                tr(
                    'Add "Encrypt with SFE" and "Decrypt with SFE" to the right-click menu of your file manager. '
                    "They open this app with the files in its list. Only for your user."
                ),
                "Small",
                wrap=True,
            )
        )
        row = QHBoxLayout()
        self.menu_status = w.label("", "Small", wrap=True)
        row.addWidget(self.menu_status, 1)
        self.menu_button = QPushButton()
        self.menu_button.clicked.connect(self._toggle_menus)
        row.addWidget(self.menu_button)
        card.body.addLayout(row)
        self._show_menu_state()

        # About
        card = self._card(root, tr("ABOUT"))
        card.body.addWidget(w.label(f"{APP_NAME} {__version__}"))
        card.body.addWidget(
            w.label(tr("AES-256-GCM · Argon2id · ML-KEM-768 + X25519 · file format v2 and v3"), "Small")
        )
        link = w.icon_button(tr("Project page"), "open", "Ghost", role="accent")
        link.clicked.connect(lambda: QDesktopServices.openUrl(QUrl(HOMEPAGE)))
        self.privacy_link = w.icon_button(tr("Privacy policy"), "open", "Ghost", role="accent")
        self.privacy_link.clicked.connect(lambda: QDesktopServices.openUrl(QUrl(PRIVACY_POLICY)))
        links = QHBoxLayout()
        links.addWidget(link)
        links.addWidget(self.privacy_link)
        links.addStretch(1)
        card.body.addLayout(links)
        root.addStretch(1)
        self._refresh_output()

    def _card(self, root: QVBoxLayout, title: str) -> w.Card:
        card = w.Card()
        card.body.addWidget(w.label(title, "SectionTitle"))
        root.addWidget(card)
        return card

    def _save(self, **changes) -> None:
        self.settings.update(**changes)
        self._refresh_output()
        self.settings_changed.emit()

    # ---------------------------------------------------------- right-click menu
    def _show_menu_state(self, message: str | None = None) -> None:
        from sfe import menus

        try:
            added = bool(menus.installed())
        except OSError:
            added = False
        self.menu_button.setText(tr("Remove") if added else tr("Add to menu"))
        if message is None:
            message = "Added." if added else tr("Not added.")
            if added and sys.platform == "darwin":
                message = tr("Added. Find them under Quick Actions when you right-click in Finder.")
        self.menu_status.setText(message)

    def _toggle_menus(self) -> None:
        from sfe import menus

        try:
            if menus.installed():
                menus.remove()
                self._show_menu_state("Removed.")
            else:
                menus.add()
                self._show_menu_state(None)
        except (OSError, menus.MenuError) as exc:
            self._show_menu_state(
                message(str(exc))
                if isinstance(exc, menus.MenuError)
                else tr("That didn't work. Details were saved in the app log.")
            )
            if not isinstance(exc, menus.MenuError):
                logging.getLogger("sfe").warning("Right-click menu change failed: %s", exc)

    # ---------------------------------------------------------------- updates
    def _updates_toggled(self, on: bool) -> None:
        self._save(check_updates=on)
        self._show_update_state()
        if on:
            self.updates.check_if_due()

    def _check_now(self) -> None:
        if self.updates.check_now():
            self.update_status.setText(tr("Checking…"))
            self.check_now.setEnabled(False)

    def _update_done(self, _release) -> None:
        self.check_now.setEnabled(True)
        self._show_update_state()

    def _update_failed(self, message: str) -> None:
        self.check_now.setEnabled(True)
        self.update_status.setText(message)

    def _show_update_state(self) -> None:
        on = self.settings.settings.check_updates
        latest = self.updates.latest
        self.check_now.setVisible(on)
        self.open_release.setVisible(on and latest is not None)
        if not on:
            self.update_status.setText("")
        elif latest is not None:
            self.update_status.setText(
                tr("Version {latest} is out. You have {current}.", latest=latest.version, current=__version__)
            )
        elif self.settings.settings.last_update_check:
            self.update_status.setText(tr("You have the newest version."))
        else:
            self.update_status.setText(tr("Not checked yet."))
        self.update_status.setVisible(on)

    def _open_release(self) -> None:
        if self.updates.latest is not None:
            QDesktopServices.openUrl(QUrl(self.updates.latest.page))

    def _set_theme(self, key: str) -> None:
        self._save(theme=key)
        self.theme_changed.emit(key)

    def _language_changed(self, index: int) -> None:
        setting = self.language.itemData(index)
        self._save(language=setting)
        self.language_note.setVisible(i18n.resolve(setting) != i18n.language())

    def _level_changed(self, index: int) -> None:
        self._save(security_level=self.level.itemData(index))
        self._update_kdf_detail()

    def _update_kdf_detail(self) -> None:
        params = default_params(self.level.currentData())
        note = "" if argon2_available() else " " + tr("(Argon2id is unavailable in this build, so scrypt is used.)")
        speed = tr("Fast to open.") if self.level.currentIndex() == 0 else tr("Slower to open, harder to crack.")
        self.kdf_detail.setText(f"{message(params.describe())}. {speed}{note}")

    def _choose_output(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, tr("Default save location"))
        if folder:
            self._save(output_dir=folder)

    def _refresh_output(self) -> None:
        out = self.settings.settings.output_dir
        self.output_label.setText(str(Path(out)) if out else tr("Next to the original file"))
        self.reset_output.setVisible(bool(out))
