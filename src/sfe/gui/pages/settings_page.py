"""Settings page, with the About section at the bottom."""

from __future__ import annotations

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

from sfe import APP_NAME, HOMEPAGE, __version__
from sfe.core.kdf import SecurityLevel, argon2_available, default_params
from sfe.gui import widgets as w
from sfe.storage.settings import SettingsStore


class SettingsPage(QScrollArea):
    theme_changed = Signal(str)
    settings_changed = Signal()

    def __init__(self, settings: SettingsStore) -> None:
        super().__init__()
        self.settings = settings
        self.setWidgetResizable(True)
        inner = QWidget()
        inner.setObjectName("Content")
        self.setWidget(inner)
        root = QVBoxLayout(inner)
        root.setContentsMargins(36, 30, 36, 28)
        root.setSpacing(16)
        root.addWidget(w.label("Settings", "PageTitle"))
        root.addWidget(w.label("Changes are saved right away.", "PageSubtitle"))
        s = settings.settings

        # Appearance
        card = self._card(root, "APPEARANCE")
        row = QHBoxLayout()
        row.addWidget(w.label("Theme"), 1)
        self.theme_group = QButtonGroup(self)
        for key, text in (("system", "System"), ("light", "Light"), ("dark", "Dark")):
            b = QPushButton(text)
            b.setObjectName("Segment")
            b.setCheckable(True)
            b.setCursor(Qt.PointingHandCursor)
            b.setChecked(s.theme == key)
            b.clicked.connect(lambda _=False, k=key: self._set_theme(k))
            self.theme_group.addButton(b)
            row.addWidget(b)
        card.body.addLayout(row)

        # Security
        card = self._card(root, "SECURITY")
        row = QHBoxLayout()
        text = QVBoxLayout()
        text.setSpacing(2)
        text.addWidget(w.label("Key strength for new files"))
        self.kdf_detail = w.label("", "Small", wrap=True)
        text.addWidget(self.kdf_detail)
        row.addLayout(text, 1)
        self.level = QComboBox()
        self.level.addItem("Standard", SecurityLevel.STANDARD.value)
        self.level.addItem("High", SecurityLevel.HIGH.value)
        self.level.setCurrentIndex(0 if s.security_level == "standard" else 1)
        self.level.currentIndexChanged.connect(self._level_changed)
        row.addWidget(self.level)
        card.body.addLayout(row)
        self._update_kdf_detail()
        card.body.addWidget(
            w.label(
                "Files are encrypted with AES-256-GCM. Your password goes through a memory-hard key derivation, "
                "which makes guessing it very slow for an attacker. Files already encrypted keep their own settings.",
                "Small",
                wrap=True,
            )
        )

        # Saving
        card = self._card(root, "SAVING")
        row = QHBoxLayout()
        text = QVBoxLayout()
        text.setSpacing(2)
        text.addWidget(w.label("Default save location"))
        self.output_label = w.label("", "Small")
        text.addWidget(self.output_label)
        row.addLayout(text, 1)
        choose = QPushButton("Choose…")
        choose.clicked.connect(self._choose_output)
        row.addWidget(choose)
        self.reset_output = QPushButton("Use original folder")
        self.reset_output.clicked.connect(lambda: self._save(output_dir=""))
        row.addWidget(self.reset_output)
        card.body.addLayout(row)
        row = QHBoxLayout()
        row.addWidget(w.label("If a file with the same name exists"), 1)
        self.overwrite = QComboBox()
        self.overwrite.addItem("Keep both", False)
        self.overwrite.addItem("Replace it", True)
        self.overwrite.setCurrentIndex(1 if s.overwrite else 0)
        self.overwrite.currentIndexChanged.connect(lambda i: self._save(overwrite=bool(self.overwrite.itemData(i))))
        row.addWidget(self.overwrite)
        card.body.addLayout(row)
        self.hide_names = w.ToggleRow("Hide file names by default", "New encrypted files get random names.")
        self.hide_names.setChecked(s.hide_names)
        self.hide_names.toggled.connect(lambda on: self._save(hide_names=on))
        card.body.addWidget(self.hide_names)

        # Privacy
        card = self._card(root, "PRIVACY")
        self.keep_history = w.ToggleRow(
            "Keep activity history",
            "Saves the name, size and result of each item on this computer. Off by default.",
        )
        self.keep_history.setChecked(s.keep_history)
        self.keep_history.toggled.connect(lambda on: self._save(keep_history=on))
        card.body.addWidget(self.keep_history)

        # About
        card = self._card(root, "ABOUT")
        card.body.addWidget(w.label(f"{APP_NAME} {__version__}"))
        card.body.addWidget(w.label("AES-256-GCM · Argon2id · ML-KEM-768 + X25519 · file format v2 and v3", "Small"))
        link = w.icon_button("Project page", "open", "Ghost", role="accent")
        link.clicked.connect(lambda: QDesktopServices.openUrl(QUrl(HOMEPAGE)))
        card.body.addWidget(link, 0, Qt.AlignLeft)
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

    def _set_theme(self, key: str) -> None:
        self._save(theme=key)
        self.theme_changed.emit(key)

    def _level_changed(self, index: int) -> None:
        self._save(security_level=self.level.itemData(index))
        self._update_kdf_detail()

    def _update_kdf_detail(self) -> None:
        params = default_params(self.level.currentData())
        note = "" if argon2_available() else " (Argon2id is unavailable in this build, so scrypt is used.)"
        speed = "Fast to open." if self.level.currentIndex() == 0 else "Slower to open, harder to crack."
        self.kdf_detail.setText(f"{params.describe()}. {speed}{note}")

    def _choose_output(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Default save location")
        if folder:
            self._save(output_dir=folder)

    def _refresh_output(self) -> None:
        out = self.settings.settings.output_dir
        self.output_label.setText(str(Path(out)) if out else "Next to the original file")
        self.reset_output.setVisible(bool(out))
