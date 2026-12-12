"""The Encrypt and Decrypt pages (one class, two modes)."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QSize, Qt, QUrl, Signal
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QListWidget,
    QListWidgetItem,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from sfe.core import engine, jobs, passwords
from sfe.core.kdf import SecurityLevel, default_params
from sfe.gui import widgets as w
from sfe.gui import worker as bg
from sfe.storage.settings import SettingsStore

_TEXT = {
    jobs.ENCRYPT: dict(
        title="Encrypt",
        subtitle="Lock files and folders with a password. Only someone with the password can open them.",
        drop_title="Drop files or folders to encrypt",
        drop_sub="Each file becomes a .sfep file. A folder is packed into a single .sfep file, names included.",
        drop_icon="lock",
        verb="Encrypt",
        doing="Encrypting",
        done="encrypted",
    ),
    jobs.DECRYPT: dict(
        title="Decrypt",
        subtitle="Open .sfep files with the password they were encrypted with.",
        drop_title="Drop .sfep files to decrypt",
        drop_sub="Original names and folders are restored. Files made by version 1 open too.",
        drop_icon="unlock",
        verb="Decrypt",
        doing="Decrypting",
        done="decrypted",
    ),
}


class CryptoPage(QWidget):
    busy_changed = Signal(bool)
    batch_finished = Signal(str, object)  # mode, BatchSummary

    def __init__(self, mode: str, settings: SettingsStore) -> None:
        super().__init__()
        self.mode = mode
        self.settings = settings
        self.text = _TEXT[mode]
        self._rows: dict[Path, w.QueueRow] = {}
        self._worker: bg.BatchWorker | None = None
        self._output_override: Path | None = None
        self._last_output: Path | None = None

        root = QVBoxLayout(self)
        root.setContentsMargins(36, 30, 36, 28)
        root.setSpacing(18)
        head = QVBoxLayout()
        head.setSpacing(4)
        head.addWidget(w.label(self.text["title"], "PageTitle"))
        head.addWidget(w.label(self.text["subtitle"], "PageSubtitle", wrap=True))
        root.addLayout(head)

        self.banner = w.Banner()
        self.banner.action.connect(self._open_output)
        root.addWidget(self.banner)

        body = QHBoxLayout()
        body.setSpacing(20)
        root.addLayout(body, 1)

        # Left: drop zone + queue
        left = QVBoxLayout()
        left.setSpacing(12)
        self.drop = w.DropZone(
            self.text["drop_title"], self.text["drop_sub"], self.text["drop_icon"], allow_folders=mode == jobs.ENCRYPT
        )
        self.drop.add_files.connect(self._pick_files)
        self.drop.add_folder.connect(self._pick_folder)
        left.addWidget(self.drop)
        queue_head = QHBoxLayout()
        self.queue_title = w.label("", "SectionTitle")
        queue_head.addWidget(self.queue_title)
        queue_head.addStretch(1)
        self.clear_btn = QPushButton("Clear list")
        self.clear_btn.setObjectName("Ghost")
        self.clear_btn.setCursor(Qt.PointingHandCursor)
        self.clear_btn.clicked.connect(self.clear)
        queue_head.addWidget(self.clear_btn)
        left.addLayout(queue_head)
        self.queue = QListWidget()
        self.queue.setSelectionMode(QListWidget.NoSelection)
        self.queue.setVerticalScrollMode(QListWidget.ScrollPerPixel)
        left.addWidget(self.queue, 1)
        self.progress = w.ProgressCard()
        self.progress.cancel_requested.connect(self._cancel)
        self.progress.hide()
        left.addWidget(self.progress)
        body.addLayout(left, 3)

        # Right: password + options
        side = QVBoxLayout()
        side.setSpacing(14)
        pw_card = w.Card()
        pw_card.body.addWidget(w.label("PASSWORD", "SectionTitle"))
        self.password = w.PasswordField("Password")
        self.password.textChanged.connect(self._validate)
        self.password.returnPressed.connect(self._submit)
        pw_card.body.addWidget(self.password)
        self.confirm = None
        self.meter = None
        if mode == jobs.ENCRYPT:
            self.confirm = w.PasswordField("Repeat password")
            self.confirm.textChanged.connect(self._validate)
            self.confirm.returnPressed.connect(self._submit)
            pw_card.body.addWidget(self.confirm)
            self.meter = w.StrengthMeter()
            pw_card.body.addWidget(self.meter)
            gen = w.icon_button("Suggest a strong password", "sparkle", "Ghost", role="accent")
            gen.clicked.connect(self._generate)
            pw_card.body.addWidget(gen, 0, Qt.AlignLeft)
            warn = w.label(
                "There is no way to recover a forgotten password. Keep it somewhere safe.", "Small", wrap=True
            )
            pw_card.body.addWidget(warn)
        side.addWidget(pw_card)

        opt_card = w.Card()
        opt_card.body.addWidget(w.label("OPTIONS", "SectionTitle"))
        opt_card.body.addWidget(w.label("Save to"))
        self.output_combo = QComboBox()
        self.output_combo.addItem("Next to the original", None)
        self.output_combo.addItem("Choose a folder…", "choose")
        self.output_combo.activated.connect(self._output_chosen)
        opt_card.body.addWidget(self.output_combo)
        self.hide_names = None
        if mode == jobs.ENCRYPT:
            self.hide_names = w.ToggleRow(
                "Hide file names", "Saved files get random names. The real name is restored on decrypt."
            )
            opt_card.body.addWidget(self.hide_names)
        side.addWidget(opt_card)

        self.issue = w.label("", "Danger", wrap=True)
        self.issue.hide()
        side.addWidget(self.issue)
        self.submit_btn = w.icon_button(self.text["verb"], self.text["drop_icon"], "Primary")
        self.submit_btn.setIconSize(QSize(18, 18))
        self.submit_btn.clicked.connect(self._submit)
        side.addWidget(self.submit_btn)
        side.addStretch(1)
        side_wrap = QWidget()
        side_wrap.setLayout(side)
        side_wrap.setFixedWidth(340)
        body.addWidget(side_wrap)

        self.apply_settings()
        self._refresh()

    # ------------------------------------------------------------------ settings
    def apply_settings(self) -> None:
        s = self.settings.settings
        if s.output_dir and Path(s.output_dir).is_dir() and self._output_override is None:
            self._set_output(Path(s.output_dir))
        if self.hide_names is not None:
            self.hide_names.setChecked(s.hide_names)

    def _set_output(self, folder: Path | None) -> None:
        self._output_override = folder
        # Keep two fixed entries plus, when chosen, the folder itself at index 1.
        while self.output_combo.count() > 2:
            self.output_combo.removeItem(1)
        if folder is not None:
            self.output_combo.insertItem(1, folder.name or str(folder), str(folder))
            self.output_combo.setItemData(1, str(folder), Qt.ToolTipRole)
            self.output_combo.setCurrentIndex(1)
        else:
            self.output_combo.setCurrentIndex(0)

    def _output_chosen(self, index: int) -> None:
        data = self.output_combo.itemData(index)
        if data == "choose":
            folder = QFileDialog.getExistingDirectory(self, "Choose where to save")
            self._set_output(Path(folder) if folder else self._output_override)
        elif data is None:
            self._set_output(None)

    # --------------------------------------------------------------------- queue
    def add_paths(self, paths: list[Path]) -> None:
        if self.is_busy():
            return
        self.banner.hide()
        for path in paths:
            key = path.resolve()
            if key in self._rows or not path.exists():
                continue
            row = w.QueueRow(path, encrypted=self.mode == jobs.DECRYPT)
            row.remove_requested.connect(self._remove_row)
            item = QListWidgetItem()
            item.setSizeHint(QSize(0, 64))
            self.queue.addItem(item)
            self.queue.setItemWidget(item, row)
            self._rows[key] = row
        self._refresh()
        self.password.setFocus()

    def _remove_row(self, row: w.QueueRow) -> None:
        for i in range(self.queue.count()):
            if self.queue.itemWidget(self.queue.item(i)) is row:
                self.queue.takeItem(i)
                break
        self._rows.pop(row.path.resolve(), None)
        self._refresh()

    def clear(self) -> None:
        if self.is_busy():
            return
        self.queue.clear()
        self._rows.clear()
        self._refresh()

    def _pick_files(self) -> None:
        if self.mode == jobs.DECRYPT:
            files, _ = QFileDialog.getOpenFileNames(
                self, "Choose files to decrypt", "", "Encrypted files (*.sfep);;All files (*)"
            )
        else:
            files, _ = QFileDialog.getOpenFileNames(self, "Choose files to encrypt")
        self.add_paths([Path(f) for f in files])

    def _pick_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Choose a folder to encrypt")
        if folder:
            self.add_paths([Path(folder)])

    def _pending_paths(self) -> list[Path]:
        return [r.path for r in self._rows.values() if r.property("state") != "done"]

    def _refresh(self) -> None:
        count = len(self._pending_paths())
        total = len(self._rows)
        self.queue_title.setText(f"{total} ITEM{'S' if total != 1 else ''}" if total else "")
        self.clear_btn.setVisible(total > 0 and not self.is_busy())
        self.queue.setVisible(total > 0)
        self.drop.setMinimumHeight(150 if total else 300)
        self.submit_btn.setText(
            f"{self.text['verb']} {count} item{'s' if count != 1 else ''}" if count else self.text["verb"]
        )
        self._validate()

    # ----------------------------------------------------------------- password
    def _generate(self) -> None:
        pw = passwords.generate(20)
        self.password.setText(pw)
        if self.confirm is not None:
            self.confirm.setText(pw)
        if self.password.echoMode() == self.password.EchoMode.Password:
            self.password.toggle_visible()

    def _issues(self) -> list[str]:
        pw = self.password.text()
        if self.mode == jobs.ENCRYPT:
            if self.meter is not None:
                self.meter.update_for(pw)
            if not pw:
                return []
            confirm = self.confirm.text() if self.confirm is not None else None
            issues = passwords.policy_issues(pw)
            if confirm and confirm != pw:
                issues.append("The passwords don't match.")
            return issues
        return []

    def _validate(self) -> bool:
        issues = self._issues()
        visible = [i for i in issues if self.password.text()]
        self.issue.setText(" ".join(visible))
        self.issue.setVisible(bool(visible))
        if self.confirm is not None:
            self.confirm.set_error(bool(self.confirm.text()) and self.confirm.text() != self.password.text())
        ready = bool(self._pending_paths()) and bool(self.password.text()) and not issues and not self.is_busy()
        if self.mode == jobs.ENCRYPT and self.confirm is not None:
            ready = ready and self.confirm.text() == self.password.text()
        self.submit_btn.setEnabled(ready)
        return ready

    # -------------------------------------------------------------------- run
    def is_busy(self) -> bool:
        return self._worker is not None

    def _submit(self) -> None:
        if not self._validate():
            return
        s = self.settings.settings
        options = jobs.BatchOptions(
            output_dir=self._output_override,
            overwrite=s.overwrite,
            hide_names=bool(self.hide_names and self.hide_names.isChecked()),
            params=default_params(SecurityLevel(s.security_level)) if self.mode == jobs.ENCRYPT else None,
        )
        paths = self._pending_paths()
        for path in paths:
            self._rows[path.resolve()].set_state("pending")
            self._rows[path.resolve()].set_busy(True)
        self._last_output = None
        self._worker = bg.BatchWorker(self.mode, paths, passwords.to_bytes(self.password.text()), options)
        self._worker.progress.connect(self.progress.update_progress)
        self._worker.item_done.connect(self._item_done)
        self._worker.finished.connect(self._finished)
        self.progress.start(self.text["doing"], len(paths))
        self.progress.show()
        self.banner.hide()
        self._set_inputs_enabled(False)
        self.busy_changed.emit(True)
        bg.start(self._worker, self)
        self._refresh()

    def _set_inputs_enabled(self, enabled: bool) -> None:
        for widget in (self.drop, self.password, self.confirm, self.output_combo, self.hide_names):
            if widget is not None:
                widget.setEnabled(enabled)

    def _cancel(self) -> None:
        if self._worker is not None:
            self._worker.cancel()
            self.progress.cancelling()

    def _item_done(self, outcome: jobs.ItemOutcome) -> None:
        row = self._rows.get(outcome.source.resolve())
        if row is None:
            return
        if outcome.ok:
            self._last_output = outcome.destination
            note = f"Saved as {outcome.destination.name}" if outcome.destination else "Done"
            if outcome.legacy_format:
                note += " · old format: re-encrypt to upgrade"
            row.set_state("done", note)
        else:
            row.set_state("failed", outcome.message)

    def _finished(self, summary: jobs.BatchSummary) -> None:
        self._worker = None
        self.progress.hide()
        self._set_inputs_enabled(True)
        for row in self._rows.values():
            row.set_busy(False)
        ok, failed = len(summary.succeeded), len(summary.failed)
        if summary.cancelled:
            self.banner.show_message(
                "info",
                "Cancelled",
                f"{ok} item{'s' if ok != 1 else ''} finished before you cancelled. Nothing half-written was kept.",
            )
        elif failed and not ok:
            reasons = sorted({o.message for o in summary.failed})
            self.banner.show_message(
                "error",
                f"Couldn't {self.text['verb'].lower()} {failed} item{'s' if failed != 1 else ''}",
                " ".join(reasons[:2]),
            )
        elif failed:
            self.banner.show_message(
                "error",
                f"{ok} {self.text['done']}, {failed} failed",
                "The failed items are marked in the list.",
                "Show in folder" if self._last_output else None,
            )
        else:
            self.banner.show_message(
                "success",
                f"{ok} item{'s' if ok != 1 else ''} {self.text['done']}",
                "Your originals are untouched." if self.mode == jobs.ENCRYPT else "",
                "Show in folder" if self._last_output else None,
            )
        if ok and not failed and not summary.cancelled:
            self.password.clear()
            if self.confirm is not None:
                self.confirm.clear()
        self.busy_changed.emit(False)
        self.batch_finished.emit(self.mode, summary)
        self._refresh()

    def _open_output(self) -> None:
        if self._last_output is not None:
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(self._last_output.parent)))


def is_encrypted(path: Path) -> bool:
    return path.is_file() and engine.is_encrypted_file(path)
