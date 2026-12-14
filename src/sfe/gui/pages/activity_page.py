"""Activity page: an opt-in list of what was encrypted or decrypted."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QHBoxLayout,
    QHeaderView,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from sfe.gui import theme
from sfe.gui import widgets as w
from sfe.i18n import message, tr
from sfe.storage.history import History, HistoryError
from sfe.storage.settings import SettingsStore


class ActivityPage(QWidget):
    open_settings = Signal()

    def __init__(self, settings: SettingsStore, history: History | None) -> None:
        super().__init__()
        self.settings = settings
        self.history = history
        root = QVBoxLayout(self)
        root.setContentsMargins(36, 30, 36, 28)
        root.setSpacing(18)
        head = QHBoxLayout()
        titles = QVBoxLayout()
        titles.setSpacing(4)
        titles.addWidget(w.label(tr("Activity"), "PageTitle"))
        titles.addWidget(
            w.label(
                tr(
                    "What you encrypted and decrypted on this computer. Only names are kept, never passwords, paths or contents."
                ),
                "PageSubtitle",
                wrap=True,
            )
        )
        head.addLayout(titles, 1)
        root.addLayout(head)

        self.stack = QStackedWidget()
        root.addWidget(self.stack, 1)

        # Off state
        off = QWidget()
        ol = QVBoxLayout(off)
        ol.addStretch(1)
        ol.addWidget(w.IconLabel("clock", 44, "muted"), 0, Qt.AlignHCenter)
        t = w.label(tr("Activity history is off"), "DropTitle")
        t.setAlignment(Qt.AlignCenter)
        ol.addWidget(t)
        d = w.label(
            tr("Turn it on in Settings to keep a private list of recent work on this computer."), "Muted", wrap=True
        )
        d.setAlignment(Qt.AlignCenter)
        ol.addWidget(d)
        btn = QPushButton(tr("Open Settings"))
        btn.setCursor(Qt.PointingHandCursor)
        btn.clicked.connect(self.open_settings)
        ol.addWidget(btn, 0, Qt.AlignHCenter)
        ol.addStretch(2)
        self.stack.addWidget(off)

        # On state
        on = QWidget()
        lay = QVBoxLayout(on)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(12)
        tools = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText(tr("Search by name"))
        self.search.textChanged.connect(self.reload)
        tools.addWidget(self.search, 1)
        clear = w.icon_button(tr("Clear history"), "trash", "DangerButton", role="danger")
        clear.clicked.connect(self._clear)
        tools.addWidget(clear)
        lay.addLayout(tools)
        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels([tr("WHEN"), tr("ACTION"), tr("NAME"), tr("SIZE"), tr("RESULT")])
        self.table.verticalHeader().hide()
        self.table.setShowGrid(False)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setFocusPolicy(Qt.NoFocus)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.Stretch)
        header.setDefaultAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        lay.addWidget(self.table, 1)
        self.empty = w.label(tr("Nothing here yet."), "Muted")
        lay.addWidget(self.empty)
        self.stack.addWidget(on)
        self.reload()

    def set_history(self, history: History | None) -> None:
        self.history = history
        self.reload()

    def reload(self) -> None:
        enabled = self.settings.settings.keep_history and self.history is not None
        self.stack.setCurrentIndex(1 if enabled else 0)
        if not enabled:
            return
        try:
            entries = self.history.entries(
                limit=self.settings.settings.history_limit, search=self.search.text().strip()
            )
        except HistoryError as exc:
            entries = []
            self.empty.setText(message(str(exc)))
        else:
            self.empty.setText(tr("Nothing here yet.") if not self.search.text() else tr("No matches."))
        self.table.setRowCount(len(entries))
        for r, e in enumerate(entries):
            when = e.at.astimezone().strftime("%d %b %Y, %H:%M")
            cells = [
                when,
                tr(e.operation.capitalize()),
                e.name,
                w.human_size(e.size_bytes) if e.ok else "",
                tr("Done") if e.ok else (message(e.message) if e.message else tr("Failed")),
            ]
            for c, text in enumerate(cells):
                item = QTableWidgetItem(text)
                if c == 4:
                    item.setForeground(QColor(getattr(theme.current(), "success" if e.ok else "danger")))
                    item.setToolTip(e.message)
                self.table.setItem(r, c, item)
            self.table.setRowHeight(r, 40)
        self.empty.setVisible(not entries)

    def _clear(self) -> None:
        if self.history is None:
            return
        answer = QMessageBox.question(
            self, tr("Clear history"), tr("Delete the whole activity history? Your files are not affected.")
        )
        if answer != QMessageBox.Yes:
            return
        try:
            self.history.clear()
        except HistoryError as exc:
            QMessageBox.warning(self, tr("Clear history"), message(str(exc)))
        self.reload()
