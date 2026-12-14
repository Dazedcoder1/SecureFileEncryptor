"""Reusable widgets: drop zone, queue rows, password field, toggle, banner."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Property, QEasingCurve, QPropertyAnimation, QRectF, QSize, Qt, Signal
from PySide6.QtGui import QAction, QColor, QPainter
from PySide6.QtWidgets import (
    QAbstractButton,
    QFrame,
    QGraphicsDropShadowEffect,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QProgressBar,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from sfe import i18n
from sfe.core import passwords
from sfe.gui import icons, theme
from sfe.i18n import tr, trn


def human_size(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{int(n)} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def human_duration(seconds: float | None) -> str:
    if seconds is None:
        return ""
    seconds = int(seconds + 0.5)
    if seconds < 60:
        return tr("{s} s", s=seconds)
    if seconds < 3600:
        return tr("{m} min {s} s", m=seconds // 60, s=f"{seconds % 60:02d}")
    return tr("{h} h {m} min", h=seconds // 3600, m=f"{(seconds % 3600) // 60:02d}")


def label(text: str = "", name: str | None = None, wrap: bool = False) -> QLabel:
    lbl = QLabel(text)
    if name:
        lbl.setObjectName(name)
    lbl.setWordWrap(wrap)
    return lbl


def repolish(widget: QWidget) -> None:
    widget.style().unpolish(widget)
    widget.style().polish(widget)
    widget.update()


class Card(QFrame):
    def __init__(self, parent: QWidget | None = None, padding: int = 20, spacing: int = 12) -> None:
        super().__init__(parent)
        self.setObjectName("Card")
        self.body = QVBoxLayout(self)
        self.body.setContentsMargins(padding, padding, padding, padding)
        self.body.setSpacing(spacing)


class IconLabel(QLabel):
    """A QLabel showing a themed icon that re-tints itself on theme changes."""

    def __init__(self, name: str, size: int = 20, role: str = "muted", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._name, self._size, self._role = name, size, role
        self.setFixedSize(size, size)
        theme.hub.subscribe(self._retint)

    def set_icon(self, name: str, role: str | None = None) -> None:
        self._name = name
        if role:
            self._role = role
        self._retint(theme.current())

    def _retint(self, palette: theme.Palette) -> None:
        self.setPixmap(icons.pixmap(self._name, getattr(palette, self._role), self._size))


def icon_button(text: str, icon_name: str, name: str | None = None, role: str = "text") -> QPushButton:
    btn = QPushButton(text)
    if name:
        btn.setObjectName(name)
    btn.setCursor(Qt.PointingHandCursor)

    def retint(p: theme.Palette) -> None:
        colour = p.accent_text if name == "Primary" else getattr(p, role)
        btn.setIcon(icons.icon(icon_name, colour, 18))

    theme.hub.subscribe(retint)
    btn.setIconSize(QSize(18, 18))
    return btn


# ---------------------------------------------------------------------- toggle
class Toggle(QAbstractButton):
    """An iOS-style switch. Behaves like a checkable button."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setCheckable(True)
        self.setCursor(Qt.PointingHandCursor)
        self.setFixedSize(42, 24)
        self._pos = 0.0
        self._anim = QPropertyAnimation(self, b"knob", self)
        self._anim.setDuration(140)
        self._anim.setEasingCurve(QEasingCurve.OutCubic)
        self.toggled.connect(self._animate)

    def _animate(self, on: bool) -> None:
        self._anim.stop()
        self._anim.setEndValue(1.0 if on else 0.0)
        self._anim.start()

    def setChecked(self, on: bool) -> None:  # noqa: N802 - Qt naming
        super().setChecked(on)
        self._anim.stop()
        self._pos = 1.0 if on else 0.0
        self.update()

    def _get_knob(self) -> float:
        return self._pos

    def _set_knob(self, value: float) -> None:
        self._pos = value
        self.update()

    knob = Property(float, _get_knob, _set_knob)

    def sizeHint(self) -> QSize:  # noqa: N802
        return QSize(42, 24)

    def paintEvent(self, _event) -> None:  # noqa: N802
        p = theme.current()
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        track = QColor(p.accent) if self.isChecked() else QColor(p.border)
        if not self.isEnabled():
            track.setAlpha(110)
        painter.setPen(Qt.NoPen)
        painter.setBrush(track)
        painter.drawRoundedRect(QRectF(0, 0, 42, 24), 12, 12)
        painter.setBrush(QColor("#FFFFFF"))
        x = 3 + self._pos * 18
        painter.drawEllipse(QRectF(x, 3, 18, 18))


class ToggleRow(QWidget):
    """Title + description on the left, a switch on the right."""

    toggled = Signal(bool)

    def __init__(self, title: str, description: str = "", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        row = QHBoxLayout(self)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(12)
        text = QVBoxLayout()
        text.setSpacing(2)
        text.addWidget(label(title))
        if description:
            text.addWidget(label(description, "Small", wrap=True))
        row.addLayout(text, 1)
        self.switch = Toggle()
        self.switch.toggled.connect(self.toggled)
        row.addWidget(self.switch, 0, Qt.AlignVCenter)

    def isChecked(self) -> bool:  # noqa: N802
        return self.switch.isChecked()

    def setChecked(self, on: bool) -> None:  # noqa: N802
        self.switch.setChecked(on)


# ------------------------------------------------------------------- drop zone
class DropZone(QFrame):
    """Big dashed target for drag and drop, with Add buttons."""

    paths_dropped = Signal(list)
    add_files = Signal()
    add_folder = Signal()

    def __init__(self, title: str, subtitle: str, icon_name: str, allow_folders: bool = True) -> None:
        super().__init__()
        self.setObjectName("DropZone")
        self.setAcceptDrops(True)
        self.setProperty("active", False)
        self.setMinimumHeight(150)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(24, 22, 24, 22)
        lay.setSpacing(8)
        lay.addStretch(1)
        self.badge = IconLabel(icon_name, 36, "accent")
        lay.addWidget(self.badge, 0, Qt.AlignHCenter)
        self.title = label(title, "DropTitle")
        self.title.setAlignment(Qt.AlignCenter)
        lay.addWidget(self.title)
        self.subtitle = label(subtitle, "Muted", wrap=True)
        self.subtitle.setAlignment(Qt.AlignCenter)
        lay.addWidget(self.subtitle)
        buttons = QHBoxLayout()
        buttons.setSpacing(8)
        buttons.addStretch(1)
        self.files_btn = icon_button(tr("Add files"), "file")
        self.files_btn.clicked.connect(self.add_files)
        buttons.addWidget(self.files_btn)
        if allow_folders:
            self.folder_btn = icon_button(tr("Add folder"), "folder")
            self.folder_btn.clicked.connect(self.add_folder)
            buttons.addWidget(self.folder_btn)
        buttons.addStretch(1)
        lay.addSpacing(6)
        lay.addLayout(buttons)
        lay.addStretch(1)

    def _set_active(self, active: bool) -> None:
        self.setProperty("active", active)
        repolish(self)

    def dragEnterEvent(self, event) -> None:  # noqa: N802
        if event.mimeData().hasUrls():
            event.acceptProposedAction()
            self._set_active(True)

    def dragLeaveEvent(self, _event) -> None:  # noqa: N802
        self._set_active(False)

    def dropEvent(self, event) -> None:  # noqa: N802
        self._set_active(False)
        paths = [Path(u.toLocalFile()) for u in event.mimeData().urls() if u.isLocalFile()]
        if paths:
            event.acceptProposedAction()
            self.paths_dropped.emit(paths)


# ----------------------------------------------------------------- queue rows
class QueueRow(QFrame):
    remove_requested = Signal(object)

    def __init__(self, path: Path, encrypted: bool) -> None:
        super().__init__()
        self.path = path
        self.setObjectName("QueueItem")
        self.setProperty("state", "pending")
        lay = QHBoxLayout(self)
        lay.setContentsMargins(12, 10, 10, 10)
        lay.setSpacing(12)
        badge = QFrame()
        badge.setObjectName("IconBadge")
        badge.setFixedSize(38, 38)
        bl = QVBoxLayout(badge)
        bl.setContentsMargins(0, 0, 0, 0)
        kind = "folder" if path.is_dir() else ("file-lock" if encrypted else "file")
        bl.addWidget(IconLabel(kind, 20, "accent"), 0, Qt.AlignCenter)
        lay.addWidget(badge)

        text = QVBoxLayout()
        text.setSpacing(2)
        self.name = label(path.name or str(path))
        self.name.setToolTip(str(path))
        self.name.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        text.addWidget(self.name)
        self.detail = label(self._describe(path), "Small")
        self.detail.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        text.addWidget(self.detail)
        lay.addLayout(text, 1)

        self.status = IconLabel("check", 20, "success")
        self.status.hide()
        lay.addWidget(self.status)
        self.remove_btn = QPushButton()
        self.remove_btn.setObjectName("Ghost")
        self.remove_btn.setToolTip(tr("Remove from list"))
        self.remove_btn.setCursor(Qt.PointingHandCursor)
        self.remove_btn.setFixedSize(32, 32)
        theme.hub.subscribe(lambda p: self.remove_btn.setIcon(icons.icon("x", p.muted, 16)))
        self.remove_btn.clicked.connect(lambda: self.remove_requested.emit(self))
        lay.addWidget(self.remove_btn)

    @staticmethod
    def _describe(path: Path) -> str:
        try:
            if path.is_dir():
                count = size = 0
                for p in path.rglob("*"):
                    if p.is_file() and not p.is_symlink():
                        count += 1
                        size += p.stat().st_size
                        if count >= 5000:
                            return tr("Folder · {n}+ files", n=f"{count:,}")
                return trn(
                    "Folder · {n} file · {size}", "Folder · {n} files · {size}", count, size=human_size(size)
                ).replace(str(count), f"{count:,}", 1)
            return f"{human_size(path.stat().st_size)} · {str(path.parent)}"
        except OSError:
            return str(path.parent)

    def set_state(self, state: str, message: str = "") -> None:
        self.setProperty("state", state)
        repolish(self)
        if state == "done":
            self.status.set_icon("check", "success")
            self.status.show()
            self.detail.setText(message or tr("Done"))
            self.detail.setObjectName("Success")
        elif state == "failed":
            self.status.set_icon("alert", "danger")
            self.status.show()
            self.detail.setText(message)
            self.detail.setObjectName("Danger")
        else:
            self.status.hide()
            self.detail.setText(self._describe(self.path))
            self.detail.setObjectName("Small")
        self.detail.setToolTip(message)
        repolish(self.detail)

    def set_busy(self, busy: bool) -> None:
        self.remove_btn.setEnabled(not busy)


# -------------------------------------------------------------- password input
class PasswordField(QLineEdit):
    """Password line edit with a show/hide eye button."""

    def __init__(self, placeholder: str) -> None:
        super().__init__()
        self.setEchoMode(QLineEdit.Password)
        self.setPlaceholderText(placeholder)
        self.setClearButtonEnabled(False)
        self._eye = QAction(self)
        self._eye.setToolTip(tr("Show password"))
        self._eye.triggered.connect(self.toggle_visible)
        self.addAction(self._eye, QLineEdit.TrailingPosition)
        theme.hub.subscribe(self._retint)

    def _retint(self, p: theme.Palette) -> None:
        name = "eye-off" if self.echoMode() == QLineEdit.Normal else "eye"
        self._eye.setIcon(icons.icon(name, p.muted, 18))

    def toggle_visible(self) -> None:
        visible = self.echoMode() == QLineEdit.Password
        self.setEchoMode(QLineEdit.Normal if visible else QLineEdit.Password)
        self._eye.setToolTip(tr("Hide password") if visible else tr("Show password"))
        self._retint(theme.current())

    def set_error(self, error: bool) -> None:
        self.setProperty("error", error)
        repolish(self)


class StrengthMeter(QWidget):
    def __init__(self) -> None:
        super().__init__()
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(6)
        self.bar = QProgressBar()
        self.bar.setObjectName("Meter")
        self.bar.setTextVisible(False)
        self.bar.setRange(0, 100)
        self.bar.setFixedHeight(6)
        lay.addWidget(self.bar)
        row = QHBoxLayout()
        self.level = label("", "Small")
        self.hint = label("", "Small", wrap=True)
        row.addWidget(self.level)
        row.addStretch(1)
        lay.addLayout(row)
        lay.addWidget(self.hint)
        self.update_for("")

    def update_for(self, password: str) -> passwords.StrengthReport:
        report = passwords.estimate(password)
        self.bar.setValue(max(report.score, 4) if password else 0)
        self.bar.setProperty("level", int(report.strength))
        repolish(self.bar)
        self.level.setText(tr("Strength: {level}", level=tr(report.strength.label)) if password else tr("Strength"))
        self.hint.setText(
            i18n.message(report.hint)
            if password
            else tr("Long passphrases of unrelated words are strong and easy to type.")
        )
        return report


# ---------------------------------------------------------------- progress card
class ProgressCard(Card):
    cancel_requested = Signal()

    def __init__(self) -> None:
        super().__init__(padding=18, spacing=10)
        top = QHBoxLayout()
        self.title = label(tr("Working…"))
        self.title.setStyleSheet("font-weight: 700;")
        self.title.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        top.addWidget(self.title, 1)
        self.percent = label("0%", "Muted")
        top.addWidget(self.percent)
        self.body.addLayout(top)
        self.bar = QProgressBar()
        self.bar.setTextVisible(False)
        self.bar.setRange(0, 1000)
        self.bar.setFixedHeight(8)
        self.body.addWidget(self.bar)
        bottom = QHBoxLayout()
        self.detail = label("", "Small")
        bottom.addWidget(self.detail, 1)
        self.cancel = QPushButton(tr("Cancel"))
        self.cancel.setCursor(Qt.PointingHandCursor)
        self.cancel.clicked.connect(self.cancel_requested)
        bottom.addWidget(self.cancel)
        self.body.addLayout(bottom)

    def start(self, title: str, detail: str | None = None) -> None:
        self.title.setText(title)
        detail = tr("Deriving key from your password…") if detail is None else detail
        self.bar.setValue(0)
        self.percent.setText("0%")
        self.detail.setText(detail)
        self.cancel.setEnabled(True)
        self.cancel.setText(tr("Cancel"))

    def update_progress(self, p) -> None:
        self.bar.setValue(int(p.overall_fraction * 1000))
        self.percent.setText(f"{int(p.overall_fraction * 100)}%")
        parts = [tr("{index} of {count} · {name}", index=p.item_index, count=p.item_count, name=p.item_name)]
        if p.speed_bps:
            parts.append(f"{human_size(p.speed_bps)}/s")
        if p.eta_seconds is not None and p.eta_seconds >= 1:
            parts.append(tr("about {time} left", time=human_duration(p.eta_seconds)))
        self.detail.setText("  ·  ".join(parts))

    def cancelling(self) -> None:
        self.cancel.setEnabled(False)
        self.cancel.setText(tr("Cancelling…"))


# ---------------------------------------------------------------------- QR code
class QrCode(QWidget):
    """A QR code, always dark on light so phone cameras can read it in either theme."""

    QUIET = 4  # modules of light border the QR standard asks for

    def __init__(self, size: int = 184, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setFixedSize(size, size)
        self._rows: list[list[bool]] = []
        self._text = ""

    def text(self) -> str:
        return self._text

    def set_text(self, text: str) -> None:
        from sfe import qr

        self._text = text
        self._rows = qr.matrix(text) if text else []
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802 - Qt name
        if not self._rows:
            return
        p = QPainter(self)
        p.fillRect(self.rect(), QColor("#ffffff"))
        n = len(self._rows) + 2 * self.QUIET
        cell = self.width() / n
        p.setPen(Qt.NoPen)
        p.setBrush(QColor("#000000"))
        for y, row in enumerate(self._rows):
            for x, dark in enumerate(row):
                if dark:
                    p.drawRect(QRectF((x + self.QUIET) * cell, (y + self.QUIET) * cell, cell + 0.5, cell + 0.5))
        p.end()


# ---------------------------------------------------------------------- banner
class Banner(QFrame):
    """Inline result message with an optional action button."""

    action = Signal()

    def __init__(self) -> None:
        super().__init__()
        self.setObjectName("Banner")
        lay = QHBoxLayout(self)
        lay.setContentsMargins(14, 12, 12, 12)
        lay.setSpacing(12)
        self.icon = IconLabel("check", 22, "success")
        lay.addWidget(self.icon, 0, Qt.AlignTop)
        text = QVBoxLayout()
        text.setSpacing(2)
        self.title = label("")
        self.title.setStyleSheet("font-weight: 700;")
        self.title.setWordWrap(True)
        self.message = label("", "Muted", wrap=True)
        text.addWidget(self.title)
        text.addWidget(self.message)
        lay.addLayout(text, 1)
        self.button = icon_button(tr("Show in folder"), "open")
        self.button.clicked.connect(self.action)
        lay.addWidget(self.button, 0, Qt.AlignVCenter)
        close = QPushButton()
        close.setObjectName("Ghost")
        close.setFixedSize(30, 30)
        close.setCursor(Qt.PointingHandCursor)
        theme.hub.subscribe(lambda p: close.setIcon(icons.icon("x", p.muted, 16)))
        close.clicked.connect(self.hide)
        lay.addWidget(close, 0, Qt.AlignTop)
        self.hide()

    def show_message(self, kind: str, title: str, message: str = "", action_text: str | None = None) -> None:
        self.setProperty("kind", kind)
        repolish(self)
        self.icon.set_icon(
            {"success": "check", "error": "alert", "info": "alert"}[kind],
            {"success": "success", "error": "danger", "info": "accent"}[kind],
        )
        self.title.setText(title)
        message = i18n.message(message)
        self.message.setText(message)
        self.message.setVisible(bool(message))
        self.button.setVisible(action_text is not None)
        if action_text:
            self.button.setText(action_text)
        self.show()


def soft_shadow(widget: QWidget) -> None:
    effect = QGraphicsDropShadowEffect(widget)
    effect.setBlurRadius(24)
    effect.setOffset(0, 6)
    effect.setColor(QColor(0, 0, 0, 40))
    widget.setGraphicsEffect(effect)
