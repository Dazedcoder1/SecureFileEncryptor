"""Colours and the application style sheet, for light and dark mode."""

from __future__ import annotations

import tempfile
from dataclasses import dataclass
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QGuiApplication, QPalette
from PySide6.QtWidgets import QApplication


@dataclass(frozen=True)
class Palette:
    name: str
    bg: str
    sidebar: str
    surface: str
    surface2: str
    border: str
    text: str
    muted: str
    accent: str
    accent_hover: str
    accent_text: str
    accent_soft: str
    success: str
    danger: str
    warning: str


DARK = Palette(
    name="dark",
    bg="#0E1016",
    sidebar="#12151D",
    surface="#171B25",
    surface2="#1F2431",
    border="#2A3040",
    text="#E9ECF3",
    muted="#98A1B3",
    accent="#7C8CFF",
    accent_hover="#93A0FF",
    accent_text="#0B0D14",
    accent_soft="#252B47",
    success="#3DD68C",
    danger="#FF6B6B",
    warning="#F5B94A",
)

LIGHT = Palette(
    name="light",
    bg="#F4F5F9",
    sidebar="#ECEEF4",
    surface="#FFFFFF",
    surface2="#F3F4F8",
    border="#DFE2EB",
    text="#151922",
    muted="#5D667A",
    accent="#4B5EE8",
    accent_hover="#3D4FD6",
    accent_text="#FFFFFF",
    accent_soft="#E7EAFD",
    success="#178A55",
    danger="#D3423D",
    warning="#B7791F",
)

STRENGTH_COLOURS = ("danger", "danger", "warning", "success", "success")


def system_prefers_dark() -> bool:
    hints = QGuiApplication.styleHints()
    try:
        return hints.colorScheme() == Qt.ColorScheme.Dark
    except AttributeError:  # Qt < 6.5
        return QGuiApplication.palette().color(QPalette.Window).lightness() < 128


def resolve(theme: str) -> Palette:
    if theme == "dark":
        return DARK
    if theme == "light":
        return LIGHT
    return DARK if system_prefers_dark() else LIGHT


_ASSET_DIR: Path | None = None


def _chevron(colour: str) -> str:
    """Write a small chevron SVG to a temp folder and return its path for QSS."""
    global _ASSET_DIR
    if _ASSET_DIR is None:
        _ASSET_DIR = Path(tempfile.mkdtemp(prefix="sfe-ui-"))
    path = _ASSET_DIR / f"chevron-{colour.lstrip('#')}.svg"
    if not path.exists():
        path.write_text(
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" '
            f'stroke="{colour}" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">'
            '<path d="M6 9l6 6 6-6"/></svg>'
        )
    return path.as_posix()


def stylesheet(p: Palette) -> str:
    return f"""
    * {{ outline: none; }}
    QWidget {{ color: {p.text}; font-size: 14px; }}
    QMainWindow, #Content {{ background: {p.bg}; }}
    QToolTip {{ background: {p.surface2}; color: {p.text}; border: 1px solid {p.border}; padding: 6px 8px; border-radius: 6px; }}

    #Sidebar {{ background: {p.sidebar}; border-right: 1px solid {p.border}; }}
    #Brand {{ font-size: 15px; font-weight: 700; }}
    #BrandSub {{ color: {p.muted}; font-size: 12px; }}
    #NavButton {{
        text-align: left; padding: 10px 14px; border: none; border-radius: 10px;
        background: transparent; color: {p.muted}; font-weight: 600;
    }}
    #NavButton:hover {{ background: {p.surface2}; color: {p.text}; }}
    #NavButton:checked {{ background: {p.accent_soft}; color: {p.accent}; }}
    #SidebarFoot {{ color: {p.muted}; font-size: 12px; }}

    #PageTitle {{ font-size: 26px; font-weight: 700; }}
    #PageSubtitle {{ color: {p.muted}; font-size: 14px; }}
    #SectionTitle {{ font-size: 13px; font-weight: 700; color: {p.muted}; letter-spacing: 0.5px; }}
    #Muted {{ color: {p.muted}; }}
    #Small {{ color: {p.muted}; font-size: 12px; }}
    #Danger {{ color: {p.danger}; }}
    #Success {{ color: {p.success}; }}

    #Card {{ background: {p.surface}; border: 1px solid {p.border}; border-radius: 14px; }}

    #DropZone {{
        background: {p.surface}; border: 2px dashed {p.border}; border-radius: 16px;
    }}
    #DropZone[active="true"] {{ border-color: {p.accent}; background: {p.accent_soft}; }}
    #DropTitle {{ font-size: 17px; font-weight: 700; }}

    QPushButton {{
        background: {p.surface2}; border: 1px solid {p.border}; border-radius: 10px;
        padding: 9px 16px; font-weight: 600; color: {p.text};
    }}
    QPushButton:hover {{ border-color: {p.accent}; }}
    QPushButton:disabled {{ color: {p.muted}; border-color: {p.border}; }}
    QPushButton#Primary {{
        background: {p.accent}; color: {p.accent_text}; border: none; padding: 12px 18px; font-size: 15px;
    }}
    QPushButton#Primary:hover {{ background: {p.accent_hover}; }}
    QPushButton#Primary:disabled {{ background: {p.border}; color: {p.muted}; }}
    QPushButton#Ghost {{ background: transparent; border: none; color: {p.muted}; padding: 6px 8px; }}
    QPushButton#Ghost:hover {{ color: {p.text}; background: {p.surface2}; }}
    QPushButton#DangerButton {{ color: {p.danger}; }}
    QPushButton#DangerButton:hover {{ border-color: {p.danger}; }}
    QPushButton#Segment {{ border-radius: 8px; padding: 8px 14px; }}
    QPushButton#Segment:checked {{ background: {p.accent_soft}; color: {p.accent}; border-color: {p.accent}; }}

    QDialog {{ background: {p.bg}; }}
    QPlainTextEdit {{
        background: {p.surface2}; border: 1px solid {p.border}; border-radius: 10px; padding: 6px 8px;
        font-family: monospace; font-size: 12px;
    }}
    QPlainTextEdit:focus {{ border-color: {p.accent}; }}
    #KeyRow {{ background: {p.surface2}; border: 1px solid {p.border}; border-radius: 12px; }}
    #Fingerprint {{ color: {p.muted}; font-family: monospace; font-size: 12px; }}
    QCheckBox {{ spacing: 10px; }}
    QLineEdit, QComboBox {{
        background: {p.surface2}; border: 1px solid {p.border}; border-radius: 10px;
        padding: 9px 12px; selection-background-color: {p.accent}; selection-color: {p.accent_text};
    }}
    QLineEdit:focus, QComboBox:focus {{ border-color: {p.accent}; }}
    QLineEdit[error="true"] {{ border-color: {p.danger}; }}
    QComboBox::drop-down {{ border: none; width: 30px; }}
    QComboBox::down-arrow {{ image: url("{_chevron(p.muted)}"); width: 14px; height: 14px; }}
    QComboBox QAbstractItemView {{
        background: {p.surface}; border: 1px solid {p.border}; selection-background-color: {p.accent_soft};
        selection-color: {p.text}; padding: 4px;
    }}

    QProgressBar {{ background: {p.surface2}; border: none; border-radius: 4px; height: 8px; }}
    QProgressBar::chunk {{ background: {p.accent}; border-radius: 4px; }}
    QProgressBar#Meter {{ height: 6px; border-radius: 3px; }}
    QProgressBar#Meter[level="0"]::chunk, QProgressBar#Meter[level="1"]::chunk {{ background: {p.danger}; border-radius: 3px; }}
    QProgressBar#Meter[level="2"]::chunk {{ background: {p.warning}; border-radius: 3px; }}
    QProgressBar#Meter[level="3"]::chunk, QProgressBar#Meter[level="4"]::chunk {{ background: {p.success}; border-radius: 3px; }}

    QListWidget {{ background: transparent; border: none; }}
    QListWidget::item {{ border: none; padding: 0; margin: 0 0 6px 0; }}
    QListWidget::item:selected, QListWidget::item:hover {{ background: transparent; }}
    #QueueItem {{ background: {p.surface}; border: 1px solid {p.border}; border-radius: 12px; }}
    #QueueItem[state="done"] {{ border-color: {p.success}; }}
    #QueueItem[state="failed"] {{ border-color: {p.danger}; }}
    #IconBadge {{ background: {p.accent_soft}; border-radius: 10px; }}

    #Banner {{ border-radius: 12px; border: 1px solid {p.border}; background: {p.surface}; }}
    #Banner[kind="success"] {{ border-color: {p.success}; }}
    #Banner[kind="error"] {{ border-color: {p.danger}; }}

    QTableWidget {{
        background: {p.surface}; border: 1px solid {p.border}; border-radius: 12px;
        gridline-color: transparent; selection-background-color: {p.accent_soft}; selection-color: {p.text};
    }}
    QTableWidget::item {{ padding: 8px; border-bottom: 1px solid {p.border}; }}
    QHeaderView::section {{
        background: {p.surface}; color: {p.muted}; border: none; border-bottom: 1px solid {p.border};
        padding: 10px 8px; font-weight: 700; font-size: 12px;
    }}
    QScrollBar:vertical {{ background: transparent; width: 10px; margin: 2px; }}
    QScrollBar::handle:vertical {{ background: {p.border}; border-radius: 4px; min-height: 30px; }}
    QScrollBar::add-line, QScrollBar::sub-line {{ height: 0; }}
    QScrollArea {{ background: transparent; border: none; }}
    QScrollArea > QWidget > QWidget {{ background: transparent; }}
    QMessageBox {{ background: {p.surface}; }}
    """


def apply(app: QApplication, palette: Palette) -> None:
    app.setStyle("Fusion")
    qp = QPalette()
    for role, colour in (
        (QPalette.Window, palette.bg),
        (QPalette.Base, palette.surface2),
        (QPalette.AlternateBase, palette.surface),
        (QPalette.Text, palette.text),
        (QPalette.WindowText, palette.text),
        (QPalette.ButtonText, palette.text),
        (QPalette.Button, palette.surface2),
        (QPalette.Highlight, palette.accent),
        (QPalette.HighlightedText, palette.accent_text),
        (QPalette.PlaceholderText, palette.muted),
        (QPalette.ToolTipBase, palette.surface2),
        (QPalette.ToolTipText, palette.text),
    ):
        qp.setColor(role, QColor(colour))
    app.setPalette(qp)
    app.setStyleSheet(stylesheet(palette))


class _Hub:
    """Holds the active palette and lets widgets re-tint icons on change."""

    def __init__(self) -> None:
        self.palette: Palette = DARK
        self._listeners: list = []

    def subscribe(self, fn) -> None:
        self._listeners.append(fn)
        fn(self.palette)

    def set(self, app: QApplication, palette: Palette) -> None:
        self.palette = palette
        apply(app, palette)
        for fn in list(self._listeners):
            try:
                fn(palette)
            except RuntimeError:  # widget already deleted
                self._listeners.remove(fn)


hub = _Hub()


def current() -> Palette:
    return hub.palette
