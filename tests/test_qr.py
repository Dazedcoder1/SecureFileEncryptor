"""QR codes for room codes and fingerprints: the text is the same on every platform."""

import json
from pathlib import Path

import pytest

from sfe import qr

DATA = json.loads((Path(__file__).parent / "data" / "qr.json").read_text())


def test_website_matches_the_shared_data():
    assert DATA["website"] == qr.WEBSITE


@pytest.mark.parametrize("case", DATA["rooms"], ids=lambda c: c["code"])
def test_room_link(case):
    assert qr.room_link(case["code"]) == case["text"]


@pytest.mark.parametrize("case", DATA["fingerprints"], ids=lambda c: c["fingerprint"])
def test_fingerprint_text(case):
    assert qr.fingerprint_text(case["fingerprint"]) == case["text"]


@pytest.mark.parametrize("case", DATA["scans"], ids=lambda c: c["text"] or "empty")
def test_reading_a_scan(case):
    assert qr.read(case["text"]) == qr.Scan(case["kind"], case["value"])


@pytest.mark.parametrize("case", DATA["desktop_codes"], ids=lambda c: c["text"])
def test_desktop_codes_are_the_ones_the_other_apps_read(case):
    # Android and the website decode these rows in their tests, so the desktop's codes are known to scan.
    rows = ["".join("1" if c else "0" for c in row) for row in qr.matrix(case["text"])]
    assert rows == case["rows"]


def test_matrix_is_a_qr_code():
    rows = qr.matrix(qr.room_link("7-guitar-orbit"))
    n = len(rows)
    assert all(len(r) == n for r in rows) and (n - 17) % 4 == 0
    finder = [[True] * 7, [True, False, False, False, False, False, True]]
    for top, left in ((0, 0), (0, n - 7), (n - 7, 0)):
        assert rows[top][left : left + 7] == finder[0]
        assert rows[top + 1][left : left + 7] == finder[1]


def test_qr_widget_draws(qtbot):
    pytest.importorskip("PySide6")
    from sfe.gui.widgets import QrCode

    widget = QrCode(120)
    qtbot.addWidget(widget)
    widget.set_text(qr.fingerprint_text("3F1C 98A0 B2D4 0E7A 51C9"))
    image = widget.grab().toImage()
    assert image.pixelColor(2, 2).lightness() > 200  # the light border
    assert image.pixelColor(int(120 * 5 / (len(qr.matrix(widget.text())) + 8)), int(120 * 5 / 33)).lightness() < 60


def test_fingerprint_dialog(qtbot):
    pytest.importorskip("PySide6")
    from sfe.gui.pages.keys_page import FingerprintQrDialog

    dialog = FingerprintQrDialog("Work", "3F1C 98A0 B2D4 0E7A 51C9")
    qtbot.addWidget(dialog)
    assert dialog.qr.text() == "SFE-FINGERPRINT:3F1C98A0B2D40E7A51C9"
