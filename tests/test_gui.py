import pytest

pytest.importorskip("PySide6")

from sfe.core import engine, jobs  # noqa: E402
from sfe.gui import theme  # noqa: E402
from sfe.gui.app import build_window  # noqa: E402
from sfe.gui.main_window import PAGE_DECRYPT, PAGE_ENCRYPT  # noqa: E402
from sfe.gui.pages import crypto_page  # noqa: E402
from sfe.storage.settings import SettingsStore  # noqa: E402

PW = "Lantern-orbit-velvet-42"


@pytest.fixture
def window(qtbot, tmp_path, monkeypatch, fast_params):
    monkeypatch.setattr(crypto_page, "default_params", lambda level: fast_params)
    from PySide6.QtWidgets import QApplication

    theme.hub.set(QApplication.instance(), theme.DARK)
    settings = SettingsStore(tmp_path / "cfg")
    win = build_window(settings, tmp_path / "cfg")
    qtbot.addWidget(win)
    win.show()
    return win


def test_window_builds(window):
    assert window.stack.count() == 4
    assert window.stack.currentIndex() == PAGE_ENCRYPT


def test_routing(window, tmp_path, password, fast_params):
    plain = tmp_path / "plain.txt"
    plain.write_text("x")
    enc = tmp_path / "x.sfep"
    engine.encrypt_file(plain, enc, password, params=fast_params)
    window.route_paths([enc])
    assert window.stack.currentIndex() == PAGE_DECRYPT
    assert len(window.decrypt_page._rows) == 1
    window.route_paths([plain, enc])
    assert window.stack.currentIndex() == PAGE_ENCRYPT
    assert len(window.encrypt_page._rows) == 1
    assert len(window.decrypt_page._rows) == 1  # not added twice


def test_encrypt_button_needs_matching_strong_password(window, tmp_path):
    f = tmp_path / "a.txt"
    f.write_text("x")
    page = window.encrypt_page
    page.add_paths([f])
    assert not page.submit_btn.isEnabled()
    page.password.setText("password1")
    page.confirm.setText("password1")
    assert not page.submit_btn.isEnabled()  # too common
    page.password.setText(PW)
    page.confirm.setText(PW + "x")
    assert not page.submit_btn.isEnabled()
    page.confirm.setText(PW)
    assert page.submit_btn.isEnabled()


def test_encrypt_then_decrypt_through_ui(window, qtbot, tmp_path):
    f = tmp_path / "report.txt"
    f.write_text("quarterly numbers")
    page = window.encrypt_page
    page.add_paths([f])
    page.password.setText(PW)
    page.confirm.setText(PW)
    with qtbot.waitSignal(page.batch_finished, timeout=20000) as blocker:
        page.submit_btn.click()
    mode, summary = blocker.args
    assert mode == jobs.ENCRYPT and len(summary.succeeded) == 1
    assert page.password.text() == ""  # cleared after success
    assert page.banner.isVisible()
    enc = tmp_path / "report.txt.sfep"
    assert enc.exists()

    f.unlink()
    window.route_paths([enc])
    dpage = window.decrypt_page
    dpage.password.setText("wrong password entirely")
    with qtbot.waitSignal(dpage.batch_finished, timeout=20000) as blocker:
        dpage.submit_btn.click()
    assert len(blocker.args[1].failed) == 1
    assert "incorrect" in dpage.banner.message.text()

    dpage.password.setText(PW)
    with qtbot.waitSignal(dpage.batch_finished, timeout=20000):
        dpage.submit_btn.click()
    assert f.read_text() == "quarterly numbers"


def test_history_opt_in(window, qtbot, tmp_path):
    assert window.history is None
    window.settings_page.keep_history.setChecked(True)
    assert window.history is not None
    f = tmp_path / "h.txt"
    f.write_text("x")
    page = window.encrypt_page
    page.add_paths([f])
    page.password.setText(PW)
    page.confirm.setText(PW)
    with qtbot.waitSignal(page.batch_finished, timeout=20000):
        page.submit_btn.click()
    window.go(2)
    assert window.activity_page.table.rowCount() == 1
    assert window.activity_page.table.item(0, 2).text() == "h.txt"


def test_theme_toggle(window):
    before = theme.current().name
    window._toggle_theme()
    assert theme.current().name != before
    assert window.settings.settings.theme == theme.current().name


def test_remove_and_clear(window, tmp_path):
    files = []
    for i in range(3):
        f = tmp_path / f"{i}.txt"
        f.write_text(str(i))
        files.append(f)
    page = window.encrypt_page
    page.add_paths(files)
    row = next(iter(page._rows.values()))
    row.remove_btn.click()
    assert len(page._rows) == 2
    page.clear()
    assert page._rows == {} and page.queue.count() == 0
