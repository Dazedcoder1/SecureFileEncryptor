import pytest

pytest.importorskip("PySide6")

from sfe.core import engine, jobs  # noqa: E402
from sfe.gui import theme  # noqa: E402
from sfe.gui.app import build_window  # noqa: E402
from sfe.gui.main_window import PAGE_ACTIVITY, PAGE_DECRYPT, PAGE_ENCRYPT  # noqa: E402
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
    assert window.stack.count() == 6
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
    window.go(PAGE_ACTIVITY)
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


# ----------------------------------------------------------- public-key sharing
KEY_PHRASE = "Orchard-lantern-quiet-77"


@pytest.fixture
def keys_window(window, monkeypatch, fast_params):
    from sfe.core import pq
    from sfe.gui.pages import keys_page

    if not pq.available():
        pytest.skip("ML-KEM needs cryptography >= 48")
    monkeypatch.setattr(keys_page, "default_params", lambda level: fast_params)
    return window


def _accept(dialog_cls, **fields):
    from PySide6.QtWidgets import QDialog

    class Accepting(dialog_cls):
        def exec(self):
            for name, value in fields.items():
                getattr(self, name).setText(value) if name != "text" else self.text.setPlainText(value)
            return QDialog.Accepted if (not hasattr(self, "create_btn") or self.create_btn.isEnabled()) else 0

    return Accepting


def test_create_key_and_add_contact_dialogs(keys_window, monkeypatch):
    from sfe.core import keys
    from sfe.gui.pages import keys_page

    page = keys_window.keys_page
    # The create button stays off until the passphrase is strong and repeated.
    dialog = keys_page.CreateKeyDialog(page)
    dialog.name.setText("Laptop")
    dialog.passphrase.setText("password1")
    dialog.confirm.setText("password1")
    assert not dialog.create_btn.isEnabled()
    dialog.passphrase.setText(KEY_PHRASE)
    dialog.confirm.setText(KEY_PHRASE)
    assert dialog.create_btn.isEnabled()

    monkeypatch.setattr(
        keys_page,
        "CreateKeyDialog",
        _accept(keys_page.CreateKeyDialog, name="Laptop", passphrase=KEY_PHRASE, confirm=KEY_PHRASE),
    )
    page._create()
    assert [k.name for k in keys_window.keyring.my_keys()] == ["Laptop"]
    assert "Laptop" in page.banner.title.text()

    friend = keys.PrivateKey.generate("Sam").public
    dialog = keys_page.AddContactDialog(page, "garbage")
    assert dialog.public is None and not dialog.add_btn.isEnabled()
    dialog = keys_page.AddContactDialog(page, friend.to_text())
    assert dialog.public is not None and dialog.add_btn.isEnabled()
    assert dialog.name.text() == "Sam"
    monkeypatch.setattr(keys_page, "AddContactDialog", _accept(keys_page.AddContactDialog, text=friend.to_text()))
    page._add_contact()
    assert [c.name for c in keys_window.keyring.contacts()] == ["Sam"]

    # Both pages picked up the change.
    names = [box.text() for box, _ in keys_window.encrypt_page._recipient_boxes]
    assert names == ["Laptop  (you)", "Sam"]
    assert keys_window.decrypt_page.key_combo.count() == 1


def test_encrypt_for_key_then_decrypt_through_ui(keys_window, qtbot, tmp_path, fast_params):
    from sfe.core import engine
    from sfe.storage.settings import LOCK_PUBLIC_KEY

    ring = keys_window.keyring
    me = ring.create("Me", KEY_PHRASE.encode(), fast_params)
    keys_window.keys_page._changed()

    f = tmp_path / "letter.txt"
    f.write_text("for my key only")
    page = keys_window.encrypt_page
    page.add_paths([f])
    page._set_lock(LOCK_PUBLIC_KEY, save=True)
    assert page.lock_mode() == LOCK_PUBLIC_KEY
    assert not page.pw_card.isVisible() and page.key_card.isVisible()
    assert [k.id for k in page.selected_recipients()] == [me.id]  # your only key is ticked for you
    assert page.submit_btn.isEnabled()  # no password needed
    page._recipient_boxes[0][0].setChecked(False)
    assert not page.submit_btn.isEnabled()  # nobody to encrypt for
    page._recipient_boxes[0][0].setChecked(True)
    with qtbot.waitSignal(page.batch_finished, timeout=20000) as blocker:
        page.submit_btn.click()
    assert len(blocker.args[1].succeeded) == 1
    enc = tmp_path / "letter.txt.sfep"
    assert engine.file_mode(enc) == engine.MODE_PUBLIC_KEY
    assert keys_window.settings.settings.lock_with == LOCK_PUBLIC_KEY

    f.unlink()
    keys_window.route_paths([enc])
    dpage = keys_window.decrypt_page
    assert dpage.key_card.isVisible() and not dpage.pw_card.isVisible()
    dpage.key_passphrase.setText("not the passphrase")
    with qtbot.waitSignal(dpage.batch_finished, timeout=20000) as blocker:
        dpage.submit_btn.click()
    assert len(blocker.args[1].failed) == 1
    assert "passphrase" in dpage.banner.message.text()
    dpage.key_passphrase.setText(KEY_PHRASE)
    with qtbot.waitSignal(dpage.batch_finished, timeout=20000):
        dpage.submit_btn.click()
    assert f.read_text() == "for my key only"
    assert dpage.key_passphrase.text() == ""


def test_open_for_menu_items(window, tmp_path, password, fast_params):
    plain = tmp_path / "plain.txt"
    plain.write_text("x")
    enc = tmp_path / "x.sfep"
    engine.encrypt_file(plain, enc, password, params=fast_params)
    window.open_for("encrypt", [enc])  # "Encrypt with SFE" on an encrypted file encrypts it again
    assert window.stack.currentIndex() == PAGE_ENCRYPT
    assert len(window.encrypt_page._rows) == 1
    window.open_for("decrypt", [plain, enc, tmp_path / "gone.sfep"])
    assert window.stack.currentIndex() == PAGE_DECRYPT
    assert len(window.decrypt_page._rows) == 1
    assert window.decrypt_page.banner.title.text() == "1 item was not added"
    window.open_for(None, [plain])
    assert window.stack.currentIndex() == PAGE_ENCRYPT
    assert len(window.encrypt_page._rows) == 2


def test_settings_menu_card(window, tmp_path, monkeypatch):
    from sfe import menus

    monkeypatch.setattr(menus.Path, "home", lambda: tmp_path)
    monkeypatch.setattr(menus.sys, "platform", "linux")
    page = window.settings_page
    page._show_menu_state()
    assert page.menu_button.text() == "Add to menu"
    page.menu_button.click()
    assert page.menu_button.text() == "Remove"
    assert (tmp_path / ".local/share/nemo/actions/sfe-encrypt.nemo_action").exists()
    page.menu_button.click()
    assert page.menu_button.text() == "Add to menu"
    assert page.menu_status.text() == "Removed."
    assert not (tmp_path / ".local/share/nemo/actions/sfe-encrypt.nemo_action").exists()


def test_sign_as_and_signed_by_through_ui(keys_window, qtbot, tmp_path, fast_params, monkeypatch):
    from sfe.core import engine, keys
    from sfe.storage.settings import LOCK_PUBLIC_KEY

    ring = keys_window.keyring
    me = ring.create("Me", KEY_PHRASE.encode(), fast_params)
    stranger = keys.PrivateKey.generate("Stranger")
    keys_window.keys_page._changed()
    page = keys_window.encrypt_page
    assert page.sign_card.isVisibleTo(page) and page.sign_combo.currentData() == ""  # off by default
    assert not page.sign_passphrase.isVisibleTo(page)

    f = tmp_path / "note.txt"
    f.write_text("signed by me")
    page.add_paths([f])
    page._set_lock(LOCK_PUBLIC_KEY, save=True)
    page.sign_combo.setCurrentIndex(page.sign_combo.findData(me.id))
    page._sign_chosen()
    assert keys_window.settings.settings.sign_with == me.id  # remembered
    assert page.sign_passphrase.isVisibleTo(page) and not page.submit_btn.isEnabled()
    page.sign_passphrase.setText(KEY_PHRASE)
    assert page.submit_btn.isEnabled()
    with qtbot.waitSignal(page.batch_finished, timeout=20000) as blocker:
        page.submit_btn.click()
    assert len(blocker.args[1].succeeded) == 1
    enc = tmp_path / "note.txt.sfep"
    assert engine.inspect(enc).signed

    # A file from someone not saved yet: the banner offers to save their key.
    other = tmp_path / "other.txt"
    other.write_text("from a stranger")
    engine.encrypt_file(other, tmp_path / "other.sfep", recipients=[me.public], signer=stranger)
    other.unlink()
    f.unlink()
    keys_window.route_paths([enc, tmp_path / "other.sfep"])
    dpage = keys_window.decrypt_page
    dpage.key_passphrase.setText(KEY_PHRASE)
    with qtbot.waitSignal(dpage.batch_finished, timeout=20000):
        dpage.submit_btn.click()
    notes = [row.detail.text() for row in dpage._rows.values()]
    assert any("Signed by Me" in n for n in notes)
    assert any("Signed by a key you haven't saved" in n for n in notes)
    shown = []
    monkeypatch.setattr(keys_window.keys_page, "add_contact_from", shown.append)
    assert dpage.banner.button.text() == "Save signer's key…"
    dpage.banner.button.click()
    assert keys.PublicKey.from_text(shown[0]).same_signer(stranger.public)


def test_security_key_unlock_through_ui(keys_window, qtbot, tmp_path, fast_params, monkeypatch):
    from sfe import security_key
    from sfe.gui import security_key_ui
    from sfe.gui.pages import keys_page
    from sfe.storage.settings import LOCK_PUBLIC_KEY
    from test_security_key import FakeClient

    if not security_key.available():
        pytest.skip("fido2 not installed")
    ring = keys_window.keyring
    me = ring.create("Me", KEY_PHRASE.encode(), fast_params)
    page = keys_window.keys_page
    page._changed()

    client = FakeClient()
    pins = []

    def open_client(ask_pin=lambda: None, on_touch=lambda: None):
        pins.append(ask_pin())  # asked on the worker thread, shown on the GUI thread
        return client

    monkeypatch.setattr(security_key, "open_client", open_client)
    assert security_key_ui.QInputDialog is keys_page.QInputDialog

    def get_text(parent, title, prompt, *args, **kwargs):
        return ("1234" if prompt.startswith("Enter your security key's PIN") else KEY_PHRASE), True

    monkeypatch.setattr(keys_page.QInputDialog, "getText", staticmethod(get_text))

    page._security_key_on(ring.find_mine(me.id))
    qtbot.waitUntil(lambda: "security key" in page.banner.title.text() and page.banner.property("kind") == "success")
    assert ring.unlock_copy(me) is not None and pins == ["1234"]

    f = tmp_path / "note.txt"
    f.write_text("touch to open")
    epage = keys_window.encrypt_page
    epage.add_paths([f])
    epage._set_lock(LOCK_PUBLIC_KEY, save=True)
    with qtbot.waitSignal(epage.batch_finished, timeout=20000):
        epage.submit_btn.click()
    f.unlink()

    keys_window.route_paths([tmp_path / "note.txt.sfep"])
    dpage = keys_window.decrypt_page
    assert dpage.use_security_key.isVisible() and dpage.key_passphrase.isVisible()
    dpage.use_security_key.setChecked(True)
    assert not dpage.key_passphrase.isVisible() and dpage.submit_btn.isEnabled()
    with qtbot.waitSignal(dpage.batch_finished, timeout=20000) as blocker:
        dpage.submit_btn.click()
    assert len(blocker.args[1].succeeded) == 1
    assert f.read_text() == "touch to open" and pins == ["1234", "1234"]

    monkeypatch.setattr(page, "_confirm", lambda title, text: True)
    page._security_key_off(ring.find_mine(me.id))
    assert ring.unlock_copy(me) is None
    dpage.clear()
    keys_window.route_paths([tmp_path / "note.txt.sfep"])
    assert not dpage.use_security_key.isVisible() and dpage.key_passphrase.isVisible()


def test_security_key_wrong_passphrase_through_ui(keys_window, qtbot, fast_params, monkeypatch):
    from sfe import security_key
    from sfe.gui import security_key_ui
    from sfe.gui.pages import keys_page

    if not security_key.available():
        pytest.skip("fido2 not installed")
    ring = keys_window.keyring
    me = ring.create("Me", KEY_PHRASE.encode(), fast_params)
    page = keys_window.keys_page
    page._changed()
    monkeypatch.setattr(security_key, "open_client", lambda **kw: object())
    monkeypatch.setattr(keys_page.QInputDialog, "getText", staticmethod(lambda *a, **k: ("wrong one", True)))
    assert security_key_ui  # the runner shows nothing when the passphrase is wrong
    page._security_key_on(ring.find_mine(me.id))
    qtbot.waitUntil(lambda: page.banner.property("kind") == "error")
    assert "not set up" in page.banner.title.text() and ring.unlock_copy(me) is None
