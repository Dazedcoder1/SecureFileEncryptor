"""Translations: the Hindi catalog is complete, and the app shows it when asked."""

import ast
import importlib.util
from pathlib import Path

import pytest

from sfe import i18n
from sfe.storage.settings import Settings

ROOT = Path(__file__).resolve().parent.parent


def _strings_tool():
    spec = importlib.util.spec_from_file_location("i18n_strings", ROOT / "scripts" / "i18n_strings.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def hindi():
    i18n.set_language("hi")
    yield
    i18n.set_language("en")


def test_english_is_the_default():
    assert Settings().language == "en"
    assert i18n.language() == "en"
    assert i18n.tr("Encrypt") == "Encrypt"
    assert i18n.tr("Received {files}", files="3 files") == "Received 3 files"


def test_unknown_language_setting_falls_back_to_english():
    assert Settings(language="xx").validated().language == "en"
    assert Settings(language="hi").validated().language == "hi"
    assert i18n.resolve("xx") == "en"


def test_system_language(monkeypatch):
    for name in ("LANGUAGE", "LC_ALL", "LC_MESSAGES"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("LANG", "hi_IN.UTF-8")
    assert i18n.resolve("system") == "hi"
    monkeypatch.setenv("LANG", "fr_FR.UTF-8")
    assert i18n.resolve("system") == "en"


def test_every_string_is_translated_into_hindi():
    tool = _strings_tool()
    sources = tool.collect()
    assert len(sources) > 400
    assert tool.problems(sources, ROOT / "src" / "sfe" / "locale" / "sfe_hi.ts") == []


def test_catalog_has_no_strings_that_left_the_code():
    tool = _strings_tool()
    have = tool.read_ts(ROOT / "src" / "sfe" / "locale" / "sfe_hi.ts")
    assert set(have) == set(tool.collect()), "run: python scripts/i18n_strings.py --update"


def test_tr_and_trn_in_hindi(hindi):
    assert i18n.tr("Encrypt") == "एन्क्रिप्ट"
    assert i18n.trn("{n} file", "{n} files", 1) == "1 फ़ाइल"
    assert i18n.trn("{n} file", "{n} files", 4) == "4 फ़ाइलें"
    # Placeholders can move: Hindi puts the total first.
    assert i18n.tr("{done} of {total}", done="1 MB", total="5 MB") == "5 MB में से 1 MB"
    # Text with no translation stays English.
    assert i18n.tr("Not a real string") == "Not a real string"


def test_core_messages_are_translated_with_their_values(hindi):
    from sfe.core import jobs, passwords
    from sfe.core.errors import CryptoError

    assert i18n.message("The password is incorrect for this file.") == "इस फ़ाइल के लिए पासवर्ड गलत है।"
    assert i18n.message("The passphrase for the key “Bob laptop” is incorrect.") == (
        "कुंजी “Bob laptop” का पासफ़्रेज़ गलत है।"
    )
    assert i18n.message(passwords.policy_issues("short")[0]) == (
        f"पासवर्ड में कम से कम {passwords.MIN_LENGTH} अक्षर होने चाहिए।"
    )
    assert i18n.message(jobs.friendly_error(FileNotFoundError())) == "फ़ाइल नहीं मिली। शायद इसे हटाया या मिटाया गया है।"
    assert i18n.message(jobs.friendly_error(CryptoError("The file is incomplete or damaged."))) == (
        "फ़ाइल अधूरी या खराब है।"
    )
    # Two known sentences joined together.
    joined = (
        "The other device left the room. What arrived is kept: send the same files again in a new room to continue."
    )
    assert "दूसरे डिवाइस ने रूम छोड़ दिया।" in i18n.message(joined)
    # Unknown text (an OS error, a file name) is left alone.
    assert i18n.message("Errno 5: I/O error") == "Errno 5: I/O error"


def test_english_messages_pass_through_unchanged():
    assert i18n.message("The password is incorrect for this file.") == "The password is incorrect for this file."


def _gui_files():
    return sorted((ROOT / "src" / "sfe" / "gui").rglob("*.py"))


def test_gui_has_no_untranslated_sentences():
    """Every user-facing sentence in the desktop app goes through tr() (or N_ and tr later)."""
    allowed = {"Secure File", "Encryptor Pro", "  ·  AES-256-GCM", "Segoe UI Variable", "Segoe UI", "SF Pro Text"}
    skip_calls = {
        "tr",
        "trn",
        "N_",
        "setObjectName",
        "setProperty",
        "setStyleSheet",
        "getLogger",
        "debug",
        "info",
        "warning",
        "error",
        "exception",
        "critical",
        "label",
        "QKeySequence",
    }
    found = []
    for path in _gui_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
        docstrings = {
            node.body[0].value
            for node in ast.walk(tree)
            if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef))
            and node.body
            and isinstance(node.body[0], ast.Expr)
            and isinstance(node.body[0].value, ast.Constant)
        }
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Constant) and isinstance(node.value, str)) or node in docstrings:
                continue
            text = node.value
            # A sentence: two or more words of letters, starting with a capital letter.
            if text in allowed or not (text[:1].isupper() and len(text.split()) >= 2 and " " in text.strip()):
                continue
            if text.startswith(("<", "%(")) or "{" in text and "}" in text and "px" in text:
                continue
            parent = parents.get(node)
            if isinstance(parent, ast.JoinedStr):
                parent = parents.get(parent)
            if isinstance(parent, ast.Call):
                func = parent.func
                name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
                if name in skip_calls and name != "label":
                    continue
            found.append(f"{path.relative_to(ROOT)}:{node.lineno}: {text!r}")
    assert found == []


def test_window_in_hindi(qtbot, tmp_path, monkeypatch, fast_params):
    pytest.importorskip("PySide6")
    from sfe.gui.app import build_window
    from sfe.gui.pages import crypto_page
    from sfe.storage.settings import SettingsStore

    monkeypatch.setattr(crypto_page, "default_params", lambda level: fast_params)
    settings = SettingsStore(tmp_path / "cfg")
    i18n.set_language("hi")
    try:
        win = build_window(settings, tmp_path / "cfg")
        qtbot.addWidget(win)
        assert win._nav_buttons[0].text().strip() == "एन्क्रिप्ट"
        assert win.encrypt_page.submit_btn.text() == "एन्क्रिप्ट"
        plain = tmp_path / "a.txt"
        plain.write_text("x")
        win.route_paths([plain])
        assert win.encrypt_page.submit_btn.text() == "1 आइटम एन्क्रिप्ट करें"
    finally:
        i18n.set_language("en")


def test_language_setting_in_settings_page(qtbot, tmp_path):
    pytest.importorskip("PySide6")
    from sfe.gui.pages.settings_page import SettingsPage
    from sfe.storage.settings import SettingsStore

    store = SettingsStore(tmp_path / "cfg")
    page = SettingsPage(store)
    qtbot.addWidget(page)
    codes = [page.language.itemData(i) for i in range(page.language.count())]
    assert codes == ["en", "hi", "system"]
    assert page.language.currentData() == "en"
    page.language.setCurrentIndex(codes.index("hi"))
    assert SettingsStore(tmp_path / "cfg").settings.language == "hi"
    assert not page.language_note.isHidden()
