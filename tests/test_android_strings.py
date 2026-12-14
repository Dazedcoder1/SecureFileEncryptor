"""The Android app's text: every string has a Hindi translation and no text is left in code."""

import importlib.util
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("android_strings", ROOT / "android/scripts/strings.py")
strings = importlib.util.module_from_spec(spec)
spec.loader.exec_module(strings)


def test_android_text_is_complete():
    assert strings.check() == []


def test_kotlin_literals_and_templates():
    src = 'val a = "Saved ${n} of $total."  // "comment"\nval b = \'"\'\nText("Hi \\"there\\"")'
    found = [strings.as_format(p) for _, p in strings.kotlin_strings(src)]
    assert found == ["Saved %1$s of %2$s.", 'Hi "there"']


def test_problems_are_found(tmp_path, monkeypatch):
    res = tmp_path / "res"
    shutil.copytree(strings.RES / "values", res / "values")
    shutil.copytree(strings.RES / "values-hi", res / "values-hi")
    hi = res / "values-hi/strings.xml"
    text = hi.read_text(encoding="utf-8")
    text = text.replace('<string name="open_name">%1$s खोलें</string>', '<string name="open_name">खोलें</string>')
    text = text.replace('<string name="settings">सेटिंग्स</string>', '<string name="settings">Settings</string>')
    hi.write_text(text, encoding="utf-8")
    code = tmp_path / "java"
    code.mkdir()
    (code / "Screen.kt").write_text('fun f() { Text("Delete everything now") }\n', encoding="utf-8")
    monkeypatch.setattr(strings, "RES", res)
    monkeypatch.setattr(strings, "APP_CODE", code)
    problems = "\n".join(strings.check())
    assert "open_name: placeholders differ" in problems
    assert "settings is not translated" in problems
    assert "Delete everything now" in problems
