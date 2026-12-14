"""Collect the desktop app's translatable text and keep the translation files in step.

    python scripts/i18n_strings.py              # list every source string
    python scripts/i18n_strings.py --update     # add new strings to src/sfe/locale/sfe_*.ts
    python scripts/i18n_strings.py --check      # fail if a translation is missing or wrong

Text is found by reading the code, the way Qt's ``lupdate`` does:

* the first argument of ``tr()``, ``N_()`` and both of ``trn()`` anywhere in ``src/sfe``;
* messages of exceptions raised in the core (``raise SomethingError("...")``), because the
  app shows them to people. Their f-string parts become ``{name}`` placeholders, which
  ``sfe.i18n.message`` fills back in;
* Qt's own button texts (``QT_STRINGS``).

The command line stays in English, so ``cli.py`` is skipped. Messages that start with a
small letter are for programmers and are skipped too.

``--update`` keeps every translation already in a ``.ts`` file, adds new strings as
unfinished and marks strings that left the code as vanished, like ``lupdate``. Translate
them with Qt Linguist or any text editor.
"""

from __future__ import annotations

import argparse
import ast
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "sfe"
LOCALE = SRC / "locale"
CONTEXT = "sfe"
SKIP_FILES = {"cli.py", "__main__.py", "i18n.py"}
PLACEHOLDER = re.compile(r"\{(\w+)\}")

# Texts Qt draws itself (standard dialog buttons). Qt asks for them through the translator.
QT_STRINGS = ["&Yes", "&No", "OK", "Cancel", "&OK", "&Cancel", "Close", "Save", "&Save", "Open", "Discard", "Apply"]


def _placeholder_name(node: ast.expr) -> str:
    if isinstance(node, ast.BoolOp):
        node = node.values[0]
    if isinstance(node, ast.Call) and node.args:
        node = node.args[0]
    while isinstance(node, ast.Subscript):
        node = node.value
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    return "value"


def _text(node: ast.expr) -> str | None:
    """The text of a string literal, with f-string parts as ``{name}``."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        parts = []
        for value in node.values:
            if isinstance(value, ast.Constant):
                parts.append(value.value)
            else:
                parts.append("{" + _placeholder_name(value.value) + "}")
        return "".join(parts)
    return None


def _call_name(call: ast.Call) -> str:
    func = call.func
    if isinstance(func, ast.Attribute):
        return func.attr
    if isinstance(func, ast.Name):
        return func.id
    return ""


def collect() -> dict[str, list[str]]:
    """Source string -> where it is used ("path:line"), in the order found."""
    found: dict[str, list[str]] = {}

    def add(text: str | None, where: str) -> None:
        if text and re.search(r"[A-Za-z]", text):
            found.setdefault(text, []).append(where)

    for path in sorted(SRC.rglob("*.py")):
        if path.name in SKIP_FILES:
            continue
        rel = path.relative_to(ROOT).as_posix()
        gui = "gui" in path.relative_to(SRC).parts
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(node, ast.Call) or not node.args:
                continue
            name = _call_name(node)
            where = f"{rel}:{node.lineno}"
            if name in ("tr", "N_") and isinstance(node.args[0], ast.Constant):
                add(_text(node.args[0]), where)
            elif name == "trn" and len(node.args) >= 2:
                add(_text(node.args[0]), where)
                add(_text(node.args[1]), where)
            elif not gui and name.endswith("Error") and isinstance(node.args[0], (ast.Constant, ast.JoinedStr)):
                text = _text(node.args[0])
                if text and not text[0].islower() and " " in text:
                    add(text, where)
    for text in QT_STRINGS:
        add(text, "Qt")
    return found


def read_ts(path: Path) -> dict[str, tuple[str, str | None]]:
    """Source -> (translation, type) from a ``.ts`` file."""
    out: dict[str, tuple[str, str | None]] = {}
    if not path.is_file():
        return out
    for message in ET.parse(path).getroot().iter("message"):
        source = message.findtext("source")
        node = message.find("translation")
        if source is not None and node is not None:
            out[source] = (node.text or "", node.get("type"))
    return out


def write_ts(path: Path, language: str, sources: dict[str, list[str]], old: dict) -> None:
    root = ET.Element("TS", version="2.1", language=language, sourcelanguage="en")
    context = ET.SubElement(root, "context")
    ET.SubElement(context, "name").text = CONTEXT
    for source in list(sources) + [s for s in old if s not in sources]:
        message = ET.SubElement(context, "message")
        for where in sources.get(source, [])[:1]:
            file = where.partition(":")[0]
            if file != "Qt":  # no line numbers, so moving code doesn't change the file
                ET.SubElement(message, "location", filename=Path("..", *Path(file).parts[2:]).as_posix())
        ET.SubElement(message, "source").text = source
        translation, kind = old.get(source, ("", "unfinished"))
        node = ET.SubElement(message, "translation")
        if source not in sources:
            kind = "vanished"
        elif kind == "vanished":
            kind = None if translation else "unfinished"
        if kind:
            node.set("type", kind)
        node.text = translation or None
    ET.indent(root)
    body = ET.tostring(root, encoding="unicode")
    path.write_text('<?xml version="1.0" encoding="utf-8"?>\n<!DOCTYPE TS>\n' + body + "\n", encoding="utf-8")


def problems(sources: dict[str, list[str]], path: Path) -> list[str]:
    """What is missing or wrong in one translation file."""
    have = read_ts(path)
    out = []
    for source in sources:
        translation, kind = have.get(source, ("", "unfinished"))
        if kind in ("unfinished", "vanished") or not translation:
            out.append(f"{path.name}: not translated: {source!r}")
        elif set(PLACEHOLDER.findall(source)) != set(PLACEHOLDER.findall(translation)):
            out.append(f"{path.name}: placeholders differ: {source!r} -> {translation!r}")
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--update", action="store_true", help="add new strings to the .ts files")
    group.add_argument("--check", action="store_true", help="fail if a translation is missing")
    args = parser.parse_args(argv)
    sources = collect()
    files = sorted(LOCALE.glob("sfe_*.ts"))
    if args.update:
        for path in files:
            write_ts(path, path.stem.split("_", 1)[1], sources, read_ts(path))
            print(f"updated {path.relative_to(ROOT)}")
        return 0
    if args.check:
        issues = [issue for path in files for issue in problems(sources, path)]
        print("\n".join(issues) or f"{len(sources)} strings, all translated in {len(files)} file(s)")
        return 1 if issues else 0
    for source, where in sources.items():
        print(f"{where[0]}: {source}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
