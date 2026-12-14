"""Translations for the desktop app.

User-facing text in the desktop app goes through :func:`tr` (or :func:`trn` when
it depends on a count). The English text in the code is the key, as with Qt's own
``tr()``; ``{name}`` placeholders are filled in after translating, so a
translation can put them in a different order.

Translations are Qt Linguist ``.ts`` files in ``sfe/locale/`` (``sfe_hi.ts`` for
Hindi), edited with Qt Linguist or any text editor. The app reads them directly,
so there is no build step. :func:`install` puts the chosen language into Qt's
``QCoreApplication.translate``; messages from the core (errors, mostly) are
translated with :func:`message`, which also understands their placeholders.

English is the default. Missing translations fall back to English.
"""

from __future__ import annotations

import locale
import os
import re
import xml.etree.ElementTree as ET
from functools import cache
from pathlib import Path

CONTEXT = "sfe"
LOCALE_DIR = Path(__file__).with_name("locale")
# Language code -> its own name, as shown in Settings.
LANGUAGES = {"en": "English", "hi": "हिन्दी"}
SYSTEM = "system"

_catalog: dict[str, str] = {}
_patterns: list[tuple[re.Pattern[str], str]] = []
_language = "en"
_PLACEHOLDER = re.compile(r"\{(\w+)\}")


def load_ts(path: Path) -> dict[str, str]:
    """English source -> translation, from a Qt Linguist ``.ts`` file (unfinished entries are skipped)."""
    out: dict[str, str] = {}
    root = ET.parse(path).getroot()
    for context in root.iter("context"):
        for message in context.iter("message"):
            source = message.findtext("source")
            node = message.find("translation")
            if source is None or node is None or node.get("type") in ("unfinished", "obsolete", "vanished"):
                continue
            if node.text:
                out[source] = node.text
    return out


@cache
def catalog(language: str) -> dict[str, str]:
    path = LOCALE_DIR / f"sfe_{language}.ts"
    return load_ts(path) if language != "en" and path.is_file() else {}


def system_language() -> str:
    """The system's language when we have it, else English."""
    for name in ("LANGUAGE", "LC_ALL", "LC_MESSAGES", "LANG"):
        value = os.environ.get(name, "")
        if value:
            code = value.split(":")[0].split("_")[0].split(".")[0].lower()
            return code if code in LANGUAGES else "en"
    try:
        from PySide6.QtCore import QLocale

        code = QLocale.system().name().split("_")[0].lower()
    except Exception:  # noqa: BLE001 - no Qt (CLI): ask Python
        code = (locale.getlocale()[0] or "en").split("_")[0].lower()
    return code if code in LANGUAGES else "en"


def resolve(setting: str) -> str:
    """The language to use for a Settings value ("en", "hi" or "system")."""
    if setting == SYSTEM:
        return system_language()
    return setting if setting in LANGUAGES else "en"


def _pattern(source: str) -> re.Pattern[str] | None:
    if not _PLACEHOLDER.search(source):
        return None
    parts, last, names = [], 0, set()
    for m in _PLACEHOLDER.finditer(source):
        parts.append(re.escape(source[last : m.start()]))
        name = m.group(1)
        parts.append(f"(?P={name})" if name in names else f"(?P<{name}>.+?)")
        names.add(name)
        last = m.end()
    parts.append(re.escape(source[last:]))
    return re.compile("".join(parts) + r"\Z", re.S)


def set_language(language: str) -> None:
    """Use ``language`` for :func:`tr` and :func:`message` (does not touch Qt; see :func:`install`)."""
    global _language, _catalog, _patterns
    _language = language if language in LANGUAGES else "en"
    _catalog = catalog(_language)
    _patterns = [(p, text) for source, text in _catalog.items() if (p := _pattern(source)) is not None]
    # Longer sources first, so a specific message wins over a general one.
    _patterns.sort(key=lambda item: -len(item[0].pattern))


def language() -> str:
    return _language


def _fill(text: str, values: dict) -> str:
    if not values:
        return text
    return _PLACEHOLDER.sub(lambda m: str(values[m.group(1)]) if m.group(1) in values else m.group(0), text)


def fill(text: str, /, **values) -> str:
    """Fill in ``{name}`` placeholders of text that is already translated."""
    return _fill(text, values)


def tr(source: str, /, **values) -> str:
    """Translate ``source`` and fill in its ``{name}`` placeholders."""
    return _fill(_catalog.get(source, source), values)


def N_(source: str) -> str:  # noqa: N802 - the usual gettext name
    """Mark ``source`` for translation without translating it yet (translate it later with :func:`tr`)."""
    return source


def trn(one: str, many: str, n: int, /, **values) -> str:
    """Like :func:`tr`, picking the English form by ``n`` (``{n}`` is filled in too)."""
    return tr(one if n == 1 else many, n=n, **values)


def message(text: str) -> str:
    """Translate a finished message from the core, such as an error, placeholders and all."""
    if not _catalog or not text:
        return text
    if text in _catalog:
        return _catalog[text]
    for pattern, translated in _patterns:
        m = pattern.match(text)
        if m:
            return _fill(translated, m.groupdict())
    # A message made of known sentences (for example two joined errors).
    pieces = re.split(r"(?<=[.!?])\s+", text)
    if len(pieces) > 1:
        done = [message(p) for p in pieces]
        if done != pieces:
            return " ".join(done)
    return text


def install(app, setting: str) -> str:
    """Pick the language for ``setting`` and route Qt's ``translate()`` through it. Returns the language used."""
    from PySide6.QtCore import QTranslator

    set_language(resolve(setting))

    class _Translator(QTranslator):
        def translate(self, context, source, disambiguation=None, n=-1):  # noqa: ARG002
            return _catalog.get(source)

        def isEmpty(self) -> bool:  # noqa: N802
            return not _catalog

    translator = _Translator(app)
    app.installTranslator(translator)
    app._sfe_translator = translator  # keep it alive
    return _language
