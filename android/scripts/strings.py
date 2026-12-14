"""Check the Android app's text.

    python3 android/scripts/strings.py

Fails when:
- values/strings.xml and values-hi/strings.xml don't have the same strings, plurals and
  core_messages, or a translation has different placeholders, or is still English;
- the app's Kotlin code has user-facing text that isn't in strings.xml;
- the core module has a user-facing message that isn't in the core_messages list
  (core runs without Android resources, so its English messages are translated where they
  are shown, by matching them against that list).
"""

from __future__ import annotations

import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ANDROID = Path(__file__).resolve().parent.parent
RES = ANDROID / "app/src/main/res"
APP_CODE = ANDROID / "app/src/main/java"
CORE_CODE = ANDROID / "core/src/main/kotlin"

PLACEHOLDER = re.compile(r"%(\d+)\$([sd])")

# Resource names become Java and Kotlin fields, so these words can't be names.
RESERVED = set(
    "abstract as assert boolean break byte case catch char class const continue default do double else enum"
    " extends false final finally float for fun goto if implements import in instanceof int interface is long"
    " native new null object package private protected public return short static strictfp super switch"
    " synchronized this throw throws transient true try typealias typeof val var void volatile when while".split()
)

# Text that is the same in Hindi on purpose.
SAME_IN_EVERY_LANGUAGE = {
    "Secure File Encryptor",
    "QR",
    "scrypt, N=2^%1$s, r=%2$s, p=%3$s (%4$s MiB)",
}

# Literals in app code that are not shown to people, or are names shown as they are.
APP_ALLOWED = {
    "SFE",
    "DEPRECATION",
    "User-Agent",
    "Accept",
    "SHA-256",
    "AndroidKeyStore",
    "AES/GCM/NoPadding",
    "English",  # each language is named in its own language in Settings
    "हिन्दी",
    "strength colour",  # animation label, never shown
    "L10n is not set up yet",
    "GitHub answered %1$s",  # logged; people see "Couldn't reach GitHub"
    "Password",  # used to swap "password" for "passphrase" in English messages
    "Passphrase",
    "not a key id",  # programming errors
    "sfe-biometric v1 %1$s",  # a label inside the encryption
    "SFE_SELFTEST FAILED: %1$s",  # developer log
    "application/vnd.github+json",
}
# Files that only run as a developer check.
APP_SKIP_FILES = {"SelfTest.kt"}

# Core literals that start like a sentence but are never shown: key-derivation labels,
# key file headers, and the scheme name.
CORE_INTERNAL = re.compile(r"^(SFE|SFEP|ML-KEM|# |PBKDF2-HMAC-SHA256, %,d)")


def unescape(t: str) -> str:
    out, i = [], 0
    while i < len(t):
        c = t[i]
        if c == "\\" and i + 1 < len(t):
            n = t[i + 1]
            out.append({"n": "\n", "t": "\t"}.get(n, n))
            i += 2
            continue
        out.append(c)
        i += 1
    return "".join(out).replace("%%", "%")


def load(path: Path):
    root = ET.parse(path).getroot()
    strings = {e.get("name"): unescape(e.text or "") for e in root.findall("string")}
    plurals = {
        e.get("name"): {i.get("quantity"): unescape(i.text or "") for i in e.findall("item")}
        for e in root.findall("plurals")
    }
    arrays = {e.get("name"): [unescape(i.text or "") for i in e.findall("item")] for e in root.findall("string-array")}
    return strings, plurals, arrays


def holders(t: str):
    return sorted(set(PLACEHOLDER.findall(t)))


# --- Kotlin string literals -------------------------------------------------------------


def kotlin_strings(src: str):
    """Yield (line, parts) for each string literal; parts are ('text', s) or ('expr', code)."""
    i, n = 0, len(src)

    def read(i):
        if src.startswith('"""', i):
            j = src.index('"""', i + 3)
            while src.startswith('"', j + 3):
                j += 1
            return j + 3, [("raw", src[i + 3 : j])]
        i += 1
        parts, buf = [], ""
        while True:
            c = src[i]
            if c == "\\":
                nx = src[i + 1]
                if nx == "u":
                    buf += chr(int(src[i + 2 : i + 6], 16))
                    i += 6
                    continue
                buf += {"n": "\n", "t": "\t", "r": "\r", "b": "\b"}.get(nx, nx)
                i += 2
                continue
            if c == '"':
                if buf:
                    parts.append(("text", buf))
                return i + 1, parts
            if c == "$" and src[i + 1] == "{":
                if buf:
                    parts.append(("text", buf))
                    buf = ""
                j, depth = i + 2, 1
                while depth:
                    ch = src[j]
                    if ch == '"':
                        j, _ = read(j)
                        continue
                    depth += {"{": 1, "}": -1}.get(ch, 0)
                    j += 1
                parts.append(("expr", src[i + 2 : j - 1]))
                i = j
                continue
            if c == "$" and (src[i + 1].isalpha() or src[i + 1] == "_"):
                if buf:
                    parts.append(("text", buf))
                    buf = ""
                m = re.match(r"[A-Za-z_]\w*", src[i + 1 :])
                parts.append(("expr", m.group(0)))
                i += 1 + len(m.group(0))
                continue
            buf += c
            i += 1

    while i < n:
        if src.startswith("//", i):
            j = src.find("\n", i)
            i = n if j < 0 else j
        elif src.startswith("/*", i):
            i = src.index("*/", i) + 2
        elif src[i] == "'":
            j = i + 1
            if src[j] == "\\":
                j += 1
            i = src.index("'", j + 1) + 1
        elif src[i] == '"':
            end, parts = read(i)
            yield src.count("\n", 0, i) + 1, parts
            i = end
        else:
            i += 1


def as_format(parts) -> str | None:
    if any(k == "raw" for k, _ in parts):
        return None
    out, k = "", 0
    for kind, v in parts:
        if kind == "text":
            out += v
        else:
            k += 1
            out += f"%{k}$s"
    return out.strip()


def looks_human(t: str) -> bool:
    words = PLACEHOLDER.sub("", t)
    if not re.search(r"[A-Za-zऀ-ॿ]", words):
        return False
    if re.fullmatch(r"[a-z0-9_.:/#\-\[\]{},]+", words):  # keys, ids, regexes
        return False
    if re.fullmatch(r"[A-Za-z0-9_.\-]+", words) and not words[0].isupper():
        return False
    if "://" in t or t.startswith(("https", "%0")):
        return False
    return True


def shown(path: Path) -> str:
    return str(path.relative_to(ANDROID)) if path.is_relative_to(ANDROID) else path.name


def covered(t: str, messages: list[str]) -> bool:
    return t in messages or any(t in m for m in messages)


# --- checks -----------------------------------------------------------------------------


def check() -> list[str]:
    problems: list[str] = []
    en_s, en_p, en_a = load(RES / "values/strings.xml")
    hi_s, hi_p, hi_a = load(RES / "values-hi/strings.xml")

    for name in sorted((en_s.keys() | en_p.keys() | en_a.keys()) & RESERVED):
        problems.append(f"{name} can't be a resource name: it is a reserved word in Java or Kotlin")
    for name in sorted(en_s.keys() ^ hi_s.keys()):
        problems.append(f"string {name} is in only one of values and values-hi")
    for name in sorted(en_s.keys() & hi_s.keys()):
        e, h = en_s[name], hi_s[name]
        if holders(e) != holders(h):
            problems.append(f"string {name}: placeholders differ in Hindi")
        if e == h and e not in SAME_IN_EVERY_LANGUAGE:
            problems.append(f"string {name} is not translated")

    for name in sorted(en_p.keys() ^ hi_p.keys()):
        problems.append(f"plurals {name} is in only one of values and values-hi")
    for name in sorted(en_p.keys() & hi_p.keys()):
        want = holders(en_p[name]["other"])
        for q, t in list(en_p[name].items()) + list(hi_p[name].items()):
            if holders(t) != want:
                problems.append(f"plurals {name} ({q}): placeholders differ")
        if "other" not in hi_p[name]:
            problems.append(f"plurals {name} has no Hindi 'other'")

    messages = en_a.get("core_messages", [])
    hi_messages = hi_a.get("core_messages", [])
    if not messages:
        problems.append("values/strings.xml has no core_messages")
    if len(messages) != len(hi_messages):
        problems.append("core_messages has a different length in values-hi")
    for i, (e, h) in enumerate(zip(messages, hi_messages, strict=False)):
        if holders(e) != holders(h):
            problems.append(f"core_messages item {i}: placeholders differ in Hindi")
        if e == h and e not in SAME_IN_EVERY_LANGUAGE:
            problems.append(f"core_messages item {i} is not translated: {e}")

    for path in sorted(APP_CODE.rglob("*.kt")):
        if path.name in APP_SKIP_FILES:
            continue
        for line, parts in kotlin_strings(path.read_text(encoding="utf-8")):
            t = as_format(parts)
            if not t or not looks_human(t) or t in APP_ALLOWED or covered(t, messages):
                continue
            problems.append(f"{shown(path)}:{line}: text not in strings.xml: {t!r}")

    for path in sorted(CORE_CODE.rglob("*.kt")):
        for line, parts in kotlin_strings(path.read_text(encoding="utf-8")):
            t = as_format(parts)
            if not t or not looks_human(t) or " " not in t or not t[0].isupper() or CORE_INTERNAL.match(t):
                continue
            if not covered(t, messages):
                problems.append(f"{shown(path)}:{line}: message not in core_messages: {t!r}")
    return problems


def main() -> int:
    problems = check()
    for p in problems:
        print(p)
    en_s, en_p, en_a = load(RES / "values/strings.xml")
    print(f"{len(en_s)} strings, {len(en_p)} plurals, {len(en_a.get('core_messages', []))} core messages", end="")
    print(f": {len(problems)} problems" if problems else ", no problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
