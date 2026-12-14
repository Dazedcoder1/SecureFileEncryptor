"""QR codes for room codes and key fingerprints (docs/ROOMS.md, docs/FORMAT.md).

What goes in the code is plain text, the same on every platform:

- a room: the website's join link, ``…/SecureFileEncryptor/#room=7-guitar-orbit``,
  so a phone's own camera app can open the website and fill the code in;
- a fingerprint: ``SFE-FINGERPRINT:3F1C98A0B2D40E7A51C9``.

Only the code or the fingerprint is ever used from a scan; a link is never opened.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import unquote

from .rooms.code import CodeError, parse_code

WEBSITE = "https://dazedcoder1.github.io/SecureFileEncryptor/"
JOIN = "#room="
FINGERPRINT_PREFIX = "SFE-FINGERPRINT:"

_FINGERPRINT = re.compile(r"[0-9A-F]{20}")


def room_link(code: str) -> str:
    """The text in a room's QR code."""
    return WEBSITE + JOIN + code


def fingerprint_text(fingerprint: str) -> str:
    """The text in a key fingerprint's QR code ("3F1C 98A0 …" in, no spaces out)."""
    return FINGERPRINT_PREFIX + fingerprint.replace(" ", "").upper()


@dataclass(frozen=True)
class Scan:
    """What a scanned code holds: kind is "room", "fingerprint" or "unknown"."""

    kind: str
    value: str = ""


def read(text: str) -> Scan:
    """Make sense of scanned text. Anything that isn't ours is "unknown"."""
    text = text.strip()
    if text[: len(FINGERPRINT_PREFIX)].upper() == FINGERPRINT_PREFIX:
        hex_ = re.sub(r"\s", "", text[len(FINGERPRINT_PREFIX) :]).upper()
        if _FINGERPRINT.fullmatch(hex_):
            return Scan("fingerprint", " ".join(hex_[i : i + 4] for i in range(0, 20, 4)))
        return Scan("unknown")
    candidate = text
    at = text.find(JOIN)
    if at >= 0:
        candidate = text[at + len(JOIN) :]
    elif "://" in text:
        return Scan("unknown")
    try:
        code, _ = parse_code(unquote(candidate, errors="strict"))
    except (CodeError, UnicodeDecodeError):
        return Scan("unknown")
    return Scan("room", code)


def matrix(text: str) -> list[list[bool]]:
    """The QR code's dark modules, row by row, without the quiet zone."""
    import segno  # only the desktop app draws codes

    qr = segno.make_qr(text, error="m", boost_error=False)
    return [[bool(cell) for cell in row] for row in qr.matrix]
