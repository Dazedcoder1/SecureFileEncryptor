"""Password strength estimation, generation and encoding.

The strength estimate is a guess-count model, not a character-class
checklist: "Password1!" ticks every box and is still one of the first
things an attacker tries, while a long lowercase passphrase is strong.
"""

from __future__ import annotations

import enum
import math
import re
import secrets
import string
import unicodedata
from dataclasses import dataclass

from sfe.i18n import N_

MIN_LENGTH = 8

# A short list of the most common passwords and words that appear in them.
# Enough to catch the obvious; the length/entropy model handles the rest.
_COMMON = {
    "password",
    "passw0rd",
    "123456",
    "12345678",
    "123456789",
    "1234567890",
    "qwerty",
    "qwertyuiop",
    "abc123",
    "111111",
    "123123",
    "letmein",
    "welcome",
    "monkey",
    "dragon",
    "football",
    "baseball",
    "iloveyou",
    "admin",
    "login",
    "master",
    "sunshine",
    "princess",
    "shadow",
    "superman",
    "trustno1",
    "starwars",
    "whatever",
    "hello",
    "freedom",
    "secret",
    "computer",
    "michael",
    "jordan",
    "hunter",
    "charlie",
    "ashley",
    "batman",
    "access",
    "mustang",
    "flower",
    "summer",
    "winter",
    "india",
    "cricket",
    "asdfgh",
    "zxcvbn",
    "000000",
    "654321",
    "696969",
    "1q2w3e4r",
    "q1w2e3r4",
    "qazwsx",
    "pass",
    "test",
}
_SEQUENCES = ("abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiopasdfghjklzxcvbnm")


class Strength(enum.IntEnum):
    VERY_WEAK = 0
    WEAK = 1
    FAIR = 2
    STRONG = 3
    VERY_STRONG = 4

    @property
    def label(self) -> str:
        return [N_("Very weak"), N_("Weak"), N_("Fair"), N_("Strong"), N_("Very strong")][self]


@dataclass(frozen=True)
class StrengthReport:
    strength: Strength
    bits: float
    hint: str

    @property
    def score(self) -> int:
        """0-100 for a progress-style meter."""
        return max(0, min(100, int(self.bits * 100 / 80)))


def to_bytes(password: str) -> bytes:
    """Encode a password the same way on every platform (NFC + UTF-8).

    macOS text fields can hand back decomposed accents (NFD) while Windows
    sends composed ones; normalising means "café" opens everywhere.
    """
    return unicodedata.normalize("NFC", password).encode("utf-8")


def _charset_size(pw: str) -> int:
    size = 0
    if re.search(r"[a-z]", pw):
        size += 26
    if re.search(r"[A-Z]", pw):
        size += 26
    if re.search(r"\d", pw):
        size += 10
    if re.search(r"[^a-zA-Z0-9\s]", pw):
        size += 33
    if re.search(r"\s", pw):
        size += 1
    if any(ord(c) > 127 for c in pw):
        size += 100
    return max(size, 1)


def _effective_length(pw: str) -> float:
    """Length after discounting repeats and keyboard/alphabet runs."""
    lower = pw.lower()
    length = 0.0
    prev = ""
    run = 0
    for i, ch in enumerate(lower):
        in_seq = i > 0 and any(prev + ch in seq or ch + prev in seq for seq in _SEQUENCES)
        if ch == prev or in_seq:
            run += 1
            length += 0.25
        else:
            run = 0
            length += 1
        prev = ch
    return length


def estimate(password: str) -> StrengthReport:
    if not password:
        return StrengthReport(Strength.VERY_WEAK, 0.0, N_("Enter a password."))
    lower = password.lower()
    stripped = re.sub(r"[\d\W_]+$", "", lower)
    if lower in _COMMON or stripped in _COMMON or len(set(password)) <= 2:
        return StrengthReport(Strength.VERY_WEAK, 5.0, N_("This is one of the first passwords anyone would try."))

    bits = _effective_length(password) * math.log2(_charset_size(password))
    # Common words inside the password cost an attacker little.
    for word in _COMMON:
        if len(word) >= 4 and word in lower:
            bits -= len(word) * 2.5
    # Capital first letter + digits/symbol at the end is the most common pattern.
    if re.fullmatch(r"[A-Z][a-z]+[\d\W_]{1,4}", password):
        bits *= 0.7
    bits = max(bits, 1.0)

    if len(password) < MIN_LENGTH:
        return StrengthReport(Strength.VERY_WEAK, bits, N_("Use at least {n} characters.").format(n=MIN_LENGTH))
    if bits < 36:
        level, hint = Strength.WEAK, N_("Make it longer. A few unrelated words work well.")
    elif bits < 50:
        level, hint = Strength.FAIR, N_("Good start. Add another word or a few more characters.")
    elif bits < 70:
        level, hint = Strength.STRONG, N_("Strong password.")
    else:
        level, hint = Strength.VERY_STRONG, N_("Excellent password.")
    return StrengthReport(level, bits, hint)


def policy_issues(password: str, confirmation: str | None = None) -> list[str]:
    """Problems that block encryption. Kept short on purpose: length and match."""
    issues = []
    if len(password) < MIN_LENGTH:
        issues.append(N_("The password needs at least {n} characters.").format(n=MIN_LENGTH))
    elif estimate(password).strength == Strength.VERY_WEAK:
        issues.append(N_("This password is too easy to guess."))
    if confirmation is not None and password != confirmation:
        issues.append(N_("The passwords don't match."))
    return issues


_GEN_ALPHABET = string.ascii_letters + string.digits + "-_.!@#%+=?"


def generate(length: int = 20) -> str:
    """Random password from a CSPRNG with at least one letter, digit and symbol."""
    if length < 12:
        raise ValueError("generated passwords are at least 12 characters")
    while True:
        pw = "".join(secrets.choice(_GEN_ALPHABET) for _ in range(length))
        if (
            any(c.islower() for c in pw)
            and any(c.isupper() for c in pw)
            and any(c.isdigit() for c in pw)
            and any(not c.isalnum() for c in pw)
        ):
            return pw
