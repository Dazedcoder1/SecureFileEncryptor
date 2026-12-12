import pytest

from sfe.core import passwords
from sfe.core.passwords import Strength


@pytest.mark.parametrize("pw", ["password", "Password1!", "12345678", "qwerty123", "aaaaaaaaaaaa", "Summer2026!"])
def test_common_patterns_are_weak(pw):
    assert passwords.estimate(pw).strength <= Strength.WEAK


@pytest.mark.parametrize("pw", ["correct horse battery staple", "Lantern-orbit-velvet-42", "q8#Lr!2vZ@pX9m&T"])
def test_strong(pw):
    assert passwords.estimate(pw).strength >= Strength.STRONG


def test_policy():
    assert passwords.policy_issues("short")
    assert passwords.policy_issues("password123")
    assert passwords.policy_issues("a good long phrase", "a good long phrasE")
    assert passwords.policy_issues("a good long phrase", "a good long phrase") == []


def test_generate():
    seen = {passwords.generate() for _ in range(50)}
    assert len(seen) == 50
    for pw in seen:
        assert len(pw) == 20 and passwords.estimate(pw).strength == Strength.VERY_STRONG


def test_unicode_normalisation():
    assert passwords.to_bytes("café") == passwords.to_bytes("café")
