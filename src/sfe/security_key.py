"""Open your keys with a FIDO2 security key (desktop app and CLI).

Uses Yubico's ``fido2`` library and the WebAuthn PRF extension, which ``fido2``
turns into the security key's own ``hmac-secret``. The key's answer seals a
second copy of the key's seed (see :mod:`sfe.core.unlock`), kept only on this
computer. The ``.sfekey`` file and its passphrase are unchanged and always work.

There is no server here: the app is the WebAuthn client and makes up its own
challenge, because nothing checks the answer except the AES-GCM tag of the copy.
Credentials are made for the fixed RP id ``sfe-desktop``. On Windows, Windows'
own security key dialog is used (programs may not talk to security keys
directly there); elsewhere the first security key plugged in is used.
"""

from __future__ import annotations

import secrets
import sys
from collections.abc import Callable
from typing import Any

from sfe.core import unlock
from sfe.core.errors import CryptoError
from sfe.i18n import N_

RP_ID = "sfe-desktop"
ORIGIN = "https://sfe-desktop"
TIMEOUT_MS = 60_000


class SecurityKeyError(CryptoError):
    """Something went wrong with the security key. The message is meant for people."""


class CancelledError(SecurityKeyError):
    def __init__(self) -> None:
        super().__init__(N_("The security key was cancelled or timed out."))


NOT_SUPPORTED = N_(
    "This security key can't unlock keys (it has no hmac-secret). Try another security key. "
    "Your passphrase still works."
)
NOT_VERIFIED = N_("The security key didn't check it was you (no PIN or fingerprint), so it wasn't used.")


def available() -> bool:
    """Whether the fido2 library is installed."""
    try:
        import fido2  # noqa: F401
    except ImportError:
        return False
    return True


def open_client(
    ask_pin: Callable[[], str | None] = lambda: None,
    on_touch: Callable[[], None] = lambda: None,
) -> Any:
    """A WebAuthn client for the security key that is plugged in.

    ``ask_pin`` is called (on the calling thread) when the key needs its PIN; return
    None to cancel. ``on_touch`` is called when the key waits for a touch.
    """
    if not available():
        raise SecurityKeyError("Security keys need the fido2 package. Install it with: pip install fido2")
    from fido2.client import DefaultClientDataCollector, Fido2Client, UserInteraction

    collector = DefaultClientDataCollector(ORIGIN, verify=lambda rp_id, origin: rp_id == RP_ID)
    if sys.platform == "win32":
        from fido2.client.windows import WindowsClient

        if WindowsClient.is_available():
            return WindowsClient(collector)

    class _Prompts(UserInteraction):
        def prompt_up(self) -> None:
            on_touch()

        def request_pin(self, permissions, rp_id) -> str | None:
            return ask_pin()

        def request_uv(self, permissions, rp_id) -> bool:
            on_touch()
            return True

    from fido2.hid import CtapHidDevice

    for device in CtapHidDevice.list_devices():
        return Fido2Client(device, collector, user_interaction=_Prompts())
    raise SecurityKeyError("No security key found. Plug in your security key and try again.")


def _friendly(exc: Exception) -> SecurityKeyError:
    if isinstance(exc, SecurityKeyError):
        return exc
    code = getattr(getattr(exc, "code", None), "name", "")
    if code in ("TIMEOUT", "OTHER_ERROR") or type(exc).__name__ == "KeyboardInterrupt":
        return CancelledError()
    if code == "DEVICE_INELIGIBLE":
        return SecurityKeyError("This isn't the security key that was set up for this key.")
    if code == "CONFIGURATION_UNSUPPORTED":
        return SecurityKeyError(NOT_SUPPORTED)
    cause = getattr(exc, "cause", None)
    if cause is not None and "PIN" in str(cause).upper():
        return SecurityKeyError("The security key's PIN was wrong or is blocked.")
    return SecurityKeyError(f"The security key didn't answer ({exc}).")


def _prf_first(result: Any) -> bytes | None:
    prf = getattr(result.client_extension_results, "prf", None)
    if prf is None:
        return None
    results = getattr(prf, "results", None)
    first = getattr(results, "first", None) if results is not None else None
    return bytes(first) if first else None


def _assert(client: Any, key_id: str, credential: bytes) -> bytes:
    options = {
        "challenge": secrets.token_bytes(32),
        "rpId": RP_ID,
        "allowCredentials": [{"type": "public-key", "id": credential}],
        "userVerification": "required",
        "timeout": TIMEOUT_MS,
        "extensions": {"prf": {"eval": {"first": unlock.prf_input(key_id)}}},
    }
    try:
        response = client.get_assertion(options).get_response(0)
    except Exception as exc:  # noqa: BLE001 - fido2 raises several kinds; all become a plain message
        raise _friendly(exc) from exc
    if not response.response.authenticator_data.is_user_verified():
        raise SecurityKeyError(NOT_VERIFIED)
    first = _prf_first(response)
    if first is None or len(first) != unlock.OUTPUT_SIZE:
        raise SecurityKeyError(NOT_SUPPORTED)
    return first


def create(client: Any, key_id: str, name: str) -> tuple[bytes, bytes]:
    """Make a credential on the security key for one of your keys. Returns (credential id, output)."""
    options = {
        "rp": {"id": RP_ID, "name": "Secure File Encryptor"},
        "user": {"id": secrets.token_bytes(16), "name": f"{name} ({key_id[:8]})", "displayName": name},
        "challenge": secrets.token_bytes(32),
        "pubKeyCredParams": [
            {"type": "public-key", "alg": -7},
            {"type": "public-key", "alg": -8},
            {"type": "public-key", "alg": -257},
        ],
        "authenticatorSelection": {"userVerification": "required", "residentKey": "discouraged"},
        "attestation": "none",
        "timeout": TIMEOUT_MS,
        "extensions": {"prf": {"eval": {"first": unlock.prf_input(key_id)}}},
    }
    try:
        made = client.make_credential(options)
    except Exception as exc:  # noqa: BLE001
        raise _friendly(exc) from exc
    credential = bytes(made.raw_id)
    prf = getattr(made.client_extension_results, "prf", None)
    if prf is None or getattr(prf, "enabled", None) is False:
        raise SecurityKeyError(NOT_SUPPORTED)
    first = _prf_first(made)
    verified = made.response.attestation_object.auth_data.is_user_verified()
    if first is not None and verified and len(first) == unlock.OUTPUT_SIZE:
        return credential, first
    # Most security keys give the secret only when asked again (one more touch).
    return credential, _assert(client, key_id, credential)


def output_for(client: Any, copy: unlock.UnlockCopy) -> bytes:
    """The security key's answer for a saved unlock copy (asks for a touch, and the PIN if needed)."""
    if copy.kind != unlock.SECURITY_KEY:
        raise SecurityKeyError("This unlock was set up for a passkey, not a security key.")
    return _assert(client, copy.key_id, copy.credential)
