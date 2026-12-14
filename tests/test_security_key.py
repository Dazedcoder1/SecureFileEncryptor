"""Security key unlock on the desktop, with a pretend security key.

There is no software FIDO2 authenticator to test against, so ``FakeClient`` acts
like ``fido2``'s client: it keeps a secret per credential and answers the PRF
request with HMAC-SHA256(secret, input), the way ``hmac-secret`` does. The real
library is used for one check: that the options we build are ones it accepts.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from types import SimpleNamespace as Ns

import pytest

from sfe import security_key
from sfe.core import keys, unlock
from sfe.core.errors import InvalidKeyError, WrongPasswordError
from sfe.storage.keyring import Keyring


class FakeClient:
    def __init__(self, *, prf=True, prf_on_create=False, verified=True):
        self.secrets: dict[bytes, bytes] = {}
        self.prf = prf
        self.prf_on_create = prf_on_create
        self.verified = verified
        self.calls: list[tuple[str, dict]] = []

    def _answer(self, credential: bytes, options: dict):
        first = options["extensions"]["prf"]["eval"]["first"]
        if not self.prf:
            return None
        return hmac.new(self.secrets[credential], first, hashlib.sha256).digest()

    def make_credential(self, options):
        self.calls.append(("create", options))
        credential = secrets.token_bytes(32)
        self.secrets[credential] = secrets.token_bytes(32)
        first = self._answer(credential, options) if self.prf_on_create else None
        prf = Ns(enabled=self.prf, results=Ns(first=first) if first else None)
        auth = Ns(is_user_verified=lambda: self.verified)
        return Ns(
            raw_id=credential,
            client_extension_results=Ns(prf=prf),
            response=Ns(attestation_object=Ns(auth_data=auth)),
        )

    def get_assertion(self, options):
        self.calls.append(("get", options))
        credential = options["allowCredentials"][0]["id"]
        if credential not in self.secrets:
            raise security_key.SecurityKeyError("This isn't the security key that was set up for this key.")
        first = self._answer(credential, options)
        prf = Ns(results=Ns(first=first)) if first else None
        auth = Ns(is_user_verified=lambda: self.verified)
        response = Ns(client_extension_results=Ns(prf=prf), response=Ns(authenticator_data=auth))
        return Ns(get_response=lambda i: response)


def _set_up(ring, key, client, passphrase):
    private = key.unlock(passphrase)
    credential, output = security_key.create(client, key.info.public.id, key.name)
    copy = unlock.seal(output, private.seed, key.info.public.id, credential, unlock.SECURITY_KEY)
    ring.set_unlock_copy(key, copy)
    return private


def test_round_trip_through_keyring(tmp_path, fast_params):
    ring = Keyring(tmp_path)
    key = ring.create("Alice", b"passphrase here", fast_params)
    client = FakeClient()
    private = _set_up(ring, key, client, b"passphrase here")

    copy = ring.unlock_copy(key)
    assert copy is not None and copy.kind == unlock.SECURITY_KEY
    opened = key.unlock_with(copy, security_key.output_for(client, copy))
    assert opened.seed == private.seed and opened.public.key == key.info.public.key

    # Asked twice when the key gave no secret at creation; always with UV required and our RP id.
    kinds = [kind for kind, _ in client.calls]
    assert kinds == ["create", "get", "get"]
    create = client.calls[0][1]
    assert create["rp"]["id"] == security_key.RP_ID
    assert create["authenticatorSelection"]["userVerification"] == "required"
    assert create["extensions"]["prf"]["eval"]["first"] == unlock.prf_input(key.info.public.id)
    assert all(options["userVerification"] == "required" for kind, options in client.calls if kind == "get")

    # Saved owner-only, as JSON in the documented shape.
    path = tmp_path / "keys" / "unlock" / f"{key.info.public.id}.json"
    data = json.loads(path.read_text())
    assert data["v"] == 1 and data["kind"] == "security-key" and data["key"] == key.info.public.id
    if hasattr(path, "stat") and __import__("os").name == "posix":
        assert path.stat().st_mode & 0o777 == 0o600


def test_secret_given_on_create(tmp_path, fast_params):
    ring = Keyring(tmp_path)
    key = ring.create("Alice", b"passphrase here", fast_params)
    client = FakeClient(prf_on_create=True)
    _set_up(ring, key, client, b"passphrase here")
    assert [kind for kind, _ in client.calls] == ["create"]


def test_key_without_prf_is_refused(tmp_path, fast_params):
    ring = Keyring(tmp_path)
    key = ring.create("Alice", b"passphrase here", fast_params)
    with pytest.raises(security_key.SecurityKeyError, match="can't unlock keys"):
        security_key.create(FakeClient(prf=False), key.info.public.id, key.name)


def test_no_user_verification_is_refused(tmp_path, fast_params):
    ring = Keyring(tmp_path)
    key = ring.create("Alice", b"passphrase here", fast_params)
    with pytest.raises(security_key.SecurityKeyError, match="didn't check it was you"):
        security_key.create(FakeClient(verified=False), key.info.public.id, key.name)


def test_wrong_security_key(tmp_path, fast_params):
    ring = Keyring(tmp_path)
    key = ring.create("Alice", b"passphrase here", fast_params)
    _set_up(ring, key, FakeClient(), b"passphrase here")
    copy = ring.unlock_copy(key)
    with pytest.raises(security_key.SecurityKeyError):
        security_key.output_for(FakeClient(), copy)
    with pytest.raises(WrongPasswordError):
        key.unlock_with(copy, secrets.token_bytes(32))


def test_copy_for_another_key_and_passkey_kind(tmp_path, fast_params):
    ring = Keyring(tmp_path)
    alice = ring.create("Alice", b"passphrase here", fast_params)
    bob = ring.create("Bob", b"passphrase here", fast_params)
    _set_up(ring, alice, FakeClient(), b"passphrase here")
    copy = ring.unlock_copy(alice)
    with pytest.raises(InvalidKeyError):
        ring.set_unlock_copy(bob, copy)
    passkey = unlock.UnlockCopy(**{**copy.__dict__, "kind": unlock.PASSKEY})
    with pytest.raises(security_key.SecurityKeyError, match="passkey"):
        security_key.output_for(FakeClient(), passkey)


def test_remove_and_delete(tmp_path, fast_params):
    ring = Keyring(tmp_path)
    key = ring.create("Alice", b"passphrase here", fast_params)
    _set_up(ring, key, FakeClient(), b"passphrase here")
    ring.remove_unlock_copy(key)
    assert ring.unlock_copy(key) is None
    _set_up(ring, key, FakeClient(), b"passphrase here")
    ring.delete_mine(key.id)
    assert not list((tmp_path / "keys" / "unlock").iterdir())


def test_damaged_copy_counts_as_none(tmp_path, fast_params):
    ring = Keyring(tmp_path)
    key = ring.create("Alice", b"passphrase here", fast_params)
    ring.unlock_dir.mkdir(parents=True)
    (ring.unlock_dir / f"{key.info.public.id}.json").write_text("{not json")
    assert ring.unlock_copy(key) is None
    # The passphrase still works whatever happens to the unlock copy.
    assert key.unlock(b"passphrase here").public.key == key.info.public.key


def test_error_messages_are_plain():
    timeout = Ns(code=Ns(name="TIMEOUT"))
    err = security_key._friendly(type("ClientError", (Exception,), timeout.__dict__)())
    assert isinstance(err, security_key.CancelledError)
    ineligible = type("ClientError", (Exception,), {"code": Ns(name="DEVICE_INELIGIBLE")})()
    assert "isn't the security key" in str(security_key._friendly(ineligible))


@pytest.mark.skipif(not security_key.available(), reason="fido2 not installed")
def test_options_accepted_by_fido2():
    from fido2.webauthn import PublicKeyCredentialCreationOptions, PublicKeyCredentialRequestOptions

    client = FakeClient()
    key_id = "0123456789abcdef0123"
    credential, _ = security_key.create(client, key_id, "Alice")
    create = PublicKeyCredentialCreationOptions.from_dict(client.calls[0][1])
    get = PublicKeyCredentialRequestOptions.from_dict(client.calls[1][1])
    assert create.rp.id == get.rp_id == security_key.RP_ID
    assert create.extensions["prf"]["eval"]["first"] == unlock.prf_input(key_id)
    assert get.allow_credentials[0].id == credential


def test_no_device(monkeypatch):
    if not security_key.available():
        with pytest.raises(security_key.SecurityKeyError, match="pip install fido2"):
            security_key.open_client()
        return
    import fido2.hid

    monkeypatch.setattr(fido2.hid.CtapHidDevice, "list_devices", classmethod(lambda cls: iter(())))
    monkeypatch.setattr(security_key.sys, "platform", "linux")
    with pytest.raises(security_key.SecurityKeyError, match="No security key found"):
        security_key.open_client()


def test_private_key_unchanged():
    # Opening by security key gives the same private key the passphrase gives.
    private = keys.PrivateKey.generate("Alice")
    output = secrets.token_bytes(32)
    copy = unlock.seal(output, private.seed, private.public.id, b"cred", unlock.SECURITY_KEY)
    info = keys.read_key_file_info(private.seal(b"pw", None))
    assert unlock.open_key(copy, output, info).seed == private.seed
