"""Test vectors shared by the desktop core and the web app.

    python scripts/web_interop.py make  OUT_DIR   # files encrypted by the Python core
    python scripts/web_interop.py check IN_DIR    # decrypt files made by the web app

``make`` writes a ``manifest.json`` that ``web/test/interop.test.js`` reads;
``check`` reads the manifest that ``web/scripts/make-vectors.mjs`` writes.
Both directions run in CI, so the two implementations cannot drift apart.
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
import sys
import tempfile
import unicodedata
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from sfe.core import engine, passwords
from sfe.core import keys as keys_module
from sfe.core.errors import CorruptedFileError, NotARecipientError
from sfe.core.kdf import KDF_ARGON2ID, KDF_SCRYPT, KdfParams, SecurityLevel, default_params
from sfe.core.keys import PrivateKey, PublicKey

FAST = KdfParams(KDF_ARGON2ID, 1, 8 * 1024, 1)
SCRYPT = KdfParams(KDF_SCRYPT, 14, 8, 1)
PASSWORD = "correct horse battery staple"
KEY_PASSPHRASE = unicodedata.normalize("NFD", "kéy passphrase ✓")
UNICODE_PASSWORD = unicodedata.normalize("NFD", "pässwörd ünïcode ✓")  # decomposed on purpose

STRENGTH_SAMPLES = [
    "",
    "abc",
    "password",
    "Password1!",
    "Summer2024",
    "qwertyuiop123",
    "aaaaaaaaaaaa",
    "correct horse battery staple",
    "Tr0ub4dor&3",
    "xK9#mQ2$vL7@",
    "café au lait ☕ forever",
    "abcdefgh",
    "letmein!!",
    "N7-ql.Wz@4pR+e=Hs_9y",
]


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def content(size: int, seed: int) -> bytes:
    out = bytearray()
    block = hashlib.sha256(str(seed).encode()).digest()
    while len(out) < size:
        block = hashlib.sha256(block).digest()
        out += block
    return bytes(out[:size])


def write_v1(path: Path, data: bytes, password: bytes, iterations: int = 1000) -> None:
    """The 1.0 writer, as in tests/test_legacy.py."""
    chunk = 4 * 1024 * 1024
    salt, prefix = os.urandom(16), os.urandom(4)
    material = PBKDF2HMAC(algorithm=hashes.SHA256(), length=48, salt=salt, iterations=iterations).derive(password)
    key, kcv = material[:32], material[32:]
    header = struct.pack(
        ">4sBI16s4sQ16s32s", b"SFEP", 1, iterations, salt, prefix, len(data), kcv, hashlib.sha256(data).digest()
    )
    aead = AESGCM(key)
    with path.open("wb") as fh:
        fh.write(header)
        for i, start in enumerate(range(0, len(data), chunk)):
            ct = aead.encrypt(prefix + i.to_bytes(8, "big"), data[start : start + chunk], header)
            fh.write(struct.pack(">I", len(ct)) + ct)


def make(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    src = Path(tempfile.mkdtemp(prefix="sfe-vectors-"))
    cases = []

    def add_file(label, name, data, password=PASSWORD, params=FAST, chunk=4096):
        path = src / label
        path.mkdir()
        f = path / name
        f.write_bytes(data)
        target = out / f"{label}.sfep"
        engine.encrypt_file(f, target, passwords.to_bytes(password), params=params, chunk_size=chunk)
        cases.append(
            {
                "file": target.name,
                "password": password,
                "kind": "file",
                "name": name,
                "size": len(data),
                "sha256": sha(data),
            }
        )

    add_file("small", "hello.txt", b"Hello from the desktop app.\n")
    add_file("empty", "empty.bin", b"")
    add_file("exact-chunks", "two-chunks.bin", content(8192, 1))
    add_file("multi-chunk", "photo.jpg", content(4096 * 3 + 123, 2))
    add_file("unicode", "café résumé ✓.txt", content(5000, 3), password=UNICODE_PASSWORD)
    add_file("scrypt", "scrypt.dat", content(10_000, 4), params=SCRYPT)
    add_file(
        "standard",
        "default-settings.pdf",
        content(70_000, 5),
        params=default_params(SecurityLevel.STANDARD),
        chunk=1024 * 1024,
    )

    folder = src / "folder-case" / "Tax 2026"
    (folder / "receipts" / "deep" / ("long-" + "x" * 120)).mkdir(parents=True)
    (folder / "empty dir").mkdir()
    files = {
        "notes.txt": b"folder notes",
        "receipts/march.pdf": content(9000, 6),
        "receipts/émoji ✓.txt": b"unicode name",
        "receipts/deep/" + "long-" + "x" * 120 + "/file.bin": content(4097, 7),
        "zero.dat": b"",
    }
    for rel, data in files.items():
        (folder / rel).write_bytes(data)
    target = out / "folder.sfep"
    engine.encrypt_folder(folder, target, PASSWORD.encode(), params=FAST, chunk_size=4096)
    expected = [{"path": f"Tax 2026/{rel}", "sha256": sha(data)} for rel, data in files.items()]
    dirs = [
        "Tax 2026",
        "Tax 2026/receipts",
        "Tax 2026/receipts/deep",
        "Tax 2026/receipts/deep/long-" + "x" * 120,
        "Tax 2026/empty dir",
    ]
    cases.append(
        {
            "file": target.name,
            "password": PASSWORD,
            "kind": "folder",
            "name": "Tax 2026",
            "files": expected,
            "dirs": dirs,
        }
    )

    legacy = content(5 * 1024 * 1024 + 7, 8)
    write_v1(out / "report.pdf.sfep", legacy, PASSWORD.encode())
    cases.append(
        {
            "file": "report.pdf.sfep",
            "password": PASSWORD,
            "kind": "file",
            "name": "report.pdf",
            "size": len(legacy),
            "sha256": sha(legacy),
            "version": 1,
        }
    )

    # Version 3: encrypted for public keys. ``seed`` opens it, ``others`` must not.
    alice = PrivateKey(content(32, 20), "Alice")
    bob = PrivateKey(content(32, 21), "Bob")
    carol = PrivateKey(content(32, 22), "Carol")

    def add_v3(label, name, data, recipients, opener, chunk=4096):
        path = src / label
        path.mkdir()
        f = path / name
        f.write_bytes(data)
        target = out / f"{label}.sfep"
        engine.encrypt_file(f, target, recipients=[k.public for k in recipients], chunk_size=chunk)
        cases.append(
            {
                "file": target.name,
                "seed": opener.seed.hex(),
                "others": [carol.seed.hex()],
                "kind": "file",
                "name": name,
                "size": len(data),
                "sha256": sha(data),
                "version": 3,
            }
        )

    add_v3("v3-alice", "for alice.txt", b"Only Alice can read this.\n", [alice], alice)
    add_v3("v3-two-bob", "shared.bin", content(4096 * 2 + 9, 23), [alice, bob], bob)
    add_v3("v3-empty", "empty.bin", b"", [bob], bob)

    v3_folder = src / "v3-folder" / "Photos"
    v3_folder.mkdir(parents=True)
    (v3_folder / "a.jpg").write_bytes(content(5000, 24))
    engine.encrypt_folder(v3_folder, out / "v3-folder.sfep", recipients=[alice.public], chunk_size=4096)
    cases.append(
        {
            "file": "v3-folder.sfep",
            "seed": alice.seed.hex(),
            "others": [bob.seed.hex()],
            "kind": "folder",
            "name": "Photos",
            "files": [{"path": "Photos/a.jpg", "sha256": sha(content(5000, 24))}],
            "dirs": ["Photos"],
            "version": 3,
        }
    )

    # Versions 4 and 5: signed. ``signer`` is the signer's fingerprint; ``refuse`` files must not open.
    dave = PrivateKey(content(32, 25), "Dave")

    def add_signed(label, name, data, opener, **kwargs):
        path = src / label
        path.mkdir()
        f = path / name
        f.write_bytes(data)
        target = out / f"{label}.sfep"
        engine.encrypt_file(f, target, chunk_size=4096, signer=dave, **kwargs)
        case = {
            "file": target.name,
            "kind": "file",
            "name": name,
            "size": len(data),
            "sha256": sha(data),
            "signer": dave.public.fingerprint,
            "version": 5 if "recipients" in kwargs else 4,
        }
        if opener is None:
            case["password"] = PASSWORD
        else:
            case.update(seed=opener.seed.hex(), others=[carol.seed.hex()])
        cases.append(case)
        return target

    signed = add_signed(
        "v5-signed", "signed.bin", content(4096 * 2 + 3, 26), bob, recipients=[alice.public, bob.public]
    )
    add_signed("v5-signed-empty", "empty.txt", b"", alice, recipients=[alice.public])
    add_signed(
        "v4-signed",
        "signed with a password.txt",
        b"Signed and locked.\n",
        None,
        password=passwords.to_bytes(PASSWORD),
        params=FAST,
    )

    signed_folder = src / "v5-signed-folder" / "Docs"
    signed_folder.mkdir(parents=True)
    (signed_folder / "b.txt").write_bytes(content(300, 27))
    engine.encrypt_folder(signed_folder, out / "v5-signed-folder.sfep", recipients=[bob.public], signer=dave)
    cases.append(
        {
            "file": "v5-signed-folder.sfep",
            "seed": bob.seed.hex(),
            "others": [carol.seed.hex()],
            "kind": "folder",
            "name": "Docs",
            "files": [{"path": "Docs/b.txt", "sha256": sha(content(300, 27))}],
            "dirs": ["Docs"],
            "signer": dave.public.fingerprint,
            "version": 5,
        }
    )

    # Alice, a recipient of Dave's signed file, changes its content and keeps Dave's signature.
    forged = out / "v5-forged.sfep"
    forge(signed, forged, alice, b"Changed by Alice.")
    cases.append(
        {"file": forged.name, "seed": bob.seed.hex(), "others": [carol.seed.hex()], "refuse": "signature", "version": 5}
    )

    keys = []
    for key, params in ((alice, FAST), (bob, SCRYPT)):
        file = f"{key.name.lower()}.sfekey"
        (out / file).write_bytes(key.seal(passwords.to_bytes(KEY_PASSPHRASE), params))
        keys.append(
            {
                "file": file,
                "passphrase": KEY_PASSPHRASE,
                "name": key.name,
                "seed": key.seed.hex(),
                "fingerprint": key.public.fingerprint,
                "fingerprint_v1": key.public.fingerprint_v1,
                "text": key.public.to_text(),
            }
        )

    strength = [
        {"password": pw, "strength": int(r.strength), "hint": r.hint}
        for pw in STRENGTH_SAMPLES
        for r in [passwords.estimate(pw)]
    ]
    (out / "manifest.json").write_text(
        json.dumps({"cases": cases, "keys": keys, "strength": strength}, ensure_ascii=False, indent=1), "utf-8"
    )
    print(f"wrote {len(cases)} vectors to {out}")


def forge(signed: Path, target: Path, recipient: PrivateKey, new_content: bytes) -> None:
    """Re-encrypt a signed file's header and signature around other content (what any recipient could try)."""
    from sfe.core.engine import _V3_INFO_ENC, _hkdf, unwrap_file_key
    from sfe.core.format import HeaderV3
    from sfe.core.stream import DecryptingReader, SegmentReader, SegmentWriter

    class Ignore:
        def update(self, _data):
            pass

    with signed.open("rb") as fh:
        header, raw = HeaderV3.read(fh)
        key = _hkdf(unwrap_file_key(header, [recipient]), _V3_INFO_ENC)
        segments = SegmentReader(fh, key, header.nonce_prefix, raw, 1 << 16)
        meta = segments.read_metadata()
        reader = DecryptingReader(segments, hasher=Ignore())
        reader.read()
        block = reader.signature
    with target.open("wb") as fh:
        fh.write(raw)
        writer = SegmentWriter(fh, key, header.nonce_prefix, raw)
        writer.write_segment(meta, final=False)
        writer.write_segment(new_content, final=False)
        writer.write_segment(block, final=True)


def check(src: Path) -> None:
    manifest = json.loads((src / "manifest.json").read_text("utf-8"))
    failures = 0
    for case in manifest["cases"]:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            try:
                if case.get("refuse"):
                    me = [PrivateKey(bytes.fromhex(case["seed"]))] if "seed" in case else None
                    secret = passwords.to_bytes(case["password"]) if "password" in case else None
                    try:
                        engine.decrypt(src / case["file"], out, secret, identities=me)
                        raise AssertionError("a forged file opened")
                    except CorruptedFileError as exc:
                        assert case["refuse"] in str(exc), f"refused for another reason: {exc}"
                    assert not any(out.iterdir()), "something was written"
                    print(f"ok    {case['file']} (refused)")
                    continue
                if "seed" in case:
                    others = [PrivateKey(bytes.fromhex(seed)) for seed in case.get("others", [])]
                    try:
                        engine.decrypt(src / case["file"], out / "not-for-me", identities=others)
                        raise AssertionError("opened with a key it was not encrypted for")
                    except NotARecipientError:
                        pass
                    me = [*others, PrivateKey(bytes.fromhex(case["seed"]))]
                    result = engine.decrypt(src / case["file"], out, identities=me)
                else:
                    result = engine.decrypt(src / case["file"], out, passwords.to_bytes(case["password"]))
                assert result.kind == case["kind"], f"kind {result.kind}"
                assert result.format_version == case.get("version", 2), f"version {result.format_version}"
                if "signer" in case:
                    assert result.signer is not None, "no signer"
                    assert result.signer.fingerprint == case["signer"], f"signer {result.signer.fingerprint}"
                else:
                    assert result.signer is None, "unexpected signer"
                assert result.destination.name == case["name"], f"name {result.destination.name!r}"
                if case["kind"] == "file":
                    data = result.destination.read_bytes()
                    assert len(data) == case["size"] and sha(data) == case["sha256"], "content differs"
                else:
                    root = result.destination.parent
                    for f in case["files"]:
                        assert sha((root / f["path"]).read_bytes()) == f["sha256"], f"content of {f['path']}"
                    for d in case.get("dirs", []):
                        assert (root / d).is_dir(), f"missing folder {d}"
                    found = sorted(
                        str(p.relative_to(root)).replace(os.sep, "/")
                        for p in result.destination.rglob("*")
                        if p.is_file()
                    )
                    assert found == sorted(f["path"] for f in case["files"]), f"files {found}"
                print(f"ok    {case['file']}")
            except Exception as exc:  # noqa: BLE001
                failures += 1
                print(f"FAIL  {case['file']}: {exc!r}")
    for key in manifest.get("keys", []):
        try:
            data = (src / key["file"]).read_bytes()
            info = keys_module.read_key_file_info(data)
            assert info.name == key["name"], f"name {info.name!r}"
            unlocked = keys_module.unlock(data, passwords.to_bytes(key["passphrase"]))
            assert unlocked.seed.hex() == key["seed"], "seed differs"
            assert unlocked.public.fingerprint == key["fingerprint"], "fingerprint differs"
            assert PublicKey.from_text(key["text"]).fingerprint == key["fingerprint"], "public key text differs"
            print(f"ok    {key['file']}")
        except Exception as exc:  # noqa: BLE001
            failures += 1
            print(f"FAIL  {key['file']}: {exc!r}")
    if failures:
        raise SystemExit(f"{failures} web vector(s) failed")
    print(f"all {len(manifest['cases'])} web vectors decrypt with the Python core")


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in {"make", "check"}:
        raise SystemExit(__doc__)
    (make if sys.argv[1] == "make" else check)(Path(sys.argv[2]))
