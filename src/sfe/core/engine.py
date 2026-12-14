"""High-level encrypt / decrypt / inspect operations.

All functions are synchronous, Qt-free and safe to run on a worker
thread. Progress is reported as ``progress(done_bytes, total_bytes)``;
``cancel()`` is polled between chunks and aborts cleanly.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import tarfile
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from sfe.core import legacy_v1, pq, sig
from sfe.core.errors import (
    CorruptedFileError,
    CryptoError,
    InvalidFileFormatError,
    InvalidKeyError,
    NotARecipientError,
    WrongModeError,
    WrongPasswordError,
)
from sfe.core.format import (
    DEFAULT_CHUNK_SIZE,
    HEADER_SIZE,
    KEM_XWING,
    LEGACY_VERSION,
    MAGIC,
    MAX_CHUNK_SIZE,
    MAX_RECIPIENTS,
    MIN_CHUNK_SIZE,
    NONCE_PREFIX_SIZE,
    PUBKEY_VERSIONS,
    SALT_SIZE,
    SIGNATURE_SEGMENT_SIZE,
    SIGNED_VERSIONS,
    Header,
    HeaderV3,
    Recipient,
    peek_version,
    signed_message,
    v3_prelude,
)
from sfe.core.kdf import KdfParams, SecurityLevel, default_params, derive_master_key, split_master_key
from sfe.core.keys import KEM_NAMES, PrivateKey, PublicKey
from sfe.core.paths import atomic_file, resolve_target, safe_filename, temp_dir_beside, unique_path
from sfe.core.stream import DecryptingReader, EncryptingWriter, SegmentReader, SegmentWriter

Progress = Callable[[int, int], None]
Cancel = Callable[[], bool]

KIND_FILE = "file"
KIND_FOLDER = "folder"

MODE_PASSWORD = "password"
MODE_PUBLIC_KEY = "public-key"

# Private keys to try on a public-key file, or a function that returns them
# (so a passphrase is only asked for, and a key only unlocked, when needed).
Identities = Sequence[PrivateKey] | Callable[[], Sequence[PrivateKey]]

FILE_KEY_SIZE = 32
_V3_INFO_WRAP = b"SFEP v3 file key wrap"
_V3_INFO_ENC = b"SFEP v3 encryption key"
_V3_INFO_COMMIT = b"SFEP v3 key commitment"
_ZERO_NONCE = bytes(12)


@dataclass(frozen=True)
class EncryptResult:
    source: Path
    destination: Path
    kind: str
    size_bytes: int
    duration_seconds: float


@dataclass(frozen=True)
class DecryptResult:
    source: Path
    destination: Path
    kind: str
    size_bytes: int
    duration_seconds: float
    format_version: int
    signer: PublicKey | None = None  # who signed it (checked), for signed files


@dataclass(frozen=True)
class FileInfo:
    path: Path
    format_version: int
    kdf: str
    chunk_size: int | None
    size_bytes: int
    mode: str = MODE_PASSWORD
    recipients: int = 0
    signed: bool = False  # who signed it is inside the encryption


# --------------------------------------------------------------------------- helpers
def is_encrypted_file(path: Path) -> bool:
    """Cheap check: does the file start with our magic bytes?"""
    try:
        with path.open("rb") as fh:
            return fh.read(4) == MAGIC
    except OSError:
        return False


def _check_tar_support() -> None:
    if not hasattr(tarfile, "data_filter"):
        raise CryptoError("Folder support needs Python 3.11.4 or newer for safe extraction.")


def _content_hasher(metadata: bytes):
    """SHA-512 over len(metadata) || metadata || content, the part of a signed file's message that grows."""
    hasher = hashlib.sha512()
    hasher.update(len(metadata).to_bytes(4, "big") + metadata)
    return hasher


def _check_signature(block: bytes | None, raw_header: bytes, content_hash: bytes) -> PublicKey:
    """Parse a signature segment and verify it. Returns the signer's full public key."""
    if block is None or len(block) != SIGNATURE_SEGMENT_SIZE:
        raise CorruptedFileError("The file's signature is damaged.")
    kem_id, end = block[0], 1 + pq.PUBLIC_KEY_SIZE
    if kem_id != KEM_XWING:
        raise CorruptedFileError("This file is signed with a kind of key this app does not know.")
    try:
        signer = PublicKey(block[1:end], "", kem_id, block[end : end + sig.PUBLIC_KEY_SIZE])
        valid = sig.verify(signer.signing_key, signed_message(raw_header, content_hash), block[-sig.SIGNATURE_SIZE :])
    except InvalidKeyError as exc:
        raise CorruptedFileError("The file's signature is damaged.") from exc
    if not valid:
        raise CorruptedFileError("The file's signature does not match: it was changed after it was signed.")
    return signer


def _hkdf(ikm: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(ikm)


def _new_header(password: bytes, params: KdfParams, chunk_size: int, signed: bool = False) -> tuple[Header, bytes]:
    if not MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE:
        raise ValueError("chunk_size out of range")
    salt = secrets.token_bytes(SALT_SIZE)
    master = derive_master_key(password, salt, params)
    enc_key, commitment = split_master_key(master)
    header = Header(params, salt, secrets.token_bytes(NONCE_PREFIX_SIZE), chunk_size, commitment, signed)
    return header, enc_key


def _new_header_v3(recipients: Sequence[PublicKey], chunk_size: int, signed: bool = False) -> tuple[HeaderV3, bytes]:
    """Make a random file key and seal it to every recipient's public key."""
    if not MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE:
        raise ValueError("chunk_size out of range")
    unique: dict[bytes, PublicKey] = {}
    for r in recipients:
        unique.setdefault(r.key, r)
    if not unique:
        raise CryptoError("Choose at least one person to encrypt for.")
    if len(unique) > MAX_RECIPIENTS:
        raise CryptoError(f"A file can be encrypted for at most {MAX_RECIPIENTS} people.")
    file_key = secrets.token_bytes(FILE_KEY_SIZE)
    nonce_prefix = secrets.token_bytes(NONCE_PREFIX_SIZE)
    prelude = v3_prelude(KEM_XWING, nonce_prefix, chunk_size, len(unique), signed)
    stanzas = []
    for pk in unique.values():
        shared, capsule = pq.encapsulate(pk.key)
        # Each wrapping key comes from a fresh KEM secret and is used once, so a fixed nonce is safe.
        wrapped = AESGCM(_hkdf(shared, _V3_INFO_WRAP)).encrypt(_ZERO_NONCE, file_key, prelude)
        stanzas.append(Recipient(capsule, wrapped))
    commitment = _hkdf(file_key, _V3_INFO_COMMIT)
    header = HeaderV3(KEM_XWING, nonce_prefix, chunk_size, tuple(stanzas), commitment, signed)
    return header, _hkdf(file_key, _V3_INFO_ENC)


def _tar_filter(info: tarfile.TarInfo) -> tarfile.TarInfo | None:
    """Keep regular files and folders only; drop owner details."""
    if not (info.isfile() or info.isdir()):
        return None  # symlinks, devices, fifos are skipped
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    return info


def _folder_stats(folder: Path) -> tuple[int, int]:
    files = size = 0
    for root, _dirs, names in os.walk(folder):
        for name in names:
            p = Path(root) / name
            if p.is_file() and not p.is_symlink():
                files += 1
                size += p.stat().st_size
    return files, size


# --------------------------------------------------------------------------- encrypt
def _encrypt(
    destination: Path,
    password: bytes | None,
    recipients: Sequence[PublicKey] | None,
    params: KdfParams | None,
    chunk_size: int,
    metadata: dict,
    body: Callable[[EncryptingWriter], None],
    total: int,
    progress: Progress | None,
    cancel: Cancel | None,
    signer: PrivateKey | None = None,
) -> None:
    signed = signer is not None
    signer_public = signer.public if signer is not None else None
    if signer_public is not None and not signer_public.can_sign:
        sig._require()
    if recipients:
        if password:
            raise ValueError("give a password or recipients, not both")
        header, key = _new_header_v3(recipients, chunk_size, signed)
    else:
        if not password:
            raise ValueError("password must not be empty")
        params = params or default_params(SecurityLevel.STANDARD)
        header, key = _new_header(password, params, chunk_size, signed)
    raw_header = header.pack()
    meta = json.dumps(metadata, separators=(",", ":")).encode()
    hasher = _content_hasher(meta) if signed else None
    with atomic_file(destination) as (_tmp, fh):
        fh.write(raw_header)
        segments = SegmentWriter(fh, key, header.nonce_prefix, raw_header)
        segments.write_segment(meta, final=False)
        on_bytes = (lambda n: progress(min(n, total), total)) if progress else None
        writer = EncryptingWriter(segments, chunk_size, on_bytes, cancel, hasher)
        body(writer)
        writer.finish(final=not signed)
        if signer is not None and signer_public is not None:
            signature = signer.sign(signed_message(raw_header, hasher.digest()))
            block = bytes([signer_public.kem_id]) + signer_public.key + signer_public.signing_key + signature
            segments.write_segment(block, final=True)
    if progress:
        progress(total, total)


def encrypt_file(
    source: Path,
    destination: Path,
    password: bytes | None = None,
    *,
    recipients: Sequence[PublicKey] | None = None,
    params: KdfParams | None = None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    progress: Progress | None = None,
    cancel: Cancel | None = None,
    signer: PrivateKey | None = None,
) -> EncryptResult:
    """Encrypt one file into ``destination`` (written atomically).

    Give either a ``password`` (format v2) or ``recipients``, a list of
    public keys (format v3): then any one of their private keys opens it.
    With ``signer``, the file is also signed with that key (formats v4 and v5).
    """
    started = time.monotonic()
    source = Path(source)
    if not source.is_file():
        raise FileNotFoundError(f"{source.name} is not a file")
    if destination.resolve() == source.resolve():
        raise CryptoError("The output file would replace the original.")
    stat = source.stat()
    meta = {"v": 1, "kind": KIND_FILE, "name": source.name, "size": stat.st_size, "mtime": stat.st_mtime}

    def body(writer: EncryptingWriter) -> None:
        with source.open("rb") as src:
            while chunk := src.read(chunk_size):
                writer.write(chunk)

    _encrypt(destination, password, recipients, params, chunk_size, meta, body, stat.st_size, progress, cancel, signer)
    return EncryptResult(source, destination, KIND_FILE, stat.st_size, time.monotonic() - started)


def encrypt_folder(
    source: Path,
    destination: Path,
    password: bytes | None = None,
    *,
    recipients: Sequence[PublicKey] | None = None,
    params: KdfParams | None = None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    progress: Progress | None = None,
    cancel: Cancel | None = None,
    signer: PrivateKey | None = None,
) -> EncryptResult:
    """Pack a folder (files and subfolders) into one encrypted file.

    Names, sizes and the folder layout are all inside the encryption.
    Symbolic links and special files are skipped.
    """
    _check_tar_support()
    started = time.monotonic()
    source = Path(source)
    if not source.is_dir():
        raise FileNotFoundError(f"{source.name} is not a folder")
    try:
        destination.resolve().relative_to(source.resolve())
        raise CryptoError("Choose an output location outside the folder being encrypted.")
    except ValueError:
        pass
    files, size = _folder_stats(source)
    total = size + 1024 * (files + 1)  # tar headers, roughly
    meta = {"v": 1, "kind": KIND_FOLDER, "name": source.name, "files": files, "size": size}

    def body(writer: EncryptingWriter) -> None:
        with tarfile.open(fileobj=writer, mode="w|", format=tarfile.PAX_FORMAT) as tar:
            tar.add(str(source), arcname=source.name, filter=_tar_filter)

    _encrypt(destination, password, recipients, params, chunk_size, meta, body, total, progress, cancel, signer)
    return EncryptResult(source, destination, KIND_FOLDER, size, time.monotonic() - started)


# --------------------------------------------------------------------------- decrypt
@dataclass
class _Opened:
    segments: SegmentReader
    meta: dict
    raw_header: bytes
    chunk_size: int
    hasher: object | None  # set for signed files


def _segment_limit(chunk_size: int, signed: bool) -> int:
    return max(chunk_size, SIGNATURE_SEGMENT_SIZE) if signed else chunk_size


def _read_metadata(segments: SegmentReader, raw_header: bytes, chunk_size: int, signed: bool) -> _Opened:
    raw = segments.read_metadata()
    try:
        meta = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise CorruptedFileError("The file's metadata is damaged.") from exc
    if not isinstance(meta, dict) or meta.get("kind") not in (KIND_FILE, KIND_FOLDER):
        raise CorruptedFileError("The file's metadata is damaged.")
    return _Opened(segments, meta, raw_header, chunk_size, _content_hasher(raw) if signed else None)


def _open_v2(fh, password: bytes | None) -> _Opened:
    raw = fh.read(HEADER_SIZE)
    header = Header.unpack(raw)
    if not password:
        raise WrongModeError("This file was locked with a password, not a key. Enter its password to open it.")
    master = derive_master_key(password, header.salt, header.params)
    key, commitment = split_master_key(master)
    if not hmac.compare_digest(commitment, header.commitment):
        raise WrongPasswordError("The password is incorrect for this file.")
    segments = SegmentReader(fh, key, header.nonce_prefix, raw, _segment_limit(header.chunk_size, header.signed))
    return _read_metadata(segments, raw, header.chunk_size, header.signed)


def unwrap_file_key(header: HeaderV3, identities: Sequence[PrivateKey]) -> bytes:
    """Find the recipient entry one of ``identities`` can open; return the file key.

    Entries carry no key ids (so a file does not reveal who can read it):
    every entry is tried with every key. The file key must also match the
    header's commitment, so every recipient is guaranteed the same content.
    """
    prelude = header.prelude()
    for identity in identities:
        for stanza in header.recipients:
            shared = identity.decapsulate(stanza.capsule)
            try:
                file_key = AESGCM(_hkdf(shared, _V3_INFO_WRAP)).decrypt(_ZERO_NONCE, stanza.wrapped_key, prelude)
            except InvalidTag:
                continue
            if len(file_key) != FILE_KEY_SIZE or not hmac.compare_digest(
                _hkdf(file_key, _V3_INFO_COMMIT), header.commitment
            ):
                raise CorruptedFileError("The file is damaged or was modified after it was encrypted.")
            return file_key
    if len(identities) == 1:
        raise NotARecipientError("This file was not encrypted for your key.")
    raise NotARecipientError("This file was not encrypted for any of your keys.")


def _open_v3(fh, identities: Identities | None) -> _Opened:
    header, raw = HeaderV3.read(fh)
    if identities is None:
        raise WrongModeError(
            "This file was encrypted for a public key, so it opens with the matching private key, not a password."
        )
    keys = identities() if callable(identities) else identities
    if not keys:
        raise NotARecipientError("This file was encrypted for a public key. Create or import your key first.")
    file_key = unwrap_file_key(header, keys)
    limit = _segment_limit(header.chunk_size, header.signed)
    segments = SegmentReader(fh, _hkdf(file_key, _V3_INFO_ENC), header.nonce_prefix, raw, limit)
    return _read_metadata(segments, raw, header.chunk_size, header.signed)


def decrypt(
    source: Path,
    output_dir: Path,
    password: bytes | None = None,
    *,
    identities: Identities | None = None,
    overwrite: bool = False,
    progress: Progress | None = None,
    cancel: Cancel | None = None,
) -> DecryptResult:
    """Decrypt ``source`` into ``output_dir`` and return where it went.

    Password files (v1, v2, v4) need ``password``; public-key files (v3,
    v5) need ``identities``, the private keys to try. The original name
    (and, for folders, the whole folder) is restored. Nothing is left
    behind if the password or key is wrong, the file is damaged, its
    signature does not match or the user cancels. A signed file's signer
    is in the result.
    """
    started = time.monotonic()
    source = Path(source)
    output_dir = Path(output_dir)
    total = source.stat().st_size
    on_bytes = (lambda n: progress(min(n, total), total)) if progress else None
    signer: PublicKey | None = None

    with source.open("rb") as fh:
        version = peek_version(fh.read(5))
        fh.seek(0)

        if version == LEGACY_VERSION:
            if not password:
                raise WrongModeError("This file was locked with a password, not a key. Enter its password to open it.")
            target = resolve_target(output_dir / safe_filename(legacy_v1.original_name(source)), overwrite)
            with atomic_file(target) as (_tmp, out):
                size = legacy_v1.decrypt_stream(fh, out, password, on_bytes, cancel)
            kind = KIND_FILE
        else:
            opened = _open_v3(fh, identities) if version in PUBKEY_VERSIONS else _open_v2(fh, password)
            meta = opened.meta
            name = safe_filename(str(meta.get("name", "")))
            reader = DecryptingReader(opened.segments, on_bytes, cancel, opened.hasher, opened.chunk_size)

            def check_signature() -> PublicKey | None:
                if opened.hasher is None:
                    return None
                return _check_signature(reader.signature, opened.raw_header, opened.hasher.digest())

            kind = meta["kind"]
            if kind == KIND_FILE:
                target = resolve_target(output_dir / name, overwrite)
                with atomic_file(target) as (_tmp, out):
                    size = 0
                    while chunk := reader.read(1024 * 1024):
                        out.write(chunk)
                        size += len(chunk)
                    signer = check_signature()  # inside: a bad signature leaves nothing behind
                mtime = meta.get("mtime")
                if isinstance(mtime, (int, float)):
                    try:
                        os.utime(target, (time.time(), float(mtime)))
                    except (OSError, OverflowError, ValueError):
                        pass
            else:
                _check_tar_support()
                with temp_dir_beside(output_dir) as tmp:
                    try:
                        with tarfile.open(fileobj=reader, mode="r|") as tar:
                            tar.extractall(tmp, filter="data")
                    except (tarfile.TarError, OSError, EOFError) as exc:
                        if isinstance(exc, (PermissionError, FileNotFoundError)) or getattr(exc, "errno", None) == 28:
                            raise
                        raise CorruptedFileError("The folder inside this file could not be unpacked safely.") from exc
                    reader.drain()
                    signer = check_signature()
                    top = tmp / name
                    if not top.is_dir():
                        raise CorruptedFileError("The folder inside this file is damaged.")
                    target = unique_path(output_dir / name)
                    os.replace(top, target)
                size = int(meta.get("size", 0)) if isinstance(meta.get("size"), int) else 0

    if progress:
        progress(total, total)
    return DecryptResult(source, target, kind, size, time.monotonic() - started, version, signer)


# --------------------------------------------------------------------------- inspect
def inspect(path: Path) -> FileInfo:
    """Describe an encrypted file without the password."""
    path = Path(path)
    with path.open("rb") as fh:
        version = peek_version(fh.read(5))
        fh.seek(0)
        if version == LEGACY_VERSION:
            _, iterations = legacy_v1.read_header(fh)
            kdf, chunk = f"PBKDF2-HMAC-SHA256, {iterations:,} iterations", None
        elif version in PUBKEY_VERSIONS:
            header, _raw = HeaderV3.read(fh)
            kem = KEM_NAMES.get(header.kem_id, str(header.kem_id))
            size = path.stat().st_size
            return FileInfo(
                path, version, kem, header.chunk_size, size, MODE_PUBLIC_KEY, len(header.recipients), header.signed
            )
        else:
            header = Header.unpack(fh.read(HEADER_SIZE))
            kdf, chunk = header.params.describe(), header.chunk_size
    return FileInfo(path, version, kdf, chunk, path.stat().st_size, signed=version in SIGNED_VERSIONS)


def file_mode(path: Path) -> str | None:
    """MODE_PASSWORD or MODE_PUBLIC_KEY for an encrypted file, None if it is not one."""
    try:
        with Path(path).open("rb") as fh:
            version = peek_version(fh.read(5))
    except (OSError, CryptoError):
        return None
    return MODE_PUBLIC_KEY if version in PUBKEY_VERSIONS else MODE_PASSWORD


__all__ = [
    "DecryptResult",
    "EncryptResult",
    "FileInfo",
    "InvalidFileFormatError",
    "KIND_FILE",
    "KIND_FOLDER",
    "MODE_PASSWORD",
    "MODE_PUBLIC_KEY",
    "decrypt",
    "encrypt_file",
    "encrypt_folder",
    "file_mode",
    "inspect",
    "is_encrypted_file",
]
