"""Read-only support for files made by version 1.x of the app.

Version 1 files use PBKDF2-HMAC-SHA256, a 16-byte key check value and a
SHA-256 of the plaintext in a cleartext header. New files are never
written in this format (the cleartext hash lets anyone confirm whether a
file they already have is the one inside), but existing files must keep
opening.
"""

from __future__ import annotations

import hashlib
import hmac
import struct
from pathlib import Path
from typing import BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from sfe.core.errors import CorruptedFileError, InvalidFileFormatError, OperationCancelledError, WrongPasswordError
from sfe.core.stream import CancelCallback, ProgressCallback

_HEADER = struct.Struct(">4sBI16s4sQ16s32s")
HEADER_SIZE = _HEADER.size  # 85
_CHUNK = 4 * 1024 * 1024
_TAG = 16
_MAX_ITERATIONS = 10_000_000


def read_header(fh: BinaryIO) -> tuple[bytes, int]:
    raw = fh.read(HEADER_SIZE)
    if len(raw) != HEADER_SIZE:
        raise InvalidFileFormatError("The file is too short to be an encrypted file.")
    iterations = _HEADER.unpack(raw)[2]
    if not 1 <= iterations <= _MAX_ITERATIONS:
        raise InvalidFileFormatError("The file header is damaged (bad iteration count).")
    return raw, iterations


def decrypt_stream(
    src: BinaryIO,
    dst: BinaryIO,
    password: bytes,
    progress: ProgressCallback | None = None,
    cancel: CancelCallback | None = None,
) -> int:
    """Decrypt a v1 file from ``src`` (positioned at 0) into ``dst``.

    Returns the number of plaintext bytes written.
    """
    header, _ = read_header(src)
    _, _, iterations, salt, prefix, total, stored_kcv, stored_hash = _HEADER.unpack(header)
    material = PBKDF2HMAC(algorithm=hashes.SHA256(), length=48, salt=salt, iterations=iterations).derive(password)
    key, kcv = material[:32], material[32:]
    if not hmac.compare_digest(kcv, stored_kcv):
        raise WrongPasswordError("The password is incorrect for this file.")

    aead = AESGCM(key)
    digest = hashlib.sha256()
    written = 0
    index = 0
    while True:
        if cancel is not None and cancel():
            raise OperationCancelledError("Cancelled.")
        raw_len = src.read(4)
        if not raw_len:
            break
        if len(raw_len) != 4:
            raise CorruptedFileError("The file is incomplete (it may have been cut off).")
        (length,) = struct.unpack(">I", raw_len)
        if not _TAG < length <= _CHUNK + _TAG:
            raise CorruptedFileError("The file is damaged (invalid segment length).")
        ct = src.read(length)
        if len(ct) != length:
            raise CorruptedFileError("The file is incomplete (it may have been cut off).")
        try:
            pt = aead.decrypt(prefix + index.to_bytes(8, "big"), ct, header)
        except InvalidTag as exc:
            raise CorruptedFileError("The file is damaged or was modified after it was encrypted.") from exc
        dst.write(pt)
        digest.update(pt)
        written += len(pt)
        index += 1
        if progress is not None:
            progress(written)
    if written != total or not hmac.compare_digest(digest.digest(), stored_hash):
        raise CorruptedFileError("The file is incomplete or damaged.")
    return written


def original_name(path: Path) -> str:
    name = path.name
    return name[: -len(".sfep")] if name.lower().endswith(".sfep") and len(name) > 5 else name + ".decrypted"
