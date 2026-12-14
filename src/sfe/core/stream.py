"""Segment-level streaming encryption (the STREAM construction over AES-GCM).

``SegmentWriter``/``SegmentReader`` deal in whole segments.
``EncryptingWriter``/``DecryptingReader`` wrap them as file-like objects
so callers can stream arbitrary data, for example a tar archive, through
encryption without ever holding a whole file in memory.
"""

from __future__ import annotations

import io
from collections.abc import Callable
from typing import BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from sfe.core.errors import CorruptedFileError, OperationCancelledError
from sfe.core.format import MAX_METADATA_SIZE, NONCE_PREFIX_SIZE, TAG_SIZE

ProgressCallback = Callable[[int], None]  # plaintext bytes so far
CancelCallback = Callable[[], bool]

_MAX_SEGMENTS = (1 << 32) - 1


def _nonce(prefix: bytes, counter: int, final: bool) -> bytes:
    return prefix + counter.to_bytes(4, "big") + (b"\x01" if final else b"\x00")


class SegmentWriter:
    """Writes length-prefixed AES-GCM segments with STREAM nonces."""

    def __init__(self, fh: BinaryIO, key: bytes, nonce_prefix: bytes, aad: bytes) -> None:
        if len(nonce_prefix) != NONCE_PREFIX_SIZE:
            raise ValueError("bad nonce prefix size")
        self._fh = fh
        self._aead = AESGCM(key)
        self._prefix = nonce_prefix
        self._aad = aad
        self._counter = 0
        self._finished = False

    def write_segment(self, data: bytes, final: bool) -> None:
        if self._finished:
            raise RuntimeError("stream already finished")
        if self._counter >= _MAX_SEGMENTS:
            raise CorruptedFileError("The file is too large for this format.")
        ct = self._aead.encrypt(_nonce(self._prefix, self._counter, final), data, self._aad)
        self._fh.write(len(ct).to_bytes(4, "big"))
        self._fh.write(ct)
        self._counter += 1
        self._finished = final


class SegmentReader:
    """Reads and authenticates segments written by :class:`SegmentWriter`.

    A segment is treated as final exactly when nothing follows it in the
    file. A truncated file therefore ends on a segment whose tag was made
    with the "not final" flag, and extra data appended after the real
    final segment makes that segment authenticate as "not final": both
    fail authentication.
    """

    def __init__(self, fh: BinaryIO, key: bytes, nonce_prefix: bytes, aad: bytes, max_segment: int) -> None:
        self._fh = fh
        self._aead = AESGCM(key)
        self._prefix = nonce_prefix
        self._aad = aad
        self._max = max_segment + TAG_SIZE
        self._counter = 0
        self._pending = b""  # one byte read ahead to detect EOF
        self.finished = False

    def _read_exact(self, n: int) -> bytes:
        data = self._pending + self._fh.read(n - len(self._pending)) if n else b""
        self._pending = b""
        if len(data) != n:
            raise CorruptedFileError("The file is incomplete (it may have been cut off).")
        return data

    def read_segment(self, max_size: int | None = None) -> tuple[bytes, bool]:
        if self.finished:
            raise CorruptedFileError("Unexpected data after the end of the encrypted content.")
        if not self._pending:
            self._pending = self._fh.read(1)
            if not self._pending:
                raise CorruptedFileError("The file is incomplete (it may have been cut off).")
        length = int.from_bytes(self._read_exact(4), "big")
        limit = (max_size + TAG_SIZE) if max_size is not None else self._max
        if not TAG_SIZE <= length <= limit:
            raise CorruptedFileError("The file is damaged (invalid segment length).")
        ct = self._read_exact(length)
        self._pending = self._fh.read(1)
        final = not self._pending
        try:
            pt = self._aead.decrypt(_nonce(self._prefix, self._counter, final), ct, self._aad)
        except InvalidTag as exc:
            raise CorruptedFileError("The file is damaged or was modified after it was encrypted.") from exc
        self._counter += 1
        self.finished = final
        return pt, final

    def read_metadata(self) -> bytes:
        data, final = self.read_segment(MAX_METADATA_SIZE)
        if final:
            raise CorruptedFileError("The file is damaged (no content after the metadata).")
        return data


class EncryptingWriter(io.RawIOBase):
    """Writable file object: buffers plaintext and emits full segments.

    One chunk is always held back until :meth:`finish`, because only then
    do we know which segment is the final one.
    """

    def __init__(
        self,
        segments: SegmentWriter,
        chunk_size: int,
        progress: ProgressCallback | None = None,
        cancel: CancelCallback | None = None,
        hasher=None,
    ) -> None:
        super().__init__()
        self._segments = segments
        self._chunk = chunk_size
        self._buf = bytearray()
        self._progress = progress
        self._cancel = cancel
        self._hasher = hasher  # sees all plaintext, for signed files
        self.bytes_written = 0

    def writable(self) -> bool:
        return True

    def write(self, data) -> int:  # type: ignore[override]
        if self._cancel is not None and self._cancel():
            raise OperationCancelledError("Cancelled.")
        view = memoryview(data)
        if self._hasher is not None:
            self._hasher.update(view)
        self._buf += view
        while len(self._buf) > self._chunk:
            self._segments.write_segment(bytes(self._buf[: self._chunk]), final=False)
            del self._buf[: self._chunk]
        self.bytes_written += len(view)
        if self._progress is not None:
            self._progress(self.bytes_written)
        return len(view)

    def finish(self, final: bool = True) -> None:
        """Write the last content segment. Signed files pass ``final=False``: their signature comes after it."""
        self._segments.write_segment(bytes(self._buf), final=final)
        self._buf.clear()


class DecryptingReader(io.RawIOBase):
    """Readable file object over the payload segments of a file.

    For a signed file (``hasher`` given) the final segment is the
    signature segment, not content: it is kept in :attr:`signature` and
    the content is fed to ``hasher`` as it is read.
    """

    def __init__(
        self,
        segments: SegmentReader,
        progress: ProgressCallback | None = None,
        cancel: CancelCallback | None = None,
        hasher=None,
        chunk_size: int | None = None,
    ) -> None:
        super().__init__()
        self._segments = segments
        self._buf = b""
        self._pos = 0
        self._progress = progress
        self._cancel = cancel
        self._hasher = hasher
        self._chunk = chunk_size
        self._content_segments = 0
        self.signature: bytes | None = None
        self.bytes_read = 0

    def readable(self) -> bool:
        return True

    def _fill(self) -> bool:
        if self._segments.finished:
            return False
        if self._cancel is not None and self._cancel():
            raise OperationCancelledError("Cancelled.")
        data, final = self._segments.read_segment()
        if self._hasher is not None:
            if final:
                if self._content_segments == 0:
                    raise CorruptedFileError("The file is damaged (no content before the signature).")
                self.signature = data
                self._buf, self._pos = b"", 0
                return False
            if self._chunk is not None and len(data) > self._chunk:
                raise CorruptedFileError("The file is damaged (invalid segment length).")
            self._content_segments += 1
            self._hasher.update(data)
        self._buf = data
        self._pos = 0
        self.bytes_read += len(self._buf)
        if self._progress is not None:
            self._progress(self.bytes_read)
        return True

    def readinto(self, target) -> int:  # type: ignore[override]
        while self._pos >= len(self._buf):
            if not self._fill():
                return 0
        n = min(len(target), len(self._buf) - self._pos)
        target[:n] = self._buf[self._pos : self._pos + n]
        self._pos += n
        return n

    def drain(self) -> None:
        """Read and authenticate everything that is left, up to the final segment."""
        while self._fill():
            pass
