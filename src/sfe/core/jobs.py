"""Batch planning and running, shared by the GUI worker and the CLI."""

from __future__ import annotations

import errno
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

from sfe.core import engine
from sfe.core.errors import CryptoError, OperationCancelledError
from sfe.core.kdf import KdfParams
from sfe.core.keys import PrivateKey, PublicKey
from sfe.core.paths import encrypted_name, resolve_target
from sfe.i18n import N_

ENCRYPT = "encrypt"
DECRYPT = "decrypt"


@dataclass(frozen=True)
class BatchOptions:
    output_dir: Path | None = None  # None: next to each source
    overwrite: bool = False  # False: "name (1).ext" instead of replacing
    hide_names: bool = False  # encrypt only: random output names
    params: KdfParams | None = None  # encrypt only: KDF cost
    recipients: tuple[PublicKey, ...] = ()  # encrypt only: public keys instead of a password
    identities: engine.Identities | None = None  # decrypt only: private keys for public-key files
    # encrypt only: sign every file with this key (or a function that unlocks it, called once per file)
    signer: PrivateKey | Callable[[], PrivateKey] | None = None


def unlock_once(load: Callable[[], list[PrivateKey]]) -> Callable[[], list[PrivateKey]]:
    """Wrap a key loader so it runs at most once (a wrong passphrase is reported for every file, asked once)."""
    state: dict[str, object] = {}

    def run() -> list[PrivateKey]:
        if "error" in state:
            raise state["error"]  # type: ignore[misc]
        if "keys" not in state:
            try:
                state["keys"] = load()
            except CryptoError as exc:
                state["error"] = exc
                raise
        return state["keys"]  # type: ignore[return-value]

    return run


@dataclass(frozen=True)
class BatchProgress:
    item_index: int  # 1-based
    item_count: int
    item_name: str
    item_fraction: float  # 0..1 for the current item
    overall_fraction: float  # 0..1 for the batch (weighted by size)
    speed_bps: float
    eta_seconds: float | None


@dataclass(frozen=True)
class ItemOutcome:
    source: Path
    ok: bool
    destination: Path | None = None
    kind: str = engine.KIND_FILE
    size_bytes: int = 0
    message: str = ""
    legacy_format: bool = False
    signer: PublicKey | None = None  # decrypt: who signed the file (checked)


@dataclass
class BatchSummary:
    outcomes: list[ItemOutcome] = field(default_factory=list)
    cancelled: bool = False
    duration_seconds: float = 0.0

    @property
    def succeeded(self) -> list[ItemOutcome]:
        return [o for o in self.outcomes if o.ok]

    @property
    def failed(self) -> list[ItemOutcome]:
        return [o for o in self.outcomes if not o.ok]


def _size(path: Path) -> int:
    try:
        if path.is_dir():
            return sum(p.stat().st_size for p in path.rglob("*") if p.is_file() and not p.is_symlink())
        return path.stat().st_size
    except OSError:
        return 0


def friendly_error(exc: BaseException) -> str:
    """Turn an exception into one short sentence for the user."""
    if isinstance(exc, CryptoError):
        return str(exc)
    if isinstance(exc, PermissionError):
        return N_("Permission denied. Check that you can read the file and write to the output folder.")
    if isinstance(exc, FileNotFoundError):
        return N_("The file was not found. It may have been moved or deleted.")
    if isinstance(exc, IsADirectoryError):
        return N_("A folder is in the way of the output file.")
    if isinstance(exc, OSError) and exc.errno == errno.ENOSPC:
        return N_("The disk is full. Free some space and try again.")
    if isinstance(exc, OSError):
        return N_("A file system error occurred ({reason}).").format(reason=exc.strerror or exc.__class__.__name__)
    return N_("An unexpected error occurred.")


def dedupe(paths: Iterable[Path]) -> list[Path]:
    seen: set[Path] = set()
    out = []
    for p in paths:
        key = Path(p).resolve()
        if key not in seen:
            seen.add(key)
            out.append(Path(p))
    return out


def run_batch(
    mode: str,
    paths: Iterable[Path],
    password: bytes,
    options: BatchOptions = BatchOptions(),
    *,
    on_progress: Callable[[BatchProgress], None] | None = None,
    on_item: Callable[[ItemOutcome], None] | None = None,
    is_cancelled: Callable[[], bool] = lambda: False,
) -> BatchSummary:
    """Encrypt or decrypt every path. One failure never stops the batch.

    ``password`` may be empty when encrypting to ``options.recipients`` or
    when every file to decrypt is a public-key file.
    """
    if mode not in (ENCRYPT, DECRYPT):
        raise ValueError(mode)
    items = dedupe(paths)
    sizes = [_size(p) for p in items]
    grand_total = max(sum(sizes), 1)
    summary = BatchSummary()
    started = time.monotonic()
    done_before = 0

    for index, (source, size) in enumerate(zip(items, sizes, strict=False), start=1):
        if is_cancelled():
            summary.cancelled = True
            break

        def progress(done: int, total: int, _index=index, _source=source, _size=size, _before=done_before) -> None:
            if on_progress is None:
                return
            fraction = done / total if total else 1.0
            overall_bytes = _before + fraction * _size
            elapsed = time.monotonic() - started
            speed = overall_bytes / elapsed if elapsed > 0.2 else 0.0
            eta = (grand_total - overall_bytes) / speed if speed > 0 else None
            on_progress(
                BatchProgress(
                    _index, len(items), _source.name, fraction, min(overall_bytes / grand_total, 1.0), speed, eta
                )
            )

        try:
            outcome = _run_one(mode, source, password, options, progress, is_cancelled)
        except OperationCancelledError:
            summary.cancelled = True
            break
        except (CryptoError, OSError, ValueError) as exc:
            outcome = ItemOutcome(source, False, message=friendly_error(exc))
        summary.outcomes.append(outcome)
        if on_item is not None:
            on_item(outcome)
        done_before += size

    summary.duration_seconds = time.monotonic() - started
    return summary


def _run_one(mode, source: Path, password: bytes, options: BatchOptions, progress, cancel) -> ItemOutcome:
    out_dir = options.output_dir if options.output_dir is not None else source.parent
    if mode == ENCRYPT:
        signer = options.signer() if callable(options.signer) else options.signer
        target = resolve_target(out_dir / encrypted_name(source, options.hide_names), options.overwrite)
        fn = engine.encrypt_folder if source.is_dir() else engine.encrypt_file
        if options.recipients:
            result = fn(
                source,
                target,
                recipients=options.recipients,
                progress=progress,
                cancel=cancel,
                signer=signer,
            )
        else:
            result = fn(
                source, target, password, params=options.params, progress=progress, cancel=cancel, signer=signer
            )
        return ItemOutcome(source, True, result.destination, result.kind, result.size_bytes)
    if source.is_dir():
        raise CryptoError("Pick the encrypted .sfep file, not a folder.")
    if not engine.is_encrypted_file(source):
        raise CryptoError("This is not a file encrypted by Secure File Encryptor.")
    result = engine.decrypt(
        source,
        out_dir,
        password or None,
        identities=options.identities,
        overwrite=options.overwrite,
        progress=progress,
        cancel=cancel,
    )
    return ItemOutcome(
        source,
        True,
        result.destination,
        result.kind,
        result.size_bytes,
        legacy_format=result.format_version == 1,
        signer=result.signer,
    )
