"""``sfe room send FILE_OR_FOLDER...`` and ``sfe room receive``.

Either side can start the room (and print a code) or join one with ``--code``.
Files are end-to-end encrypted between the two devices; the relay in the
middle only passes on frames it cannot read. If a room closes part way, the
receiver keeps what arrived for 24 hours, and sending the same files again
continues where it stopped.
"""

from __future__ import annotations

import queue
import sys
from pathlib import Path

from sfe.rooms import relay_url
from sfe.rooms.code import CodeError
from sfe.rooms.files import collect, default_folder, discard_unfinished, save_to, unfinished
from sfe.rooms.relay import Connector, websocket_connector
from sfe.rooms.session import (
    Listener,
    Offer,
    Outgoing,
    Progress,
    ReceivedFile,
    RoomSession,
    SendResult,
    State,
)

EXIT_OK, EXIT_FAILED, EXIT_USAGE, EXIT_CANCELLED = 0, 1, 2, 130

# Tests swap this for an in-memory relay.
connector: Connector = websocket_connector


def _human(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def _err(message: str) -> None:
    print(f"error: {message}", file=sys.stderr)


class _Events(Listener):
    """Passes what happens in the room to the main thread, and draws progress."""

    def __init__(self, quiet: bool) -> None:
        self.q: queue.Queue[tuple] = queue.Queue()
        self.bar = not quiet and sys.stderr.isatty()

    def on_state(self, state: State, error: str | None, message: str | None) -> None:
        self.q.put(("state", state, error, message))

    def on_offer(self, offer: Offer) -> None:
        self.q.put(("offer", offer))

    def on_file(self, file: ReceivedFile) -> None:
        self.q.put(("file", file))

    def on_received(self, offer_id: int) -> None:
        self.q.put(("received", offer_id))

    def on_cancelled(self, incoming: bool, offer_id: int) -> None:
        self.q.put(("cancelled", incoming))

    def on_save_failed(self, offer_id: int, message: str) -> None:
        self.q.put(("save-failed", message))

    def on_changed(self, incoming: bool, offer_id: int, names: list[str]) -> None:
        for name in names:
            print(f"{name} changed since last time. Send it again.", file=sys.stderr)

    def on_progress(self, p: Progress) -> None:
        if not self.bar or not p.total:
            return
        width = 28
        frac = min(1.0, p.done / p.total)
        filled = int(frac * width)
        verb = "Receiving" if p.incoming else "Sending"
        sys.stderr.write(f"\r{verb} [{'#' * filled}{'.' * (width - filled)}] {frac * 100:5.1f}%  {_human(p.done)}")
        if p.finished:
            sys.stderr.write("\r" + " " * 70 + "\r")
        sys.stderr.flush()


def _open(session: RoomSession, events: _Events, code: str | None, quiet: bool) -> int | None:
    """Start or join the room and wait for the other device. None when connected, else an exit code."""
    if code:
        try:
            session.join(code)
        except CodeError as e:
            _err(str(e))
            return EXIT_USAGE
    else:
        made = session.host()
        if made:
            print(f"Room code: {made}")
            if not quiet:
                print(
                    "On the other device, open Rooms in Secure File Encryptor (app or website) and type this code.",
                    file=sys.stderr,
                )
                print("Waiting for them to join…", file=sys.stderr)
            sys.stdout.flush()
    while True:
        kind, *rest = events.q.get()
        if kind != "state":
            continue
        state, _error, message = rest
        if state == State.CONNECTED:
            if not quiet:
                print("Connected. The code matched on both devices.", file=sys.stderr)
            return None
        if state == State.CLOSED:
            _err(message or "The room closed.")
            return EXIT_FAILED


def _leave(session: RoomSession) -> None:
    session.close()
    session.wait_closed(5)


def _closed_message(events: _Events, fallback: str) -> str:
    """The reason the room closed, if it has."""
    while not events.q.empty():
        kind, *rest = events.q.get_nowait()
        if kind == "state" and rest[0] == State.CLOSED and rest[2]:
            return rest[2]
    return fallback


def send(paths: list[Path], code: str | None, relay: str | None, quiet: bool) -> int:
    missing = [p for p in paths if not p.exists()]
    if missing:
        _err(f"not found: {', '.join(str(p) for p in missing)}")
        return EXIT_USAGE
    try:
        picked = collect(paths)
    except (OSError, ValueError) as e:
        _err(str(e))
        return EXIT_USAGE
    files: list[Outgoing] = picked.files
    if not quiet:
        for p in picked.skipped:
            print(f"skip  {p} (not a plain file)", file=sys.stderr)
    if not files:
        _err("No files to send: the folder is empty." if any(p.is_dir() for p in paths) else "No files to send.")
        return EXIT_USAGE
    events = _Events(quiet)

    def refuse(_meta):
        raise OSError("This side only sends.")

    session = RoomSession(relay_url(relay), events, refuse, connector=connector, app="cli")
    # This side only sends: an offer from the other device is declined.
    events.on_offer = lambda offer: session.decline(offer.id)  # type: ignore[method-assign]
    try:
        code_exit = _open(session, events, code, quiet)
        if code_exit is not None:
            return code_exit
        total = sum(f.size for f in files)
        if not quiet:
            n = len(files)
            print(f"Offering {n} file{'s' if n != 1 else ''} ({_human(total)})…", file=sys.stderr)
        try:
            result = session.send(files)
        except (OSError, ValueError) as e:
            _err(str(e))
            return EXIT_FAILED
        if result == SendResult.SENT:
            if not quiet:
                print("Sent. The other device has everything.")
            return EXIT_OK
        if result == SendResult.DECLINED:
            _err("The other device declined the files.")
            return EXIT_FAILED
        _err(_closed_message(events, "The transfer was cancelled."))
        return EXIT_FAILED
    except KeyboardInterrupt:
        _err("cancelled")
        return EXIT_CANCELLED
    finally:
        _leave(session)


def _ask(offer: Offer) -> bool:
    n = len(offer.files)
    print(f"The other device wants to send {n} file{'s' if n != 1 else ''} ({_human(offer.total)}):", file=sys.stderr)
    for f in offer.files[:20]:
        print(f"  {'/'.join((*f.folders, f.name))}  {_human(f.size)}", file=sys.stderr)
    if n > 20:
        print(f"  …and {n - 20} more", file=sys.stderr)
    if not sys.stdin.isatty():
        print("Not accepted: add --yes to accept without asking.", file=sys.stderr)
        return False
    try:
        answer = input("Accept? [y/N] ").strip().lower()
    except EOFError:
        return False
    return answer in ("y", "yes")


def receive(
    code: str | None, folder: Path | None, relay: str | None, yes: bool, quiet: bool, discard: bool = False
) -> int:
    folder = (folder or default_folder()).expanduser()
    try:
        folder.mkdir(parents=True, exist_ok=True)
        if discard:
            discard_unfinished(folder)
        left = unfinished(folder)
    except OSError as e:
        _err(f"Can't use the folder {folder}: {e.strerror or e}")
        return EXIT_USAGE
    if left and not quiet:
        print(
            f"{left.arrived} of {left.files} files from a transfer that stopped part way are here "
            f"({_human(left.saved)} of {_human(left.size)}). If the same files are sent again, they continue. "
            "To delete what arrived instead, add --discard-unfinished.",
            file=sys.stderr,
        )
    events = _Events(quiet)
    session = RoomSession(relay_url(relay), events, save_to(folder), connector=connector, app="cli")
    try:
        code_exit = _open(session, events, code, quiet)
        if code_exit is not None:
            return code_exit
        if not quiet:
            print(f"Received files go to {folder}", file=sys.stderr)
        saved: list[Path] = []
        while True:
            kind, *rest = events.q.get()
            if kind == "offer":
                offer: Offer = rest[0]
                if yes or _ask(offer):
                    session.accept(offer.id)
                else:
                    session.decline(offer.id)
                    _err("Declined.")
                    return EXIT_FAILED
            elif kind == "file":
                file: ReceivedFile = rest[0]
                saved.append(file.result)
                if not quiet:
                    print(f"ok    {file.result}")
            elif kind == "received":
                if not quiet:
                    print(f"Received {len(saved)} file{'s' if len(saved) != 1 else ''}.")
                return EXIT_OK
            elif kind == "cancelled":
                _err("The other device stopped sending. Unfinished files were removed.")
                return EXIT_FAILED
            elif kind == "save-failed":
                _err(f"Couldn't save a file: {rest[0]}")
                return EXIT_FAILED
            elif kind == "state" and rest[0] == State.CLOSED:
                _err(rest[2] or "The room closed.")
                if session.protocol >= 2 and unfinished(folder):
                    print("What arrived is kept for 24 hours: send the same files again to continue.", file=sys.stderr)
                return EXIT_FAILED
    except KeyboardInterrupt:
        _err("cancelled")
        return EXIT_CANCELLED
    finally:
        _leave(session)
