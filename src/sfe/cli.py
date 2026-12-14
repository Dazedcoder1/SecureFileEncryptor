"""Command-line interface: ``sfe encrypt|decrypt|info|keys|room|menu|gui``.

Examples::

    sfe encrypt report.pdf photos/            # asks for the password twice
    sfe encrypt --hide-names -o ~/vault *.pdf
    sfe decrypt report.pdf.sfep -o ~/Downloads
    echo "$PW" | sfe decrypt --password-stdin backup.sfep
    sfe info backup.sfep

    sfe keys new "Alice laptop"               # post-quantum key pair
    sfe keys export "Alice laptop" > alice.sfepub
    sfe keys import bob.sfepub
    sfe encrypt --to bob --to me report.pdf   # no password: Bob's or your key opens it
    sfe decrypt report.pdf.sfep               # asks for your key's passphrase

    sfe room send photo.jpg notes.txt         # prints a code for the other device
    sfe room send Trip/                       # a whole folder
    sfe room receive --code 7-guitar-orbit    # join their room and save what they send

    sfe menu add                              # "Encrypt with SFE" in the right-click menu
"""

from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

from sfe import APP_NAME, __version__
from sfe.core import engine, jobs, keys, passwords
from sfe.core.errors import CryptoError, InvalidKeyError
from sfe.core.kdf import SecurityLevel, default_params
from sfe.storage.keyring import Keyring, MyKey

EXIT_OK, EXIT_FAILED, EXIT_USAGE, EXIT_CANCELLED = 0, 1, 2, 130


def _human(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def _read_password(args, confirm: bool, prompt: str = "Password: ", what: str = "password") -> str:
    if getattr(args, "password_stdin", False):
        pw = sys.stdin.readline().rstrip("\r\n")
    else:
        pw = getpass.getpass(prompt)
        if confirm:
            again = getpass.getpass(f"Repeat {what}: ")
            if again != pw:
                raise SystemExit(_fail(f"The {what}s don't match.", EXIT_USAGE))
    if not pw:
        raise SystemExit(_fail(f"The {what} is empty.", EXIT_USAGE))
    return pw


def _resolve_recipient(ring: Keyring, value: str) -> keys.PublicKey:
    """A recipient is a public key file, or the name or fingerprint of a saved key ("me" = your keys)."""
    path = Path(value)
    if path.is_file():
        data = path.read_bytes()
        if keys.is_private_key_file(data):
            return keys.read_key_file_info(data).public
        return keys.PublicKey.from_text(data.decode("utf-8", errors="replace"))
    found = ring.find_contact(value) or ring.find_mine(value)
    if found is None:
        raise InvalidKeyError(f"No saved key or key file called \u201c{value}\u201d. See 'sfe keys list'.")
    return found.public


def _recipients(args) -> tuple[keys.PublicKey, ...]:
    ring = Keyring()
    out: list[keys.PublicKey] = []
    for value in args.to:
        if value.lower() == "me":
            mine = ring.my_keys()
            if not mine:
                raise InvalidKeyError("You have no key yet. Create one with 'sfe keys new NAME'.")
            out += [k.public for k in mine]
        else:
            out.append(_resolve_recipient(ring, value))
    return tuple(out)


def _security_key_client():
    from sfe import security_key

    def ask_pin() -> str | None:
        return getpass.getpass("Security key PIN: ") or None

    def on_touch() -> None:
        print("Touch your security key\u2026", file=sys.stderr)

    return security_key.open_client(ask_pin=ask_pin, on_touch=on_touch)


def _identity_loader(args):
    """Unlock your key(s) the first time a public-key file needs them."""
    ring = Keyring()

    def load_with_security_key() -> list[keys.PrivateKey]:
        from sfe import security_key

        mine = [ring.find_mine(args.key)] if args.key else ring.my_keys()
        ready = [(k, ring.unlock_copy(k)) for k in mine if k is not None]
        ready = [(k, copy) for k, copy in ready if copy is not None]
        if not ready:
            raise InvalidKeyError(
                "None of your keys here opens with a security key. Turn it on with 'sfe keys security-key NAME on'."
            )
        client = _security_key_client()
        return [key.unlock_with(copy, security_key.output_for(client, copy)) for key, copy in ready]

    def load() -> list[keys.PrivateKey]:
        if getattr(args, "security_key", False):
            return load_with_security_key()
        if args.key:
            path = Path(args.key)
            if path.is_file():
                candidates = [(path.name, path.read_bytes())]
            else:
                found = ring.find_mine(args.key)
                if found is None:
                    raise InvalidKeyError(f"You have no key called \u201c{args.key}\u201d. See 'sfe keys list'.")
                candidates = [(found.name, found.path.read_bytes())]
        else:
            candidates = [(k.name, k.path.read_bytes()) for k in ring.my_keys()]
            if not candidates:
                raise InvalidKeyError(
                    "This file was encrypted for a public key, and you have no key here. "
                    "Import your key with 'sfe keys import FILE'."
                )
        unlocked = []
        for name, data in candidates:
            fingerprint = keys.read_key_file_info(data).public.fingerprint
            phrase = _read_password(
                args, False, f"Passphrase for key \u201c{name}\u201d ({fingerprint}): ", "passphrase"
            )
            mine = next((k for k in ring.my_keys() if k.path.read_bytes() == data), None)
            unlocked.append(
                mine.unlock(passwords.to_bytes(phrase)) if mine else keys.unlock(data, passwords.to_bytes(phrase))
            )
        return unlocked

    return jobs.unlock_once(load)


def _signer(args) -> keys.PrivateKey | None:
    """Unlock the key named by --sign (a saved key, or a .sfekey file)."""
    if not getattr(args, "sign", None):
        return None
    ring = Keyring()
    path = Path(args.sign)
    if path.is_file():
        data, mine = path.read_bytes(), None
        if not keys.is_private_key_file(data):
            raise InvalidKeyError("--sign needs one of your keys (a .sfekey file), not a public key.")
    else:
        mine = ring.find_mine(args.sign)
        if mine is None:
            raise InvalidKeyError(f"You have no key called \u201c{args.sign}\u201d to sign with. See 'sfe keys list'.")
        data = mine.path.read_bytes()
    info = keys.read_key_file_info(data)
    phrase = _read_password(
        args, False, f"Passphrase to sign with \u201c{info.name}\u201d ({info.public.fingerprint}): ", "passphrase"
    )
    secret = passwords.to_bytes(phrase)
    return mine.unlock(secret) if mine else keys.unlock(data, secret)


def _describe_signer(ring: Keyring, signer: keys.PublicKey) -> str:
    known = ring.who_signed(signer)
    if known is not None:
        return f"signed by \u201c{known.name}\u201d ({signer.fingerprint})"
    return f"signed by a key you haven't saved ({signer.fingerprint})"


def _fail(message: str, code: int = EXIT_FAILED) -> int:
    print(f"error: {message}", file=sys.stderr)
    return code


class _Bar:
    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled and sys.stderr.isatty()

    def __call__(self, p: jobs.BatchProgress) -> None:
        if not self.enabled:
            return
        width = 28
        filled = int(p.overall_fraction * width)
        speed = f"{_human(p.speed_bps)}/s" if p.speed_bps else ""
        sys.stderr.write(
            f"\r[{'#' * filled}{'.' * (width - filled)}] {p.overall_fraction * 100:5.1f}%  "
            f"{p.item_index}/{p.item_count} {p.item_name[:30]:<30} {speed:>10}"
        )
        sys.stderr.flush()

    def done(self) -> None:
        if self.enabled:
            sys.stderr.write("\r" + " " * 100 + "\r")


def _run(mode: str, args) -> int:
    paths = [Path(p) for p in args.paths]
    missing = [p for p in paths if not p.exists()]
    if missing:
        return _fail(f"not found: {', '.join(str(p) for p in missing)}", EXIT_USAGE)
    if args.output:
        args.output.mkdir(parents=True, exist_ok=True)

    recipients: tuple[keys.PublicKey, ...] = ()
    identities = None
    signer = None
    pw = ""
    try:
        if mode == jobs.ENCRYPT and args.to:
            recipients = _recipients(args)
        elif mode == jobs.DECRYPT:
            modes = {engine.file_mode(p) for p in paths}
            if engine.MODE_PUBLIC_KEY in modes:
                identities = _identity_loader(args)
            if modes - {engine.MODE_PUBLIC_KEY}:
                pw = _read_password(args, confirm=False)
        else:
            pw = _read_password(args, confirm=not args.password_stdin)
            if not args.allow_weak:
                issues = passwords.policy_issues(pw)
                if issues:
                    return _fail(" ".join(issues) + " Use --allow-weak to override.", EXIT_USAGE)
        if mode == jobs.ENCRYPT:
            signer = _signer(args)  # after the password, so stdin holds the password first
    except (CryptoError, OSError) as exc:
        return _fail(jobs.friendly_error(exc), EXIT_USAGE)

    options = jobs.BatchOptions(
        output_dir=args.output,
        overwrite=args.force,
        hide_names=getattr(args, "hide_names", False),
        params=default_params(SecurityLevel.HIGH if getattr(args, "strong", False) else SecurityLevel.STANDARD),
        recipients=recipients,
        identities=identities,
        signer=signer,
    )
    bar = _Bar(not args.quiet)
    ring = Keyring()

    def on_item(o: jobs.ItemOutcome) -> None:
        bar.done()
        if o.ok:
            if not args.quiet:
                print(f"ok    {o.source} -> {o.destination}")
                if o.signer is not None:
                    print(f"      {_describe_signer(ring, o.signer)}")
        else:
            print(f"FAIL  {o.source}: {o.message}", file=sys.stderr)

    try:
        summary = jobs.run_batch(mode, paths, passwords.to_bytes(pw), options, on_progress=bar, on_item=on_item)
    except KeyboardInterrupt:
        bar.done()
        return _fail("cancelled", EXIT_CANCELLED)
    bar.done()
    if not args.quiet:
        print(f"{len(summary.succeeded)} done, {len(summary.failed)} failed in {summary.duration_seconds:.1f}s")
    return EXIT_OK if not summary.failed else EXIT_FAILED


def _info(args) -> int:
    code = EXIT_OK
    for p in args.paths:
        try:
            info = engine.inspect(Path(p))
        except (CryptoError, OSError) as exc:
            print(f"{p}: {jobs.friendly_error(exc)}", file=sys.stderr)
            code = EXIT_FAILED
            continue
        print(f"{p}\n  format   v{info.format_version}{' (legacy)' if info.format_version == 1 else ''}")
        if info.mode == engine.MODE_PUBLIC_KEY:
            n = info.recipients
            print(f"  lock     public key, {n} recipient{'s' if n != 1 else ''}\n  kem      {info.kdf}")
            print(f"  cipher   AES-256-GCM\n  size     {_human(info.size_bytes)}")
        else:
            print(
                f"  lock     password\n  cipher   AES-256-GCM\n  kdf      {info.kdf}\n  size     {_human(info.size_bytes)}"
            )
        if info.signed:
            print("  signed   yes (who signed it shows when the file is opened)")
    return code


# ----------------------------------------------------------------------- keys
def _keys(args) -> int:
    ring = Keyring()
    try:
        return _KEY_COMMANDS[args.keys_command](ring, args)
    except (CryptoError, OSError, UnicodeDecodeError) as exc:
        return _fail(jobs.friendly_error(exc) if not isinstance(exc, UnicodeDecodeError) else "This file is not a key.")


def _keys_list(ring: Keyring, _args) -> int:
    mine, contacts = ring.my_keys(), ring.contacts()
    print("Your keys" + ("" if mine else ": none yet. Create one with 'sfe keys new NAME'."))
    for k in mine:
        extra = "  (opens with a security key)" if ring.unlock_copy(k) is not None else ""
        print(f"  {k.name:<28} {k.fingerprint}{extra}")
    print("Contacts" + ("" if contacts else ": none yet. Add one with 'sfe keys import FILE'."))
    for c in contacts:
        print(f"  {c.name:<28} {c.fingerprint}")
    return EXIT_OK


def _keys_new(ring: Keyring, args) -> int:
    name = keys.clean_name(args.name)
    if not name:
        return _fail("Give the key a name, for example your name and device.", EXIT_USAGE)
    phrase = _read_password(args, not args.password_stdin, "Passphrase for the new key: ", "passphrase")
    if not args.allow_weak:
        issues = passwords.policy_issues(phrase)
        if issues:
            return _fail(" ".join(issues) + " Use --allow-weak to override.", EXIT_USAGE)
    level = SecurityLevel.HIGH if args.strong else SecurityLevel.STANDARD
    key = ring.create(name, passwords.to_bytes(phrase), default_params(level))
    print(f"Created \u201c{key.name}\u201d  {key.fingerprint}")
    print("Share it with: sfe keys export " + (f'"{key.name}"' if " " in key.name else key.name))
    print("There is no way to recover a forgotten passphrase. Back up the key with 'sfe keys backup'.")
    return EXIT_OK


def _find_any(ring: Keyring, query: str):
    found = ring.find_mine(query) or ring.find_contact(query)
    if found is None:
        raise InvalidKeyError(f"No saved key called \u201c{query}\u201d. See 'sfe keys list'.")
    return found


def _keys_export(ring: Keyring, args) -> int:
    found = _find_any(ring, args.name)
    if isinstance(found, MyKey) and not found.public.can_sign:
        # A key imported from a backup learns its signing part when it is first unlocked.
        phrase = _read_password(
            args, False, f"Passphrase for \u201c{found.name}\u201d (to include its signing key): ", "passphrase"
        )
        found.unlock(passwords.to_bytes(phrase))
        found = ring.find_mine(found.id) or found
    text = found.public.to_text()
    if args.output:
        args.output.write_text(text, encoding="utf-8")
        print(f"Saved the public key to {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return EXIT_OK


def _keys_backup(ring: Keyring, args) -> int:
    key = ring.find_mine(args.name)
    if key is None:
        return _fail(f"You have no key called \u201c{args.name}\u201d.")
    if args.output.exists() and not args.force:
        return _fail(f"{args.output} already exists. Use --force to replace it.", EXIT_USAGE)
    args.output.write_bytes(key.path.read_bytes())
    print(f"Saved an encrypted copy of \u201c{key.name}\u201d to {args.output}. It opens only with its passphrase.")
    return EXIT_OK


def _keys_import(ring: Keyring, args) -> int:
    code = EXIT_OK
    for p in args.files:
        try:
            if str(p) == "-":
                item = ring.add_contact(sys.stdin.read(), args.name)
            else:
                data = Path(p).read_bytes()
                item = (
                    ring.import_private(data)
                    if keys.is_private_key_file(data)
                    else ring.add_contact(data.decode("utf-8"), args.name)
                )
        except (CryptoError, OSError, UnicodeDecodeError) as exc:
            print(
                f"{p}: {jobs.friendly_error(exc) if not isinstance(exc, UnicodeDecodeError) else 'not a key'}",
                file=sys.stderr,
            )
            code = EXIT_FAILED
            continue
        kind = "your key" if hasattr(item, "info") else "contact"
        print(f"Added {kind} \u201c{item.name}\u201d  {item.fingerprint}")
    return code


def _keys_delete(ring: Keyring, args) -> int:
    item = _find_any(ring, args.name)
    mine = hasattr(item, "info")
    if not args.yes:
        what = "your private key" if mine else "the contact"
        return _fail(
            f"This deletes {what} \u201c{item.name}\u201d ({item.fingerprint}). Add --yes to confirm."
            + (" Files encrypted for it can never be opened again without a backup." if mine else ""),
            EXIT_USAGE,
        )
    (ring.delete_mine if mine else ring.remove_contact)(item.id)
    print(f"Deleted \u201c{item.name}\u201d.")
    return EXIT_OK


def _keys_security_key(ring: Keyring, args) -> int:
    from sfe import security_key
    from sfe.core import unlock

    key = ring.find_mine(args.name)
    if key is None:
        return _fail(f"You have no key called \u201c{args.name}\u201d.")
    if args.state == "off":
        ring.remove_unlock_copy(key)
        print(f"\u201c{key.name}\u201d no longer opens with a security key. Its passphrase still does.")
        return EXIT_OK
    phrase = _read_password(args, False, f"Passphrase for \u201c{key.name}\u201d ({key.fingerprint}): ", "passphrase")
    private = key.unlock(passwords.to_bytes(phrase))
    client = _security_key_client()
    credential, output = security_key.create(client, key.info.public.id, key.name)
    ring.set_unlock_copy(key, unlock.seal(output, private.seed, key.info.public.id, credential, unlock.SECURITY_KEY))
    print(f"\u201c{key.name}\u201d now opens with your security key on this computer: sfe decrypt --security-key FILE")
    print("Its passphrase still works too.")
    return EXIT_OK


_KEY_COMMANDS = {
    "security-key": _keys_security_key,
    "list": _keys_list,
    "new": _keys_new,
    "export": _keys_export,
    "backup": _keys_backup,
    "import": _keys_import,
    "delete": _keys_delete,
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sfe", description=f"{APP_NAME}: encrypt files and folders with a password or a post-quantum public key."
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def common(p: argparse.ArgumentParser) -> None:
        p.add_argument("paths", nargs="+", help="files or folders")
        p.add_argument("-o", "--output", type=Path, help="output folder (default: next to each input)")
        p.add_argument("-f", "--force", action="store_true", help="replace existing files instead of renaming")
        p.add_argument("-q", "--quiet", action="store_true", help="only print errors")
        p.add_argument(
            "--password-stdin",
            action="store_true",
            help="read the password from stdin (and key passphrases, one per line, after it)",
        )

    enc = sub.add_parser("encrypt", help="encrypt files or folders (folders become one .sfep file)")
    common(enc)
    enc.add_argument(
        "--to",
        action="append",
        default=[],
        metavar="KEY",
        help="encrypt for a public key instead of a password: a saved key's name or fingerprint, "
        "a .sfepub file, or 'me' for your own keys (repeat for several people)",
    )
    enc.add_argument(
        "--sign",
        metavar="KEY",
        help="sign the files with one of your keys (name, fingerprint or .sfekey file), "
        "so people who open them see they came from you",
    )
    enc.add_argument("--hide-names", action="store_true", help="give output files random names")
    enc.add_argument("--strong", action="store_true", help="slower, more memory-hard key derivation (256 MiB)")
    enc.add_argument("--allow-weak", action="store_true", help="accept a password the strength check rejects")

    dec = sub.add_parser("decrypt", help="decrypt .sfep files")
    common(dec)
    dec.add_argument("--key", help="for public-key files: which of your keys to use (default: try them all)")
    dec.add_argument(
        "--security-key",
        action="store_true",
        help="open your key with its security key instead of the passphrase (see 'sfe keys security-key')",
    )

    info = sub.add_parser("info", help="show how a .sfep file was encrypted (no password needed)")
    info.add_argument("paths", nargs="+")

    kp = sub.add_parser("keys", help="post-quantum key pairs for sharing files without a password")
    ksub = kp.add_subparsers(dest="keys_command", required=True)
    ksub.add_parser("list", help="show your keys and contacts")
    k = ksub.add_parser("new", help="create a key pair (ML-KEM-768 + X25519)")
    k.add_argument("name", help="a name people will recognise, e.g. 'Alice laptop'")
    k.add_argument("--strong", action="store_true", help="slower, more memory-hard passphrase protection")
    k.add_argument("--allow-weak", action="store_true", help="accept a passphrase the strength check rejects")
    k.add_argument("--password-stdin", action="store_true", help="read the passphrase from stdin")
    k = ksub.add_parser("export", help="print a public key to share (yours or a contact's)")
    k.add_argument("name")
    k.add_argument("-o", "--output", type=Path, help="save to a file instead of printing")
    k = ksub.add_parser("backup", help="save an encrypted copy of one of your private keys")
    k.add_argument("name")
    k.add_argument("-o", "--output", type=Path, required=True)
    k.add_argument("-f", "--force", action="store_true", help="replace an existing file")
    k = ksub.add_parser("import", help="add public keys (contacts) or .sfekey backups ('-' reads stdin)")
    k.add_argument("files", nargs="+")
    k.add_argument("--name", help="name for an imported public key (overrides the one in the file)")
    k = ksub.add_parser(
        "security-key", help="open one of your keys with a FIDO2 security key on this computer (passphrase still works)"
    )
    k.add_argument("name")
    k.add_argument("state", choices=["on", "off"])
    k.add_argument("--password-stdin", action="store_true", help="read the passphrase from stdin")
    k = ksub.add_parser("delete", help="delete one of your keys or a contact")
    k.add_argument("name")
    k.add_argument("--yes", action="store_true", help="confirm")

    rp = sub.add_parser(
        "room",
        help="send files to another device with a short code (end-to-end encrypted, through the room relay)",
        description="Send files between two devices with a room code like 7-guitar-orbit. One side starts "
        "the room and gets the code; the other joins with --code. Files are encrypted between the two devices: "
        "the relay in the middle can't read them.",
    )
    rsub = rp.add_subparsers(dest="room_command", required=True)

    def room_common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--code", help="join the other device's room instead of starting one")
        p.add_argument("--relay", metavar="URL", help="room relay to use (default: $SFE_RELAY_URL or the project's)")
        p.add_argument("-q", "--quiet", action="store_true", help="only print the code, results and errors")

    r = rsub.add_parser("send", help="send files and folders")
    r.add_argument("files", nargs="+", type=Path, metavar="FILE_OR_FOLDER")
    room_common(r)
    r = rsub.add_parser("receive", help="receive files")
    r.add_argument("-o", "--output", type=Path, help="folder for received files (default: Downloads)")
    r.add_argument("-y", "--yes", action="store_true", help="accept the files without asking")
    r.add_argument(
        "--discard-unfinished",
        action="store_true",
        help="delete what's kept from transfers that stopped part way, instead of continuing them",
    )
    room_common(r)

    mp = sub.add_parser(
        "menu",
        help='add "Encrypt with SFE" and "Decrypt with SFE" to your file manager\'s right-click menu',
        description="Adds right-click menu items for your user only: Explorer on Windows, Quick Actions in "
        "Finder on macOS, and Files (Nautilus), Nemo, Caja and Dolphin on Linux. They open the app with the "
        "files in its list; nothing is encrypted until you press the button.",
    )
    mp.add_argument("action", choices=["add", "remove", "status"])

    gui = sub.add_parser("gui", help="open the desktop app")
    how = gui.add_mutually_exclusive_group()
    how.add_argument("--encrypt", action="store_true", help="put the files in the Encrypt list")
    how.add_argument("--decrypt", action="store_true", help="put the files in the Decrypt list")
    gui.add_argument("paths", nargs="*")
    return parser


def _menu(action: str) -> int:
    from sfe import menus

    try:
        if action == "add":
            places = menus.add()
            print("Added the right-click menu items:")
        elif action == "remove":
            places = menus.remove()
            print("Removed the right-click menu items:" if places else "There were no menu items to remove.")
        else:
            places = menus.installed()
            print("Right-click menu items are added:" if places else "Right-click menu items are not added.")
    except (OSError, menus.MenuError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    for place in places:
        print(f"  {place}")
    if action == "add" and sys.platform.startswith("linux"):
        print("Restart your file manager if they don't show yet (for Files: nautilus -q).")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "info":
        return _info(args)
    if args.command == "keys":
        return _keys(args)
    if args.command == "room":
        from sfe.rooms import cli as room_cli

        if args.room_command == "send":
            return room_cli.send(args.files, args.code, args.relay, args.quiet)
        return room_cli.receive(args.code, args.output, args.relay, args.yes, args.quiet, args.discard_unfinished)
    if args.command == "menu":
        return _menu(args.action)
    if args.command == "gui":
        from sfe.gui.app import main as gui_main

        flags = ["--encrypt"] if args.encrypt else ["--decrypt"] if args.decrypt else []
        return gui_main([sys.argv[0], *flags, "--", *args.paths])
    return _run(jobs.ENCRYPT if args.command == "encrypt" else jobs.DECRYPT, args)


if __name__ == "__main__":
    sys.exit(main())
