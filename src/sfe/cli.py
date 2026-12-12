"""Command-line interface: ``sfe encrypt|decrypt|info``.

Examples::

    sfe encrypt report.pdf photos/            # asks for the password twice
    sfe encrypt --hide-names -o ~/vault *.pdf
    sfe decrypt report.pdf.sfep -o ~/Downloads
    echo "$PW" | sfe decrypt --password-stdin backup.sfep
    sfe info backup.sfep
"""

from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

from sfe import APP_NAME, __version__
from sfe.core import engine, jobs, passwords
from sfe.core.errors import CryptoError
from sfe.core.kdf import SecurityLevel, default_params

EXIT_OK, EXIT_FAILED, EXIT_USAGE, EXIT_CANCELLED = 0, 1, 2, 130


def _human(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def _read_password(args, confirm: bool) -> str:
    if args.password_stdin:
        pw = sys.stdin.readline().rstrip("\r\n")
    else:
        pw = getpass.getpass("Password: ")
        if confirm:
            again = getpass.getpass("Repeat password: ")
            if again != pw:
                raise SystemExit(_fail("The passwords don't match.", EXIT_USAGE))
    if not pw:
        raise SystemExit(_fail("The password is empty.", EXIT_USAGE))
    return pw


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

    pw = _read_password(args, confirm=(mode == jobs.ENCRYPT and not args.password_stdin))
    if mode == jobs.ENCRYPT and not args.allow_weak:
        issues = passwords.policy_issues(pw)
        if issues:
            return _fail(" ".join(issues) + " Use --allow-weak to override.", EXIT_USAGE)

    options = jobs.BatchOptions(
        output_dir=args.output,
        overwrite=args.force,
        hide_names=getattr(args, "hide_names", False),
        params=default_params(SecurityLevel.HIGH if getattr(args, "strong", False) else SecurityLevel.STANDARD),
    )
    bar = _Bar(not args.quiet)

    def on_item(o: jobs.ItemOutcome) -> None:
        bar.done()
        if o.ok:
            if not args.quiet:
                print(f"ok    {o.source} -> {o.destination}")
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
        print(f"  cipher   AES-256-GCM\n  kdf      {info.kdf}\n  size     {_human(info.size_bytes)}")
    return code


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sfe", description=f"{APP_NAME}: encrypt files and folders with a password.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def common(p: argparse.ArgumentParser) -> None:
        p.add_argument("paths", nargs="+", help="files or folders")
        p.add_argument("-o", "--output", type=Path, help="output folder (default: next to each input)")
        p.add_argument("-f", "--force", action="store_true", help="replace existing files instead of renaming")
        p.add_argument("-q", "--quiet", action="store_true", help="only print errors")
        p.add_argument("--password-stdin", action="store_true", help="read the password from the first line of stdin")

    enc = sub.add_parser("encrypt", help="encrypt files or folders (folders become one .sfep file)")
    common(enc)
    enc.add_argument("--hide-names", action="store_true", help="give output files random names")
    enc.add_argument("--strong", action="store_true", help="slower, more memory-hard key derivation (256 MiB)")
    enc.add_argument("--allow-weak", action="store_true", help="accept a password the strength check rejects")

    dec = sub.add_parser("decrypt", help="decrypt .sfep files")
    common(dec)

    info = sub.add_parser("info", help="show how a .sfep file was encrypted (no password needed)")
    info.add_argument("paths", nargs="+")

    gui = sub.add_parser("gui", help="open the desktop app")
    gui.add_argument("paths", nargs="*")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "info":
        return _info(args)
    if args.command == "gui":
        from sfe.gui.app import main as gui_main

        return gui_main([sys.argv[0], *args.paths])
    return _run(jobs.ENCRYPT if args.command == "encrypt" else jobs.DECRYPT, args)


if __name__ == "__main__":
    sys.exit(main())
