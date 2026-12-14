"""Right-click menus, the CLI/app split in ``python -m sfe`` and one-window forwarding."""

import plistlib
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from sfe import menus
from sfe.__main__ import COMMANDS, wants_cli
from sfe.cli import build_parser

CMD = ["/opt/My Apps/SecureFileEncryptor"]


def test_commands_match_the_cli():
    sub = next(a for a in build_parser()._actions if a.dest == "command")
    assert set(sub.choices) == COMMANDS


@pytest.mark.parametrize(
    ("args", "cli"),
    [
        ([], False),
        (["C:\\Users\\me\\report.pdf.sfep"], False),
        (["/home/me/photo.jpg", "/home/me/b.txt"], False),
        (["encrypt", "a.txt"], True),
        (["gui", "--encrypt", "--", "a.txt"], True),
        (["menu", "add"], True),
        (["--version"], True),
        (["-h"], True),
    ],
)
def test_plain_paths_open_the_app(args, cli):
    assert wants_cli(args) is cli


def test_gui_arguments():
    pytest.importorskip("PySide6")
    from sfe.gui.app import parse_args

    assert parse_args([]) == (None, [])
    mode, paths = parse_args(["--encrypt", "--", "a.txt", "-odd name.txt"])
    assert mode == "encrypt"
    assert paths == [Path("a.txt").absolute(), Path("-odd name.txt").absolute()]
    assert parse_args(["--decrypt", "/x/y.sfep"]) == ("decrypt", [Path("/x/y.sfep").absolute()])
    assert parse_args(["/x/y.sfep"]) == (None, [Path("/x/y.sfep").absolute()])


def test_cli_gui_passes_the_mode(monkeypatch):
    pytest.importorskip("PySide6")
    import sfe.gui.app as app
    from sfe.cli import main

    seen = []
    monkeypatch.setattr(app, "main", lambda argv: seen.append(argv[1:]) or 0)
    assert main(["gui", "--decrypt", "a.sfep", "b.sfep"]) == 0
    assert main(["gui", "c.txt"]) == 0
    assert seen == [["--decrypt", "--", "a.sfep", "b.sfep"], ["--", "c.txt"]]


# ------------------------------------------------------------------ Linux
def test_linux_add_status_remove(tmp_path):
    assert menus.installed("linux", tmp_path) == []
    places = menus.add("linux", tmp_path, CMD)
    assert len(places) == 8
    assert menus.installed("linux", tmp_path) == places
    script = tmp_path / ".local/share/nautilus/scripts/Encrypt with SFE"
    assert sys.platform == "win32" or script.stat().st_mode & 0o111
    assert "exec '/opt/My Apps/SecureFileEncryptor' gui --encrypt -- \"$@\"" in script.read_text()
    nemo = (tmp_path / ".local/share/nemo/actions/sfe-decrypt.nemo_action").read_text()
    assert 'Exec="/opt/My Apps/SecureFileEncryptor" gui --decrypt -- %F' in nemo
    assert "Extensions=sfep;" in nemo
    dolphin = tmp_path / ".local/share/kio/servicemenus/sfe-encrypt.desktop"
    assert sys.platform == "win32" or dolphin.stat().st_mode & 0o111
    assert "MimeType=all/allfiles;inode/directory;" in dolphin.read_text()
    assert menus.add("linux", tmp_path, CMD) == places  # adding again just refreshes them
    assert menus.remove("linux", tmp_path) == places
    assert menus.installed("linux", tmp_path) == []
    assert menus.remove("linux", tmp_path) == []


def test_linux_leaves_other_files_alone(tmp_path):
    mine = tmp_path / ".config/caja/scripts/Encrypt with SFE"
    mine.parent.mkdir(parents=True)
    mine.write_text("#!/bin/sh\necho my own script\n")
    with pytest.raises(menus.MenuError, match="wasn't made by this app"):
        menus.add("linux", tmp_path, CMD)
    assert not (tmp_path / ".local").exists()  # nothing half-added
    assert menus.remove("linux", tmp_path) == []
    assert mine.read_text().endswith("my own script\n")


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX shell")
def test_linux_script_runs_the_command(tmp_path):
    record = tmp_path / "args.txt"
    fake = tmp_path / "fake app"
    fake.write_text(f'#!/bin/sh\nfor a in "$@"; do echo "$a"; done > {shlex.quote(str(record))}\n')
    fake.chmod(0o755)
    menus.add("linux", tmp_path, [str(fake)])
    script = tmp_path / ".local/share/nautilus/scripts/Decrypt with SFE"
    subprocess.run([str(script), "a b.sfep", "-c.sfep"], check=True, cwd=tmp_path)
    assert record.read_text().splitlines() == ["gui", "--decrypt", "--", "a b.sfep", "-c.sfep"]


def test_desktop_exec_quoting():
    assert menus.desktop_exec(["/usr/bin/sfe", "gui", "%F"]) == "/usr/bin/sfe gui %F"
    assert menus.desktop_exec(["/a b/$x", "100%"]) == '"/a b/\\\\$x" 100%%'


def test_packaged_desktop_file_has_actions():
    text = (Path(__file__).parents[1] / "packaging/linux/secure-file-encryptor.desktop").read_text()
    assert "Actions=encrypt;decrypt;" in text
    assert "Exec=secure-file-encryptor --encrypt -- %F" in text


# ------------------------------------------------------------------ macOS
def test_macos_quick_actions(tmp_path):
    cmd = ["/Applications/Secure File Encryptor Pro.app/Contents/MacOS/SecureFileEncryptor"]
    places = menus.add("darwin", tmp_path, cmd)
    assert places == ["Finder Quick Action: Decrypt with SFE", "Finder Quick Action: Encrypt with SFE"]
    contents = tmp_path / "Library/Services/Encrypt with SFE.workflow/Contents"
    info = plistlib.loads((contents / "Info.plist").read_bytes())
    service = info["NSServices"][0]
    assert service["NSMenuItem"] == {"default": "Encrypt with SFE"}
    assert service["NSMessage"] == "runWorkflowAsService"
    assert service["NSSendFileTypes"] == ["public.item"]
    doc = plistlib.loads((contents / "document.wflow").read_bytes())
    params = doc["actions"][0]["action"]["ActionParameters"]
    assert params["inputMethod"] == 1  # files arrive as arguments
    assert f'exec {shlex.quote(cmd[0])} gui --encrypt -- "$@"' in params["COMMAND_STRING"]
    assert doc["workflowMetaData"]["workflowTypeIdentifier"] == "com.apple.Automator.servicesMenu"
    if sys.platform == "darwin" and shutil.which("plutil"):
        for f in (contents / "Info.plist", contents / "document.wflow"):
            subprocess.run(["plutil", "-lint", str(f)], check=True)
    assert menus.remove("darwin", tmp_path) == places
    assert not (tmp_path / "Library/Services/Encrypt with SFE.workflow").exists()


def test_macos_refuses_a_temporary_copy(tmp_path):
    cmd = ["/private/var/folders/x/AppTranslocation/1234/d/Secure File Encryptor Pro.app/Contents/MacOS/x"]
    with pytest.raises(menus.MenuError, match="Applications"):
        menus.add("darwin", tmp_path, cmd)


# ------------------------------------------------------------------ Windows
def test_windows_commands():
    entries = menus.windows_entries(["C:\\Program Files\\SFE\\SecureFileEncryptor.exe"])
    assert entries["*\\shell\\SFE.Encrypt"] == (
        "Encrypt with SFE",
        '"C:\\Program Files\\SFE\\SecureFileEncryptor.exe" gui --encrypt -- "%1"',
    )
    assert entries["SystemFileAssociations\\.sfep\\shell\\SFE.Decrypt"][1].endswith('gui --decrypt -- "%1"')
    # The program is quoted even without spaces, and extra arguments follow it.
    plain = menus.windows_entries(["C:\\Python\\python.exe", "-m", "sfe"])
    assert plain["*\\shell\\SFE.Encrypt"][1] == '"C:\\Python\\python.exe" -m sfe gui --encrypt -- "%1"'


def test_installer_matches():
    iss = (Path(__file__).parents[1] / "packaging/windows/installer.iss").read_text()
    for key in menus.windows_entries(["x"]):
        assert f"Software\\Classes\\{key}\\command" in iss
    assert 'gui -- ""%1""' in iss  # double-clicking a .sfep file opens the app


@pytest.mark.skipif(sys.platform != "win32", reason="Windows registry")
def test_windows_registry(monkeypatch):
    import winreg

    base = r"Software\SFE-test\Classes"
    try:
        places = menus._windows_add(["C:\\SFE\\SecureFileEncryptor.exe"], base)
        assert len(places) == 3
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, base + r"\*\shell\SFE.Encrypt\command") as k:
            assert winreg.QueryValueEx(k, "")[0] == '"C:\\SFE\\SecureFileEncryptor.exe" gui --encrypt -- "%1"'
        assert menus._windows_installed(base) == places
        assert menus._windows_remove(base) == places
        assert menus._windows_installed(base) == []
    finally:
        menus._windows_remove(base)
