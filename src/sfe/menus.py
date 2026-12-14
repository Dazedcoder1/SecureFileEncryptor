"""Right-click menu items: "Encrypt with SFE" and "Decrypt with SFE".

Added for the current user only, and only when asked (``sfe menu add`` or the
Settings page):

* Windows: Explorer verbs under ``HKEY_CURRENT_USER\\Software\\Classes``. The
  installer can add the same verbs for everyone (packaging/windows/installer.iss).
* macOS: two Quick Actions in ``~/Library/Services`` (Finder's right-click menu,
  under Quick Actions).
* Linux: Files (Nautilus) and Caja scripts, Nemo actions and a Dolphin service menu.

Each item opens the app with the files in the Encrypt or Decrypt list; nothing is
encrypted until the person presses the button. Every file or registry key we write
carries ``MARK``, and ``remove`` only deletes things that carry it.
"""

from __future__ import annotations

import os
import plistlib
import shlex
import shutil
import subprocess
import sys
import uuid
from pathlib import Path

MARK = "Added by Secure File Encryptor Pro"
ENCRYPT, DECRYPT = "encrypt", "decrypt"
TITLES = {ENCRYPT: "Encrypt with SFE", DECRYPT: "Decrypt with SFE"}
WINDOWS_BASE = r"Software\Classes"


class MenuError(Exception):
    """A menu item can't be added; the message says why in plain words."""


def command() -> list[str]:
    """How the menu items start this app."""
    appimage = os.environ.get("APPIMAGE")
    if appimage:
        return [appimage]
    if getattr(sys, "frozen", False):
        return [sys.executable]
    return [sys.executable, "-m", "sfe"]


def _platform(platform: str | None) -> str:
    p = platform or sys.platform
    if p.startswith("win"):
        return "windows"
    if p == "darwin":
        return "macos"
    return "linux"


def add(platform: str | None = None, home: Path | None = None, cmd: list[str] | None = None) -> list[str]:
    """Add the items; returns where they went."""
    kind = _platform(platform)
    cmd = cmd or command()
    if kind == "windows":
        return _windows_add(cmd)
    home = home or Path.home()
    if kind == "macos":
        if "/AppTranslocation/" in cmd[0]:
            raise MenuError("Move the app to your Applications folder first, then try again.")
        files = macos_files(cmd)
    else:
        files = linux_files(cmd)
    for rel, _text, _exe in files:
        target = home / rel
        if target.exists() and not _ours(target):
            raise MenuError(f"{target} already exists and wasn't made by this app. Remove it first.")
    for rel, text, executable in files:
        target = home / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(text)
        if executable:
            target.chmod(0o755)
    if kind == "macos":
        _refresh_services()
    return _places(kind, home, files)


def remove(platform: str | None = None, home: Path | None = None) -> list[str]:
    """Remove the items this app added; returns where they were."""
    kind = _platform(platform)
    if kind == "windows":
        return _windows_remove()
    home = home or Path.home()
    files = macos_files(["sfe"]) if kind == "macos" else linux_files(["sfe"])
    gone = [(rel, t, e) for rel, t, e in files if (home / rel).exists() and _ours(home / rel)]
    for rel, _t, _e in gone:
        (home / rel).unlink()
    if kind == "macos":
        for bundle in {_bundle(home / rel) for rel, _t, _e in gone}:
            shutil.rmtree(bundle, ignore_errors=True)
        if gone:
            _refresh_services()
    return _places(kind, home, gone)


def installed(platform: str | None = None, home: Path | None = None) -> list[str]:
    """Where the items are, if this app added them."""
    kind = _platform(platform)
    if kind == "windows":
        return _windows_installed()
    home = home or Path.home()
    files = macos_files(["sfe"]) if kind == "macos" else linux_files(["sfe"])
    return _places(kind, home, [f for f in files if (home / f[0]).exists() and _ours(home / f[0])])


def _ours(path: Path) -> bool:
    try:
        return MARK.encode() in path.read_bytes()
    except OSError:
        return False


def _bundle(path: Path) -> Path:
    while path.suffix != ".workflow":
        path = path.parent
    return path


def _places(kind: str, home: Path, files) -> list[str]:
    if kind == "macos":
        return sorted({f"Finder Quick Action: {_bundle(home / rel).stem}" for rel, _t, _e in files})
    names = {"nautilus": "Files", "caja": "Caja", "nemo": "Nemo", "kio": "Dolphin"}
    out = []
    for rel, _t, _e in files:
        app = next(label for key, label in names.items() if key in rel.parts)
        out.append(f"{app}: {home / rel}")
    return out


# ------------------------------------------------------------------ Linux
def desktop_exec(args: list[str]) -> str:
    """An ``Exec=`` value: quoted as the Desktop Entry spec asks, ``%F`` passed through."""
    reserved = set(" \t\n\"'\\><~|&;$*?#()`")
    parts = []
    for a in args:
        if a == "%F":
            parts.append(a)
            continue
        a = a.replace("%", "%%")
        if any(c in reserved for c in a):
            a = '"' + "".join("\\" + c if c in '"`$\\' else c for c in a) + '"'
        parts.append(a)
    # The file format then escapes every backslash once more.
    return " ".join(parts).replace("\\", "\\\\")


def _script(cmd: list[str], mode: str) -> bytes:
    line = shlex.join([*cmd, "gui", f"--{mode}", "--"])
    return f'#!/bin/sh\n# {MARK}. Remove with: sfe menu remove\nexec {line} "$@"\n'.encode()


def linux_files(cmd: list[str]) -> list[tuple[Path, bytes, bool]]:
    """(path under home, contents, executable) for each file manager we know."""
    out: list[tuple[Path, bytes, bool]] = []
    for mode in (ENCRYPT, DECRYPT):
        title = TITLES[mode]
        script = _script(cmd, mode)
        out.append((Path(".local/share/nautilus/scripts") / title, script, True))
        out.append((Path(".config/caja/scripts") / title, script, True))
        run = desktop_exec([*cmd, "gui", f"--{mode}", "--", "%F"])
        nemo = (
            "[Nemo Action]\n"
            f"# {MARK}. Remove with: sfe menu remove\n"
            f"Name={title}\n"
            f"Comment={'Encrypt' if mode == ENCRYPT else 'Decrypt'} with Secure File Encryptor Pro\n"
            f"Exec={run}\n"
            "Icon-Name=secure-file-encryptor\n"
            "Selection=notnone\n"
            f"Extensions={'any' if mode == ENCRYPT else 'sfep'};\n"
        )
        out.append((Path(".local/share/nemo/actions") / f"sfe-{mode}.nemo_action", nemo.encode(), False))
        types = "all/allfiles;inode/directory;" if mode == ENCRYPT else "application/x-sfep;"
        dolphin = (
            "[Desktop Entry]\n"
            f"# {MARK}. Remove with: sfe menu remove\n"
            "Type=Service\n"
            f"MimeType={types}\n"
            f"Actions={mode};\n"
            "X-KDE-Priority=TopLevel\n"
            "\n"
            f"[Desktop Action {mode}]\n"
            f"Name={title}\n"
            "Icon=secure-file-encryptor\n"
            f"Exec={run}\n"
        )
        # Dolphin (KDE Frameworks 6) only runs service menus marked executable.
        out.append((Path(".local/share/kio/servicemenus") / f"sfe-{mode}.desktop", dolphin.encode(), True))
    return out


# ------------------------------------------------------------------ macOS
def macos_files(cmd: list[str]) -> list[tuple[Path, bytes, bool]]:
    out: list[tuple[Path, bytes, bool]] = []
    for mode in (ENCRYPT, DECRYPT):
        contents = Path("Library/Services") / f"{TITLES[mode]}.workflow" / "Contents"
        out.append((contents / "Info.plist", _info_plist(TITLES[mode]), False))
        out.append((contents / "document.wflow", _workflow(cmd, mode), False))
    return out


def _info_plist(title: str) -> bytes:
    return plistlib.dumps(
        {
            "NSServices": [
                {
                    "NSBackgroundColorName": "background",
                    "NSIconName": "NSActionTemplate",
                    "NSMenuItem": {"default": title},
                    "NSMessage": "runWorkflowAsService",
                    "NSRequiredContext": {"NSApplicationIdentifier": "com.apple.finder"},
                    "NSSendFileTypes": ["public.item"],
                }
            ],
            "SFEAddedBy": MARK,
        }
    )


def _workflow(cmd: list[str], mode: str) -> bytes:
    """An Automator Quick Action with one "Run Shell Script" step (files as arguments)."""
    script = f'# {MARK}\nexec {shlex.join([*cmd, "gui", f"--{mode}", "--"])} "$@"\n'
    ids = [str(uuid.uuid5(uuid.NAMESPACE_URL, f"sfe-{mode}-{n}")).upper() for n in range(3)]
    action = {
        "AMAccepts": {"Container": "List", "Optional": True, "Types": ["com.apple.cocoa.string"]},
        "AMActionVersion": "2.0.3",
        "AMApplication": ["Automator"],
        "AMParameterProperties": {
            "COMMAND_STRING": {},
            "CheckedForUserDefaultShell": {},
            "inputMethod": {},
            "shell": {},
            "source": {},
        },
        "AMProvides": {"Container": "List", "Types": ["com.apple.cocoa.string"]},
        "ActionBundlePath": "/System/Library/Automator/Run Shell Script.action",
        "ActionName": "Run Shell Script",
        "ActionParameters": {
            "COMMAND_STRING": script,
            "CheckedForUserDefaultShell": True,
            "inputMethod": 1,
            "shell": "/bin/sh",
            "source": "",
        },
        "BundleIdentifier": "com.apple.RunShellScript",
        "CFBundleVersion": "2.0.3",
        "CanShowSelectedItemsWhenRun": False,
        "CanShowWhenRun": True,
        "Category": ["AMCategoryUtilities"],
        "Class Name": "RunShellScriptAction",
        "InputUUID": ids[0],
        "Keywords": ["Shell", "Script", "Command", "Run", "Unix"],
        "OutputUUID": ids[1],
        "UUID": ids[2],
        "UnlocalizedApplications": ["Automator"],
        "isViewVisible": 1,
    }
    document = {
        "AMApplicationBuild": "523",
        "AMApplicationVersion": "2.10",
        "AMDocumentVersion": "2",
        "actions": [{"action": action, "isViewVisible": 1}],
        "connectors": {},
        "workflowMetaData": {
            "applicationBundleID": "com.apple.finder",
            "applicationBundleIDsByPath": {},
            "applicationPath": "/System/Library/CoreServices/Finder.app",
            "applicationPaths": [],
            "inputTypeIdentifier": "com.apple.Automator.fileSystemObject",
            "outputTypeIdentifier": "com.apple.Automator.nothing",
            "presentationMode": 15,
            "processesInput": 0,
            "serviceApplicationBundleID": "com.apple.finder",
            "serviceApplicationPath": "/System/Library/CoreServices/Finder.app",
            "serviceInputTypeIdentifier": "com.apple.Automator.fileSystemObject",
            "serviceOutputTypeIdentifier": "com.apple.Automator.nothing",
            "serviceProcessesInput": 0,
            "systemImageName": "NSActionTemplate",
            "useAutomaticInputType": 0,
            "workflowTypeIdentifier": "com.apple.Automator.servicesMenu",
        },
    }
    return plistlib.dumps(document)


def _refresh_services() -> None:
    """Ask macOS to notice the new Quick Actions now rather than at the next log in."""
    pbs = Path("/System/Library/CoreServices/pbs")
    if pbs.exists():
        try:
            subprocess.run([str(pbs), "-update"], check=False, timeout=10, capture_output=True)
        except (OSError, subprocess.SubprocessError):
            pass


# ------------------------------------------------------------------ Windows
def windows_entries(cmd: list[str]) -> dict[str, tuple[str, str]]:
    """Registry key (under Software\\Classes) -> (menu text, command)."""
    # Always quote the program, so a path with spaces can't be read as a different program.
    run = " ".join([f'"{cmd[0]}"', subprocess.list2cmdline(cmd[1:])]).strip()
    encrypt = f'{run} gui --encrypt -- "%1"'
    decrypt = f'{run} gui --decrypt -- "%1"'
    return {
        r"*\shell\SFE.Encrypt": (TITLES[ENCRYPT], encrypt),
        r"Directory\shell\SFE.Encrypt": (TITLES[ENCRYPT], encrypt),
        r"SystemFileAssociations\.sfep\shell\SFE.Decrypt": (TITLES[DECRYPT], decrypt),
    }


def _windows_add(cmd: list[str], base: str = WINDOWS_BASE) -> list[str]:
    import winreg

    icon = cmd[0] if getattr(sys, "frozen", False) else None
    for key, (title, run) in windows_entries(cmd).items():
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, f"{base}\\{key}") as k:
            winreg.SetValueEx(k, "", 0, winreg.REG_SZ, title)
            winreg.SetValueEx(k, "SFEAddedBy", 0, winreg.REG_SZ, MARK)
            if icon:
                winreg.SetValueEx(k, "Icon", 0, winreg.REG_SZ, f"{icon},0")
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, f"{base}\\{key}\\command") as k:
            winreg.SetValueEx(k, "", 0, winreg.REG_SZ, run)
    return _windows_installed(base)


def _windows_ours(key: str, base: str) -> bool:
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, f"{base}\\{key}") as k:
            return winreg.QueryValueEx(k, "SFEAddedBy")[0] == MARK
    except OSError:
        return False


def _windows_installed(base: str = WINDOWS_BASE) -> list[str]:
    return [_windows_place(key) for key in windows_entries(["sfe"]) if _windows_ours(key, base)]


def _windows_remove(base: str = WINDOWS_BASE) -> list[str]:
    import winreg

    gone = []
    for key in windows_entries(["sfe"]):
        if not _windows_ours(key, base):
            continue
        for sub in (f"{base}\\{key}\\command", f"{base}\\{key}"):
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, sub)
            except FileNotFoundError:
                pass
        gone.append(_windows_place(key))
    return gone


def _windows_place(key: str) -> str:
    what = {"*": "files", "Directory": "folders", "SystemFileAssociations": ".sfep files"}[key.split("\\", 1)[0]]
    return f"Explorer: {TITLES[DECRYPT if key.endswith('Decrypt') else ENCRYPT]} ({what})"
