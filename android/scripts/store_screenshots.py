"""Take store screenshots of the Android app on a running emulator.

    APK=SecureFileEncryptor-Android.apk python3 -I scripts/store_screenshots.py OUT_DIR

Installs the APK fresh, turns on Android's demo mode (a tidy status bar with a full
battery and the clock at 12:00), then opens each tab in light and dark mode and saves
a PNG of the screen: OUT_DIR/light/1-encrypt.png and so on. The emulator job runs it
after the tests; the pictures go up as the "store-screenshots" artifact.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path

PKG = "io.github.dazedcoder1.sfe"
TABS = ["Encrypt", "Decrypt", "Rooms", "Activity", "Settings"]


def adb(*args: str, check: bool = True) -> bytes:
    return subprocess.run(["adb", *args], check=check, capture_output=True).stdout


def shell(cmd: str) -> None:
    adb("shell", cmd, check=False)


def demo_mode(on: bool) -> None:
    if not on:
        shell("am broadcast -a com.android.systemui.demo -e command exit")
        return
    shell("settings put global sysui_demo_allowed 1")
    for extra in (
        "-e command enter",
        "-e command clock -e hhmm 1200",
        "-e command battery -e level 100 -e plugged false",
        "-e command network -e wifi show -e level 4 -e mobile hide",
        "-e command notifications -e visible false",
    ):
        shell(f"am broadcast -a com.android.systemui.demo {extra}")


def tab_centres() -> dict[str, tuple[int, int]]:
    """Find the bottom bar's tabs by their labels in the screen's layout dump."""
    adb("shell", "uiautomator", "dump", "/sdcard/sfe-ui.xml", check=False)
    root = ET.fromstring(adb("exec-out", "cat", "/sdcard/sfe-ui.xml"))
    found: dict[str, tuple[int, int]] = {}
    for node in root.iter("node"):
        text = node.get("text") or node.get("content-desc") or ""
        m = re.fullmatch(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", node.get("bounds", ""))
        if text in TABS and m:
            x1, y1, x2, y2 = map(int, m.groups())
            # The lowest match is the tab label (a page title can share the word).
            if text not in found or y1 > found[text][1]:
                found[text] = ((x1 + x2) // 2, (y1 + y2) // 2)
    return found


def capture(out: Path, mode: str) -> list[Path]:
    shell(f"cmd uimode night {'yes' if mode == 'dark' else 'no'}")
    shell(f"am force-stop {PKG}")
    shell(f"am start -W -n {PKG}/.MainActivity")
    time.sleep(4)
    centres = tab_centres()
    missing = [t for t in TABS if t not in centres]
    if missing:
        raise SystemExit(f"Could not find these tabs on screen: {', '.join(missing)}")
    folder = out / mode
    folder.mkdir(parents=True, exist_ok=True)
    saved = []
    for i, tab in enumerate(TABS, 1):
        x, y = centres[tab]
        shell(f"input tap {x} {y}")
        time.sleep(2)
        path = folder / f"{i}-{tab.lower()}.png"
        path.write_bytes(adb("exec-out", "screencap", "-p"))
        saved.append(path)
    return saved


def main() -> int:
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "store-screenshots")
    apk = os.environ["APK"]
    adb("uninstall", PKG, check=False)
    adb("install", "-r", apk)
    demo_mode(True)
    try:
        for mode in ("light", "dark"):
            for path in capture(out, mode):
                print(f"saved {path}")
    finally:
        demo_mode(False)
        shell("cmd uimode night no")
    return 0


if __name__ == "__main__":
    sys.exit(main())
