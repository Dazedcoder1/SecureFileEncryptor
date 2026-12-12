"""Build a standalone app for the current OS into dist/.

    pip install -e ".[dev]"
    python scripts/build.py

Windows: dist/SecureFileEncryptor/ (then packaging/windows/installer.iss for a setup.exe)
macOS:   dist/Secure File Encryptor Pro.app
Linux:   dist/SecureFileEncryptor/ (see packaging/linux for the .desktop entry)
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    env = dict(os.environ, QT_QPA_PLATFORM=os.environ.get("QT_QPA_PLATFORM", "offscreen"))
    env["PYTHONPATH"] = str(ROOT / "src")
    subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "make_icons.py"), str(ROOT / "build" / "icons")], check=True, env=env
    )
    subprocess.run(
        [sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", str(ROOT / "packaging" / "sfe.spec")],
        check=True,
        cwd=ROOT,
    )
    print("Build finished: see dist/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
