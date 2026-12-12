"""PyInstaller entry point: the app, or the CLI when given a command."""

import sys

from sfe.__main__ import main

if __name__ == "__main__":
    sys.exit(main())
