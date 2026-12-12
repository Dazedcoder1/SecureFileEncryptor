"""``python -m sfe`` opens the app; ``python -m sfe <command>`` runs the CLI."""

import sys


def main() -> int:
    if len(sys.argv) > 1:
        from sfe.cli import main as cli_main

        return cli_main()
    from sfe.gui.app import main as gui_main

    return gui_main()


if __name__ == "__main__":
    sys.exit(main())
