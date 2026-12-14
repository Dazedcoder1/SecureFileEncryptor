"""``python -m sfe`` opens the app; ``python -m sfe <command>`` runs the CLI.

Anything that isn't a command or an option (a file the system asked us to open)
goes to the app, so "Open with" and double-clicking a .sfep file work.
"""

import sys

COMMANDS = {"encrypt", "decrypt", "info", "keys", "room", "menu", "gui"}


def wants_cli(args: list[str]) -> bool:
    return bool(args) and (args[0] in COMMANDS or args[0].startswith("-"))


def main() -> int:
    if wants_cli(sys.argv[1:]):
        from sfe.cli import main as cli_main

        return cli_main()
    from sfe.gui.app import main as gui_main

    return gui_main()


if __name__ == "__main__":
    sys.exit(main())
