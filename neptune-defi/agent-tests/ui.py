#!/usr/bin/env python3
"""Look at a participant's `ui` and press keys in it, as a person would.

Each participant's `neptune-defi-wallet-cli ui` runs in a GNU screen window that
`scripted.py --serve` opened, named ui-<name>.

  ui.py <name> show                  print the screen as it is now
  ui.py <name> keys <key>...         press keys, then print the screen
  ui.py <name> paste-address <who>   paste <who>'s address, as if copied from a
                                     message they sent, then print the screen

A key is a character, text to type, or one of: Enter Esc Tab BackTab Up Down
Left Right PgUp PgDn Space Backspace Ctrl-C Ctrl-N Ctrl-R Ctrl-G Ctrl-U.
Example: ui.py alice keys Down Down Enter
         ui.py alice keys 12.5 Tab
"""

import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

RUN_DIR = Path(__file__).resolve().parents[2] / "target" / "agent-tests" / "agents"

KEYS = {
    "Enter": "\r", "Esc": "\x1b", "Tab": "\t", "BackTab": "\x1b[Z",
    "Up": "\x1b[A", "Down": "\x1b[B", "Right": "\x1b[C", "Left": "\x1b[D", "PgUp": "\x1b[5~", "PgDn": "\x1b[6~",
    "Space": " ", "Backspace": "\x7f",
    "Ctrl-C": "\x03", "Ctrl-N": "\x0e", "Ctrl-R": "\x12", "Ctrl-G": "\x07", "Ctrl-U": "\x15",
}


def session(name):
    return f"ui-{name}"


def show(name):
    with tempfile.NamedTemporaryFile(suffix=".txt") as copy:
        subprocess.run(["screen", "-S", session(name), "-X", "hardcopy", copy.name], check=True)
        time.sleep(0.2)
        print(Path(copy.name).read_text(errors="replace").rstrip())


def stuff(name, text):
    # GNU screen drops a long `stuff`, so long text goes in pieces.
    for start in range(0, len(text), 200):
        subprocess.run(["screen", "-S", session(name), "-X", "stuff", text[start:start + 200]],
                       check=True)
        time.sleep(0.05)


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    name, command, rest = sys.argv[1], sys.argv[2], sys.argv[3:]
    if command == "show":
        pass
    elif command == "keys":
        for key in rest:
            stuff(name, KEYS.get(key, key))
            time.sleep(0.3)
    elif command == "paste-address":
        addresses = json.loads((RUN_DIR / "addresses.json").read_text())
        if not rest or rest[0] not in addresses:
            sys.exit(f"known people: {', '.join(addresses)}")
        stuff(name, addresses[rest[0]])
    else:
        sys.exit(__doc__)
    time.sleep(1.0)
    show(name)


if __name__ == "__main__":
    main()
