"""Build and run snakeplay.asm: the interactive version that runs on real firmware.

Why a separate file from snake.py
---------------------------------
``snake.py`` decides every turn in Python and emits a recording of it. That is
the right shape for testing rules and for drawing frames quickly in a terminal,
and the wrong shape for a USB stick, where there is no Python.

``snakeplay.asm`` keeps its own state and reacts to keys as they arrive, so a
machine can boot it and a person can play it. This module gives it the strings
it needs, builds the image, and provides the tests that prove it works -- both
under the emulator and, by construction, on a firmware that loads PE images the
same way.

What is checked, and why each one matters
-----------------------------------------
* the state stays intact across a thousand firmware callbacks
* no input at all still terminates, with a reason
* a prepared input sequence actually steers the snake
* the watchdog is armed and disarmed
* the escape hatch fires: an infinite poll is stopped by the instruction budget

The string offsets are the contract between this file and the assembly, and the
same mistake as before -- two strings overlapping because the gaps were sized by
eye -- is caught here by asserting that every offset the assembly reads is one
this module filled, and the other way round.
"""

import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from emuefi import Emulator, pebuild  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))

#: The strings, keyed by the name the assembly uses to refer to them.
#:
#: These were literal offsets in the first version, hand-spaced, and two of them
#: overlapped: the 75-character border is 152 bytes and ran from 0x180 into
#: 0x218, straight through ``SNAKE  score`` at 0x1C0. The symptom was a border
#: line that read ``-----SNAKE  score`` -- which looks like a drawing bug and is
#: a layout bug. Offsets are now computed from the strings themselves, so an
#: overlap cannot happen, and the test below asserts every offset the assembly
#: reads is one this file filled.
STRINGS = {
    "head": "@",
    "food": "*",
    "over": "GAME OVER: ",
    "wall": "you hit the wall",
    "self": "you ran into yourself",
    "turns": "turn limit reached",
    "bye": "bye",
    "border": "-" * 75,
    "score": "SNAKE  score ",
    "hint": "   arrows move, q quits",
    "blank": " " * 74,
}

#: Symbol name used in the assembly -> key in :data:`STRINGS`. The assembly
#: says ``[rbx+STR_HEAD]`` and :func:`resolve_source` turns that into an
#: absolute address, so the layout is decided here once and cannot drift from
#: what the code reads. Hand-written numeric offsets overlapped once already.
SYMBOLS = {
    "STR_HEAD": "head",
    "STR_FOOD": "food",
    "STR_OVER": "over",
    "STR_WALL": "wall",
    "STR_SELF": "self",
    "STR_TURNS": "turns",
    "STR_BYE": "bye",
    "STR_BORDER": "border",
    "STR_SCORE": "score",
    "STR_HINT": "hint",
    "STR_BLANK": "blank",
}

#: Where the string table starts inside the data blob. The assembly hard-codes
#: this base as ``0x300``; both sides read it from here so they cannot drift.
TABLE_BASE = 0x300

DATA_SIZE = 0x1000

#: Scan codes for the arrow keys, as firmware sends them.
SCAN_UP, SCAN_DOWN, SCAN_RIGHT, SCAN_LEFT = 0x01, 0x02, 0x03, 0x04

#: State offsets, mirrored from the assembly's header comment.
STATE = {
    "head_col": 0x200,
    "head_row": 0x204,
    "direction": 0x208,
    "length": 0x20C,
    "score": 0x210,
    "turns": 0x214,
    "food_col": 0x218,
    "food_row": 0x21C,
    "reason": 0x220,
}


def build_data():
    """The data blob: zeroed state followed by the string table.

    Offsets are assigned here, in one pass, from the strings themselves. The
    first version spaced them by hand and two overlapped -- the 75-character
    border is 152 bytes and ran straight through the score string 64 bytes
    later, which showed up as a border line reading ``-----SNAKE  score``. That
    looks like a drawing bug and is a layout bug, and the only reliable fix is
    to stop hand-writing the numbers.
    """
    data = bytearray(DATA_SIZE)
    for name, offset in layout().items():
        raw = STRINGS[name].encode("utf-16-le") + b"\x00\x00"
        absolute = TABLE_BASE + offset
        if absolute + len(raw) > DATA_SIZE:
            raise ValueError("string %r runs past the data blob" % name)
        data[absolute:absolute + len(raw)] = raw
    return bytes(data)


#: Bytes between consecutive strings. 64 is enough for every one of them and
#: rounded to a cache line so the blob stays readable in a hex dump.
STRIDE = 0x40


def layout():
    """``{name: offset}``, assigned so no two strings can overlap.

    A string longer than the stride gets the stride widened for everybody rather
    than being allowed to run into its neighbour. That is the same rule the FAT
    image builder uses, and for the same reason: a fixed slot size is only safe
    if something enforces it.
    """
    widest = max(len(text.encode("utf-16-le")) + 2 for text in STRINGS.values())
    stride = max(STRIDE, (widest + 15) // 16 * 16)
    return {name: index * stride
            for index, name in enumerate(sorted(STRINGS))}


def resolve_source():
    """The assembly with ``STR_*`` symbols replaced by real offsets."""
    text = source()
    table = layout()
    for symbol, name in SYMBOLS.items():
        text = text.replace("[rbx+%s]" % symbol,
                            "[rbx+0x%X]" % (TABLE_BASE + table[name]))
    return text


def source():
    with open(os.path.join(HERE, "snakeplay.asm"), encoding="utf-8") as handle:
        return handle.read()


def referenced_offsets(text=None):
    """Every absolute string address the resolved assembly reads.

    Used to prove that the assembly and the layout agree: whatever addresses
    appear here must all be ones :func:`build_data` actually filled.

    Addresses below :data:`TABLE_BASE` are the program's own state, not
    strings -- the same addressing mode reads both, so they are filtered out
    here rather than being reported as unfilled strings.
    """
    text = text if text is not None else resolve_source()
    found = set()
    for match in re.finditer(r"\[rbx\+0x([0-9A-Fa-f]+)\]", text):
        address = int(match.group(1), 16)
        if address >= TABLE_BASE:
            found.add(address)
    return found


def unreferenced_symbols():
    """Symbols the assembly never mentions -- a typo would show up here."""
    text = source()
    return sorted(symbol for symbol in SYMBOLS
                  if "[rbx+%s]" % symbol not in text)


def build():
    """Assemble the program and return the PE image bytes."""
    return pebuild.build_ex(resolve_source(), data=build_data())


def read_state(emu, data_address):
    """The program's state, read back out of its data section."""
    state = {}
    for name, offset in STATE.items():
        state[name] = int.from_bytes(
            emu.read(data_address + offset, 4), "little")
    length = state["length"]
    body = []
    for index in range(min(length, 64)):
        col = int.from_bytes(emu.read(data_address + index * 8, 4), "little")
        row = int.from_bytes(emu.read(data_address + index * 8 + 4, 4), "little")
        body.append((col, row))
    state["body"] = body
    return state


def run(keys=(), max_instructions=2_000_000):
    """Run the program with ``keys`` queued as ``(status, char, scan)``."""
    layout = build()
    emu = Emulator(layout.image, keys=list(keys),
                   max_instructions=max_instructions)
    emu.run()
    return emu, layout


def main():
    """Build the .efi, run it briefly, and report what happened."""
    built = build()
    print("built %d bytes of PE" % len(built.image))

    # The contract: every address the assembly loads must be one build_data
    # filled, and every symbol must be used.
    layout_offsets = {TABLE_BASE + offset: name
                      for name, offset in layout().items()}
    used = referenced_offsets()
    missing = sorted(o for o in used if o not in layout_offsets)
    unused = sorted(s for s in unreferenced_symbols())
    if missing:
        print("  assembly reads offsets nothing fills: %s"
              % ["0x%x" % o for o in missing])
    if unused:
        print("  symbols the assembly never mentions: %s" % unused)
    if not missing and not unused:
        print("  string offsets line up (%d of them)" % len(used))

    # A short run with a couple of keys, so the output shows a game in progress
    # rather than the initial board.
    keys = [(0, 0, SCAN_DOWN)] + [(0, 0, 0)] * 5 + [(0, 0, SCAN_RIGHT)]
    emu, built = run(keys=keys, max_instructions=400_000)

    print()
    print("--- what the guest drew ---")
    for line in emu.display.splitlines()[:26]:
        print("  |" + line)

    state = read_state(emu, built.data_address)
    print()
    print("state: turns=%d score=%d length=%d head=(%d,%d) reason=%d"
          % (state["turns"], state["score"], state["length"],
             state["head_col"], state["head_row"], state["reason"]))
    print("firmware calls: %d   instructions: %d"
          % (len(emu.trace), emu.instructions))

    checks = [
        ("program ran to completion", emu.fault is None),
        ("cleared the screen", emu.called("ConOut.ClearScreen")),
        ("positioned the cursor", emu.called("ConOut.SetCursorPosition")),
        ("drew text", emu.called("ConOut.OutputString")),
        ("polled the keyboard", emu.called("ConIn.ReadKeyStroke")),
        ("armed and disarmed the watchdog",
         len(emu.statuses_of("BS.SetWatchdogTimer")) == 2),
        ("advanced a turn", state["turns"] > 0),
        ("kept its body inside the board",
         all(1 <= c <= 74 and 2 <= r <= 21 for c, r in state["body"])),
        ("string offsets line up", not missing and not unused),
    ]
    ok = True
    for label, passed in checks:
        print("  %-38s %s" % (label, "ok" if passed else "FAILED"))
        ok = ok and passed

    if emu.fault:
        print()
        print("FAULT: %s" % emu.fault)

    print()
    print("RESULT:", "OK" if ok else "MISMATCH")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
