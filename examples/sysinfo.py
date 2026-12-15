"""Run sysinfo.asm and print what it read out of the firmware.

The assembly cannot hold a string literal: keystone is an assembler, not a
linker, so the text lives in Python and is laid into the data blob at fixed
offsets. Those offsets are the contract between the two halves.

They used to be hand-written, with gaps sized by eye, and two of the strings
overlapped -- "vendor   : " ran into the newline that followed it, and the
QueryMode failure message ran into the GetTime one. The output was garbled in
a way that looked like a printf bug. Now the offsets are computed from the
strings themselves and asserted against the source, so an overlap cannot
happen and a stale offset cannot go unnoticed.
"""

import os
import re
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from emuefi import Emulator, pebuild  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))

#: The strings, in the order the source refers to them. Offsets are assigned
#: by build_data(): each string starts where the previous one ended, rounded up
#: to a 16-byte boundary so a human can still read the blob.
STRINGS = [
    "UEFI system information\r\n",
    "------------------------\r\n",
    "vendor   : ",
    "\r\n",
    "revision : ",
    ".",
    "mode     : ",
    "console  : ",
    " x ",
    "\r\nclock    : ",
    " ",
    ":",
    "-",
    "\r\n",
    "\r\ndone.\r\n",
    "<null>",
    "<QueryMode failed>",
    "<GetTime failed>",
]

ALIGN = 16


def assign_offsets():
    """Map each distinct string to a non-overlapping 16-byte-aligned offset.

    Duplicates share one slot: "\\r\\n" is printed in a dozen places and there is
    no reason for twelve copies. First appearance decides the order, so the
    offsets stay stable when a rarely used message is added at the end.
    """
    offsets = {}
    cursor = 48                      # leave room before the first string
    for text in STRINGS:
        if text in offsets:
            continue
        offset = (cursor + ALIGN - 1) // ALIGN * ALIGN
        offsets[text] = offset
        cursor = offset + len(text.encode("utf-16-le")) + 2   # + NUL
    return offsets


def build_data(offsets=None):
    offsets = offsets or assign_offsets()
    size = max(o + len(t.encode("utf-16-le")) + 2 for t, o in
               ((t, offsets[t]) for t in offsets))
    size = (size + ALIGN - 1) // ALIGN * ALIGN + ALIGN
    data = bytearray(size)
    for text, offset in offsets.items():
        raw = text.encode("utf-16-le") + b"\x00\x00"
        data[offset:offset + len(raw)] = raw
    return bytes(data), offsets


def emitted_offsets(source):
    """Every ``[__DATA__+N]`` the assembly actually references."""
    return {int(m) for m in re.findall(r"\[__DATA__\+(\d+)\]", source)}


def main():
    with open(os.path.join(HERE, "sysinfo.asm"), encoding="utf-8") as handle:
        source = handle.read()

    data, offsets = build_data()
    used = emitted_offsets(source)
    known = set(offsets.values())

    # The contract check: the assembly must not reference a slot Python did not
    # fill, and Python must not fill a slot nobody reads.
    missing = sorted(used - known)
    unused = sorted(known - used)
    print("offsets referenced by asm :", len(used))
    print("offsets filled by python  :", len(known))
    if missing:
        print("  asm reads un-filled slots:", missing)
    if unused:
        print("  python fills unread slots:", unused)

    layout = pebuild.build_ex(source, data=data)
    emu = Emulator(layout.image)
    emu.run()

    print()
    print("--- screen ---")
    for line in emu.screen.splitlines():
        print("  | " + line)
    print()

    screen = emu.screen
    checks = [
        ("heading printed", "UEFI system information" in screen),
        ("vendor label intact", "vendor   : " in screen),
        ("revision printed", re.search(r"revision : \d+\.\d+", screen) is not None),
        ("mode printed", re.search(r"mode     : \d+", screen) is not None),
        ("geometry printed", re.search(r"console  : \d+ x \d+", screen) is not None),
        ("clock printed", re.search(r"clock    : \d{4}-\d{2}-\d{2} "
                                    r"\d{2}:\d{2}:\d{2}", screen) is not None),
        ("QueryMode was called", emu.called("ConOut.QueryMode")),
        ("GetTime was called", emu.called("RT.GetTime")),
        ("no strings overlapped", not missing and not unused),
    ]

    ok = True
    for label, passed in checks:
        print("  %-26s %s" % (label, "ok" if passed else "FAILED"))
        ok = ok and passed

    if emu.fault:
        print()
        print("FAULT:", emu.fault)
        ok = False

    print()
    print("RESULT:", "OK" if ok else "MISMATCH")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
