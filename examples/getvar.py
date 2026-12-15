"""Run getvar.asm against a NVRAM preloaded with a variable.

This is the smallest end-to-end demonstration of the Runtime Services path:
the guest reads ``SystemTable->RuntimeServices``, calls ``GetVariable`` through
the function pointer, and prints what it got. The emulator never special-cases
the program: the variable has to actually be in the store.

Run it twice conceptually -- once with the variable present, once absent -- so
the failure path is visible too. A guest that only ever sees the happy path is
a guest whose error handling has never been executed.
"""

import os
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from emuefi import Emulator, pebuild  # noqa: E402
from emuefi import constants as C  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))

NAME = "BootCurrent"
GUID = C.GUID_GLOBAL_VARIABLE
VALUE = "Boot0001"

# Layout that getvar.asm expects. Keep in step with the lea offsets above:
#   0x00 name, 0x20 guid, 0x30 attrs out, 0x34 size, 0x40 "value: ",
#   0x60 failure text, 0x80 data buffer.
DATA_SIZE_SLOT = 0x34
DATA_BUFFER = 0x80
BUFFER_BYTES = 64


def build_data():
    data = bytearray(0x80 + BUFFER_BYTES)
    name = NAME.encode("utf-16-le") + b"\x00\x00"
    data[0:len(name)] = name
    data[0x20:0x30] = GUID
    # DataSize goes where the guest points r9, i.e. 0x34.
    data[DATA_SIZE_SLOT:DATA_SIZE_SLOT + 4] = BUFFER_BYTES.to_bytes(4, "little")
    label = "value: ".encode("utf-16-le") + b"\x00\x00"
    data[0x40:0x40 + len(label)] = label
    fail = "<not found or too small>\r\n".encode("utf-16-le") + b"\x00\x00"
    data[0x60:0x60 + len(fail)] = fail
    return bytes(data)


def run(with_variable):
    with open(os.path.join(HERE, "getvar.asm"), encoding="utf-8") as handle:
        source = handle.read()

    layout = pebuild.build_ex(source, data=build_data())
    emu = Emulator(layout.image)

    if with_variable:
        attrs = (C.EFI_VARIABLE_NON_VOLATILE
                 | C.EFI_VARIABLE_BOOTSERVICE_ACCESS
                 | C.EFI_VARIABLE_RUNTIME_ACCESS)
        # The value is NUL-terminated ASCII in a UTF-16 buffer, so widen it.
        stored = (VALUE + "\x00").encode("utf-16-le")
        emu.variables[(GUID, NAME)] = (attrs, stored)
    else:
        stored = b""

    emu.run()
    return emu, layout, stored


def main():
    ok = True

    print("=== variable present ===")
    emu, layout, stored = run(True)
    print("fault:", emu.fault)
    print("trace:", emu.trace)
    expected = "value: " + VALUE
    print("screen:", emu.screen.split("\x00")[0])
    got_ok = emu.fault is None and emu.screen.startswith(expected)
    print("RESULT:", "OK" if got_ok else "MISMATCH")
    ok = ok and got_ok

    # Size and attributes must have been written back into the data blob.
    size = emu.read_u32(layout.data_address + DATA_SIZE_SLOT)
    attrs = emu.read_u32(layout.data_address + 0x30)
    print("size written back:", size, "(expected %d)" % len(stored))
    print("attrs written back: 0x%x" % attrs)
    ok = ok and size == len(stored) and attrs == 0x7

    print()
    print("=== variable absent ===")
    emu, layout, _ = run(False)
    print("fault:", emu.fault)
    print("trace:", emu.trace)
    got_ok = emu.fault is None and "not found" in emu.screen
    print("RESULT:", "OK" if got_ok else "MISMATCH")
    ok = ok and got_ok

    print()
    print("RESULT:", "OK" if ok else "MISMATCH")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
