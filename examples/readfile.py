"""Read a file the way a loader reads its configuration.

This is the plain path: locate SimpleFileSystem, open the volume, open a file,
read it to end-of-file, close. Two details make it worth running rather than
eyeballing:

  * ``Read`` returning success with ``Size == 0`` is how end-of-file is
    reported. A loader that treats success as "more data" spins forever.
  * ``Open`` takes five arguments, so ``Attributes`` travels on the stack. Put
    it in a register and the firmware reads whatever happened to be there.

Guest-side register convention: R12 = SystemTable, R13 = volume, R14 = handle.
"""

import os
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from emuefi import Emulator, FakeVolume, pebuild  # noqa: E402
from emuefi.constants import (  # noqa: E402
    EFI_FILE_MODE_READ,
    GUID_SIMPLE_FILE_SYSTEM,
)

TARGET = "\\EFI\\BOOT\\config.txt"
CONTENT = b"timeout=3\r\ndefault=kpp\r\n"

GUID_OFF = 0x00
IFACE_OFF = 0x10
VOLUME_OFF = 0x18
HANDLE_OFF = 0x20
SIZE_OFF = 0x28
BUF_OFF = 0x30
FIXED_END = 0x200            # room for the read buffer

SOURCE = """
    # ---------------------------------------------------------- bootstrap
    mov r12, rdx                         # SystemTable
    mov r11, [r12+0x60]                  # BootServices
    lea rcx, [__DATA__ + {guid}]
    xor rdx, rdx
    lea r8, [__DATA__ + {iface}]
    call qword ptr [r11+0x140]           # LocateProtocol
    mov rcx, [__DATA__ + {iface}]
    lea rdx, [__DATA__ + {volume}]
    call qword ptr [rcx+0x08]            # OpenVolume
    mov r13, [__DATA__ + {volume}]

    # -------------------------------------------------------------- open
    sub rsp, 0x38
    mov rcx, r13
    lea rdx, [__DATA__ + {handle}]
    lea r8, [__DATA__ + {name}]
    mov r9, {read_only}
    mov qword ptr [rsp+0x20], 0          # Attributes on the stack
    call qword ptr [rcx+0x08]            # Open
    add rsp, 0x38
    mov r14, [__DATA__ + {handle}]

    # -------------------------------------------------------------- read
    sub rsp, 0x28
    mov rax, {capacity}
    mov [__DATA__ + {size}], rax
    mov rcx, r14
    lea rdx, [__DATA__ + {size}]
    lea r8, [__DATA__ + {buf}]
    call qword ptr [rcx+0x20]            # Read
    add rsp, 0x28

    # ------------------------------------------------------------- close
    sub rsp, 0x28
    mov rcx, r14
    call qword ptr [rcx+0x10]            # Close
    add rsp, 0x28

    ret
"""


def build_image():
    blob = bytearray()
    blob += b"\x00" * FIXED_END
    blob[GUID_OFF:GUID_OFF + 16] = GUID_SIMPLE_FILE_SYSTEM

    def reserve(payload, align=16):
        nonlocal blob
        while len(blob) % align:
            blob += b"\x00"
        offset = len(blob)
        blob += payload
        return offset

    name = reserve(pebuild.utf16z(TARGET))
    source = SOURCE.format(
        guid=GUID_OFF, iface=IFACE_OFF, volume=VOLUME_OFF, handle=HANDLE_OFF,
        size=SIZE_OFF, buf=BUF_OFF, name=name,
        read_only=EFI_FILE_MODE_READ, capacity=len(CONTENT))
    layout = pebuild.build_ex(source, data=bytes(blob))
    return layout.image, layout.data_address


def main():
    image, data_address = build_image()
    print("built PE image: %d bytes" % len(image))

    volume = FakeVolume("FS0")
    volume.add(TARGET, content=CONTENT)

    emu = Emulator(image, volumes=[volume]).run()

    print()
    print(emu.report())

    read_size = emu.read_u64(data_address + SIZE_OFF)
    payload = emu.read(data_address + BUF_OFF, read_size) if read_size else b""

    print()
    print("--- file contents as the guest read them ---")
    print(payload.decode("utf-8", "replace"))

    ok = (emu.fault is None
          and emu.statuses_of("File.Open") == [0]
          and emu.statuses_of("File.Read") == [0]
          and payload == CONTENT)
    print()
    print("RESULT:", "OK" if ok else "FAILED")
    print("bytes read:", read_size)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
