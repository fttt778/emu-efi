"""A fail-safe write, as a boot loader actually does it.

The pattern under test -- write to a temporary file, flush, then rename over the
target -- exists because a power loss mid-write must not leave a half-written
configuration behind. Filesystems give you no atomic append, so the atomicity
comes from rename instead.

Running this in the emulator answers questions that a reboot would otherwise
answer slowly:

  * did every call return success, and in what order?
  * was Flush called before Close?
  * did the rename target the temporary file, and to what name?
  * if the write had failed, was the original left untouched?

Guest-side register convention: R12 = SystemTable, R13 = volume, R14 = handle.
All data offsets are computed in ``_layout`` so no two regions can overlap --
which they did, silently, while this example was first written: the temp name
ran into the final name and the guest opened a spliced path.
"""

import os
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from emuefi import Emulator, FakeVolume, pebuild  # noqa: E402
from emuefi.constants import (  # noqa: E402
    EFI_FILE_MODE_CREATE,
    EFI_FILE_MODE_READ,
    EFI_FILE_MODE_WRITE,
    GUID_FILE_INFO,
    GUID_SIMPLE_FILE_SYSTEM,
)

PAYLOAD = b"boot-count=42\n"
TMP_PATH = "\\config.tmp"
FINAL_PATH = "\\config.txt"

# Fixed prefix of the data blob: protocol interface, volume, handle, sizes.
GUID_OFF = 0x00
IFACE_OFF = 0x10
VOLUME_OFF = 0x18
HANDLE_OFF = 0x20
SIZE_OFF = 0x28
BUF_OFF = 0x30
FIXED_END = 0x80

SOURCE = """
    # ---------------------------------------------------------- bootstrap
    mov r12, rdx                         # SystemTable
    mov r11, [r12+0x60]                  # BootServices
    lea rcx, [__DATA__ + {guid}]         # &gEfiSimpleFileSystemProtocolGuid
    xor rdx, rdx
    lea r8, [__DATA__ + {iface}]
    call qword ptr [r11+0x140]           # LocateProtocol
    mov rcx, [__DATA__ + {iface}]
    lea rdx, [__DATA__ + {volume}]
    call qword ptr [rcx+0x08]            # OpenVolume
    mov r13, [__DATA__ + {volume}]

    # ------------------------------------------- open the temporary file
    sub rsp, 0x38
    mov rcx, r13
    lea rdx, [__DATA__ + {handle}]
    lea r8, [__DATA__ + {tmp}]
    mov r9, {create_rw}                  # CREATE | READ | WRITE
    mov qword ptr [rsp+0x20], 0          # Attributes
    call qword ptr [rcx+0x08]            # Open
    add rsp, 0x38
    mov r14, [__DATA__ + {handle}]

    # ------------------------------------------------------------ write
    sub rsp, 0x28
    mov rax, {length}
    mov [__DATA__ + {size}], rax
    mov rcx, r14
    lea rdx, [__DATA__ + {size}]
    lea r8, [__DATA__ + {buf}]
    call qword ptr [rcx+0x28]            # Write
    add rsp, 0x28

    # ------------------------------------------------------------ flush
    sub rsp, 0x28
    mov rcx, r14
    call qword ptr [rcx+0x50]            # Flush
    add rsp, 0x28

    # ----------------------------------------------------------- rename
    # SetInfo(This, &gEfiFileInfoGuid, InfoSize, Info)
    sub rsp, 0x38
    mov rcx, r14
    lea rdx, [__DATA__ + {info_guid}]
    mov r8, {info_size}
    lea r9, [__DATA__ + {info}]
    call qword ptr [rcx+0x48]            # SetInfo
    add rsp, 0x38

    # ------------------------------------------------------------ close
    sub rsp, 0x28
    mov rcx, r14
    call qword ptr [rcx+0x10]            # Close
    add rsp, 0x28

    ret
"""


def _layout():
    """Place every data region once, sequentially; return blob plus offsets."""
    blob = bytearray()
    blob += b"\x00" * FIXED_END
    blob[GUID_OFF:GUID_OFF + 16] = GUID_SIMPLE_FILE_SYSTEM
    blob[BUF_OFF:BUF_OFF + len(PAYLOAD)] = PAYLOAD

    def reserve(payload, align=16):
        nonlocal blob
        while len(blob) % align:
            blob += b"\x00"
        offset = len(blob)
        blob += payload
        return offset

    info_guid = reserve(GUID_FILE_INFO)
    tmp = reserve(pebuild.utf16z(TMP_PATH))
    final = reserve(pebuild.utf16z(FINAL_PATH))

    # EFI_FILE_INFO: Size 0x00, FileSize 0x08, PhysicalSize 0x10, times
    # 0x18..0x38, Attribute 0x48, FileName 0x50 (UTF-16, NUL-terminated).
    name = pebuild.utf16z(FINAL_PATH)
    info = bytearray(0x50 + len(name))
    struct_pack = pebuild.qword
    info[0x00:0x08] = struct_pack(len(info))          # Size
    info[0x08:0x10] = struct_pack(len(PAYLOAD))       # FileSize
    info[0x10:0x18] = struct_pack(len(PAYLOAD))       # PhysicalSize
    info[0x48:0x50] = struct_pack(0x20)               # Attribute: archive
    info[0x50:] = name
    info_off = reserve(bytes(info))

    return bytes(blob), {"info_guid": info_guid, "tmp": tmp, "final": final,
                         "info": info_off, "info_size": len(info)}


def build_image():
    blob, off = _layout()
    source = SOURCE.format(
        guid=GUID_OFF, iface=IFACE_OFF, volume=VOLUME_OFF, handle=HANDLE_OFF,
        size=SIZE_OFF, buf=BUF_OFF, tmp=off["tmp"], final=off["final"],
        info_guid=off["info_guid"], info=off["info"],
        info_size=off["info_size"],
        create_rw=(EFI_FILE_MODE_CREATE | EFI_FILE_MODE_READ
                   | EFI_FILE_MODE_WRITE),
        length=len(PAYLOAD))
    layout = pebuild.build_ex(source, data=blob)
    return layout.image, layout.data_address


def main():
    image, data_address = build_image()
    print("built PE image: %d bytes" % len(image))

    volume = FakeVolume("FS0")
    volume.add(FINAL_PATH, content=b"boot-count=41\n")

    emu = Emulator(image, volumes=[volume]).run()

    print()
    print(emu.report())
    print()
    print("--- volume after the run ---")
    print(volume.tree())
    print()
    print("--- notes (argument detail) ---")
    for note in emu.notes:
        print("  " + note)

    ok = (emu.fault is None
          and emu.statuses_of("File.Write") == [0]
          and emu.statuses_of("File.Flush") == [0]
          and emu.statuses_of("File.SetInfo") == [0]
          and emu.statuses_of("File.Close") == [0])
    print()
    print("RESULT:", "OK" if ok else "FAILED")
    print("payload in guest memory:", emu.read(data_address + BUF_OFF,
                                              len(PAYLOAD)))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
