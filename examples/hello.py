"""Assemble hello.asm and run it in the emulator. Verifies the PE builder too."""

import os
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from emuefi import Emulator, FakeVolume, pebuild  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    with open(os.path.join(HERE, "hello.asm"), encoding="utf-8") as f:
        source = f.read()

    image = pebuild.build(source, data=pebuild.utf16z("Hello from UEFI!\r\n"))
    print("built PE image: %d bytes" % len(image))

    vol = FakeVolume("FS0")
    vol.add("EFI/BOOT/hello.efi", content=image)

    emu = Emulator(image, volumes=[vol])
    emu.run()

    print()
    print(emu.report())
    print()
    print("RESULT:", "OK" if emu.screen == "Hello from UEFI!\r\n"
          and emu.fault is None else "MISMATCH")
    print("screen repr:", repr(emu.screen))
    print("fault:", emu.fault)
    return 0 if (emu.screen == "Hello from UEFI!\r\n" and emu.fault is None) else 1


if __name__ == "__main__":
    sys.exit(main())
