"""emuefi -- run UEFI applications in userspace with unicorn.

Build a fake firmware (Boot Services, SimpleFileSystem, GraphicsOutput,
SimpleNetwork), map a PE image, and execute it. Every firmware call the guest
makes is recorded, so you can assert on the exact argument sequence.

    from emuefi import Emulator, FakeVolume

    vol = FakeVolume("FS0")
    vol.add("EFI/BOOT/hello.efi", content=open("hello.efi", "rb").read())

    emu = Emulator("hello.efi", volumes=[vol])
    emu.run()
    print(emu.screen)
    print(emu.trace_summary())
"""

from . import api, constants, devpath, pe, pebuild
from .constants import (
    EFI_BUFFER_TOO_SMALL,
    EFI_INVALID_PARAMETER,
    EFI_NOT_FOUND,
    EFI_SUCCESS,
    EFI_WRITE_PROTECTED,
    is_error,
    status_name,
)
from .devpath import (
    DevicePathNode,
    end_node,
    filepath_node,
    filepath_of,
    harddrive_node,
    pci_node,
)
from .devpath import build as build_device_path
from .devpath import parse as parse_device_path
from .emulator import (
    Emulator,
    FileHandle,
    GraphicsOutput,
    SimpleNetwork,
    run,
)
from .pe import PEImage
from .pe import load as load_pe
from .volumes import FakeVolume, FNode

__version__ = "0.1.0"

__all__ = [
    "Emulator",
    "FakeVolume",
    "FNode",
    "FileHandle",
    "GraphicsOutput",
    "SimpleNetwork",
    "PEImage",
    "DevicePathNode",
    "api",
    "constants",
    "devpath",
    "pe",
    "pebuild",
    "load_pe",
    "parse_device_path",
    "build_device_path",
    "filepath_node",
    "harddrive_node",
    "pci_node",
    "end_node",
    "filepath_of",
    "status_name",
    "is_error",
    "run",
    "EFI_SUCCESS",
    "EFI_NOT_FOUND",
    "EFI_INVALID_PARAMETER",
    "EFI_BUFFER_TOO_SMALL",
    "EFI_WRITE_PROTECTED",
    "__version__",
]
