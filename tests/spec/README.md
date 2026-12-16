# Vendored EDK2 headers

These are unmodified copies of the EDK2 firmware interface headers, taken from
`tianocore/edk2` (`MdePkg/Include/...`). They are vendored so the test suite
can compute struct layouts independently of `emuefi/api.py` without needing
network access.

| File | Upstream path |
|---|---|
| `Base.h` | `MdePkg/Include/Base.h` |
| `ProcessorBind.h` | `MdePkg/Include/X64/ProcessorBind.h` |
| `UefiSpec.h` | `MdePkg/Include/Uefi/UefiSpec.h` |
| `UefiBaseType.h` | `MdePkg/Include/Uefi/UefiBaseType.h` |
| `UefiMultiPhase.h` | `MdePkg/Include/Uefi/UefiMultiPhase.h` |
| `DevicePath.h` | `MdePkg/Include/Protocol/DevicePath.h` |
| `FileInfo.h` | `MdePkg/Include/Guid/FileInfo.h` |
| `GlobalVariable.h` | `MdePkg/Include/Guid/GlobalVariable.h` |
| `GraphicsOutput.h` | `MdePkg/Include/Protocol/GraphicsOutput.h` |
| `LoadImage.h` | `MdePkg/Include/Protocol/LoadedImage.h` |
| `SimpleFileSystem.h` | `MdePkg/Include/Protocol/SimpleFileSystem.h` |
| `SimpleNetwork.h` | `MdePkg/Include/Protocol/SimpleNetwork.h` |
| `SimpleTextIn.h` | `MdePkg/Include/Protocol/SimpleTextIn.h` |
| `SimpleTextOut.h` | `MdePkg/Include/Protocol/SimpleTextOut.h` |

Copyright is held by the EDK2 contributors (Intel Corporation and others); each
file carries its own copyright line and `SPDX-License-Identifier:
BSD-2-Clause-Patent`. They are not covered by the repository's MIT license.

Refresh them with `python tools/fetch_spec_headers.py` (or `--check` to verify
the set is present). `tests/speccheck.py` parses these files directly -- it
never hard-codes an offset -- and `tests/test_catalogue_against_spec.py`
compares the result with `emuefi/api.py`.
