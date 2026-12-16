# Documentation

What is here, and which one to read for what.

The numbered files are the **lessons** -- each one is an account of something
outside this repository that disagreed with it, and what was done about that.
They are numbered in the order they were written, not in order of importance.

| File | What it is | Read it when |
|---|---|---|
| [design.md](design.md) ([中文](design.zh-CN.md)) | The shape of the code: diagrams, memory map, module map, extension guide | First, after the README |
| [architecture.md](architecture.md) | How the emulator works, and the traps that shaped it | Before changing `emulator.py`, `api.py`, `cheader.py` or `pebuild.py` |
| [01-ace-notes.md](01-ace-notes.md) | What `uefi drivers` found on this machine, and why the emulator cannot run a Windows kernel driver | You are wondering what a driver analyser is doing in a UEFI project |
| [02-real-binaries.md](02-real-binaries.md) | Seven defects found by running Windows' own EFI binaries against the fake firmware | Before trusting any test that was written against the emulator |
| [03-header-under-a-compiler.md](03-header-under-a-compiler.md) | The generated C header, compiled by gcc instead of only parsed | Before touching `cheader.py` or `cbuild.py` |
| [04-local-linux.md](04-local-linux.md) | Running the suite on a real Linux under QEMU, from Windows | You need to exercise the ELF link path locally |
| [05-ovmf-and-driver-survey.md](05-ovmf-and-driver-survey.md) | Booting the FAT32 images on real OVMF firmware, and the section/entropy survey of 629 drivers | Before changing `fat32.py` or `drivers.py`, or when curious what a real machine's drivers look like |

## The one rule

Every numbered document ends in the same conclusion, and it is the reason this
directory exists:

> **A check that compares a thing to itself is not a check.**

Four protocol GUIDs and the whole tail of `EFI_LOADED_IMAGE_PROTOCOL` were
wrong for months with a green test suite, because every test compared the
catalogue against constants that came out of the catalogue. What fixed that
was not more tests; it was four things from outside:

| Outside thing | Checks | Document |
|---|---|---|
| The EDK2 headers | the catalogue's offsets and GUIDs | [02](02-real-binaries.md) |
| Real EFI binaries | what the fake firmware actually does | [02](02-real-binaries.md) |
| gcc | the generated C header | [03](03-header-under-a-compiler.md) |
| A real Linux kernel | the FAT32 writer | [04](04-local-linux.md) |
| Real OVMF firmware | that the FAT32 image actually boots | [05](05-ovmf-and-driver-survey.md) |
| 629 drivers on a real machine | what "unusual section" and "high entropy" actually mean | [05](05-ovmf-and-driver-survey.md) |

## Where the project came from

`emuefi` grew out of `uefi-bootkit`, where it existed as a single 905-line
script, `src/uefi/emu_efi.py`. That script was written to answer one question
-- whether two hand-built EFI programs would do the right thing on a real
machine -- and it caught two bugs that no static check could see:

- `EFI_FILE_INFO.FileName` is a file name, not a path.
- UTF-16 CRLF is two `wchar`s, not `0x0A0D`.

It became a separate project because the question generalised: *any* EFI
program should be testable this way, not just those two. `docs/RESCUE-STATUS.md`
in that repository lists it as one of three things worth keeping, with the
note "easiest to hand to someone else, cleanest".

The numbering is a local convention borrowed from a neighbouring project
(`spt-offline/docs/01-...`); this directory used to start at 13, and now
starts at 01 so the series has no unexplained gap.

## Tests as documentation

The test suite is the other half of the story, and it is readable:

- `tests/test_real_images.py` -- what a real EFI binary is allowed to do
- `tests/test_spec.py` -- the layout engine checked against hand-transcribed
  specification values
- `tests/test_catalogue_against_spec.py` -- the catalogue checked against the
  EDK2 headers
- `tests/test_cheader_cc.py` -- the header checked by a compiler
- `tests/test_fat32.py` -- the FAT32 writer checked by an independent reader

Each of those files opens with a paragraph saying what defect it was written
to catch.
