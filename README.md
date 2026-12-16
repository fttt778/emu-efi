# emuefi

[![ci](https://github.com/fttt778/emu-efi/actions/workflows/ci.yml/badge.svg)](https://github.com/fttt778/emu-efi/actions/workflows/ci.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![python](https://img.shields.io/badge/python-3.9%2B-blue)

Run UEFI applications in userspace, then assert on the firmware calls they made.

`emuefi` is a UEFI-model test harness. You give it a PE32+ EFI application; it
maps the image into an emulated address space, presents a fake firmware built
from real UEFI 2.10 structure layouts, and records every protocol call the
application makes -- in order, with arguments and status codes.

```python
from emuefi import Emulator, FakeVolume

app = open("app.efi", "rb").read()

vol = FakeVolume("FS0")
vol.add("\\EFI\\BOOT\\app.efi", content=app)

emu = Emulator(app, volumes=[vol]).run()

assert emu.statuses_of("File.Open") == [0]
assert emu.statuses_of("File.Read") == [0]
assert emu.screen == "loaded\r\n"
```

English | [简体中文](README.zh-CN.md)

## Contents

- [Why](#why)
- [Install](#install)
- [Quick start](#quick-start)
- [What it is not](#what-it-is-not)
- [Command line](#command-line)
- [Real binaries](#real-binaries)
- [Writing it in C](#writing-it-in-c)
- [The toolkit](#the-toolkit)
- [What is modelled](#what-is-modelled)
- [Observability](#observability)
- [Examples](#examples)
- [Tests](#tests)
- [Documentation](#documentation)
- [Contributing](#contributing)
- [License](#license)

## Why

Testing a boot loader usually means a reboot. That is a poor feedback loop for
a bug like "the file opened but `Read` returned `EFI_BUFFER_TOO_SMALL`", because
each attempt costs a power cycle and gives you a photograph of a screen.

`emuefi` turns those into a unit test, in about ten milliseconds:

```
--- firmware calls ---
  BS.LocateProtocol                        x1   [EFI_SUCCESS]
  SFS.OpenVolume                           x1   [EFI_SUCCESS]
  File.Open                                x1   [EFI_NOT_FOUND]
```

When it fails you get the ordered call trace, so you know exactly which call
returned what.

## Install

Requires Python 3.9+ on x86-64 (Windows, Linux or macOS).

```bash
git clone https://github.com/fttt778/emu-efi
cd emu-efi
pip install -e ".[all]"
```

Or install straight from the repository without cloning:

```bash
pip install "emuefi[all] @ git+https://github.com/fttt778/emu-efi.git"
```

Extras, if you want to install less:

| Command | Adds |
|---|---|
| `pip install .` | `unicorn` only -- the emulator and `FakeVolume` |
| `pip install ".[build]"` | + `keystone` -- assemble test programs from asm, `uefi build` |
| `pip install ".[disasm]"` | + `capstone` -- `uefi disasm` |
| `pip install ".[test]"` | + `pytest`, `pycparser` |
| `pip install ".[all]"` | everything above |

From a checkout, `python -m emuefi` works without installing the package
(provided `unicorn` is available); it cannot pick up a stale installed copy.

## Quick start

```bash
# 1. Run the test suite -- no firmware images, no compiler needed for most of it
pytest

# 2. Assemble a tiny EFI application and execute it against the fake firmware
python -m emuefi run examples/hello.asm

# 3. Look up an offset instead of guessing it
python -m emuefi api runtime
python -m emuefi api struct EFI_SYSTEM_TABLE

# 4. Disassemble bytes and name the firmware calls they make
python -m emuefi disasm 4889d0488b4040ff5008c3
```

Expected output of step 4:

```
0x00000000  4889d0                   mov rax, rdx
0x00000003  488b4040                 mov rax, qword ptr [rax + 0x40]
0x00000007  ff5008                   call qword ptr [rax + 8]
                                  -> ConOut.OutputString
0x0000000a  c3                       ret
```

Or watch a game that runs entirely on the emulated firmware (each frame is a
real PE image executed by the emulator):

```bash
python examples/play_snake.py --demo
```

```
SNAKE   score 0  len 3  turn 30/2000
-----------------------------------------------------------------------------
|                                                                           |
|                                                                           |
|                               oo@                                         |
|                                                                           |
|                                          *                                |
|                                                                           |
-----------------------------------------------------------------------------

arrows move   q quits
```

## What it is not

It does not emulate firmware. There is no CSM, no PEI/DXE dispatch, no ACPI, no
interrupt controller, and no attempt at timing fidelity. OVMF under QEMU tests
the *firmware*; `emuefi` tests *your application's protocol sequence*. The two
answer different questions, and the fast one is the one you want in CI.

## Command line

The `uefi` command (or `python -m emuefi`) exposes the toolkit:

| Command | What it does |
|---|---|
| `uefi api tables` | Boot Services and Runtime Services tables, sizes, signatures |
| `uefi api boot` / `api runtime` | every method, with offset, signature and notes |
| `uefi api struct NAME` | one struct layout, field by field (`EFI_TIME`, `EFI_SYSTEM_TABLE`, ...) |
| `uefi api protocols` | protocol GUIDs, checked by tests against the spec |
| `uefi api status` | `EFI_STATUS` codes |
| `uefi inspect app.efi` | sections, entry, subsystem, image base |
| `uefi disasm HEX` | disassemble and name UEFI calls (also accepts `@file`) |
| `uefi build app.asm app.efi` | assemble x86-64 source into an EFI application |
| `uefi build app.c app.efi --cc` | compile C against the generated header |
| `uefi run app.efi` | run against the fake firmware and print the report |
| `uefi run app.efi --firmware` | run a real firmware binary at its own base |
| `uefi header [out.h]` | print / write the generated C header |
| `uefi image app.efi disk.img` | wrap an app in a bootable FAT32 disk image |
| `uefi drivers [DIR]` | static inventory of Windows kernel drivers |
| `uefi drivers --survey [DIR]` | section-name and entropy statistics over every `.sys` |
| `python tools/run_ovmf.py app.efi` | boot the FAT32 image on real OVMF firmware (QEMU) |

Every command accepts `--json`. Every command works from a bare checkout with
no install. `uefi run` also accepts a `.asm` source and assembles it first.

The offsets, argument lists and GUIDs come from one catalogue, `emuefi/api.py`,
and `tests/test_api_catalog.py` checks that catalogue against the tables the
emulator actually builds -- so the documentation cannot claim something the
firmware does not do.

`disasm` is the one worth trying first. A firmware call is an indirect call
through a pointer, and the offset is the entire meaning of the instruction:

```
0x00001004  4889d0      mov rax, rdx
0x00001007  488b4040    mov rax, qword ptr [rax + 0x40]
0x00001016  ff5008      call qword ptr [rax + 8]
                        -> ConOut.OutputString
```

## Real binaries

An image this project did not build is a better test of the fake firmware than
any test written against it, because it was built by somebody else and does not
care what this project believes. Point one at it:

```bash
python -m emuefi run /path/to/bootmgfw.efi --firmware
```

`--firmware` places the image at the base it was linked for and applies its
base relocations. Without it, the compact layout stays in force -- which is
what an image from `uefi build` expects.

Seven real binaries found on a normal Windows installation are exercised by the
test suite when they are present, and skipped on any host that does not have
them. They found seven interface defects that the 330 tests written against the
emulator could not, all of the same shape: a field the fake firmware filled in
was zero, or an argument it accepted was ignored. `docs/02-real-binaries.md`
has the list and why each one mattered.

## Writing it in C

The generated header is not decoration: it compiles, and it is checked by a
real compiler rather than only by a parser.

```bash
python -m emuefi build app.c app.efi --cc   # writes uefi.h beside the source if absent
python -m emuefi run app.efi
```

```c
#include "uefi.h"

EFI_STATUS EFIAPI efi_main(EFI_HANDLE image, EFI_SYSTEM_TABLE *st)
{
    static CHAR16 msg[] = L"hello from C\r\n";
    (void)image;
    st->ConOut->OutputString(st->ConOut, msg);
    return 0;
}
```

Output:

```
--- firmware calls ---
  ConOut.OutputString                      x1   [EFI_SUCCESS]

--- screen ---
  | hello from C
```

No compiler on the machine? `python tools/fetch_cc.py` fetches a portable gcc
(w64devkit), verifies its SHA-256 against the published release asset, and
unpacks it beside the repository. No installer, no PATH change.

The header is verified three ways: gcc compiles it with `-Wall -Wextra -Werror`;
`sizeof`/`offsetof` are compared field by field against the catalogue; and a
program built from it is run against the emulator and asserted to draw where it
asked to draw. `docs/03-header-under-a-compiler.md` explains what that caught
which a parser could not -- a member of incomplete type, in the first member of
the system table, that pycparser reported as fine and no consumer could use.

## The toolkit

The emulator is one part. Under the hood:

- **`emuefi.api`** -- the catalogue: offsets, argument lists, struct layouts,
  GUIDs, status codes, as data.
- **`emuefi.pebuild`** -- assemble x86-64 into a PE32+ EFI application, no C
  compiler needed. `__DATA__` is the absolute address of the data blob.
- **`emuefi.cbuild`** -- compile C against the generated header and link a PE32+
  subsystem 10 image (directly with a PE linker, or ELF + `objcopy`).
- **`emuefi.cheader`** -- generate `uefi.h` from the catalogue.
- **`emuefi.fat32`** -- build a bootable FAT32 disk image in pure Python.
- **`emuefi.disasm`** -- disassemble and name UEFI calls.
- **`emuefi.drivers`** -- static analysis of Windows kernel drivers.

If you are handing this repository to an agent, point it at
[`AGENT.md`](AGENT.md): capability limits, the failure modes that cost the most
time, and what to check before claiming a change works.

## What is modelled

Built to the layouts in UEFI 2.10, so field offsets and status codes match the
specification rather than an approximation of it.

| Area | Coverage |
|---|---|
| Boot Services | `AllocatePool`/`Pages`, `GetMemoryMap`, `HandleProtocol`, `LocateProtocol`, `LocateHandleBuffer`, `OpenProtocol`, `LoadImage`, `StartImage`, `Exit`, `ExitBootServices`, `CopyMem`/`SetMem`, `SetWatchdogTimer`, events |
| Runtime Services | `GetVariable`, `SetVariable`, `GetNextVariableName`, `QueryVariableInfo`, `GetTime`, `SetVirtualAddressMap`, `ConvertPointer`, `ResetSystem`; hardware-dependent ones return `EFI_UNSUPPORTED` rather than a null slot |
| Simple Text Output | all eight methods, accumulated into `screen` (and the 80x25 grid in `display`) |
| Simple Text Input | `Reset`, `ReadKeyStroke` from a scripted key queue |
| Simple File System | `OpenVolume` plus the full `EFI_FILE_PROTOCOL` (open, read, write, seek, get/set info, flush, delete) |
| Graphics Output | `QueryMode`, `SetMode`, `Blt` |
| Simple Network | all fourteen methods, transmit/receive with real frame bytes |
| Loaded Image | device path, load options, parent handle |
| Device paths | parse and build file path, hard drive, PCI, end nodes |

Three behaviours are modelled deliberately, because real drivers get them wrong:

* `Read` at end of file returns `EFI_SUCCESS` with `Size = 0`. A loop that
  treats success as "more data" hangs on hardware; it hangs here too.
* `Receive` on an empty queue returns `EFI_NOT_READY`, not an error.
* `GetVariable` with `Data == NULL` returns `EFI_BUFFER_TOO_SMALL` and writes
  the required size, per spec 8.2.1 -- not `EFI_SUCCESS`. The two-call
  size-then-read pattern only works if this is right.

The variable store is keyed by `(VendorGuid, Name)`, because names are not
unique on their own: `BootOrder` exists in the global namespace and nowhere
else, but two vendors may both define `Setup`. Boot-services-only variables
stop being visible once `ExitBootServices` has been called.

## Observability

Everything the guest did, from the outside:

```python
emu.screen                 # everything written to ConOut
emu.display                # the 80x25 console grid, rendered as text
emu.trace                  # [(function name, status), ...] in call order
emu.trace_summary()        # grouped, with status names decoded
emu.statuses_of("File.Read")   # just the status codes, in order
emu.called("BS.Exit")      # was it called at all
emu.notes                  # decoded arguments: modes, paths, renames, frames
emu.exit_code              # what the guest passed to BS.Exit
emu.fault                  # None, or why execution stopped early
emu.instructions           # instruction count actually executed
emu.mem_writes             # writes into the image region, capped at 128
emu.report()               # all of the above as text
```

## Examples

Every example prints the call trace and exits non-zero if its expectation
fails, so each doubles as a smoke test.

| File | What it shows |
|---|---|
| `examples/hello.py` | minimal: assemble `hello.asm`, one `ConOut.OutputString` call |
| `examples/readfile.py` | locate -> open volume -> open -> read -> close |
| `examples/writefile.py` | fail-safe write: write temp, flush, rename |
| `examples/getvar.py` | `RuntimeServices->GetVariable`, present and absent, size query |
| `examples/sysinfo.py` | a real program: firmware vendor, console, clock, read via protocols |
| `examples/snake.py` | the game's rules in Python, drawing and input through firmware |
| `examples/play_snake.py` | play it in your terminal (or `--demo` to watch) |
| `examples/snakeplay.py` | standalone `snakeplay.asm`, interactive on real firmware, verified here |
| `examples/wrong_slot.py` | the bug this exists for: right status, blank screen |

```bash
python examples/hello.py
python examples/sysinfo.py
python examples/play_snake.py --demo
```

### The game, and the part that matters more than the game

`snake.py` runs a playable snake on the emulated firmware. The board is drawn
with `SetCursorPosition` + `OutputString`, input comes through
`ConIn.ReadKeyStroke`, and a watchdog is armed on entry and disarmed on exit.
The rules live in Python and are tested without a CPU; the generated assembly
is the part that goes through the firmware.

The reason it is worth reading is not the game. A UEFI application that spins
waiting for a key hangs a real machine, and that failure mode is easy to write
by accident. Four things bound it, and each is proved by a test:

| Bound | What it stops |
|---|---|
| every turn polls a fixed number of times | a turn that waits forever |
| the game ends after `MAX_TURNS` | a session that never finishes |
| a run of empty polls ends the game | an idle machine holding the firmware |
| `Emulator(max_instructions=...)` | a program that ignores all of the above |

The last one is the backstop, and it is not theoretical: pointed at a hand
written infinite poll loop, it stops it at 300,000 instructions in 0.27 seconds
with `instruction budget exhausted`. Without it the emulator would hang
instead, which is the same failure a real machine has.

`sysinfo` is the one to read first if you want to see what the emulator is for
as a development tool rather than a test harness. It is a normal UEFI
application -- about 150 lines of x86-64 that a firmware would load off a disk
-- and it prints what the machine reports about itself:

```
UEFI system information
------------------------
vendor   : emuefi
revision : 1.0
mode     : 1
console  : 80 x 25

clock    : 2026-01-01 00:00:00
```

Every value comes from a protocol at run time. Writing it found three defects
in the fake firmware that no behavioural test had touched:

* `ConOut->Mode` (offset 0x48, past the nine methods) did not exist, so a guest
  reading the current mode dereferenced null.
* `QueryMode` only accepted mode 0 while `Mode` reported 1, so asking about the
  mode you were in returned `EFI_UNSUPPORTED`.
* The `Mode` struct's fields are `INT32`, and nothing had ever written them.

## Tests

```bash
pip install -e ".[all]"
pytest
```

467 tests, about 14 seconds, no firmware images. Three groups are conditional
and say so when they skip: the real-binary tests need EFI binaries on the host,
the C-header / C-build tests need a compiler, and the OVMF boot tests need QEMU
with its EDK2 firmware (`python tools/fetch_qemu.py`). On a bare Linux CI runner
the first two are present, so those run there.

Check what is available:

```bash
python tools/fetch_cc.py --check     # compiler for the C header/build tests
python tools/run_ovmf.py --check     # QEMU + OVMF for the boot tests
```

The OVMF tests boot an image built by `emuefi.fat32` on real EDK2 firmware and
assert the application's output reaches the serial console. What they found --
and what `uefi drivers --survey` found across 629 drivers on a Windows machine
-- is written up in
[`docs/05-ovmf-and-driver-survey.md`](docs/05-ovmf-and-driver-survey.md).

One environment note that costs an afternoon if you hit it: Unicorn probes
memory by triggering and catching access violations, and on Windows
`faulthandler` installs a vectored exception handler that prints a full Python
traceback for each probe. The mapping still succeeds, but the output becomes
unreadable. `pyproject.toml` therefore passes `-p no:faulthandler`. Calling
`faulthandler.disable()` in a `conftest.py` does not work, because pytest
re-installs the plugin afterwards.

## Documentation

Start with [`docs/design.md`](docs/design.md) ([中文](docs/design.zh-CN.md)):
how the pieces fit together, a memory map, a module map, and how to extend it.

[`docs/README.md`](docs/README.md) is the index. The numbered files there are
the **lessons** -- each one an account of something outside this repository
that disagreed with it: the EDK2 headers, Windows' own EFI binaries, gcc, a
real Linux kernel.

| Document | What it is |
|---|---|
| [`docs/design.md`](docs/design.md) | design overview, diagrams, module map, extension guide |
| [`docs/architecture.md`](docs/architecture.md) | how the emulator works and the traps that shaped it |
| [`docs/01-ace-notes.md`](docs/01-ace-notes.md) | what `uefi drivers` found on a Windows machine |
| [`docs/02-real-binaries.md`](docs/02-real-binaries.md) | seven defects found by real EFI binaries |
| [`docs/03-header-under-a-compiler.md`](docs/03-header-under-a-compiler.md) | the generated C header, compiled by gcc |
| [`docs/04-local-linux.md`](docs/04-local-linux.md) | running the suite on a real Linux under QEMU |
| [`docs/05-ovmf-and-driver-survey.md`](docs/05-ovmf-and-driver-survey.md) | booting the FAT32 image on real OVMF; the 629-driver section/entropy survey |

## Contributing

Issues and pull requests are welcome. See
[`CONTRIBUTING.md`](CONTRIBUTING.md) for the short version: run `pytest` and
`ruff check .`, add a test for what you fix, and keep the docs' "what was
wrong" notes honest.

## License

MIT -- see [`LICENSE`](LICENSE). The EDK2 headers vendored under `tests/spec/`
are BSD-2-Clause-Patent; see [`tests/spec/README.md`](tests/spec/README.md).
