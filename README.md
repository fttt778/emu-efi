# emuefi

Run UEFI applications in userspace, then assert on the firmware calls they made.

`emuefi` is a UEFI-model test harness. You give it a PE32+ EFI application; it
maps the image into an emulated address space, presents a fake firmware built
from real UEFI 2.10 structure layouts, and records every protocol call the
application makes -- in order, with arguments and status codes.

```
pip install emuefi            # unicorn only
pip install emuefi[build]     # + keystone, to assemble test programs from asm
pip install emuefi[all]       # + capstone for `uefi disasm`, + pytest
```

## Why

Testing a boot loader usually means a reboot. That is a poor feedback loop for
a bug like "the file opened but `Read` returned `EFI_BUFFER_TOO_SMALL`", because
each attempt costs a power cycle and gives you a photograph of a screen.

`emuefi` turns those into a unit test:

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

`Emulator` accepts either a path or the image bytes. The volumes you pass in are
what the guest sees; nothing touches your real filesystem.

When it fails you get the ordered call trace, so you know exactly which call
returned what:

```
--- firmware calls ---
  BS.LocateProtocol                        x1   [EFI_SUCCESS]
  SFS.OpenVolume                           x1   [EFI_SUCCESS]
  File.Open                                x1   [EFI_NOT_FOUND]
```

## What it is not

It does not emulate firmware. There is no CSM, no PEI/DXE dispatch, no ACPI, no
interrupt controller, and no attempt at timing fidelity. OVMF under QEMU tests
the *firmware*; `emuefi` tests *your application's protocol sequence*. The two
answer different questions, and the fast one is the one you want in CI.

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
them. They found seven interface defects that 330 tests written against the
emulator could not, all of the same shape: a field the fake firmware filled in
was zero, or an argument it accepted was ignored. `docs/02-real-binaries.md`
has the list and why each one mattered.

## Writing it in C

The generated header is not decoration: it compiles, and it is checked by a
real compiler rather than only by a parser.

```bash
python -m emuefi build app.c app.efi --cc   # writes uefi.h if absent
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

No compiler on the machine? `python tools/fetch_cc.py` fetches a portable gcc,
verifies its SHA-256 against the published release asset, and unpacks it beside
the repository. No installer, no PATH change.

The header is verified three ways: gcc compiles it with `-Wall -Wextra -Werror`;
`sizeof`/`offsetof` are compared field by field against the catalogue; and a
program built from it is run against the emulator and asserted to draw where it
asked to draw. `docs/03-header-under-a-compiler.md` explains what that caught
which a parser could not -- a member of incomplete type, in the first member of
the system table, that pycparser reported as fine and no consumer could use.

## The toolkit

The emulator is one part. The `uefi` command exposes the rest, and it works
from a bare checkout with no install:

```bash
python -m emuefi api tables        # the services tables and their sizes
python -m emuefi api runtime       # every Runtime Services method, with args
python -m emuefi api struct EFI_TIME
python -m emuefi api protocols     # GUIDs, from the spec, checked by tests
python -m emuefi disasm 4889d0488b4040ff5008c3
python -m emuefi inspect app.efi
python -m emuefi build app.asm app.efi
python -m emuefi run app.asm
python -m emuefi header > uefi.h   # C header matching what is modelled
```

Every command takes `--json`. The offsets, argument lists and GUIDs come from
one catalogue, `emuefi/api.py`, and `tests/test_api_catalog.py` checks that
catalogue against the tables the emulator actually builds — so the
documentation cannot claim something the firmware does not do.

`disasm` is the one worth trying first. A firmware call is an indirect call
through a pointer, and the offset is the entire meaning of the instruction:

```
0x00001004  4889d0      mov rax, rdx
0x00001007  488b4040    mov rax, qword ptr [rax + 0x40]
0x00001016  ff5008      call qword ptr [rax + 8]
                        -> ConOut.OutputString
```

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
| Simple Text Output | all eight methods, accumulated into `screen` |
| Simple Text Input | `Reset`, `ReadKeyStroke` from a scripted key queue |
| Simple File System | `OpenVolume` plus the full `EFI_FILE_PROTOCOL` (open, read, write, seek, get/set info, flush, delete) |
| Graphics Output | `QueryMode`, `SetMode`, `Blt` |
| Simple Network | all fourteen methods, transmit/receive with real frame bytes |
| Loaded Image | device path, load options, parent handle |
| Device paths | parse and build file path, hard drive, PCI, end nodes |

Two behaviours are modelled deliberately, because real drivers get them wrong:

* `Read` at end of file returns `EFI_SUCCESS` with `Size = 0`. A loop that
  treats success as "more data" hangs on hardware; it hangs here too.
* `Receive` on an empty queue returns `EFI_NOT_READY`, not an error.
* `GetVariable` with `Data == NULL` returns `EFI_BUFFER_TOO_SMALL` and writes
  the required size, per spec 8.2.1 — not `EFI_SUCCESS`. The two-call
  size-then-read pattern only works if this is right.

The variable store is keyed by `(VendorGuid, Name)`, because names are not
unique on their own: `BootOrder` exists in the global namespace and nowhere
else, but two vendors may both define `Setup`. Boot-services-only variables
stop being visible once `ExitBootServices` has been called.

## Observability

Everything the guest did, from the outside:

```python
emu.screen                 # everything written to ConOut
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

## Writing test programs

You can point it at a prebuilt `.efi`, which is the normal case. For tests, it
is often nicer to assemble a small program instead of checking in a binary, so
`pebuild` turns x86-64 assembly into a PE32+ application:

```python
from emuefi import pebuild

image = pebuild.build(source_asm, data=pebuild.utf16z("hello\r\n"))
```

Inside the source, `__DATA__` is the absolute address of the data blob. See
`docs/architecture.md` for the assembler's quirks -- it is an assembler, not a
linker, and its directive support is narrow enough to be worth reading about
before writing anything long.

## Faults are explicit

A guest that jumps into nothing, never returns, or exhausts the instruction
budget produces a `fault` string rather than silently finishing:

```python
emu = Emulator(image, max_instructions=1_000_000).run()
assert emu.fault is None, emu.fault
```

The instruction budget matters because Unicorn's own timeout returns without
raising on some platforms, which would otherwise make "finished" and "gave up"
look identical.

## Examples

```
python examples/hello.py       # minimal: one ConOut call
python examples/readfile.py    # locate -> open volume -> open -> read -> close
python examples/writefile.py   # fail-safe write: write temp, flush, rename
python examples/getvar.py      # RuntimeServices->GetVariable, present and absent
python examples/sysinfo.py     # a real program: firmware vendor, console, clock
python examples/snake.py       # a game, with the input and loop safety story
python examples/wrong_slot.py  # the bug this exists for: right status, blank screen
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

```python
from examples import snake

game, emu = snake.play(keys=[], max_turns=10)   # no input at all
assert emu.fault is None                        # it still finished
assert game.turns == 10
```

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

Each prints the call trace and exits non-zero if the expectation fails, so they
double as smoke tests.

## Tests

```
pip install -e .[build,test]
pytest
```

441 tests, about 9 seconds, no firmware images. Two groups are conditional and
say so when they skip: the real-binary tests need EFI binaries on the host, and
the C-header tests need a compiler. On a bare Linux CI runner both are present,
so the full set runs.

One environment note that costs an afternoon if you hit it: Unicorn probes
memory by triggering and catching access violations, and on Windows
`faulthandler` installs a vectored exception handler that prints a full Python
traceback for each probe. The mapping still succeeds, but the output becomes
unreadable. `pyproject.toml` therefore passes `-p no:faulthandler`. Calling
`faulthandler.disable()` in a `conftest.py` does not work, because pytest
re-installs the plugin afterwards.

## Documentation

`docs/README.md` is the index. The numbered files there are the lessons --
each one an account of something outside this repository that disagreed with
it: the EDK2 headers, Windows' own EFI binaries, gcc, a real Linux kernel.

## License

MIT.
