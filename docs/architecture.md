# Architecture

How `emuefi` runs a UEFI application without firmware, and the specific traps
that shaped the design.

## The shim mechanism

Firmware functions are called through tables of function pointers, so the guest
never needs to know where our Python code lives -- it needs a *callable address*
that returns a status in `RAX` and preserves the calling convention.

One page of memory holds that:

```
SHIM_BASE = 0x30000000, SHIM_SIZE = 0x1000, stride 0x10 -> 4096 slots
each slot:  C3 00 00 ...        (ret, then padding)
```

Every firmware function gets its own slot, so the address identifies the
function. A single `UC_HOOK_CODE` covers the page; when the guest calls into it,
the hook looks up the slot, runs the Python handler, writes the status into
`RAX`, and the slot's `ret` returns control to the guest.

```
guest:  call qword ptr [ConOut + 0x08]
        └─> 0x30000010   (ConOut.OutputString's slot)
              hook fires: handler(uc) -> status
              RAX = status
              ret
```

Returning instead of emulating a stub keeps the calling convention the guest's
problem, which is what you want: if the guest has the ABI wrong, the run breaks
the same way it would on hardware.

## Calling convention

Microsoft x64: `RCX`, `RDX`, `R8`, `R9`, then the stack. `_arg(uc, n)` is
**1-based** and reads accordingly, with stack arguments at
`[RSP + 0x28 + (n - 5) * 8]` -- `0x28` being the return address plus the 32-byte
shadow space.

The one detail that catches everyone: **the first argument of every protocol
method is `This`**. So `FileProtocol->Open`'s real first parameter, `NewHandle`,
is `_arg(uc, 2)`:

```
Open(This, NewHandle*, FileName, OpenMode, Attributes)
     1      2          3         4          5 (stack)
```

Reading it as `_arg(uc, 1)` yields the protocol pointer and every subsequent
argument shifts by one, which produces plausible-looking wrong behaviour rather
than a crash.

## Memory layout

| Region | Base | Size | Purpose |
|---|---|---|---|
| Image | `0x00100000` | 1 MiB | the PE image, mapped at its `ImageBase` |
| Stack | `0x10000000` | 1 MiB | `RSP` starts at the top minus `0x1000` |
| Heap | `0x20000000` | 16 MiB | bump allocator backing `AllocatePool`/`Pages` |
| Shim | `0x30000000` | 4 KiB | the `ret` page described above |
| Data | `0x40000000` | 64 KiB | `HALT_ADDR` lives at the base |

`HALT_ADDR` is pushed as the return address before `emu_start`, so a normal
`ret` from the entry point lands there and stops execution. Its first byte is a
`ret` as well, so a stray extra return is harmless rather than fatal.

Nothing else is mapped. An access outside these regions raises
`UC_HOOK_MEM_UNMAPPED` and becomes `emu.fault`, which is how a wild jump is
reported instead of quietly executing zeroes.

## Structure offsets

Offsets live in module-level constants rather than inline literals, so a wrong
number is visible as a name. The tables below are the ones most worth
double-checking against UEFI 2.10 when something behaves oddly.

**EFI_SYSTEM_TABLE** -- `Signature 0x00`, `FwVendor 0x18`, `ConIn 0x30`,
`ConOut 0x40`, `StdErr 0x50`, `RuntimeServices 0x58`, `BootServices 0x60`,
`NumberOfTableEntries 0x68`, `ConfigurationTable 0x70`.

**EFI_BOOT_SERVICES** (after the 24-byte table header) -- `AllocatePages 0x28`,
`GetMemoryMap 0x38`, `AllocatePool 0x40`, `CreateEvent 0x50`,
`HandleProtocol 0x98`, `LocateHandle 0xB0`, `LoadImage 0xC8`, `StartImage 0xD0`,
`Exit 0xD8`, `ExitBootServices 0xE8`, `SetWatchdogTimer 0x100`,
`OpenProtocol 0x118`, `ProtocolsPerHandle 0x130`,
`LocateHandleBuffer 0x138`, `LocateProtocol 0x140`, `CopyMem 0x160`,
`SetMem 0x168`.

**EFI_RUNTIME_SERVICES** (after the same 24-byte header) -- `GetTime 0x18`,
`SetTime 0x20`, `GetWakeupTime 0x28`, `SetWakeupTime 0x30`,
`SetVirtualAddressMap 0x38`, `ConvertPointer 0x40`, `GetVariable 0x48`,
`GetNextVariableName 0x50`, `SetVariable 0x58`,
`GetNextHighMonotonicCount 0x60`, `ResetSystem 0x68`, `UpdateCapsule 0x70`,
`QueryCapsuleCapabilities 0x78`, `QueryVariableInfo 0x80`. HeaderSize is
`0x88` -- the last field plus 8 -- the same convention `BootServices` uses for
its `0x1A0`. The table signature is `'RUNTSERV'` (`0x56524553544E5552`), not
the reversal of it.

**EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL** -- `Reset 0x00`, `OutputString 0x08`,
`TestString 0x10`, `QueryMode 0x18`, `SetMode 0x20`, `SetAttribute 0x28`,
`ClearScreen 0x30`, `SetCursorPosition 0x38`, `EnableCursor 0x40`.

**EFI_FILE_PROTOCOL** -- `Revision 0x00`, `Open 0x08`, `Close 0x10`,
`Delete 0x18`, `Read 0x20`, `Write 0x28`, `GetPosition 0x30`,
`SetPosition 0x38`, `GetInfo 0x40`, `SetInfo 0x48`, `Flush 0x50`.

**EFI_FILE_INFO** -- `Size 0x00`, `FileSize 0x08`, `PhysicalSize 0x10`, three
timestamps `0x18`–`0x38`, `Attribute 0x48`, `FileName 0x50` (UTF-16,
NUL-terminated). The fixed part is `0x50`, which is why a `GetInfo` buffer that
is not at least `0x50 + name` bytes gets `EFI_BUFFER_TOO_SMALL`.

**EFI_GRAPHICS_OUTPUT_PROTOCOL** -- `Revision 0x00` (a `UINT32`), then
`QueryMode 0x08`, `SetMode 0x10`, `Blt 0x18`, `Mode 0x20`. Unlike the file and
network protocols, GOP opens with a 32-bit revision rather than a 64-bit one;
the following pointer fields still start on 8-byte boundaries because the
compiler pads the revision to `0x08`. Reading `QueryMode` at `0x00` because
"there is no revision field" is a mistake worth not making.

**EFI_SIMPLE_NETWORK_PROTOCOL** -- `Revision 0x00`, `Start 0x08`, `Stop 0x10`,
`Initialize 0x18`, `Reset 0x20`, `Shutdown 0x28`, `ReceiveFilters 0x30`,
`StationAddress 0x38`, `Statistics 0x40`, `MCastIpToMac 0x48`, `NvData 0x50`,
`GetStatus 0x58`, `Transmit 0x60`, `Receive 0x68`.

`WaitForPacket 0x70` and `Mode 0x78` finish the table. `WaitForPacket` is left
as a null pointer here rather than a shim: it is optional in the specification,
so a driver that calls it unconditionally should fail, not be quietly helped
along.

`Receive` writes three out-parameters besides filling the buffer: the frame
length into `*BufferSize`, the sender's MAC into `*SrcAddr`, and the
destination MAC into `*DestAddr`, with the ethertype into `*Protocol`. The MAC
and protocol writes are easy to omit and impossible to notice until a driver's
address filter silently drops every packet -- the buffer is correct, the status
is `EFI_SUCCESS`, and nothing works. Frame layout is `dest[0:6]`, `src[6:12]`,
`ethertype[12:14]`.

An empty receive queue reports `EFI_NOT_READY` with `*HeaderSize` and
`*BufferSize` cleared, rather than an error, so a polling driver can tell
"nothing arrived yet" from "something is wrong".

## Assembler constraints

`pebuild` uses keystone, which is an assembler rather than a linker, and its
directive support is narrow. Verified behaviour:

| Form | Result |
|---|---|
| `#` and `//` comments | work |
| `;` comments | **rejected** -- LLVM MC syntax, `;` is not a comment |
| `.byte` `.ascii` `.align` `.equ` | work |
| `db` `dw` `dq` `times` `asciz` | **rejected** -- invalid mnemonic |
| C-style escapes inside `.ascii` | **rejected** |

So all data is emitted from Python and referenced from assembly through
`.byte`-free constructs: strings are built with `pebuild.utf16z()` and passed as
the `data` blob.

### `__DATA__` must be a label, not an `.equ` constant

This one is worth stating plainly, because it produces a bug that looks like a
memory corruption:

```
.equ __DATA__, 0x101040
mov r11, [__DATA__]        # -> 4c8b1d40101000  =  mov r11, [rip+0x101040]
```

keystone treats an `.equ` symbol used inside a memory operand as an extern
needing relocation, so it encodes RIP-relative and the effective address lands
at `rip + 0x101040`, which is nowhere near the data. The same expression inside
`lea` is encoded correctly, so some references to the blob work and others read
garbage -- a genuinely confusing failure.

A locally defined label resolves during assembly and encodes absolutely:

```
mov r11, [__DATA__]        # -> 4c8b1c2520101000  =  mov r11, [0x101020]
...
.align 16
__DATA__:
```

`pebuild.build()` therefore appends that trailing label to the caller's source.
Because a trailing label assembles to nothing, the label's address is exactly
the assembled text length, so no iteration is needed -- the earlier two-pass
loop existed only to work around the `.equ` behaviour.

The label's *absolute address* is available from `pebuild.build_ex()` as
`layout.data_address`. Tests and examples need it to read guest memory back,
since data offsets in the source are relative to `__DATA__`.

## Instruction budget

`Emulator(max_instructions=...)` counts every executed instruction through
`UC_HOOK_CODE` and stops the run with an explicit fault once the budget is
spent.

This exists because Unicorn's own `emu_start(..., timeout=...)` returns
*silently* on this platform when the timeout expires -- no exception, no signal.
A guest stuck in a spin loop would then look identical to a guest that finished
normally, with `fault is None`. Counting instructions ourselves turns the
runaway into an inspectable condition.

`run()` also checks afterwards whether execution actually reached `HALT_ADDR`,
and if not reports that, so "left the program without reaching the halt address"
covers the remaining paths.

## Two environment traps

**`faulthandler` × Unicorn.** Unicorn probes for valid memory by triggering and
catching access violations. On Windows, `faulthandler` installs a *vectored*
exception handler that runs before Unicorn's own and prints
`Windows fatal exception: access violation` with a full Python traceback. The
mapping actually succeeds and execution continues, but every `mem_map` call
floods the output. `pytest` enables `faulthandler` by default.

The fix is `addopts = -p no:faulthandler` in the pytest configuration.
`faulthandler.disable()` inside `conftest.py` does **not** work, because the
plugin re-installs the handler afterwards.

**Unicorn's `count=` argument.** On this platform it can hang rather than
return, which is the second reason the instruction budget is implemented above
the API instead of delegated to it.

## Why GUIDs are asserted against text, not against each other

Four of the eight protocol GUIDs were wrong, and the whole test suite passed
anyway. They were wrong in a way that reads as a transcription slip rather than
a logic error: `SimpleTextOutput` was `388bc721-4158-11d3-9a96-0090273fc14d`
where the spec says `387477c2-69c7-11d2-8e39-00a0c969723b`, `SimpleNetwork`
had a digit transposed, `GraphicsOutput` was invented outright. Only
`SimpleFileSystem`, `DevicePath` and `FileInfo` were right.

Nothing caught it because every test compared `HandleProtocol` output against
`constants.GUID_*` — the same constant the emulator had written into the table.
A value checked only against itself always agrees with itself.

So `tests/test_runtime_services.py` asserts each GUID against its canonical
**text** form, copied from the UEFI spec and the edk2 headers, through
`guid_str()`. Mutating one byte of `GUID_GRAPHICS_OUTPUT` back to the old value
fails the test; that is the check that was missing.

The bug was not cosmetic. `_interface_for` compares the requested GUID against
these constants, so a guest asking `HandleProtocol` for the real
`GraphicsOutput` or `SimpleNetwork` GUID got `EFI_NOT_FOUND`: two protocols the
emulator claims to model, unreachable because their GUID was wrong.
`SimpleTextOutput` was wrong too, but it is reached through
`SystemTable->ConOut` rather than by GUID lookup, so there the damage was
limited to the trace label.

Two rules follow, and they apply to every table in this project:

* Assert against the specification, never against the constant under test.
* Store GUIDs with the text form in a comment directly above the bytes. A raw
  sixteen-byte list is not reviewable by eye, which is how four wrong ones
  survived review.

## The catalogue, and three more bugs it found

`emuefi/api.py` holds the offsets, argument lists, struct layouts and GUIDs as
data. The emulator builds its tables from it, `uefi api` prints it, `uefi
header` generates C from it, and `uefi disasm` names calls with it.

Writing it down once revealed three firmware bugs that no behavioural test had
noticed, because those tests were written against the same wrong assumptions:

| Bug | Symptom for a guest |
|---|---|
| `EFI_LOADED_IMAGE_PROTOCOL` wrong from 0x30 | `LoadOptions` read a pointer into the image instead of the boot argument |
| Boot Services `HeaderSize` reported `0x1A0` | Walking the table by `HeaderSize` ran 48 bytes past the end |
| Boot Services slot `0xA0` (`Reserved`) was a live stub | The spec-retired slot answered instead of being NULL |

The LoadedImage one is the instructive case. `LoadOptionsSize` and
`LoadOptions` belong at `0x30` and `0x38`; the emulator had put
`ImageCodeType`, `ImageDataType`, `ImageBase` and `ImageSize` there instead, so
every field after `Reserved` sat four slots too early. A loader that reads the
boot argument — the normal thing to do with this protocol — got a number where
it expected a `CHAR16*` and would have printed garbage or faulted.

Nothing caught it because no test read the struct. `test_loaded_image_full_
layout_matches_the_firmware` now checks each populated field, and the mutation
that reintroduces the old layout fails it.

The general lesson is the same one as the GUID section above: **a value checked
only against itself always agrees with itself**. The catalogue is useful not
because it is data but because `tests/test_api_catalog.py` compares it to the
spec, to the emulator's own constants, and to the constructed firmware — three
independent things, none of which is "the catalogue".

## The second opinion: the headers, and a real bootloader

The three checks above are still all inside this repository. They caught the
errors that came from typos, but they cannot catch an error that both the
catalogue and the test got from the same misreading of the specification, and
they say nothing about whether a guest can actually *use* what the firmware
claims to offer.

Two things were added for that, and between them they found seven defects that
396 lines of tests written against the emulator did not. `docs/02-real-binaries.md`
is the full account; the mechanism is what belongs here.

**The headers as an oracle.** `tests/speccheck.py` reads the EDK2 declarations
vendored under `tests/spec/` and computes each struct layout the way a compiler
does: resolve typedef chains, align each member, pad the aggregate. It never
encodes an offset, so it cannot repeat the catalogue's numbers back at it.
`tests/test_spec.py` then checks the engine itself against offsets transcribed
by hand from the specification text, which makes three mutually independent
sources: the text, the headers, and the catalogue. Any two agreeing is
evidence; all three agreeing is as good as it gets without a compiler.

That is how `CreateEventEx` was found missing and `EFI_MEMORY_DESCRIPTOR` was
found to have invented a `Pad` member.

**The binaries as a judge.** `tests/test_real_images.py` runs the EFI binaries
that ship with Windows. They are the only thing here that was built against
the real specification by somebody with no knowledge of this project, and they
object immediately to anything the emulator got wrong:

| The firmware supplied | The guest did |
|---|---|
| `LoadedImage.DeviceHandle == 0` | `HandleProtocol(0, &DevicePath)` → NULL; fault |
| `LoadedImage.FilePath == NULL` | read it, fault on address 0 |
| `AllocatePages(AllocateAddress, 0x102000)` → some other address | write to `0x102000`, unmapped |
| `GetMemoryMap` claiming 0–4 GiB usable | allocate into the gap, fault |
| `DescriptorSize = 48` | walk off the end of the map |

None of these is a typo. Each is a field or an argument that was *accepted and
ignored*, which is the failure mode a test cannot see when the test's
expectation came from the same place as the bug. The distinction the tests
draw is worth naming: a real image that stops because it wants a BCD store
this harness does not have is behaving correctly; a real image that faults on
a pointer the harness supplied is a defect here. The second is asserted
against, the first is not.

## keystone hangs on repeated assembly

`pebuild.build()` is safe to call in a test suite; `tests/` assembles do it
constantly and the suite runs in about ten seconds.

What is not safe is a loop that assembles dozens of times in one process, which
is what a brute-force bisect does ("try every prefix until one fails"). On this
platform a long enough loop stops returning rather than raising — the same
class of failure as `emu_start(count=...)` described elsewhere in this file. If
you need to find the line an assembler rejects, narrow it by hand or bisect
across separate processes; do not wrap `build()` in a loop of three digits and
wait.

## Generating C without a C compiler

`uefi header` emits a header from the catalogue. There is no compiler here, and
that gap let six real defects through:

| Defect | What a compiler would have said |
|---|---|
| `UINT8[2] Length;` | expected identifier before `[` |
| `EFI_STATUS (*Reset)(EFI_FOO *This)` inside `typedef struct _EFI_FOO` | unknown type name |
| `EFI_GRAPHICS_OUTPUT_MODE_INFORMATION` used before it was defined | unknown type name |
| `EFI_INPUT_KEY`, `EFI_TPL`, `EFI_MAC_ADDRESS`, `EFI_CAPSULE_HEADER` … missing | unknown type name |
| `EFI_LOADED_IMAGE_PROTOCOL` and `EFI_SYSTEM_TABLE` referencing each other | requires a forward-declared tag |
| GOP mode info declared 0x28 when it is 0x24 | (compiles; wrong at runtime) |

`tests/test_cheader.py` closes the gap without a compiler, two ways:

1. **`pycparser` parses the whole file as C99.** It is a pure-Python parser, so
   it costs one `pip install` and no toolchain. It found the first five.
2. **Declared offsets are checked against the catalogue**, member by member,
   including the expected pad bytes. That found the sixth.

Two details make the parse check work:

* pycparser has no preprocessor, so `#include` and `#define` are stripped --
  but a `#define` continued with a trailing backslash must be removed *with*
  its continuation lines, or the initializer is left behind as a stray `{`.
* `EFIAPI` is `__attribute__((ms_abi))`, which pycparser cannot express.
  Replacing `(EFIAPI *` with `(*` keeps the declarator valid; replacing just
  `EFIAPI` leaves `( *`, which it reads as a syntax error.

The wider lesson is the same one the GUID section makes: the header was wrong
because nothing consumed it. Tools that emit code need something that reads
the code back, or the output is only ever checked against the emitter's own
idea of what it wrote.

## The catalogue enforces itself at construction time

`Emulator.__init__` calls `_check_table_against_catalogue` for each services
table it builds. The handler dictionaries are keyed by the `BS_*`/`RT_*`
constants, which is convenient and is also how a slot silently ends up empty:
edit the catalogue, forget the handlers, and the guest calls a null pointer.

The check compares the offsets it actually populated against
`api.methods(table)` in both directions and raises `RuntimeError` naming the
offending offset. Because it runs in the constructor, a mismatch surfaces in
whichever test builds an `Emulator` first, not in a guest three layers down
where the only symptom is `EFI_INVALID_PARAMETER` from a function that was
never called.

`Reserved` (0xA0) is exempt: the specification retires that slot and requires
it to be NULL, so it is present in the catalogue and absent from the layout on
purpose. The exemption is written out rather than implied, because two files
disagreeing about a NULL is exactly the kind of thing that looks like a bug
later.

`tests/test_api_catalog.py` checks the same property from the outside; this
check is the one that fires first, and it fires in production code rather than
in a test.
