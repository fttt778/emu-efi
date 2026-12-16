# Design

How the pieces fit together, for someone about to read or change the code.
If you only want to *use* `emuefi`, the [README](../README.md) is enough; this
page explains why the code is cut the way it is.

中文版：[design.zh-CN.md](design.zh-CN.md)

## 1. The shape of the thing

`emuefi` answers one question: **given a PE32+ UEFI application, what firmware
calls does it make -- in what order, with what arguments and what results?**
It answers without firmware, in userspace, in milliseconds.

There are two front doors to the same core:

| Layer | Entry | Use it when |
|---|---|---|
| Python library | `from emuefi import Emulator, FakeVolume` | writing tests or tools |
| Command line | `python -m emuefi ...` (or `uefi ...` after install) | exploring an image, an offset, or a struct |

Everything is built around one data file, `emuefi/api.py` -- the catalogue.
The fake firmware's tables, the generated C header, `uefi api`, and the
disassembler's call names all come from it.

```mermaid
flowchart LR
    subgraph sources[Program sources]
        ASM["x86-64 asm<br/>pebuild.py"]
        CSRC["C source + uefi.h<br/>cbuild.py"]
        EXIST["existing .efi<br/>pe.py"]
    end

    CAT[("emuefi/api.py<br/>the catalogue")]
    EMU["Emulator<br/>emulator.py"]
    VOL["FakeVolume<br/>volumes.py"]
    UC[("Unicorn<br/>x86-64 CPU")]
    OUT["emu.trace<br/>emu.screen / display<br/>emu.report()"]

    ASM --> IMG["PE32+ image"]
    CSRC --> IMG
    IMG --> EMU
    EXIST --> EMU
    VOL --> EMU
    CAT --> EMU
    CAT --> HDR["cheader.py -> uefi.h"]
    CAT --> DIS["disasm.py<br/>names BS.* / RT.* / ConOut.*"]
    CAT --> CLI["cli.py<br/>uefi api / inspect / build / run / ..."]
    CLI --> EMU
    EMU --> UC
    EMU --> OUT
```

## 2. What happens during one run

```mermaid
sequenceDiagram
    participant Caller
    participant PE as pe.py
    participant Emu as Emulator
    participant Uc as Unicorn
    Caller->>PE: load(image)
    PE-->>Caller: PEImage (sections, entry, ImageBase, .reloc)
    Caller->>Emu: Emulator(image, volumes=[...])
    Emu->>Emu: map image, stack, heap, shim page, data page
    Emu->>Emu: write one `ret` per shim slot
    Emu->>Emu: build SystemTable, BootServices, RuntimeServices,<br/>protocols -- all from api.py
    Emu->>Emu: map sections, apply relocations, build LoadedImage
    Caller->>Emu: run()
    Emu->>Uc: emu_start(entry, HALT_ADDR)
    loop every instruction
        Uc-->>Emu: UC_HOOK_CODE -- instruction budget
        Uc-->>Emu: UC_HOOK_CODE inside shim page
        Emu->>Emu: read args (MS x64 ABI), run handler,<br/>write RAX, append to trace
        Emu-->>Uc: ret
    end
    Uc-->>Emu: reached HALT_ADDR (or stopped by a fault)
    Emu-->>Caller: screen, trace, fault, notes, volumes
```

In words:

1. **Parse.** `pe.py` reads the PE32+ headers: sections, entry RVA,
   `ImageBase`, `SizeOfImage`, and the `.reloc` directory.
2. **Choose a layout.** By default the image is mapped at `0x100000`, with the
   harness's own regions at fixed addresses. `--firmware`
   (`honour_image_base=True`) instead places the image at its own `ImageBase`
   and moves the harness's regions up to `0x7000_...`, because real Windows
   binaries are linked high and use absolute addresses.
3. **Build the fake firmware.** Every table is allocated in the heap region,
   and every function slot points at a distinct 16-byte slot in the shim page.
   The slot contains a single `ret` (`0xC3`).
4. **Hook the shim page.** One `UC_HOOK_CODE` covers the page. When the guest
   executes a slot, Python looks up which method that address stands for, reads
   the arguments out of `RCX/RDX/R8/R9` and the stack, runs the handler, writes
   the status into `RAX`, records `(name, status)` in `emu.trace`, and lets the
   `ret` go back to the guest.
5. **Run.** The entry point is called with `RCX = ImageHandle`,
   `RDX = SystemTable`, and a return address of `HALT_ADDR`. A normal `ret`
   from the entry point lands on `HALT_ADDR` and stops execution.
6. **Report.** After `run()`, the caller reads `emu.screen`, `emu.trace`,
   `emu.fault`, `emu.notes`, `emu.exit_code`, or calls `emu.report()`.

### Memory map (default layout)

| Region | Base | Size | Purpose |
|---|---|---|---|
| Image | `0x00100000` | 1 MiB | the PE image |
| Stack | `0x10000000` | 1 MiB | `RSP` starts near the top |
| Heap | `0x20000000` | 16 MiB | bump allocator for tables, buffers, `AllocatePool`/`Pages` |
| Shim | `0x30000000` | 4 KiB | 256 slots of 16 bytes, one `ret` each |
| Data | `0x40000000` | 64 KiB | `HALT_ADDR` at the base, plus scratch |

Nothing else is mapped. An access outside these regions becomes a `UC_HOOK_MEM_UNMAPPED`
fault and is reported in `emu.fault` -- a wild jump is visible, not silently
executed as zeroes.

With `--firmware`, the stack, heap, shim and data regions move to
`0x7000_0000_0000` and above so the image can sit at its linked base.

## 3. Module map

### Core

| Module | Responsibility | Key entry points |
|---|---|---|
| `api.py` | The UEFI catalogue as data: 44 Boot Services methods, 14 Runtime Services methods, 10 structs, 9 protocol GUIDs, 6 protocol interface tables, 22 status codes | `BOOT_SERVICES`, `RUNTIME_SERVICES`, `STRUCTS`, `PROTOCOLS`, `INTERFACES`, `method_at()`, `struct_for()`, `interface_of()` |
| `emulator.py` | The fake firmware: layout, shim page, tables, handlers, hooks, run loop, observability | `Emulator`, `GraphicsOutput`, `SimpleNetwork`, `FileHandle` |
| `pe.py` | PE32+ parsing, mapping into Unicorn, base relocations | `PEImage`, `load()`, `map_into()`, `apply_relocations()` |
| `volumes.py` | In-memory filesystem behind Simple File System (case-insensitive paths) | `FakeVolume`, `FNode` |
| `devpath.py` | Build and parse device path nodes (file path, hard drive, PCI, end) | `build()`, `parse()`, `filepath_node()`, `harddrive_node()` |
| `constants.py` | Status codes, protocol GUIDs, spec constants | `EFI_SUCCESS`, `GUID_*`, `status_name()` |

### Build and generate

| Module | Responsibility | Key entry points |
|---|---|---|
| `pebuild.py` | Assemble x86-64 source into a PE32+ EFI application (keystone). `__DATA__` is a label placed after the code, not an `.equ` constant | `build()`, `build_ex()`, `utf16z()` |
| `cbuild.py` | Compile C against `uefi.h` with a real compiler. Two link routes: a PE-capable linker, or ELF + `objcopy` | `build()`, `find_compiler()`, `BuildError` |
| `cheader.py` | Generate `uefi.h` from the catalogue, with explicit padding fields | `generate()` |
| `fat32.py` | Pure-Python FAT32 image writer (BPB, FATs, LFN entries, `.`/`..`), no dependencies | `build()`, `bootx64()`, `describe()` |

### Tools around the core

| Module | Responsibility | Key entry points |
|---|---|---|
| `cli.py` | The `uefi` command line: `api`, `inspect`, `disasm`, `build`, `run`, `header`, `image`, `drivers`; `--json` on every command | `main()` |
| `disasm.py` | Disassemble x86-64 and name firmware calls. A tiny register model tracks `SystemTable`, `BootServices`, `RuntimeServices`, `ConOut` and protocol pointers across instructions; when unsure it leaves the call unlabelled rather than guessing | `annotate()`, `describe()`, `parse_bytes()` |
| `drivers.py` | Static Windows kernel-driver inventory: PE section shape, load order from the service database, plus the population survey (section names, full/block entropy, imports). Reads files only; loads nothing | `scan()`, `early_loaders()`, `report()`, `survey()` |

### Dependency direction

```mermaid
flowchart TD
    api
    constants
    devpath --> constants
    volumes --> constants
    pe
    pebuild
    fat32
    cheader --> api
    disasm --> api
    emulator --> api
    emulator --> constants
    emulator --> devpath
    emulator --> pe
    emulator --> volumes
    cbuild --> pe
    drivers --> pe
    cli --> api
    cli -.-> emulator
    cli -.-> pebuild
    cli -.-> cbuild
    cli -.-> cheader
    cli -.-> fat32
    cli -.-> disasm
    cli -.-> drivers
```

The leaves (`api`, `constants`, `pe`, `pebuild`, `fat32`) have no internal
dependencies, so each can be used on its own. `cli.py` imports the heavy
modules lazily, inside the command that needs them, so `uefi api tables` does
not require keystone, capstone, or a compiler.

## 4. Design decisions

These are the choices that are easy to second-guess, with the reason each one
won.

**A shim page of `ret` instructions, not emulated function bodies.** Firmware
is called through function pointers in tables. The guest needs a callable
address whose slot identifies the function; it does not need machine code
there. A page of `ret` plus one code hook gives every method its own address,
runs the Python handler, and leaves the calling convention entirely to the
guest: if the guest has the ABI wrong, the run breaks the way it would on
hardware. See [architecture.md](architecture.md#the-shim-mechanism).

**One catalogue, many consumers.** The emulator's tables, `uefi api`,
`uefi header` and `uefi disasm` all read `emuefi/api.py`. If each kept its own
copy of the offsets, they would drift silently -- a wrong offset does not
crash, it calls the neighbouring function and returns a plausible status.
`Emulator.__init__` calls `_check_table_against_catalogue` and raises if the
handlers it installed and the catalogue disagree, so a mismatch surfaces the
first time an `Emulator` is constructed, not three layers down in a guest.

**Explicit faults, and an instruction budget.** Unicorn's own timeout returns
without raising on some platforms, which would make "finished" and "gave up"
look identical. `emulator.py` counts instructions through `UC_HOOK_CODE` and
sets `emu.fault` when `max_instructions` (default 50,000,000) is exceeded, and
when execution never reaches `HALT_ADDR`. Every run ends in either a halt, an
exit, or a fault string -- never in silence.

**Data, not prose, for the ABI.** Offsets, argument lists, field layouts and
GUIDs are records in `api.py`. That lets `uefi api` print them, lets the
generated C header be emitted from the same source, and -- most importantly --
lets `tests/speccheck.py` compute layouts independently from the vendored EDK2
headers and compare.

**External oracles.** A check that compares a thing to itself is not a check.
The project has been wrong in ways its own tests agreed with, so every part of
the ABI is checked against something outside the repository: the EDK2 headers,
real Windows EFI binaries, gcc, and a real Linux kernel. The lessons in
[`docs/02`](02-real-binaries.md), [`docs/03`](03-header-under-a-compiler.md)
and [`docs/04`](04-local-linux.md) record what each one caught.

**Reproducible C builds.** A PE header carries a `TimeDateStamp`; ld writes the
current time there, so two builds of the same source a second apart differed at
offset `0x88`. `cbuild.py` passes `-Wl,--no-insert-timestamp` (zero means "no
timestamp", which is legal), and the tests sleep past a second boundary and
also assert `TimeDateStamp == 0` directly.

## 5. How it is tested

The suite is part of the design, not an afterthought. Each layer has a test
that checks it against something it did not produce:

| Layer | Where | What it proves | Oracle |
|---|---|---|---|
| Catalogue vs emulator | `tests/test_api_catalog.py` | every `BS_*`/`RT_*` constant has a catalogue entry and a handler at the same offset | spec offsets typed into the test; the constructed firmware |
| Catalogue vs EDK2 headers | `tests/test_catalogue_against_spec.py`, `tests/speccheck.py` | sizes and field offsets match a compiler-style derivation from C declarations | vendored EDK2 headers (`tests/spec/`) |
| Spec engine itself | `tests/test_spec.py` | `speccheck.py` computes the right layouts | hand-transcribed UEFI 2.10 values |
| Header vs compiler | `tests/test_cheader.py`, `tests/test_cheader_cc.py`, `tests/ccprobe.py` | `uefi.h` is valid C and `sizeof`/`offsetof` match the catalogue | pycparser and gcc |
| C build | `tests/test_build_with_cc.py`, `tests/test_cbuild.py` | a C program compiles, links, runs, draws where asked; same input gives same bytes | gcc, the emulator |
| Emulator behaviour | `tests/test_emulator.py`, `test_bootservices.py`, `test_runtime_services.py`, `test_filesystem.py`, `test_network.py`, `test_tables.py` | each protocol's behaviour, including the deliberate quirks (`Read` at EOF, empty `Receive`, two-call `GetVariable`) | assertions on trace, screen and volume state |
| Real binaries | `tests/test_real_images.py` | Windows' own EFI binaries do not fault on anything the harness supplied | binaries built by someone else |
| FAT32 writer | `tests/test_fat32.py`, `tests/fat32_reader.py` | the image has a valid BPB, chains, `.`/`..` entries | an independent reader, and a real Linux kernel via `tools/run_linux_tests.py` |

Run it with:

```bash
pip install -e ".[all]"
pytest
```

467 tests, about 14 seconds. Three are skipped when a struct has a flexible
tail (nothing to measure). Three groups are conditional and say so when they
skip: the compiler tests need a C compiler (`EMUEFI_CC`, or `tools/fetch_cc.py`),
the real-binary tests need EFI binaries on the host (Windows, or
`UEFI_SAMPLES`), and the OVMF boot tests need QEMU with its EDK2 firmware
(`tools/fetch_qemu.py`).

The tests that boot real firmware live in `tests/test_ovmf.py` and drive
`tools/run_ovmf.py`; `emuefi drivers --survey` is the population view of the
driver analyser. Both are described in
[`docs/05-ovmf-and-driver-survey.md`](05-ovmf-and-driver-survey.md).

## 6. Extending it

### Add a Boot or Runtime Services method

1. Add the entry to `BOOT_SERVICES` or `RUNTIME_SERVICES` in `emuefi/api.py`
   with `_m(...)` / `_this(...)`, at the offset the specification gives
   (from the start of the table, header included).
2. Add the matching `BS_*` / `RT_*` constant in `emuefi/emulator.py`.
3. Add the handler to the `layout` dict in `_build_boot_services` /
   `_build_runtime_services`, and write the `h_*` method.
4. Run `pytest tests/test_api_catalog.py tests/test_catalogue_against_spec.py`.
   The constructor check and the catalogue tests both name the missing or
   misplaced offset if steps 1-3 disagree.
5. Add a behavioural test in `tests/test_bootservices.py` or
   `tests/test_runtime_services.py`.

### Add a struct

Add a `Struct(...)` to `STRUCTS` in `api.py` with every field's offset and
type. `tests/test_catalogue_against_spec.py` compares it with the EDK2 headers
when the struct is listed in `SAME_NAME`; `uefi header` will emit it; the gcc
probe in `tests/ccprobe.py` will measure it.

### Add a protocol

1. Add a `Protocol(name, guid, struct, note)` to `PROTOCOLS` in `api.py`, and
   its method table to `INTERFACES` if it is table-shaped.
2. Add the GUID constant to `constants.py` -- with the canonical text form in
   a comment -- and assert it against that text in the tests.
3. Wire it into `Emulator._interface_for` so `HandleProtocol`/`LocateProtocol`
   can find it.

### Add an example

Put `examples/name.py` (and `name.asm` if it assembles a guest), make it exit
non-zero on failure, add it to the **Examples** step in
`.github/workflows/ci.yml`, and add a row to the table in the README.

## 7. Reading order

1. [README](../README.md) -- what it is for, quick start.
2. This page -- the shape of the code.
3. [architecture.md](architecture.md) -- the traps that shaped it (ABI, shim,
   assembler dialect, GUIDs, the catalogue).
4. The lessons: [01](01-ace-notes.md), [02](02-real-binaries.md),
   [03](03-header-under-a-compiler.md), [04](04-local-linux.md),
   [05](05-ovmf-and-driver-survey.md).
5. Tests, in this order: `test_api_catalog.py` -> `test_emulator.py` ->
   `test_real_images.py`. Each opens with a paragraph saying what defect it
   exists to catch.
6. [`AGENT.md`](../AGENT.md) -- if you are handing the repository to an agent.
