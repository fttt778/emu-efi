# The header, checked by a compiler

`uefi header` generates a C header from the same catalogue the fake firmware is
built from. Until this was written, nothing compiled it. Every example in this
repository is assembly, so the header's only consumer was `tests/test_cheader.py`,
which parses it with pycparser and sums the declared member widths against the
catalogue.

That is a real check and it caught real defects -- two of them, listed in
`docs/architecture.md`. It is not the check that matters most, and the header
shipped broken twice while it was green.

## What pycparser could not see

The generator emitted this:

```c
typedef struct {                     /* no tag */
  UINT64 Signature;
  UINT32 Revision;
  UINT32 HeaderSize;
  UINT32 CRC32;
  UINT32 Reserved;
} EFI_TABLE_HEADER;
```

and later, in `EFI_SYSTEM_TABLE`:

```c
struct _EFI_TABLE_HEADER Hdr;        /* a tag nobody declared */
```

A parser reads a member declaration and reports what it says. Deciding whether
the type it names is *complete* is semantic analysis, and pycparser does not do
it. So `Hdr` was a member of incomplete type -- in the first member of the
system table, the struct every UEFI application reaches before it does anything
-- and the header was invalid C that no consumer could use.

The same defect was in `EFI_GUID` and `EFI_INPUT_KEY`. Three hand-written
structs in the preamble, all three untagged, all three referred to by tag
elsewhere. `pycparser` accepted all of it.

A compiler rejects it outright, and says which line.

## What is now checked

`tests/test_cheader_cc.py` and `tests/test_build_with_cc.py`, both driven by a
real compiler:

| Check | What it would catch |
|---|---|
| the header compiles as C11 | any declaration naming a type that does not exist |
| `-Wall -Wextra -Werror` | a warning in a generated header is a defect, not something to mute |
| `sizeof(Name)` equals the catalogue's size | padding the firmware does not have, or a missing member |
| `offsetof(Name, field)` equals the catalogue's offset, every field | a field the compiler placed differently than the catalogue claims |
| a program built from it runs on the fake firmware | a method called at the wrong slot, a struct the program uses wrongly |
| the program drew at the cursor it asked for | `ConOut->SetCursorPosition` reached through the table in use |
| two builds are byte-identical | anything time- or path-dependent leaking into the output |
| a deliberately broken program fails at run time | the guards above are actually checking something |

The fifth and sixth are the ones that could not be done before. They are not
measuring a struct; they are measuring a *program* using the header against the
emulator, which catches the class of error where a struct is right and a method
offset is wrong.

## The loop, in full

```bash
python -m emuefi header > uefi.h        # or let the builder write it
python -m emuefi build app.c app.efi --cc
python -m emuefi run app.efi
```

A real run:

```
$ python -m emuefi build demo.c demo.efi --cc
wrote demo.efi (6236 bytes)
$ python -m emuefi run demo.efi
--- firmware calls ---
  ConOut.OutputString                      x1   [EFI_SUCCESS]
--- screen ---
  | built by uefi build --cc
OK: 18 instructions, 1 firmware calls
```

That is C, compiled by gcc, linked as PE32+ subsystem 10, loaded by the fake
firmware, calling a method through a table at the catalogue's offset. Every
link in that chain was checked by something other than itself.

## The flags, and why each one is required

`emuefi/cbuild.py` documents these; the short version, because each has a
failure mode that is silent rather than loud:

| Flag | Without it |
|---|---|
| `-mno-red-zone` | the compiler puts locals 128 bytes below `rsp`; firmware does not switch stacks on interrupt, so they get overwritten |
| `-fshort-wchar` | `L"text"` is UTF-32, and the firmware prints the first half of each character and then a NUL |
| `-ffreestanding` | the compiler assumes a hosted implementation and may emit calls to `memcpy` that do not exist here |
| `-nostdlib` | same, at link time: a program calling `printf` gets a symbol resolution rather than an error |
| `-Wl,--subsystem,10` | the image is a console program and firmware will not load it |
| `-Wl,--image-base,0x100000` | matches `pebuild`, so the emulator's default layout applies |

The build fails on an undefined symbol rather than producing an image that
crashes on its first line of output. `test_an_undefined_symbol_fails_the_link`
holds that.

## Getting a compiler

None was installed on the machine this was developed on, and the checks above
would have skipped silently -- which is the worst outcome for a check whose
purpose is to catch silent failures.

`tools/fetch_cc.py` downloads w64devkit, a self-contained gcc for Windows,
verifies it against the SHA-256 GitHub publishes for the release asset, and
unpacks it beside the repository. No installer, no PATH change, no
administrator rights. On Linux and macOS a compiler is normally present and the
script does nothing.

```bash
python tools/fetch_cc.py            # install
python tools/fetch_cc.py --check    # report what is available
```

Both `emuefi.cbuild.find_compiler` and `tests/ccprobe.find_compiler` look in the
same places, and the second asks the first's script rather than keeping its own
copy of the rule -- two copies of a path rule drift, and the symptom of drift is
that the check silently stops running.

## What a green run means now

| State | Meaning |
|---|---|
| compiler present, all pass | the header compiles strict, its layout is what the catalogue claims, and a program built from it drives the firmware correctly |
| no compiler, tests skip | the header was **not** verified by a compiler; pycparser still guards it; run `tools/fetch_cc.py` for the full check |

The suite reports which state it is in rather than letting a skip look like a
pass.
