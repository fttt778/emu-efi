"""Validate the generated C header by actually parsing it.

There is no C compiler in this environment, and that gap let the header ship
broken twice:

* ``UINT8[2] Length;`` -- the catalogue's array notation emitted verbatim, which
  no compiler accepts.
* ``EFI_GRAPHICS_OUTPUT_MODE_INFORMATION`` declared 0x28 when the specification
  says 0x24, so the generator inserted four bytes of padding that do not exist.

Both were invisible to the rest of the suite because nothing consumed the
header. This file consumes it two ways:

1. ``pycparser`` parses it as C99. That catches syntax.
2. The declared member widths are summed and compared to the catalogue. That
   catches layout.

Neither needs a compiler, and both fail loudly.
"""

import re

import pytest

from emuefi import api, cheader

pycparser = pytest.importorskip(
    "pycparser", reason="pycparser is needed to validate the header's C syntax")

#: Minimal stand-ins for the hosted headers. The generated file includes
#: <stdint.h>, which pycparser cannot resolve on its own: it is a parser, not a
#: preprocessor with a system include path.
STDINT_STUB = """\
typedef unsigned long long uint64_t;
typedef unsigned int       uint32_t;
typedef unsigned short     uint16_t;
typedef unsigned char      uint8_t;
typedef short              int16_t;
typedef int                int32_t;
"""


def preprocess(text):
    """Strip what pycparser cannot handle, keeping the declarations.

    ``#include``/``#define`` go, comments go, and ``EFIAPI`` becomes nothing --
    it is ``__attribute__((ms_abi))`` in the real header and pycparser has no
    notion of attributes. The ABI marker does not affect layout or syntax, so
    dropping it keeps the check honest.
    """
    # A macro definition can continue over lines with a trailing backslash;
    # deleting only the ``#define`` line leaves the continuation behind as a
    # stray initializer, which is what pycparser then complains about.
    body = re.sub(r"^[ \t]*#[^\n]*\\\n(?:[^\n]*\\\n)*[^\n]*$", "", text, flags=re.M)
    body = re.sub(r"^[ \t]*#.*$", "", body, flags=re.M)
    body = re.sub(r"/\*.*?\*/", "", body, flags=re.S)
    # EFIAPI appears only in the form "(EFIAPI *Name)". Replacing it with
    # nothing leaves "( *Name)", and the space keeps pycparser from reading it
    # as a declarator; collapse to "(*Name)", which is the standard spelling
    # for a function pointer in a struct.
    body = re.sub(r"\(\s*EFIAPI\s*\*", "(*", body)
    return body


@pytest.fixture(scope="module")
def header():
    return cheader.generate()


def test_header_parses_as_c99(header):
    """The whole file must be valid C, not just plausible-looking."""
    from pycparser import c_parser

    source = STDINT_STUB + preprocess(header)
    parser = c_parser.CParser()
    try:
        parser.parse(source, filename="uefi.h")
    except Exception as exc:                        # noqa: BLE001
        # Show the offending line, because pycparser's message alone is thin.
        line = int(re.search(r"uefi\.h:(\d+)", str(exc)).group(1))
        text = source.splitlines()[line - 1]
        raise AssertionError(
            "generated header is not valid C: %s\n  %s" % (exc, text.strip())
        ) from exc


def test_every_array_declaration_puts_brackets_on_the_name(header):
    """``UINT8[2] Length;`` is what the catalogue says and what C rejects.

    This is the specific shape of the first header bug, kept as its own test
    because the general parse above would only say "line N is wrong".
    """
    for line in preprocess(header).splitlines():
        stripped = line.strip()
        if not stripped.endswith(";"):
            continue
        # A type followed by brackets with no identifier between them.
        assert not re.search(r"\b[A-Za-z_][A-Za-z0-9_]*\[\d+\]\s+\w+\s*;",
                             stripped), (
            "array brackets must follow the member name: %s" % stripped)


def test_declared_offsets_match_the_catalogue(header):
    """Sum each member's width and compare to the catalogue's offsets.

    Stronger than "the total size matches": this walks the members in order and
    checks that each one starts exactly where the catalogue says. A single
    dropped or mis-sized field shifts everything after it and fails here even
    when the totals happen to line up.
    """
    sizes = {s.name: s.size for s in api.STRUCTS.values() if s.size}
    widths = dict(cheader.TYPE_SIZE)
    widths.update(sizes)
    # Typedefs the preamble defines as scalars or pointers; they are not in
    # TYPE_SIZE because TYPE_SIZE describes catalogue types only.
    widths.update({
        "EFI_IMAGE_UNLOAD": 8,        # function pointer
        "EFI_EVENT_NOTIFY": 8,        # function pointer
        "VOID": 0,                    # never used as a value type
    })

    def width_of(declaration):
        """Bytes a single member declaration occupies."""
        decl = declaration.split("/*")[0].strip()
        if "*" in decl:
            return 8
        match = re.search(r"\[\s*(\d+)\s*\]\s*;?$", decl)
        count = int(match.group(1)) if match else 1
        if match:
            decl = decl[:match.start()].strip()
        # A function pointer member is 8 bytes on x64.
        if "(" in decl and "*" in decl:
            return 8
        # ``struct _EFI_TIME CreateTime`` -> look up EFI_TIME.
        tagged = re.match(r"struct\s+_(\w+)", decl)
        if tagged:
            one = widths.get(tagged.group(1))
            return None if one is None else one * count
        type_name = decl.split()[0] if decl.split() else ""
        one = widths.get(type_name)
        if one is None:
            return None
        return one * count

    checked = 0
    for struct in api.STRUCTS.values():
        body = _struct_body(header, struct.name)
        if body is None:
            continue
        cursor = 0
        for field in struct.fields:
            decl = _member_for(body, field.name)
            if decl is None:
                # Flexible array members are emitted with a [1] declarator; if
                # the member is missing entirely that is a real problem.
                pytest.fail("%s.%s is not declared in the header"
                            % (struct.name, field.name))
            if field.offset > cursor:
                # The generator must have emitted a pad of exactly this size.
                pad = field.offset - cursor
                assert re.search(r"UINT8\s+_pad%02x\[%d\]" % (cursor, pad), body), (
                    "%s: expected a %d-byte pad at 0x%02x"
                    % (struct.name, pad, cursor))
            assert cursor <= field.offset, (
                "%s.%s: declared at 0x%02x but the catalogue wants 0x%02x"
                % (struct.name, field.name, cursor, field.offset))
            width = width_of(decl)
            if width is None:
                continue
            cursor = field.offset + width
            checked += 1
        if struct.size is not None and cursor < struct.size:
            pad = struct.size - cursor
            assert re.search(r"UINT8\s+_pad%02x\[%d\]" % (cursor, pad), body), (
                "%s: expected %d bytes of trailing pad at 0x%02x"
                % (struct.name, pad, cursor))
    assert checked > 40, "only %d members were checked" % checked


def _struct_body(header, name):
    """The text between a struct's braces, or ``None`` if not emitted."""
    # ``[^{}]*`` for the body keeps the match inside one brace level, so a
    # later struct with the same trailing typedef name cannot be picked up and
    # the earlier ``EFI_GUID`` body is not swallowed.
    pattern = re.compile(
        r"typedef struct[^{]{0,80}\{([^{}]*)\}\s*%s\s*;" % re.escape(name),
        re.S)
    match = pattern.search(header)
    return match.group(1) if match else None


def _member_for(body, field_name):
    """The declaration line for ``field_name`` inside a struct body."""
    for line in body.splitlines():
        # Drop a trailing comment first: a member with a note ends in
        # ``;  /* ... */`` and would otherwise not look like a declaration.
        stripped = re.sub(r"/\*.*?\*/", "", line).strip()
        if not stripped.endswith(";"):
            continue
        if re.search(r"\b%s\b" % re.escape(field_name), stripped):
            return stripped
    return None


def test_gop_mode_information_is_the_size_the_spec_says():
    """0x24, not 0x28.

    ``PixelInformation`` is ``EFI_PIXEL_BITMASK``: four UINT32, 16 bytes. Nine
    UINT32 in total is 36 bytes. The catalogue said 0x28 and the generator
    faithfully padded the difference, which would have put
    ``PixelsPerScanLine`` four bytes past where a guest reads it.
    """
    struct = api.struct_for("EFI_GRAPHICS_OUTPUT_MODE_INFORMATION")
    assert struct.size == 0x24
    offsets = {f.name: f.offset for f in struct.fields}
    assert offsets["PixelFormat"] == 0x0C
    assert offsets["RedMask"] == 0x10
    assert offsets["ReservedMask"] == 0x1C
    assert offsets["PixelsPerScanLine"] == 0x20


def test_file_info_uses_efi_time_members(header):
    """The three timestamps must be EFI_TIME, not three scalars.

    EFI_FILE_INFO's fixed part is 0x50 precisely because each timestamp is 16
    bytes: 0x08 + 0x08 + 0x08 + 3*0x10 + 0x08 = 0x50.
    """
    body = _struct_body(header, "EFI_FILE_INFO")
    assert body is not None
    for name in ("CreateTime", "LastAccessTime", "ModificationTime"):
        decl = _member_for(body, name)
        # Tags are spelled ``struct _EFI_TIME`` because the structs are
        # mutually referential; either spelling is 16 bytes, but this is what
        # the generator emits.
        assert decl is not None and (
            decl.startswith("struct _EFI_TIME ") or decl.startswith("EFI_TIME ")), (
            "%s should be an EFI_TIME, got %r" % (name, decl))
    assert "CHAR16 FileName[1];" in body
