"""Layout facts extracted from the EDK2 headers, and the engine that agrees.

Why this exists
---------------
``emuefi/api.py`` is the single source of truth for every offset the fake
firmware serves. That is also its weakness, and the project paid for it: four
protocol GUIDs and the whole tail of ``EFI_LOADED_IMAGE_PROTOCOL`` were wrong
for months, because every test compared the catalogue against constants that
came out of the catalogue.

A guest that reads the wrong offset does not crash. It reads a neighbouring
field, gets a plausible value, and carries on. Nothing inside this repository
can notice. Something outside has to say so, and the closest thing to "outside"
that is available offline is the firmware interface headers that EDK2 ships.

So this module is a second opinion with an independent derivation:

* :class:`TypeTable` builds sizes and alignments from the C declarations
  themselves -- ``typedef UINT64 EFI_LBA;`` is resolved by reading the typedef,
  not by a hand-written table that could repeat the same mistake.
* :func:`parse_aggregates` reads ``typedef struct { ... } NAME;`` out of the
  header text, following member order.
* :func:`layout` lays a member list out the way a C compiler does: each member
  is aligned to its own alignment, the aggregate is padded to its strictest
  member.
* :data:`VENDORED` names the headers kept in ``tests/spec/``.

The headers are vendored, not downloaded at test time: a test suite that needs
the network to know whether an offset is right will be skipped exactly when it
matters. ``tools/fetch_spec_headers.py`` refreshes them on demand.

What this module deliberately does not do
-----------------------------------------
It does not encode any offset. Every number it produces is computed. If the
engine and the headers are both wrong in the same way the check is useless, so
``tests/test_spec.py`` validates the engine against values transcribed by hand
from the UEFI specification text -- a third derivation, independent of both.
"""

import pathlib
import re

#: Header files vendored under ``tests/spec``.
VENDORED = (
    "Base.h",
    "ProcessorBind.h",
    "UefiSpec.h",
    "UefiBaseType.h",
    "UefiMultiPhase.h",
    "DevicePath.h",
    "FileInfo.h",
    "GlobalVariable.h",
    "GraphicsOutput.h",
    "LoadImage.h",
    "SimpleFileSystem.h",
    "SimpleNetwork.h",
    "SimpleTextIn.h",
    "SimpleTextOut.h",
)

SPEC_DIR = pathlib.Path(__file__).resolve().parent / "spec"

#: Scalar types and their (size, alignment) on x64. Only the fixed-width UEFI
#: base types are listed; everything else is derived from a typedef, so a
#: mistake here cannot silently propagate to a hundred structs.
SCALARS = {
    "UINT8": (1, 1), "INT8": (1, 1), "CHAR8": (1, 1), "BOOLEAN": (1, 1),
    "CHAR16": (2, 2), "UINT16": (2, 2), "INT16": (2, 2),
    "UINT32": (4, 4), "INT32": (4, 4),
    "UINT64": (8, 8), "INT64": (8, 8),
    "UINTN": (8, 8), "INTN": (8, 8),
    "VOID": (0, 1),
}

#: C keywords that appear as the base of a ``typedef`` in the headers, e.g.
#: ``typedef unsigned __int64 UINT64;`` in ``ProcessorBind.h``. These are the
#: compiler's own types, not UEFI types, and a UEFI typedef built on one must
#: not be allowed to override the fixed-width entry in :data:`SCALARS` -- which
#: is what happens if the parser cannot tell the two apart. ``UINT32`` would
#: become "unknown unsigned, give up" and every struct using it would fail to
#: lay out.
C_KEYWORDS = frozenset((
    "unsigned", "signed", "int", "char", "short", "long", "float", "double",
    "void", "const", "volatile", "__int64", "__int32", "__int16", "__int8",
))

#: Aggregates that appear only behind a pointer. Their size is unknown and
#: irrelevant; their alignment is 8 because the pointer that refers to them is.
OPAQUE_ALIGN = 8

#: C enums in this ABI are ``int``. UEFI declares every enum-based type with
#: ``typedef enum {...} EFI_NAME;`` and passes those by value as UINT32-sized
#: arguments, as the specification's own prototypes show.
ENUM_SIZE_ALIGN = (4, 4)


def strip_comments(text):
    """Remove C and C++ comments, preserving newlines."""
    text = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"),
                  text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


class TypeTable:
    """Sizes and alignments for the types a header set declares.

    Think of it as the compiler's symbol table for ``sizeof`` and
    ``_Alignof``, built by reading the declarations rather than by being told
    the answers.
    """

    def __init__(self, scalars=None):
        self.types = dict(SCALARS if scalars is None else scalars)
        self.pointer_typedefs = set()

    # ---------------------------------------------------------------- queries
    def has(self, name):
        return name in self.types

    def size_align(self, name, pointer_depth=0):
        """Return ``(size, alignment)``; raise ``KeyError`` if unknown."""
        if pointer_depth:
            return (8, 8)
        size, align = self.types[name]
        if size is None:
            raise KeyError(name)
        return (size, align)

    def add(self, name, size, align):
        self.types[name] = (size, align)

    # --------------------------------------------------------------- ingestion
    def absorb(self, text):
        """Read every ``typedef`` in ``text``. Repeat until nothing changes.

        Typedef chains are not ordered -- ``EFI_GUID`` may be declared after a
        struct that uses it -- so one pass is not enough. Absorbing repeatedly
        resolves the chain regardless of file order, which matters because the
        headers are read as one concatenated stream.
        """
        for _ in range(8):
            before = len(self.types)
            self._absorb_typedefs(text)
            self._absorb_aggregates(text)
            if len(self.types) == before:
                return

    def _absorb_typedefs(self, text):
        # Function pointer typedefs: ``typedef RETURN (EFIAPI *NAME)(ARGS);``
        for m in _FUNCTION_POINTER.finditer(text):
            name = m.group("name")
            self.types.setdefault(name, (8, 8))
            self.pointer_typedefs.add(name)

        # Scalar and pointer aliases: ``typedef UINTN EFI_TPL;``
        for m in _TYPEDEF.finditer(text):
            base, stars, name = m.group("base"), m.group("stars"), m.group("name")
            if name in self.types:
                continue
            if base in ("struct", "union", "enum"):
                continue
            if base in C_KEYWORDS:
                # ``typedef unsigned __int64 UINT64;`` -- the base is the
                # compiler's own type, already in SCALARS under ``name``.
                continue
            if base not in self.types:
                continue
            try:
                size, align = self.size_align(base, len(stars))
            except KeyError:
                continue
            self.types[name] = (size, align)

        # Opaque handles: ``typedef struct _EFI_FOO EFI_FOO;``
        for m in _OPAQUE.finditer(text):
            self.types.setdefault(m.group("name"), (None, OPAQUE_ALIGN))

        # Enums: ``typedef enum { A, B } EFI_NAME;``
        for m in _ENUM.finditer(text):
            self.types.setdefault(m.group("name"), ENUM_SIZE_ALIGN)

    def _absorb_aggregates(self, text):
        for kind, body, name in parse_aggregates(text):
            if self.has(name):
                continue
            result = layout(body, self)
            if result is None:
                continue
            total, align, _ = result
            # A union's size is its largest member, not the sum.
            if kind == "union":
                total = _union_size(body, self)
                if total is None:
                    continue
            self.types[name] = (total, align)


_FUNCTION_POINTER = re.compile(
    r"typedef\s+[\w\s\*]+\s*\(\s*EFIAPI\s*\*\s*(?P<name>\w+)\s*\)\s*\([^;]*\)\s*;")
_TYPEDEF = re.compile(
    r"typedef\s+(?P<base>\w+)\s+(?P<stars>\**)\s*(?P<name>\w+)\s*;")
_OPAQUE = re.compile(r"typedef\s+(?:struct|union)\s+\w+\s+(?P<name>\w+)\s*;")
_ENUM = re.compile(r"typedef\s+enum\s*\w*\s*\{[^}]*\}\s*(?P<name>\w+)\s*;", re.S)
_AGGREGATE = re.compile(
    r"typedef\s+(?P<kind>struct|union)\s*(?:\w+)?\s*\{(?P<body>.*?)\}\s*"
    r"(?P<name>\w+)\s*;", re.S)


def parse_aggregates(text):
    """Yield ``(kind, body, name)`` for every ``typedef struct {...} NAME;``."""
    for m in _AGGREGATE.finditer(strip_comments(text)):
        yield m.group("kind"), m.group("body"), m.group("name")


def members(body):
    """Split a struct body into declarations, one per member."""
    out = []
    for declaration in body.split(";"):
        declaration = " ".join(declaration.split())
        if not declaration or declaration.startswith("#"):
            continue
        out.append(declaration)
    return out


_MEMBER = re.compile(
    r"^(?P<type>\w+)\s*(?P<stars>\**)\s*(?P<name>\w+)\s*"
    r"(?P<array>\[[^\]]*\])?\s*(?::\s*\d+)?$")


def _member_parts(declaration):
    """Parse one member declaration into ``(type, stars, name, count)``."""
    m = _MEMBER.match(declaration)
    if not m:
        return None
    count = 1
    array = m.group("array")
    if array:
        inner = array[1:-1].strip()
        if not inner.isdigit():
            return None                  # flexible array member: FileName[]
        count = int(inner)
    return m.group("type"), m.group("stars"), m.group("name"), count


def layout(body, types):
    """Lay out a struct body. Returns ``(size, align, fields)`` or ``None``.

    ``fields`` is a list of ``(offset, name, type, count)``. ``None`` means a
    member used a type that ``types`` does not know yet, which is not an error:
    the caller absorbs types in several passes.
    """
    offset, align, fields = 0, 1, []
    for declaration in members(body):
        parts = _member_parts(declaration)
        if parts is None:
            return None
        tname, stars, name, count = parts
        try:
            size, member_align = types.size_align(tname, len(stars))
        except KeyError:
            return None
        align = max(align, member_align)
        offset += (member_align - offset % member_align) % member_align
        fields.append((offset, name, tname + stars, count))
        offset += size * count
    total = offset + (align - offset % align) % align
    return total, align, fields


def _union_size(body, types):
    biggest = 0
    for declaration in members(body):
        parts = _member_parts(declaration)
        if parts is None:
            return None
        tname, stars, _name, count = parts
        try:
            size, _ = types.size_align(tname, len(stars))
        except KeyError:
            return None
        biggest = max(biggest, size * count)
    return biggest


def load_types(directory=None):
    """Build a :class:`TypeTable` from every vendored header."""
    directory = pathlib.Path(directory or SPEC_DIR)
    text = "\n".join(
        strip_comments((directory / name).read_text(
            encoding="utf-8", errors="replace"))
        for name in VENDORED if (directory / name).exists())
    table = TypeTable()
    table.absorb(text)
    return table


def aggregates(directory=None):
    """Return ``{name: (kind, body)}`` for every struct and union in the set."""
    directory = pathlib.Path(directory or SPEC_DIR)
    text = "\n".join(
        strip_comments((directory / name).read_text(
            encoding="utf-8", errors="replace"))
        for name in VENDORED if (directory / name).exists())
    return {name: (kind, body)
            for kind, body, name in parse_aggregates(text)}


def describe(name, types=None, aggregates_map=None):
    """Return ``(size, align, [(offset, field, type)])`` for one aggregate."""
    types = types or load_types()
    aggregates_map = aggregates_map or aggregates()
    if name not in aggregates_map:
        raise KeyError(name)
    kind, body = aggregates_map[name]
    if kind == "union":
        total = _union_size(body, types)
        return total, types.size_align(name, 0)[1], []
    result = layout(body, types)
    if result is None:
        raise ValueError("could not lay out %s" % name)
    total, align, fields = result
    return total, align, [(off, fname, ftype) for off, fname, ftype, _ in fields]
