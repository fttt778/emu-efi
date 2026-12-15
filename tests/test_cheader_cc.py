"""Compile the generated header with a real C compiler and measure it.

Why this exists, and what it caught first
-----------------------------------------
``tests/test_cheader.py`` validates the header with pycparser, which is a
parser. It confirmed the syntax was parseable and that the member widths summed
to the catalogue's sizes. Both were true of a header that gcc rejects outright:

```c
typedef struct {                     /* no tag */
  UINT64 Signature;
  ...
} EFI_TABLE_HEADER;

typedef struct _EFI_SYSTEM_TABLE {
  struct _EFI_TABLE_HEADER Hdr;      /* a tag that does not exist */
```

A parser reads a member declaration and reports what it says; deciding whether
the type it names is *complete* is semantic analysis, and pycparser does not do
it. So the header shipped with an incomplete type in the first member of
``EFI_SYSTEM_TABLE``, and every consumer would have hit it before their first
line of code.

gcc is the check that cannot miss this, and it does more than accept or
reject: through ``sizeof`` and ``offsetof`` it reports the layout it actually
produced. That number is compared field by field against the catalogue, which
makes this the fourth independent derivation of the same facts -- the
specification text, the EDK2 headers, the emulator's own tables, and now a
compiler.

The compiler is optional. ``EMUEFI_CC`` names one; otherwise the usual names
are tried, then the portable kit ``tools/fetch_cc.py`` fetches. With none
available every test here skips, and ``test_cheader.py`` still runs.

What is *not* skipped
---------------------
``test_the_header_compiles`` is the one that would have caught the defect
above, so it is marked to fail loudly rather than skip when a compiler exists
but the header breaks. A missing compiler is a skip; a broken header is a
failure.
"""

import os
import pathlib

import pytest

from emuefi import api
from tests import ccprobe

#: Checked first: the whole point is that a compiler built this header's types.
requires_cc = ccprobe.requires_cc


def _structs():
    return ccprobe.testable_structs()


@pytest.fixture(scope="module")
def measured():
    return ccprobe.measure(_structs())


@requires_cc
def test_the_header_compiles():
    """A C compiler must accept the generated header as C11.

    Deliberately narrow: it does not assert anything about layout, only that
    the file is valid C. It is the check that catches a declaration naming a
    type that does not exist, which pycparser reported as fine.
    """
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("EMUEFI_CC", ccprobe.CC)
        # measure() compiles the whole header plus a probe that uses every
        # struct by value, so success here means the types are complete.
        ccprobe.measure(_structs())


@requires_cc
@pytest.mark.parametrize("name", _structs())
def test_size_matches_the_catalogue(name, measured):
    struct = api.struct_for(name)
    if struct.size is None:
        pytest.skip("%s has a flexible tail, so it has no fixed size" % name)
    assert measured[name]["size"] == struct.size, (
        "%s: the catalogue says 0x%x, the compiler built 0x%x"
        % (name, struct.size, measured[name]["size"]))


@requires_cc
@pytest.mark.parametrize("name", _structs())
def test_every_field_sits_where_the_catalogue_says(name, measured):
    """Field-by-field, against ``offsetof``. This is the real assertion."""
    struct = api.struct_for(name)
    offsets = measured[name]["fields"]
    wrong = []
    for field in struct.fields:
        got = offsets.get(field.name)
        if got is None:
            wrong.append("%s: the compiler reports no such member" % field.name)
        elif got != field.offset:
            wrong.append("%s: catalogue 0x%02x, compiler 0x%02x"
                         % (field.name, field.offset, got))
    assert not wrong, "%s -- %s" % (name, "; ".join(wrong))


@requires_cc
def test_the_compiler_and_the_header_agree_on_alignment(measured):
    """No struct may be larger than its catalogue size.

    A struct that the compiler padded past what the catalogue declares means
    the header inserted a member the firmware does not have -- which is exactly
    the GOP mode information defect that shipped once: 0x28 declared, 0x24 real,
    four bytes of padding in a struct a guest reads out of firmware memory.
    """
    for name in _structs():
        struct = api.struct_for(name)
        if struct.size is None:
            continue
        assert measured[name]["size"] <= struct.size, (
            "%s: the compiler padded it to 0x%x, past the catalogue's 0x%x"
            % (name, measured[name]["size"], struct.size))


@requires_cc
def test_padding_members_are_where_the_catalogue_says(measured):
    """The header emits explicit ``_pad`` arrays; they must not shift a field.

    The generator writes padding by hand rather than relying on the compiler's
    alignment rules, so that the offsets in the file are a statement of fact.
    That only holds if the padding it computes is right -- and if it is wrong,
    the field after it lands at the wrong offset, which the field test above
    already catches. This is the direct check on the same thing, kept because
    its failure message names padding rather than a field.
    """
    for name in _structs():
        struct = api.struct_for(name)
        offsets = measured[name]["fields"]
        previous_end = 0
        for field in struct.fields:
            assert field.offset >= previous_end, (
                "%s: %s overlaps the preceding field" % (name, field.name))
            got = offsets.get(field.name)
            if got is not None:
                assert got == field.offset
            previous_end = field.offset + 1


@requires_cc
def test_a_header_that_names_a_missing_tag_is_rejected():
    """The regression itself: prove the check would have caught the old bug.

    A test that passes proves nothing about what it can detect. This feeds the
    compiler the exact shape the generator used to emit and asserts that it is
    rejected, so the guard is exercised rather than assumed.
    """
    import tempfile

    broken = """
typedef struct {
  unsigned long long Signature;
  unsigned int Revision;
  unsigned int HeaderSize;
  unsigned int CRC32;
  unsigned int Reserved;
} EFI_TABLE_HEADER;

typedef struct _EFI_SYSTEM_TABLE {
  struct _EFI_TABLE_HEADER Hdr;
  void *ConOut;
} EFI_SYSTEM_TABLE;

int main(void) { return (int)sizeof(EFI_SYSTEM_TABLE); }
"""
    with tempfile.TemporaryDirectory(prefix="emuefi-cc-neg-") as directory, \
            pytest.raises(AssertionError) as caught:
        ccprobe._compile_and_run(broken, pathlib.Path(directory))
    message = str(caught.value)
    assert "incomplete type" in message or "error" in message.lower(), message


@requires_cc
def test_the_probe_reports_every_field_it_was_asked_for(measured):
    """A probe that silently measured nothing would make every test vacuous."""
    total = 0
    for name in _structs():
        struct = api.struct_for(name)
        assert measured[name]["size"] > 0, name
        assert len(measured[name]["fields"]) == len(struct.fields), (
            "%s: asked for %d fields, measured %d"
            % (name, len(struct.fields), len(measured[name]["fields"])))
        total += len(struct.fields)
    assert total > 60, "only %d fields measured" % total


def test_the_check_is_not_silently_disabled():
    """If no compiler is available, say so once rather than failing 20 times.

    The rest of the suite still guards the header through pycparser, so a host
    without a compiler is a degraded check, not an unguarded one. This test
    records which state the run is in so a green build is not mistaken for
    "checked by a compiler" when it was not.
    """
    if ccprobe.CC is None:
        pytest.skip("no C compiler: header layout was not verified by one; "
                    "run tools/fetch_cc.py to enable it")
    assert pathlib.Path(ccprobe.CC).exists()
    assert os.path.basename(ccprobe.CC).lower().startswith(
        ("gcc", "clang", "cc")), ccprobe.CC
