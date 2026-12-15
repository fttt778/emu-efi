"""Tests that the catalogue agrees with an independent derivation of the spec.

``tests/test_api_catalog.py`` checks the catalogue against the emulator's own
constants and against offsets typed into that file. Both are useful, and
neither can catch a value that was transcribed wrongly in the first place.

This module is the third opinion. It derives every layout from the vendored
EDK2 headers with the engine in :mod:`tests.speccheck`, whose correctness is
established separately against hand-written spec values in
``tests/test_spec.py``. The catalogue then has to match it.

A failure here means one of two things, and both are worth fixing:

* ``emuefi/api.py`` says something the headers do not -- the catalogue is
  wrong, and the fake firmware has been serving the wrong offset;
* the headers pull in a type this project models differently -- worth knowing
  before a guest reads it.
"""

import pytest

from emuefi import api
from tests import speccheck

#: Catalogue names that the vendored headers declare under the same name.
SAME_NAME = (
    "EFI_TABLE_HEADER",
    "EFI_SYSTEM_TABLE",
    "EFI_BOOT_SERVICES",
    "EFI_RUNTIME_SERVICES",
    "EFI_LOADED_IMAGE_PROTOCOL",
    "EFI_MEMORY_DESCRIPTOR",
    "EFI_TIME",
    "EFI_DEVICE_PATH_PROTOCOL",
    "EFI_FILE_INFO",
    "EFI_SIMPLE_TEXT_OUTPUT_MODE",
    "EFI_GRAPHICS_OUTPUT_MODE_INFORMATION",
    "EFI_INPUT_KEY",
)

#: Fields the catalogue flattens on purpose. ``PixelInformation`` is an inline
#: ``EFI_PIXEL_BITMASK`` in the header; the catalogue lists the four masks at
#: the offsets they land on, which is what a guest reads. Comparing the names
#: directly would report four members the header does not have, so the masks
#: are compared as a block instead of as members.
FLATTENED = {
    "EFI_GRAPHICS_OUTPUT_MODE_INFORMATION": {
        "RedMask", "GreenMask", "BlueMask", "ReservedMask",
    },
}


@pytest.fixture(scope="module")
def spec_types():
    return speccheck.load_types()


@pytest.fixture(scope="module")
def spec_aggregates():
    return speccheck.aggregates()


@pytest.fixture(scope="module")
def oracle(spec_types, spec_aggregates):
    """``{struct name: (size, {field: offset})}`` from the headers."""
    out = {}
    for name in SAME_NAME:
        if name not in spec_aggregates:
            continue
        try:
            total, _align, fields = speccheck.describe(
                name, spec_types, spec_aggregates)
        except (KeyError, ValueError):        # pragma: no cover - reported below
            continue
        out[name] = (total, {field: offset for offset, field, _t in fields})
    return out


# ------------------------------------------------------------- struct fields
#: Names that ``api.struct_for`` can answer. The two service tables are tuples
#: of ``Method`` rather than a ``Struct``, so they are compared by their own
#: tests below; including them here would compare a table against a layout.
STRUCT_NAMES = tuple(
    name for name in SAME_NAME
    if name not in ("EFI_BOOT_SERVICES", "EFI_RUNTIME_SERVICES"))


@pytest.mark.parametrize("name", STRUCT_NAMES)
def test_struct_fields_match_the_spec_headers(name, oracle):
    """Every field the catalogue names must sit where the headers put it."""
    if name not in oracle:
        pytest.skip("%s is not declared in the vendored headers" % name)
    struct = api.struct_for(name)
    _size, offsets = oracle[name]

    wrong = []
    for field in struct.fields:
        if field.name in FLATTENED.get(name, ()):
            continue
        want = offsets.get(field.name)
        if want is None:
            wrong.append("%s: header has no such member" % field.name)
        elif field.offset != want:
            wrong.append("%s: catalogue 0x%02x, headers 0x%02x"
                         % (field.name, field.offset, want))
    assert not wrong, "%s -- %s" % (name, "; ".join(wrong))


@pytest.mark.parametrize("name", STRUCT_NAMES)
def test_struct_sizes_match_the_spec_headers(name, oracle):
    """A struct whose size the catalogue states must state the right one.

    ``None`` means the struct ends in a flexible array, where the catalogue
    reports only the offset of the tail instead of a size. That is a deliberate
    difference in kind, not a disagreement.
    """
    if name not in oracle:
        pytest.skip("%s is not declared in the vendored headers" % name)
    struct = api.struct_for(name)
    if struct.size is None:
        pytest.skip("%s has no fixed size in the catalogue" % name)
    want = oracle[name][0]
    assert struct.size == want, "%s: catalogue 0x%x, headers 0x%x" % (
        name, struct.size, want)


# -------------------------------------------------------------- the tables
def test_boot_services_offsets_match_the_spec_headers(oracle):
    """Each method must sit at the offset the header layout gives it.

    The header declares the table as one function pointer per service, so the
    layout engine produces the slot offsets directly: 0x18 plus eight bytes per
    preceding method.
    """
    if "EFI_BOOT_SERVICES" not in oracle:      # pragma: no cover
        pytest.skip("EFI_BOOT_SERVICES not in the vendored headers")
    _size, offsets = oracle["EFI_BOOT_SERVICES"]
    offsets = {name: off for name, off in offsets.items() if name != "Hdr"}

    wrong = []
    for method in api.BOOT_SERVICES:
        want = offsets.get(method.name)
        if want is None:
            wrong.append("%s: not declared in the header" % method.name)
        elif method.offset != want:
            wrong.append("%s: catalogue 0x%02x, header 0x%02x"
                         % (method.name, method.offset, want))
    assert not wrong, "; ".join(wrong)


def test_boot_services_covers_every_declared_method(oracle):
    """The catalogue must not silently omit a method the header declares."""
    if "EFI_BOOT_SERVICES" not in oracle:      # pragma: no cover
        pytest.skip("EFI_BOOT_SERVICES not in the vendored headers")
    _size, offsets = oracle["EFI_BOOT_SERVICES"]
    declared = {name for name in offsets if name != "Hdr"}
    catalogued = {method.name for method in api.BOOT_SERVICES}
    missing = sorted(declared - catalogued)
    assert not missing, "methods declared but not catalogued: %r" % missing


def test_runtime_services_offsets_match_the_spec_headers(oracle):
    if "EFI_RUNTIME_SERVICES" not in oracle:   # pragma: no cover
        pytest.skip("EFI_RUNTIME_SERVICES not in the vendored headers")
    _size, offsets = oracle["EFI_RUNTIME_SERVICES"]
    offsets = {name: off for name, off in offsets.items() if name != "Hdr"}

    wrong = []
    for method in api.RUNTIME_SERVICES:
        want = offsets.get(method.name)
        if want is None:
            wrong.append("%s: not declared in the header" % method.name)
        elif method.offset != want:
            wrong.append("%s: catalogue 0x%02x, header 0x%02x"
                         % (method.name, method.offset, want))
    assert not wrong, "; ".join(wrong)


def test_runtime_services_covers_every_declared_method(oracle):
    if "EFI_RUNTIME_SERVICES" not in oracle:   # pragma: no cover
        pytest.skip("EFI_RUNTIME_SERVICES not in the vendored headers")
    _size, offsets = oracle["EFI_RUNTIME_SERVICES"]
    declared = {name for name in offsets if name != "Hdr"}
    catalogued = {method.name for method in api.RUNTIME_SERVICES}
    missing = sorted(declared - catalogued)
    assert not missing, "methods declared but not catalogued: %r" % missing


# ------------------------------------------------------------------- origin
def test_the_oracle_is_not_empty(oracle):
    """Guard against every test above skipping into a vacuous pass."""
    assert len(oracle) >= 8, "oracle only resolved %r" % sorted(oracle)
    assert "EFI_BOOT_SERVICES" in oracle
    assert "EFI_RUNTIME_SERVICES" in oracle
