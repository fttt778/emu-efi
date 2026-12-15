"""The interactive snake: the one that runs on real firmware.

Why this needs its own tests, separate from ``test_snake.py``
------------------------------------------------------------
``snake.py`` decides every turn in Python; its tests check the rules and the
generated recording. ``snakeplay.asm`` keeps its own state and reacts to keys,
which is what a USB stick needs, and it can be wrong in ways the other cannot:
a body that does not move together, a direction the program refuses to take, a
frame that leaves its own trail behind.

Those are all bugs that were actually in it, and each one has a test here.

The assembler trap these tests exist for
----------------------------------------
keystone accepts ``[rbx+r10*4*2]`` and encodes it as ``[rbx+r10*4]`` -- the
second factor is silently dropped. The disassembly reading ``r10*4`` is the only
warning available, and it is easy to miss because the source looks right. The
symptom was a snake whose body cells were four bytes apart instead of eight, so
it drew as disconnected marks that drifted apart as it moved. The test that
catches it asserts the body is contiguous, which is what a player would notice.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "examples"))

import snakeplay  # noqa: E402


# ------------------------------------------------------------- the data layout
def test_string_offsets_line_up():
    """Every address the assembly loads must be one build_data filled.

    Hand-written offsets overlapped once -- the 75-hyphen border ran through the
    score string -- and the symptom looked like a drawing bug. Offsets are
    computed now, and this is what holds them there.
    """
    filled = {snakeplay.TABLE_BASE + offset
              for offset in snakeplay.layout().values()}
    used = snakeplay.referenced_offsets()
    assert used <= filled, "assembly reads %s which nothing fills" % (
        sorted(used - filled))


def test_every_symbol_is_used():
    """An unused symbol means a typo: the string is written and never read."""
    assert snakeplay.unreferenced_symbols() == []


def test_no_two_strings_overlap():
    """Assigning offsets by hand put the border on top of the score string."""
    placed = sorted((offset, name) for name, offset in
                    snakeplay.layout().items())
    for (offset, name), (next_offset, next_name) in zip(placed, placed[1:]):
        size = len(snakeplay.STRINGS[name].encode("utf-16-le")) + 2
        assert offset + size <= next_offset, (
            "%r at 0x%x runs to 0x%x, into %r at 0x%x"
            % (name, offset, offset + size, next_name, next_offset))


def test_build_data_places_each_string_where_the_layout_says():
    data = snakeplay.build_data()
    for name, offset in snakeplay.layout().items():
        absolute = snakeplay.TABLE_BASE + offset
        raw = snakeplay.STRINGS[name].encode("utf-16-le") + b"\x00\x00"
        assert data[absolute:absolute + len(raw)] == raw, name


# ------------------------------------------------------------------ first run
def test_the_program_builds():
    built = snakeplay.build()
    assert built.image[:2] == b"MZ"
    assert len(built.image) > 1024


def test_it_starts_with_a_contiguous_body():
    """Four cells in a row on one line.

    The ``*4*2`` bug separated them by four bytes instead of eight, so the body
    read back as garbage coordinates and drew as scattered marks. This is the
    assertion that would have caught it immediately.
    """
    emu, built = snakeplay.run(keys=[], max_instructions=20_000)
    state = snakeplay.read_state(emu, built.data_address)

    assert state["length"] == 4
    assert len(state["body"]) == 4
    row = state["body"][0][1]
    assert all(cell[1] == row for cell in state["body"]), state["body"]
    columns = [cell[0] for cell in state["body"]]
    assert columns == sorted(columns, reverse=True), columns
    for left, right in zip(columns, columns[1:]):
        assert left - right == 1, "body cells are not adjacent: %s" % state["body"]


def test_the_head_leads_the_body():
    emu, built = snakeplay.run(keys=[], max_instructions=20_000)
    state = snakeplay.read_state(emu, built.data_address)
    assert (state["head_col"], state["head_row"]) == state["body"][0]


# ---------------------------------------------------------------- the bounds
def test_no_input_still_terminates():
    """The property that matters on real hardware: silence must not hang."""
    emu, built = snakeplay.run(keys=[], max_instructions=400_000)
    assert emu.fault is None, emu.fault
    state = snakeplay.read_state(emu, built.data_address)
    assert state["reason"] != 0, "the game never ended"


def test_the_turn_limit_is_enforced():
    emu, built = snakeplay.run(keys=[], max_instructions=4_000_000)
    state = snakeplay.read_state(emu, built.data_address)
    assert state["turns"] <= 1001
    assert state["reason"] in (1, 2, 3), state["reason"]


def test_an_infinite_poll_is_stopped_by_the_instruction_budget():
    """The backstop. A program that ignores every other bound still cannot run."""
    source = """
    sub rsp, 0x28
.spin:
    jmp .spin
    """
    from emuefi import Emulator, pebuild
    layout = pebuild.build_ex(source, data=bytearray(64))
    emu = Emulator(layout.image, max_instructions=50_000)
    emu.run()
    assert emu.fault is not None
    assert "instruction budget" in emu.fault


def test_the_watchdog_is_armed_and_disarmed():
    """A program that leaves a watchdog running resets the machine minutes
    later, which looks like a hardware fault and is not one."""
    emu, built = snakeplay.run(keys=[], max_instructions=400_000)
    statuses = emu.statuses_of("BS.SetWatchdogTimer")
    assert len(statuses) == 2, statuses
    assert all(status == 0 for status in statuses)


# --------------------------------------------------------------------- input
@pytest.mark.parametrize("scan,direction", [
    (snakeplay.SCAN_DOWN, 2),
    (snakeplay.SCAN_UP, 0),
])
def test_an_arrow_key_sets_the_direction(scan, direction):
    emu, built = snakeplay.run(keys=[(0, 0, scan)], max_instructions=60_000)
    state = snakeplay.read_state(emu, built.data_address)
    assert state["direction"] == direction


def test_a_reversal_is_refused():
    """Turning 180 degrees folds the head into its own neck. The program must
    ignore it rather than kill the player for something they cannot see."""
    # Start heading right; pressing left must not take effect.
    emu, built = snakeplay.run(keys=[(0, 0, snakeplay.SCAN_LEFT)],
                               max_instructions=60_000)
    state = snakeplay.read_state(emu, built.data_address)
    assert state["direction"] == 1, "the snake reversed into itself"


def test_the_quit_key_ends_the_game():
    emu, built = snakeplay.run(keys=[(0, ord("q"), 0)], max_instructions=60_000)
    state = snakeplay.read_state(emu, built.data_address)
    assert state["reason"] == 4
    assert emu.fault is None


def test_the_escape_key_also_quits():
    emu, built = snakeplay.run(keys=[(0, 0x1B, 0)], max_instructions=60_000)
    state = snakeplay.read_state(emu, built.data_address)
    assert state["reason"] == 4


# ---------------------------------------------------------------- what it drew
def test_the_board_is_drawn_through_the_firmware():
    """The picture comes from an executed PE image, not from Python."""
    emu, built = snakeplay.run(keys=[], max_instructions=60_000)
    assert emu.called("ConOut.ClearScreen")
    assert emu.called("ConOut.SetCursorPosition")
    assert emu.called("ConOut.OutputString")
    assert emu.called("ConIn.ReadKeyStroke")

    display = emu.display
    assert "SNAKE" in display
    assert "-" * 40 in display, "the top border is missing"
    assert "@" in display, "the snake is missing"
    assert "*" in display, "the food is missing"


def test_the_body_draws_as_one_run():
    """A contiguous body must draw as a contiguous run of characters.

    This is the player-visible form of the ``*4*2`` bug: the cells were drawn
    four bytes apart, so the snake appeared as separate marks.
    """
    emu, built = snakeplay.run(keys=[], max_instructions=20_000)
    rows = [line for line in emu.display.splitlines() if "@" in line]
    assert rows, "no snake drawn"
    # At least one row must contain a run of two or more heads.
    assert any("@@@" in row for row in rows), rows


def test_the_game_keeps_its_state_inside_the_board():
    emu, built = snakeplay.run(keys=[], max_instructions=200_000)
    state = snakeplay.read_state(emu, built.data_address)
    for col, row in state["body"]:
        assert 1 <= col <= 74, (col, row)
        assert 2 <= row <= 21, (col, row)
