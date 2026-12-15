"""The snake game: rules, safety, and the firmware calls it really makes.

Two different things are being checked here, and they are worth keeping apart:

* **The rules** (:class:`snake.Game`) are plain Python, tested directly. Eating,
  wall death, self collision, the tail-follows rule, the direction reversal
  guard -- none of that needs a CPU or a firmware.

* **The safety properties** are about a real program running under the
  emulator. A UEFI application that spins waiting for input hangs a real
  machine, and the whole point of the bounded poll is that it cannot happen.
  Those tests drive the generated assembly with *no input at all*, which is the
  worst case, and assert that it terminates and says why.

The third thing checked here is that the generated code actually goes through
the firmware: cursor positioning, string output, key polling, watchdog. A game
drawn from Python state alone would pass every rules test and prove nothing
about the emulator.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "examples"))

import snake  # noqa: E402
from snake import (  # noqa: E402
    DOWN,
    LEFT,
    RIGHT,
    UP,
    Game,
    board_cells,
    build_data,
    build_turn,
    frame_paints,
)


# ---------------------------------------------------------------- the rules
def test_game_starts_with_a_snake_on_the_board():
    game = Game(seed=3)
    assert len(game.body) == 3
    assert game.score == 0
    assert game.over is None
    # The head and the body must not overlap, and must be inside the field.
    assert len(set(game.body)) == len(game.body)
    for x, y in game.body:
        assert 0 <= x < game.width and 0 <= y < game.height
    assert game.food not in game.body


def test_moving_right_advances_the_head():
    game = Game(seed=3)
    before = game.body[0]
    game.step()
    assert game.body[0] == (before[0] + 1, before[1])
    assert len(game.body) == 3


def test_eating_grows_the_snake_and_scores():
    game = Game(seed=1, food=(4, 10))
    game.body = [(3, 10), (2, 10), (1, 10)]
    event = game.step()
    assert event == "ate"
    assert game.score == 1
    assert len(game.body) == 4
    assert game.body[0] == (4, 10)
    # A new food appears somewhere the snake is not.
    assert game.food not in game.body


def test_running_into_a_wall_ends_the_game():
    game = Game(seed=1)
    game.body = [(0, 5), (1, 5)]
    game.direction = LEFT
    game.step()
    assert game.over == "wall"


def test_running_into_yourself_ends_the_game():
    game = Game(seed=1)
    game.body = [(5, 5), (6, 5), (6, 6), (5, 6)]
    game.direction = RIGHT
    game.step()
    assert game.over == "self"


def test_moving_into_the_tail_is_allowed():
    """The tail cell is vacated this turn unless the snake grows.

    Getting this wrong makes a snake die when it curls tightly, which is the
    classic implementation bug and the reason this test exists.
    """
    game = Game(seed=1, food=(40, 40))
    game.body = [(5, 5), (6, 5), (6, 6), (5, 6)]
    game.direction = DOWN          # (5,6) is the tail
    game.step()
    assert game.over is None
    assert game.body[0] == (5, 6)


def test_reversal_is_refused():
    game = Game(seed=1)
    game.direction = RIGHT
    assert game.set_direction(LEFT) is False
    assert game.direction == RIGHT
    assert game.set_direction(UP) is True
    assert game.direction == UP


def test_turn_budget_stops_the_game():
    game = Game(seed=5)
    game.turns = snake.MAX_TURNS
    game.step()
    assert game.over == "turns"


def test_food_never_lands_on_the_snake():
    game = Game(seed=11)
    for _ in range(200):
        if game.over:
            break
        assert game.food not in game.body
        game.step()


def test_seed_makes_a_game_reproducible():
    a = Game(seed=99)
    b = Game(seed=99)
    for _ in range(20):
        a.step()
        b.step()
    assert a.body == b.body
    assert a.food == b.food


# ------------------------------------------------------- the safety net
def test_play_terminates_with_no_input_at_all():
    """The property that matters most: silence must not hang the program.

    Every turn polls a bounded number of times, so a run with an empty key
    queue finishes. If this ever hangs, the bounded poll has been broken.
    """
    game, emu = snake.play(keys=[], max_turns=8, poll_budget=50)
    assert emu.fault is None, emu.fault
    assert game.turns >= 1
    # It ran to the planned horizon and stopped there.
    assert game.turns <= 8


def test_a_turn_ends_even_when_the_poll_budget_is_exhausted():
    """One turn, no keys, a small budget: ReadKeyStroke is called exactly that
    many times and then the turn returns instead of spinning."""
    source, strings = build_turn([], poll_budget=17)
    from emuefi import Emulator, pebuild
    emu = Emulator(pebuild.build_ex(source, data=build_data(strings)).image)
    emu.run()
    assert emu.fault is None
    assert len(emu.statuses_of("ConIn.ReadKeyStroke")) == 17


def test_no_input_leaves_the_returned_key_zero():
    """A turn that saw nothing must return 0, which the caller reads as
    "no key" -- not a stale value from the previous poll."""
    source, strings = build_turn([], poll_budget=5)
    from emuefi import Emulator, pebuild
    emu = Emulator(pebuild.build_ex(source, data=build_data(strings)).image)
    emu.run()
    assert emu.fault is None
    assert all(status == 0x8000000000000006
               for status in emu.statuses_of("ConIn.ReadKeyStroke"))


def test_instruction_budget_catches_a_deliberate_hang():
    """The last line of defence, proved directly with a program that spins."""
    from emuefi import Emulator
    source = """
    sub rsp, 0x28
.spin:
    jmp .spin
    """
    from emuefi import pebuild as pb
    layout = pb.build_ex(source, data=b"")
    emu = Emulator(layout.image, max_instructions=50000)
    emu.run()
    assert emu.fault is not None
    assert "instruction budget" in emu.fault


# --------------------------------------------- what the firmware really does
def test_first_turn_draws_through_the_firmware():
    """The board must be painted with cursor positioning and string output,
    not assembled in Python and asserted on. That is the difference between
    testing the game and testing the emulator."""
    game, emu = snake.play(max_turns=1, poll_budget=10)

    assert emu.fault is None
    assert emu.called("ConOut.ClearScreen")
    assert emu.called("ConOut.SetCursorPosition")
    assert emu.called("ConOut.OutputString")
    assert emu.called("ConIn.ReadKeyStroke")
    assert emu.called("BS.SetWatchdogTimer")

    # Every firmware call succeeded, except ReadKeyStroke: an empty key queue
    # is exactly what a bounded poll is supposed to see, and it answers
    # EFI_NOT_READY rather than failing.
    not_ready = 0x8000000000000006
    for name, status in emu.trace:
        if name == "ConIn.ReadKeyStroke":
            assert status in (0, not_ready), "%s returned %#x" % (name, status)
        else:
            assert status == 0, "%s returned %#x" % (name, status)


def test_first_turn_paints_the_border_and_the_snake():
    game, emu = snake.play(max_turns=1, poll_budget=10)
    display = emu.display
    lines = display.splitlines()

    assert lines[0].startswith("SNAKE"), lines[0]
    assert "-" * 20 in lines[1], "the top border is missing"
    assert "|" in lines[2], "the left border is missing"
    assert "@" in display, "the head was not drawn"
    assert "o" in display, "the body was not drawn"


def test_the_watchdog_is_armed_and_then_disarmed():
    """A program that leaves a watchdog running resets the machine minutes
    later, which looks like a hardware fault and is not one."""
    game, emu = snake.play(max_turns=2, poll_budget=10)
    statuses = emu.statuses_of("BS.SetWatchdogTimer")
    assert statuses, "SetWatchdogTimer was never called"
    # Armed once at the start and disarmed once at the end.
    assert len(statuses) == 2, statuses
    assert all(status == 0 for status in statuses)


def test_moving_updates_only_a_few_cells():
    """The diff must work: a move touches the new head, the old tail, and the
    old head changing character -- not the whole board."""
    game, emu = snake.play(max_turns=1, poll_budget=10)
    full = len(emu.statuses_of("ConOut.SetCursorPosition"))

    game2, emu2 = snake.play(max_turns=4, poll_budget=10)
    # Four turns must not cost four full repaints: the later three together
    # should add far less than three more boards.
    four = len(emu2.statuses_of("ConOut.SetCursorPosition"))
    assert four < full * 2, (
        "four turns painted %d cells; one board alone is %d -- the diff is not "
        "working" % (four, full))
    assert four > full, "four turns painted no more than one"


def test_keys_steer_the_snake():
    """Feed a key and the snake must change direction."""
    game, emu = snake.play(keys=[(snake.KEY_DOWN, 0)], max_turns=3,
                           poll_budget=10)
    assert emu.fault is None
    assert game.turns >= 2
    # It turned, so its row changed at some point.
    assert game.body[0][1] != Game(seed=7).body[0][1] or game.over


def test_quit_key_stops_the_game():
    game, emu = snake.play(keys=[(0, ord("q"))], max_turns=20, poll_budget=10)
    assert game.over == "quit"


# ------------------------------------------------------------ code generation
def test_build_turn_returns_matching_source_and_data():
    source, strings = build_turn([(0, 0, "hi"), (5, 2, "there")],
                                 poll_budget=3)
    assert "__DATA__+" in source
    assert strings == ["hi", "there"]
    data = build_data(strings)
    # Each string decodes back out of the blob at its slot.
    stride = snake.stride_for(strings)
    assert data[0:6].decode("utf-16-le").rstrip("\x00") == "hi"
    assert data[stride:stride + 12].decode("utf-16-le").rstrip("\x00") == "there"


def test_a_long_string_widens_its_slot_instead_of_corrupting_the_blob():
    """The first draft used a fixed 64-byte stride and the 75-hyphen top border
    overran it, corrupting the blob.

    The fix was to derive the stride from the longest string, so a long one now
    widens every slot rather than failing. This asserts the widening and, more
    importantly, that the neighbouring strings still read back intact -- a
    stride that is too small shows up as a neighbour losing its tail.
    """
    strings = ["x" * 500, "neighbour"]
    stride = snake.stride_for(strings)
    assert stride >= 502
    data = snake.build_data(strings)
    assert data[0:1000].decode("utf-16-le").startswith("x" * 500)
    second = data[stride:stride + 20].decode("utf-16-le").rstrip("\x00")
    assert second == "neighbour"


def test_build_data_keeps_every_string_recoverable():
    """A blob with mixed lengths must round-trip every entry."""
    strings = ["a", "b" * 40, "c" * 3, "d" * 17]
    stride = snake.stride_for(strings)
    data = snake.build_data(strings)
    for index, text in enumerate(strings):
        raw = data[index * stride:(index + 1) * stride]
        assert raw.decode("utf-16-le").rstrip("\x00") == text


def test_stride_grows_for_long_strings():
    short = snake.stride_for(["ab"])
    long = snake.stride_for(["x" * 100])
    assert long > short
    assert short % 16 == 0 and long % 16 == 0


def test_frame_paints_diffs_against_the_previous_board():
    game = Game(seed=2)
    full = frame_paints(game, None)
    partial = frame_paints(game, board_cells(game))
    assert len(full) > len(partial)


def test_board_cells_matches_the_rendered_board():
    """The map used for diffing and the map used for painting are one function.
    This asserts the invariants that function promises."""
    game = Game(seed=4)
    cells = board_cells(game)
    assert cells[(0, snake.BOARD_ROW_OFFSET)] == snake.WALL_H
    assert cells[(0, snake.BOARD_ROW_OFFSET + 1)] == snake.WALL_V
    head = game.body[0]
    assert cells[(head[0] + 1, head[1] + 1 + snake.BOARD_ROW_OFFSET)] == \
        snake.HEAD_CHAR
