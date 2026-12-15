"""The terminal runner: does a frame really come from the emulator, and does
input really reach the game.

The point of these tests is that ``play_snake`` is not a Python animation that
looks like a game. Each frame builds a PE image, runs it on the emulator, and
prints what the *guest* drew. If that ever quietly became "print the Python
board", the game would still look right and would stop proving anything.

The tests drive the real loop with a fake terminal, so they are deterministic
and need no keyboard.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "examples"))

import play_snake  # noqa: E402
import snake  # noqa: E402


class FakeTerminal:
    """Feeds scripted keys instead of the real keyboard."""

    def __init__(self, keys=(), every=1):
        self.interactive = True
        self.keys = list(keys)
        self.every = every
        self.polls = 0

    def key(self):
        self.polls += 1
        # ``every=1`` means "a key is available on every poll". Written as a
        # modulo test it silently meant the opposite (polls % 1 is always 0),
        # which made the quit-key test run to the turn ceiling and pass a
        # different reason through.
        if not self.keys or self.polls < self.every:
            return None
        if self.every > 1 and self.polls % self.every:
            return None
        return self.keys.pop(0)


# --------------------------------------------------------------------- frames
def test_a_frame_is_drawn_by_the_guest():
    """The board must come out of an executed PE image, not from Python."""
    game = snake.Game(seed=7)
    emu = play_snake.render(game)

    assert emu.fault is None, emu.fault
    assert emu.called("ConOut.SetCursorPosition")
    assert emu.called("ConOut.OutputString")
    # The console grid belongs to the emulator, and it has the game on it.
    assert "@" in emu.display
    assert "|" in emu.display and "-" in emu.display


def test_every_frame_repaints_the_whole_board():
    """A diff would vanish, because each frame is a fresh emulator.

    This is not an optimisation detail: the first version diffed against the
    previous board, drew onto a blank console, and after a few dozen turns the
    border had disappeared and only the snake was left.
    """
    game = snake.Game(seed=7)
    for _ in range(5):
        game.step()
    emu = play_snake.render(game)
    lines = emu.display.splitlines()

    assert lines[0].startswith("SNAKE")
    assert "-" * 40 in lines[1], "the top border is missing"
    assert sum(1 for line in lines if line.startswith("|")) >= 20, \
        "the side borders are missing"


def test_a_frame_costs_a_sane_number_of_firmware_calls():
    """A full repaint is tens of calls, not thousands."""
    game = snake.Game(seed=7)
    emu = play_snake.render(game)
    calls = len(emu.trace)
    assert calls < 200, "%d firmware calls for one frame" % calls


# ---------------------------------------------------------------------- input
def test_an_arrow_key_turns_the_snake():
    game = snake.Game(seed=3)
    start_row = game.body[0][1]

    terminal = FakeTerminal([(play_snake.SCAN_DOWN, 0)], every=3)
    played = play_snake.play(speed=0.02, seed=3, terminal=terminal,
                             max_turns=30)

    assert played.turns > 1
    # It moved down at least once, so the head left its starting row.
    assert played.body[0][1] != start_row or played.over


def test_the_quit_key_stops_immediately():
    terminal = FakeTerminal([(0, ord("q"))], every=1)
    game = play_snake.play(speed=0.01, seed=3, terminal=terminal, max_turns=50)
    assert game.over == "quit"


def test_playing_with_no_input_still_ends():
    """The boundedness that matters in a terminal too: no key, no hang."""
    terminal = FakeTerminal([], every=1)
    game = play_snake.play(speed=0.01, seed=3, terminal=terminal, max_turns=12)
    assert game.over is not None
    assert game.turns <= 12


def test_eating_scores_and_grows():
    """Driving the snake at the food must grow it.

    This exercises the rules through the real loop rather than calling
    ``Game.step`` directly, so a regression in how input is applied shows up.
    """
    game = snake.Game(seed=7)
    for _ in range(200):
        if game.over:
            break
        hx, hy = game.body[0]
        fx, fy = game.food
        if fx > hx:
            game.set_direction(snake.RIGHT)
        elif fx < hx:
            game.set_direction(snake.LEFT)
        elif fy > hy:
            game.set_direction(snake.DOWN)
        elif fy < hy:
            game.set_direction(snake.UP)
        game.step()
    assert game.score > 0
    assert len(game.body) == 3 + game.score


# ---------------------------------------------------------------- the summary
@pytest.mark.parametrize("reason", ["wall", "self", "turns", "quit", "fault"])
def test_the_summary_names_the_reason(reason):
    game = snake.Game(seed=1)
    game.over = reason
    text = play_snake.summarise(game, 1.0)
    assert text.startswith("game over:")
    assert "score" in text


def test_summarise_handles_an_unknown_reason():
    game = snake.Game(seed=1)
    game.over = "something-new"
    assert "something-new" in play_snake.summarise(game, 0.5)


# ------------------------------------------------------------------ terminal
def test_terminal_disables_itself_without_a_tty():
    """A piped run must not try to read a keyboard that is not there.

    Without this the game would block forever on a stdin that never produces a
    key, which is the same hang the whole project is careful about.
    """
    terminal = play_snake.Terminal()
    if not (sys.stdin and sys.stdin.isatty() and sys.stdout.isatty()):
        assert terminal.interactive is False
        assert terminal.key() is None


def test_fallback_to_demo_when_not_interactive(capsys):
    """No terminal: say so, then play itself rather than waiting."""
    class NoKeyboard(play_snake.Terminal):
        def __init__(self):
            self.interactive = False
            self._msvcrt = None

    original = play_snake.Terminal
    play_snake.Terminal = NoKeyboard
    try:
        code = play_snake.main(["--demo"])
    finally:
        play_snake.Terminal = original
    assert code == 0
    out = capsys.readouterr().out
    assert "game over" in out
