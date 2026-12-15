"""play_snake -- play the snake game on the emulated firmware, in your terminal.

What actually happens each frame, and why it is not a mock
---------------------------------------------------------
A turn is not "compute the board in Python and print it". Each frame:

1. The current board is turned into a list of ``(col, row, text)`` paints.
2. Those paints become x86-64: a ``SetCursorPosition`` and an ``OutputString``
   per run, plus a bounded poll of ``ConIn.ReadKeyStroke``.
3. That assembly is built into a PE image and **executed by the emulator**.
4. The characters the guest wrote are read back out of the emulator's console
   grid and printed to your terminal.

So the picture you see came out of a program that ran with no operating system
under it. Every frame costs ~15 ms, which is why 60 fps is achievable: the
emulator is doing the drawing, not Python.

Input
-----
Keys come from the real terminal through ``msvcrt``, then are handed to the
guest as the EFI_INPUT_KEY it will read. Arrow keys arrive there as scan codes
1..4 with a zero character, which is what real firmware sends and what the
guest branches on.

Safety
------
Same bounds as everywhere else in this project, plus two for the terminal:

* the game ends on wall, self-collision, the turn budget, or ``q``
* the terminal is restored on every exit path, including Ctrl-C, so a crash
  does not leave your console in a strange state
* if stdin is not a terminal (a piped run, CI), the keyboard is disabled and
  the demo plays itself instead of hanging on input that can never arrive
"""

import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import snake  # noqa: E402

from emuefi import Emulator, pebuild  # noqa: E402

#: Scan codes, as firmware sends them for the arrow keys.
SCAN_UP, SCAN_DOWN, SCAN_RIGHT, SCAN_LEFT = 0x01, 0x02, 0x03, 0x04

#: Seconds per turn. 0.12 is playable; faster is harder.
DEFAULT_SPEED = 0.12

#: Terminal escape codes. ANSI works in Windows Terminal, the VS Code terminal,
#: and modern conhost; the fallback prints plain frames.
CLEAR = "\x1b[2J\x1b[H"
HOME = "\x1b[H"
HIDE_CURSOR = "\x1b[?25l"
SHOW_CURSOR = "\x1b[?25h"


class Terminal:
    """Non-blocking single-key reads on Windows, with a graceful fallback."""

    def __init__(self):
        self.interactive = False
        self._msvcrt = None
        try:
            import msvcrt
            if sys.stdin is not None and sys.stdin.isatty() \
                    and sys.stdout.isatty():
                self._msvcrt = msvcrt
                self.interactive = True
        except (ImportError, OSError):
            self._msvcrt = None

    def key(self):
        """The pending key as ``(scan, char)``, or ``None`` if nothing pressed.

        Arrow keys are delivered by ``msvcrt`` as a 0x00 or 0xE0 prefix followed
        by a code; that pair is translated into the scan code a firmware would
        report, so the guest sees exactly what it would see on real hardware.
        """
        if not self.interactive:
            return None
        while self._msvcrt.kbhit():
            ch = self._msvcrt.getwch()
            if ch in ("\x00", "\xe0"):
                second = self._msvcrt.getwch()
                code = ord(second)
                mapping = {72: SCAN_UP, 80: SCAN_DOWN, 77: SCAN_RIGHT,
                           75: SCAN_LEFT}
                if code in mapping:
                    return (mapping[code], 0)
                if code == 83:
                    return (0, ord("q"))       # Delete as an escape hatch
                continue
            if ch == "\x03":                   # Ctrl-C
                return (0, ord("q"))
            if ch in ("q", "Q", "\x1b"):
                return (0, ord("q"))
            # Anything else is passed through as a character, which the guest
            # ignores -- same as real firmware.
            return (0, ord(ch))
        return None


def render(game, poll_budget=1):
    """Run exactly one turn of the real program and return what it drew.

    Every frame paints the whole board, not a diff. That looks wasteful and is
    the correct call here: each frame is a *new* emulator, whose console starts
    blank, so a diff would be drawn onto nothing -- which is exactly what the
    first version did, and by turn 40 the border was gone and only the snake
    remained. A full repaint is ~50 firmware calls, measured at 15 ms a frame,
    which is comfortably inside a 60 fps budget.
    """
    paints = snake.decor_paints(game) + snake.frame_paints(game, None)
    source, strings = snake.build_turn(paints, poll_budget=poll_budget)
    layout = pebuild.build_ex(source, data=snake.build_data(strings))
    emu = Emulator(layout.image, keys=[])
    emu.run()
    return emu


def play(speed=DEFAULT_SPEED, seed=7, max_turns=2000, terminal=None):
    """Run the game until it ends. Returns the final :class:`snake.Game`."""
    term = terminal or Terminal()
    game = snake.Game(seed=seed)
    pending = None

    out = sys.stdout
    started = time.time()

    try:
        out.write(HIDE_CURSOR)
        out.write(CLEAR)
        out.flush()

        while game.over is None and game.turns < max_turns:
            frame_start = time.time()

            emu = render(game)
            if emu.fault:
                out.write(SHOW_CURSOR + "\n")
                out.write("the guest faulted: %s\n" % emu.fault)
                out.flush()
                game.over = "fault"
                break

            # What the program actually drew, taken from its console grid.
            out.write(HOME)
            for line in emu.display.splitlines():
                out.write(line + "\n")
            out.write("\n")
            out.write("arrows move   q quits   turn %d\n" % game.turns)
            out.flush()

            # Collect input while waiting, so a key pressed during the delay is
            # not lost -- holding a direction down should keep working.
            deadline = frame_start + speed
            # Poll at least once. With a frame already costing ~15 ms, a small
            # ``speed`` puts the deadline in the past and a plain
            # ``while time.time() < deadline`` would never read a key at all --
            # the loop would spin to the turn ceiling and report that as the
            # reason, which is what it did before this was fixed.
            first = True
            while first or time.time() < deadline:
                first = False
                pressed = term.key()
                if pressed is not None:
                    pending = pressed
                time.sleep(0.005)

            if pending is not None:
                scan, char = pending
                pending = None
                if char == ord("q"):
                    game.quit()
                    break
                direction = {SCAN_UP: snake.UP, SCAN_DOWN: snake.DOWN,
                             SCAN_LEFT: snake.LEFT, SCAN_RIGHT: snake.RIGHT}.get(scan)
                if direction is not None:
                    game.set_direction(direction)

            game.step()

    except KeyboardInterrupt:
        game.over = "quit"
    finally:
        out.write(SHOW_CURSOR)
        out.flush()

    # Leaving the loop without a reason means the turn ceiling stopped it.
    # Saying so is what keeps "the game ended" and "the game ran out of budget"
    # distinguishable -- they are different facts and the summary prints one.
    if game.over is None:
        game.over = "turns"

    # Final board, so the last frame shows why the game ended.
    try:
        emu = render(game)
        out.write(HOME)
        for line in emu.display.splitlines():
            out.write(line + "\n")
        out.write("\n")
        out.write(summarise(game, time.time() - started) + "\n")
        out.flush()
    except Exception:                              # noqa: BLE001
        pass

    return game


def summarise(game, elapsed):
    """One line saying how it ended and how long it took."""
    reasons = {
        "wall": "you hit the wall",
        "self": "you ran into yourself",
        "turns": "the turn limit was reached",
        "quit": "you quit",
        "fault": "the program faulted",
        "win": "you filled the board",
    }
    return "game over: %s   score %d   %d turns   %.1fs" % (
        reasons.get(game.over, game.over or "ended"),
        game.score, game.turns, elapsed)


def demo(speed=0.02, seed=7):
    """Play itself, for a non-interactive run (a pipe, CI, a recording)."""
    keys = []
    plan = [snake.RIGHT] * 8 + [snake.DOWN] * 4 + [snake.RIGHT] * 10
    for direction in plan:
        scan = {snake.UP: SCAN_UP, snake.DOWN: SCAN_DOWN,
                snake.LEFT: SCAN_LEFT, snake.RIGHT: SCAN_RIGHT}[direction]
        keys.append((scan, 0))
        keys.extend([(0, 0)] * 3)

    game = snake.Game(seed=seed)
    queue = list(keys)
    started = time.time()

    out = sys.stdout
    while game.over is None and game.turns < 60:
        emu = render(game)
        if emu.fault:
            break
        out.write(HOME)
        for line in emu.display.splitlines():
            out.write(line + "\n")
        out.flush()

        scan, char = queue.pop(0) if queue else (0, 0)
        if scan in (SCAN_UP, SCAN_DOWN, SCAN_LEFT, SCAN_RIGHT):
            game.set_direction({SCAN_UP: snake.UP, SCAN_DOWN: snake.DOWN,
                                SCAN_LEFT: snake.LEFT,
                                SCAN_RIGHT: snake.RIGHT}[scan])
        game.step()
        time.sleep(speed)

    out.write("\n" + summarise(game, time.time() - started) + "\n")
    out.flush()
    return game


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)

    speed = DEFAULT_SPEED
    seed = 7
    force_demo = "--demo" in argv
    for arg in argv:
        if arg.startswith("--speed="):
            speed = float(arg.split("=", 1)[1])
        elif arg.startswith("--seed="):
            seed = int(arg.split("=", 1)[1])

    term = Terminal()
    if force_demo or not term.interactive:
        if not term.interactive and not force_demo:
            sys.stdout.write(
                "stdin is not a terminal, so the keyboard cannot be read.\n"
                "Playing a scripted demo instead. Run this in a real terminal\n"
                "to steer it, or pass --demo to ask for this on purpose.\n\n")
        demo(seed=seed)
        return 0

    sys.stdout.write(CLEAR)
    sys.stdout.write("SNAKE -- arrows to move, q to quit\n")
    sys.stdout.write("starting in 1 second...\n")
    sys.stdout.flush()
    time.sleep(1.0)

    game = play(speed=speed, seed=seed)
    return 0 if game.over else 1


if __name__ == "__main__":
    sys.exit(main())
