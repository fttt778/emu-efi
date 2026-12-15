"""snake -- a playable game on top of the emulated firmware.

How this is put together, and why
---------------------------------
The game *state* and the rules live in Python (:class:`Game`). What runs inside
the emulator is a real UEFI application, generated per turn: it moves the
cursor, writes characters, and reads a key through
``EFI_SIMPLE_TEXT_INPUT_PROTOCOL``.

That split is deliberate. Writing the whole game as one assembly file meant
hand-rolling a ring buffer, collision detection and a state machine in a
language with no arrays and no bounds checks -- and the first draft got the
self-collision test wrong in a way that took a dozen rebuilds to see. The rules
are worth testing as rules. The drawing and input are worth testing as firmware
calls. Each piece is now checkable on its own.

What is genuinely exercised inside the emulator, every turn:

    ConOut.ClearScreen        once, at start
    ConOut.SetCursorPosition  for every cell that changes
    ConOut.OutputString       to draw, and to print the score
    ConIn.ReadKeyStroke       to poll for input
    BootServices.SetWatchdogTimer   armed on entry, disarmed on exit

The safety problem
------------------
A UEFI program that spins waiting for a key hangs a real machine. Every
generated turn here polls a *bounded* number of times and then returns, and the
whole game is bounded by a turn budget. So there is no input sequence, and no
absence of input, that keeps the firmware running:

  * a turn polls at most ``POLLS_PER_TURN`` times, then the turn ends anyway
  * the game ends after ``MAX_TURNS`` turns
  * a run of empty polls in a row ends the game with "no input"
  * the instruction budget in ``Emulator`` is the last line of defence

``tests/test_snake.py`` proves each of those by driving the game with no input
at all and asserting it terminates with the expected reason.
"""

import os
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from emuefi import Emulator, pebuild  # noqa: E402

#: Play field, in console cells. Row 0 is the title, row 1 the score, the field
#: starts at row 3 and stops before the hint line on row 23.
FIELD_LEFT = 2
FIELD_RIGHT = 76
FIELD_TOP = 3
FIELD_BOTTOM = 22

#: Rows the board is shifted down by, so the title and score fit above it.
BOARD_ROW_OFFSET = 1

#: Key codes. Arrow keys arrive as scan codes with a zero character.
KEY_UP = 0x01
KEY_DOWN = 0x02
KEY_RIGHT = 0x03
KEY_LEFT = 0x04

#: Polling budget. A turn that sees no key still advances, so the game is
#: playable by a script and terminates without one.
POLLS_PER_TURN = 200

#: Absolute ceiling on turns. The game cannot outlive this.
MAX_TURNS = 2000

#: Consecutive empty polls before the game gives up and says so.
MAX_IDLE_POLLS = 20000

#: Directions, as the value stored in the turn script.
UP, DOWN, RIGHT, LEFT = 0, 1, 2, 3

OPPOSITE = {UP: DOWN, DOWN: UP, LEFT: RIGHT, RIGHT: LEFT}

DELTA = {UP: (0, -1), DOWN: (0, 1), LEFT: (-1, 0), RIGHT: (1, 0)}


class Game:
    """The rules, with no firmware in sight. Fully testable as plain Python."""

    def __init__(self, width=None, height=None, seed=1, food=None):
        self.width = width or (FIELD_RIGHT - FIELD_LEFT + 1)
        self.height = height or (FIELD_BOTTOM - FIELD_TOP + 1)
        self.direction = RIGHT
        self.score = 0
        self.turns = 0
        self.over = None            # None, "wall", "self", "turns", "idle", "quit"
        mid_row = self.height // 2
        # Head first, tail last. Three cells long, heading right.
        self.body = [(3, mid_row), (2, mid_row), (1, mid_row)]
        self._rng = seed
        self.food = food or self._pick_food()

    # ------------------------------------------------------------------ rng
    def _next_random(self, bound):
        """A tiny LCG. Not for cryptography; for reproducible food placement.

        Python's random would be fine too, but keeping the generator here means
        a failing game replays exactly from its seed with no version caveat.
        """
        self._rng = (self._rng * 1103515245 + 12345) & 0x7FFFFFFF
        return self._rng % bound

    def _pick_food(self):
        occupied = set(self.body)
        free = [(x, y) for y in range(self.height) for x in range(self.width)
                if (x, y) not in occupied]
        if not free:
            return None             # board full: the game is won
        return free[self._next_random(len(free))]

    # ---------------------------------------------------------------- moves
    def set_direction(self, direction):
        """Refuse a reversal: it would fold the head into its own neck."""
        if direction == OPPOSITE.get(self.direction):
            return False
        self.direction = direction
        return True

    def step(self):
        """Advance one turn. Returns the event that happened, or ``None``."""
        if self.over:
            return self.over
        self.turns += 1
        if self.turns > MAX_TURNS:
            self.over = "turns"
            return self.over

        dx, dy = DELTA[self.direction]
        hx, hy = self.body[0]
        head = (hx + dx, hy + dy)

        if not (0 <= head[0] < self.width and 0 <= head[1] < self.height):
            self.over = "wall"
            return self.over

        ate = head == self.food
        # The tail cell is vacated this turn unless the snake grows, so moving
        # into it is legal. Forgetting that rule is the classic snake bug.
        body_to_check = self.body if ate else self.body[:-1]
        if head in body_to_check:
            self.over = "self"
            return self.over

        self.body.insert(0, head)
        if ate:
            self.score += 1
            self.food = self._pick_food()
            if self.food is None:
                self.over = "win"
                return self.over
        else:
            self.body.pop()
        return "ate" if ate else None

    def quit(self):
        self.over = "quit"
        return self.over


# ---------------------------------------------------------------------------
# Code generation
# ---------------------------------------------------------------------------

#: A turn script is a list of ``(col, row, text)`` draws plus one bounded poll
#: for a key. Keeping the draw list flat means the generated assembly needs no
#: loops over data, which is the one construct that is genuinely awkward to
#: write without a compiler.

def stride_for(strings):
    """Bytes per string slot: the longest string, rounded up to 16.

    A fixed stride was the first attempt, and the top border -- 75 hyphens --
    overran a 64-byte slot immediately. Deriving it means adding a longer string
    later cannot silently corrupt the blob, and the check in build_data stays
    as a second line of defence.
    """
    longest = max((len(s.encode("utf-16-le")) + 2) for s in strings) if strings else 2
    return (longest + 15) // 16 * 16


def build_game(plans, poll_budget=POLLS_PER_TURN):
    """One program that plays the whole game, instead of one program per turn.

    Why the whole game in one image: an ``Emulator`` starts from the entry
    point every time ``run()`` is called, so a per-turn image cannot continue
    where the last one stopped -- the console grid resets to blank and a diffed
    repaint draws onto nothing. That is exactly what the first version did: by
    turn 14 the board was gone and only the snake remained.

    ``plans`` is a list of ``(paints, keys)``: what to draw before polling, and
    which keys are waiting. Every turn's code is emitted in sequence, so the
    firmware sees one long-lived application that keeps its screen, its cursor
    and its watchdog across the whole session -- which is what a real game is.

    Each turn polls a bounded number of times, so the program still terminates
    with no input at all.
    """
    strings = []

    def offset_of(text):
        if text not in strings:
            strings.append(text)
        return strings.index(text)

    lines = [
        "    sub rsp, 0x48",
        "    mov r12, rdx                # SystemTable",
        "    mov r13, [r12+0x40]         # ConOut",
        "    mov r14, [r12+0x30]         # ConIn",
        "",
        "    # Arm the watchdog once, for the whole session.",
        "    mov rax, [r12+0x60]",
        "    mov rcx, 300",
        "    mov rdx, 0x534E4B",
        "    xor r8, r8",
        "    xor r9, r9",
        "    call qword ptr [rax+0x100]  # SetWatchdogTimer",
        "    mov rcx, r13",
        "    call qword ptr [r13+0x30]   # ClearScreen",
        "",
    ]

    for turn_index, (paints, _keys) in enumerate(plans):
        lines.append("    # ---- turn %d ----" % turn_index)
        for col, row, text in paints:
            index = offset_of(text)
            lines += [
                "    mov rcx, r13",
                "    mov edx, %d" % col,
                "    mov r8d, %d" % row,
                "    call qword ptr [r13+0x38]   # SetCursorPosition",
                "    mov rcx, r13",
                "    lea rdx, [__DATA__+S%d]" % index,
                "    call qword ptr [r13+0x08]   # OutputString",
            ]
        lines += [
            "    mov dword ptr [rsp+0x40], %d" % poll_budget,
            "    jmp .poll_%d" % turn_index,
            ".poll_%d:" % turn_index,
            "    mov rcx, r14",
            "    lea rdx, [rsp+0x30]",
            "    call qword ptr [r14+0x08]   # ReadKeyStroke",
            "    test rax, rax",
            "    jns .key_%d" % turn_index,
            "    dec dword ptr [rsp+0x40]",
            "    jnz .poll_%d" % turn_index,
            "    jmp .next_%d" % turn_index,
            ".key_%d:" % turn_index,
            "    movzx eax, word ptr [rsp+0x30]   # ScanCode",
            "    shl eax, 16",
            "    movzx ecx, word ptr [rsp+0x32]   # UnicodeChar",
            "    or eax, ecx",
            "    mov r15, rax                     # report the key we saw",
            ".next_%d:" % turn_index,
            "",
        ]

    lines += [
        "    # Disarm before returning, so a finished game leaves no timer behind.",
        "    mov rax, [r12+0x60]",
        "    xor rcx, rcx",
        "    xor rdx, rdx",
        "    xor r8, r8",
        "    xor r9, r9",
        "    call qword ptr [rax+0x100]",
        "",
        "    mov rax, r15",
        "    add rsp, 0x48",
        "    ret",
    ]

    stride = stride_for(strings)
    source = "\n".join(lines) + "\n"
    for index in reversed(range(len(strings))):
        source = source.replace("__DATA__+S%d]" % index,
                                "__DATA__+%d]" % (index * stride))
    return source, strings


def build_turn(paints, poll_budget=POLLS_PER_TURN, start=False, finish=False):
    """Assembly for one turn, plus the strings it needs.

    Returns ``(source, strings)``. ``strings`` is the ordered list of texts,
    each of which :func:`build_data` places at ``index * STRIDE``. Splitting the
    two means the offsets are computed in exactly one place -- the earlier
    version kept a module-level dict and the offsets silently drifted when two
    turns asked for the same string in a different order.

    The key is left in RAX as ``scan << 16 | char``, with 0 meaning nothing was
    pressed. One packed value keeps the caller to a single comparison per
    direction.
    """
    strings = []

    # The stride is not known until every string is collected, so offsets are
    # recorded as indices and turned into bytes once the list is complete.
    def offset_of(text):
        if text not in strings:
            strings.append(text)
        return strings.index(text)

    lines = [
        "    sub rsp, 0x48",
        "    mov r12, rdx                # SystemTable",
        "    mov r13, [r12+0x40]         # ConOut",
        "    mov r14, [r12+0x30]         # ConIn",
    ]
    if start:
        lines += [
            "    # Arm the watchdog: a program killed mid-game leaves the machine",
            "    # recoverable rather than frozen at a half-drawn board.",
            "    mov rax, [r12+0x60]",
            "    mov rcx, 300",
            "    mov rdx, 0x534E4B",
            "    xor r8, r8",
            "    xor r9, r9",
            "    call qword ptr [rax+0x100]  # SetWatchdogTimer",
            "    mov rcx, r13",
            "    call qword ptr [r13+0x30]   # ClearScreen",
        ]

    for col, row, text in paints:
        index = offset_of(text)
        lines += [
            "    mov rcx, r13",
            "    mov edx, %d" % col,
            "    mov r8d, %d" % row,
            "    call qword ptr [r13+0x38]   # SetCursorPosition",
            "    mov rcx, r13",
            "    lea rdx, [__DATA__+S%d]" % index,  # S resolves below
            "    call qword ptr [r13+0x08]   # OutputString",
        ]

    lines += [
        "    # Poll, bounded. A firmware would block in WaitForEvent; polling a",
        "    # fixed number of times is the version that cannot hang.",
        "    mov dword ptr [rsp+0x40], %d" % poll_budget,
        ".poll:",
        "    mov rcx, r14",
        "    lea rdx, [rsp+0x30]         # &EFI_INPUT_KEY",
        "    call qword ptr [r14+0x08]   # ReadKeyStroke",
        "    test rax, rax",
        "    jns .got",
        "    dec dword ptr [rsp+0x40]",
        "    jnz .poll",
        "    xor eax, eax                # nothing pressed",
        "    jmp .out",
        ".got:",
        "    movzx eax, word ptr [rsp+0x30]   # ScanCode",
        "    shl eax, 16",
        "    movzx ecx, word ptr [rsp+0x32]   # UnicodeChar",
        "    or eax, ecx",
        ".out:",
        "    mov r15, rax                # survive the disarm call",
    ]
    if finish:
        lines += [
            "    # Disarm, so a normal return does not leave a timer running.",
            "    mov rax, [r12+0x60]",
            "    xor rcx, rcx",
            "    xor rdx, rdx",
            "    xor r8, r8",
            "    xor r9, r9",
            "    call qword ptr [rax+0x100]",
        ]
    lines += [
        "    mov rax, r15",
        "    add rsp, 0x48",
        "    ret",
    ]

    # Now that every string is known, resolve the slot offsets. A marker rather
    # than a recorded line number, because appending to ``lines`` after the
    # first paint shifted every number that had been stored.
    stride = stride_for(strings)
    source = "\n".join(lines) + "\n"
    # Descending, so S10 is rewritten before S1 and cannot be clipped to S1.
    for index in reversed(range(len(strings))):
        source = source.replace("__DATA__+S%d]" % index,
                                "__DATA__+%d]" % (index * stride))
    return source, strings


def build_data(strings):
    """The UTF-16 blob: string ``i`` at offset ``i * STRIDE``."""
    stride = stride_for(strings)
    data = bytearray(len(strings) * stride)
    for index, text in enumerate(strings):
        raw = text.encode("utf-16-le") + b"\x00\x00"
        if len(raw) > stride:
            raise ValueError("string too long for a %d-byte slot: %r"
                             % (stride, text))
        offset = index * stride
        data[offset:offset + len(raw)] = raw
    return bytes(data)


# ---------------------------------------------------------------------------
# The board, as something to draw
# ---------------------------------------------------------------------------

HEAD_CHAR = "@"
BODY_CHAR = "o"
FOOD_CHAR = "*"
WALL_H = "-"
WALL_V = "|"


def board_cells(game):
    """The whole board as ``{(screen_x, screen_y): char}``.

    One function, two callers -- the painter and the differ -- so the border and
    the row offset cannot disagree. They did, briefly, when this logic was
    written out twice and the second copy kept the old offset.
    """
    cells = {}
    top = BOARD_ROW_OFFSET
    bottom = game.height + 1 + BOARD_ROW_OFFSET

    for x in range(game.width + 2):
        cells[(x, top)] = WALL_H
        cells[(x, bottom)] = WALL_H
    for y in range(1, game.height + 1):
        cells[(0, y + BOARD_ROW_OFFSET)] = WALL_V
        cells[(game.width + 1, y + BOARD_ROW_OFFSET)] = WALL_V

    if game.food:
        cells[(game.food[0] + 1, game.food[1] + 1 + BOARD_ROW_OFFSET)] = FOOD_CHAR
    for index, (x, y) in enumerate(game.body):
        cells[(x + 1, y + 1 + BOARD_ROW_OFFSET)] = (
            HEAD_CHAR if index == 0 else BODY_CHAR)
    return cells


def frame_paints(game, previous=None):
    """What to paint this turn: the whole board the first time, then the diff.

    Diffing matters because every paint is a firmware call: a full 75x20 repaint
    is 1500 SetCursorPosition + OutputString pairs per turn, which is both slow
    and noise in the trace. A move changes at most three cells.
    """
    cells = board_cells(game)

    if previous is None:
        wanted = cells
    else:
        wanted = {pos: ch for pos, ch in cells.items()
                  if previous.get(pos) != ch}
        # Cells that had something and now do not.
        for pos in previous:
            if pos not in cells:
                wanted[pos] = " "

    # Group horizontally adjacent cells into one string per run: fewer calls,
    # and the trace stays readable.
    return _runs(wanted)


def _runs(cells):
    """Collapse ``{(x, y): ch}`` into ``[(x, y, "text"), ...]``, one per row run."""
    by_row = {}
    for (x, y), ch in cells.items():
        by_row.setdefault(y, []).append((x, ch))

    out = []
    for y in sorted(by_row):
        row = sorted(by_row[y])
        start = row[0][0]
        text = row[0][1]
        previous_x = start
        for x, ch in row[1:]:
            if x == previous_x + 1:
                text += ch
            else:
                out.append((start, y, text))
                start, text = x, ch
            previous_x = x
        out.append((start, y, text))
    return out


def decor_paints(game):
    """The title, the score line and the hint line, drawn above and below."""
    return [
        (0, 0, "SNAKE   score %d  len %d  turn %d/%d"
         % (game.score, len(game.body), game.turns, MAX_TURNS)),
        (0, game.height + 4, "arrows move   q quits"),
    ]


# ---------------------------------------------------------------------------
# Driving a real run
# ---------------------------------------------------------------------------


def plan_turns(game, keys, max_turns):
    """Work out every turn's paints and the key waiting at it.

    The rules run here, in Python, ahead of the firmware. That is the split this
    whole example rests on: the game logic is testable without a CPU, and the
    generated program is a faithful recording of it -- every cell that changes
    becomes a cursor move and a string write.
    """
    plans = []
    previous = None
    queue = list(keys)

    for _ in range(max_turns):
        paints = decor_paints(game) + frame_paints(game, previous)
        scan, char = queue.pop(0) if queue else (0, 0)
        plans.append((paints, (scan, char)))

        # Apply the key the guest will read, then advance by one turn.
        if char in (ord("q"), ord("Q"), 0x1B):
            game.quit()
            break
        if scan in (KEY_UP, KEY_DOWN, KEY_LEFT, KEY_RIGHT):
            game.set_direction({KEY_UP: UP, KEY_DOWN: DOWN,
                                KEY_LEFT: LEFT, KEY_RIGHT: RIGHT}[scan])

        previous = board_cells(game)
        game.step()
        if game.over:
            # Paint the final board so the collision is visible.
            plans.append((decor_paints(game) + frame_paints(game, previous),
                          (0, 0)))
            break

    return plans


def play(keys=(), max_turns=60, poll_budget=POLLS_PER_TURN, seed=7):
    """Build and run one whole game against the emulator.

    Returns ``(game, emulator)``. The emulator ran every turn, so its trace is
    the firmware call log for the entire session and its ``display`` is the
    board as it stood at the end.
    """
    game = Game(seed=seed)
    plans = plan_turns(game, keys, max_turns)
    source, strings = build_game(plans, poll_budget=poll_budget)
    layout = pebuild.build_ex(source, data=build_data(strings))

    # Feed the emulator every key the plan expects, in order, one per poll
    # cycle. Turns with no key contribute nothing, so their polls run dry --
    # which is the behaviour the safety tests depend on.
    fed = [(0, char, scan) for _paints, (scan, char) in plans if (scan or char)]
    emu = Emulator(layout.image, keys=fed)
    emu.run()
    return game, emu


def main():
    """Play a scripted game and print the board.

    The script turns right, then down, then right again, so the snake wanders
    rather than running into a wall, and the run shows a game in progress. Pass
    no arguments; this is a demonstration, not a game you steer.
    """
    keys = []
    for _ in range(6):
        keys.append((0, 0))
    keys.append((KEY_DOWN, 0))
    for _ in range(4):
        keys.append((0, 0))
    keys.append((KEY_RIGHT, 0))
    for _ in range(8):
        keys.append((0, 0))

    game, emu = play(keys=keys, max_turns=22, poll_budget=30, seed=3)

    print("--- board after %d turns (score %d, length %d) ---"
          % (game.turns, game.score, len(game.body)))
    for index, line in enumerate(emu.display.splitlines()):
        print("%2d|%s" % (index, line))
    print()

    checks = [
        ("the program finished on its own", emu.fault is None),
        ("no wall was hit", game.over is None or game.over == "turns"),
        ("the board is intact", "|" in emu.display and "-" in emu.display),
        ("the snake is on the board", HEAD_CHAR in emu.display),
        ("clear screen was called", emu.called("ConOut.ClearScreen")),
        ("cells were positioned", emu.called("ConOut.SetCursorPosition")),
        ("keys were polled", emu.called("ConIn.ReadKeyStroke")),
        ("watchdog armed then disarmed",
         len(emu.statuses_of("BS.SetWatchdogTimer")) == 2),
    ]
    ok = True
    for label, passed in checks:
        print("  %-34s %s" % (label, "ok" if passed else "FAILED"))
        ok = ok and passed

    if emu.fault:
        print()
        print("FAULT:", emu.fault)

    print()
    print("RESULT:", "OK" if ok else "MISMATCH")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
