# Contributing

Thanks for taking a look. `emuefi` is small and the rules are short.

## Getting set up

```bash
git clone https://github.com/fttt778/emu-efi
cd emu-efi
pip install -e ".[all]"
pytest
ruff check .
```

`pytest` should be green (442 tests, ~10 s) before you change anything. A few
tests are conditional and say why when they skip:

- **C compiler tests** need `gcc`, `clang` or `cc` on `PATH`, or `EMUEFI_CC`.
  On Windows, `python tools/fetch_cc.py` installs a portable w64devkit beside
  the repository; `python tools/fetch_cc.py --check` tells you which state you
  are in.
- **Real-binary tests** run the EFI binaries that ship with Windows, when they
  are present (`UEFI_SAMPLES` points at a directory of `*.efi` to override).
  They skip on hosts without them.

If you want to exercise the Linux ELF link path locally, see
[`docs/04-local-linux.md`](docs/04-local-linux.md); it needs no admin rights and
no reboot.

## What a good change looks like

- **One thing per commit.** A fix and a refactor are two commits.
- **A test that fails without the fix.** This project has been burned by tests
  that only checked the code against itself; a test written from the same wrong
  assumption as the code passes and means nothing. If you change an offset, a
  layout or a GUID, check it against the spec, the EDK2 headers, a real binary
  or a compiler -- something outside the repository. The existing tests show
  the pattern.
- **If you fix a bug, say what was wrong in the commit message.** "What the
  symptom was, why it happened, what now proves it is fixed." The docs under
  `docs/` are written that way and are the most useful part of the repository
  for the next person.
- **Keep the catalogue and the emulator in step.** Adding a Boot/Runtime
  method or a protocol means touching `emuefi/api.py`, the `BS_*`/`RT_*`
  constants and the handler in `emuefi/emulator.py`. `Emulator.__init__` and
  `tests/test_api_catalog.py` will tell you if they disagree.
- **No new runtime dependencies** beyond `unicorn` for the core. `keystone`
  (`build`), `capstone` (`disasm`), `pytest` and `pycparser` (`test`) stay
  optional extras. A tool script that downloads something must verify a
  published hash before running it.

## Style

- `ruff check .` must pass (configuration in `pyproject.toml`).
- The code and comments are in English. Documentation is English and Chinese:
  if you change behaviour described in both `README.md` and
  `README.zh-CN.md`, update both.
- Keep lines near 88 characters; long explanations belong in the module
  docstring or in `docs/`, not in a comment squeezed onto one line.

## Reporting bugs

Open an issue with:

- what you ran (the exact command or snippet),
- what you expected,
- what happened -- for an emulator bug, the output of `emu.report()` or the
  failing `assert`,
- your OS and Python version, and whether a C compiler was found
  (`python tools/fetch_cc.py --check`).

If a real EFI binary faults on something the fake firmware supplied, that is
the most valuable kind of bug report this project gets: include the binary's
name and where it came from, or a minimal assembly reproduction.

## Documentation map

- [`README.md`](README.md) / [`README.zh-CN.md`](README.zh-CN.md) -- what it is,
  quick start.
- [`docs/design.md`](docs/design.md) / [`docs/design.zh-CN.md`](docs/design.zh-CN.md)
  -- how the pieces fit together, module map, how to extend.
- [`docs/README.md`](docs/README.md) -- index and reading order.
- [`AGENT.md`](AGENT.md) -- for an AI agent handed the repository.

## License

By contributing you agree that your contributions are licensed under the MIT
License (see [`LICENSE`](LICENSE)).
