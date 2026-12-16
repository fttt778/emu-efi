---
name: Bug report
about: Something emuefi did that it should not have, or did not do that it should
labels: bug
---

**What you ran**

```bash
# exact command, or a minimal Python snippet
```

**What you expected**

**What happened**

For an emulator problem, paste `emu.report()` (or the failing assertion) here:

```
```

**Environment**

- OS:
- Python version:
- `python tools/fetch_cc.py --check` output (if the bug involves C builds or the
  header):

**If a real EFI binary faulted**

Name the binary and where it came from, and say whether the fault is on a field
or buffer the fake firmware supplied. A minimal assembly reproduction is even
better.
