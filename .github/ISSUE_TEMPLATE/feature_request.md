---
name: Feature request
about: A protocol, a command, or a workflow you would like emuefi to cover
labels: enhancement
---

**What are you trying to do?**

**What is in the way?**

If it is a missing piece of the UEFI surface, name the protocol or method and
the offset from the UEFI specification:

**Anything else**

Note that `emuefi` tests an application's protocol sequence; it does not aim to
emulate firmware (no PEI/DXE dispatch, no ACPI, no interrupts). Requests that
fit that model are much easier to say yes to.
