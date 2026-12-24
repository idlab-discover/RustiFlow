# Engineering notes

Use the [configuration reference](configuration.md) for runtime settings,
the [profiling guide](profiling/README.md) for local experiments and the
[Ethernet procedure](ethernet-gauntlet.md) for dedicated links. Record
host-specific observations and failed trials in the ignored `report/`
directory with their revision, exact commands and input description.

Keep reusable checks in the test suite. For pre-migration measurements,
use `git show ebf580ab:docs/engineering-notes.md` and the accompanying
`docs/profiling/` files at that revision.

## Dataset compatibility

Regenerate data when comparing across changes to TCP ordering (2026-10-22)
or ICMP payload lengths (2026-11-24). Realtime builds from `c645b70` before
the October 20 byte-order fix exported unreliable ports, windows, sequence
numbers, ACKs and IPv6 addresses. Bulk gaps use integer microseconds and
split only above 1,000,000 µs. From `455af98a` IPv6 length follows the
declared IP size even on truncated captures. From `b20aff4f` a reset
cannot complete a handshake or graceful close.
