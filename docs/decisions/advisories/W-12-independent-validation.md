# W-12/Q1 and Q2: Independent baseline reproduction

Architect's helper independently ran the unchanged advisor scripts against
`/Users/seriouscoderone/code/KERI/keripy-wt-arch/src` at docs HEAD
`8b297b354e0cd6434fcb023e2ffc0857aa82278e`. Source under `src` matches pinned
`c8c1870c60744d505eba82602c83cb4796085f31`; no runtime patch was tested.

- Python 3.14.7; hio 0.7.21; lmdb 2.3.0; pysodium 0.7.18.
- `/tmp/w1rev.t9p4/venv/bin/python`, arch `PYTHONPATH`, bytecode writes disabled,
  `DYLD_FALLBACK_LIBRARY_PATH=/opt/homebrew/lib`.
- Both primary and fallback roots and HOME forced into scratch. HTTP factory
  stubbed, TCP disabled, no scheduler/CLI/live store/network service.
- Q1: **21 PASS**, exit 0, 22.033 seconds, empty stderr.
- Q2: **15 PASS**, exit 0, 14.691 seconds, empty stderr. Its fixture check D0 is
  repeated from Q1; the counts are assertions, not 36 distinct cases.

The archived [report](/Users/seriouscoderone/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/W-12-validation/report.json)
records versions and input SHA256 values; scripts, runner and stdout/stderr logs
are adjacent. Original run evidence was produced in
`/private/tmp/w12-q2-validation-b393qekc`.

## Supported findings

The checks reproduce shared alias stores, an empty moved registry serving no TEL
history, saved mailbox offsets missing new messages after empty replacement,
and preserved mailbox continuation after a small physical copy. Replay in this
v1 fixture changes first-seen timestamps and state `dt`, and omits a synthetic
escrow row. Closing Reger leaves its borrowed Baser usable; closing only Habery
does not close that independent Reger. These are baseline reproductions, not
acceptance of a proposed repair.

## Limits and defects in the evidence harness

1. `inventory()` returns absent for an existing folder without regular
   `data.mdb`. It does not implement the memo's existing-unreadable-folder stop.
2. Named tables are read in different transactions. G3 keeps another environment
   open without changing it; no coherent snapshot under concurrent writes is
   proved. Both-root admission, corruption, symlinks and replacement races are
   not tested.
3. O2 asserts only mailbox openness. O4's retry encounters an open Reger; it does
   not independently prove both claimed store leaks.
4. F1 compares named-table rows, not `__version__`, main metadata or database
   flags. F2 compares source keys only and one state record, so extra destination
   tables/rows are not comprehensively excluded by that assertion.
5. No copy command, guard, new cleanup ownership, historical owner proof,
   populated target handling, backer history, general escrow set, v2, large-data
   fidelity or crash-safe installation/activation is tested.

Q4 asks how a completed copy can pass startup while its retained source remains
nonempty, and how existing destination ownership and issuer coexistence can be
established. No migration or contract approval follows from these passing checks.
