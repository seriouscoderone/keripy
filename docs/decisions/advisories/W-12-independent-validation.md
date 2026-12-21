# W-12/Q1–Q4: Independent baseline reproduction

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

## Q3: Stale state across separate processes

The unchanged Q3 script also passed independently: **13 PASS**, exit 0,
24.512 seconds, empty stderr. It used the same interpreter/dependencies and
unchanged pinned source at docs HEAD `63242192816de3b7ddbf6b81bf6fe77336b880ee`.
Only Q1's scratch/stub harness prefix was imported. All subprocess stores stayed
under its scratch root. A 180-second process-group timeout was installed; no
timeout occurred and the process group was gone afterward. Input hashes remained
unchanged throughout the run.

The [Q3 report](/Users/seriouscoderone/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/W-12-validation/Q3/report.json),
runner, stdout/stderr and input snapshots are archived together. Original evidence
is in `/private/tmp/w12-q3-validation-koodtiqz`.

S1/S3 reproduce multiple distinct stored KEL digests at one sequence number after
another process changes the same keystore. L1 retains that problem with a flock
around each whole action: 25 entries under 13 sequence numbers. L2's clear/reload
variant produces 25 distinct ordinals in its fresh-process inspection. This is
evidence against locking alone, not acceptance of a complete refresh design.

Limits:

- M2 asserts only worker death. This run printed two later rotation
  `ValidationError` results, but neither those failures nor the intended exit
  status 9 is checked by the predicate.
- S3 checks duplicate ordinals without independently verifying signatures
  against the old key. S5 accepts any error as passing; this run returned the
  intended `[True, False]` observations.
- L2 checks a fresh process's ordinal list, not signature validity, digest
  continuity, Keeper/KEL agreement, actual interleaving or all held references.
  It tests interactions only, not rotation, creation, registry or service refresh.
- M1 forces a scheduling point through monkeypatching. It observes duplicate
  counters with different keys in that controlled case, not proven key reuse.
- I1 exercises three direct Hab mutations across two independent keystores. It
  does not prove every CLI command beside a running witness is safe.

No new refresh hook, critical-section lease, H-5 repair, resumable command or
changed service lifetime was implemented or approved. Q3's recommendations
remain subject to the original contracts and the separate gates in ADR-009.

## Q4: Probe, role semantics and retirement sketches

Unchanged Q4 passed independently: **17 PASS** including fixture check D0,
exit 0, 3.891 seconds, empty stderr. Same Python/dependencies/scratch harness,
with pinned source unchanged at docs HEAD
`db337bdfed5989ce693031488df85799d49e9e66`. The 180-second process-group timeout
did not fire; no worker survived. All three input hashes stayed unchanged.

The [Q4 report](/Users/seriouscoderone/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/W-12-validation/Q4/report.json),
runner, logs and input snapshots are archived together; originals are in
`/private/tmp/w12-q4-validation-65l0yjqr`.

- R1–R4 are sequential mailbox sketches, not actual crashes, power loss,
  durable rename or coordinated multi-owner/registry/mailbox activation. R4
  demonstrates writes through a retained handle after rename. No anchor audit.
- I1–I3 reproduce the local-registry hazard. Precisely, the generic-error handler
  removes a `taes` index, not its `tvts` event or `ancs` anchor bytes. I1 observes
  no accepted replay after one issuer pass; permanent unrecoverability is unproved.
- I5 inspects one mailbox fixture. Destination-owner admission/diagnostics and
  anchor validation are not implemented or established by it.
- P1 permits extra files beside a valid `data.mdb`, although the memo says other
  files stop. The fixture tests stray files without a valid data file only.
- P2 genuinely holds one read transaction. Two table counts matched while
  growing from 29,510 to 30,070. This does not establish cross-store coherence,
  path-race safety or startup order.
- C1 forces partial-open Reger cleanup successfully. One-step retry failure is
  printed but unasserted; Mailboxer equivalence remains inferred. C4 checks the
  old signature without testing the proposed argument binding.

These checks do not accept a finished guard, opener, migration or retirement
tool. Q4 answers the consultation; namespace/coexistence, exact opening and
coordinated cutover now require scope re-evaluation rather than another claim
that the narrow path edits deliver operational availability.

## Q4 addendum: Narrow resubmission recovery

Q4a passed unchanged: **4 PASS**, D0 and A1–A3, exit 0 in 1.756 seconds, empty
stderr. Same pinned source/interpreter/dependencies and scratch harness; input
hashes unchanged, no timeout or surviving process group. The
[Q4a report](/Users/seriouscoderone/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/W-12-validation/Q4a/report.json),
runner, logs and input snapshots are archived together. Original evidence is in
`/private/tmp/w12-q4a-validation-l0v0ih6t`.

A1 confirms event/anchor presence after the queue entry is removed, without byte
comparison or inventorying other tables. A2 reopens Regery over the **same live
Habery**, not a fresh process or full service restart. A3 uses the retained
in-memory `r.vcp`, `sn` and `said`; it reconstructs nothing from stored records
and exercises no shipped recovery command. Its predicate checks accepted count,
not the result variable; this run printed `ok`.

This demonstrates recovery by narrow resubmission for one v1 registry-inception
fixture, not an implemented recovery-from-store tool. The addendum's corrected
silent-stall characterization is adopted; its namespace/opener/cutover advice
remains unapproved scope research.
