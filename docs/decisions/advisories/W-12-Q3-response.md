# Advisory Response (`advisor-keri`)

- **Correlation:** `W-12/Q3` (answers #554; feasibility of path 2C)
- **Disposition:** `answered` on feasibility; `escalate` for any amendment of ADR-005
- **Decision Owner:** architect for the analysis; **human** for any change to the lease rule, time limits, or `habbing.py` / `core` / `db`

Pin: keripy `c8c1870c`, hio 0.7.21, lmdb 2.3.0, Python 3.14.7. Paths are under `src/keri/`. Check IDs refer to `artifacts/W-12-Q3-repro.py`: real separate processes on one keystore, scratch roots, no network. Scope: keripy only.

## Recommendation

**Do not adopt 2C now. Do not simply release the lease around waits.** A process that keeps running holds old key state in memory. After another process changes the keystore, it can sign a conflicting event and report success (S1, S3). A lock around each action does not prevent this (L1).

Most of the need in #516 can be met without 2C:

1. **Run the witness in its own keystore.** Different keystores have different leases under ADR-005 section 5, so every command on the controller's keystore works while the witness runs (I1 shows the two do not affect each other). This also needs the shared-path repairs: H-14 for notes, and W-12 for the witness registry and mailbox.
2. **For waits on people, end and resume.** Save the partial state, return exit 5 `OPERATION_PENDING` (already in ADR-005 section 2), and release the lease by exiting. A later command starts fresh, so it holds no old state.
3. **2B** for reading a keystore that is in use.

What remains is changing a keystore while a service runs on **that same** keystore. Only 2C would allow that.

**Correction to my #530:** I showed that `incept`, `rotate`, `interact` and `status` exit 0 beside a running witness or a waiting `multisig join`. That is true, but exit 0 does not mean safe. S1 exits 0 too. Please do not present today's behavior as a safe baseline.

## 1. Smallest complete mutation section

One section must cover, in order: take the lease; refresh; re-check the plan against the refreshed state; change Keeper, Baser, Reger and companion stores; finish owned follow-up writes; release.

- **The stores do not commit together.** `Hab.rotate` advances the keystore, then logs the event, then erases old keys (`app/habbing.py:3064-3112`). A process that dies between the first two leaves an AID whose next two rotations fail (M2; this is H-5). A free lease therefore does not prove that the last holder finished.
- **A yield is not a boundary.** Neither is an HTTP reply or the absence of an open LMDB transaction.
- **Waiting loops write.** `Counselor.processEscrows` (`app/grouping.py:135`), the witness loops `msgDo`, `escrowDo` and `cueDo` (`app/indirecting.py:194-259`), and the mailbox client loops (`588-678`) all process messages or escrows while "waiting". Each would need the lease for each batch.
- **Not a candidate for splitting:** creation, rotation, registry events with their anchors, and credential issue or revoke. Each must be one section.

## 2. What goes stale

Open LMDB environments may stay open. LMDB serializes single transactions across processes. The problem is memory.

| State | Where it lives | After another process changes it |
| --- | --- | --- |
| Own key state (`db.kevers`) | Memory; read from the store only when missing (`db/basing.py:76-102`) | A stale `interact` signs a **second event at the same number** (S1). After a rotation elsewhere it does so with the **old key** (S3). A stale `rotate` is refused (S2) |
| Other controllers' key state | Same cache | The service **accepts a conflicting event** that the store had already ruled out (S6; S7 is the one-process control). This breaks first-seen protection |
| First-seen log | Store | The same event is logged twice (S8) |
| `pidx`, `ridx` | Read from the store on each use | Not cached, but read and written in separate transactions. Two creations get the same `pidx` (M1). Keys still differ, because named AIDs derive from their name |
| List of local AIDs (`hby.habs`) | Memory | A new AID is not seen, even after the refresh I tested (S5) |
| Registry state (`reger.tevers`) | Memory | Same pattern in source. **Not tested** |

**Refresh works for own key state.** Clearing `db.kevers` and calling `db.reload()` inside the lock gave 24 interleaved events from two processes with no fork (L2). Without it, the same run produced 25 events under 13 numbers (L1).

That is not yet a full refresh. Objects that hold their own `Kever`, `Hab`, `Tever` or queued-work reference would also need checking. **The only refresh I would call complete today is closing and reopening everything.**

## 3. Interruption, cleanup and order

- **Order:** finish or cancel owned work, confirm nothing queued can still write, close or mark state stale, then release. On return: take the lease, refresh, re-check, act.
- **If the plan changed while waiting,** stop and show it again. Never continue on an approval given for older state. ADR-005 section 5 already requires this for confirmations.
- **SIGINT as a flag:** check it before a section starts. Inside a section, finish the section, then stop.
- **SIGKILL or crash:** the kernel frees the lease. The next holder must detect a half-finished rotation and refuse (W-3/Q1). Safe 2C depends on the H-5a/H-5b library repairs.
- **Constructors write.** `Habery` setup and `db.reload()` (which removes bare records, `db/basing.py:1459`) belong inside the lease.

## 4. Three different needs

| Need | Answer | Status |
| --- | --- | --- |
| Commands on keystore B while a service runs on keystore A | Works under ADR-005 once shared paths are repaired | No 2C needed |
| Reading keystore A while a service runs on it | 2B | Library read-only work |
| Changing keystore A while a service runs on it | 2C | Unsafe today; needs its own ADR |

**Excluded in all cases:** older keripy versions and any program that does not take the lease. The lease cannot protect against them.

## 5. Changes 2C would need

- **Library (human-reserved):** a public "refresh all cached state" on `Habery` and `Regery`; a way to ask each long-running doer whether it still owes writes; per-batch entry and exit hooks in `WitnessStart`, the mailbox client and `Counselor`; H-5 repairs.
- **CLI:** `witness start`, `multisig join`, and every command that waits for receipts, delegation or other members. `multisig join` is the clearest risk: it waits for a person, then signs (`cli/commands/multisig/join.py:321-326`). That it forks after such a wait is **Inferred** from S1; I did not run it.
- **Simplest acceptable 2C:** close all stores between batches and reopen under the lease. It needs no new refresh API. It costs a full open per batch, including passcode stretching, and may be too slow for a witness (not measured).
- No daemon, bridge, new dependency or second journal is needed for any of this.

## 6. Time limits

A service has no natural end, so one 30-second limit cannot describe it. 2C would need three separate limits: service lifetime, wait for the lease, and one action. ADR-005 has one global limit, and silently restarting it per action would change approved policy. That needs its own human decision. The three alternatives above do not.

## 7. Tests a 2C proposal must pass

1. S1, S3, S6 and S8 reversed: no fork, no double first-seen entry.
2. L2 with rotation, creation and registry events, and more than two processes.
3. A callback that writes during a wait is blocked or holds the lease.
4. Plan changed during a wait: stops, does not sign.
5. SIGINT and SIGKILL at each step between stores; the next holder detects it.
6. Setup failure releases the lease and closes its stores.
7. Starvation: a busy witness still lets one command in within its wait limit.
8. Final state checked by a **fresh** process: one event per number, signatures valid, keystore and log agree.

## Evidence & Provenance Basis
- **Reproduced `[code]`:** S1-S8, L1-L2, M1-M2, I1. All pass.
- **Documented `[code]`:** file and line citations; ADR-005 sections 2, 5 and 6.
- **Inferred:** where marked.

## Spec-vs-`keripy` Gaps
None asserted. Two signed events at one number by the same controller is duplicity under KERI. Here keripy's cache lets a controller cause it by accident; that is an implementation hazard, not a protocol difference.

## Alternatives & Tradeoffs
Alternative 1 changes how people lay out keystores: those who keep the witness and controller together would have to separate them, and an existing witness cannot simply be moved. Alternative 2 makes a person run a second command. Both keep ADR-005 as approved.

## Minimal Validation Procedure
```sh
DYLD_FALLBACK_LIBRARY_PATH=/opt/homebrew/lib <venv with keripy c8c1870c>/bin/python artifacts/W-12-Q3-repro.py   # needs W-12-Q1-repro.py beside it; expect ALL PASS
```

## Risk If Wrong
A controller publishes two signed versions of its own history. Others may then treat the AID as duplicitous, and that cannot be undone.
