# Advisory Response (`advisor-keri`)

- **Correlation:** `W-12/Q2` (answers #543; extends W-12/Q1, which stays unchanged)
- **Disposition:** `answered`; `escalate` for the copy tool and for the stop behavior
- **Decision Owner:** architect for the contract; **human** for the library edit, the stop behavior and the copy tool

Pin: keripy `c8c1870c`, hio 0.7.21, lmdb 2.3.0, Python 3.14.7. Paths are under `src/keri/`. Check IDs refer to `artifacts/W-12-Q2-repro.py` unless marked Q1. Scope: weboftrust and keri-foundation only (#533).

## Recommendation in brief

1. Move the **registry and the mailbox together** to `hby.name` / `hby.base`, behind one start-up check.
2. **Never move a mailbox to an empty store.** Receivers would silently miss new messages (M3).
3. Stores made by `setupWitness` are closed by it. Stores passed in are never closed by it.
4. Check the old stores **before** the command opens any keystore, using a small direct LMDB probe, not `Filer`.
5. The path change alone does **not** restore service for a witness with old data. That needs a separately approved **exact-copy** tool. Replay is not a substitute for it.

## 1. Mailbox identity and transition

**Default:** `Mailboxer(name=hby.name, base=hby.base, temp=hby.temp)` at `app/indirecting.py:62`.

- When the alias equals the keystore name, the path is already this, with or without a base (M1). Those mailboxes do not move.
- Today, keystores with the same base and alias share one mailbox and one message numbering (M2). The effect I can show is mixed mail, not loss.
- **Moving to an empty mailbox loses mail.** A receiver stores the last number it read for each witness and asks for the next one (`indirecting.py:789`). A new mailbox restarts at 0, so a receiver asking from 3 gets nothing until the numbering catches up (M3). An exact copy avoids this (M4).
- Do not filter or renumber a mixed mailbox. Any change in numbering breaks receivers' positions.

| Case | Action |
| --- | --- |
| Same path, old absent, or old empty | Start |
| Old has messages, new empty | Stop; exact copy restores service |
| Old has messages, new has messages | Stop. The two numberings cannot be merged |
| Mixed or unknown owner | Stop. No owner is recorded. An exact copy of the **whole** mailbox to each confirmed owner keeps every position; each then holds the other's mail too. The human must accept that |
| `mbx` passed in by the caller | Use it as is; no check, no close |

**Several aliases in one Habery:** the default would put them in one mailbox with one numbering. That is a behavior change. Such callers should pass a separate `mbx` for each alias and one shared `reger`.

**If you want a smaller first step:** leaving the mailbox where it is, as a documented limitation, is tolerable. Moving it to an empty store is not.

## 2. Store ownership and lifetime

| Store | Created by `setupWitness` | Passed in by the caller |
| --- | --- | --- |
| Registry | Add a `BaserDoer`, as now; it closes on exit | **No `BaserDoer`.** The caller opens and closes it |
| Mailbox | Add a closing doer. Today there is none, so it is never closed (O1, O2) | No doer; caller closes |

- The existing `BaserDoer` **would close a passed-in registry** under a second alias (O3). Creating that doer must depend on ownership.
- Reject a passed-in store that is not open, or a registry whose `db` is not `hby.db`. Do not reopen or replace it.
- Two aliases: open one `Reger`, pass it to both calls. LMDB refuses a second open of one path in a process (Q1/I6).
- **Failure during setup:** a port failure today leaks both stores, so a retry in the same process fails (O4). Wrap setup so that any exception closes only the stores this call created, plus any listener it opened, then re-raises. Until the doers are returned, nobody else can close them.

## 3. Where the check goes, and how it counts

**CLI (`witness start`):** after the lease and before `Keeper(...)` at `cli/commands/witness/start.py:113`, which opens for writing and can create a keystore. At that point name, base and alias are known, which is all the check needs. It then precedes: every keystore, database, registry, mailbox and configuration store opened by this command, creation of the witness AID, and both ports. It does not precede lock files or the log file that `--logdir` opens earlier.

**Library (`setupWitness`):** at the very top, before `habByName` / `makeHab`. A failed setup today has already created the witness AID (O4). Here the caller's Habery is already open and may have written. **Claim only "before the witness AID, registry, mailbox and ports".** Skip the check for passed-in stores.

**Probe:** do not use `Reger` or `Mailboxer`. Opening them read-only can still create a missing folder and reset permissions. Use:
```python
if not os.path.isfile(os.path.join(path, "data.mdb")): absent
env = lmdb.open(path, readonly=True, create=False, max_dbs=128)   # then list the main table, open each named table with create=False, count rows
```
- List tables from the store itself, so unknown tables are counted too. Skip only `__version__`.
- It did not create a missing path (G1), and did not change data or folder mode (G2). LMDB may still create or touch `lock.mdb`, so do not claim zero file writes.
- Probe **both** roots, `/usr/local/var/keri/...` and `~/.keri/...`, for each old path. Old data may be under either. If the folder exists but the probe fails, stop.
- It also succeeds while another process has the store open (G3). It therefore **cannot prove that old writers have stopped**. Old versions take no lease, so the operator must confirm this.
- Unused stores read as empty (G4), so most new or non-credential witnesses should pass, provided the mailbox is empty or does not move.

## 4. What repair-first really delivers

| Witness | After the path change alone |
| --- | --- |
| New, unused, or paths unchanged | Starts |
| Registry or mailbox data under a path that changes | **Stopped** until copied. The previous version still works |
| Two demos | Held, as already decided |

So the decision page should not say that only the demos are held. The work needed before W-6 activation, if such witnesses must run, is a separate item: the exact-copy tool. Its preconditions:
1. The operator names the owner keystore and confirms that old writers have stopped.
2. Leases are held on the owner keystore and on the old and new paths.
3. Every table in the new store is empty.
4. The old store has no rows in `regs` (Q1: that marks an issuing registry) and no credential rows. Otherwise stop and report.
5. The old store's `__version__` equals the running keripy version. No conversion.

## 5. Copy fidelity

| | Exact copy (LMDB `env.copy`) | Replay through the new store's checks |
| --- | --- | --- |
| Accepted events, order, anchors | Same bytes (F1) | Same bytes (F2) |
| First-seen times | Kept (F1) | **Replaced**, in `tets` and in the `dt` field of the state record (F2) |
| Escrows and unverified rows | Kept, still unverified (F1) | **Dropped** (F2) |
| Backer signatures | Kept, as part of the bytes | Not tested |
| Unexpected credentials | Kept, so refuse beforehand | Dropped, so report |
| Mailbox numbering | Kept (M4) | No replay exists |
| Mixed registry | Copies other owners' rows too | Accepts only events whose issuer the new owner knows (Q1/T4) |
| New store has data | Not possible | Adds to it; a merge |

- **Use exact copy for restoration.** It is a faithful move of one owner's store into an empty one.
- **Validation is a separate, read-only step.** Check each accepted event's anchor against the new owner's KELs and report mismatches. A mismatch is evidence of a mixed store. It must not rewrite the copy.
- **Replay is a projection, not a restoration.** Use it only under its own approved design, for example when the new store is the keystore's populated issuing registry. State plainly that times change and escrows are lost.
- In keripy I found `tets` written (`vdr/eventing.py:1368`) but never read. Losing it changes the record, not validation.
- **Install:** copy into a new folder beside the target, compare every table, then swap it with the empty target by rename. Keep the old store and the replaced empty folder. The swap is Inferred; I tested copying and opening, not crash recovery.
- **Diagnostics:** paths, table names, counts and SAIDs only. No message or credential bodies.

**Provable now:** F1, F2, M3, M4 on small v1 stores. **Needs its own design and approval:** the command, owner confirmation, crash-safe swap, mixed stores, populated targets, backers, v2 events, large stores.

## 6. Library and API impact

- `setupWitness` gains `reger=None`. Callers with one alias per Habery need no code change, but **their paths move** unless alias equals name (and, for the registry, the base is empty). They get no CLI warning, so the library check must raise an error.
- Two aliases in one Habery without a passed-in `reger`: works today, will fail with "already open". The API note must say so.
- `kli migrate` already looks for the registry at `hby.name` / `hby.base` (`db/migrations/add_key_and_reg_state_schemas.py:77`). That supports this identity, and means old alias-named witness registries were missed by that migration (Inferred from source).
- In keripy the callers are `witness/start.py` and `witness/demo.py`. In Locksmith I found only a test.

## Evidence & Provenance Basis
- **Reproduced `[code]`:** M1-M4, O1-O4, G1-G4, F1-F2, all passing. Scratch roots, stubbed servers, no network.
- **Documented `[code]`:** file and line citations.
- **Inferred:** where marked.

## Spec-vs-`keripy` Gaps
None asserted. Store layout and mailbox numbering are keripy matters.

## Minimal Validation Procedure
```sh
DYLD_FALLBACK_LIBRARY_PATH=/opt/homebrew/lib <venv with keripy c8c1870c>/bin/python artifacts/W-12-Q2-repro.py   # needs W-12-Q1-repro.py beside it; expect ALL PASS
```

## Risk If Wrong
Silent loss: new mail that receivers never fetch, or revocations that a healthy-looking witness no longer serves.
