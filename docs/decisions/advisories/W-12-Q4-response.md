# Advisory Response (`advisor-keri`)

- **Correlation:** `W-12/Q4` (answers #576; corrects W-12/Q2 where marked)
- **Disposition:** `answered` for the contract; `escalate` for the retirement step, the destination policy and the copy tool
- **Decision Owner:** architect for the contract; **human** for the library edits, the start-up stop, and any step that renames or copies data

Pin: keripy `c8c1870c`, hio 0.7.21, lmdb 2.3.0, Python 3.14.7. Paths are under `src/keri/`. Check IDs refer to `artifacts/W-12-Q4-repro.py`. Its probe and retirement steps are sketches that test the rules, not a finished guard or tool.

## Recommendation in brief

1. **The start-up check looks only at the old path.** If the old path differs from the new one and holds data, stop. The new store's content does not matter to that rule.
2. **Restoration ends by renaming the old folder away.** The missing old folder is the lasting evidence. No marker or migration record is needed.
3. **Admit an existing new store, but do not claim it is unmixed.** No store records an owner (I5).
4. **Never give a witness the registry object of an issuer's `Regery`.** It deletes the issuer's pending registry events (I1).
5. **Build stores closed, then open them,** so that a failure half-way can be cleaned up (C1).

## 1. Completed restoration and restart

| Step | State | Start-up |
| --- | --- | --- |
| Before | Old has data | Stop |
| Copied to a staging folder, tables compared, staging renamed to the new path | Both have data | Stop (R1) |
| Old folder renamed to a retired location | Old absent | **Start**, also after later writes (R2) |

- **Crash before the last step:** start-up still stops, so nothing has written to the new store and the two are still equal. Rerunning compares them and finishes the rename. If they differ, stop for the operator.
- **An old version started later** makes a new old folder. While empty it is harmless; once it stores data, start-up stops again (R3).
- **An old version still running during the rename** keeps writing into the retired copy, and start-up cannot see it (R4). So the operator must first confirm that old processes have stopped. No check can replace this.
- **Retired location:** outside `reg/` and `mbx/`, so that no keystore name or alias can open it. Never delete it automatically.
- **If the new folder already exists and is empty,** move it aside first; a rename cannot replace a folder that contains files.
- **Anchor mismatch must prevent the last rename.** I agree.
- **Registry and mailbox** are retired separately. Start-up needs both clear.

The old folder's absence says only that the data was dealt with. It says nothing about key state. LMDB stays the only authority. The rename is an operator archival step and needs its own approval.

## 2. Existing destination, and issuer coexistence

**What a populated new store can prove.** Nothing about its owner. Rows are keyed by event prefix or message topic (I5). Another keystore's old alias may equal this keystore's name.

| Finding | Action |
| --- | --- |
| New store missing or empty | Admit |
| New store has data; old path clear | **Admit**, and say that ownership was not verified. It is no worse than today, because issuer commands on this keystore already use that registry path |
| Operator wants assurance | A separate read-only audit: for each registry event, check its anchor against this keystore's KELs. A mismatch is evidence of foreign data. A match does **not** prove the history is unmixed |
| Mailbox | No audit is possible from the data alone |

Refusing every populated new store would stop every normal restart. That is why I recommend admitting.

**Issuer registry object and fresh store are not interchangeable.**

| | Issuer's open `Regery` registry | Same path opened afresh |
| --- | --- | --- |
| Local registry list | Filled (`vdr/credentialing.py:98`) | Empty |
| Issuer's pending event, processed by the witness | **Deleted**; the issuer can no longer finish it (I1) | Accepted normally (I2) |
| Incoming events for those registries | Rejected (I3) | Processed |

The cause is `vdr/eventing.py:1637-1645` together with the escrow handlers, which drop a row on any unexpected error. `Regery` itself is safe in this respect: it uses `lax=True` (`credentialing.py:62`) and skips the check.

**Contract:**
- The default witness store is opened afresh.
- Two aliases in one process share **one registry opened by the caller for witness use**, not a `Regery`'s.
- Reject a passed-in registry whose `registries` is not empty. This checks entry only; a `Regery` could fill it later, so document the rule too.
- A process with an issuer `Regery` and a default witness on the same keystore will fail with "already open" (I4). With a different alias that works today. It is a **new library limitation** and belongs on the decision page.
- `vdr/verifying.py:144` pairs a nonlocal `Tevery` with whatever registry it is given, so the same deletion may already happen in ordinary commands. Source only, not tested. Please record it as a separate hazard.

## 3. The probe

**Correction to Q2:** its sample treated a folder without `data.mdb` as absent, while its text said to stop. Use this table.

| Old path | Result |
| --- | --- |
| Missing, or a folder with nothing or only `lock.mdb` | No data |
| Link, not a folder, other files, or `data.mdb` not a regular file | Stop |
| Empty, corrupt or unreadable `data.mdb` | Stop |
| Record in the main table that is neither a table nor `__version__` | Stop |
| Any table with rows, known or unknown | Data |

All of these behaved as listed (P1).

- **One read transaction** for everything: list the main table and open each named table with that transaction, then take the row count from `stat`. With a busy writer the counts always matched (P2). Counting needs no scan, so time grows with the number of tables, not rows. Check the original time budget before each root.
- **Use keripy's own limits** for table count and map size (`db/dbing.py:370-371`).
- **Replacement:** compare the data file's identity before opening and after reading. This lmdb binding exposes no file handle, so a swap and swap back would be missed. The lease covers programs that take it.
- **Old store already open in this process:** the probe fails (P3). Treat that as a stop with its own message.
- **Roots:** probe the old path under both the primary and fallback root. Data under either means stop.
- **Order:** work out every old and new path, take all claims, probe, then open.
- **Temporary Habery:** skip the check, and never touch real roots. **Custom head folders:** unsupported here; witness setup does not pass them on. State that.
- **Limits:** may touch `lock.mdb`; cannot show that old writers stopped.

**Shared function:** one public library function taking name, base and alias, and returning paths, table names, counts and a verdict. The CLI calls it before `Keeper`; `setupWitness` calls it first. It must not import `keri.cli`.

**Unresolved library hook:** hio's `remake` silently falls back to the second root if the first cannot be used. There is no "open exactly this path". Until one exists, compare the opened store's `.path` with the plan and, on a mismatch, close and stop. A folder may already have been created by then. Do not claim otherwise.

## 4. Construction ownership

**Two-stage construction is sufficient for the two stores.** `Reger(..., reopen=False)` opens nothing. If `reopen()` then fails after LMDB has opened, `close()` releases it (C1). With one-step construction, the caller never receives the object, and a retry fails with "already open". I forced this failure for the registry; for `Mailboxer` it is **Inferred** from the same base class.

**Contract:**
1. Before opening a store or port, add its `close` to an unwind list.
2. On any exception, run the list in reverse and re-raise the first error. Continue if one close fails.
3. Cover the HTTP server, the TCP server, the registry and the mailbox. If the TCP port fails, close the HTTP server too.
4. **Hand over only at `return`.** Until then the unwind list owns everything. After that the doers do.
5. Between return and the first run, nothing closes them. If the caller fails there, it must close them. Document this.
6. Caller-owned stores never enter the list.

- `BaserDoer` closes once and tolerates an extra close, but its `enter()` **reopens a closed store** (C3). Never reuse the doers after closing.
- The witness AID is not undone by the unwind. Say so.

**Correction to Q2:** there is no `reger.db`. `reger.tevers.db is hby.db` works and uses only public names (C2). If no `db` was given, it is the registry itself, so the check correctly fails. It is an implementation detail, though; a small public property would be better. For this repair I would accept the check with a test.

**Arguments:** add `reger=None` as keyword-only, after `cafilepath` and before `**kwa`. No existing argument changes (C4).

## Evidence & Provenance Basis
- **Reproduced `[code]`:** R1-R4, I1-I5, P1-P3, C1-C4. All pass.
- **Documented `[code]`:** file and line citations; hio `base/filing.py`, `remake`.
- **Accepted from #576:** O4 proves only the registry leak. F1 did not compare `__version__` or flags. R1 here does compare `__version__`, but not flags.
- **Not tested:** backers, v2 events, wider escrows, crash or power loss during copy and rename, large stores, real ports.

## Spec-vs-`keripy` Gaps
None asserted.

## Alternatives & Tradeoffs
- **Marker file or record in the new store:** can survive a restore from backup or be copied with the store, and then be wrong. The folder's absence cannot.
- **A separate witness-only store family:** would avoid I1 and I4 completely, but moves every witness. It is worth one line on the decision page if same-process issuer and witness matter.

## Minimal Validation Procedure
```sh
DYLD_FALLBACK_LIBRARY_PATH=/opt/homebrew/lib <venv with keripy c8c1870c>/bin/python artifacts/W-12-Q4-repro.py   # needs W-12-Q1-repro.py beside it; expect ALL PASS
```

## Risk If Wrong
An issuer loses a pending registry event, a witness restarts over another keystore's data without saying so, or late writes land in a retired copy that nobody serves.
