# Advisory Response (`advisor-keri`)

- **Correlation:** `W-6/Q1` (answers #708)
- **Disposition:** `answered` for Q1a-Q1e; `escalate` for Q1f's restart case and for the time limit on old commands
- **Decision Owner:** dev-core and architect for the code; **human** via supervisor for the two escalations

Pin: keripy `c8c1870c`, hio 0.7.21, lmdb 2.3.0, Python 3.14.7. Paths are under `src/keri/`. Check IDs: `artifacts/W-6-Q1-repro.py`, all pass.

## Change these before writing the code

1. **`doist.enter(doers=doers)` does not fill `doist.deeds`** (D2). It returns a separate deque. Your `recur()` would then run nothing, and empty `deeds` would look like success. Set `doist.doers = doers`, then call `enter()` with no arguments.
2. **Call `exit()` until `deeds` is empty,** not once (D1). One call abandons every earlier doer after the first failure.
3. **`Baser.reopen()` calls `reload()` itself** (`db/basing.py:1426`). Your readonly open can therefore raise three more errors (Q1c).
4. **Ctrl-C would stop working for `witness start`.** It runs its own loop inside the handler (`cli/commands/witness/start.py:147`), so your flag-only observer catches the signal and nobody checks the flag. See Q1e.
5. **Your ownership rule blocks a keystore's own witness on every restart** (F1). See Q1f.

## Q1a. Readonly Keeper: confirmed

- `Keeper.reopen` writes nothing when opened read-only. It does open every table, and a missing one raises `lmdb.ReadonlyError` (A1).
- Mapping that to `INVALID_STATE`/5 with no writable retry is right.
- **Call `close()` after a failed open.** The LMDB environment is still open at that point (A1). The same applies to `Baser`.
- `aeid`: `None` means never initialized; `""` means unencrypted. Keep them apart for H-12.

## Q1b. Next-key digests: use the state record

- `db.states.get(keys=pre).n` is the list the `Kever` itself loads (`core/eventing.py:2283`). It matched after a rotation and a later interaction (B1). No `Kever` needed.
- **Do not require the same order.** `BaseHab.rotate` accepts a key that matches any committed digest. Require equal length, and for each committed digest, some `pub` whose `Diger(ser=pub.encode(), code=Diger(qb64=n).code)` equals it.
- **Non-transferable AIDs:** both lists are empty (B2). Treat as a match.
- **Group AIDs:** skip the check. The group has no key lots of its own; its digests come from several members. Detect with `habs` record `mid`. Check the **member's** AID instead. (Source only.)
- `sits` missing for a non-group local AID: `INVALID_STATE`.
- The leftover row is `pubs[riKey(pre, nxt.ridx + 1)]`, as you have it. It is absent normally (B2).

## Q1c. Readonly Baser: it runs `reload()`

| Store | Readonly open |
| --- | --- |
| Healthy | Works, changes nothing, loads local AIDs (B3) |
| Orphan AID record | Raises `lmdb.ReadonlyError`; it tries to remove the record (B5) |
| Migration needed | Raises keripy's `DatabaseError` (B6) |
| Written by a newer keripy | Raises `ConfigurationError` (B7) |

- Nothing was changed on disk in any case. The environment stays open in all three failures: close it.
- Map all three to `INVALID_STATE`/5, with different messages. `ReadonlyError` alone cannot tell an orphan from a missing table, so do not claim which.
- `reopen` never calls `migrate`.
- A store with an orphan still works with today's writable commands, because they remove it. **Do not let a failed readonly pre-check block those commands** unless that is approved. For H-12 you need only the Keeper, so this matters for the Q5 check.

## Q1d. Scheduler loop

- `recur()` with no arguments is the same as in `do()`, once `deeds` is filled.
- **Put `enter()` inside the `try`.** If a later doer fails to enter, earlier ones are already running and need `exit()` (D3).
- **Cleanup:**
```python
while doist.deeds:
    try: doist.exit()
    except Exception as ex: errors.append(ex)
```
  Each call removes at least one doer, so this ends. Any error means `cleanup: failed`.
- A nested `DoDoer` can still abandon its own children. That is why the runner must own the stores (W-3/Q2).
- `real=True` has no effect unless you call `do()`. Your own sleep is what matters.
- Do not use `doer.done` as proof of success. Empty `deeds` means only that all doers ended. Legacy commands often end that way after printing an error, so report "finished", not "goal met".

## Q1e. One lease across execution

**No KERI hazard in holding it through receipt waits.** It prevents two processes from signing conflicting events (W-12/Q3). Release after store close is the right order.

- **Legacy stores you cannot see:** many commands open a `Reger` or `Notifier` and never close it. You cannot prove they are closed. For legacy dispatch, keep the lease until the process ends and let the kernel release it.
- **Same-keystore pairs will block.** If two group members, or a delegator and delegate, live in one keystore, one command waits for another that cannot start. **Inferred.** A scan of the demo scripts found one script that runs a second command on a keystore with a `multisig join` in the background (`scripts/demo/basic/multisig-join.sh`, lines 54-60: `multisig join` waits in the background while `query` runs on `multisigj2`). That `query` would wait or exit 6.
- **Commands that run their own loop:** `witness start` is the only one I found. Inside it, a flag-only SIGINT handler is never acted on. I confirmed this with `runController`: two signals were ignored until its own limit, while the default handler stopped it at once. For that command, leave the default SIGINT handler in place. Also accept that the handler returns `None`, and that your budget does not reach inside it.
- **Time limit, needs a ruling.** Your plan puts every legacy command under the 30-second default. Today `multisig join`, `local watch` and others wait for as long as needed. ADR-005 says default bounded waits change human behavior and need the reserved approval. The human also said that waiting for people is the purpose of escrow (#516). The human approved a "default30s timeout" with the ADR-001 to 006 contracts (#205, #211). ADR-005 applies it to "upgraded execution" and says unmodified legacy commands are not upgraded, so whether that approval covers them is unclear. **Recommendation:** for legacy dispatch, apply the limit to secrets and lock waiting only, and to execution only if the user passes `--timeout`. Please confirm with the supervisor what was approved.

## Q1f. `witness start` ownership

**Yes, your rule wrongly holds a legitimate case.** A keystore's own witness with a different alias is admitted the first time, because `reg/<alias>` does not exist. That run creates it. Every restart then looks "unknown" (F1). Worse, creating any keystore named like the alias later turns it into "known foreign" (F2). Keystore presence is not evidence of who wrote the registry.

| Evidence, empty base, alias differs from name | Verdict |
| --- | --- |
| No `reg/<alias>` in either root | Admit |
| `reg/<alias>` has rows in `regs` | **Known foreign.** Only an issuer's `Regery` writes them (`vdr/credentialing.py:331,451`), and for this keystore that would be `reg/<name>` |
| `reg/<alias>` exists, `regs` empty | Unknown. May be this witness, another keystore's witness, or a keystore that never issued |
| Alias equals name | Admit. Same path this keystore's issuer commands use. Ownership is still not proved |

- The unknown row is the **normal restart** of a working witness. Choice X says unknown stays inactive and returns to the human. Applied as written, such witnesses start once and never again. **Escalate this exact case before activation.**
- Possible extra evidence to propose: this keystore's own database has a local AID named `<alias>`, no keystore `<alias>` exists, and no other keystore in either root has an AID with that alias. That supports, but does not prove, ownership. It reads other keystores' databases and needs approval.
- `mbx/<alias>` has the same ambiguity. Check it too.
- **Missing claims:** `--config-file` opens a `Configer` at `--config-dir`, which can create a file. Check both roots for every path.

## Evidence & Provenance Basis
- **Reproduced `[code]`:** A1, B1-B7, D1-D3, F1-F2, and the SIGINT check.
- **Documented `[code]`:** file and line citations; ADR-005 "Consequences"; the W-6 plan, tasks 5 and 8-9.
- **Inferred / source only:** where marked.

## Spec-vs-`keripy` Gaps
None.

## Minimal Validation Procedure
```sh
DYLD_FALLBACK_LIBRARY_PATH=/opt/homebrew/lib <venv with keripy c8c1870c>/bin/python artifacts/W-6-Q1-repro.py   # needs W-12-Q1-repro.py beside it; expect ALL PASS
```
Please add tests for: a real doer actually running under your runner; two failing exits; SIGINT during `witness start`; and a second start of a witness whose alias differs from its keystore name.

## Risk If Wrong
Commands report success without running, a witness cannot be stopped with Ctrl-C or restarted, and people waiting for multisig partners are cut off after 30 seconds.
