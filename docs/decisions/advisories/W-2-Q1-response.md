# Advisory Response (`advisor-keri`)

- **Correlation:** `W-2/Q1` (board seq 62, supplement seq 65, 66)
- **Disposition:** `answered`. Signal and timeout mechanics stay with W-3/ADR-005.
- **Decision Owner:** architect. Freezing the envelope and exit table remains with the human.
- **Pins:** keripy `c8c1870c60744d505eba82602c83cb4796085f31`, hio 0.7.21, Python 3.14.7, keri-bible `71fca938cd39c9af61bc3b0e51095351b85493ed`. `doing.py` means `hio/base/doing.py`.

## Recommendation

**Adopt option 1; reject option 2.** A typed exception reaches the caller of `Doist.do` unchanged, but only if no remaining doer raises while closing, and only for `Exception`, not for Ctrl-C. Your seq 65 and 66 findings match mine.

Commit-before-receipt is confirmed: reconciliation without mutation is the right retry advice. ADR-001 section 5 needs five changes before commit:

1. **Record the outcome before HIO cleanup runs.** "Preserve the original error if cleanup also fails" is not what `Doist.do` does: the cleanup error replaces the original. The command service should store its typed result or error in a runner-owned slot at the point it happens. Treat `__context__` as a fallback.
2. **Require positive evidence for success.** No stored terminal result means failure, even when `do()` returns normally. For a witnessed event, the result must come from stored receipts measured against the threshold, not from the generator reaching its end.
3. **Do not infer SIGINT from HIO.** Ctrl-C during `recur` and limit expiry look identical: normal return, `done=False`. The runner needs its own signal observation to choose 130 over 7. That mechanism belongs to ADR-005.
4. **Tighten `local: unchanged`.** It covers all persistent stores, so a rotation that fails validation is `changed`: new key material stays in the keystore and alters the next rotation (K1 below). Use `unchanged` only if the command failed before opening any store for writing, or used read-only stores. Otherwise use `changed` or `unknown`.
5. **Define `cleanup: complete` narrowly:** every entered doer was closed and none raised. It cannot certify that LMDB closed, because keripy swallows errors from `env.close()`.

### Reporting certainty

| Observation | Outcome | `local` | `cleanup` |
|---|---|---|---|
| Typed result stored, `do()` returned | success | from the result | `complete` |
| Typed error stored, same object raised | that error | from the service's stage record | `complete` |
| Typed error stored, different exception raised | the **stored** error, plus `CLEANUP_FAILED` warning | from the stage record | `failed` |
| Result stored, then cleanup raised | `CLEANUP_FAILED`/1 | from the result; a commit stays committed | `failed` |
| Nothing stored, `do()` returned | interrupted or timeout if the runner observed one, else internal/1 | `unknown` unless read back | `complete` |

A cleanup failure lowers certainty about resources and `retryable`. It does **not** lower certainty about a commit already observed. If the failed cleanup leaves the stores in doubt, read back from a fresh process.

### Rotation stages

| Stage at failure | `local` | `network` |
|---|---|---|
| Before any writable open | `unchanged` | `not-started` |
| `hab.rotate()` raised (`rotate.py:206`) | `changed` or `unknown`; read back `sn` and SAID for the KEL | `not-started`, or `started` if `--receipt-endpoint` catch-up ran (`:201-203`) |
| After `hab.rotate()` returned, `sn` and SAID read back | `changed` | `not-started` until the first send |
| Waiting on receipts or delegation | `changed` | `started` or `unknown` |

Read `aid`, `sn` and `said` back from `hab.kever`. A normal return is not enough, because `MissingSignatureError` is swallowed.

**Never advise re-running `rotate`** after that call is reached: it creates another rotation. Compare the AID's current `sn` and SAID with those recorded before the command. `next_commands` may hold inspection commands only once W-3 gives them read-only opens. `kli witness submit` re-sends the existing event, but it writes and uses the network, so mention it only in `suggested_action`.

## Evidence & Provenance Basis (Rule 36)

**Documented `[code]`**
- `doing.py:250-260`: `KeyboardInterrupt` breaks the loop, other exceptions re-raise, `finally` calls `exit()`. `229` (`enter`) is outside that inner `try`.
- `doing.py:476-489` and `1351-1364`: `exit` closes in reverse and catches only `StopIteration`.
- `doing.py:243-245`: `done=True` means only that no deeds remain. `431`, `1319`: a `None` return leaves `doer.done` as it was.
- `doing.py:502-505`, `1377-1380`: `extend` registers new deeds only after all of them enter.
- `src/keri/app/directing.py:606-611`: `runController` discards the `Doist`, so `done` is unavailable to `kli`.
- `src/keri/cli/commands/rotate.py:206-208` commits; receipts follow at `229-245`; `262` is a bare `return`.
- `src/keri/app/habbing.py:1393-1400`: `MissingSignatureError` swallowed. `3101-3105`: a failed rotation restores only `sits`.
- `src/keri/app/keeping.py:1242-1250` writes `sits`, `pris` and `pubs`. `1713-1720`: the next `replay` picks up the leftover `pubs` row.
- `src/keri/app/agenting.py:96-97`, `114-115`: `Receiptor.receipt` logs or prints witness failures and carries on.
- `src/keri/db/dbing.py:497-501`: a bare `except: pass` around `env.close()`.
- Opening an unencrypted `Habery` writes to the keystore: approved W-1 memo, Q2 and Q3.

**Reproduced `[code]`** (script below, all pass)

| ID | Result |
|---|---|
| H1, H2 | Same exception object reaches the caller, flat or nested; remaining doers closed |
| H3 | Failure in `enter`: only doers already entered are closed |
| H4 | Cleanup `RuntimeError` replaces `KliError` (kept in `__context__`); 2 deeds never closed |
| H5, H6 | Ctrl-C in `recur` is swallowed and matches limit expiry; in `enter` or `exit` it propagates |
| H7, H8 | Returns of -1, None, False and True all give `doist.done=True`; a parent `DoDoer` reports True over a child's -1 |
| K1 | After a failed rotate, `--next-count 3` commits **1** next key and exits 0; the control commits 3 |
| K2 | `incept --toad 1 --receipt-endpoint`, witness has no URL: exit 0 with **0 receipts** |
| K3 | Ctrl-C while awaiting receipts: **exit 0**, rotation committed at sn 1, 0 receipts |

Run separately, not in the script:
- Re-running `rotate` after K3 moved the same AID to sn 2, still with 0 receipts.
- A witness answering HTTP 500 gave the same false success as K2.
- With `extend`, if a later doer fails in `enter`, earlier ones are closed only by garbage collection.
- `kli witness submit` left `sn` unchanged but exited 255 with `Invalid value while serializing`, for v1 and v2 AIDs. The mailbox query defaults to CESR (`core/eventing.py:55`, `1008`), which rejects the label `/receipt`; the same query with `kind=JSON` worked. `rotate --witness-add` without `--version` failed the same way **after** committing.

**Inferred**
- A crash inside `hab.rotate()` could leave partial writes, so report `unknown`. Not tested.
- K1 is shown for a default (`randy`) keystore; `replay` is shared code, so `salty` should match.

**Unknown / not run:** successful receipting by live witnesses, delegation, multisig, SIGTERM handling inside a runner, blocking calls that delay signals.

## Spec-vs-`keripy` Gaps (Rule 37)

- **Receipt threshold.** `[spec]` "the controller accepts accountability for an event when any subset M of the N witnesses confirms that event" (KERI spec L1846, L1850, quoted in `bible/02-security-model-and-threat-posture.md#witnesses`). `[code]` `WitnessReceiptor` waits for **all** witnesses (`agenting.py:361`, `379`), while `Receiptor` accepts none (K2). The CLI can report receipts against the threshold without a library change. Changing either class needs its own ADR and human approval.
- K1 and the `witness submit` failure are code defects, not spec gaps. Suggest separate work items. A K1 library fix would touch human-reserved `habbing.py` or `keeping.py`.

## Alternatives & Tradeoffs

- **Infer from `done`:** rejected. A successful `rotateDo` ends with `done=False`, while a failed child can appear as True.
- **Read `__context__` only:** no service changes, but it depends on every cleanup path and cannot describe state.
- **Drain leftovers by calling `doist.exit()` again until `deeds` is empty:** worked for a flat `Doist`. It does not reach deeds abandoned inside a nested `DoDoer`, which is how most commands are built. Leave this to ADR-005.

## Pitfalls & KERI Invariants

- Wrapping `Doist.do` guarantees neither SIGINT detection nor the original error.
- A published event cannot be withdrawn: events are "first seen, always seen, never unseen" (`[spec]` KERI spec L49, L1788, in `bible/01-foundations-and-worldview.md#root-of-trust`). Cancelling is never rollback.
- `SystemExit` is not an `Exception`. It passes through HIO and `kli.py:29`, so the runner must catch it explicitly.

## Minimal Validation Procedure

```sh
# <python> = an environment with keri @ c8c1870c and hio 0.7.21. Uses a throwaway HOME, about 80 s.
DYLD_FALLBACK_LIBRARY_PATH=/opt/homebrew/lib <python> \
  /Users/seriouscoderone/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/W-2-Q1-repro.py
# Expect 11 PASS lines (H1-H8, K1-K3), then: ALL PASS
```

## Risk If Wrong

An agent told `unchanged` or `retryable: true` after a committed rotation rotates again, consuming pre-rotated keys and publishing an unintended, permanent event. After a merely failed rotation, K1 means the retry can silently commit fewer next keys than the operator asked for.
