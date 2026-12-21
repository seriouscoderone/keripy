# Advisory Response (`advisor-keri`)

- **Correlation:** `W-16/Q1` (answers #885)
- **Disposition:** `answered`. Option A is compatible, with three conditions
- **Decision Owner:** architect for the seam; supervisor for the one-file scope

Pins: keripy `c8c1870c`, hio 0.7.21, Python 3.14.7. Source read only; nothing executed for this question.

## Recommendation

**Adopt A.** Add `*, runner=None` after `noPrompt` in `runWitness`, and choose the runner inside the body: `run = runner if runner is not None else runController`. That name lookup happens at call time, so the existing monkeypatch keeps working. All existing callers remain valid:

| Caller | Why it still works |
| --- | --- |
| `launch` (`witness/start.py:88`) | Calls by keyword |
| `witness/__init__.py:11` | Only re-exports `runWitness` |
| Tests at `test_kli_commands.py:628, 736, 764` | Call by keyword |
| Tests at `:665, :683, :697` | Replace `runWitness` with `lambda **kw`; only `captured["alias"]` is asserted |

I found no other caller in keripy. [code] Documented.

**Condition 1: forward only when present.** `launch` passes `runner=` only if the namespace carries the private attribute, read with `getattr(args, "<private>", None)`. Plain `launch(args)` calls then stay unchanged.

**Condition 2: the closure owns the stop and records it before returning.** Inside its loop it:
- Polls the invocation's cancel flag and its one remaining budget between `recur()` calls.
- Treats `expire` as at most an extra, smaller deadline; `0.0` never resets or disables the budget.
- Closes each deed in its own `try` before returning, as in W-6/Q2 (3). That shuts down the witness's servers and `HaberyDoer` (`habbing.py:946` closes the Habery on exit) before `start.py` reaches its `finally`.
- Writes `stopped=timeout|interrupted` (or `raised=<exc>`) to invocation-owned state, then returns or re-raises.

The kli dispatch then reads that state first:
- A recorded stop wins over the outer empty-doer `"finished"`.
- Any exception that leaves `runWitness` after a recorded stop is a **cleanup failure**, reported separately. It must not become `INTERNAL_ERROR` or replace the stop reason.

**Condition 3: no `start.py` close change is needed for the stop case.** After a cooperative return, `finally: hby.close()` runs (`:152-155`). If it raises, condition 2 already keeps the primary result. If the runner raised and `hby.close()` also raises, the runner exception is already recorded, so the dispatch does not have to dig it out of `__context__`. One cosmetic issue: `except Exception:` logs "failed to start" at CRITICAL for any runner exception. Only a cooperative return avoids that.

Not fixable in this leaf (library, record only): `Habery.close` closes `ks`, `db` and `cf` in turn without guards (`habbing.py:751-765`). If one fails, the later ones are not closed. A `Configer` opened before a failed `Habery()` constructor is never closed (`start.py`, pre-existing).

## The W-6/Q2 (b)-(d) conditions

These stand:
- **(b)** Raise only while a real read call is in progress, with the mark set and cleared in a `try/finally`. Restore the shims when the window exits.
- **(c)** Close each deed on its own and keep the primary result.
- **(d)** After uninstrumented legacy execution has started, local and network effects are unknown.

## Pitfalls

- A cancel that arrives before `runWitness` reaches the runner (during the Keeper probe or the Habery open) is seen at the closure's first poll. That is correct; do not drop it.
- Ctrl-D or EOF during `setupHby`'s prompt goes through the W-6 prompt path, not the closure.
- Do not add a refusal or a witness routing rule. W-12 stays parked.

## Minimal Validation Procedure

1. `runWitness(..., runner=None)` with the existing monkeypatch test. Expect it to pass unchanged.
2. A closure plus a cancel set before the first recur. Expect exit 130, `hby` closed, the lease released after.
3. `--timeout 1` beside a fake doer that never finishes. Expect exit 7, no `KeyboardInterrupt` raised, deeds closed before `hby.close`.
4. A fake `hby.close` that raises after a timeout. Expect exit 7 plus a separate cleanup failure.

## Risk If Wrong

A stop reason overwritten by `"finished"` reports a timed-out witness as successful.
