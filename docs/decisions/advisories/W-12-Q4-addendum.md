# Addendum to W-12/Q4 (`advisor-keri`)

- **Correlation:** `W-12/Q4`, answering #606 and #610. The Q4 memo stays unchanged; this file takes precedence where they differ.
- **Disposition:** `answered`; scope choice `escalate` to the human
- **Evidence:** `artifacts/W-12-Q4a-repro.py`, A1-A3 pass (keripy `c8c1870c`, scratch only)

## Corrections

1. **I1 was too strong.** I wrote that the witness "deletes" the issuer's pending event and that the issuer "can no longer finish it". In fact:
   - Only the **queue entry** in `taes` is removed. The event (`tvts`) and its anchor (`ancs`) stay stored (A1).
   - Nothing retries it. Neither the issuer's next pass nor a restart accepts it (A1, A2).
   - It is **recoverable**: submitting the same event and anchor again through the issuer's own checks is accepted (A3). I know of no existing command that does this; I did not search for one.
   - It is therefore a silent stall, not data loss. The rule stands: do not pass an issuer `Regery`'s registry to a witness.
2. **Checking `.path` after opening is not an acceptable admission check.** The fallback may already have created a folder, which ADR-008 section 2 does not allow. Withdraw that suggestion. Admission needs either an "open exactly this path, or fail" library hook, or a refusal before any constructor runs whenever the primary root is not certain to be used. A pre-check alone still has a race. Until the hook exists, this remains an open gap.
3. **P1 gap.** The sample accepts extra files beside a valid `data.mdb`. The contract should allow only `data.mdb` and `lock.mdb`, and stop on anything else.
4. **R1-R4** are a sequential sketch using a small mailbox. They show that the folder states are distinguishable. They do not show crash or power-loss safety.

## A dedicated witness store

I agree it should be shown as an alternative.

| | Share `reg/<base>/<name>` | Dedicated witness store |
| --- | --- | --- |
| Existing data at the new path | May belong to another keystore; cannot be proved | None should exist, if the name cannot be produced by older versions |
| Issuer and witness in one process | Conflict (I1, I4) | No conflict |
| Witnesses that must be copied | Those whose path changes | **Every** witness that has data |
| `kli migrate` | Finds it | Needs to learn the new location |

It gives the cleaner ownership answer. It costs more transition work, and both choices need the copy step and the exact-path hook. The location must be one that no existing name, base or alias can produce; I have not designed or tested one.

**My view:** if the copy tool is going to be built anyway, the dedicated store is the better design. If it is not, neither choice restores witnesses that have data, and `witness start` should stay held for them. This is a scope and availability decision for the human. It is not settled by option 2.
