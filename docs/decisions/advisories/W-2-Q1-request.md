# Consultation Request

- **Correlation:** W-2/Q1
- **Requester:** architect
- **Blocking:** yes, before committing ADR-001; schema drafting can continue
- **Objective:** Define truthful CLI failure and partial-state envelopes without losing HIO failures or treating cancellation as rollback.
- **Question:** At the pinned runtime, is a typed exception raised by a command doer reliably propagated to the outer runner after HIO closes the remaining doers, and what evidence distinguishes a successful terminal result from a generator's negative return, cleanup failure, or interruption?
- **Environment:** keripy 2.1.0-dev1 @ c8c1870c60744d505eba82602c83cb4796085f31, Python 3.14, hio 0.7.21, lmdb 2.3.0.
- **Evidence / File Links:** `src/keri/cli/kli.py:17-40`; `src/keri/app/directing.py:606-611`; `src/keri/cli/commands/status.py:63-65`; reviewed W-1 memo Q1/Q5, and reviewer report Q1/Q5.
- **Options Considered:**
  1. Runner collects an explicit typed terminal result; typed exceptions map centrally; generator completion alone never proves success.
  2. Infer failure from numeric `doer.done` / generator return values (reject: W-1 shows -1 is swallowed, and booleans alias integers).
- **Requested Output:** Source-cited recommendation plus minimal isolated HIO repro for exception propagation/remaining-doer closure; identify limits and how cleanup failure should affect reported certainty. No proposed library edits or live keystores.

ADR-001 will require `partial_state` to distinguish known unchanged, changed, and unknown. Retry advice must be non-mutating reconciliation when writes or network effects may already have occurred. Please confirm that this is safe given the commit-before-receipt behavior at `src/keri/cli/commands/rotate.py:206-243`. Timeout and cancellation mechanics themselves are reserved for W-3/ADR-005.
