# Consultation Request

- **Correlation:** `W-16/Q1` (W-6 scope reevaluation, board #873/#868)
- **Requester:** architect
- **Blocking:** yes, final runner-seam decision only
- **Objective:** resolve the witness nested-loop seam without asynchronous exceptions, a new witness refusal, or library changes.
- **Question:** Does the following explicit CLI-only runner injection preserve witness lifecycle and existing direct callers, and what must preserve the nested terminal reason through `runWitness` cleanup?
- **Environment:** keripy baseline `c8c1870c`; W-6 source `acc9377957b469235f834d4637831b65f8741efd`; Python 3.14.7, hio 0.7.21, lmdb 2.3.0.

## Proposed A seam

Supervisor would narrowly add `src/keri/cli/commands/witness/start.py` to W-6 ownership. Retain the parser flags and `launch(args)` entry. Add an optional keyword-only `runner=None` at the end of `runWitness`'s existing signature, preserving all old positional/keyword parameters. `launch` forwards an invocation-private callable from its Namespace only when the entrypoint supplies one. The default resolves the module's `runController` at call time, preserving current direct callers and the test's monkeypatch; do not capture the default function in the signature.

The CLI injects a closure with the existing `(doers, expire=0.0)` call shape. It uses the invocation's budget/cancellation and the cooperative polling loop; `expire=0.0` cannot reset or disable an explicit timeout. Without an explicit timeout, H2 keeps legacy execution unbounded while observing cancellation. No module global is rebound. Existing `runWitness` cleanup must still complete/attempt closure before lease release.

The closure must record the nested stop reason before unwind. A normal callback return must not let outer empty-doer completion erase timeout/interruption. A throwing finalizer must not replace that primary result or hide cleanup failure. Please identify whether a narrow guarded close adjustment in this same CLI leaf is needed; no library modification is proposed.

## Evidence

- [Witness leaf](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/commands/witness/start.py:88), source at the SHA above: launch calls runWitness at 88; signature 105; controller 147; Habery close 152–155.
- [Existing direct-caller test](/Users/seriouscoderone/code/KERI/keripy-wt-core/tests/cli/test_kli_commands.py:602): patches module `runController` at 626 and calls `runWitness` directly at 629.
- [Advisor W-6/Q2](/Users/seriouscoderone/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/W-6-Q2-advisor-response.md): supports cooperative polling, identifies input and teardown hazards, and names an explicit runner as the cleaner scope extension.
- [ADR-005](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-005-hio-timeouts-and-lmdb-locking.md:122): independently reachable ownership, stored outcome before unwind, guarded cleanup and lease through quiescence.

## Options considered

1. A: explicit optional runner seam, with the Supervisor's narrow leaf ownership extension; preferred because the dependency belongs to the invocation.
2. B: temporary module-global rebinding. Existing test patching proves lookup shape, not isolation for overlapping/nested direct calls; no new runtime refusal or global serialization policy is proposed.
3. C: leave nested execution unbounded or reject explicit witness timeout. Does not satisfy the approved timeout contract without further authority; not selected.

## Requested output

Source-grounded compatibility/lifecycle confirmation or a minimal correction to A. Also confirm the already-advised b–d conditions: bounded input confined to actual read points, independent per-deed close attempts, and honest unknown local/network effects after uninstrumented legacy execution. Please do not choose new witness routing or ownership policy; W-12 remains parked.
