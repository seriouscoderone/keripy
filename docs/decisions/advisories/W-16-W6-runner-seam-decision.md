# W-16 — W-6 witness runner seam and correction scope

Status: architecture choice A; `W-16/Q1` answered, independent exact-SHA review pending.
Decision owner: architect. W-6 ownership/resumption owner: Supervisor. Implementation acceptance: reviewer-adversarial.

## Problem and source baseline

W-6 has two changes requests, most recently at `acc9377957b469235f834d4637831b65f8741efd` (parent `7239ec1c96097fefa981d43d893ee411e49bcbf2`). Supervisor #873 paused further edits to reevaluate the shared M2/M6 seam. Developer #876 says the prematurely claimed attempt 3 is held, HEAD unchanged, tree clean. This memo does not resume it.

At that SHA, [witness start](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/commands/witness/start.py:88) calls `runWitness` inside its handler; `runWitness` calls the module's `runController` at 147 and closes Habery at 152–155. The outer CLI scheduler cannot bound or cooperatively cancel that inner controller. Its raising SIGINT observer and watchdog therefore violate the frozen commit-window rule.

[Advisor W-6/Q2](/Users/seriouscoderone/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/W-6-Q2-advisor-response.md) establishes the source-based mechanism: witness event logging uses multiple puts; asynchronous interruption may split them. Its between-recurrence safety statement beyond the cited rotate path is an inference, not an audit of every legacy doer. [Review acc93779](/Users/seriouscoderone/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/W-6-review-acc93779.md) requests M2/M6 changes and records m1/m2 cleanup defects. Neither the developer's pass counts nor the source observations are independent execution acceptance. [W-16/Q1 response](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-16-Q1-response.md) confirms A's caller compatibility and stop/cleanup conditions, source-only. [Reviewer #878](/Users/seriouscoderone/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/W-6-873-choice.md) will review A only after the work item explicitly allows that leaf; M1/M3/M4/M5 and m1/m2 have not been cleared by execution.

## Choice: A, explicit invocation-owned runner

Select the narrow CLI leaf extension over module-global rebinding. Ask Supervisor to add only `src/keri/cli/commands/witness/start.py` to W-6 ownership, for optional runner injection and launch call-through. Keep its existing Habery `finally`; primary and cleanup normalization belong to invocation-owned state in the CLI adapter. Keep new tests in the already owned `tests/cli/common/test_kli_entrypoint.py`, `test_runtime.py`, `test_secrets.py` and `test_storage.py`. The existing restriction on `tests/cli/test_kli_commands.py` remains its one approved assertion plus imports; existing direct-caller tests must run unchanged.

The smallest dependency boundary is:

```python
def runWitness(...existing parameters..., noPrompt=None, *, runner=None):
    ...
    selected_runner = runController if runner is None else runner
    selected_runner(doers=doers, expire=expire)
```

This is signature notation, not a proposed runnable implementation. Preserve all old positional parameters and defaults, the parser's human flags, and the default return behavior. Resolve `runController` at call time. Capturing it as a default argument would break the existing [test at 626](/Users/seriouscoderone/code/KERI/keripy-wt-core/tests/cli/test_kli_commands.py:626), which patches that module name before calling `runWitness` directly at 629.

Keep `launch(args)` and its parser handler usable by current callers. The entrypoint supplies a private Namespace attribute `_kli_witness_runner` only after successful admission and lease acquisition for the actual witness-start profile. `launch` forwards it as `runner=` when present; an ordinary Namespace supplies no hook. No new user flag, catalog parameter, public service registry or reverse library import is introduced. The callable accepts the controller's existing `(doers, expire=0.0)` call shape; it closes over only that invocation's budget, cancellation and terminal/cleanup slots.

The injected controller must:

1. Use the cooperative CLI polling loop and the same clock/deadline. `expire=0.0` from this legacy leaf cannot disable or reset an explicit invocation timeout; a positive `expire`, if used, can only tighten it. Without explicit `--timeout` or `KLI_TIMEOUT`, preserve human #800 H2's unbounded legacy execution, while secret and lock waits remain bounded.
2. Observe SIGINT as a flag during handler setup, recurrence, library commits and finalizers. Remove the raising own-loop exception and asynchronous timeout watchdog. Only a separately bounded input read may raise to leave that read.
3. Record a nested timeout/interruption or other primary failure before teardown. Normal return through `runWitness`/`launch` must retain that recorded reason; an empty outer doer list must not erase it. Prefer a cooperative return for ordinary timeout/interruption: throwing them would trigger the leaf's existing CRITICAL startup traceback. Record an actual runner exception before re-raising it. Do not schedule the same witness doers again. Mechanical legacy completion is not a typed accepted-state service success.
4. Attempt independent cleanup, then let the leaf's owned Habery cleanup occur before lease release. A later exception after a recorded stop/raise is separately reported as cleanup failure, while the primary remains authoritative. A clean callback return alone is not proof the entire resource graph is closed or quiescent. Existing partial-construction/nested ownership requirements remain acceptance criteria; the runner parameter itself proves none of them.

No leaf close rewrite is selected: the advisor confirms that the existing `finally` runs after cooperative return and the adapter's stored primary handles a throwing close. This authorizes neither witness storage/routing redesign, new stores, library internals changes nor a larger witness factory extraction. The existing library `Habery.close` may stop before later stores if a close raises; a Configer acquired before failed witness Habery construction is a pre-existing ownership gap. Record those limits rather than claiming the injection repairs them. They do not waive independent ownership/quiescence gates or authorize releasing protection while deferred work can still write; return an unmet gate to Supervisor rather than broadening library scope.

Source qualification to the retained advisor snapshot: [HaberyDoer.exit](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/app/habbing.py:990) closes Habery only when it is both `inited` and `free` (996–997), not unconditionally. Draining that deed therefore does not establish Habery closure before the leaf's `finally`; preserve and test that explicit final close.

## Alternatives

- **B, temporary `start.runController` binding:** technically reaches the lookup shown by the test, as advisor #877 notes. Tests patching a global do not establish isolation. An overlapping direct `runWitness` call could inherit another invocation's deadline/cancellation; overlapping rebinding/restoration could restore the wrong callback. `launch` and `runWitness` are also re-exported by [witness/__init__.py:11](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/commands/witness/__init__.py:11). An explicit hook avoids adding a serialization/refusal policy to make this global mutation reliable. B is not selected.
- **C, leave the watchdog/raising controller:** violates ADR-005. Rejecting explicit witness timeout or dropping its semantics would introduce a new refusal/gap beyond the chosen contract. Neither is authorized by this memo.
- **Return witness doers from the handler:** would move Habery lifetime beyond the leaf's current `finally` and require broader lifecycle restructuring. The optional controller is the smaller change.

## Developer #868 b–d: accepted direction with exact conditions

**b — legacy input.** Preserve Ctrl-C at a real input point without asynchronous exceptions into commits. A waiting flag alone neither bounds a read nor proves its lifetime. Check the same cancellation/deadline before and after the read; bound waiting with cooperative I/O. Deadline machinery must cease before returning to writable work, including racing completion/failure paths. The secret reader is always finitely bounded; an ordinary legacy input read receives an execution deadline only when explicitly selected under H2. Workers install no process signal handler; where a bounded input reader is unavailable, return `INPUT_REQUIRED`/8 rather than calling blocking `input`/`getpass`.

EOF without observed cancellation at an interactive required-input point is `INPUT_REQUIRED`/8; actual cancellation is 130; deadline expiry is 7. Preserve valid ordinary-input semantics such as an empty line that means an existing default. EOF of an explicitly selected secret file/fd instead completes that source and proceeds to its framing checks. Noninteractive missing-input paths must not prompt. A post-write legacy witness-code prompt does not become compliant pre-write secret resolution merely because it is bounded; keep that migration gap explicit.

Input adaptation stays in the CLI adapter, outside pure services. If builtins/getpass interception is used, unrelated callers/threads must retain their original behavior, the invocation's context must select its budget, and every binding/handler must be restored on success and failure without crossing nested/overlapping invocations. No process-wide waiting flag, timer or global replacement may apply one invocation's cancellation to another. These conditions do not authorize monkeypatching HIO/library internals. Review the concrete implementation; the design direction is not clearance of an arbitrary shim.

**c — cleanup.** Pop/close each root deed in its own guarded attempt and continue after failures; store the primary outcome first and render only after normalization. Independently reachable nested resources remain required: draining root deeds is not proof that a failed DoDoer closed its children. Keep a recorded error and its observed effects, append redacted `CLEANUP_FAILED`, mark cleanup failed and retryable false. Apparent completion plus cleanup failure becomes internal/1. No raw close error may replace the primary. Retain the lease through all close attempts and established quiescence; do not return/release while owned deferred work can still write.

**d — effects.** Once uninstrumented legacy execution has started, timeout/interruption must use at least `local=unknown`, `network=unknown` unless stronger observations are available. Keep any known changed/sent effects and accepted identifiers; never reset them to pristine. EOF8 and other failures after possible effects need the same honesty. Cleanup status comes from actual attempts/observations. Use existing P1 `Observation`, `KliError.with_observation` and warning fields; do not change the four frozen P1 types or renderer/error modules.

**Review m1/m2.** A readonly reopen failure followed by a failed close must retain the primary `StoreUnsupported` and expose failed cleanup, rather than `_quiet_close` swallowing it (`storage.py:126–131,154–158` at the baseline SHA). A successful `existingHby` body followed by failed close must normalize to `CLEANUP_FAILED`/1 with effects retained, rather than throw the raw close exception (`existing.py:236–239`). Fixes fit existing W-6 storage/existing ownership; they require no new exit category or library change.

## Required evidence before W-6 acceptance

- Exercise the real parser handler → `launch` → `runWitness` → injected controller chain using stub servers and scratch primary/alternate store roots; replacing the whole handler with `sleep()` does not test this seam. No live ports or real user stores are needed.
- Retain all existing direct-caller tests unchanged. Verify default controller lookup still honors an existing monkeypatch and old `expire` values; explicit runner takes precedence only for that invocation. An injected positive `expire` cannot extend the remaining deadline. Injected/default paths must not mutate the module's controller binding.
- Spend budget in input/lock/setup, then prove an inner pending witness loop receives only the remainder, exits7, and closes doers/stores before lease release. Verify no explicit timeout retains H2 and cancellation still exits130. Test SIGINT during a synchronous commit surrogate: the write completes, then cancellation is observed between steps, never by a raising watchdog.
- Test terminal reason recorded before teardown, an independently failing deed close with remaining siblings/nested resources, and a Habery/store close failure after timeout/interruption and apparent completion. Verify primary exit/category, redacted warning, effects, cleanup state, non-retryable status and lease ordering. Do not equate successful `.close()` return with guarantees the underlying LMDB API cannot observe.
- Exercise actual idle input via a pipe and PTY, Ctrl-C without Enter, explicit timeout, EOF, empty default input, required secret input, worker fallback, and restoration after failure. Prove no delayed deadline callback can affect the next commit. For any process-global interception, include unrelated-thread/nested-call isolation evidence.
- Execute the m1/m2 failure paths, full `tests/cli/` plus `tests/app/test_notifying.py`, then independent exact-SHA review. Passing tests do not override scope or acceptance gates.

## Authority and unchanged gates

This is an implementation-seam clarification under ADR-005/006, not a new protocol/library design or an amendment to their frozen public contracts. It requires Supervisor's concrete W-6 ownership update and explicit resumption after the two-round reevaluation, then normal independent review of the new implementation SHA. It grants no self-approval and does not treat prior source reads as executed tests.

Human #800 H1 still leaves existing empty-base `reg/<alias>` inactive, including alias==name; mailbox existence is not a hold. H2 still bounds legacy execution only when explicit. Choice X's named holds and H14 warning/routing remain unchanged. W-12 stays parked, W-7 waits for accepted W-6, and no push/merge authority is created.

Documentation validation: source reads at the exact W-6 SHA above, local-link existence checks, and a byte-identical advisor snapshot (4251 bytes; SHA256 `c17ff97c7d118d74a661704af0e3c541a2dcca74823030b3bce6417d8f2fe0ec`). No runtime implementation, pytest run, real-store operation or network operation was performed for W-16. Runtime evidence listed above remains required from W-6 and its independent review.
