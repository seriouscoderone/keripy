# W-15: W-6 plan conformance findings

**Disposition:** Technical corrections for independent review, not W-6 approval.
W-12 remains parked. These findings preserve approved contracts; they authorize
no new library hook, namespace, command refusal or public interface. Dev-core can
continue independent sections while resolving the affected runner/admission work.

## Evidence and scope

The [plan snapshot](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-15-plan-snapshot.md)
is SHA256 `27263ffced53333329233dc2436b9669954a4e44f33467c5c25f7f345d9404d7`.
It retains the original witness-ownership heuristic; dev-core board718 already
withdraws that heuristic. Do not reintroduce it because it remains in this file.
Board730 also reports planned scheduler, parser and legacy-compatibility
corrections. This memo reviews the snapshotted assumptions, not a claim that
those assumptions have already been implemented. Close findings against the
revised plan and eventual source evidence.
The [advisor Q1 snapshot](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-15-advisor-Q1-snapshot.md)
is SHA256 `f017178a0b6e052eae78867eaa3d8f926a955d2ead01a606b57171018e1be432`.
Its reproductions are advisor reports; this review did not rerun them.

Library citations use `c8c1870c`; W-6's accepted base is
`37d5834d68689f66777c9304900e83041cfcf9b7`. This review reads source and contracts.
One Python 3.14 stdlib-only probe confirms the short-option parsing example below;
no KERI store, scheduler, live network or runtime patch was exercised.

## Execution and public boundary corrections

### E1. Handler invocation must be inside the owned execution boundary

[Plan steps 7/8](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-15-plan-snapshot.md:227)
call `args.handler(args)` before the runner receives doers and always release the
lease afterward. A constructor can acquire resources and fail before that handoff.
More importantly, [witness launch](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/witness/start.py:88)
runs its own [controller loop](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/witness/start.py:147)
before returning. Its default expire is zero. Wrapping returned doers does not
control that graph; a flag-only SIGINT observer can leave Ctrl-C unobserved by
the inner loop (also reported by advisor Q1).

**Correction:** enter ownership before any handler/factory or iterable expansion
can acquire resources. Identify synchronous nested runners and partial factory
failures in the admitted profile inventory. Do not claim they inherit the typed
runner's bounds, cancellation or cleanup merely by calling them from it. Return
the concrete witness invocation/needed seam to Supervisor before activation if
the current owned scope cannot meet the contract; do not add an unapproved hold
or patch the leaf/library in W-6. Whether legacy execution retains its existing
timeout/SIGINT behavior needs the scoped disposition in E2, not a silent fallback.

### E2. Legacy completion is not a positive service outcome

[run_legacy](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-15-plan-snapshot.md:206)
proposes success when deeds become empty. [ADR-005](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-005-hio-timeouts-and-lmdb-locking.md:93)
and [ADR-006](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-006-command-service-boundary.md:128)
require an explicit outcome backed by accepted state; legacy code can end after
printing an error. Conversely, returning internal failure for every unmigrated
human command would be an unapproved broad compatibility change.

**Correction:** distinguish legacy mechanical completion from typed operation
success; do not fabricate a `ServiceOutcome` success from `.deeds`/`.done` or
promote legacy capabilities. Record the legacy compatibility strategy explicitly
for review. Advisor Q1 proposes retaining legacy default waits and applying a
limit only on explicit `--timeout`; that is a recommendation, not an amendment.
The approved typed `execute` budget remains one finite default-30-second budget.
Supervisor/Reviewer must resolve the legacy boundary before the bridge silently
changes waits, accepts an unenforceable timeout, suppresses Ctrl-C or adds refusals.

### E3. Preserve the public execute API and direct-call access ownership

[Plan execute](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-15-plan-snapshot.md:160)
adds `lease`/`tock` parameters and delegates release to an optional external caller.
The frozen [ADR-006 API](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-006-command-service-boundary.md:103)
and [W-9 supplement](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/work-packets/W-9/P2-resource-admission.md:36)
keep `execute(operation, *, policy, budget=None)`. Direct Python calls must also
enforce the declared access profile and own protection through quiescence.

**Correction:** preserve that signature; put scheduler knobs and any legacy
pre-import coordination behind internal interfaces. A caller omission must not
turn a declared write operation into an unlocked execution. Keep the four P1
outcome/policy types frozen; they already carry the required observations.

### E4. Cleanup must reach nested resources and normalize failure

[Plan cleanup](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-15-plan-snapshot.md:163)
cannot establish cleanup from one root `exit()` plus a list of stores. Q1's loop
can drain remaining root deeds after errors, but does not reach children abandoned
inside a popped/failed DoDoer. [ADR-005 ownership](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-005-hio-timeouts-and-lmdb-locking.md:123)
requires independently reachable nested/dynamic ownership, including entry failure.

**Correction:** capture/register owned graph references before entry/extension
can fail; drain independent siblings and nested resources despite errors. Keep
the primary typed failure; apparent success followed by cleanup failure becomes
internal failure with observed effects retained, not just a success plus warning.
Do not return a plain outcome or release protection while deferred work can still
write. A second `exit()` alone is not evidence of this invariant. Also apply Q1's
actual `enter()`/deeds correction so the test proves a real doer ran.
Cleanup-failure error mapping must also preserve the existing non-retryable rule.
For legacy-only process-lifetime leases proposed in board730, distinguish that
process-exit policy from typed `execute` quiescence and repeated in-process CLI
calls; retaining a descriptor until process exit does not prove service cleanup.

### E5. Cancellation begins before secret input; budgets guard every stage

The [bridge observer](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-15-plan-snapshot.md:227)
starts after secret loading and lease acquisition, and the loop checks expiry
after recurrence. [ADR-005](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-005-hio-timeouts-and-lmdb-locking.md:76)
requires one observation before bounded input and checks before/after stages.

**Correction:** scope the CLI observation before input, pass it through waits and
execution, and restore it on every exit. Only input-before-writes may raise to
unblock; commits use a flag. Check cancellation/deadline before factory, entry,
each acquisition/recurrence and immediately after returning. Direct main-thread
`execute` must install its own observer or require the approved equivalent;
worker calls never install global handlers. Lock polling must honor cancellation,
not merely a float deadline. Address the special nested legacy runner via E1/E2.

### E6. Presentation quarantine belongs to the adapter

[Plan service quarantine](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-15-plan-snapshot.md:154)
globally replaces stdout/stderr inside services. [ADR-006](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-006-command-service-boundary.md:41)
places that single-threaded isolation in the CLI adapter only.

**Correction:** move redirection out of services. Unavoidable direct-library
diagnostics retain the LC-DIAG coverage gate. Do not blanket-discard legacy human
results; preserve the approved legacy/upgraded distinction and resolve E2 rather
than silently making all legacy output disappear. Never forward unknown raw
library text as a replacement for redaction.

## Admission, paths and state checks

### A1. Bootstrap grammar/defaults must match the actual command

The [tiny generic pre-scan](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-15-plan-snapshot.md:222)
recognizes `-n` but not [incept's `-nc`](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/incept.py:48)
or [registry incept's `-nb`](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/vc/registry/incept.py:28).
A stdlib-only `parse_known_args` probe with `-n vault -nc 2` selects name `c`;
`-n vault -nb True` selects name `b`. Later full parsing can select `vault`, after
the wrong lease was acquired. `version` can also use
[environment-selected name](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/common/parsing.py:31)
without a keystore flag.

**Correction:** use inert leaf-aware grammar/default/source semantics and freeze
the resolved inputs before admission; establish equality with final parsing
before effects. Process added runtime options early enough for the accepted P1
lexer, including `--timeout 2 status`. Include per-leaf short-option collisions,
environment/default identities and conditional version in the regression cases.
Do not import handlers to discover their profile.
Board730 proposes the inert `catalog.build_parser(leaf)`, which recognizes the
seed's full option spellings and can address the collision. It still supplies no
environment/static defaults itself; resolve those explicitly and prove agreement
with the actual parser. Do not edit the frozen catalog or pretend descriptor
schema nullability grants resource-free execution.

### A2. Claims and their lock inode must describe the complete actual graph

[Plan inventory](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-15-plan-snapshot.md:210)
does not enumerate normal Regery paths such as
[init](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/init.py:114)
and [vc create](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/vc/create.py:157),
[incept's unbased/custom-head Configer](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/incept.py:162)
or [export files](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/export.py:87).
Deriving `cf/<base>/<name>` or Notifier presence from a grep is not a complete
selected graph.

**Correction:** supply the source-pinned invocation/mode inventory, with every
store/config/output file and selected root resolved before construction. Reconcile
the protected installation lock directory, kind normalization and physical-path
identity so the same actual resource in different profiles always reaches one
inode, even when their primary Keeper heads differ. Preserve the original
keystore identity before and after creation. Deduplicate actual aliases with
exclusive winning; directory-descriptor/replacement checks remain ADR-005's.
No post-lock fallback or late acquisition. Unsupported additional coverage returns
to Supervisor/human before activation, not a silent new shutdown or admission.

### A3. Creation labels and preliminary reads do not bypass integrity gates

[The plan](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-15-plan-snapshot.md:223)
applies H-12 to read/write modes while `init` is classified create. Existing
targets still need H-12 before any writable open. Q5's
[pre-lease Keeper+Baser check](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-15-plan-snapshot.md:242)
also needs coherent observation and revalidation under exclusive access.

**Correction:** creation exemption requires an actually missing intended store,
not a command verb. Keep uninitialized, empty-aeid and encrypted states distinct
with the advisor-confirmed API. Use the approved shared/coherent observation and
exclusive revalidation rules; close readonly handles before writable reopening.
Close partially opened objects after subdb/reload failure. Stable-path reuse does
not supply LC-RO or an exact-path/no-fallback guarantee. Return missing hooks and
new affected compatibility cases instead of adding writable fallback or refusals.
The statement in board730 that a failed pre-check never blocks writable commands
must be qualified: it cannot bypass H-12, a real digest mismatch or required
integrity evidence. Identify the specific benign-orphan/migration coverage case
and obtain the needed supported read hook or scope disposition; do not keep using
a partially initialized object after an error.

### A4. Ownership is not name equality, and restart loss is a concrete case

Declare claims for Reger at `reg/<alias>` and Mailboxer at
`mbx/<base>/<alias>`, using their actual selected physical paths. Claims coordinate
access; they do not prove ownership. Under
[ADR-008's registry rule](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-008-persistent-resource-identity.md:78),
an existing empty-base `reg/<alias>` stays inactive until the human rules because
Reger records no owner. Neither `alias == name` nor a Keeper named like the alias
establishes that ownership.

**Correction:** implement that registry rule and both resource claims. Existence
of `mbx/<alias>` is not an ownership test and does not create an automatic hold.
Do not introduce a blanket empty-base refusal. A previously admitted witness's
restart can still become inactive under the registry rule; return those exact
invocations for the open human decision before activation. Do not scan other
keystores or invent owner metadata. Witness redesign remains parked.

## Secret publication and scope

[The success-only publication helper](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-15-plan-snapshot.md:99)
does not specify late-failure evidence. [ADR-003](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-003-secret-hygiene.md:205)
requires observed publication before staging cleanup and directory fsync.

**Correction:** after the final link, preserve published/uncertain-cleanup state
through typed success/error and the existing outcome fields. Fault cases must
include post-link staging unlink and directory-fsync failure, not just failed
link. Never remove the final file or imply it is safe to recreate after observed
publication. Preserve no-clobber, held-dir-fd and redaction guarantees.

Deferring generator leaf wiring follows the current file ownership; do not
mistake that for a need to re-ask already granted Phase 0 authority. Do not promote
the leaf capability before its assigned migration. `common/__init__.py` is not
in W-6's native allowlist; a test import cannot authorize an extra edit.

## Pending domain reconciliation and review request

Advisor Q1 recommends unordered next-digest matching and group/member handling;
the frozen guard text refers to commitment codes/order. It also raises legacy
timeout and normal witness-restart availability. Those need explicit reconciliation,
not silent implementation as newly approved policy. W-15/Q1 asks the digest
question; E1/E2/A4 identify the concrete coordination decisions.

Please review this exact advisory commit for contract interpretation. It does
not accept W-6, approve a new refusal/timeout policy, or reopen W-12. No additional
human approval question is sent by Architect.
