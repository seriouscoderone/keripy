# Work Packet Supplement — W-9 / P2 resource admission

- **Status:** Proposed; advisor consultation answered, exact-SHA review and human decisions A/B pending.
- **Objective / Phase:** Phase 1/P2 — truthful resource admission and complete cooperative leases.
- **Owner:** dev-core in `/Users/seriouscoderone/code/KERI/keripy-wt-core`, branch `feat/kli-core-runtime`.
- **Reviewer:** reviewer-adversarial.
- **Dependencies:** Exact accepted W-5 SHA; reviewed W-9/ADR-008 and human approval of A/B; Supervisor must update W-6 ownership/acceptance before claim.
- **Applicable ADRs:** ADR-001/003–006 remain in force; proposed ADR-008 Decision A supplements resource coverage only.
- **Base:** Supervisor supplies the exact independently accepted W-5 SHA. Do not edit an in-review P1 commit or infer acceptance from a plan/partial test run.

## Scope and Ownership

Keep W-6's existing common/services modules and tests. After approval, explicitly reopen:

- `/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/kli.py`, narrowly to invoke P2 budget/admission/execution adapters before the legacy implementation tree is imported or a handler is constructed.
- `/Users/seriouscoderone/code/KERI/keripy-wt-core/tests/cli/common/test_kli_entrypoint.py`, narrowly for admission-order and P1-regression cases.
- `/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/app/notifying.py`, only the Decision B addition of `base=hby.base` to default Noter construction; leave explicit injection and all other behavior unchanged.
- `/Users/seriouscoderone/code/KERI/keripy-wt-core/tests/app/test_notifying.py`, for persistent isolated-root H-14 routing and unchanged legacy-data tests.

Implement resource profiles/claim construction in the already owned
`common/runtime.py` adapter and `services/{types,locking,storage,runtime}.py`.
The four P1 outcome/policy types, envelope/renderer/error modules and public
catalog schemas stay unchanged. No edit to `common/catalog.py` or the public
legacy seed is allocated; resource admission is separate internal metadata.
No argparse/environment/catalog dependency enters service modules.

Only the exact human-approved H-14 library change above is included; no other
library patch, leaf migration, `escrow/list.py` change, schema edit, notification
migration, packaging change or new dependency is included. If Decision B is not
approved, do not silently substitute a refusal of its eighteen based callers;
block W-6 and return the alternative to the human. Other routing defects remain
separate items. Generic undeclared service access still fails before opening.

## Deliverables

1. An effect-free frozen access/claim declaration accepted by the existing `Operation` API; no change to `execute(operation, *, policy, budget=None)` or P1 types.
2. An internal source-audited dispatch profile table with supported modes, actual selected paths and explicit unsupported reasons. Do not label a graph safe from descriptor `mutability`, name, empty options, or an import-pattern scan.
3. Original canonical keystore leases plus deduplicated physical-resource claims, globally ordered before any constructor/effect. One deadline covers all acquisitions and cleanup retains the set through quiescence.
4. A narrow P1 bridge that starts the original budget before input/secret resolution, rejects unsupported profiles before legacy implementation import, and passes resolved execution to P2 adapters. Explicit help/discovery remain effect-free and usable without a keystore; preserve P1 output selection and error rendering.

For W-6, request explicit human approval of only these named holds: `multisig demo`,
`witness demo`, `escrow list` with a nonempty resolved base, and `witness start`
with a nonempty resolved base or an empty-base profile whose alias registry belongs
to another keystore. Reject them before constructors as ADR-008 specifies;
enabling them needs separate routing/migration scope. Landing H-14 removes the
Notifier base-routing defect; it does not grant those callers lifecycle or feature
claims. Current CLI Verifier/Respondant callers bypass those default branches
through injection; the actual injected paths still need auditing.
An additional unresolved legacy profile returns to Supervisor/human with exact
invocations before activation; no unlisted shutdown is authorized. A lock on the
wrong physical store is not a routing correction. No dummy identity, global lock,
library monkeypatch or copied private initialization is permitted.

For an empty-base witness, do not infer all paths from `--name`: claim the actual
`reg/<alias>` and `mbx/<base>/<alias>` plus the selected Habery resources. The
alias registry can overlap another keystore's registry. Known foreign ownership
is unsupported under the fourth named hold. If ownership cannot be established,
keep that case inactive and return it for a separate human decision rather than
silently admitting it or adding a blanket empty-base refusal.

Implement the exact `NOTIFICATION_NAMESPACE_CHANGED` warning in the owned
common/runtime adapter before every affected based-Notifier open/read/write,
including `notifications list` without a note mutation, through existing human stderr/typed
public-warning output. Do not open/read old shared notices to
produce it. No help/discovery warning, new flag, silent migration, filtering,
re-signing, deletion or removal-verification fix is allocated. Operator acceptance
of changed old-note visibility is part of Decision B, not a consent token.
Pre-upgrade instructions must say to finish/reconcile pending requests with the
**previous kli/application and previous keripy version before upgrading**; the
new runtime warning cannot retrieve old based notes. H-14 also affects non-CLI
Python applications using based Notifiers; the library emits no warning, so the
human must coordinate those upgrades separately. No application upgrade is run.

## Observable Acceptance and Evidence

1. Two processes with distinct primary keystores and a legitimately shared declared store contend on its stable physical-path lock; disjoint valid profiles proceed. Canonical aliases contend; known ownership aliases reject before data access.
2. Reverse claim input order, deduplicate aliases/modes, and inject acquisition failures after one or more claims. All partial leases release on failure/cancellation. Zero timeout means one pass; all waits share the original total lock deadline. Test protected directory/inode checks and process-death reuse without unlinking.
3. Poison handler/command imports, store constructors and network entry points. The four approved invocation holds return usage/2 before those sentinels or any data-directory creation. Test all other supported legacy profiles without new unapproved refusals; document any blocker before release. Lock contention remains exit6; permission/path and interrupt behavior remain ADR-005's.
4. The owned scope rejects undeclared store requests, root fallback or lease upgrades before opening resources. Test failing nested construction and cleanup; no successful/clean outcome while write-capable resources remain. Audit opaque constructors' actual paths against declarations in disposable tests, without using that instrumentation in production. Unsupported opaque graphs reject; do not claim an arbitrary-Python filesystem sandbox.
5. Preserve explicit help, metadata discovery, no-keystore generators and conditional resource-free version handling without inventing a keystore. Run original P1 tests, focused P2 tests and existing `tests/cli/`, documenting unsupported coverage truthfully. Do not claim the existing library gaps are fixed by passing fake-store tests.
6. H-14 tests use persistent same-name/different-base Haberies with both primary/alternate roots forced under scratch. Verify separate Noter paths/signatures, unchanged empty-base and injected-store behavior, and untouched old shared notification data. The exact transition warning precedes any affected Noter open/read/write, including notifications list without a note mutation, without reading old notes to generate it. Custom heads and already mixed default-base histories remain explicit unsupported/unrepaired coverage, not claimed fixes.

Record exact source SHA/interpreter, the admitted profile inventory, subprocess
contention/order evidence, all failed/unsupported cases and full test results for
independent exact-SHA review. Every real-store test must force primary and alternate
heads into scratch; HOME redirection alone is insufficient. No network, user
store, note migration or library mutation is needed to test rejected profiles.

## Budget and Stopping Conditions

One active implementation item. At most two correction cycles before
Supervisor/Architect/Reviewer re-evaluation. Stop on unknown nested resources,
new library API needs, an ownership expansion beyond this supplement, or a
public contract change. Do not weaken admission to make a legacy command run.
