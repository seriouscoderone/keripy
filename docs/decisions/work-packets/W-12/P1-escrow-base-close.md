# Work Packet — W-12/P1: Escrow base routing and owned close

- **Status:** Standalone W-13 scope submitted for exact-SHA review; this packet is neither implementation authorization nor independent approval.
- **Objective / Phase:** Repair-first preparation — correct one legacy CLI resource identity and lifetime before its later admission review.
- **Owner Role / Member:** dev-core, on the linear Phase 1 branch per Supervisor board508; dev-commands remains idle until the platform lands.
- **Reviewer:** reviewer-adversarial, independently of the author and implementer.
- **Dependencies:** Human repair-first direction (board487/488) and Supervisor's standalone W-13 assignment (board537/539). Before implementation: independent exact-SHA packet approval, the human gate required by reviewer531, and a separate Supervisor-assigned native implementation item. This CLI-only repair does not wait for the witness routing/migration decision; it does not finish W-12, complete option2 or release W-6/W-10.
- **Applicable ADRs:** [ADR-008](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-008-persistent-resource-identity.md), especially its separately scoped escrow correction, and its reviewed W-9/Q1 evidence. Existing approved contracts remain unchanged; the unresolved W-12 witness policy is not an implementation dependency for this item.
- **Worktree & Base Revision:** `/Users/seriouscoderone/code/KERI/keripy-wt-core`, branch `feat/kli-core-runtime`. Supervisor must supply the native implementation item and exact accepted base before claim: accepted P1 is `47d45ac6ca9ef351e645abc76d145bb3a0dd744e`, or an explicitly supplied independently accepted descendant. Do not edit an active peer claim or substitute an unaccepted head.

## Scope & Ownership

Only these two repository files are allocated in the implementation checkout (the absolute paths below use the intended checkout):

- [src/keri/cli/commands/escrow/list.py](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/commands/escrow/list.py).
- New `/Users/seriouscoderone/code/KERI/keripy-wt-core/tests/cli/commands/test_escrow_list.py`.

**Allowed changes:** Pass `base=hby.base` to the existing `Reger(name=hby.name, db=hby.db, temp=False)` construction. After successful construction, put the entire existing collection and rendering body under an owned cleanup boundary that calls `reger.close()` on normal completion and on read, iteration or rendering failure. Keep that boundary inside `existingHby`, so the borrowed `hby.db` remains available throughout Reger use and its close. Do not close the borrowed Baser directly; `existingHby` remains its owner. Construction failure must still unwind that existing owner without referring to an unconstructed Reger.

**Interface changes:** None. Preserve arguments, selectors, JSON content/formatting, existing error handling and generator scheduling behavior, apart from reporting data from the correctly selected registry. Preserve `temp=False` and the existing writable-open behavior.

**Non-goals:** No library edits, readonly open, no-create guarantee for the intended registry, migration or recovery of accidentally unbased data, store-owner metadata, lock/admission changes, witness repair, notification changes, machine envelopes, cancellation/deadline contract, protocol/v2 claim, new dependency or other command cleanup. This patch alone does not activate a W-6 profile or remove an admission hold; Supervisor must separately reconcile the reviewed repair with that inventory. A close attempt uses the existing library semantics; it does not establish LC-CLOSE or repair swallowed library close failures.

Known separate follow-ups from [dev-commands' audit](/Users/seriouscoderone/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/W-12-dev-commands-escrow-notes.md): missing-keystore false-success exit, clear's prompt/decline behavior, and Baser-only versus Reger clearing semantics. Do not codify false exit0 as correct behavior, expand destructive clear, or claim these issues are fixed by base/close tests.

## Deliverables

1. The narrow constructor/cleanup change and a focused regression module using real persistent Reger environments.
2. An implementation branch and exact commit SHA, scoped diff, interpreter/dependency versions, focused test command/results and any failures for independent review. Supervisor supplies the integration target; do not copy shared runtime logic or edit another owner's files.

Source basis is the unchanged baseline implementation at `c8c1870c60744d505eba82602c83cb4796085f31`: [escrow construction](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/escrow/list.py:49), [existingHby ownership](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/common/existing.py:75), and [LMDBer.close](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/db/dbing.py:491). The immutable [W-9/Q1 recommendation](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-9-Q1-response.md:20) and [E1/E2 findings](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-9-Q1-response.md:75) distinguish this repair from readonly work. Do not modify those evidence snapshots.

## Observable Acceptance Criteria

1. Tests create persistent (`temp=False`) same-name based and unbased Habery/Reger fixtures with different real escrow rows. Consume the actual command generator using the real `existingHby` and Reger path. A based invocation reports only the selected based registry's rows; an empty-base invocation reports the unbased rows. Use an existing escrow selector with valid typed data (for example `tel-partial-witness-escrow`), not a mocked Reger result. Close fixture handles before reopening their paths through the command.
2. In a separate case, only the based registry exists. After the based invocation, the unbased registry remains absent in both primary and alternate roots. Assert the command opened the based path. This proves the wrong unbased store is not created; it does not claim a missing intended registry is never created or that any data was migrated.
3. Capture the real command-owned Reger and its actual LMDB environment through a delegating test wrapper. On successful exhaustion, assert the Reger is closed and the captured environment rejects further transactions/queries with the binding's closed-handle error. A mock `close` call count alone is insufficient. Verify the persistent store can be reopened after closure and its fixture data remains present.
4. After successful real Reger construction, inject read and iteration failures into the existing body (for example a KEL `loadEvent` read and a Reger escrow iterator). Each failure unwinds the real Reger environment, with the same closed-handle check as success. Preserve the existing exception/error behavior rather than adding a new catch-all. The cleanup boundary must cover all collection and rendering paths, not only the selected Reger iterator.
5. During Reger cleanup, demonstrate that the borrowed Baser remains usable; after that cleanup it is still usable until `existingHby` exits. Then let `existingHby` perform its own normal Habery cleanup. Do not require Baser to remain open after its owning context has exited, and do not replace the real stores with fake lifecycle objects for this evidence.
6. Every persistent fixture forces both effective primary and alternate roots for all reached store classes under the test's scratch directory, with a guard rejecting any actual path outside it. `HOME` redirection alone is insufficient. Exercise primary-root selection and forced fallback selection using an unusable primary path inside scratch. Clear ambient passcode settings or supply test-only credentials so no prompt or user store is involved. No network/listener is required.
7. Run the new test module and the existing CLI tests in the isolated checkout with the project's Python 3.14 environment. Record exact commands, versions, SHA and outcomes; report blocked/failed checks explicitly. Do not claim the wider agentic contracts or library lifecycle gates from these tests.

## Adversarial Verification Focus (T1–T9)

Focus this review on cross-base contamination, unintended unbased creation, fallback-root isolation, real-handle cleanup after failure and borrowed-handle ordering. Check that output and parser changes have not crept into the diff. The read-command label is not evidence of readonly/no-mutation behavior: E2 and the existing writable open remain outside this repair. This focused packet does not claim completion of T1–T9 or concurrent inspection during a long-running writer.

## Consultation & Escalation Triggers

- **Consult advisor-keri through Supervisor/Architect if:** the minimal base/close candidate cannot preserve borrowed Baser lifetime, persistent fixture identity differs from E1, or a registry data interpretation must change. Existing W-9/Q1 evidence permits drafting this independent packet while witness consultation is pending.
- **Return to Supervisor/Architect and human as applicable if:** implementation needs another file, a library/API change, readonly/no-create behavior, migration, an admission exception, concurrent-reader semantics or public behavior beyond corrected registry selection. Do not widen this item to resolve witness or lifecycle policy.

## Budget & Stopping Conditions

WIP limit: one active implementation item. At most two review correction cycles before Supervisor/Architect re-evaluation. Stop on an unsafe test path, unknown ownership, required scope expansion or an unaccepted base; report the exact blocker. No implementation commit, integration or acceptance is implied by this draft.
