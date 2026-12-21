# W-12: Technical response to Supervisor board627 (Path X)

**Recommendation:** Path X is a viable delivery proposal for human review. It
lets the narrow escrow repair precede P2/P3 while witness redesign is separate.
It is not approval, a W-6 release or proof that every remaining legacy profile
can already satisfy P2. The conditions below preserve the reviewed contracts.

The revised approval must deliberately supersede the proposed W-12 witness-first
predecessors and be recorded in W-10/native work dependencies. A scheduling
message alone cannot reinterpret the earlier repair-first direction as approval
of witness deferral or activate the platform.

1. **Ask explicitly for the revised availability scope.** Human487/488 selected
   repair-first; it did not approve returning to witness holds. The new question
   must say that witness routing remains unfixed and unavailable for the stated
   profiles while Phase 1 proceeds. ADR-008 at `2c87f9a8` has independent review,
   not human Decision A approval. Decision B/H-14 is already approved by
   human428/432; do not ask for B again or imply W-12 fixes are included.
2. **Escrow lands first, independently accepted.** Use the W-13 packet at
   `8b297b35`, its human gate, a separate dev-core implementation item and exact
   accepted base `47d45ac6` or supplied accepted descendant. WIP remains one.
   Only after independent acceptance/integration and profile reconciliation may
   the nonempty-base `escrow list` hold be removed. Base/close remains a writable
   legacy operation, not readonly, no-create, migration, upgraded escrow or
   same-keystore concurrent inspection.
3. **State the remaining holds precisely.** Retain `multisig demo`, `witness
   demo`, and `witness start` with nonempty base or an empty-base alias registry
   known to belong to another keystore. Before implementation import, return the
   reviewed unsupported/usage2 outcome. Preserve help/discovery. Do not reinterpret
   this as all witnesses held, every empty-base case admitted, or alias==name
   required. Unknown attribution remains inactive for that exact case and returns
   to Supervisor/human before activation, as ADR-008 already requires. Mailboxer
   and every other companion remain part of the full ownership/profile audit;
   a newly found wrong-owner graph is not silently admitted or turned into an
   unlisted broad command refusal.
4. **Keep the original profile and opener gates.** Complete frozen physical
   claims, no post-lock fallback, pre-effect ownership, original deadlines and
   owned quiescent cleanup remain mandatory for every admitted graph. Q4a's
   correction confirms that checking `.path` after opening is insufficient.
   Deferring the witness redesign does not waive this general P2 gate. W-6 can
   begin implementation after the new approvals/dependencies, but cannot promise
   activation of an opaque graph without evidence. If its selected factory needs
   an exact-path library hook, return a scoped request rather than patching it
   under Path X. No additional library API is implicitly approved by B.
5. **Update native W-6 scope before claim.** Its current brief still forbids
   library and P1 entrypoint edits. Apply the reviewed W-9 supplement's narrow
   `kli.py`/entrypoint-test reopening and approved H-14
   `app/notifying.py`/`tests/app/test_notifying.py` ownership, including the exact
   pre-open warning and previous-version note-reconciliation limitation. Supply
   the accepted escrow descendant, concrete amended packet/approval provenance
   and tests. W-7 still follows accepted W-6; package/data/public contracts stay
   unchanged. Do not expand dev-commands' ownership or relax developer WIP.
6. **Separate the witness track honestly.** ADR-009 stays a draft. Namespace
   adoption, exact opener, multi-owner data restoration/retirement and affected
   migration/inspection consumers require their own scoped items, review and
   human decisions. Neither 2C nor a different service lifetime is included.
   Path X does not promise only two demo holds. Path Y likewise needs concrete
   design/transition gates; it is not authority to execute a data copy.

The revised human page should present the concrete Path X/Path Y scope, link the
immutable accepted packets, and be independently checked before the Supervisor
opens it in VS Code. Consolidate/supersede the earlier escrow question574 rather
than creating two conflicting approval requests. No popup or implementation is
performed by this response.

Sources: [ADR-008 admission and named holds](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-008-persistent-resource-identity.md:50),
[W-9 supplement](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/work-packets/W-9/P2-resource-admission.md),
[W-13 escrow packet](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/work-packets/W-12/P1-escrow-base-close.md),
[Q4 addendum](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-12-Q4-addendum.md),
and native `work show W-6/W-7` as read in this response.
