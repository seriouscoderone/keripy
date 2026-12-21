# W-15/Q1: Reconcile the Q5 guard with W-6/Q1b

W-15 is the architecture conformance check of the W-6 plan, not witness redesign.
Source is pinned `c8c1870c`; no runtime edits or production reproduction requested.

Your W-6/Q1b response recommends equal length and matching each committed digest
to any stored pub, rather than order. Frozen ADR-005 section 2 and W-3/P2
criterion 10 refer to commitment digest codes/order. Before either rule becomes
GREEN code, please cite the exact validation paths and clarify:

1. Is order irrelevant only when validating incoming rotation keys, or also when
   detecting consistency between this Manager's `sits.nxt.pubs` and the currently
   accepted local KEL next commitment? Give a minimal legitimate CLI/single-sig
   case with different list order if one exists; otherwise distinguish protocol
   permissiveness from evidence of this local consistency invariant.
2. Does matching require a bijection/multiplicity check? Equal length plus an
   independent `any()` per digest can reuse one pub if digests/keys repeat. State
   the pin's duplicate-key/digest invariants and a supported comparison without
   weakening threshold semantics. No unrevealed next public keys in output.
3. Explain group-AID/member coverage and missing-sits behavior precisely. A
   group/missing-member case cannot silently skip all safety checks or create a
   new command refusal without its accepted coverage contract.

No residue-only rotation refusal is proposed. Keep that approved correction.
Please answer separately from the frozen W-6/Q1 snapshot; recommendations do not
amend the approved contract. Supervisor/Reviewer will resolve any required scope
change. W-6 can continue unrelated work while this specific check is reconciled.
