# W-12: Scope re-evaluation after Q4

This is a handoff to Supervisor, not an approval question or an implementation
packet. Q1–Q4 are answered. Independent unchanged baseline/sketch runs passed
21, 15, 13 and 17 checks respectively, with the limits in
[the validation record](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-12-independent-validation.md).
The narrow path edits cannot yet deliver the requested two-demo-only hold set.
Please re-evaluate W-12's deliverable and release dependencies. No new popup now;
the separate W-13 escrow gate remains independent.

## Scope decisions

| Issue | Evidence | Required boundary |
| --- | --- | --- |
| Exact intended-path open | Q4 says hio may fall back before `.path` can be checked; ADR-005 section 5 and ADR-008 require complete claims before effects. | Scope a public exact-path/no-fallback library opener before affected profiles activate. A post-open comparison/cleanup is insufficient; do not silently broaden claims or weaken admission. |
| Populated destination | Another legacy alias may occupy the new name. Q4 recommends admission without owner proof. | This is a proposed compatibility policy, not isolation evidence. Retaining it needs explicit scope and human approval. Do not invent a blanket populated-store refusal. |
| Same-process issuer/witness | Fresh defaults collide with an already-open issuer environment; injecting its Regery handle removes pending anchor-escrow membership (Q4/I1–I4). | The shared namespace has a new compatibility limitation. An empty `registries` entry check is not a lifetime guarantee. Do not claim role interchangeability. |
| Shared old-source retirement | Q4 proposes copying then archiving the old path. Several confirmed owners may share it. | Retiring after owner A's copy can make owner B's guard see absence and start empty. Require coordinated cutover for all confirmed owners, unknown-owner handling and paired registry/mailbox activation. Absence is not proof of restoration. |
| Inspection/service scope | Q3 demonstrates stale state despite per-action flock; 2B needs real readonly work. | Keep 2C outside this routing question. Separate keystores and future pending/resume do not migrate data, ship generic resume or remove the finite budget. |

Q4/I1 removes `taes` membership and observes no accepted event after one later
issuer escrow pass. Source removes that index at
[eventing.py:2224](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/vdr/eventing.py:2224).
It does **not** prove raw event/anchor bytes were erased or recovery is impossible.
[Q4's addendum](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-12-Q4-addendum.md)
supersedes the original stronger claim: it reports preserved records, no automatic
retry after Regery reopen over the retained Habery, and recovery by resubmission
of the retained fixture event through issuer checks. It also
withdraws post-open `.path` admission and prefers investigating dedicated storage.
This confirms the scope gates; it does not approve that namespace or a recovery tool.

## Namespace alternatives before freezing ADR-009

1. **Retain proposed Habery Reger/Mailboxer paths.** Smaller change for same-path
   users. Needs an explicit same-process issuer/witness limitation, rejection of
   issuer-handle injection, approved unverified-target policy, exact opening and
   coordinated restoration. Name/base alone does not prove clean history.
2. **Dedicated witness storage family.** Prefer investigating this if preserving
   same-process composition and avoiding legacy destination aliases are required.
   It separates future default role namespaces, but moves every witness registry,
   including currently unchanged paths. Mailbox identity/numbering still need a
   decision. It needs library/path/claim design, relevant escrow-inspection
   routing, coordinated preservation, exact opening, tests, review and human
   approval. No class, module or path spelling is frozen by this memo.

Supervisor should record which candidate scope to develop for human review,
then Architect can consult on concrete interfaces and prepare one reviewable
ADR/decision page. Supervisor's assignment cannot approve namespace adoption;
the human retains that choice. The
eventual namespace choice remains distinct from Path2A/2B inspection ordering.
No change to Decision B, ADR-001..008 or the accepted W-13 packet is proposed.

Keep W-13 at `8b297b35`, with its separate human gate and dev-core assignment.
Record native predecessors for the chosen witness namespace/lifecycle,
exact-path opening and coordinated restoration/activation. No implicit library,
hio/dependency or migration expansion. W-12 is now blocked on scope re-evaluation,
not an unanswered Q4; W-6/W-10 remain held. No runtime or data operation occurred.
