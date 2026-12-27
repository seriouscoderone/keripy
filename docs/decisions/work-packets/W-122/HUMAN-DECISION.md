# W-122 · Phase 8 operator decisions

[ADR-014](../../ADR-014-hosted-layers-and-provisioning.md) · Proposed on
Phase 7 `2699ea91`. Decide after independent review of the exact commit.
Record the selected letters in VS Code or return them to the supervisor.

**Recommended response**
`P=A C=A H=A O=A W=A L1=A L2=A R1a=A`

| Choice | A · Recommended | B · Alternative |
| --- | --- | --- |
| P · Offline custody | Build two-step init and enrollment, maintenance and controller setup under exclusive custody. Start never provisions. | Keep manual offline preparation. Hold dependent hosted work. |
| C · Issuer capture | Trial explicit export of finalized original signed batches. Stop at any capture gap. | Keep offline fixtures only. Require a separate lossless issuer transaction design before hosting. |
| H · Registrar link | Amend W-101 only for isolated loopback trials. Use signed V2 JSON and CESR, pinned peers and durable replay without KRAM. Add registrar v4. | Retain the enabled-KRAM requirement. Hold networking pending a verified policy and replay design. |
| O · Observer | Trial one owned sync worker, fixed schedule and authenticated local immutable lookup. Add observer v5 only after privacy tests. | Keep the offline mirror and Python lookup only. |
| W · Watcher | Prepare subject rotation and witness changes under fixed controller authority. Gate activation on reviewed recovery precedence and evidence. | Keep interaction-only W1. |
| L1 · Inventory | Add metadata-only collision checks and a visible invalid-collection refusal while preserving the tuple API. | Keep documented inventory limitations. |
| L2 · Cutover | Continue the migration hold. | Commission a disposable rehearsal only, after L1 and custody proof. |
| R1a · Backer | Retain the hosting no-go. | Commission receipt feasibility research only. |

**Dependencies.** P → C → H → O. P alone covers the existing roles.
H and O include their own offline provisioners. W may overlap H after P
on disjoint files. L1 is independent. L2=B requires P=A and L1=A.
Each selection authorizes scoped engineering and tests subject to review.

**Risks to accept.** Issuance can succeed before export fails. An observer
receives a complete authorized history. Signatures do not hide it. A
lookup reports bounded evidence at a checkpoint. It cannot establish
current global validity. A stalled worker must never outlive custody.
Unresolved recovery can suspend watcher answers.

No selection permits production data access, cross-host service, automatic
repair, role conversion, delegated or group control, backer signing, live
cutover, changes to core or db, new dependencies, deployment or push.
