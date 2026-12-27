# W-126 · Watcher rotation sign-off

[Engineering contract and frozen vectors](../P8-W-watcher-rotation.md)
under ADR-014 W=A. Choose after independent review.
Recommended response `P=A F=A G=A`.

| Decision | A · Recommended | B · Hold |
| --- | --- | --- |
| P · Enrollment | Require stopped, explicit policy v2 enrollment, fresh epoch, full revalidation and a new signed add. Keep the existing controller and old latches. | Keep W1 only. |
| F · Forward events | Observe single-key subject rotations with verified prior commitments, historical receipts and agreement across pinned witness transitions. Withhold answers when evidence is missing. | Pause at every rotation. |
| G · Precedence | Require independent G-2 traces before enablement. Preserve possible recovery and ambiguous pairs on durable hold. Latch a new rotation conflict only for two independently proven incompatible rotations. | Keep rotation disabled. |

All three approvals and executable gates are required. A hold can leave
the subject unavailable across restart and re-enrollment. Recovery with
changed witnesses is unresolved in the pinned library. No automatic
fork switch, hold removal, controller expansion, live migration, core
change, activation or push is authorized here.
