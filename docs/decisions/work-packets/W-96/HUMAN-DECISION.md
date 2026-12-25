# Phase 7 decision · W-96

**Draft for review.** [ADR-013](../../ADR-013-node-roles-and-parked-tracks.md)
covers the design at `e1031eb7`. Decisions below select scope. They do not
activate a role, authorize live data movement or approve a release.

**First release candidate** — one preprovisioned, nontransferable mailbox
identity on loopback HTTP. Preserve witness defaults and v1 output. Require
explicit role selection and separate v2 profiles and results. Block launch
until recipient authorization, slash-topic polling and restart tests pass.
Library hooks and schema changes need review before implementation.

## Recommended choices

| Decision | Recommended | Alternative and cost |
| --- | --- | --- |
| M · Mailbox | M1 · First standalone service. Resolve the client and authorization prerequisites, then prove signed delivery and resumable retrieval over loopback HTTP. | M2 · Keep the bundled witness mailbox only. No standalone endpoint. |
| W · Watcher | W1 · After mailbox, design independent monitoring of witness evidence without signing receipts. Require authenticated enrollment, verified state and conflict evidence before enabling it. | W2 · Keep client-side commands only. No hosted service. |
| O · Observer | O1 · Reserve the name until a distinct use case and protocol are agreed. | O2 · Commission a verified TEL mirror design with explicit privacy and retention limits. No new wire route. |
| R · Registry | R1 · Study backer receipts separately. Design V2 bulk history for authorized observers only. No mixed V1/V2 writes. | R2 · Leave both hosted roles parked. Continue existing local workflows. |
| L · Legacy storage (W-12) | L1 · Retain legacy paths. Design offline inventory only. New nodes stay isolated. | L2 · Commission migration design including downtime, coordinated ownership and rollback. No automatic moves. |
| S · Sensitive approvals (H-10) | S1 · Keep explicit exclusions. No reusable preview or token for salt, seed or private payload intent. | S2 · Commission protected approval design. Existing refusals remain until separately approved. |

M2 leaves W1 dependent on a separately proven delivery path. R1 can study
bulk publication under O1, but cannot assume an approved observer service.

**Suggested response** `M1 W1 O1 R1 L1 S1`. Choose independently.
The existing witness stays the default. A controller URL, a local record or
a process that answers status cannot by itself establish the new service.
