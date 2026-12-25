# W-97 · Standalone mailbox sign-off

**Draft for independent review.** [Engineering contract](../P7-M1-mailbox.md)
implements the M1 design decision only after separate approval. The other
ADR-013 choices remain W1 O2 R1 L1 S1. No new role is enabled by this document.

| Choose | A · Recommended scope | B · Hold and redesign |
| --- | --- | --- |
| P · Shared Poller | Default unspecified V2 mailbox queries to JSON. Preserve slash topics, explicit kinds and versions. Require real witness and standalone round trips. | Keep current behavior. Block M1 on H-22. |
| F · Library | Add setupMailbox and bounded loopback HTTP with private verified intake, no online Kevery, Revery, Exchanger dispatch or Respondant, atomic delivery and replay protection. Extract only shared owned HTTP construction. | Keep setupWitness unchanged and defer standalone hosting. |
| G · Provisioning | Use preprovisioned nontransferable identities, a dedicated root, offline grants, two opt-in named LMDB tables and local deny-only revocation. No remote enrollment or live grant expansion. | Return for another custody and revocation design. |
| N · CLI and schema | Add explicit mailbox selection to run/start, four exact claims, three closed local v2 schemas and packaged alternatives. Witness stays default and keeps v1. | Keep CLI witness-only. |

**Security boundary.** The existing witness query path lacks an active
ownership check in processQuery. M1 verifies the requester and current
grant before opening a stream and before each event. Existing witness
behavior requires separate review and remains unchanged by this proposal.

**Operational costs.** The operator provisions and maintains recipients
offline. Re-enrolling the same AID can restore historical access. Revocation cannot recall bytes already sent. Mailbox storage stops
accepting deliveries at its caps and needs an offline maintenance decision.
No automatic eviction, public listener, distributed access control, data
migration or upstream change is authorized. A service restart can redeliver
an event if the client did not persist its cursor.

Suggested response `P=A F=A G=A N=A`. Any hold blocks the dependent release.
Independent review of each implementation and the full joined gate still
apply. No merge, push or deployment is implied.
