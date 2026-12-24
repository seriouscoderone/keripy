# W-101 · Operator decisions

[Engineering and feasibility packet](../P7-R1-O2-L1-registry-observer-legacy.md)
under ADR-013. The recommendations authorize only the indicated next
scope after independent review and separate assignments.

| Choice | A · Recommended | B · Hold |
| --- | --- | --- |
| R1a | Record a no-go for backer hosting. Require protocol, authority, rotation, receipt, recovery and independent peer evidence before reconsideration. | Commission more feasibility research only. |
| R1b | Prototype offline replay from original finalized V2 signed batches and a trusted checkpoint. Keep hosting blocked. | Defer publication work. |
| O2 | After R1b proof, prototype an isolated verified mirror and local evidence lookup. Require independent KEL currency and zero wallet-triggered traffic. | Defer mirroring. |
| L1 | Prototype a read-only inventory on externally prepared immutable disposable snapshots only. | Retain the legacy hold without building a tool. |

Suggested response `R1a=A R1b=A O2=A L1=A`. O2 depends on R1b.
L1 is independent. No option authorizes backer signing, production data
access, network endpoints, issuer changes, mixed-version writes, migration,
repair, push or deployment.

**Operational limits.** A missing signed disclosure can prevent recovery.
A checkpoint covers a bounded prefix. A mirror cannot prove no newer
event exists elsewhere or answer credential validity from inclusion alone.
Authorized observers receive the entire approved batch history. Inventory
can flag shared stores and gaps but cannot assign ownership or approve a
cutover. Legacy startup and all existing holds remain unchanged.
