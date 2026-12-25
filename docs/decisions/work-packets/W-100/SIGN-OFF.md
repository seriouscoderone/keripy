# W-100 · Standalone watcher decision sheet

[Engineering contract](../P7-W1-watcher.md) · W1 design under ADR-013.
Proposed for independent review and operator decision. No deployment or
change to an existing watcher command is authorized by this document.

| Choice | A · Recommended initial scope | B · Hold |
| --- | --- | --- |
| S | Add setupWatcher with three borrowed stores, one nontransferable service AID and bounded loopback HTTP. No local mailbox, registry or witness signing. | Defer hosting. |
| E | Dedicate each W to one nontransferable controller and up to eight preapproved subjects. Verify direct signed add/cut and persist private policy in Baser `w1.`. | Redesign enrollment and custody. |
| V | Observe preverified inception and interactions with fixed witnesses. Require all sources and valid receipt threshold. Preserve conflicting signed evidence and suspend replies. | Require rotation or wider evidence coverage before launch. |
| Q | Approve the paired direct V2 JSON query and signed KSN exchange, a library client with pinned sources and durable replay protection in `w1client.` and an additive Adjudicator method. | Defer the exchange for separate protocol review. |
| N | Enable explicit watcher run/start only after the mailbox join, with three local v3 alternatives. Keep witness default, mailbox v2 and status/stop unchanged. | Retain current roles. |

Suggested response `S=A E=A V=A Q=A N=A`. Any hold blocks release.

**Operating limits.** The operator provisions dedicated identities, locations
and histories offline. This profile needs trusted loopback and synchronized
clocks. A missing witness, rotation, unsupported history or conflict can
stop state replies. There is no assurance of global freshness. A signed
observation cannot replace local validation. A missing local baseline yields
`missing`. Ahead reports remain uncorroborated
until the validator verifies the actual events. The current CLI submission
message cannot certify remote acceptance. Existing shared mailbox and
KSN defects remain separate. Each implementation and the joined tree
still require independent review. No push or merge is implied.
