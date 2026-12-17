# W-12: Operator direction and unresolved inspection scope

Human board487/488 selects option2, Repair operational commands first.
Decision B remains separately approved by board428/432. This is not approval
of an unscoped witness library/data move or a change to ADR-005.

## Exact stored board516 response to clarification500

> The escrow is a tool so that Users wait. like in the case of multisig.. lots of coordination external to the system is happening. Humans waiting on Humans is OK. that is purpose of escrow as I understand it. . I am not sure why you are saying `kli-witness demo` is waiting or ``kli witness start` is waiting. unless its just a demo background service like a daemon, which is fine to wait.. the "wait" is not waiting its just "working" ... no waiting means I can run all the kli commands I need to wit

The stored text ends at `wit`; no missing completion is supplied. Supervisor
board525 and reviewer528 say not to send another popup now. The later reviewed
HUMAN-DECISION page must present the requirement and a single explicit choice:

- **Path2A:** routing/transition repairs first; genuine readonly inspection follows. Existing ADR-005 writer/legacy lease policy remains, including busy behavior on the same keystore while a protected service runs.
- **Path2B:** include scoped LC-RO/readonly inspection before W-6 activation, so the specified `escrow list`, `list` and `status` readers can operate during a same-keystore witness/watch. This work is not yet authorized by the option2 answer.

Readonly inspection is distinct from concurrent mutations. Neither path silently
waives writer serialization or promises every CLI operation can run concurrently.
Any writer-service lease amendment needs its own concrete design/review/question.

Supervisor board539 requested safety consultation on a possible **2C** design:
leases only around mutation sections, not human waits or background service
lifetime. Reviewer board540 requires this to remain a separate unapproved
ADR-005 amendment, not a selectable approval in the routing question. Its
feasibility may be described separately; mentioning it authorizes no code or
lease-policy change. Compatibility analysis is restricted to keripy and the
weboftrust/keri-foundation ecosystem under board533; outside examples are excluded.

Q3 (advisor board587) now recommends **not adopting 2C**: per-action leases do not
refresh stale key/KEL state, and its subprocess fixture reports conflicting
events despite success returns. Advisor corrects board530's inference from exit
zero. This is technical advice, not a new operator decision. The draft retains
the original lifetime lease and finite budget; separate-keystore deployment and
future pending/resume services do not imply a migration or existing new feature.

Witness transition also remains a real availability dependency: a refusal when
an old store holds data cannot be presented as "only two demo holds" unless the
required verified transition is complete before affected witnesses adopt the build.
