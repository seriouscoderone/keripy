# W-149 · Operator decision on a read-only two-interface proof

**Pending.** After independent approval, record the full reviewed SHA and
one choice per row. Recommended answer is `S=A C=A U=A H=A G=A`.
No response, a partial answer or an altered revision leaves work on hold.

| Choice | A · recommended | B · hold and return for design |
|---|---|---|
| S · scope | Adopt the exact two charter changes and the limited runtime pin exception in CHARTER-AMENDMENT-PROPOSAL.md. | Retain the current charter. |
| C · capabilities | Approve ADR-015 list and v2 group inception observation. Only independent test fixtures sign. | Reconsider the read scope. |
| U · interfaces | Keep kli unchanged externally. Add opt-in Python shell observation and a keyboard terminal module. | Reconsider the second interface before coding. |
| H · execution | One-shot reads between writer leases. Busy is visible. No host or credential cache. | Request a separate continuity design. No host approval. |
| G · verification | Authorize supervisor assignment of P9-C through F after charter activation, with all eight gates and exact-SHA independent review. | Keep proposal only. |

**What this proves if successful.** Two processes can rediscover committed
evidence around an independent writer. A reader may miss intermediate
states. Missing escrow alone remains unknown. Protected reads need fresh
input per sample. No running job, prompt, remote receipt or delivery
guarantee is transferred.

Any B holds the entire implementation pending a revised packet. All A
still requires operator activation of both charters and supervisor-issued
work items. No authority for new wallet mutations, live data work, core
edits, dependencies, deployment, merge or push. Existing holds, including
L2, R1a, H-11, H-29 and H-30, stay in force. Any changed scope or failed
gate returns to the operator. No production rollout follows from a pass.
