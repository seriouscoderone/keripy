# W-149 · Proposed limited Phase 9 amendment

Draft only. No authority follows from this file or from technical review.
The patch is relative to `~/code/KERI/agent-teams/kli-agentic-upgrade/`.
The second file matches the body of live Synapse charter #2, excluding the
CLI header and refs. The operator must verify both bases again. If either
has drifted, stop and re-review the delta.

On all-A approval in HUMAN-DECISION.md the operator may apply these two
hunks and publish the resulting short file verbatim as the live Synapse
charter, retaining the charter.md reference. Verify the live body against
the amended mirror and record revision and decision on the board. Until
all copies agree, keep implementation stopped. Full charter takes priority.
If withdrawn, stop assignments and have the operator reverse only these
additions and republish the matching summary. No existing rule is relaxed
outside the explicit runtime pin exception for these packets.

```diff
--- a/charter.md
+++ b/charter.md
@@ -20,2 +20,25 @@

+## Phase 9 limited authorization
+
+After recorded operator approval of the exact reviewed ADR-015 package and
+activation of both charters, authorize only the P9-C through P9-F read-only
+proof on the Phase 8 baseline e613f032. For these packets alone use Python
+3.14.7, hio 0.7.24 and lmdb 3.0.0 in place of the historical runtime pins.
+Apply the multi-presentation engineering standard v1.0 sections 1–8 to
+this foundation scope. Preserve the existing shell and all prior holds.
+
+Permit a shared in-process admission interface for existing kli list and a
+local v2 multisig inception evidence query, a separate Python shell module
+and a line-oriented terminal UI. Require two real processes, verified
+scratch isolation, independent signed fixture input, detach and cold
+reattach in both directions and all eight P9 fitness gates on the exact
+candidate. Only protocol evidence survives. No portable prompts or running
+job transfer. Existing fixture owners alone may advance test protocol state.
+
+KERI remains asynchronous and one-way. Derive progress only from existing
+authoritative evidence. Missing escrow alone means unknown. No new mutation
+surface, shadow journal, workflow engine, host, listener, private node
+control reuse, plugin, dependency, release or merge authority. All prior
+non-goals and reserved decisions remain. A deviation requires new approval.
+
 ## Explicit Non-Goals (Out of Scope for This Charter)
--- a/charter-synapse.md
+++ b/charter-synapse.md
@@ -8,2 +8,4 @@

+Phase 9 limited extension after exact ADR-015 operator approval and both charter updates. P9-C through P9-F only at e613f032 with Python 3.14.7, hio 0.7.24 and lmdb 3.0.0. Permit shared in-process list and read-only v2 multisig inception observation via shell and terminal UI. Require isolated real signed evidence, dual-process detach and reattach and eight P9 gates. Preserve all holds. No new mutations, host, node control reuse, dependencies, release or merge authority. KERI evidence only. Missing escrow alone means unknown.
+
 Human-reserved decisions (escalate with a question to human; silence or a timeout is never approval):
```
