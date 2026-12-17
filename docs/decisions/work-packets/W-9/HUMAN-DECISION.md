# W-9 human decision: complete leases and H-14

**Proposed; independent exact-SHA review and human approval are required.**
Full contract: [ADR-008](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-008-persistent-resource-identity.md).
Ownership/tests: [W-6 supplement](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/work-packets/W-9/P2-resource-admission.md).

Approve A and B together for W-6 after its exact W-5 dependency is independently
accepted. This is the preferred choice; silence is not approval.

**A — complete resource leases and four named holds.** Preserve the canonical
keystore lease and acquire the globally ordered, deduplicated set of physical
write-resource leases before construction, under one deadline. Narrowly reopen
the P1 entrypoint/test to call the P2 admission adapter before legacy imports.
Request approval to refuse only:

- `kli multisig demo` and `kli witness demo`, before they create multiple stores/configuration/ports.
- `kli escrow list` with a nonempty resolved base, until its wrong-registry routing and unowned handle are separately fixed.
- `kli witness start` with a nonempty resolved base, until its alias-based Reger routing is separately fixed.

Additional unsupported working commands must be named and returned for another
decision before release; this is not blanket refusal authority.
Even with an empty base, witness-start profiles must claim the alias-named
registry/mailbox paths and establish ownership; the caller's name alone is
insufficient. An unresolved alias collision returns for another decision.

**B — H-14 library fix and notification visibility transition.** Authorize only
adding `base=hby.base` to default `Noter` construction in
[notifying.py](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/app/notifying.py), plus its existing library test file. Explicit store
injection, empty-base paths and the public constructor API remain unchanged.
This prevents future same-name/different-base Noter mixing on native CLI roots.

For nonempty bases, old notifications remain in the former shared unbased store
and are not shown in the corrected namespace. Operators must finish/reconcile
pending requests with the **previous kli/application and previous keripy version
before upgrading**. The new CLI cannot display those old notices. Emit ADR-008's exact static
`NOTIFICATION_NAMESPACE_CHANGED` warning before affected execution, without
reading old notes. Empty-base stores retain their existing contents, including
any old mixing; the library removal-verification defect is not repaired here.

This is a shared-library change for **all Python consumers using a nonempty
Notifier base**, including Locksmith's source-verified configured-base workflows. Other applications receive
no CLI warning. Approval must cover that library behavior and coordinated
pre-upgrade handling across affected applications; no application is upgraded by
this work. If new notices already exist after an upgrade, switching versions
alone hides one store or the other and is not an approved migration strategy.

No automatic move, merge, deletion, re-signing, migration tool, custom-root fix,
other library routing edit, dependency, schema/exit-code change, merge or push
is authorized. H-14 changes routing only, not feature/lifecycle guarantees.

If B is declined, hold W-6 and request a new explicit alternative; do not replace
it with a lock-only mixed-note workaround or refuse its eighteen based callers.
Before asking, open this file, ADR-008 and the supplement in VS Code. Record the
exact reviewed SHA and the operator's answer to that specific question.
