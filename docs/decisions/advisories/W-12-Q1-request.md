# Consultation Request — W-12/Q1

- **Requester:** architect
- **Blocking:** Yes for finalizing witness routing/transition; the independent CLI escrow packet may proceed.
- **Objective:** Implement human repair-first direction (board487/488) without hiding or discarding existing witness TEL/registry state.
- **Environment:** keripy `c8c1870c60744d505eba82602c83cb4796085f31`, Python 3.14.7, HIO 0.7.21, LMDB 2.3.0. Documentation head `fe0a96886534ebeeab7330935692eb8c1b9d9c63`. Decision B remains approved (board428/432); A2 is a direction requiring new scoped repair contracts.

## Question

What is the smallest correct witness Reger identity and explicit transition plan
that removes both missing-base routing and alias collisions across keystores,
while preserving each witness's existing accepted TEL history, escrows and trust
observations? Do not assume a new empty store is a valid transition.

## Source Evidence

- [Witness caller](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/witness/start.py:113) opens the selected keystore name/base and passes an independent alias to setupWitness.
- [Witness Reger](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/indirecting.py:59) uses `name=hab.name` (alias), no base, `db=hab.db`, `temp=hby.temp`.
- [Witness Mailboxer](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/indirecting.py:62) uses alias and `hby.base`.
- [Escrow CLI Reger](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/escrow/list.py:50) omits base and its independent close; W-9/Q1/E1 verifies the routing and E2 preserves the readonly/no-create limitation.
- W-9/Q1a and board404 establish that Reger has no owner record. A path-only test does not detect two witnesses sharing an alias; `alias != name` is not a valid blanket refusal rule.

## Options to Evaluate

1. Keep alias as name and add base: minimal, but appears insufficient when distinct keystores use the same alias under the same base.
2. Use owning Habery name/base: aligns the ordinary keystore registry path, but may collide with an existing issuer registry or combine distinct component observations. Verify, do not assume.
3. Use an explicitly owner-scoped witness store identity/path: may solve isolation but changes existing paths and needs a bounded, human-approved transition.

## Requested Output

Provide an immutable source-backed memo with reproduced versus inferred facts:

1. Recommend an exact constructor/path policy and define the logical owner. Cover distinct bases, distinct keystore names sharing an alias, multiple aliases in one Habery, an existing issuer Reger, injected stores and native/custom heads.
2. Identify every actual setupWitness caller and non-CLI consumer affected; avoid inferring live configuration or authorizing other application changes.
3. Enumerate which Reger data must survive (TEL events/state, first-seen acceptance, escrows, indexes and any credentials). Explain why replay or an empty store is or is not equivalent.
4. Give explicit existing-source/new-target cases: source absent, destination absent, both present, mixed/unknown ownership, and active old writers. No automatic move/merge/delete/re-sign or silent migration. Identify what a separate migration operation must prove, and what can be fixed without one.
5. Specify minimal tests without real network or user stores. Force primary/alternate roots into scratch; source-only constructor capture is preferable to opening live witness listeners. Do not run unsafe production paths.
6. Verify the escrow-only base/close candidate and borrowed Baser lifetime, independently from future readonly/LC-RO or concurrent-inspection work.

Supervisor owns the one clarification of whether "nothing needs to wait" also
requires escrow/status/list inspection during an active witness on the same
keystore. Do not infer a writer-lifetime exemption: ADR-005 remains in force.
Any new concurrent-reader contract is separate from this routing correction.

Recommend only. No library edit, data migration, code assignment or approval is delegated.
