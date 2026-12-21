# W-12: Conditional W-6 admission supplement after operational repairs

- **Status:** Draft; blocked by unresolved transition/inspection scope. Not an implementation packet.
- **Owner after assignment:** dev-core, `/Users/seriouscoderone/code/KERI/keripy-wt-core`, branch `feat/kli-core-runtime`.
- **Reviewer:** reviewer-adversarial against the assigned exact commit.
- **Basis:** Accepted W-5 `47d45ac6ca9ef351e645abc76d145bb3a0dd744e`; ADR-001..008; proposed ADR-009. Supervisor must supply the final accepted descendant and update native W-6 scope/dependencies before claim.

This is a conditional supplement to the [W-9 packet](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/work-packets/W-9/P2-resource-admission.md),
not a retroactive edit to that reviewed artifact. Human428/432 already approved
Decision B/H-14 with its exact notice, old-note and non-CLI limitations. Retain
the original P2 modules/types, narrow entrypoint bridge, complete ordered claims,
one original deadline, secret handling and owned cleanup. No public catalog,
schema, envelope, dependency, packaging or version change is allocated.

## Required predecessors

1. A separate escrow implementation item based on the W-13 packet, including its
   own human gate and independent exact-SHA acceptance. No escrow source edit is
   silently added to W-6.
2. Independently accepted witness registry/mailbox identity and owned-lifetime
   changes after ADR-009/human approval, with a finished noncreating transition
   guard and public-library compatibility contract. Library source ownership and
   tests belong to their separately assigned repair item, not this supplement.
   Q4 requires namespace/coexistence re-evaluation and an exact-path/no-fallback
   opener; a post-open `.path` check cannot satisfy before-effect claims.
3. A human decision on newly identified startup refusals and any separately
   approved restoration tool. Path-only repair does not satisfy operational
   availability for changed old stores with data. Mixed owners/populated targets
   cannot be implicitly merged. Record exact accepted transition coverage.
4. Human choice of Path2A or Path2B after one reviewed decision page. Path2B adds
   a separately scoped LC-RO design/implementation and genuine concurrent readers;
   it is not supplied by escrow base/close or by ignored constructor flags.

W-10/W-6 stay held until the Supervisor records these outcomes. The desired
two-demo-only hold set is conditional, not an achieved or approved state.

## Admission after those predecessors

Keep `multisig demo` and `witness demo` inactive before handler imports,
constructors or network effects. Remove the old named `escrow list` nonempty-base
hold only after its routing repair is accepted. Remove the old witness-routing
hold only for the exact repaired/transitioned profiles whose full graph is
audited. New witness paths are Habery-owned Reger and Mailboxer; explicit library
injection remains caller-owned and does not license an opaque CLI profile.

The legacy old paths inspected by the transition check are resources too. Resolve
and declare both roots/physical aliases before admission; no late claims, root
fallback or release of protection during writable cleanup. Old noncooperating
writers remain outside cooperative lease guarantees, so a probe is not proof of
quiescence. No dummy identity, global lock or interception of arbitrary Python
filesystem access is introduced.

Do not encode “only two demos” while a data-bearing witness still refuses
startup. Record that availability dependency explicitly and return unresolved
cases for a decision before activation. Do not substitute unapproved new holds
or relax ownership checks to make the inventory appear complete.

## Concurrency and evidence

Under Path2A, existing legacy lifetime leases remain; same-keystore inspections
can contend with a running service. Under Path2B, only the separately accepted
genuine readers gain concurrent access; their snapshot/consistency limits must
be stated. Neither changes writer serialization. Potential 2C is a separate
unapproved ADR-005 amendment and adds no lease exemption here. Q3 recommends
against it now because per-action locking does not refresh stale in-memory
KEL/key state. Separate witness keystores and future pending/resume command
services do not authorize migration or change the approved finite budget.

In addition to the unchanged W-9 P2 criteria, test the accepted escrow/witness
profiles' actual physical paths, rejection order before stores/config/listeners,
owned-versus-borrowed cleanup and old-data preservation under both scratch roots.
Verify TEL query history and mailbox continuation, not only path strings or exit
zero. Record unsupported/mixed/custom-head/old-writer cases honestly. Run the
original P1 and full CLI regressions on the assigned integrated commit; no test
is claimed by this documentation draft.
