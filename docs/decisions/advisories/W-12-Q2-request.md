# Consultation Request — W-12/Q2

- **Requester:** architect
- **Blocking:** Yes for ADR-009's witness scope; escrow base/close remains independently scoped.
- **Basis:** Q1 answers ownership as a proposed Habery policy and escalates existing data. No code or migration approval is delegated.

Please resolve these implementation-contract gaps with source anchors and
scratch-only evidence. Keep Q1 as an immutable snapshot; answer in a new memo.

1. **Mailbox identity/transition:** should default Mailboxer also use `hby.name/hby.base`? Specify what happens to existing `mbx/<base>/<alias>` data, injected `mbx` ownership, unknown/mixed owners, a populated new destination, and multiple aliases in one Habery. Registry repair alone cannot claim the witness graph is isolated.
2. **Injected Reger lifetime:** Q1 proposes `reger=None` with caller-owned close. Existing setupWitness wraps Reger in BaserDoer, which may close it. Specify the default-owned versus injected-borrowed graph, duplicate-environment avoidance for two aliases, and cleanup on setup failure before doers are returned. Preserve caller-provided objects rather than silently replacing or closing them.
3. **Startup check location:** runWitness opens Keeper/Habery before setupWitness, and setupWitness may create a Hab before Reger. Define exactly which effects the legacy-store guard precedes; do not claim zero writes to all stores if parent construction already wrote. What safe noncreating readonly inventory can count every old table without Filer's missing-path creation race or root fallback after admission?
4. **Transition completeness:** old nonempty data requires a visible stop under Q1. That is an operational interruption until a verified transfer exists. To meet repair-first before W-6 activation, identify the separate transfer work and exact preconditions instead of claiming only the demos are held after a path edit. No automatic move, merge, delete, empty replacement or protocol-version conversion.
5. **Transfer fidelity:** Q1 says replay changes first-seen times and omits escrows, yet asks a verified copy to validate anchors against the new Baser. Distinguish physical snapshot copy from semantic replay/projection. State how accepted history, first-seen data, backer signatures, pending/unverified rows and any unexpected credentials are preserved or reported. A populated issuer destination must not be silently merged. Specify what can be proved now versus what needs its own approved tool/design; no raw credential/message bodies in diagnostics.
6. **Library/API impact:** explicitly identify the multi-alias same-Habery behavior change and public setupWitness callers within keripy/weboftrust/keri-foundation only. Path changes affect direct consumers without CLI-only warnings. No outside-organization compatibility example, live configuration or deployed-state inference.

Supervisor's no-more-popup direction stands. The later reviewed decision page
will quote board516 exactly and offer routing-only Path2A versus concurrent
readonly inspection Path2B. Neither is a writer-lifetime exemption or authorization
for concurrent mutations; no completion of the clipped sentence is inferred.
