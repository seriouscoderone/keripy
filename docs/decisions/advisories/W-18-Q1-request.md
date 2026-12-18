# Consultation Request

- **Correlation:** `W-18/Q1` (W-6/G16; advisor #1192 and its response memo)
- **Requester:** architect
- **Blocking:** final treatment of case b-prime only; already-approved ADR-003 conflicts can proceed.
- **Objective:** move invalid fresh-init authentication before writes while preserving accepted credentials, derivation and existing-target behavior.
- **Question:** Is your human reservation for b-prime limited to blanket rejection of `aeid` without `seed`, or does it include a pure check that preserves every matching aeid+passcode case and only moves the library's existing authentication rejection before creation? Confirm the exact public no-store verification API and creation/existing distinction below.
- **Environment:** keripy baseline `c8c1870c`, Python 3.14.7, hio 0.7.21, lmdb 2.3.0; W-6 mutable attempt 9 is not the source authority.

## Evidence and existing authority

- [G16 response](/Users/seriouscoderone/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/W-6-G16-advisor-response.md): valid b-prime matches are accepted; mismatches fail after persistence; Manager ignores the supplied aeid on an existing store.
- [ADR-003:83–125](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-003-secret-hygiene.md:83), approved W-3 `22abf847` / human #211: seed requires explicit aeid and conflicts with any passcode source; nopasscode conflicts with passcode/seed; derivation distinctions must be preserved. A complete seed-credential path or restriction needs approval before that mode is promoted.
- [P2 criterion 9](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/work-packets/W-3/P2-execution.md): pre-write H12, credential conflicts and unavailable-input guards.
- [Init](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/commands/init.py:83): asks for bran even with a complete seed+aeid credential; then passes seed/aeid/bran into Habery. The leaf is outside current W-6 ownership.

## Proposed interpretation to verify

1. Preserve valid **fresh** aeid+passcode/no-seed input within the already-approved ADR-003 guards. No blanket aeid-only refusal and no change of first21/tier/temp/normalization semantics. A well-formed mismatch remains authentication/4, moved before effects; malformed input is usage/2 and absent required credentials are input-required/8. No secret or derived identifier is echoed.
2. Use only the same public pure constructors/verification APIs already used by Habery/Manager. Independent source inspection confirms `Encrypter(verkey=aeid).verifySeed(seed)` compares converted public material and can accept distinct Ed25519 verifier encodings of the same key. Literal equality against a derived verifier string would therefore be stricter than Manager. Please confirm this exact public predicate for a selected seed or the seed derived by the existing Habery passcode branch. No copied private-row initialization, opener-based validation, new derivation, or additional algorithm restriction is proposed.
3. Limit a check against the **supplied initialization aeid** to actual new creation after the exclusive-state recheck. Do not reject an existing-encrypted-store invocation merely because Manager ignores a redundant supplied aeid; authenticate against its actual stored state using that leaf's established derivation. Existing empty-aeid stores take the `updateAeid` branch instead: please confirm that seed+aeid does not bypass the existing H11/library-fix gate on unencrypted-to-encrypted transitions. No such transition is proposed here.
4. A valid seed+aeid credential must not be converted into a fake bran or a forged nopasscode flag to evade the legacy prompt. Identify the exact prompt seam and distinguish correcting that ignored-input prompt from promoting a new seed-opening mode. Supervisor must route any unowned leaf edit; no complete seed-opening path is authorized by this question.

## Options considered

- Preserve valid b-prime cases with a no-store compatibility check that mirrors accepted library behavior; preferred if within existing admission authority.
- Blanket reject aeid without seed; not selected, since it rejects working matching cases and is human-reserved.
- Let Habery reject after creating stores; incompatible with pre-effect admission.

## Requested output

Clarify the reserved-decision boundary, exact pure API calls and tier/temp inputs, fresh-versus-existing applicability, and the seed prompt seam. Provide source-grounded expected outcomes, not a new policy or scope approval. Root will independently validate only pure APIs with ephemeral material and boolean-only output before submitting a concrete clarification for independent review.
