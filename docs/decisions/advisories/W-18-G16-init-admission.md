# W-18 — G16 init credential admission clarification

Status: proposed clarification within approved ADR-003/P2 criterion9, plus the expressly identified supplemental fresh-flag rule below; independent exact-SHA review pending. This document grants no W-6 runtime acceptance or unowned leaf edit.

Source pin: keripy `c8c1870c60744d505eba82602c83cb4796085f31`; Python3.14.7 / hio0.7.21. Runtime implementation comparisons below identify their exact SHA; the pinned library source remains the authority for derivation behavior. [ADR-003](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-003-secret-hygiene.md:83), approved W-3 `22abf847` / human #211, remains the contract. [Request](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-18-Q1-request.md), [advisor response](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-18-Q1-response.md) and [empty-aeid addendum](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-18-Q1-addendum.md) record the consultation. The reservation in the earlier G16 memo applied to a blanket rejection of aeid-without-seed, not to preserving valid matches while moving inevitable failures before writes.

## Decision and boundaries

Use the same public authentication predicate as Manager, before any writable init open. Preserve valid aeid+passcode/no-seed cases permitted by the already-approved guards. Do not blanket-refuse that working combination, change derivation, invent a stricter alphabet/algorithm rule, or validate by constructing a store. A well-formed mismatch that Manager already rejects becomes a fixed authentication/4 failure before creation; it is not a new working-input restriction. This is within existing admission authority and needs no repeat human question.

The selected credential, actual operation mode and target state must be frozen and revalidated under the exclusive lease before writable setup. Apply the original shared budget/cancellation before and after pure checks. Resolve required inputs before HIO/writable work; a later legacy prompt must not introduce a credential that bypasses H12. A synchronous stretch may consume the budget; it must not reset it or authorize writes after an observed stop.

These remain separate reserved decisions: blanket rejection of working aeid-only/passcode cases; residue deletion/re-init/recovery; enabling unencrypted-to-encrypted conversion; changed derivation/normalization; or promoting seed opening for other commands. None is selected here. H11 and the seed-mode gate in ADR-003:110–125 remain in force.

## The exact public predicate

[Habery.setup:262–271](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/app/habbing.py:262) derives a seed only when bran exists and seed does not. It uses the first21 **characters**, the existing `MtrDex.Salt_128 + 'A'` prefix, empty signer derivation path, and `.signer(transferable=False, tier=tier, temp=temp)`. Init passes `tier=None`; retain that actual input and its library-default resolution. Keep init's raw passcode treatment, subject to the already-approved creation guards; do not substitute the existing-open adapter's hyphen stripping or hidden normalization variants.

The compatibility check is:

```python
Encrypter(verkey=effective_aeid).verifySeed(effective_seed)
```

This is [Manager's public predicate](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/app/keeping.py:810), implemented by [Encrypter](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/core/signing.py:771). It compares converted public encryption material. **Do not compare literal AEID strings to `signer.verfer.qb64`:** both supported Ed25519 verifier encodings of the same public key are accepted by Manager. Literal equality would reject a working case. Malformed inputs can raise while parsing; never reflect exception text or credential/derived values.

For a selected seed, use that complete credential; for the passcode path use precisely the existing Habery derivation above. This authorizes public constructor/verification calls, not a copy of private Manager initialization or re-encryption logic. Whole-input framing/complete-CESR rules remain ADR-003's; this clarification does not add an independent algorithm whitelist or stricter accepted alphabet. Derive only transient material needed for verification, return Boolean/error state, and emit neither seed nor derived verifier/digest. No memory-erasure guarantee is implied for immutable Python objects.

## State and mode determine which AEID is effective

| Actual target | Pre-effect rule |
|---|---|
| New persistent target, no existing store | Validate supplied aeid against the selected seed or the exact passcode-derived seed. Passcode-only creation derives its own aeid as before. Keep matching b-prime cases. |
| Existing store with **nonempty stored aeid** | Manager ignores the supplied initialization aeid at `keeping.py:775–781` and authenticates against the stored aeid. Do not apply the fresh-target equality/format check to the ignored supplied argument. Use the init leaf's established credential derivation and retain separately approved input guards. |
| Existing store with **empty or absent aeid**, including residue from an earlier failed init | H12 refuses selected authentication credentials—passcode or seed—before Habery, even if a seed+aeid pair verifies. Manager otherwise takes `updateAeid` and can pin an encrypted marker while private rows remain plaintext. A salt by itself is not an authentication credential. No auto-clear/recovery or conversion is authorized. |
| Fresh init in truthy temporary mode | Fresh Keeper/Baser/default Configer/Reger objects use unique temporary paths; a permanent same-name keystore is not this target and its aeid must not drive H12. Preserve the actual legacy temp value/truthiness. A separately supplied custom Configer is still persistent and belongs in G09's resource claims. |

The distinction is not merely directory existence: the current stored aeid selects Manager's branch. H12's creation exemption still requires the actual new target, and all state-dependent decisions must be checked again after waiting for the lease. Residue with empty aeid is existing state, not permission to recreate it.

The temporary-mode statement is source-based, not a store experiment: [init.py:40/77/113–114](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/commands/init.py:40) takes a value, not a Boolean switch; `"false"` is truthy. [Habery](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/app/habbing.py:172) and [Regery](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/vdr/credentialing.py:60) pass it to fresh stores; hio0.7.21 [Filer](/Users/seriouscoderone/code/KERI/keripy-wt-core/.venv/lib/python3.14/site-packages/hio/base/filing.py:295) uses `mkdtemp`. Do not reparse that string as Boolean false. This does not describe arbitrary `reopen(reuse=True)` on an existing object. [Init's custom Configer:105–111](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/commands/init.py:105) explicitly uses `temp=False`.

## Intake outcomes using existing categories

| Input/condition | Outcome before effects |
|---|---|
| Selected seed without explicit aeid; seed plus any selected passcode source; nopasscode plus selected passcode/seed | Existing usage/2 guards from ADR-003:109–116. Source presence matters, including environment/empty selections; no selected-source fallback. |
| Fresh nonempty aeid+nopasscode without a credential | **Proposed supplemental rule:** `INVALID_ARGUMENT`/usage2 before creation for contradictory encryption intent. This combination is outside ADR-003's enumerated guards; usage2 is proposed here, not claimed as an existing Phase0 classification. |
| Complete well-formed credential does not authenticate effective aeid | `KEYSTORE_AUTH_FAILED`/authentication4 with a fixed redacted public template; no reflected value. |
| Malformed/short credential material | Usage/2 through existing fixed input-error codes and the same public constructors, preserving approved normalization distinctions. |
| Required authentication input absent in noninteractive/closed-stdin mode | `INPUT_REQUIRED`/8 before prompts, HIO or writable opens. Explicit selected-source EOF/empty content still follows source framing, rather than becoming an implicit prompt. |
| Existing empty-aeid target plus selected authentication credential | `PASSPHRASE_NOT_APPLICABLE`/usage2 before writable open. Seed is not a bypass. |
| Fresh matching aeid+passcode or aeid+seed pair within the approved guards | Admit that credential relationship; the other budget/resource/confirmation gates still apply. |

The supplemental fresh-flag row is an explicit extension beyond ADR-003's listed cases. At :86–92, empty/set aeid refers to an **existing stored marker**; set stored aeid without a supported credential remains input-required/8. At :114–116, nopasscode conflicts with selected passcode/seed sources, not aeid alone. Neither paragraph assigns the fresh nonempty aeid+nopasscode case. The usage2 proposal therefore relies on neither paragraph as prior approval and is submitted for independent review as an addition. A fresh well-formed nonempty aeid without seed/passcode already fails in `Manager.updateAeid` at `keeping.py:806–812`, after stores open; the proposed rule classifies that failing flag combination before effects. It preserves valid aeid+passcode matches and changes no working credential mode, derivation, semantic exit table, or error schema. The pure matching precheck's existing authority in the Decision section does not extend by implication to this added row.

Reuse existing stable error classes/codes and fixed templates; do not modify the four P1 types or error schema. Interactive required input remains bounded and must be resolved in an admissible mode before effects. No extra secret/derived identifier is projected, logged, or included in remediation.

## The narrow unowned init prompt seam

[init.py:83–92](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/commands/init.py:83) asks for bran whenever nopasscode is false and bran is absent, even with a complete selected seed+aeid credential. Habery then ignores bran when seed exists. Leaving that ask in place makes the valid seed path request an input that ADR-003 forbids combining with it.

Supervisor must route a narrow correction to that leaf so a complete admitted seed credential skips the ignored passcode prompt. Current W-6 ownership does not include init.py. The scope is the prompt condition/call-through and focused validation, with existing flags/default return behavior and unrelated direct callers preserved. Keep new tests in already owned files where possible; modifying another protected test requires explicit ownership. Do not fake a bran, set nopasscode, duplicate the initializer elsewhere, or silently implement the leaf during W-18.

Correcting an ignored-input prompt does not give another command a seed credential, open seed-created stores through passcode adapters, or promote that mode in capabilities. The ADR-003:110–112 limitation remains explicit. No new seed-opening service or blanket seed refusal is selected. A broader proposal needs its own scope/approval.

## Independent primitive verification

[Script](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-18-pure-verification.py) and [Boolean/count results](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-18-pure-verification.json) ran with Python3.14.7 and source bytes checked against the pin. The script extracts only Habery's pure passcode branch and calls public Salter/Signer/Verfer/Encrypter APIs using ephemeral material. It writes no credential/derived key/digest to output.

Reproduce the isolated primitive check with the existing pinned core environment:

```sh
DYLD_FALLBACK_LIBRARY_PATH=/opt/homebrew/lib PYTHONDONTWRITEBYTECODE=1 \
  /Users/seriouscoderone/code/KERI/keripy-wt-core/.venv/bin/python \
  /Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-18-pure-verification.py
```

- Six matching verifier-encoding cases authenticate; three mismatches are rejected by the public predicate.
- Six supplied-AEID cases remain unchanged by the pinned branch, including the alternate accepted verifier encoding that defeats literal string equality.
- Three default-tier cases agree with the current public default; temporary mode changes the credential; raw `"false"` behaves like truthy temporary mode.
- Guard counts: zero Filer constructions, zero LMDB opens, zero socket operations. No Habery/Manager instance or protocol store was constructed.
- A first guarded import blocked HIO's local syslog socket initialization. The successful isolated run uses a passive standard-logging handler for those three import initializers, with crypto APIs unchanged. No messages were suppressed or library stream output observed. Store/network guards stayed active. This is **not** a claim of effect-free cold imports in production.

These checks establish primitive compatibility only. They do not test init, existing-store opening, H12 races, lifecycle closure, CLI exit rendering, or W-6 acceptance. Advisor's empty-aeid seed-conversion addendum is explicitly source-inferred, not a new independent store repro.

The advisor response and addendum are byte-identical snapshots of the team artifacts. Their SHA256 values are respectively `763333ee39575f20470b33d2f6e0c7abb8187bd856ff3c21bb85c3cb6ebfa4ba` and `d867dc57d5b507320c1b7167480db26a2344b441c651f8a0003881168eb1a5ff`. The original memos' reference to the guarded private-row loop at line822 is imprecise: [the pinned guard is at keeping.py:826](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/app/keeping.py:826). The snapshots are preserved unchanged.

## W-6 validation and authority still required

Historical source comparison while drafting, against superseded W-6 `5b90c0eb8e975dce39dc66036d36ab7e07652102` (not runtime verification): [kli.py:646–660](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/kli.py:646) passes name/base to the guard; [read_aeid:215–225](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/services/storage.py:215) opens a Keeper through [ReadSession.open:133–142](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/services/storage.py:133), whose constructor uses `temp=False` at line137. This chain observes the persistent target even for fresh temporary init. At that superseded SHA, the guard also translates empty-aeid seed refusal away from `PASSPHRASE_NOT_APPLICABLE`, then blanket-refuses a selected seed when stored aeid is nonempty. The last branch overextends advisor #1206, whose refusal applies to **empty** stored aeid. The later approved W-6 `d8ba23da2922ae063ada88dfb1d09c0a5f1034bc` narrowed the seed refusal and preserved `PASSPHRASE_NOT_APPLICABLE`; those two historical findings are not current claims against that SHA. The read still returns None both for a missing store and for an existing store with an absent aeid key; [the creating exemption](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/common/secrets.py:193) cannot distinguish failed-init residue. The supplied-aeid public verification and the unowned leaf prompt correction are also outstanding. These source findings do not change the independent W-6 disposition; further implementation requires its own scoped item.

After the scoped implementation, exercise the actual intake/leaf chain with every rejected row poisoned before prompt/HIO/store construction. Use controlled real stores for fresh matching cases, existing encrypted supplied-aeid-ignored cases, existing empty-aeid passcode/seed rejection, residue, post-lease H12 revalidation and temporary-mode target selection. Force all primary/alternate heads and HOME under scratch, including the persistent custom Configer; no live stores/network are required. Test seed+aeid with closed stdin and a poisoned passcode prompt, both accepted verifier encodings, mismatch, malformed input, source variants and actual temp values. Report categories, no-data-directory evidence and redaction; do not expose the fixtures.

Only a reviewed clarification plus Supervisor's concrete ownership allocation can authorize an unowned leaf correction. W-6 remains independently approved at `d8ba23da2922ae063ada88dfb1d09c0a5f1034bc`; this document does not reopen that disposition or treat it as clearance of the outstanding W-18 cases. Further implementation needs independent exact-SHA review. W-17 remains audit input; W-12 stays parked; H11, residue recovery, library re-encryption and new credential-mode promotion are not approved by this document.
