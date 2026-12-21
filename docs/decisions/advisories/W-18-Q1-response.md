# W-18/Q1 — b′ boundary, pure verification API, fresh vs existing, seed prompt seam (advisor-keri)

**Correlation:** W-18/Q1 (re #1200; follows W-6/G16 #1192). **Disposition:** answered. **Decision owner:** architect (clarification within ADR-003/P2-9); supervisor (routing the `init.py` leaf seam); human only for a blanket aeid-without-seed refusal or a residue-recovery policy.
**Pins:** keripy `c8c1870c` (venv `habbing.py`/`keeping.py` byte-identical to the pin; `signing.py` read from `git show c8c1870c`), hio 0.7.21, Python 3.14. Repro: `W-18-Q1-repro.py` (ephemeral material, boolean output only).

## 1. Reserved boundary — narrower than my G16 wording suggested
My "human-reserved" applied **only** to option (2), a blanket refusal of `--aeid` without `--seed`, which rejects inputs that work today. Option (1) is different:
- it keeps every case Habery accepts;
- it refuses only well-formed mismatches, which Habery rejects anyway with AuthError, and moves that rejection before any write.

That changes only the timing and the reported category of an input that already fails. So (1) sits inside the pre-write admission authority (ADR-003 H-12 paragraph, P2 criterion 9) **provided** the exit category comes from the already-approved table. [architect] confirms the mapping. Not a new human decision. [code + Inferred]

## 2. Exact pure API (all `[code, Documented]`, behaviour `[Reproduced]`)
Mirror `habbing.py:262-271` and `keeping.py:806-812`, nothing else:
```
seed  = selected --seed qb64                        # seed path (requires aeid, ADR-003:109)
      | Salter(qb64=MtrDex.Salt_128 + 'A' + bran[:21])
          .signer(transferable=False, tier=<same tier Habery gets>, temp=<same temp object Habery gets>).qb64
ok    = Encrypter(verkey=aeid).verifySeed(seed)      # signing.py:771-809, Manager uses exactly this
```
- **tier:** `init.py` passes none, so `tier=None`, which resolves to `Salter.Tier` (`signing.py:418`, `:437`). Do not substitute a constant.
- **temp:** changes the derived key (Reproduced: the temp=True and temp=False aeids differ, and cross-verify is False). `--temp` takes a **string** (`init.py:40`, no `type`/`action`), so `"false"` is truthy. Pass the same object Habery receives, not a re-parsed bool.
- **bran:** raw `bran[:21]` with hyphens kept (init path, ADR-003:103-105). Not the hyphen-stripped existing-open path. Length < 21 raises ValueError in Habery **after** the store opens, so refuse it pre-store (usage/2).
- **malformed aeid:** `Encrypter(verkey=…)` raises on bad qb64 or a non-Ed25519 code (`:780-784`). That is malformed input (usage/2), not an authentication failure.
- **No new derivation, no opener:** `verifySeed` only uses `Signer(qb64b=seed).raw` (`:806-809`), so the `transferable` value used for derivation does not matter. Both calls are pure (argon2 CPU only, no I/O). Output stays boolean; echo neither seed nor aeid.

## 3. Fresh vs existing — key on the **stored aeid**, not on directory existence
Manager treats "never initialized" as `not self.aeid` (`keeping.py:773`), not "store absent". Read the stored aeid through ADR-005's non-creating readonly path. Three cases:

| Target state | Library behaviour | Check |
|---|---|---|
| No store | Creates it, then verifies seed against **supplied/derived** aeid | `verifySeed(supplied aeid or, if none, nothing to check — passcode-only derives its own)`; mismatch → auth category, pre-write. Matching b′ accepted (Reproduced). |
| Store with non-empty aeid | Supplied `--aeid` **ignored**; seed verified against **stored** aeid (`:775-781`) | Verify against the stored aeid. Do **not** reject only because the supplied aeid differs (Reproduced: it is ignored today). |
| Store with empty/absent aeid (unencrypted, **or residue from a failed init**) | Takes the "never initialized" branch: sets aeid and leaves `pris`/`prms` plaintext (`:822` `if self.decrypter` is False). This is the W-3/Q4 hazard (Reproduced: aeid becomes set). | H-12 `PASSPHRASE_NOT_APPLICABLE` before Habery, as already approved. |

Credential distinction to retain on existing init: authenticate with the **init** derivation (raw `bran[:21]`, init's tier/temp), not the existing-open adapter's hyphen-stripping derivation (ADR-003:98-105).

**Gap to surface (human-reserved if acted on):** a residue store left by a pre-W-6 failed init (root salt persisted, aeid absent, see G16 memo) falls in the third row. H-12 will then refuse a retry with the correct passcode. Recovery (delete or re-init) is a separate decision. Do not auto-clear it.

## 4. Seed prompt seam
- **Seam:** `init.py:83` `if not args.nopasscode and not bran:` prompts even when `--seed` is given, although `habbing.py:262` then ignores bran whenever a seed exists.
- **Effect under ADR-003:** seed+aeid conflicts with any passcode source (`:109-110`) and with `--nopasscode` (`:114`). Leaving this leaf unchanged makes seed+aeid init unusable: it either fails as non-interactive or demands a passcode that ADR-003 then treats as a conflict.
- **Correction:** do not prompt when a complete seed credential (seed + aeid) is selected. This removes an ignored-input prompt. It is **not** promotion of a seed-opening mode: no other command gains seed input, and the ADR-003:110-112 restriction (passcode-only adapters cannot open seed stores) stays.
- **Do not** synthesize a fake bran or set `nopasscode` to dodge the prompt. Either one would pass a conflicting input to Habery.
- **Ownership:** this is an `init.py` leaf edit outside W-6 ownership, so supervisor routing is needed.

## Risk if wrong
- Mirroring tier/temp wrongly: the check disagrees with Habery, either refusing valid passcodes or admitting ones that then fail after writing.
- Keying "fresh" on directory existence: the existing-unencrypted conversion hazard returns.
