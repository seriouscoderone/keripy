# Advisory Response (`advisor-keri`): addendum to W-3/Q4

- **Correlation:** `W-3/Q4a` (board seq 150)
- **Disposition:** `answered`; the library change needs human approval
- **Decision Owner:** human (H-11, H-12); architect for the CLI gate
- **Pins:** keripy `c8c1870c60744d505eba82602c83cb4796085f31`, Python 3.14.7. Paths are under `src/keri/`. T1-T5 are checks in `W-3-Q4a-repro.py`.

## Recommendation

**Your narrower limit is correct.** Gate each passcode transition on the stored `aeid`:

| Transition on an existing store | Result today | Policy |
|---|---|---|
| Unencrypted to encrypted | **Unsafe even with the correct derivation** (T1) | Refuse before any writable open, until a library fix is approved |
| Encrypted to encrypted | Works with the correct derivation (T2) | CLI path, once H-11's derivation is approved |
| Encrypted to unencrypted | Works (T3) | CLI path, once dispatch is fixed; needs explicit confirmation |
| New store created with a passcode | Works | No change |

**Correction to my W-3/Q4 memo.** It says none of the candidate decisions needs a change to `keeping.py`. That is wrong for `passcode set` on an unencrypted store. The H-12 guard itself remains CLI-only. I left the Q4 memo unedited because its hash may already be recorded; cite this addendum with it.

**Candidate library change (T5):** in `Manager.updateAeid`, when there is no current decrypter and a new `aeid` is given, also encrypt the existing plaintext per-identifier salts and private keys. An in-memory version worked for both `randy` and `salty` stores. It is a feasibility test, not a reviewed patch.

That change would also make H-12 encrypt the store properly. A mistaken environment variable would then silently encrypt it, so **keep the H-12 guard even after a library fix**.

## Evidence & Provenance Basis (Rule 36)

**Documented `[code]`**
- `app/keeping.py:821-822`: the root salt is always rewritten. `826-838`: per-identifier salts and private keys are rewritten only `if self.decrypter`. `840`: `aeid` is set regardless.

**Reproduced `[code]`**
- T1-T3 and T5 used `randy` and `salty` stores, each with two rotated identifiers with two signing keys. "Works" means: closed, reopened, signed, rotated twice, and created a new identifier.
- T2 also confirmed that the old passcode no longer opens the store.
- T4: the real `passcode set` body prints "Passcode reset and keystore re-encrypted." on an unencrypted store, which is then unusable.

**Inferred / Unknown**
- Re-encryption makes many separate writes and sets `aeid` last, so a crash or Ctrl-C partway could leave a mix of old and new encryption. Not tested. Hold the writer lock, defer signals as for rotation, and require a backup or an approved atomic version.
- Group identifiers and repair of already damaged stores were not tested.

## Spec-vs-`keripy` Gaps (Rule 37)

- None identified. This is local keystore behaviour.

## Alternatives & Tradeoffs

- **Re-encrypt keys from the CLI:** possible, but it patches keystore internals and bypasses the human-reserved boundary. Not recommended.
- **Create a new encrypted store instead:** safe for new identifiers, but does not move existing ones.

## Pitfalls & KERI Invariants

- Do not trust the success message. Verify that no plaintext keys remain, then reopen with the new passcode and sign.

## Minimal Validation Procedure

```sh
# <python> = an environment with keri @ c8c1870c. Throwaway HOME and test constants only.
DYLD_FALLBACK_LIBRARY_PATH=/opt/homebrew/lib <python> \
  /Users/seriouscoderone/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/W-3-Q4a-repro.py
# Expect only PASS lines, then: ALL PASS
```

## Risk If Wrong

A user who asks to add a passcode is told it worked, while their private keys stay in plaintext and their identifiers stop signing.
