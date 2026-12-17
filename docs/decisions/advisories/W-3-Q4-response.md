# Advisory Response (`advisor-keri`)

- **Correlation:** `W-3/Q4` (board seq 119)
- **Disposition:** `answered`, with two defects to `escalate` (H-12 and H-11)
- **Decision Owner:** architect for transport; human for any derivation change or repair
- **Pins:** keripy `c8c1870c60744d505eba82602c83cb4796085f31`, hio 0.7.21, Python 3.14.7. Paths are under `src/keri/`. IDs such as D1 are checks in `W-3-Q4-repro.py`.

## Recommendation

**Use option 1.** Your framing rule (remove one final LF or CRLF, change nothing else) is compatible with every slot. Keep each command's derivation as it is, and do not unify them without human approval.

**Two defects matter more than normalization:**

1. **H-12: a passcode supplied for an unencrypted keystore damages it.** One read command (`kli aid`) was enough, with the passcode coming only from `KLI_KEYSTORE_PASSCODE`. The store is marked encrypted while its private keys stay in plaintext. Signing and rotation then fail with and without the passcode (D1, D2). **ADR-003 should require a guard before it extends the environment fallback to more commands**, because that exposes more commands to this.
2. **H-11: `kli passcode set` and `kli passcode remove` never run.** Both exit with `ERR: 'args'` and leave the store unchanged (S1). For `set`, this hides a lockout bug: **do not fix its dispatch without also deciding its derivation** (S2-S4).

### Required guard for H-12

Before any writable open, read `aeid` from the keystore read-only:

| Stored `aeid` | Passcode given? | Action |
|---|---|---|
| Set | No | `INPUT_REQUIRED`/8 |
| Set | Yes | Open as today |
| Empty | No | Open as today |
| Empty | Yes, explicit | Refuse before opening, usage/2 |
| Empty | Yes, environment only | Refuse, or ignore it with a warning. Never pass it on |
| Missing | Any | Not found, or first-time creation |

This is a CLI-only fix. I recommend refusing in both "empty" cases, because silently ignoring a passcode can hide that the store is unencrypted.

### What each slot does today

| Slot | Hyphens | Length used | Final newline |
|---|---|---|---|
| Passcode, opening a store (`setupHby`) | Removed | First 21 characters after removal | Harmless (N2) |
| Passcode, `init` | **Kept** | First 21 | Same rule |
| Passcode, first `witness start` on a new store | **Kept** | First 21 | Same rule |
| New passcode, `passcode set` | Kept | First **22**, no `A` prefix | Currently unreachable |
| `--salt`, `--seed` | **Data; never remove** (K3) | Full CESR value | Harmless for a salt (K3) |

Removing the final newline cannot select a different key. A newline within the first 21 characters is already an error, and later characters are ignored.

### Candidate decisions

| Discrepancy | Effect today | Recommendation |
|---|---|---|
| `init` keeps hyphens; opening removes them | A store created with a hyphen in the first 21 characters cannot be opened by `kli` using the same passcode (N3) | Reject such a passcode at `init`, before any write. No key derivation changes. Needs approval as a UX change |
| Stores already created that way | Only the library opens them, with the exact text (N4) | Separate recovery decision. Do not retry variants silently |
| `passcode set` derivation | A normal 21-character passcode fails (S2). With 22 characters starting `B`, it reports success and neither passcode opens the store (S3). Starting `A`, only the text without the `A` works (S4) | Use the same derivation as opening, with a test that the new passcode reopens the store. Needs human approval |
| `init --nopasscode` with the environment variable set | Creates an **encrypted** store (D3) | Make the flag win, or report a conflict. Human decision |
| Explicit `--passcode ""` | Overrides the environment and means "none" (D4) | ADR-003 rejects empty sources, so list this as a behaviour change |
| Characters after the 21st | Ignored (N1) | Keep. Optionally warn without giving the length |

Implement these in CLI adapters. None needs a change to `habbing.py` or `keeping.py`. A library fix for H-12 would also be sensible and is human-reserved.

### Additions for ADR-003

- **Exception text really does leak passcodes.** An invalid character makes the error print the passcode's first 21 characters (N5). This supports your fixed-template rule.
- **Validate before opening.** A short passcode fails after the store directories exist (N6). Check at least 21 characters after the command's own hyphen rule, and the CESR Base64 alphabet. `+` was accepted in one probe, so rejecting it would be a behaviour change.
- **`--seed` is an `init`-only slot.** With `--passcode` and no `--aeid`, `init` fails and leaves an unencrypted store behind (K1). With `--aeid`, it creates an encrypted store that the passcode-based commands cannot open (K2). Require `--aeid` with `--seed`, and reject `--seed` combined with a passcode from any source, including the environment.
- `KLI_SALT` and `KLI_SEED` are new environment inputs. An inherited `KLI_SALT` would also switch `init` from `randy` to `salty` keys, because the presence of a salt selects the algorithm.

## Evidence & Provenance Basis (Rule 36)

**Documented `[code]`**
- `cli/common/existing.py:46-50`: removes hyphens before every open attempt, including retries.
- `app/habbing.py:262-271`: requires 21 characters, then uses `Salt_128 + 'A' + bran[:21]`.
- `cli/commands/init.py:78-96`, `113`: passes the passcode unchanged. `101-102`: salt presence selects the algorithm.
- `cli/commands/witness/start.py:127-128`: direct `Habery` on first run.
- `cli/commands/passcode/set.py:60`: `Salt_128 + newpasscode[:22]`.
- `cli/commands/passcode/set.py:22`, `remove.py:20`: the parser calls the generator function directly instead of the `handler` defined below it.
- `app/keeping.py:773-774`: an empty `aeid` triggers `updateAeid`. `821-838`: the root salt is always rewritten, but keys are re-encrypted only `if self.decrypter`, which an unencrypted store lacks.
- `core/coring.py:1419`: the error text includes the material.

**Reproduced `[code]`**: all checks pass. N, D, S1 and K2 used the real `kli`. S2-S5 called the command bodies directly, because S1 prevents reaching them. The `remove` body works once reached (S5).

**Inferred / Unknown**
- A damaged H-12 store looks repairable, because the keys remain in plaintext and the passcode still decrypts the salt. Not tested. Do not document a repair without a library-level test.
- How many real stores are affected is unknown.
- First-run `witness start` was read, not run.

## Spec-vs-`keripy` Gaps (Rule 37)

- None. Passcode handling is a local keystore matter in keripy; I did not look for a spec rule on it.

## Alternatives & Tradeoffs

- **Option 2, one normalization everywhere:** simpler, but removing hyphens at `init` changes the key for the same input, and any change to opening could lock out existing stores.
- **Keep `passcode set` unavailable for now:** safe, and better than a dispatch-only fix.

## Pitfalls & KERI Invariants

- Do not print a passcode's length, prefix or digest.
- Test every passcode change by closing the store and reopening it with the new value.

## Minimal Validation Procedure

```sh
# <python> = an environment with keri @ c8c1870c. Throwaway HOME and test constants only; about 1-2 minutes.
DYLD_FALLBACK_LIBRARY_PATH=/opt/homebrew/lib <python> \
  /Users/seriouscoderone/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/W-3-Q4-repro.py
# Expect only PASS lines, then: ALL PASS
```

## Risk If Wrong

A wrong normalization selects a different key and locks the user out. Without the H-12 guard, setting one environment variable and running a read command can disable an identifier whose keys are still stored in plaintext.
