# Advisory Response (`advisor-keri`)

- **Correlation:** `W-3/Q3` (board seq 114)
- **Disposition:** `answered`, with one item to `escalate`: the v2-by-default policy cannot hold for credentials at this pin.
- **Decision Owner:** architect for the boundary; human for the version policy and library work
- **Pins:** keripy `c8c1870c60744d505eba82602c83cb4796085f31`, hio 0.7.21, lmdb 2.3.0, Python 3.14.7, keri-bible `71fca938cd39c9af61bc3b0e51095351b85493ed`. Paths are under `src/keri/` unless noted. IDs such as P1 are checks in `W-3-repro.py`.

## Recommendation

**Option 1 is sufficient.** A service layer in `keri.cli.services` needs no new library module. The library does not import `keri.cli` today.

**Escalate before freezing the version policy:** an identifier created with today's v2 default **cannot create a credential registry**. `kli vc registry incept` fails with `Invalid packet type (ilk) = vcp` and exit 255. The same command works for an identifier created with `--version 1.0`.

### Service boundary rules

1. **Do not reuse `cli/common/existing.py`.** It prints, prompts and calls `sys.exit`. Services need their own typed opener.
2. **Redirect stdout while services run.** The library prints from `db`, `app` and `vdr`, for example `app/agenting.py:115` and `vdr/credentialing.py:594`. That would corrupt JSON output. Redirecting to stderr in the adapter needs no library change.
3. **Importing `keri.cli.services` loads the parser stack**, because `cli/__init__.py` imports `main` (V4). Direct callers still never parse arguments. Making the package `__init__` files lazy is a CLI-only change if you want a clean import.
4. **Validate versions by membership.** `parseVersion` accepts only `1.0` and `2.0`, but the inception options file is converted with a bare `Versionage(*value)`, which accepts `[9, 9]` (V1). Services should take a `Versionage` and check it is `Vrsn_1_0` or `Vrsn_2_0`.

### Version policy wording

Replace "new requests emit v2" with a per-message rule:

| Message | At this pin | Policy |
|---|---|---|
| Key events | v2 default, v1 on request | Emit v2; keep v1 as a named choice |
| Existing signed events | Version is permanent | Never re-render |
| Registry and credential TEL events (`vcp`, `iss`, `rev`) | Follow the identifier or registry; `vcp` is v1 only | Emit v1 explicitly and report it, or fail before any write |
| Multisig registry, issue, revoke and IPEX-wrapper exchanges; delegation requests | Body hardcoded v1 (V2) | Report v1. Do not claim v2 |
| Mailbox forwarding wrapper | Body hardcoded v1 | Same |

For a v2 identifier, I do **not** recommend silently passing `version=1.0` to the registry. Whether a v2 KEL may anchor a v1 registry is a policy question I could not settle from the sources. keripy also has a separate v2 registry implementation (`acdc/registraring.py`, using `rip` and `bup`), but no CLI command uses it. Adopting it would be a scope expansion for the human to decide.

### Candidate list

| ID | Finding | CLI-only fix? | Human decision |
|---|---|---|---|
| H-4 | `klid` entry point has no module | Packaging only | Remove the entry; do not build a daemon |
| H-5 | Failed or interrupted rotation damages later ones | Detect and refuse | Library repair: H-5a and H-5b in W-3/Q1 |
| H-6 | No true read-only lifecycle | Partly | Hooks H-6a to H-6e in W-3/Q2 |
| H-7 | Receipt classes ignore the threshold | **Yes** for truthful results | Changing the library's all-witness wait |
| D-W2-1 | Mailbox query defaults to CESR | **Yes**: pass `kind=Kinds.json` to `MailboxDirector` | Changing the library default |
| **New: H-8** | v2 identifiers cannot create registries | Only a clear early error | v1 registries for v2 identifiers, or adopt the v2 registry |
| H-9 | Five exchange builders ignore the requested version for the body | No | Whether and when to add v2 bodies |

**H-7 detail:** after a command, count stored `wigs` and compare with `hab.kever.toader.num`. Stopping as soon as the threshold is met is possible, but `WitnessReceiptor` shares receipts between witnesses only after it has all of them. Stopping early skips that, so report it as "threshold met, propagation incomplete".

### Which commands need long-lived doers

| Operation | Doers the runner must own | Durable completion evidence |
|---|---|---|
| Witnessed event | `WitnessReceiptor` or `Receiptor` | `wigs` count against the threshold |
| Delegated event | `Anchorer`, `MailboxDirector`, `Poster` | `cdel` via `Anchorer.complete` |
| Group event | `Counselor` (owns an `Anchorer` by default), `MailboxDirector`, `Poster` | `cgms` via `Counselor.complete` |
| Registry, issue, revoke | `Registrar`, `Counselor`, `MailboxDirector`; the command must also call `Regery.processEscrows()` | `ctel`, then `ccrd` for credentials |
| Inbound escrows | `MailboxDirector` | Depends on the escrow |
| List, show, status | None | Not applicable |

- `ctel` does not prove witnesses received the TEL event. The code calls that step "fire and forget".
- One escrow pass (`--once`) can accept events and remove rows, so treat it as a write. Only listing is read-only.

## Evidence & Provenance Basis (Rule 36)

**Documented**
- `[spec]` v2 implementations "MUST support the old KERI version 1.x version string format to properly verify message bodies": KERI spec L273, quoted in `bible/04-cesr-and-the-wire.md#version-targeting`.
- **Bible synthesis, not spec:** "So new work parses both versions and emits v2" (same section, line 200, marked there as the bible's synthesis).
- `[proposal]` Signed messages "can't be upgraded" (same section, line 196). `[architect]` The migration order puts exchange messages last (line 198), so v1 exchange bodies fit the planned sequence.
- `[code]` `vdr/credentialing.py:315-324` takes the registry version from the identifier; `908-920` takes the credential version from the registry.
- `[code]` Hardcoded v1 bodies: `app/grouping.py:589`, `628`, `666`, `771`; `app/delegating.py:354`; `app/forwarding.py:218`, `394`, `439`.
- `[code]` `cli/common/parsing.py:129-139`; `cli/commands/incept.py:124-125`.
- `[code]` `app/indirecting.py:513`, `538`, `798-799`: `MailboxDirector` accepts and forwards `kind`. `689-720`: its escrow loop.
- `[code]` Escrows: `app/grouping.py:135-255`; `app/delegating.py:100-108`, `134-247`; `vdr/credentialing.py:766-849`, `969-993`; `cli/commands/vc/create.py:263-265`.

**Reproduced `[code]`**
- V1-V4 pass. The registry failure (v2) and success (v1) were also run through the real `kli`, for unwitnessed identifiers.
- A search of `core`, `db`, `app`, `vdr`, `peer` and `help` found no import of `keri.cli`, 29 `print` calls, and no `input`, `getpass` or `sys.exit`.
- `kind=JSON` fixing the mailbox query was shown for `hab.query` in W-2/Q1, not end to end.

**Inferred / Unknown**
- Why the exchange bodies are fixed at v1, and whether peers would accept v2 bodies.
- Group, delegation and credential flows were read, not run.

## Spec-vs-`keripy` Gaps (Rule 37)

- **Registries:** the ACDC spec's `main` describes the `rip`/`bup` lifecycle (`[spec]`, quoted in `bible/05-acdc-and-verifiable-data.md#registry-lifecycle`). `[code]` `kli` still uses `vcp`/`iss`/`rev`. A scoped ADR is warranted (H-8).
- **Receipt threshold:** unchanged from W-2/Q1.

## Alternatives & Tradeoffs

- **Option 2, a library command-service module:** no missing domain hook justifies it, and it widens the human-reserved surface.
- **Make v1 the CLI default:** avoids H-8, but conflicts with the project's v2 policy and an identifier's existing events cannot be upgraded later.

## Pitfalls & KERI Invariants

- `vc registry incept` fails before its anchor is written. Keep that order: never commit the KEL anchor before the TEL event has been built.
- `vdr.credentialing.Regery` and `acdc.registraring.Regery` share a name but use different stores.

## Minimal Validation Procedure

```sh
# <python> = an environment with keri @ c8c1870c. Throwaway HOME, no network, about 10 s.
DYLD_FALLBACK_LIBRARY_PATH=/opt/homebrew/lib <python> \
  /Users/seriouscoderone/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/W-3-repro.py
# Expect only PASS lines, then: ALL PASS
```

## Risk If Wrong

Freezing "v2 everywhere" would make every credential command fail for newly created identifiers, or push implementers to mix versions silently in permanent, signed events.
