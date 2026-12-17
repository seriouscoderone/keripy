# Advisory Response (`advisor-keri`)

- **Correlation:** `W-3/Q1` (board seq 112)
- **Disposition:** `answered`. Token semantics and any library hook still need human approval.
- **Decision Owner:** architect, then human
- **Pins:** keripy `c8c1870c60744d505eba82602c83cb4796085f31`, hio 0.7.21, lmdb 2.3.0, Python 3.14.7, keri-bible `71fca938cd39c9af61bc3b0e51095351b85493ed`. Paths are under `src/keri/` unless noted. IDs such as P1 are checks in `W-3-repro.py`.

## Recommendation

**Yes, the boundary is safe, with option 1 as the default and four changes:**

1. **Show next keys only as digests.** Never print the stored next *public* keys (`sits.nxt.pubs`) in a plan, even though they are known. **This corrects my W-1 Q2 advice**, which listed them as preview content. They stay hidden until rotation reveals them; the KEL already publishes their digests (`n`).
2. **Run two read-only integrity checks before planning or executing a rotation** (table below). They let the CLI refuse both known ways a rotation goes wrong, with no library change.
3. **Do not let Ctrl-C raise inside `hab.rotate()`.** It can leave the identifier unable to rotate (P5). See W-3/Q2.
4. **Bind the token to the facts listed below**, and say plainly that it detects stale state. It does not authorize anything and is not single-use.

### Integrity checks

| Check | Meaning if it fails | CLI action |
|---|---|---|
| Digests of `sits.nxt.pubs` equal the KEL's current next digests | Keystore and KEL are out of step (P5, P6) | Refuse: `INVALID_STATE`/5, operator repair needed |
| No `pubs` row at `riKey(pre, sits.nxt.ridx + 1)` | A failed rotation left keys that the next one will reuse (P4) | Proceed only if the requested next-key count equals the leftover count; otherwise refuse |

### What can be planned without writing

| Operation | Read-only plan | Exact SAID known in advance? |
|---|---|---|
| Inception, `salty` | `Creatory` with the root salt and current `pidx`, then `core.eventing.incept` | Yes, AID matched the real one (P1) |
| Inception or rotation, `randy` | Public state and deltas only | No. Report null |
| Rotation, `salty` | Same method at `ridx + 1`, then `core.eventing.rotate` | Yes by a clone (W-1 Q2); this pure route is inferred |
| Interaction | `core.eventing.interact` | Yes, given the same seals, version and kind (P2) |
| Registry, issue, revoke | `vdr.eventing.incept/issue/revoke` | Only if the plan fixes `nonce` and `dt` and execution reuses them (P3) |
| New keystore | Report "would create"; do not open anything | No. The salt does not exist yet |
| Group or delegated event | Local proposal and known member state | Local event only; never predict other parties |
| Escrow clear | Row counts and a digest of the affected keys | Not applicable |
| Rollback | Top event type, `sn`, SAID, prior SAID, receipt count | Not applicable; see below |

Deriving `salty` keys handles private seeds in memory, so return only public values. The pure builders check structure, not acceptance: a plan should say "not validated against the KEL rules". Option 2, the `temp=False` clone, is the only full validation I can support today.

### Stale-state anchor

Include, in a canonical order under a domain tag:
- **Context:** plan format version, keripy version, command, normalized public parameters including protocol version and kind.
- **Stores:** resolved real paths of the keystore, event and registry stores, plus `aeid`.
- **Identity:** resolved AID, not only the alias.
- **KEL:** current `sn`, last event SAID, last first-seen number.
- **Keystore:** `pidx` for inception; current and next `ridx`/`kidx`, algorithm, and leftover-row count for rotation.
- **TEL:** registry identifier, its `sn` and last SAID; the credential's TEL `sn` and last SAID; the chosen `nonce` and `dt`.
- **Rollback or escrow work:** receipt count, or the digest of affected escrow keys.

Receipt counts should not invalidate a rotation token, because receipts arrive at any time.

**Secrets:** your rule is right. A current public key derived from a user's salt still lets someone test guesses against a weak salt, so reject previews that take a raw salt or seed. Ordinary `--data` has the same problem if it is short and private: mark such tokens sensitive or refuse them.

### Rollback

Planning is feasible; **execution should stay blocked**. Zero stored receipts does not prove the event was never published: K3 in W-2/Q1 shows an event can be sent with none stored, and an identifier without witnesses never has any. Removing a published event and signing another at the same `sn` creates duplicity. Report `publication: unknown`. The delete must also be atomic across several sub-databases, which needs a library hook.

## Evidence & Provenance Basis (Rule 36)

**Documented**
- `[spec]` Next keys appear only as digests: `bible/03-key-management-and-identifier-lifecycle.md#what-is-committed`, quoting KERI spec L1364; the hiding rationale is at `#post-quantum-construction`, quoting L1711-1713.
- `[code]` `app/keeping.py:1014-1039` derives inception keys; nothing is stored until `1060-1082`. `464-466` `randy` draws new keys. `545-552` `salty` path.
- `[code]` `app/keeping.py:1713-1720` replays a leftover `pubs` row and ignores the requested count.
- `[code]` `app/habbing.py:3101` restores on `except Exception`, which excludes `KeyboardInterrupt`.
- `[code]` `vdr/eventing.py:241` random nonce; `385`, `429` current time.
- `[code]` `cli/commands/rollback.py:59` treats zero receipts as unpublished; `70-75` removes rows one call at a time and never touches the first-seen log.

**Reproduced `[code]`**: P1-P6 pass. P4 holds for both `randy` and `salty`, which settles the point W-2/Q1 left inferred. In P5, two later rotations both failed with "new key set unable to satisfy prior next signing threshold".

**Inferred / Unknown**
- A crash or `SIGKILL` in the P5 window should have the same effect. Not tested.
- P5 looks repairable by restoring the previous `sits` record, since old keys are kept. Not tested, and not a CLI workaround I recommend.
- Multisig and delegated planning were read only.

## Spec-vs-`keripy` Gaps (Rule 37)

- `[spec]` "first seen, always seen, never unseen" (KERI spec L49, quoted in `bible/01-foundations-and-worldview.md#root-of-trust`) conflicts with `kli rollback` deleting an accepted event. The gap is clear for a published event; whether a never-published local event counts is not settled by the sources I read.

## Library candidates needing human approval

| ID | Hook | Why the CLI cannot do it |
|---|---|---|
| H-5a | Clear or ignore leftover `pubs` rows after a failed rotation | The CLI can detect and refuse, not repair |
| H-5b | Validate before persisting, or restore on `BaseException`, in `Hab.rotate` | Masking signals does not cover crashes |
| New | Atomic, explicit removal of an unpublished top event | Needs one transaction across sub-databases |

## Alternatives & Tradeoffs

- **Clone by default:** stronger validation, but it copies private keys to disk and still cannot predict `randy` events.
- **Binding the token to a predicted SAID:** works for `salty` only, so behaviour would vary by keystore.

## Pitfalls & KERI Invariants

- Recompute the plan under the writer lock before executing. Processes that do not take the lock can still change state.
- Use the same protocol version and kind in plan and execution, or the SAIDs differ.

## Minimal Validation Procedure

```sh
# <python> = an environment with keri @ c8c1870c. Throwaway HOME, no network, about 10 s.
DYLD_FALLBACK_LIBRARY_PATH=/opt/homebrew/lib <python> \
  /Users/seriouscoderone/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/W-3-repro.py
# Expect only PASS lines, then: ALL PASS
```

## Risk If Wrong

A plan that leaks next public keys weakens pre-rotation before it is used. A rotation run without the two checks can commit the wrong number of next keys, or fail for good on a damaged keystore.
