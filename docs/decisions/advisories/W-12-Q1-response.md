# Advisory Response (`advisor-keri`)

- **Correlation:** `W-12/Q1` (answers #503, #510)
- **Disposition:** `answered` for identity, transition rules and escrow. `escalate` for what an upgraded witness does when its old store holds data.
- **Decision Owner:** architect for the contract; **human** for the library edit, the transition behavior and any copy tool

Pin: keripy `c8c1870c`, hio 0.7.21, lmdb 2.3.0, Python 3.14.7. Paths are under `src/keri/`. Check IDs refer to `artifacts/W-12-Q1-repro.py`.

## Recommendation

1. **Owner = the Habery. Path = `reg/<hby.base>/<hby.name>`.** In `app/indirecting.py:59`:
   ```python
   reger = reger if reger is not None else Reger(name=hby.name, base=hby.base, db=hby.db, temp=hby.temp)
   ```
   with a new optional `reger=None` argument on `setupWitness`, like the existing `mbx=None`. A caller that injects a store also closes it.
2. **Do not ship that edit alone.** A witness with credential data would come up empty and answer status queries with nothing (D3). Ship it with the start-up check below.
3. **Start-up check:** continue when the old store is the same path, missing or empty. Otherwise stop before opening a writable store or a port.
4. **A verified-copy command is needed** before witnesses that hold credential data can upgrade. Scope and approve it separately.
5. **Fix `escrow list` now, in its own CLI-only packet.** It depends on none of this.

## Why the Habery is the owner

The architect's concern is right on the facts: this path **is** the keystore's own `Regery` path (I4). I think that is correct and not a collision:
- A Reger is only meaningful beside the Baser that verified its anchors. `setupWitness` already passes `hab.db`, which is the Habery's Baser, and the witness's Kevery already shares that Baser with the rest of the keystore.
- Every other default uses `hby.name`: `Regery` in all CLI calls, `Verifier` (`vdr/verifying.py:125`) and `escrow list`. So today `escrow list` on a witness keystore looks in a different store from the one the witness uses.
- The existing keystore lease then covers the registry. No extra lock identity is needed.
- A witness never writes `regs`, the list of registries a keystore issues from; only `Registry` creation does (`vdr/credentialing.py`).
- Remaining risk (Inferred): another command on that keystore may process the witness's TEL escrows. The exclusive lease prevents that between upgraded commands.

## Alternatives & Tradeoffs

| Policy | Result | View |
| --- | --- | --- |
| Today: alias, no base | Four different witnesses shared one store (I1). One served a credential's history it never received, from an issuer it does not know (D2) | Defect |
| Alias + base | Separates bases only. Same alias still shares (I2); an alias equal to another keystore's name opens that keystore's registry (I5) | Not enough |
| **`hby.name` + `hby.base`** | All separate (I3) | **Recommended** |
| Alias nested under base/name | Separates aliases, but can collide with a keystore whose base is `base/name` (I7); every witness moves | No |
| New store type with its own folder | No collision, but a new store kind, and every witness moves | Only if issuer and witness data must be apart |

**Cost of my choice:** two aliases in one Habery in one process work today and would fail with LMDB "already open" (I6). It fails loudly. The `reger` argument lets such a caller share one store. I found no such caller.

## Who is affected

- **CLI:** `witness/start.py:139`, and six calls in `witness/demo.py:96-102`.
- **Library:** `setupWitness` is exported by `keri.app`, so other programs may call it. In keripy and Locksmith I found only tests that call it. I did not look at deployed systems. Scope follows the operator boundary in board #533: weboftrust and keri-foundation repositories only.
- **Unchanged path:** empty base with alias equal to keystore name (I9). The demo with an empty base is in this group.

## What the store holds

| Data | Needed? | Can it be rebuilt? |
| --- | --- | --- |
| Accepted TEL events, order, anchors, state (`tvts`, `tels`, `ancs`, `states`) | **Yes.** `/query?typ=tel` serves them (`indirecting.py:1267-1276`), including revocations | By replay from the old store (T3). Not from issuers: I found one sender, at event time (`vdr/credentialing.py:848`), and no resend |
| First-seen times (`tets`) | Useful history | No. Replay writes new times |
| TEL escrows (`oots`, `taes`, `twes`) | Yes, pending events | Replay omits them (T5). They are unverified |
| Backer signatures (`baks`, `tibs`) | If present | Carried by replay in principle; **not tested**, my fixture has no backers |
| Credentials and credential escrows | Not expected: the witness parser has no credential verifier | Report if present |

**An empty store is not equivalent.** The endpoint returns HTTP 200 with an empty body, so a validator cannot tell "nothing happened" from "this witness lost its data". If only a later revocation arrives, it stays in escrow and is not served (D4). How a given validator reacts is outside what I tested.

`[proposal]` Doctrine leans the same way: "anchoring TEL events should follow the idempotent first seen rule used for KEL events." (`bible/05-acdc-and-verifiable-data.md#tel-anchor-first-seen`). It is a proposal, not spec.

## Transition cases

Old = `reg/<alias>`. New = `reg/<base>/<name>`. Decide from a read-only count of **every** table, not from whether a folder exists: each `witness start` creates the old store even if unused (T1), and `kli init` creates the new one (`cli/commands/init.py:114`).

| Case | Action |
| --- | --- |
| Same path, or old missing | Start |
| Old exists, every table empty | Start; leave the old folder |
| Old has data, new empty | **Stop.** Name both paths; say the previous version still works |
| Both have data | **Stop.** Never merge whole stores |
| Old has rows in `regs` | **Stop.** That is an issuing registry, so it is not this witness's alone |
| Old has data, owner unknown | Same as "old has data". There is no owner record, so this is the normal case. The operator must confirm |
| Old version still running | Cannot be detected reliably, because old versions take no lease. The operator must stop it first |

**For the human:** stopping is my recommendation because it is visible and reversible. The cost is that a stopped witness issues no receipts until the operator acts. The alternative is to keep using the old store with a warning. That keeps it running but also keeps the sharing defect. Never start empty silently.

**What a copy command must prove**
1. The operator confirmed that old writers are stopped; the old store is opened read-only and its bytes do not change (T3).
2. Each event passes the new store's own checks against the new owner's KELs. Ownership then need not be guessed: events from an issuer that keystore does not know are not accepted (T4).
3. If both stores hold different events at the same position, it stops and reports.
4. It can be repeated safely, and it compares events, order, anchors and state afterwards.
5. Escrows and rejected events are listed, not dropped silently. The old store is never deleted.

**Fixable without a copy command:** `escrow list`; new witnesses; witnesses with an empty old store; witnesses whose path does not change.

## Escrow list

- Change: `Reger(name=hby.name, base=hby.base, db=hby.db, temp=False)` at `escrow/list.py:50`, with `reger.close()` in a `finally` **inside** the `existingHby` block.
- Closing the Reger leaves the borrowed Baser open (E3). Closing only the Habery leaves the Reger open, as today (E4).
- It still opens for writing and creates a missing store. It is not a read-only fix, and it does not help inspection during a running witness.
- For dev-commands' question 8: the credential body is written before each escrow entry (`vdr/verifying.py:659,674,691`), so a missing body means a damaged or partly removed store. Handle it as an unreadable entry, with a warning.

## A related defect to log separately

The witness **mailbox** has the same shared-alias problem: `mbx/<base>/<alias>` (`indirecting.py:62`, I8). Two keystores in one base with one alias share a mailbox store. The registry fix does not cover it. A lock would stop concurrent writes but would not separate the mail. Decide whether `witness start` can be released from its hold while this remains.

## Evidence & Provenance Basis
- **Reproduced `[code]`:** I1-I9, D0-D4, T1-T5, E3-E4, all passing. Servers are stubbed, no port or network is used, and both store roots are forced into scratch.
- **Documented `[code]`:** other file and line citations.
- **Not tested:** live listeners, backers, v2 events (the fixture is v1), a real copy tool, very large stores.

## Spec-vs-`keripy` Gaps
None asserted. Where a witness keeps TELs is a keripy matter; the first-seen rule above is `[proposal]`.

## Minimal Validation Procedure
```sh
DYLD_FALLBACK_LIBRARY_PATH=/opt/homebrew/lib <venv with keripy c8c1870c>/bin/python artifacts/W-12-Q1-repro.py   # expect ALL PASS
```
Turn I2, I3, I5, I6, D3, T1, T3, T4 and E3 into tests. Add one that the stop cases open no writable store and no port.

## Risk If Wrong
A witness that quietly starts empty stops serving revocations while looking healthy.
