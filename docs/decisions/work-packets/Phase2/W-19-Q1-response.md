# W-19/Q1 — Tier-1 read/lifecycle boundaries (advisor-keri)

**Correlation:** W-19/Q1 (re #1335). **Disposition:** answered, with two corrections to the request's premises (item 2 `kevers`; item 3 witness completion) and one Spec-vs-keripy Gap.
**Decision owner:** architect for packet text. Human for any change to `kevers` network behaviour, for the witness-completion rule if it departs from legacy, and for the existing H-5/H-10/H-11/D-3 gates (unchanged).
**Pins:** keripy `c8c1870c` (`git show`), accepted runtime `d8ba23da` (`ReadSession`), keri-bible `71fca938`. Source-first. Reproductions cited are earlier ones; none are new.

## 1. Read projections — direct public Baser reads suffice [code, Documented]
- **`ReadSession.open(Baser)`** (`d8ba23da services/storage.py`) runs `reopen(readonly=True, reuse=True)`, and that calls `Baser.reload()` (`db/basing.py:1426-1460`). The reload:
  - raises `DatabaseError` when migrations are due. ReadSession maps that to `migration-required`.
  - builds local `kevers` from `habs` and `states`.
  - **tries to `habs.rem()` orphan hab records.** On a readonly env that write raises, and ReadSession maps it to `readonly-write-attempt`.
  - **So:** an existing store with orphan habs is *unsupported* for readonly views, with no repair. State this as the stable-path, no-repair limit; it is not "atomic no-create".
- **`db.kevers` is a read-through `statedict`** (`basing.py:76-121`). It builds a `Kever(state=…)` from `states` for **any** prefix, remote included, and `Kever.reload(state)` only reads `evts` (`core/eventing.py:2266+`). That serves `kevers`/`printExternal` views without Habery.
- **What each view reads:**

| View (legacy) | Legacy source | Public reads needed |
|---|---|---|
| `list` (`list.py`) | `hby.habs` | `habs` (+ `names` for the namespace) |
| `aid` (`aid.py`) | `habByName(alias).pre` | `names`/`habs` |
| `event` (`event.py`) | `hab.kever.serder` said/sn/snh/raw/json/seal | `kevers` (states → evts) |
| `status` (`status.py` → `displaying.printIdentifier`) | kever, `wigs(pre, lastEst.d)`, `aess(pre, lastEst.d)`, witness list, current verfers; GroupHab member `mhab.pre`; `--verbose` `clonePreIter` | `habs` (`mid` for groups), `kevers`, `wigs`, `aess`; `--verbose` also iterates `fels`/`evts`/`sigs`/`wigs`/receipt rows through `clonePreIter` (a public read) |
| `version`, `time` | no store | none |

- **No view needs the Manager or decryption.** Current public keys are already in key state. `status` never prints next keys.
- **Unencrypted vs encrypted:** a direct Baser read is the same for both, because Baser data is not encrypted under the aeid. That differs from **unencrypted Habery initialisation**, which runs `Manager.setup` and the `Signator` (see §5) and stays unsupported for readonly use.
- **GroupHab** typing comes from `HabitatRecord.mid`, not from opening a Hab.

## 2. `kevers` — correction to the premise [code, Documented]
`kevers.py` does **not** query a remote witness for the prefix, and it does **not** run indefinitely:
- **What it does:** it opens a **writable** Habery (`setupHby`). It always starts a `MailboxDirector` over **all local habs'** mailboxes, with topics `/receipt /replay /multisig /credential /delegate /challenge /oobi`. It then prints `printExternal` for the given prefix from local state and returns `True` after removing the director.
- **`--poll`:** adds a fixed **5 s** window (`kevers.py`, `helping.nowUTC()+5s`). In that window, mailbox messages from any topic can be processed into the database: KEL events, receipts, multisig, credentials, delegation and OOBI. Those are writes unrelated to `--prefix`.
- **Without `--poll`:** the director is still entered for about 1–2 scheduler passes, so network effects are possible but timing-dependent. [Inferred]
- **Durable completion evidence:** none. The command's only output is local key state; the window simply elapses.
- **Packet consequence:**
  - The no-poll *output* is a local readonly view (§1, `statedict`).
  - Dropping the incidental mailbox start and the writable Habery open is a change in observable network and write behaviour. Flag it as a compatibility decision; do not reclassify silently.
  - `--poll` is a bounded **mutation**: an unscoped mailbox ingest, with unpredictable effects under ADR-004 §2 precision. Leave it unpromoted, or treat it as a write command.

## 3. Lifecycle completion evidence
- **KEL acceptance (incept/rotate/interact)** [code]: `kevers[pre].sn` and `kevers[pre].serder.said` equal the event produced. The event is in `kels`/`fels` (first-seen) and `evts`. This is durable.
- **Delegation** [code]: legacy waits on `Anchorer.complete(prefixer, Number(sn))` (`app/delegating.py:89-107`), which reads **`db.cdel` at `on=sn`**. A diger is checked only if one is supplied, so compare the cdel diger to the event SAID. The KEL is updated only once the delegated event has been accepted, so durable evidence is `cdel(pre, sn) == said` **and** KEL acceptance. `aess(pre, said)` holds the delegator seal that `status` displays.
- **Witness receipts — Spec-vs-keripy Gap (Rule 37):**
  - [spec] Sufficient agreement is receipts meeting **toad**, not all witnesses (KERI spec L1846/L1850, quoted at `bible/02-security-model-and-threat-posture.md#witnesses`).
  - [code] Legacy `WitnessReceiptor.receiptDo` completes only when `len(wigs) == len(wits)` (`app/agenting.py` around :361 and :373 at the pin) and never reads `kever.toader`. The bible records the same defect.
  - Afterwards it **also sends each witness the other witnesses' receipts** (and, for icp/dip and added witnesses, OOBI scheme intros). That is a further network effect with **no local durable evidence**.
  - The `Receiptor.receipt` path (authenticated/`auths`) returns the list of responding witnesses.
  - **Packet:** report observed `wigs(pre, said)` count, toad and witness count separately. Do not equate "all witnesses" with "complete" or "toad met" with legacy success. Choosing which one defines success is a behaviour decision (human/architect), because legacy blocks without bound until every witness answers.
- **OOBI resolve** [code]: `oobi/resolve.py:94-108`
  - removes any prior `roobi(oobi)`;
  - waits for a `roobi` record;
  - then, if `obr.cid` is set, waits **unboundedly** until `cid in kevers`.
  - Durable evidence: the `roobi(oobi).state` (`Result.resolved`/`failed`) **plus** the KEL presence of `cid` where a cid exists.
  - Note the leading `roobi.rem`: a re-resolve deletes the prior outcome before success is known.
- **`witness submit`** [code]: the same `WitnessReceiptor`/`Receiptor` paths (`witness/submit.py:100-116`), with optional `force` re-send. Evidence is the `wigs(pre, said)` count, as above.
- **D-W2-1:** passing `kind=Kinds.json` only at owned MailboxDirector callers is consistent with `Signator`, which also defaults `kind=Kinds.json` (`habbing.py:902-903`). No global default change. [code]

## 4. Passcode/rotation/rollback gates — confirmed unchanged
- **W-3/Q4a** (`W-3-Q4a-advisor-response.md`), gated on the stored aeid:
  - encrypted→encrypted and encrypted→unencrypted are CLI-repairable;
  - unencrypted→encrypted is unsafe even with correct derivation (T1), so it waits for an approved H-11 library fix (`updateAeid` skips re-encryption when `decrypter` is None, `keeping.py:820-836`);
  - `passcode set/remove` dispatch-only fixes stay forbidden (`set.py:60` derivation).
  - [Reproduced earlier]
- **Q5/W-15:** ordered digest check, group AIDs not applicable, non-transferable `checked=False` (my #1125, architect #1139). Leftover replay residue warns only; it never blanket-refuses without the H-5 repair (ADR-004 §3).
- **D-3 rollback:** stays gated on human eligibility/duplicity policy plus atomic recovery. "First seen, always seen" (`bible/01-foundations-and-worldview.md#root-of-trust`) conflicts with deleting accepted events. `rollback.py:59` treats zero receipts as unpublished, which is not evidence of non-publication (W-3/Q1).

## 5. Direct-service purity and pre-writable hooks
- **Library prints reached** (stdout, would need LC-DIAG for a pure direct service) [code]:
  - `app/agenting.py:115` (invalid witness response)
  - `app/oobiing.py:221, 487, 503, 509, 625, 730`
  - `app/habbing.py:1832` (witnessing a non-witnessed event)
  - `app/indirecting.py:192` (witness start banner)
  - `app/forwarding.py:531`
  - `db/basing.py:1481-1539` (migration and escrow-clear messages; reachable only on migration paths)
- CLI stream quarantine does not make the service pure.
- **Pre-writable confirmation hazard (new):** a **writable** `Habery.setup` constructs `Signator` (`habbing.py:285`, `:899-908`). If `hbys[SIGNER]` is absent, it **incepts a hidden non-transferable signator AID and pins it**: new keys and a KEL event, created before the operation runs.
  - A readonly plan cannot observe or predict this, and the fresh readonly re-plan sees the store as it was before creation.
  - Stores made by this pin's `init` already hold it. [Inferred] Stores from older keripy versions or other creation paths may not.
  - **Packet:** treat `hbys[SIGNER]` absence as a planning-visible state. Either refuse with `PREVIEW_UNSUPPORTED` and promote nothing, or declare the signator creation as a planned effect. Never let it occur silently between confirmation and execution.
- **Other open-time writes:**
  - `Baser.reload` orphan-hab removal (§1) also runs on writable open, so a writable open can change `habs` before the operation.
  - `Manager.setup` writes `pidx/algo/salt/tier` only on a never-initialised store (`keeping.py:756-770`).
  - Neither needs a new hook. Both need to be named as open-time effects, not operation effects.

## Pitfalls
- Do not route `kevers` views through `hby.kevers` of a writable Habery for "readonly" output. `db.kevers` on a readonly Baser gives the same projection.
- `status` group display reads the member hab; a missing member record is unsupported, not "Not Anchored".

## Minimal validation (when packets execute)
- Readonly Baser on a store with an injected orphan hab, expecting `readonly-write-attempt`.
- `statedict` lookup of a remote prefix from a readonly session.
- A store without `hbys[SIGNER]`, expecting the plan to flag it and no AID to appear before confirmation.
- Witness runs with toad < N, reporting the receipt count separately from legacy all-witness completion.

## Risk if wrong
- Treating `kevers --poll` as readonly admits an unscoped mailbox ingest under a readonly label.
- An unflagged signator inception creates keys after the user confirmed a different plan.
- Equating all-witness completion with success keeps legacy's unbounded wait.
