# Advisory Response — W-29 C-Q1..C-Q5 + W-33/Q1 (Q1–Q3)

- **Correlation:** `W-29/C-Q1..C-Q5` (request #1788, plan `artifacts/W-29-plan.md`) and `W-33/Q1` (#1793, #1797, `keripy-wt-arch/docs/decisions/advisories/W-33-Q1-request.md`).
- **Pins:** keripy `c8c1870c60744d505eba82602c83cb4796085f31`, Python 3.14.7, hio 0.7.21, lmdb 2.3.0. Bible `71fca93` was not needed: every question here is about keripy code behaviour, not doctrine.
- **Disposition:** `answered` for C-Q1..C-Q5 and W-33/Q1 items 1 and 3. For W-33/Q1 item 2, `answered, with an escalation`: no existing public readonly Habery route exists. One unsafe transition (a passcode on an unencrypted store) needs a decision from the architect or the human.
- **Decision Owner:** architect (C-D2/C-D3/C-D4 mode classification), supervisor (scope). The human owns any change under `src/keri/app/habbing.py` or `keeping.py`, for example a readonly Habery hook.
- **Method:** I read c8 source with `git show` only. Reproductions ran in `/private/tmp/claude-501/s/981936871687/scratchpad/w29/` against isolated `HOME`s (keripy falls back to `~` because `/usr/local/var` is not writable). Nothing in any worktree, `~/.keri` or the bible was touched.

---

## Recommendation (summary)

1. **C-Q1 / W-33 Q1.1 (stream purity):** the plan's local modes are stream-clean. Witnessless `makeHab`/`interact`/`rotate`, `Habery` setup including Signator inception, `Regery` construction, and fresh init without config OOBIs all wrote **0 bytes to stdout and 0 bytes to stderr** (Reproduced). The architect's correction (#1793) is right: the print inventory alone does not make witnessed modes impure. The graphs differ:
   - **Default witnessed receipt path** (`WitnessReceiptor.receiptDo` → `messenger()` → `HTTPMessenger`) contains **no** keripy print site. `HTTPMessenger` talks to the hio client directly, not through `Clienter`, so `httping.py:261` is not on that path.
   - **`--receipt-endpoint` path** (`Receiptor.receipt`/`catchup`) reaches `agenting.py:115` (non-200) and `httping.py:261` (`Clienter.request` connection error).
   - **The real default-path stream sink** is `indirecting.py:779` `traceback.print_exception(e, file=sys.stderr)` in `Poller.eventDo`, run by `MailboxDirector`. It fires when a polled witness has no HTTP endpoint (`MissingEntryError` from `httpClient`, `agenting.py` `httpClient`). Legacy incept, rotate and interact **always** run a `MailboxDirector`, and its `pollDo` adds pollers for **every** local hab with witnesses or mailbox ends (`indirecting.py` `pollDo`/`addPollers`), not only the target AID.
   - **No existing public diagnostic control** silences either sink. The keripy logger is `hio` Ogler at level CRITICAL by default (`keri/help/__init__.py:29`, `hio ogling.initOgler level=logging.CRITICAL`), and `kli.py` does not change it. The prints and the traceback are bare writes outside logging.
2. **C-Q2:** "exact accepted" for a local own event at sn `n` with SAID `d` means all of the following hold: `db.kels.getLast(keys=pre, on=n) == d`, `db.fons.get(keys=(pre, d))` is present, `db.evts.get(keys=(pre, d))` is present, and `db.states.get(pre)` has `s == hex(n)` and `d == d`. `db.getKeLast(snKey(...))` was **not found** at c8 in `basing.py`/`dbing.py`; use `db.kels.getLast`.
3. **C-Q3:** yes, with one correction to the digest input. Compare `kever.ndigers[i]` against `Diger(ser=ks.sits.get(pre).nxt.pubs[i].encode(), code=kever.ndigers[i].code)`: the digest is over the **qb64b of the verkey, not its raw bytes**. Check order and equal length. Reproduced: the qb64b digest gives True, the raw digest gives False.
4. **C-Q4:** a fresh `Habery`+`Regery` with no config creates exactly the Signator AID plus an empty default config file. See the table below (Reproduced).
5. **C-Q5 / W-33 Q1.2:** no public readonly Habery route exists at c8 (`Habery.__init__` has no readonly parameter). A writable Habery open of an existing healthy store is a **logical no-op** (Reproduced, encrypted and unencrypted). It can mutate in five conditional cases, each detectable beforehand with readonly opens. One is serious and new: **opening an unencrypted keystore with a passcode silently encrypts it** (Reproduced). The proposed anchors (Keeper `keeper_anchor`, `states[pre]` digest, KEL last digest) are needed for staleness but are **not sufficient** for transition safety. Add the five predicates in §C-Q5.
6. **W-33 Q1.3 (init locality):** a mode is genuinely local only when the effective config **and** the persisted queues are empty. Precisely: `cf.get()` has no `dt` with `iurls`/`durls`/`wurls`, `db.oobis` and `db.woobi` are empty, and no named per-hab config block exists for the new alias or for `__signatory__`. Keystore prefixes, salts, Signator prefix and timestamps can only be declared as intent; they cannot be predicted.

---

## Evidence & Provenance

### C-Q1 / W-33 Q1.1: stream-write inventory and graphs

**Every direct stream write in `src/keri` library modules at c8** (`[code] Documented`, `git grep` of `print(`, `sys.stderr`, `print_exc`):

| Site | Class.method | Reached by |
|---|---|---|
| `agenting.py:115` | `Receiptor.receipt` (non-200) | `--receipt-endpoint` only: `interact.py:130-134`, `rotate.py:201-203, 227-228`, incept endpoint branch |
| `httping.py:261` | `Clienter.request` (connection error) | `Receiptor` (`agenting.py:45`), `Oobiery`/`Authenticator` (`oobiing.py:315, 661`), `setupWitness`, `witness/authenticate` |
| `indirecting.py:192` | `WitnessStart` | witness server only |
| `indirecting.py:779` | `Poller.eventDo` traceback → stderr | **`MailboxDirector`**, in every legacy incept/rotate/interact run, for any local hab whose witness lacks an HTTP loc |
| `forwarding.py:531` | `ForwardHandler.handle` | witness `setupWitness` (`indirecting.py:63`) only |
| `oobiing.py:221` | `OobiRequestHandler.handle` | exchange-handler graph, not plain `Oobiery` |
| `oobiing.py:487, 503, 509, 625` | `Oobiery.processOobis` / `processClients` / `request` | init with queued OOBIs, `oobi resolve` |
| `oobiing.py:710, 730` | `Authenticator.processWoobis` / `processMultiFactorAuth` | init with `woobi` rows |
| `habbing.py` (1 site, plan row 1832) | `Hab.witness` | witness hab path |
| `basing.py` (5 sites) | migrate / `_trimAllEscrows` | migrate/clear paths only, never from reopen (W-24/B2 memo) |
| `credentialing.py:594-845` (7) | `Registrar` waits | TEL issuance, not Batch C |

**Default witnessed receipt graph** (`[code] Documented`): `incept.py:205-221` → `WitnessReceiptor.receiptDo` (`agenting.py:313-440`) → `messenger(hab, wit)` → `messengerFrom` → `HTTPMessenger` (`agenting.py:831-912`, `self.client.request(...)` on a hio client). There is no keripy print on this path. Failure modes are exceptions, not prints: `messengerFrom` raises `ConfigurationError("unable to find a valid endpoint ...")`. `receiptDo` waits on `wigs` with no timeout (`agenting.py` `while True: ... yield`). `grep` of hio 0.7.21 `core/http/clienting.py` and `core/tcp/clienting.py` found no `print(`.

**Endpoint graph** (`[code] Documented`): `Receiptor.receipt`/`catchup` → `Clienter` → possible `agenting.py:115` and `httping.py:261`.

**MailboxDirector sink** (`[code] Documented` construction; `Inferred` timing):
- incept `self.mbx` is in its doers in both version branches.
- rotate is at `rotate.py:169`, interact at `interact.py:96`.
- `pollDo` iterates `self.hby.habs` and, for new prefixes, calls `addPollers(hab)` for mailbox ends and `hab.kever.wits`.
- So legacy `kli incept` of a *witnessless* AID, in a keystore that already holds a witnessed AID, starts network polls for the other AID's witnesses. It can also write stderr tracebacks and ingest mailbox messages into `db` while the command runs. Whether a poll completes before the command exits depends on timing (`Inferred`).
- This is a legacy side effect a migrated local service would **not** reproduce. Classify it explicitly (C-D2) rather than calling it a regression.

**Reproduced** (`scratchpad/w29/run.sh`, child processes, encrypted store): `fresh` (Habery+Regery), `reopen`, `incept` (`makeHab` with `wits=[]`, `toad=0`), `ixn`, `rot`. Each exited 0 with **stdout 0 B, stderr 0 B**.

### C-Q2: accepted read-back

`[code] Documented`: `Kever.logEvent` (`eventing.py` `logEvent`) writes `dtss`, `sigs`, `wigs` (if any), `wits` (if any), `evts`, `esrs`, then **if `first`** `fels.append` plus `fons.pin`, then always `kels.add(keys=pre, on=sn, val=said)`. `kels` is an `OnIoDupSuber` (`basing.py:995`); `fels` is `OnSuber` (`basing.py:994`); `fons` is `CesrSuber(Number)` (`basing.py:1028`).

`Reproduced` (`scratchpad/w29/readback.py`, readonly opens via `reopen(readonly=True, reuse=True)`), icp → ixn → rot:

```
state s,f,d,et: 2 2 EKeb4ZyuYvGF rot
 sn=0 kels.getLast=EC4tmxjsf62u ilk=icp fons=0 sigs=1
 sn=1 kels.getLast=ELCl-cr589wr ilk=ixn fons=1 sigs=1
 sn=2 kels.getLast=EKeb4ZyuYvGF ilk=rot fons=2 sigs=1
 fels: [(0,'EC4tmxjsf62u'), (1,'ELCl-cr589wr'), (2,'EKeb4ZyuYvGF')]
 kever.sn 2 said==state.d True
```

Required checks:
- `kels.getLast(keys=pre, on=sn) == said`. `getLast`, not `get`, because the dup set at one sn can hold more than one entry after recovery.
- `fons[(pre, said)]` present. This proves the event was first-seen, i.e. accepted, not just logged.
- `evts[(pre, said)]` present.
- `states[pre].s == f"{sn:x}"` and `states[pre].d == said`.
- `kever.sn`/`kever.serder.said` are equivalent to the `states` row, because `statedict` builds `Kever` from `states` (W-24/Q1 A-Q1).

`fels` membership is implied by `fons`. Signature count against `kever.tholder` is optional for own local events. For witnessed modes, add `len(wigs) >= toad` only if the mode claims "fully witnessed"; local acceptance does not need receipts (`habbing.py` loadHabs comment: "accepted into its own local KEL even if it has not been fully witnessed").

### C-Q3: next-key digest comparison

`Reproduced` (salty, after icp/ixn/rot):

```
sits nxt pubs: 1 ndigers: 1 codes: {'E'}
Diger(ser=pub.encode(), code) == ndiger: [True]
Diger(ser=raw pub) == ndiger: [False]
ndiger.verify(ser=pub.encode()): [True]
sit.new.pubs == kever.verfers: True
```

Sources are correct: `ks.sits.get(pre).nxt.pubs`, in order. Also compare `sit.new.pubs` against `[v.qb64 for v in kever.verfers]` for the current keys. Caveats (`[code] Inferred`):
- non-transferable or abandoned AIDs have empty `ndigers`;
- partial or custom rotations that supply next digests not derived from local pubs (group or `--nxt` style) are out of scope for these single-sig local modes and should be refused, not compared.

### C-Q4: fresh init effects (no config OOBIs)

`Reproduced` (`scratchpad/w29/run2.sh`, `inv.py`, per named sub-db row counts; encrypted store):

| Store | Rows created |
|---|---|
| `ks` | `gbls` 5 (aeid, pidx, algo, salt, tier), `prms` 1, `sits` 1, `pris` 1, `pubs` 2, `pres` 1. All belong to the Signator. |
| `db` | `hbys` 1 (`__signatory__` → Signator prefix); Signator KEL: `evts`, `kels`, `fels`, `fons`, `dtss`, `esrs`, `sigs`, `stts`, 1 each. **`habs`/`names`: 0**, because the Signator is `hidden=True` (`habbing.py` `Signator.__init__`). |
| `reg` | no rows (named sub-dbs only) |
| `cf` | `cf/<base>/<name>.json`, **0 bytes**, created by the default `Configer` (`habbing.py:184-188`) even with no `--config-file` |
| `db.oobis` / `db.woobi` | 0, so legacy `init.py:122-160` takes no Oobiery or Authenticator branch |

Signator inception goes through `Hab.incept` → `Hab.make`, which ends in `self.reconfigure(...)` (`habbing.py:3023`). So a config block keyed `__signatory__` with a `dt` would also emit end-role and loc-scheme replies for it.

### C-Q5 / W-33 Q1.2: Habery transition preconditions

`[code] Documented` sequence (`Habery.__init__`/`setup` `habbing.py:135, 211-290`):
1. Keeper, Baser and Configer open writable; `Baser.reopen` → `reload` (orphan-hab removal, `basing.py:1431-1460`) plus missing sub-db creation (W-24/B2).
2. bran → seed; **if `aeid` is not given, it is derived from bran** (`habbing.py:271`: `aeid = signer.verfer.qb64 # lest it remove encryption`).
3. `Manager(...)` → `setup`: **`if not self.aeid: self.updateAeid(aeid, self.seed)`** (`keeping.py:773-774`).
4. `Signator(...)` (`habbing.py:285`): incepts and pins `hbys[SIGNER]` if the row is missing.
5. `loadHabs()` (`habbing.py:289`): `reconfigure()` before and after the hab loop. Each pass `put`s `iurls`/`durls` into `db.oobis` and `wurls` into `db.woobi` when `cf.get()` has `dt` (`habbing.py:851-865`). Loading existing habs calls no `Hab.make`/`reconfigure` (`loadHabs` body), and an unaccepted non-group hab raises `ConfigurationError`.

**Reproduced:**
- Healthy existing store, writable `Habery`+`Regery` reopen: **0 named sub-dbs changed** in `ks`, `db` and `reg`, for both encrypted (`run2.sh`) and unencrypted (`run3.sh`) stores. The default cf file mtime and size are unchanged. LMDB txnid still advances (W-24/B2).
- **Unencrypted store opened with a passcode** (`scratchpad/w29/bran.sh`): `gbls.aeid` went from `''` to `'BP5Tj9_-…'`. The open **encrypted the keystore**, with no prompt and no error.

**Conditional mutations of a writable Habery open of an existing store, with the readonly predicate for each:**

| # | Effect | Source | Readonly predicate (before writable open) |
|---|---|---|---|
| T1 | orphan-hab removal | `basing.py:1431-1460` | readonly `Baser` open succeeds (W-24/B2: it fails on orphans) |
| T2 | missing named sub-db creation | `LMDBer` / `Baser.reopen` | same readonly `Baser` open; same for `Keeper` and `Reger` |
| T3 | **keystore encryption**: unencrypted store plus a supplied passcode (or `--aeid`) | `habbing.py:271`, `keeping.py:773-774`, `updateAeid` | readonly `Keeper`: `gbls.get('aeid')` is empty **and** a credential was supplied → refuse. This is the existing-store analogue of approved P2-D2. |
| T4 | Signator inception (pre-Signator stores) | `habbing.py:285`, `Signator.__init__` | readonly `Baser`: `hbys.get('__signatory__')` present **and** `states` has that prefix |
| T5 | OOBI queue writes from config | `habbing.py:851-865` | config has no `dt`, or no `iurls`/`durls`/`wurls`. `put` does not overwrite, but resolved rows have left `oobis` (B-Q2: `request` moves them to `coobi`), so **every open re-queues them**. This also applies to every legacy command, not just init. |

Physical-only, logically no-op: on an unencrypted store, `updateAeid('')` runs on every open (`keeping.py:773-774` because `''` is falsy). Reproduced: no content change. The Baser txnid bump also falls here.

Failure without writes (`[code] Documented`): an encrypted store with a missing or wrong passcode gives `AuthError` and `self.close()` (`habbing.py` setup try/except).

**Answer to "narrower existing public route":** none at c8. `Habery` has no readonly mode. `Manager` over a readonly `Keeper` raises `ReadonlyError` on unencrypted stores (W-24/Q1 B-Q1). The readonly `Baser`/`Keeper`/`Reger` opens W-23 already uses are the only public readonly primitives.

So the choice is:
- **(a)** gate the writable Habery open on T1–T5 all being clean. That is a predicate check, not copied initialization: it reads state and replays none of setup's writes. After that gate, the residual is the physical re-pin and txnid bump only. Or:
- **(b)** a core hook (readonly or no-mutation `Habery.setup`). That is a change to `habbing.py`/`keeping.py` and needs the human.

I recommend (a) for Batch C local modes. In addition, T3 must be a refusal in **every** upgraded mutating leaf, whatever the C-D3 outcome, because legacy behaviour there converts a store's security posture silently (`[architect]`-class decision; my input is `Inferred` risk).

### W-33 Q1.3: what makes init or a mode genuinely local

`[code] Documented` plus `Inferred` composition. A mode is local, meaning no network and no stream sink, when all of these hold:
- **(i)** `db.oobis` and `db.woobi` are empty (readonly Baser `cnt()`/iteration), so `init.py:122-160` takes no Oobiery or Authenticator branch.
- **(ii)** the effective config (`--config-file` or the default `cf/<base>/<name>.json`) has no `dt`-dated `iurls`/`durls`/`wurls`. Otherwise T5 queues them on open.
- **(iii)** for any inception (the user AID or the Signator), the config has no block keyed by that alias or `__signatory__` with `dt` (`Hab.reconfigure` `habbing.py:1198-1225`). Otherwise end-role and loc-scheme replies are generated and parsed into `db`. That is local and network-free, but it adds rows.
- **(iv)** for incept/rotate/interact, the target has no witnesses and no delegator (already in the plan).
- **(v)** the legacy `MailboxDirector` side effect over other local witnessed habs (C-Q1) is intentionally not reproduced, and that is stated in the mode contract.

**Reading the config read-only:** a `Configer(reopen=True)` **creates** the file if it is absent (`habbing.py:184-188` default path; Reproduced: a 0-byte file appeared on fresh init). Read the file by path if it exists rather than constructing a `Configer` in the readonly phase (`Inferred`). The exact Configer path resolution (`headDirPath`/alt-home fallback) needs a check by the implementer: `Unknown` here.

**Declared as intent only, never predicted:**
- the new AID prefix (random salt when `--salt` is absent; randy keys);
- the Signator prefix and keys;
- the stored salt;
- `dtss` timestamps;
- the SAIDs of config-generated replies.

The aeid is derivable from the passcode but must not be computed or shown in a dry-run (secret hygiene).

---

## Spec-vs-keripy Gaps

None material here. Everything above is keripy implementation behaviour (stores, CLI graphs, config) with no spec counterpart. The "accepted into own KEL before full witnessing" rule is keripy practice (`habbing.py` loadHabs comment). I did not check spec text for it, so treat it as `[code]` only.

## Alternatives

- **Gate witnessed modes wholesale (plan C-D4):** this is safe, but the evidence does not require it for the *default* receipt path's own code. The real sinks are the `MailboxDirector` traceback and the endpoint path. A narrower gate is possible: allow default-path witnessed modes only if a migrated service does not run a `MailboxDirector`, or refuses when any polled witness lacks an HTTP loc. That is architect's call.
- **Core hook for a readonly Habery:** cleanest, but human-reserved.

## Pitfalls

- `Keeper(..., readonly=True, reopen=True)` ignores `readonly`. Use `reopen=False` and then `reopen(readonly=True, reuse=True)`, and assert `.readonly` (W-24/Q1 pitfall).
- Do not compare `data.mdb` bytes; the txnid always moves. Compare logical per-db content.
- `kels.get` vs `getLast`: use `getLast`.
- `Diger` over raw verkey bytes does not match the stored digest; use qb64b.
- T3 can happen through `--aeid` as well as through a passcode.

## Minimal Validation

1. A `/tmp` HOME with an unencrypted store: the upgraded rotate/interact/incept with `--passcode` must refuse (usage/2 or a typed error). Then check readonly that `gbls.aeid` is still `''`.
2. A keystore with a witnessed AID A, then a local incept of witnessless AID B through the upgraded path: assert stdout and stderr contain only the envelope, and that A's rows are unchanged.
3. A config file with dated `iurls`: local mode must refuse or be classified as non-local before any writable open; then confirm readonly that `oobis` is still empty.
4. A read-back assert set as in C-Q2, and the next-digest assert as in C-Q3, after each mutation.

## Risk If Wrong

- **T3 missed:** silent keystore encryption with a passcode the user may not have meant to set. Recovery needs that passcode, so data loss is possible if it was mistyped. **High.**
- **MailboxDirector difference unstated:** the parity review flags a behavioural change late. **Medium.**
- **C-Q2/C-Q3 checks wrong:** false "accepted" results or mismatch alarms. **Low**, because both were reproduced.
