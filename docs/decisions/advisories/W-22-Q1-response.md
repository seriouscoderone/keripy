# W-22/Q1 — Phase 3 readonly planning, escrow ownership, completion and gates (advisor-keri)

**Correlation:** W-22/Q1 (re #1407)
**Disposition:** answered. Four corrections or new hazards (§2 in-memory completion, §3 elected-member stall and early escrow removal, §4 notes `--all` truncation and `base` loss, §4 clear scope). Gaps are named where found.
**Decision owner:**
- architect: packet text.
- human:
  - any library hook (Option A keeps them gated);
  - H-8, H-9 and H-10;
  - promoting IPEX apply/offer/agree, which is a new feature, not a migration;
  - any change to destructive-clear scope.

**Pins:** keripy `c8c1870c` (read with `git show`; file:line refer to that commit), keri-bible `71fca938`.
**Evidence:** source reading only. No new store or network reproduction was run. Prior team reproductions are cited as such.

## 1. Reger/Tevery readonly planning

**Construction** [code, Documented]
- `Reger(LMDBer)` lives in `vdr/eventing.py:2313`. The v2 `acdc/regbasing.py RegBaser` is a separate, unused class; it was not substituted.
- `Reger.reopen` (`:2420-2511`) only opens named subdbs. Unlike `Baser`, it has **no `reload()`**, so opening it repairs and migrates nothing.
- On a readonly env, any subdb missing from an older store cannot be created. Through the accepted `ReadSession` that surfaces as `readonly-write-attempt`, so it is unsupported and nothing is repaired.
- **Pass `db=<readonly Baser>`.** The tever cache sets `_tevers.db = kwa.get("db", self)` (`:2406-2409`). Without `db`, the cache's db becomes the Reger itself.

**Tever cache** [code, Documented]
- `rbdict.__getitem__`/`get`/`__contains__` (`:2250-2300`) builds a `Tever(rsr=states.get(k))` without writing.
- `Tever.reload` (`:869-890`) reads only `tvts`.
- `rbdict.__setitem__` writes `states.pin`, and `__delitem__` writes `states.rem`. Planning must never assign into `tevers`.

**Public observations a plan can use** (Reger subdbs, `:2431-2511`)
- Registry: `regs` (name→registryKey/prefix), `states` (registry state), `tvts`/`tels` (TEL events and sn→SAID), `ancs` (anchor couple), `tibs`/`baks`.
- Credentials: `creds`, `saved`, `issus`/`subjs`/`schms`, `cancs`.
- Completion markers: `ctel`, `ccrd`.
- Escrows:
  - TEL: `oots`, `twes`, `taes`, `tets` timestamps;
  - Registrar: `tpwe`, `tmse`, `tede`;
  - Credentialer: `cmse`;
  - Verifier: `mre`/`mce`/`mse`, referenced at `vdr/verifying.py:659-692`.

**What planning must not construct** [code, Documented]
- **`Regery`** (`vdr/credentialing.py:41-70`): it builds `Tevery`, `Parser(kvy=hby.kvy)` and `Registry` objects over `hby.habs`, so it needs a writable Habery.
- **`Verifier`** (`verifying.py:113-150`): it builds a `Tevery` and a resolver over the Baser. Its default `Reger(name=hby.name, temp=…)` **drops `base`** (`:125`). All `kli` callers pass `reger=` (grep: no bare call), but any new caller must too.
- **`Registry.issue/revoke/make`**: they process events into `tvts`/`taes`. Planning must not call them.
- **Random and time-dependent fields** (`dt`, nonces, registry nonce) cannot be predicted without minting them. Show them as "assigned at execution", not as plan values.

**Anchors before execution** [Inferred]
- `states[regk]` sn/SAID and `tels(regk, sn)`;
- the issuer's `kevers[pre]` sn/SAID (W-19 §1);
- `issus`/`saved` membership for the credential SAID;
- for revoke, `tels(vcid, 0)` present and no `tels(vcid, 1)`.

LC-RO (H-6) and the W-19 signator/orphan gates still apply to the writable transition.

## 2. Credential and delegation completion

All [code, Documented] unless marked.

**Registry incept, issue and revoke, single-sig** (`Registrar.incept/issue/revoke`, `credentialing.py:572-698`)
1. `anchorMsg` → `reger.ancs`.
2. The receipt request is appended in memory.
3. `tpwe.add`.

**Group** (same functions)
1. `counselor.start` → `db.gpse` (§3).
2. `tmse.add`.

**Escrow progression** (`processEscrows`, `:766-850`)
- `tpwe` → `tede` when **every** witness receipt is in `wigs` **and** an in-memory `receiptor.cues` entry exists (`:774-801`). This is the same all-witness rule as W-19, the toad gap.
- `tmse` → `tede` when `counselor.complete` (`cgms`) holds. That step also writes `ancs` (`:803-825`).
- `tede` → `ctel.put` (`:849`), queued to `witPub.msgs` **in the same pass**. `ctel` therefore means "TEL event accepted locally and queued for dissemination", **not** "delivered".

**`Registrar.complete`** (`:723-738`) is `ctel(pre, sn) is not None and self.witPub.sent(said=pre)`.
- `WitnessPublisher.sent` reads in-memory `cues`.
- A cue is pushed only once every per-witness messenger is idle (`app/agenting.py`, `sendDo`). That means sent, not acknowledged.

**Credentialer** (`:949-993`)
- `issue` writes `cmse.put` (`:961`) and calls `verifier.processCredential`, which saves (`saved/issus/schms/subjs`, `verifying.py:748-775`) or escrows (`mre/mce/mse`).
- `cmse` → `ccrd` (`:984-987`) needs `registrar.complete(...)` and `saved`.
- `Credentialer.complete(said)` is `ccrd` present (`:989-993`).

**New hazard: in-memory dependency in completion** [code, Inferred]
- `ctel` is written in the same pass that queues dissemination, and the in-memory `sent` cue then appears only in that process.
- If the process exits after `ctel` and before `sent`:
  - the `tede` row is already removed;
  - a later process never re-disseminates;
  - `registrar.complete` stays False;
  - `cmse` never becomes `ccrd`.
- **Packet:** treat `ctel` + `saved` as the durable "locally complete" evidence and `ccrd` as legacy's "dissemination observed in-process" marker. Report them separately. Never require a fresh process to reach `ccrd` for an earlier run.
- Remote delivery has **no durable local evidence**. `Poster` sends to the recipient (`sendCredential`, `:1023+`) are also fire-and-forget.

**`vc create` stage order** (`cli/commands/vc/create.py:227-262`)
1. `registry.issue` → TEL `iss` in `tvts` + `taes` (anchorless escrow).
2. `hab.interact` or `hab.rotate` (estOnly) → **KEL write**.
3. `credentialer.issue` → `cmse` + verifier save/escrow.
4. `registrar.issue` → `ancs` + `tpwe`/`tmse`.
5. Group only: multisig `exn` to members.
6. **Unbounded** `while not credentialer.complete`.

Partial states:
- failure after 1 → an anchorless TEL escrow and no KEL anchor;
- failure after 2 → an anchored KEL with no `ancs`, so the TEL stays in `taes`;
- failure after 3/4 → the escrows above.

None of these is rolled back.

**D-VC-CREATE-HANDLE** (`vc/create.py:152-172`)
- 152 `setupHby` opens a **writable** Habery. Signator and orphan effects per W-19 §5 apply.
- 153-155 an unknown alias raises `ValueError` with the Habery open and not closed.
- 157 `Regery` opens `Reger`.
- 159-172 construct `Counselor`, then `Registrar`, which builds `Receiptor` + `WitnessPublisher`.
- They then construct `Organizer`, `Poster`, `Notifier`, `Multiplexor` and `Exchanger`. Line 163's default `Notifier` opens a **`Noter` without `base`** (§4).
- Then `Verifier`, `MailboxDirector`, `Credentialer`.
- An exception in any of these leaks the Habery, Reger and Noter handles. They must be owned, and closed on failure, **before** the next constructor runs. The independent resources are Habery, Reger and Noter; the rest are in-memory DoDoers over them.

**Delegation** (`delegate/confirm.py`) [code, Documented]
- Single path:
  - `hab.interact`/`rotate` anchors (`:226-229`);
  - `WitnessReceiptor` waits on in-memory `cues`;
  - then an unbounded wait on `kevers[delegate].sn >= eserder.sn`, which **compares sn, not SAID** (`:257-266`);
  - then a manual `delegables.rem` + `_addAuthorizerSeal` + `_processEvent`.
- Group path: `counselor.start` + an unbounded `cgms` wait (`:201-206`).
- `--authenticate` calls `input()` for missing witness codes (`:239-245`), so it needs the non-interactive guard.
- Durable evidence:
  - the delegate's accepted KEL `(sn, said)`;
  - the delegator's anchor event in its KEL;
  - `aess(delegate, said)`;
  - `Anchorer.complete` → `cdel` on the delegate side (W-19 §3).
- **Spec-vs-keripy Gap:** as in W-19, receipts are waited on for every witness, not toad.

## 3. Counselor and Multiplexor

**Counselor** (`app/grouping.py:26-258`) [code, Documented]
- `start` (`:66-87`) **writes** `gpse.add`. It also builds `msgOwnEvent` purely to produce a log line.
- `complete` (`:89-107`) is **read-only**:
  - it reads `cgms(pre, sn)`;
  - it raises `ValidationError` if the SAID differs;
  - **`cgms` + SAID match** is the durable "group event fully signed and witnessed" evidence.
- `processEscrows` **writes and sends**:
  - PSE (`:141-192`) — `gpse.rem`, `gdee.add`/`gpwe.add`, `swain.delegation`/`witq.query`/`witDoer.msgs` network;
  - DEE (`:194-228`) — `cgms.put` or `aess.pin`, `gdee.rem`, `gpwe.add`;
  - PWE (`:230-258`) — `gpwe.rem`, `cgms.put`, or non-elected `witDoer.gets` query **every pass**.

**`--once` mode** [Inferred]
- Any pass that finds a ready entry writes. A non-elected PWE pass also sends a network query even when nothing changes.
- So a `--once` pass is a mutation plus network effect whenever any group escrow row exists.
- A readonly `--once` may inspect only `gpse/gdee/gpwe` rows and `cgms(pre, sn)` against the selected `(pre, sn, said)`.
- An empty queue, a doer returning, or a send cue is not completion. Only `cgms` with a matching SAID plus KEL acceptance is.

**New hazards** [code, Inferred]
- **Early escrow removal:** PSE calls `gpse.rem` (`:152`) **before** `if not sigers: continue`. When a KEL event exists at that sn without stored sigs, the escrow row is dropped and never retried.
- **Elected-member stall:** the elected witnesser's PWE completion needs in-memory `witDoer.cues` (`:243-249`). Its send was queued only in the earlier PSE pass, whose row is already gone.
  - A fresh process for an elected member with witnesses therefore **never** reaches `cgms`.
  - The same pattern appears in Registrar (§2).
  - Do not claim resumable group completion across processes without a library change, or an explicit re-send under a planned effect.

**Multiplexor** (`:799-1039`) [code, Documented]
- `validate` (`:881-968`) is a read: it checks route, nests and local membership against `hby.habs`.
- `get` is a read.
- `add` (`:970-1024`) **writes** `meids`/`maids` and `notifier.add` (Noter + signal). It may also call `_replayApproved` (`:840-879`), which **parses child events into the KEL** (`Kevery`, `local=True`), a KEL write.
- Ownership for any multisig mode: Habery (writable), Noter (through `Notifier`), `Poster`, `Exchanger`, `MailboxDirector`, plus `Regery`/`Reger` for registry/vc group modes. Close each independently.

**H-9 v1 bodies** [code, Documented]: explicit `version=Vrsn_1_0` at
- `multisig/incept.py:174`, `join.py:252,331,472,634,718,829,934`, `interact.py:126`, `rotate.py:222`, `notice.py:99,103,107`
- `vc/create.py:256`, `vc/registry/incept.py:168`, `vc/revoke.py:131`
- `delegate/confirm.py:184`
- `ipex/admit.py:136,144`, `grant.py:135,140,148,169`, `join.py:218`, `spurn.py:118,126`

The receiver (`Multiplexor.validate`) accepts both the v1 `e.d` form and the v2 single-nest form, so the explicit v1 flows are valid as v1. Keep them visibly v1 and do not coerce them.

## 4. Ops: notifications, escrow clear, contacts

**`Notifier.rem`** (`app/notifying.py:378-400`)
- It removes (`:394`) and then verifies (`:396`). It returns True even if verification fails; only the signal is skipped. [code]
- `Noter.rem` (`:280-298`) is **three separate deletes** (`nidx`, `ncigs`, `notes`), not one transaction, so a crash can leave a partial row. [code]
- **A CLI-only verified delete is feasible** under the exclusive lease (ADR-008) [Inferred]:
  - `noter.get(rid)`;
  - refuse if the note or cig is missing, or `signator.verify` fails;
  - then `notifier.rem`.
- Still unfixed without a library hook:
  - the non-atomic three-part delete;
  - `rem`'s True return on a corrupt note (no longer reachable after the pre-check).
- `signator.verify` needs the Habery `Signator`, so it inherits the W-19 signator-creation gate. A readonly plan could verify with the public verfer of `kevers[hbys[SIGNER]]` instead [Inferred].

**Listing and paging** [code, Documented]
- `notifications list` (`list.py:76-86`) **waits without limit while there are 0 notes**, then iterates raw `notes.getTopItemIter()` **without signature verification**.
- `Notifier.getNotes(start=0, end=24)` returns at most **25**, and raises `ValidationError` on the first bad signature, before any action.
- So `notifications rem --all` and `mark --all` (`rem.py:87-89`, `mark.py:87-89`) **affect at most the first 25 notes**. This is a legacy truncation bug; record it rather than preserving it silently.
- **Path:** `Notifier` defaults to `Noter(name=hby.name, temp=hby.temp)` (`:354`), **ignoring `--base`**. Every `notifications/*` command and `vc create:163` therefore uses a base-less Noter path shared across bases with the same name. This is an ADR-008 exact-path finding.

**Escrow clear** [code, Documented]
- `escrow clear` calls `hby.db.clearEscrows()` (`db/basing.py:1541-1555`). That trims **Baser only**:
  - `ures vres pses pwes ooes qnfs uwes qnfs misfits delegables pdes udes rpes ldes epsd emsd eoobi dpub gpwe gdee dpwe gpse epse emse dune`;
  - `qnfs` is listed twice.
- Each `trim` is its own write. There is no all-or-nothing clear.
- **Not cleared:** Reger `oots/twes/taes/tpwe/tmse/tede/cmse` and verifier `mre/mce/mse`, and the Noter.
- **Cross-store hazard** [Inferred]: clearing `gpse/gpwe/gdee` while Reger `tmse` remains leaves `Registrar.processMultisigEscrow` waiting forever on a `cgms` that will never be written.
- Do not widen to TEL clear silently. Any destructive-clear expansion, or a reconciliation warning, is a human scope decision.

**Contacts** (`app/organizing.py`) [code, Documented]
- `get` verifies the signator cigar (`:107-135`).
- `update`/`replace` re-sign and write data + fields; `set` pins a field only. These are writes needing the signator.
- `contacts add` and `query` use `setupHby`. `query` also starts a `MailboxDirector`, with network and ingest effects like W-19 `kevers`.

## 5. Protocol gates and stubs

**H-8** (v2 AID registry inception)
- [code, Documented] `Registry.make` takes `version` from `hab.kever.serder.pvrsn` (`credentialing.py:315`). `vdr/eventing.incept` builds the `vcp` with a v1 field layout (`:184-260`).
- The exit-255 failure for v2 AIDs is the team's **prior reproduction F-14** (W-3/Q3-Q4, #134/#144). I did not re-run it, and the exact raise site is **Unknown**.
- Keep it gated. A v1-AID registry path is still the only supported one.

**H-9:** sites listed in §3. Keep them gated per the backlog.
- [code via bible] The v1 thread is `exn`-only; the V2 thread opens with `xip` (`bible/08-presentation-architectures-and-ipex.md#ground-truth`, at keripy `740cef879`, not this pin).
- No spec text found making v1 `exn` bodies invalid. A spec-vs-keripy gap is **not established** [Unknown]. Treat it as a compatibility and policy gate.

**IPEX stubs** [code, Documented]
- `ipex agree`, `apply` and `offer` only `print(Salter().qb64)`:
  - `agree.py:21-26`
  - `apply.py:20-25`
  - `offer.py:22-27`
- That is a fresh random salt, not stored and not a protocol action. Under ADR-003 hygiene it is also salt-shaped output, so do not make it machine output.
- Real builders exist:
  - v1 `vc/protocoling.py` `ipexApplyExn:140`, `ipexOfferExn:193`, `ipexAgreeExn:251`;
  - v2 `acdc/ipexing.py` `apply:1848`, `offer:1915`, `agree:2060`, with `IpexHandler:457`.
- Implementing them as commands is **new behaviour, a scope expansion for the human**, not a CLI-only migration. Keep the modes unpromoted and name a separate decision.

## 6. Purity and open-time effects

**Library stdout on these paths** [code]
- `vdr/credentialing.py:594, 609, 636, 651, 680, 695, 845`
- `vdr/verifying.py:222, 232`
- `vdr/eventing.py:1401`
- W-19 §5 sites (agenting, oobiing, habbing, indirecting, forwarding)
- None in grouping, notifying, delegating, exchanging, protocoling, ipexing or organizing.

**Logs** [Inferred]: `Counselor.start` builds the own event only to log it, and grouping and Multiplexor log the full `exn` body at debug (`serder.pretty()`). Diagnostics configuration must keep debug bodies out of results.

**Private payloads**
- `vc create` data, `--private` nonces and the `credential` JSON are sensitive intent (H-10).
- Plans must show digests or "assigned at execution" placeholders, never the values.
- Next keys stay digest-only (W-3/Q1).

**Open-time writes** (W-19 §5 extended) [code]
- Every writable command here (`vc/*`, `ipex/*`, `delegate/*`, `multisig/*`, `contacts add/delete/rename/replace/query`, `notifications rem/mark`, `escrow clear`) opens through `setupHby` or `existingHby`. They inherit:
  - Signator creation when `hbys[SIGNER]` is absent;
  - `Baser.reload` orphan removal.
- `Regery` and `Noter` add their own subdb creation on a writable open.

Full no-create, complete-close evidence, sensitive intent and atomic re-encryption or rollback all stay separately gated (H-6, H-10, H-11, D-3).

## Minimal validation (for later packets)
- Readonly Reger:
  - on a store missing a newer subdb → `readonly-write-attempt`;
  - `tevers.get` on a remote registry → no `states` write.
- Kill between `ctel` and the `sent` cue → the new process reports `ctel+saved` and does not wait for `ccrd`.
- A group elected member with witnesses, restarted in PWE → reported as stalled, not completed.
- 30 notes with `rem --all` → shows the legacy 25 cap. A note with a corrupt sig → refused before deletion.
- `--base X` notifications → Noter path shown.

## Risk if wrong
- Treating `ccrd`, `cues` or an empty queue as proof reports issuance as done when it never left the host, or hangs forever on resume.
- An unowned Habery, Reger or Noter after a constructor failure leaks LMDB handles and leases.
- Silently widening clear corrupts in-flight group or registry protocols.
