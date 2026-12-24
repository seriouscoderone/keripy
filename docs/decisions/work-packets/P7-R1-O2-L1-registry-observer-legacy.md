# W-101 · Backer feasibility, registrar publication, observer mirror and offline inventory

Architect · 2026-12-24 · [Sign-off](W-101/SIGN-OFF.md).
[ADR-013](../ADR-013-node-roles-and-parked-tracks.md) selects R1, O2 and
L1 for design. This packet reserves further decisions. No enabled role,
protocol extension, production access, migration or deployment follows.

Code references below start at src/keri in weboftrust/keripy
`e1031eb7c1cb13d1a9145cf84ecd1c5d747fd37d` under
`~/code/KERI/keripy-wt-arch/`. Python 3.14.7, HIO 0.7.24, LMDB 3.0.0,
Falcon 4.4.0. No new dependencies. Proposed private interfaces below
do not assert existing keripy behavior.
**Grounding.** Advisor-keri W-101/Q1, board #4705, focus A–C and
R1a/R1b/O2/L1 in
`~/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/W-101-registry-observer-legacy-audit.md`.
Adopt the backer no-go and address G-1 by retaining original signed
publication evidence, G-2 with separate KEL currency checks and G-3
with immutable offline reads. The pin is e1031eb7. The later W-98
Poller change does not affect the legacy constructor calls below.

| Track | Verdict | Earliest independent work |
| --- | --- | --- |
| R1a | No-go for a backer service | Interoperability requirements and negative test design only |
| R1b | Local verification and replay feasible. Hosting blocked. | Prove preservation of original published batches and complete restart |
| O2 | Offline mirror prototype feasible with independently verified issuer history | Isolated ingestion and local evidence lookup. Network sync blocked with R1b |
| L1 | Offline inventory feasible on externally supplied immutable snapshots | Count and classify only |

## R1a · Backer feasibility

**Code.** vdr/eventing.py:184–241 validates legacy vcp membership,
NoBackers and threshold. Tever.logEvent, valAnchorBigs, verifyAnchor and
getBackerState (:1370–1598) check or record indexed signatures and issuer
anchors, including historical backers referenced by ra. Reger (:2362,
2467–2490) has TEL bodies, sequence index, anchors, backers, signatures
and pending escrows. Tevery.processEvent (:1657–1752) accepts inputs.
Both receipt cues at :1709–1712 and :1749–1752 are commented out
(F-91). No interoperable standalone receipt constructor, inbound
processor, dedicated receipt storage or delivery protocol was identified. Existing validation
and partial-signature escrow do not establish a signing, delivery or
recovery contract. A KEL witness receipt cannot discharge a TEL duty.

**Decision.** Do not enable setupBacker. Do not uncomment the cue, reuse
ReceiptEnd or Respondant, or assume rct, vic or vrc is an agreed TEL
receipt. Keep backer, registrar, observer and registry tokens gated in
cli/common/node_options.py:71–75 and services/node_runtime.screen.
H-8/F-14 remains closed. vdr/credentialing.py:315–324,908–920 and
[ADR-006](../ADR-006-command-service-boundary.md) record the legacy vcp
versus V2 identifier boundary. Preserve supported V1 reads. No new V1
writes, V1 fallback, conversion or shared registry handles. On mixed
input fail before key use, anchor, escrow or persistent write. V2 ACDC
rip/bup and the issuer's SIT disclosure confer no backer authority.

All of the following are prerequisites for reconsideration in a separate
ADR, library review and explicit operator authorization.

1. Pin an applicable specification and independent peer vectors for the
   chosen version, signed bytes, canonical envelope, signature indices,
   transport, reply correlation, query, replay, delivery and retry.
   Include a receipt consumer that independently verifies the output.
2. Verify the issuer KEL, exact anchoring seal, registry prefix, event
   SAID, sequence and predecessor before signing. Resolve authorized key,
   threshold and ordered membership at the referenced management event.
   Prove additions, cuts, rotation boundaries and late delivery. Reject
   stale, duplicate or out-of-range indices and mixed-version seals.
3. Resolve the circular wait if a backer must see a threshold of receipts
   before it can produce its own. Specify what can be signed before final
   acceptance, how partial evidence is escrowed and how equivocation is
   durably prevented across a crash. Require one decision per registry,
   subject and ordinal, duplicate idempotence and conflict quarantine.
4. Demonstrate inception, rotation, issuance, revocation, missing anchor,
   partial threshold, delivery loss, restart and conflicting histories.
   Test vcp/vrt and bis/brv only against supported legacy read fixtures.
   An independent V2 design needs its own equivalent evidence.
5. Reserve any future ks/db/cf/reg service identity and key custody for
   a separate grant. Prove zero KEL witness signatures, credential issuance
   or arbitrary remote signing. Today's allowed backer signatures, service
   endpoints, runtime store opens and pending requests are all zero.

## R1b · V2 bulk publication

**Practice.** [Foundation registrar](https://github.com/keri-foundation/kf-registrar/blob/0ad2092705cfbc6ffe8d400843dd99ba17e5667e/README.md)
motivates authenticated bulk access. [Foundation observer](https://github.com/keri-foundation/kf-observer/blob/6f5a9bc2acbaaa755da4eec55f042bbcb7e32243/README.md)
motivates independent mirroring. These pinned precedents supply no
authority to adopt a hosted route, interchange format or role token.
The boundary below is a Python library contract. No URL, public schema,
message route or new CLI verb is assigned.

### What survives a restart

| Pin in acdc/ | Implication |
| --- | --- |
| registraring.py:28–124,773–895 | BulkBatch, pending state and _StagedSitStore belong to staging. BulkStatus describes the issuer's in-memory phase. Exclude them and privateHead from publication. |
| registraring.py:648–772 | publishedTel starts at inclusive child or master sn. publishedBulk selects by update SAID and returns stream bytes or None. publishedBatches returns sorted updates strictly after afterMasterSn. Validate native nonnegative integers. A missing in-memory master state can produce an empty result. |
| registraring.py:896–1034 | finalizeBulk signs a disclosure, builds PublishedBatch(rip,event,children,stream) and updates _bulkStates and sitProofs. The existing /acdc/bulk/create is inside the issuer-signed reply. Never use it as an observer request or regenerate it on demand. |
| registering.py:33–122 | RegistryStore accepts bodies, sequence references, heads and SIT changes through separate operations. acceptBatch does not preserve the complete signed stream and ordered batch as one durable publication record. cloneTelIter skips a missing body. A head alone cannot prove completeness. |
| registraring.py:125–222,246–315,328–343 | Regery(baser=...) loads local aliases and needs matching local issuer habs for those records. Memory dictionaries start empty. ingestSitBatch relies on previous state. close reaches the backend. Borrowing a live issuer manager risks key access and accidental closure. |

**Capture contract (G-1).** An awaiting-anchor or anchored update is
ineligible. Only after finalizeBulk reports success and bulkStatus
indicates published may the issuer fixture export a PublishedBatch.
Compare publishedBulk bytes and publishedTel sequences with the ordered
batch stream and bodies. For each master and child verify the issuer's
durable tels. membership from inception through the claimed position,
matching evts. bodies and heds. at the accepted frontier. Check ancs.
couples against I's KEL for directly anchored events and SIT inclusion
for bulk children. A seal in another controller's KEL is insufficient.
Distinguish accepted storage from the publication boundary. A newer
accepted or staged row cannot expand a pinned export. On inconsistency
refuse capture. After capture, P and O reconstruct the verified prefix
from their own retained signed bytes without reopening I's stores.

**Hard stop.** A restarted live Regery, raw child TELs, SIT nodes or an
empty publishedBatches result cannot reconstruct an omitted signed reply.
An operator must possess every original finalized disclosure, exact ordered
children and an independently trusted publication checkpoint. Missing
material is unavailable. Do not derive, re-sign, repair or silently publish
a shorter history. The local prototype uses disposable issuer fixtures
captured immediately after authorized finalization. No change to the
issuer write path. Production capture, crash consistency between issuance
and export, and custody of complete checkpoints require separate review.

### Exact stores and custody for both tracks

Use dedicated disjoint roots for issuer I, publication service P and
observer O. P and O each have one separate service identity. I's keys
never enter either environment. Do not construct the full issuer Regery
on P. Refine the candidate in ADR-013 to borrow a narrow publication view
over a preopened RegBaser, without alias loading, signing or close methods.
Never pass issuer habitat, arbitrary path, live registrar object or network
client into a wallet lookup.

| Kind in fixed order | Physical target below verified private R | Purpose |
| --- | --- | --- |
| ks | keri/ks/BASE/NAME | Only this service's encrypted Keeper |
| db | keri/db/BASE/NAME | Baser with independently verified issuer and peer KELs and service policy |
| cf | keri/cf/BASE/NAME.json | Held empty configuration snapshot |
| acdc | keri/acdc/reg/BASE/NAME | Dedicated RegBaser. P reads an offline provisioned publication set. O alone commits its mirror. |

Omit empty BASE. No alias substitution, legacy keri/reg, mailbox, fallback,
temp, alternate or web backend. acdc/regbasing.py:16,77–118 inherits
LMDBer.exactPath and forwards reopen keywords. db/dbing.py:464–499,
702–722 uses exact components, create=False on the environment, continuity
checks and an existing version stamp. Construct with reopen=False and
pass readonly explicitly on reopen(exact="existing", readonly=True).
Environment existence does not prove named handles. Verify evts., ancs.,
tels., heds., maes., ooes., sits. and the separate RegistryStore regs.
with exact flags and create=False before enabling writers. No late handle
creation, clean-on-close or second environment for the same inode.
Specifically, db/subing.py:133–155 opens named handles without an
explicit create=False. RegBaser.reopen performs those initializations
immediately. A check after writable reopen is too late. For this
prototype provide a private RegBaser subclass in bulkreading.py using
the inherited tail and LMDBer.reopen directly for the exact environment,
then open the fixed named handles explicitly without creation. No
Regery, RegistryStore or Suber construction on this path. Require one
of bulkpub. or bulkmirror. according to role, never both. A separate
fixture builder owns initial creation in disposable scratch only.
Abort and close on every partial initialization. Prove equivalence to
the pinned table flags or stop. A readonly service may touch lock.mdb. L1 has a different opening rule.

Require offline provisioning under exclusive custody before any runtime.
Reserve Baser named table `bulkpolicy.` with key binding, closed UTF-8 JSON
≤16 KiB containing v=1, role, root, root_dev, root_ino, name, base, alias,
aid, epoch, issuer, master, peers and checkpoint. Epoch is random lowercase
hex32. Peers are sorted unique AIDs with an explicit grant to this master,
one P on O and 1–8 observers on P. One issuer and one master per root.
Bind the actual retained root and accepted local identity independently
of inputs. Check the expected AID, protected keys, signator, empty CF,
trusted peer KELs and pin before writable access. No remote enrollment.
Reject prior duties or conflicting markers. Other roles must reject any
bulkpolicy. presence, including corruption, before sharing these stores.
Updates and revocation require stopping, fencing old sessions and replacing
the grant epoch offline. Never resume across an epoch change automatically.

Before hosted use, extend cli/services/node_planning.py:137–164 by role
before projection. Acquire R/run/node.lock at rank zero, then one lease
with four WRITE claims even for readonly publication. Use lock_identity
by path only and sort by ASCII identity. Recompute the whole plan before
preflight. Verify safe ancestry, modes, no aliases, descriptor and inode
continuity through readonly inspection, exact reopen and every transition.
Close probes first. Register every handle before open. Only the owner
closes it. Demonstrate partial-open cleanup, side-effect-free missing
handle refusal and no fallback. No implicit RegBaser reopen through a
wrapper. These are prerequisites, not permission to edit node services.

### Publication, cursor and authority

Proposed in-process contracts. Identifiers and digests below are validated
qb64 strings, counters nonnegative native integers, never bool. Bytes are
detached immutable copies. No untrusted deserialization of Python objects.

```python
# acdc/bulkreading.py
def openPublication(*, baser, db, checkpoint): ...
def page(*, publication, grant, cursor, budget): ...
# acdc/mirroring.py
def ingestPage(*, baser, db, checkpoint, cursor, page, budget): ...
def lookup(*, view, registry, sn, now): ...
```

- Operator-pinned checkpoint is exactly (issuer, masterRipSaid, tuid,
  lastMasterSn, lastUpdateSaid, mainRoot, kelSn, kelSaid, capturedUtc).
  It commits the expected published frontier and an independently verified
  issuer KEL position covering the anchors. Require a positive lastMasterSn.
  Pin by a trusted offline channel at both ends, never from the page itself.
  Reject rollback, equal-height substitution or a non-extending checkpoint.
  A new checkpoint is a separate explicit offline action. No assertion of
  a latest global head. Do not serve empty or pending-only masters.
- Cursor is exactly (masterRipSaid,tuid,afterMasterSn,afterSaid) with no
  client-selected child. Start at (masterRipSaid,tuid,0,masterRipSaid).
  Verify the cursor against the retained prefix on both sides. Return one
  complete PublishedBatch in issuer order for sn=afterMasterSn+1, with
  prior link to afterSaid. Result is (checkpoint, priorCursor, batch,
  nextCursor, done). Advance only after durable validation. done requires
  exact terminal sn, digest and cumulative root. At that cursor only,
  permit batch=None with unchanged cursor and done=True. Missing data,
  jumps, reordered children or a truncated stream never mean completion.
- P is read-only while serving. Materialize original publication data
  offline in an opt-in named RegBaser table `bulkpub.` with one fixed
  master. Use keys b: plus 16 lowercase hex digits of master sn, starting
  at one. Encode batch values as a version byte 1, BE uint32 child count then
  uint32 big-endian length and exact bytes of each field in order (rip.raw,
  event.raw, each child.raw, stream). Reject unknown versions, invalid
  sizes, extra fields and trailing bytes. Store no private keys, unblinded claims
  or pending issuer transactions. Commit the checkpoint at key head only
  after full revalidation, encoded as the same compact checkpoint array as O. Incomplete offline staging is quarantined.
  On reopen replay every retained page to that checkpoint before ready.
  Verify independently against local accepted issuer history. Reject any
  missing frame, extra row or mismatch. Never substitute mutable issuer
  heads for this snapshot.
- Grant is a private, one-use verified context bound to observer AID,
  service AID, epoch, master, exact cursor, request SAID and expiry.
  The prototype uses an isolated fixture authority with no transport.
  Never accept a Boolean, arbitrary grant object or peer-supplied AID
  as proof. Only observers enrolled for the complete master qualify.
  No direct wallet, credential, child, status, selective replay, arbitrary
  KEL search, callback, write, signing, receipt or administrative operation.
  If issuer KEL support is needed, include only a separately reviewed
  fixed complete prefix to kelSn for all observers. No dynamic lookup.
  This prototype requires KELs already verified on both sides.

**Hosted gate stays closed.** Require an agreed bidirectional V2 exchange
with captured independent peer vectors, binding request and response to
the observer, P, master, cursor, grant epoch and expected head. Verify
confidential transport separately. KRAM authenticates requests, not
observer authorization or confidentiality. core/kraming.py:105–122,
1018–1076 shows the empty CF default is disabled, intake can bypass
denied prefixes, and persist=False delegates replay protection. Require
an independently approved enabled policy, no route exemption, verified
complete current signatures under pinned sender KEL and successful KRAM
processing. Reject missing, pending, bypassed, stale or partial inputs.
No KEL fetch or open-ended escrow on a denied request. Prove bounded
replay rejection across restart before any disclosure. Do not silently
relax empty CF or treat a returned serder alone as proof. Without the
approved authentication policy and durable replay contract, no listener.

Authorize before existence lookup and recheck before each output unit.
On withdrawal stop intake, cancel pending work, discard unsent results,
fence the epoch and verify shutdown before changing grants. Already
delivered bytes cannot be recalled. A future hosted service must prove
ADR-011 R3/R4 peer containment and R9 shutdown with HIO failure tests.
Keep ownership of dynamic clients and callbacks until quiescent. On
uncertainty retain claims. No assumed endpoint, wire error, delegated
signer, automatic fallback, direct issuer operations or implicit role
activation. Library readiness cannot stand in for network readiness.

## O2 · Isolated observer mirror

**Inbound boundary.** One owner imports a bounded scheduled or explicit
batch independently of lookups. For offline tests inject an immutable
publication reader. No wallet-driven sync, miss retries, per-credential
subscriptions, speculative refresh or freshness calls. A future fetcher
polls the fixed authorized master on its own monotonic schedule, never
with a wallet ID, target registry, query time, result or cache-hit signal.
A local lookup receives only a read view, no client, signer, resolver,
scheduler, queue, service callback or store opener. It cannot trigger
outbound traffic. No local public endpoint is authorized.

**Verification in order.**

1. Establish I's accepted KEL in the dedicated Baser through an independent
   verified source. Check inception through pinned kelSn, continuity, key
   transitions, applicable signatures and witness thresholds, anchoring
   event digest and absence of unresolved conflicts. Verify historical
   signer establishment state for each disclosure. Never rely on an
   issuer-supplied key list or a watcher observation alone. Missing
   history suspends ingestion without dispatching network work.
2. Require V2 ACDC rip and bup, same issuer, pinned master, contiguous
   sequence, prior SAID and stable tree ID. Reject legacy vcp, vrt, iss,
   rev, bis and brv. Use acdc/regeventing.py:177–266,332–484,584–715
   (vetRip, vetUpdate, vetAnchor and vet for directly anchored history).
   Verify issuer seals on the master inception and every master update.
   Child TELs are committed via SIT. Never require a fictitious direct
   issuer seal on every child.
3. Reconstruct PublishedBatch from original bytes and run
   regeventing.ingestSitBatch(batch, db=db, previous=working) (:842–1026)
   on disposable state. Require one complete issuer reply, authenticated
   historical threshold, correct source couple, exact rd/d/sn/tuid, root
   disclosure, Treeage header and ordered Infoage leaves. Validate exact
   leaf set and order, batch and cumulative roots, every child inception,
   issuer, predecessor and sequence. Reject duplicate leaves, master as
   child, reused tree identifier, orphan update or conflicting ordinal.
   Stage independently because this function mutates previous. Never
   use the committed in-memory tree as scratch.
4. Commit one page atomically. Proposed O-only RegBaser named table
   `bulkmirror.` stores the same immutable b: rows, cursor at key tip
   and checkpoint at key complete. Serialize tuple metadata as compact
   UTF-8 JSON arrays in the stated field order with UTC ISO timestamps.
   Compare tip in the same write transaction, insert without overwrite,
   advance tip and update complete only at exact final verification.
   Reject conflicting bytes, accept exact redelivery idempotently and
   never advance on a gap. No nested write transaction or transaction
   across a yield. No cross-environment commit. Recheck retained KEL
   identity and anchor evidence before publication. Keep a separate
   immutable read view of the last complete checkpoint. Never expose
   partial child state. Uncertain commit requires reopen and verification.
5. On restart replay from one, rebuild the tree, child indices and
   inclusion proofs in memory. Verify tip and complete independently.
   Resume an incomplete extension only with its matching trusted pin,
   after proving the old complete prefix. Fail closed on missing data,
   changed anchors, conflicting or extra rows. Keep sync unavailable
   until rebuilt. This bounded table is the mirror's sole durable batch
   representation. Do not also call RegistryStore.acceptBatch or write
   a duplicate journal. The prototype does not claim ordinary Regery
   callers can open the mirror as a locally managed issuer registry.

**Query semantics.** Use immutable read views without transactions across calls.\nReturn a closed local result (status, checkpoint,
verifiedThrough, kelThrough, ageSeconds, lagBatches, eventSaid). status
is one of observed, absentAtCheckpoint, stale, unknown or conflict.
Positions are (sn,said) or null. ageSeconds is whole elapsed UTC seconds
since trusted capture. lagBatches compares the latest trusted master sn
to the last complete local sn, never to an assumed world head. Unknown
values are null. Return a digest only for observed, scoped to the exact
local child registry and sequence. A negative result describes only the
complete checkpoint. No raw credentials, PII, blinders, wallet identifiers,
queries or lookup keys in telemetry. Keep no per-wallet log or cache.

Conflict takes priority. Missing checkpoint, incomplete rebuild, missing
independent KEL currency evidence or unreliable clock gives unknown.
Known lag, expired evidence or an over-age capture gives stale. Only then
permit observed or absentAtCheckpoint. The independent KEL observation
must cover the pinned anchor position on the verified chain. A separately
scheduled W1 check can signal divergence or lag. A newer verified KEL tip than the pin makes results stale pending
checkpoint reassessment. If a credible divergence or newer tip is
reported but cannot yet be verified, withhold results as unknown.
Use a previously captured independent observation bound to I, sequence,
digest and UTC observation time. Never ask W1 during lookup. W1 alone cannot
establish TEL completeness. Cached history never proves no later event
exists elsewhere.

A SIT inclusion is not a credential validity or revocation verdict.
Child state needs separate authenticated disclosure, blinder and binding
verification (acdc/regeventing.py:494–583,716–841,1027–1101). No public
credential status answer, automatic unblinding or query-triggered proof
retrieval is part of O2.

## Publication and mirror budgets

Proposed ceilings for the isolated prototype and minimum controls for
any later hosted review. Check lengths before decoding. Reject counts
and sizes above the inclusive limits. Fail closed on unsupported input.

| Scope | Hard limit | Behavior |
| --- | --- | --- |
| Per root | 1 issuer, 1 master, 1 tree, 8 peers, 128 updates, 512 distinct child registries, 2048 total leaves | Refuse provisioning or next extension before mutation. |
| Page | 1 update, 16 children, 16 KiB per event, 64 KiB signed stream, 384 KiB encoded page | No splitting or truncation. One bad field rejects the entire page. |
| Evidence | 512 issuer KEL events of at most 16 KiB each, 8 indexed signatures per group, 8 witnesses, 32 nested JSON levels | Refuse an unsupported history. No implicit network recovery. |
| Storage and RAM | 64 MiB logical bytes per batch table including keys, 128 MiB aggregate working memory per service | Stop before exceeding budget. On map full abort transaction. No map growth, pruning or silent eviction. |
| Work | 1 page under verification, 1 pending extension, 1 bounded page step per HIO tick, 4 reads pending, 1 read per peer | Busy on saturation. Round robin. Instrument worst-case synchronous verification. Require bounded cancellation before hosting. |
| Time | 5 s per page, 120 s rebuild, 1 s local read, 60 s sync period, 1 attempt per scheduled tick | Monotonic deadlines. Discard late work. No overlapping sync or wallet-triggered retry. |
| Cache policy | 300 s maximum trusted capture age, 120 s maximum independent KEL observation age, 0 known batch lag | Beyond either age withhold positive and negative results. Future timestamps fail closed. |
| Proposed network gate | 8 live requests total, 16 KiB request, signed UTC skew ±30 s, 1024 replay markers, 5 s response deadline | Reject before disclosure. Retain markers across restart until signed time + 30 s passes. Never evict a live marker. |

Retain the full accepted prefix while commissioned. Never retain more
than the caps above. Stop on exhaustion and require offline retention
review. At decommissioning keep data inaccessible pending an\noperator retention decision. No age-based history deletion, automatic compaction or automatic
release of failed evidence. Erase transient request buffers on release
where supported. No promise of physical erasure. Bulk recipients can
correlate the issuer's publication history. Limit access to the entire
approved set or withhold publication. No query-specific public metrics.

## L1 · Strictly offline legacy inventory

[ADR-009 §§2–4](../ADR-009-operational-routing-repairs.md) and W-12
remain separate from provisioning. app/indirecting.py:318–325 opens
Reger(name=hab.name, db=hab.db, temp=hby.temp) without base unless
injected. The db argument supplies KEL context. Mailboxer takes alias
and hby.base. vdr/eventing.py:2421–2422 and app/storing.py:18–22 define
the tails. These facts yield two independent collision checks.

| Declared legacy user | Primary relative to declared head | Collision |
| --- | --- | --- |
| Default witness Reger | keri/reg/HAB_NAME | Same habitat name across different bases or owners, or shared with an issuer using that physical registry |
| Default witness Mailboxer | keri/mbx/BASE/ALIAS | Same base and alias across distinct Haberies or roles |
| Explicitly opened or injected backend | Only the operator-declared actual location | Different strings can resolve to the same device and inode |

Empty base omits a segment. Distinguish Habery name, actual hab.name
and alias. Do not infer one from another. Record alternative .keri/reg
and .keri/mbx roots only when explicitly mapped. Never search HOME,
walk alternate trees, test startup defaults or infer a missing source
is empty. Distinct legacy aliases can also share issuer escrow. Changing
base alone cannot infer ownership.

### Proposed standalone offline library

```python
# keripy root, tools/legacy_inventory.py
def inventory(*, snapshot_fd, owners, budget): ...
```

1. The operator supplies an already existing, verified immutable point-in-time
   snapshot on a read-only mount and a complete private in-memory manifest.
   Require externally verified shutdown of every issuer, witness, CLI and
   direct writer before capture and through inventory. No live handles or
   writable aliases. Require recoverable backup evidence. L1 never creates
   or mounts snapshots, takes application locks, starts nodes, copies
   data, changes metadata or writes a report. Unsupported platform,
   uncertain custody, untrusted image or absent evidence means refuse
   before LMDB access. A chmod or a quiet sample alone proves nothing.
2. Input per owner is exactly (opaqueSlot, role, headSlot, base,
   haberyName, habName, alias, kind, actualRelativePath, originIdentity).
   Map each head slot to an explicit safe directory below the retained
   snapshot descriptor. Compare expected paths, declared overrides,
   source directory and file identities at capture and snapshot identities
   separately. Snapshot copies can have different inodes. Require the
   original identity map for collision detection. No untrusted absolute
   paths, empty segments, dot segments, link traversal, special files,
   foreign writable ancestry or unapproved mount transitions. Refuse
   unexpected entries and multiple hard links. Compare directory, data.mdb
   and lock.mdb device, inode, mode, owner, size, mtime and ctime before
   and after read with no-follow descriptor-relative checks. Require safe
   existing regular files. Missing lock is reported and never created.
   A surviving lock.mdb cannot establish whether a writer is active.
   Leave stale lock files untouched.
3. Group by declared physical path, original device/inode and snapshot
   device/inode before opening any environment. Flag shared, ambiguous,
   mismatched or unmapped ownership. Probe a safe shared physical store
   at most once, label every claimant ambiguous and never assign entries
   to an owner. No opening suspect links. Do not treat disjoint key ranges,
   empty tables, timestamp order or matching AIDs as proof of ownership.
4. Never instantiate Reger, Mailboxer, LMDBer, Baser, Habery, Keeper or
   node admission. db/dbing.py:708–709 leaves LMDB locking enabled even
   for readonly=True. A normal reader can modify lock.mdb. Only on the
   verified immutable, quiescent snapshot use raw lmdb.open with subdir=True,
   readonly=True, create=False, lock=False, max_dbs=128, max_spare_txns=0,
   readahead=False. Never apply lock=False to a live store. Use read
   transactions and open_db(name, txn=txn, create=False) with validated
   flags. Never retry with weaker settings. No sync, version stamping,
   named DB creation, writes, lockfile open for write or cleanup calls.
   Refuse if the pinned build cannot satisfy these checks.
5. Use env.stat for main database metadata. Record other declared
   keri/db, keri/ks and keri/acdc/reg identities for collision checks
   using metadata only. Never open their contents. Restrict raw LMDB
   inspection to legacy Reger and Mailboxer stores.
   Count named records via txn.stat with bounded raw cursors and buffers=True.\n   Check memoryview lengths before copying any key or value. Compare
   expected names and flags to a pinned manifest. Unknown names are
   counted as unsupported, never dynamically opened. Distinguish absent
   from empty. Check legacy Reger tvts., tels., ancs., baks., tibs.,
   stts., regs., oots, twes, taes, tpwe., tmse. and tede. including the
   undotted names (vdr/eventing.py:2467–2560). Check key shape, sequence
   continuity, event and anchor references and pending escrow counts.
   No credential extraction or claim to revalidate issuer authority.
6. For tpcs. and msgs. use exact topic plus ordinal decoding following
   db/dbing.py:113 and app/storing.py:48–58,100–143. Count gaps, nonzero
   starts, dangling digests, orphan bodies and payload digest mismatches.
   Compare raw payload bytes using the existing Blake3_256 Diger convention
   only in memory. Keep duplicate payload indices distinct. Never use
   cloneTopicIter to count holes. A receiver can already have persisted
   a later ordinal (app/indirecting.py:1237–1248,1289–1304). Resetting
   to zero can hide new mail. No renumber, merge or cursor adjustment.

Return an immutable in-memory summary per opaque slot with status,
fixed reason codes, table counts, gap count, dangling count, orphan
count, mismatch count, pending count and collision group number. Never
emit actual paths, owner names, keys, AIDs, topic names, payloads or
stable fingerprints. Complete means only that the declared checks ran.
Use refused for unsafe input, ambiguous for unresolved owners, incomplete
for missing, corrupt, interrupted or over-budget data. Never report a clean
inventory for a partial scan. No migration readiness verdict.

Bound to 32 owners, 64 environments, 128 tables each, 1 GiB per data
file, 4 GiB total, 100000 entries total, 511-byte keys, 1 MiB values,
64 MiB working memory and 120 s total. Use a single environment at a
time. Check cancellation and limits before each entry and expensive
read. Close cursors, abort read transactions, close environment and
release borrowed references on all paths. Return no partial success.
No mutation of legacy startup, witness sharing, escrow, paths or data.
L2 and any backup, move, repair, deletion or cutover require separate
operator action and review.

## Disjoint ownership after approval

All proposed files are new, relative to the approved implementation
tree. No write to existing production paths is implied. The supervisor
must issue separate assignments after review. Branch from the approved
join, reserve exact paths and stop for a scope amendment on drift.

| Wave | Owner | Exclusive paths and gate |
| --- | --- | --- |
| 0 | architect | This packet and sign-off only. R1a remains a documented no-go with no implementation owner. |
| 1R | dev-core | `src/keri/acdc/bulkreading.py` and `tests/acdc/test_bulkreading.py`. Exact preopen checks, publication view, fixed checkpoint, record codec and fixture authority. No public listener. |
| 1L | dev-commands | `tools/legacy_inventory.py` and `tests/tools/test_legacy_inventory.py`. Independent, offline, no CLI registration. Only disposable immutable fixtures after explicit L1 prototype approval. |
| 2O | dev-core | `src/keri/acdc/mirroring.py` and `tests/acdc/test_mirroring.py`. Requires reviewed 1R codec. Own ingestion and lookup, no transport. |
| 2L | dev-commands | `docs/legacy-inventory.md` after 1L. Limits and refusal interpretation only. |
| 3 | dev-core | `tests/acdc/test_bulk_mirror_contract.py` and `docs/bulk-mirror.md` after both 1R and 2O. Joined evidence, privacy and recovery gates. |

No shared writes. No dependency between 1L and publication. No KRAM,
Baser, issuer, default RegBaser, vdr, setup, descriptor, schema, service
or node edits. New role provisioning, authenticated network transport,
production issuance capture, online KEL synchronization, public CLI
and changed LMDB defaults each require explicit follow-up scope.
Use standard Python 3.14 and the pinned library stack. No reverse CLI
imports, second journal or mandatory daemon.

### Frozen acceptance matrix

Run in disposable private HOME and TMPDIR verified before imports in
every process. Redirect primary, alternate, clean, temporary, custom
and installation locations. Deny outside access with a positive control.
Use isolated non-temp stores for restart. No live source or external
network. For L1 a separate fixture harness prepares immutable images,
collects system-call traces and compares hashes and metadata outside
the inventory process. No writable fixture fallback.

Use issuer I, master M, children A and B, two original finalized batches
U1=(A0,B0), U2=(A1), roots H1,H2, P, authorized O and outsider X.
Use real issuer signatures with matching KEL anchors, and a controlled
clock. Distinct roots and service keys throughout. Reuse V2 fixture
patterns in tests/acdc/test_registraring.py and test_regeventing.py.

| Gate | Exercise | Required observation |
| --- | --- | --- |
| A | Unsupported vcp/V2, missing transaction receipt contract, runtime tokens | Unavailable before opens, key operation, anchor or traffic. No backer positive test claimed. |
| R | Capture U1 then stage U2 without finalizing. Reopen fresh reader against pin 1. Later extend to pin 2. | Only U1 at pin 1. From (0,M) get U1 then from (1,U1.said) get U2 at pin 2. Only exact terminal cursor yields empty success. Same signed bytes after restart. |
| R− | Delete disclosure, truncate child, omit U1, swap master, forge tuid, change anchor, stale pin, pending grant, revoke during read or request a credential as X | No shorter success, partial bytes after revocation check, issuer calls or existence oracle. Prove no secret-key access by page code. |
| O | Ingest U1 then U2. Kill before and after each commit. Replay U2. | No visible partial extension. Rebuild roots H1 and H2 and exact child positions. Exact replay leaves counts unchanged. |
| O− | Wrong signature, missing signer history, reordered leaves, duplicate child, same ordinal different bytes, cross-issuer import, wrong root, omitted prior, disk full | Reject or quarantine before visibility. Preserve preceding complete view and prevent a misleading current result. |
| Privacy | With P offline, alternate hits and misses, unavailable KEL, conflict, expired evidence and zero cache. Repeat during a scheduled round against a recording adapter. | Zero lookup-triggered calls, queue writes, DNS or sockets. Identical scheduled request times and contents for different query traces. Age 300/301 and KEL age 120/121 cross the documented boundaries. Rotate I without republishing and require stale once advanced KEL evidence is verified. |
| L | Same hab.name across bases, same alias and base across Haberies, issuer overlap, alternate head, missing table, topic hole, lost body, orphan, symlink, shared inode and interruption | Ambiguity or incomplete/refused result, no secret output. Prove unchanged data.mdb, lock.mdb, names and metadata. Zero writable open, mkdir, lock mutation, sync, repair or deletion. |
| Bounds | Every cap at limit and limit+1, cancellation, held traceback, disabled cyclic GC, failed close | Controlled refusal, no leaks, no root fallback, no premature lease release. |

At each join run both offline validators and isolated relevant acdc,
db, vdr, app and CLI regression suites. Record exact SHA, versions,
pass/fail/skip totals, control failures, resource balances and zero
outside-store effects. No claims of live interoperability, freshness,
receipt support or successful inventory from a mock or missing platform.
