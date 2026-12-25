# ADR-014 — Offline node custody and bounded hosted services

**Proposed · W-122 · 2026-12-25 · architect**
Independent reviewer: reviewer-adversarial. Human approval required after
exact-commit review. [Operator choices](work-packets/W-122/HUMAN-DECISION.md).

## Context

Phase 7 proved offline publication, mirroring and inventory. It shipped three
node roles. It did not ship the tools to prepare their roots, a bulk network
protocol, or a way to move legacy stores. This proposal covers §3.A only.
No runtime permission follows from merging this document.

Source coordinates below refer to weboftrust/keripy at
`2699ea91fcd18b8e996b34bab6236eb72b697d65`, under `src/keri/` unless
specified. Pin Python 3.14.7, HIO 0.7.24, LMDB 3.0.0, Falcon 4.4.0 and
jsonschema 4.26.0. Basis: advisor-keri W-122/Q1, board #5490,
`~/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/W-122-phase8-hosted-provisioning-audit.md`
(§§1–5, gaps G-1 and G-2). The route names and local formats below are
proposals for private interoperability trials. They carry no standards claim.
ADR-011 through ADR-013 and W-97/100/101 continue except for the specific
changes approved below. A held prerequisite leaves dependent work closed.

## Decision and architectural invariants

Keep Python library operations independent of CLI presentation. Library code
never imports `keri.cli`. CLI services own custody and adapt library outcomes.
Handlers only validate, call and render. Use HIO in process, with optional
detached start. Keep authoritative state in the applicable LMDB environments.
No parallel event journal, new dependency, implicit daemon, remote provisioning,
core or db edits. Require a separate reviewed packet for each new library hook,
named table, role, descriptor set and wire vector before implementation.

### P8-P · Provision only under offline custody

`cli/services/node_planning.py:33–51,155–183` defines three closed plans.
`cli/services/node_coordination.py:863–920` assumes existing stores, and
`cli/services/node_admission.py:757` preflights them. Preserve those assumptions. Add
a **separate** offline service. No call from run, start, probe, status, stop,
discovery or a packet handler may create, finish or repair provisioning.

| Explicit role | Ordered targets under private R | Offline action after bootstrap |
| --- | --- | --- |
| witness | ks db cf reg mbx | Validate the ADR-011 nontransferable witness, its endpoints and fresh legacy Reger and bundled mailbox. No standalone grants. |
| mailbox | ks db cf mbx | Verify recipient and sender KELs and signed grants, then call `app/mailboxing.py:336 provisionMailbox`. Preserve its reservation → replay → deny-file order. |
| watcher | ks db cf | Verify one controller grant, subject inceptions, witness evidence and pinned locations. Call `app/watchserving.py:459 provisionWatcher` once. |
| registrar | ks db cf acdc | New `provisionRegistrar` binds one publication and 1–8 enrolled observers. Requires capture C. |
| observer | ks db cf acdc | New `provisionObserver` binds one registrar and an empty mirror. Requires C. |

Use the existing tails `keri/{ks,db,cf,reg,mbx}` and new acdc target
`keri/acdc/reg`. Append optional base then name, except cf uses name.json
and reg/mbx use alias. Derive targets from the held root and closed role,
never from user-supplied paths per store. No sibling probing. One 0700 R,
one fresh encrypted service identity, one key and no next keys, one role.
Keep cf exactly `{}`. Require verified controller end and loopback location
for that AID and port. Preserve witness TCP options. All other roles are
HTTP-only. Reject alternate roots, temp fallback, links, changed identities,
unsafe permissions and collisions before effects.

Proposed commands below all begin with `kli node`. Each mutator requires
explicit `--head-dir --base --name --alias`, `--yes`, exactly one private
`--passcode-fd` or `--passcode-file`, and `--expected-aid` once an identity
exists. No environment defaults. Use a separate `--manifest-fd` for signed
inputs when specified. Bound and read once, reject duplicate/unknown fields,
trailing data, conflicting descriptors and secret-bearing manifests.

1. `init --role ROLE --http PORT` with explicit TCP selection creates the
   selected layout only in an operator-supplied empty root. Under custody
   create a fresh random identity through normal protected key management.
   No supplied seeds, key index edits or reuse. Record an incomplete
   reservation before creating service stores. Bind the resulting AID and
   role before reporting it. Export only public enrollment evidence on a
   separate private output FD. This two-step process lets peers sign grants
   naming the actual new AID. No startup eligibility yet.
2. `provision --role ROLE --manifest-fd FD` requires the matching pending
   identity. Import bounded signed evidence through normal offline verifiers.
   Require complete accepted KELs, thresholds, current grants, endpoints and
   policy before committing the role. No live resolution or pending escrow
   as success. Witness needs no external grant. For M and W retain W-97 and
   W-100 limits. `client provision` separately calls
   `app/watchclient.py:186 provisionClient` on C's existing controller root
   with only its own ks/db/cf custody and 1–32 distinct bindings, at most
   four watchers per subject. C never becomes a service role.
3. `mailbox revise` compares the expected epoch, requires a new epoch
   and preserves history. `mailbox deny` only adds denials through
   `publishMailboxDeny` (:519). Clearing requires explicit offline revision.
   Preserve the existing live deny mechanism. Watcher add/cut remains signed
   controller traffic. Never overwrite a watcher or client reservation.
   `registrar revise` and `observer revise` replace peer policy or advance a
   verified prefix while stopped. Fence old sessions and rotate the shared
   grant epoch on both sides. Mismatch denies. No rewind, key replacement,
   role conversion or automatic replay after partial success.

For every operation acquire exclusive `R/run/node.lock` at rank zero, then one
installation lease over **all** selected WRITE claims sorted by ASCII path
identity. Recompute and compare under lock, verify retained descriptors,
root device/inode and service binding before opening and before commit.
Open each physical store once. On existing stores check version, flags and
named handles with create=False before writable access. Only the explicit
owner may create its declared new tables. Reserve an offline pending marker
in the protected run control area before the first store mutation, durable
through crashes and distinct from PID state. Every role must refuse pending
or corrupt markers and incompatible Baser reservations before writable
startup. Preserve existing marker-free admitted roots. No cross-environment
atomicity claim. Flush, close, independently reopen and verify, then publish
completion last under the same locks. Leave interrupted roots fenced for
explicit recovery review. Close in reverse order before releasing custody.
Unproved cleanup retains custody until process teardown.

Apply S1/H-10 (ADR-013 lines 327–345). Reject reusable preview, dry-run
and confirmation tokens for these sensitive operations before reading any
source, even with consent. No passcode argv, prompt, environment, diagnostic,
intent hash or length disclosure. Keep existing public-plan semantics.
Propose closed success data `{schema_version:"1",operation,role,aid,state}`
with operation from the verbs above, role from the table or client, state
pending, provisioned, revised or denied. Keep ADR-001 envelope and exits:
usage 2, missing 3, unsafe/auth 4, binding or stale state 5, busy 6,
deadline 7, missing consent/secret 8, interrupt 130, internal 1. Preserve
effects on late failure. No secret or evidence bytes in normal output.

### P8-H · C — Capture before hosting

G-1 remains open. In `acdc/registraring.py:48,153,896–1034`,
`finalizeBulk` builds PublishedBatch, updates process-local _bulkStates and
returns (response, stream). `acdc/registering.py:88–105` retains event bodies
and tree changes without persisting that signed stream. A reply alone cannot
recover all children. Never reconstruct missing signatures, reissue history
or treat an in-memory frontier as durable.

Propose an opt-in issuer-side wrapper around successful finalization.
Under issuer custody freeze the original rip, update, ordered children
and exact returned stream from that same finalized batch. Cross-check the
returned response against the stream. Export `bulkreading.encodeRecord`
bytes plus a separately authenticated manifest of record keys, lengths
and digests through private offline media. Use exclusive creation, sync
files and directory, publish manifest last and verify by reread. An existing
identical record is idempotent. On mismatch quarantine. A crash between
finalization and durable capture is a **gap**. Stop publication at the last
verified contiguous prefix, report issuance effects and recover only from
independently retained originals. Never retry issuance automatically. If
lossless capture is required, return for approval of an issuer transaction
design before production. No change to RegBaser defaults or issuer keys.

On P (registrar) import offline under P custody only. Require independent
issuer KEL evidence through kelSn and a separately pinned nine-field
`encodeCheckpoint` array (`acdc/bulkreading.py:234–280`). Replay from
inception, including historical signing thresholds, master anchors, SIT
disclosures, exact children, continuity and cumulative roots. Apply W-116
single-step completeness checks (acdc/bulkreading.py:690–725) before every unframed ingestion. Rebuild
accepted evts., tels. and ancs. from verified evidence, matching
`_checkLocal` (:660–687). No copy of an issuer database. Write immutable
`recordKey(sn)` → original encoded record in bulkpub. and head last in
a single RegBaser transaction per bounded import. Require exact 1..head,
no pending batch or extra row, and successful `openPublication` (:775)
on restart before activation. P's publication data stays read-only online.

Use the W-101 four-store plan, exact-existing handles and table flags
(:104–111). Require exactly one of bulkpub. or bulkmirror. Bind the single
bulkpolicy. binding row per :544–626, role **publication** for registrar.
For observer add a distinct validator for role **observer**, same closed
fields, exactly one pinned P. Verify actual root, service, peer KELs and
epoch independently. Keep network and replay state out of this single-row
table. Provision a separate protected Baser binding for the fixed peer
port, accepted endpoint SAID and O's 1–8 allowed local reader AIDs.
Tie it to the same policy epoch, reject missing or mixed revisions. Empty mirror means absent tip and complete keys
(`acdc/mirroring.py:335–356`). Only verified ingestion creates them.
Keep P, observer O and issuer I distinct. No issuer key, issuing operation,
wallet grant or arbitrary signer on either node.

### H — Private exchange and replay decision

**Explicit amendment required.** W-101 hosted gate (P7-R1-O2-L1 lines
242–254) requires enabled KRAM. H=A would replace only that requirement on
this closed loopback link. Disabled CF, denial prefixes and persist=False
cannot establish authenticated non-replay (`core/kraming.py:105–122,
1018–1037,1074–1075,1109`). Use no KRAM here. H=B retains the gate and
requires a separate enabled-policy design proving no bypass, durable
processing, complete signatures and authorization. Neither option treats
loopback or signatures as confidentiality. Restrict trials to an isolated
single-trust host with protected transport access and synthetic data.
Require independent confidentiality review and peer transcripts before
any sensitive deployment. No public or cross-host endpoint.

**Proposed wire vector.** Fixed IPv4 loopback HTTP POST /bulk/page,
one request per connection. Use `core/eventing.py:1001–1096,1098–1188`
V2 JSON qry/rpy with CESR V2 detached signatures. Require one nontransferable
service Cigar over exact body bytes under the pinned accepted sender key.
Check framing, version, SAID, type, signed route, addresses, signature and
freshness in both directions before dispatch. No general parser processing,
escrow, resolution or response forwarding. Reject unknown or duplicate
fields, trailing material, alternate encodings and unconsumed attachments.

| Item | Required contents |
| --- | --- |
| Request | i=O, r=/bulk/page, rr=/bulk/result, dt in canonical UTC. Closed q = {dst:P,epoch,checkpoint,cursor,nonce}. Fresh CESR Noncer per attempt. |
| Response | HTTP 200, i=P, r=/bulk/result, fresh dt. Closed a = {dst:O,request,epoch,checkpoint,priorCursor,batch,nextCursor,done}. request is outstanding qry SAID. |
| Values | checkpoint is the exact pinned array including issuer, master, tree, head and KEL position. Cursor array [masterRipSaid,tuid,afterMasterSn,afterSaid]. Batch is canonical unpadded base64url of encodeRecord bytes or null only at exact terminal cursor. |

Require the exact page transition of `bulkreading.page` (:937 onward).
The last nonempty page also sets done=true when height, digest and root match.
Verify response against the outstanding peer, nonce-bound request, epoch,
pin and cursor before decoding and ingesting. One outstanding fetch per O.
Consume the outstanding correlation once. Discard late, unsolicited and
duplicate replies across restart. Never persist a response as verified
before issuer replay. No selective child, wallet, callback or issuer search.

At both ends enforce ±30 s skew and a persistent UTC high-water mark.
Fail closed on clock regression or missing replay state. Provision a separate
Baser table `bulkseen.` offline. On P after signature and peer verification
atomically advance the floor and insert without overwrite (epoch,O,request
SAID) with expiry dt+30 s **before** any grant or data lookup. Keep rows
through the inclusive acceptance window, reap only expired rows in bounded
slices. Cap at 4096 active requests per root, refuse on saturation or write
failure. On O persist the clock floor before accepting a response. No replay
reset on restart. Offline revocation stops and drains before a new epoch.

`FixtureAuthority` (:885) remains test-only. Factor a private live authority
with the same identity, peer, epoch, master, cursor, expiry, consumption and
revocation checks. Only a committed fresh request may mint. Consume under
publication lock even on refusal, recheck before each output unit, abort on
stop or expiry. Bound live grant objects to active work and release consumed
object references after completion under lock. Never rely on Python object
IDs for durable replay. No unrestricted grant factory in the listener.

Use `app/indirecting.py:415,1040` ownership and bounded receive pattern.
Retain ADR-011 R3(b) attribution before closing a single peer, R4 iterable
failure containment and R9 shutdown on ambiguous ownership or failed close.
Register dynamic resources before scheduling, invalidate ready on drain,
discard unsent output, close iterators, clients and listeners and prove
quiescence before releasing custody. Test partial writes and late callbacks.
Require `application/cesr` (app/httping.py:25) and exactly one case-insensitive
CESR-ATTACHMENT and CESR-DESTINATION matching the signed destination.
Cap at 16 connections, two accepts/tick, 24 headers/8 KiB aggregate,
4 KiB attachments, 16 KiB request, 544 KiB response including base64
expansion, 16 KiB received per tick per client clipped to remaining capacity.
Require unambiguous framing, reject request transfer coding, redirects and
keepalive. Accept bounded response chunk framing only after strict decoding.
F-95 Server/Date are incidental. A chunked 204 on existing control routes
never counts as a bulk page. Malformed 400, oversize 413, unauthorized or
replayed 403, authorized cursor conflict 409, busy 503. No diagnostic echo.
Enforce `bulkreading.LIMITS` (:93–102) including 384 KiB decoded page,
128 updates, four reads, 5 s per page and 120 s rebuild. Fail closed at
the first tighter deadline. No unconstrained buffers or retry loops.

### O — Independent sync and read surface

`acdc/mirroring.py:524–559` checks KEL and reconstructs committed state
before calling fetch(cursor) synchronously. A blocking fetch on the main
Doist would freeze all local reads. Propose one explicitly owned non-daemon
worker per observer under the existing runtime lease. HIO schedules syncRound at startup and every 300 monotonic seconds.
Skip missed or overlapping rounds. The worker exclusively owns Baser and mirror transactions after a
quiescent handoff with no live transaction. Return ownership only after
join. The main loop owns Keeper and signs only typed local responses and
worker-originated page requests over a dedicated capacity-one channel
with priority over reads, cancellation and bounded waits. No general
signing API. No shared live handles, second environment,
nested Doist or detached background task. Bound fetch connect, send and
read by the remaining page and round deadlines, using a fixed pinned
loopback address without DNS, proxy or redirect. Pass immutable view or
fault and generation through a capacity-one synchronized handoff. Discard
stale generations. Stop scheduling, signal cancellation, interrupt transport,
join and prove cleanup before releasing locks. Require lifecycle review and
hung-peer tests before enabling the worker. If worker ownership cannot be
proved, hold O and separately review a cooperative split preserving the
pre-fetch proof and per-page `ingestPage` transaction.

Expose only authenticated local POST /bulk/lookup on O using a distinct
offline reader allow-list held as immutable public keys and policy in
memory. Use the same framing, skew and signature rules with route pair /bulk/lookup and /bulk/observation.
Bind q to dst, reader epoch, nonce, registry and nonnegative sn. Bind a to
dst, request SAID, reader epoch and result. Limit request and response
bodies to 16 KiB. No link between reader authorization and P grants.
The loop generates a fresh unpredictable reader epoch on each start,
available only through an owner-only local control file. Reject prior
epochs and consume each reader request SAID once in a bounded in-memory
set for that epoch (4096 entries, same expiry and rollback refusal as P).
This ephemeral challenge never authorizes bulk sync. No lookup-time
LMDB writes or calls to the worker. Never let reads enqueue sync work.
Build views with `openView` (:615) on the worker. The lookup function receives only immutable view, registry, sn and now.
Return only the seven LookupResult fields (:667–705), checkpoint as above,
tuples as arrays, unavailable values null. Preserve conflict, unknown,
stale, observed and absentAtCheckpoint. Only observed carries eventSaid.
Require independent KelObservation. Never refresh evidence time merely on
a sync tick. No global freshness or credential-validity claim.

**Privacy gate.** Compare outbound schedule, destination, cursor sequence,
request count and size with zero, repeated, missing, stale and malicious
lookups under identical clocks and fault schedules. Instrument sockets,
DNS, fetch, scheduler and queues. No wallet-dependent calls, retries,
timing changes or log payloads. A read during a stalled fetch must finish
from the last immutable view with honest age or unknown. A corrupt local
prefix must cause zero fetches. Fail the gate if read pressure can alter
the schedule. Never share a transaction, signer or mutable view across
threads.

### N — Role compatibility and packaging

After P, C, H and the applicable O gates, extend run/start with explicit
`--role registrar` (v4) then `--role observer` (v5). Keep witness default,
v1–v3 bytes, six address fields, profile precedence, expected AID,
consent, passcode rules, no TCP, role-free status/stop and detached PID
generation checks. Carry the selected role through validation, claim
recomputation, existing-store probe, child handshake, readiness, rendering
and shutdown. Never infer from a marker or profile. Readiness requires
policy, pin, replay and custody checks, owned listeners and working stop.
Observer readiness describes service availability, never a current mirror.

Clone the three W-100 v3 documents for stems node-profile, node-ready and
node-run-result. Use Draft 2020-12 closed objects, unchanged kinds,
`urn:keri:kli:<stem>:<n>`, title `Standalone <role> <stem> v<n>`, string
schema_version and role consts, null TCP. Replace ready oobis with an
empty array constraint (maxItems=0, minItems=0). No discovery endpoint.
Check the actual service binding separately. Serialize sorted UTF-8,
indent 2, ensure_ascii=False and one LF. Freeze byte counts, hashes and
descriptor digests in the implementation packet before coding.

Embed ordered `anyOf` full documents [v1,v2,v3,v4] then append v5 for
run item and start result (ready), run result (stopped). #4841/#4928
apply. Disjoint required consts enforce exclusivity. jsonschema 4.26.0
oneOf can lose branch-local reference scope. Require offline whole-schema
validation of every version plus exact ordered branch equality and explicit
requested-role match. Refuse substitutions, extra branches and duplicates.
Package all six new documents explicitly, move decoys beyond v5, run wheel
and rebuilt-sdist tests. Preserve global schema URNs and old envelopes.

### P8-W · Observe rotation before extending controller authority

`app/watchevidence.py:11–39,167–172,320` limits W1 to inception and
sequential interactions. Keep its generation, independent sources,
quarantine, signed add/cut and pinned nontransferable C. W=A expands only
a single-key transferable nondelegated subject under explicit enrollment.
Revalidate stored evidence under a new policy generation before activation.
No reinterpretation of old conflict latches.

* Verify continuity, SAID and prior digest. Replay on disposable state via
  Kever. Require signatures meeting the new current threshold and sufficient
  distinct prior commitments exposed by valid signature indices and ondices
  (`core/eventing.py:2434–2555,2888–2899,2977–3016`). Mere equality of
  key lists is insufficient. Reject exhausted commitments and partial sets.
* For a forward rot, derive ordered survivors then ordered additions from
  prior witnesses. Reject duplicate, unknown cut, existing add, overlap
  or invalid bt (:2680–2766). Verify indexed receipts for the rotation and
  following interactions against that **post-rotation** order and threshold.
  Earlier evidence uses its historical set. A zero-witness result may be
  protocol-valid but cannot satisfy independent watcher evidence.
* Fetch only pinned loopback KEL endpoints. Discover the candidate from
  verified prior evidence or separately pinned enrollment, then fetch the
  bounded ordered union of old and new witnesses. No endpoint learned from
  unverified data. Require W1 independent source agreement per applicable
  segment plus distinct signature thresholds. Never count a source response
  as a receipt. Missing overlap evidence, unavailable pins, over-budget
  union or generation change blocks advancement. Keep W-100 numeric limits
  across the **whole** round. Preserve accepted history and publish only
  after atomic generation recheck. Cut discards pending work.
* G-2 needs a precedence gate. Kever.rotate (:2639–2679) rejects ordinary
  rot at or below lastEst.s. Recovery above lastEst.s through the current
  interaction tip needs the accepted predecessor at sn−1 and full validation.
  deriveBacks (:2729) short-circuits for non-advancing sn. Never assume
  ordinary forward witness derivation handles recovery. Preserve both
  histories. Hold candidate recovery as unresolved, suppress affirmative
  observations and revalidate from the predecessor. Never automatically
  promote or classify as duplicity from equal sn alone. Proven incompatible
  histories retain conflict. Require separately reviewed Kevery acceptance,
  supersession, stale, escrow and witness-change vectors and precedence
  table before enabling rotation. No automatic fork switch.

W=B keeps W1 unchanged. Transferable C would need establishment-bound
threshold verification, rotation and grant revalidation. Delegated C or
subject needs delegator KEL, anchor and supersession proof. Group control
needs member history, index mapping, multisig escrow, cut and recovery
rules. Each needs a later advisor memo and operator decision. No new
controller authority here.

### P8-L · Separate metadata, inspection and cutover

**L1 (#4994).** `tools/legacy_inventory.py:83–112,245–254,619–644`
has four legacy kinds. Invalid or empty collections produce no slots,
so everyone("owners-invalid") returns an empty tuple. Add a versioned
checked wrapper returning a closed {reason, summaries} with reason
owners-invalid and zero summaries for a malformed or empty collection.
Keep the tuple API. Keep owners-over-limit, duplicate-slot and per-row
owner-invalid distinct. Validate collection and bounds before iteration.

Add metadata-only db, ks and acdc owners at keri/db, keri/ks and
keri/acdc/reg plus optional base and haberyName. Derive beneath held head,
validate segments, no-follow walk and stat/fstat directory and data.mdb.
Compare capture origin and snapshot (device,inode) separately, recheck
full identity before and after. Refuse aliases, hard links, changes and
unresolved ownership before inspection. Report possible sharing without
merging owners. No LMDB open for these three kinds, even through an alias.
Only legacy Reger/Mailboxer inspection may reach :425 on verified immutable
disposable read-only snapshots. Preserve grouping on cancellation (#5034).
Test by poisoning open and counting zero calls on invalid manifests and
metadata-only paths.

**L2 / W-12.** Recommend hold. Alternative L2=B permits a disposable
rehearsal only. Stop and fence every writer and reader, prove ownership of
all legacy aliases, independently snapshot, retain the immutable original
and record versions, table flags, keys, values, duplicate order, counts
and digests. Stage into a fresh isolated destination one environment at a
time. Refuse shared, mixed, unowned, incompatible or incomplete sources.
Never split, rename in place, upgrade silently or touch a live source.

Verify legacy Reger (`vdr/eventing.py:2362,2469–2488`) including oots,
twes, taes and all TEL, credential, anchor and escrow rows. ACDC RegBaser
is a different store. Preserve KEL evidence and outstanding work. Compare
Mailboxer tpcs. topic ordinals including gaps, next append position and
msgs. digest→bytes (`app/storing.py:98–124`). Poller db.tops belongs to
the reader (`app/indirecting.py:1544,1633`). Preserve and test its high
water marks without resetting remote readers. Prove the first new message
is visible exactly once at each retained cursor. Require independent
logical replay and byte comparison, crash tests at every stage, and an
all-store configuration switch rehearsal. Roll back before new writes by
fencing destination and restoring the verified original selection. After
writes, freeze both sides for reconciliation. Never blindly roll back,
delete source or switch production. Real cutover needs separate approval.

### R1a · Backer hosting stays closed

W-101 R1a remains binding. Legacy backerIssue/backerRevoke
(`vdr/eventing.py:441,491`) do not provide a V2 receipt exchange.
Require an interoperable receipt specification, constructor and consumer,
membership at each rotation, threshold and anchor verification, durable
anti-equivocation, escrow recovery and independent peer vectors before
reconsideration. No role, listener, signing, provisioning or store access.

## Wave order, ownership and acceptance

Each row requires an independently approved commit before dependent work.
Supervisor assigns integration to one owner. No simultaneous edits to
the same files. All gates use isolated scratch HOME and TMPDIR verified
before imports, zero live-store changes and no external peers.

| Wave | Library and service owner (dev-core) | Adapter or test owner (dev-commands) | Required evidence |
| --- | --- | --- | --- |
| 0 | Pin lifecycle, role plans, limits, table capacity and reservation matrix | Freeze schemas, refused inputs and independent request/reply vectors | Operator selections and reviewed packets. Unproven branches remain disabled. |
| P | Offline custody service and reservation checks | init, provision, client and maintenance adapters with doubles | Fresh roots through restart for each accepted role. Contention, passcode poisoning, symlink swap and interruption after each write. Existing three roles unchanged. |
| C | Opt-in issuer export and verified publication/mirror provisioning | Offline import fixtures and explicit revision CLI | Lost capture, forged anchor, wrong root, truncation, duplicate, restart and checkpoint rollback refuse safely. Test intact signed originals. |
| H1 | P live authority, replay and bounded servant | Independent wire peer and v4 adapters | Refuse forged or wrong peer, expired, bypassed, replay after crash, concurrent duplicate, over-limit, revoked and swapped cursor before disclosure. |
| H2 | O sync owner, immutable view and local lookup | v5 adapters and privacy probes | Stall fetch, cancel, restart, stale and conflicting KEL, zero wallet-triggered traffic. Join and close all dynamic resources under lease. |
| W | Watch evidence only after G-2 review | Transition and precedence vectors | Independent old/new witness sets, threshold failures, legitimate recovery versus conflict, cut during fetch. May overlap H only on disjoint paths after P. |
| L | Review custody and rollback proof | L1 tool and tests, then optional disposable L2 rehearsal | Metadata-only zero opens, interrupted grouping, full escrow and cursor parity. No production moves. |
| Join | One integration owner runs full gate | Verify installed descriptors, examples and help | Exact parent and SHA, both offline validators, full regression, packaged CLI, canary and independent review. |

No decision here grants a push, deployment, live data access, mixed-version
writes or a change to core cryptographic processing.
