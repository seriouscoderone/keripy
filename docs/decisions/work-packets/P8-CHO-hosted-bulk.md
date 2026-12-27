# W-125 · P8-C+H+O engineering contract

Wave 0 proposal · architect · 2026-12-25 · [Operator choices](W-125/SIGN-OFF.md)

[ADR-014](../ADR-014-hosted-layers-and-provisioning.md) lines 121–325,
operator #5539 C=A H=A O=A, W-122/Q1 §§1b–1f and §2
(W-122-phase8-hosted-provisioning-audit.md), W-101 R1b/O2 and
[P8-P](P8-P-offline-custody.md) at parent
`6b7dd2182c73c1e84b3a97bbe29af2e5454e3152` govern this packet.
Source references are under weboftrust/keripy src/keri at
`2699ea91fcd18b8e996b34bab6236eb72b697d65`.
Python 3.14.7, HIO 0.7.24, LMDB 3.0.0, jsonschema 4.26.0.
Separate encrypted roots for issuer I, publication service P (registrar)
and observer O. Only I issues. Readers contact O only. No shared database,
new dependency, public service, general relay, discovery or live enrollment.

**Scope of H=A.** Replace only the W-101:242–254 enabled-KRAM condition
for synthetic data on one isolated single-trust host. No KRAM on these
links. Disabled policy and persist=False cannot enforce durable replay
(core/kraming.py:1018–1037,1109). Signatures and loopback give no secrecy.
Deny cross-host and sensitive deployment pending independent transcript
and confidentiality review. No change to other routes or global defaults.

## C · Preserve the original publication

Provide library-only `finalizeCaptured(*, registrar, batch, directory, budget)`
in acdc/bulkcapture.py. Caller holds exclusive issuer and export custody,
supplies a retained private directory descriptor outside all stores and
the original staged, anchored batch. No CLI signing surface. Ordinary
Registrar.finalizeBulk and RegBaser remain unchanged. See
acdc/registraring.py:48–79,737–768,896–1034 and acdc/registering.py:88–105.
The process-local batches map disappears on exit. Stored bodies alone
cannot reproduce the signed disclosure.

1. Preflight bounds, cancellation, empty or verified contiguous prior
   export through n−1, matching master, prior SAID and issuer accepted
   frontier. Refuse missing originals, competing work, stale directory
   identity or existing n before calling finalizeBulk. Serialize with
   every issuer writer. Record and fsync an exclusive pending intent
   `pending` containing compact [master,n,updateSaid] and sync directory.
2. Call registrar.finalizeBulk(batch) **once**. Require bulkStatus(master,
   updateSaid) phase published and batch None. Under the same lease freeze
   PublishedBatch from that exact _bulkStates[master].batches[updateSaid].
   Compare rip, event and ordered child raw bytes against accepted master
   inception and staged input, and stream against bytes(returned stream).
   Require the returned response.raw as exact leading body, V2 rpy by I,
   /acdc/bulk/create with a={rd:master,d:updateSaid,sn:event.sad["n"],
   tuid:batch.tuid}. Verify original attachments and chain as below.
3. Write acdc/bulkreading.py:316–337 encodeRecord(frozen) verbatim.
   Name each immutable record by ASCII recordKey(n), b: plus 16 lowercase
   hexadecimal digits. Publish cumulative `manifest-<16hex>.json` last.
   Exact closed shape below, v integer 1, I prefix, master inception
   digest, rows in increasing order 1..n, byte lengths and lowercase
   SHA-256 over each entire record. For all offline canonical JSON use
   sorted compact UTF-8, ensure_ascii=False, no LF unless specified.
   Limit manifest to 32768 bytes. No supplied paths or extra files.

~~~text
{"issuer":I,"master":master,"records":[[key,length,sha256],...],"v":1}
~~~

4. Use relative no-follow exclusive writes in held 0700 directory, owner
   0600 regular single-link files, check identities, full write, fsync,
   close, directory fsync and exact reread for each publication. Retain
   earlier manifests and check every prefix. Clear pending only after
   durable verification and sync directory again. Return (response,
   immutable stream bytes, manifest SHA-256). Separately authenticate
   that digest via operator custody outside the export medium. A digest
   carried beside the record alone confers no authority.
5. Any interruption after entering finalization has possible issuance
   effects. Report capture-gap and last independently verified prefix,
   quarantine unresolved intent, mismatch, short write or extra tail.
   Compare export to independent issuer history on restart even if
   pending is absent. Never retry issuance, skip a height or regenerate
   attachments. A separate offline verification of identical originals
   is idempotent without calling finalizeBulk. Recover only from retained
   originals under reviewed custody. Lossless operation needs a separate
   transaction decision. No guarantee across issuer and filesystem commits.

## B · Provision and revise while stopped

Apply P8-P A–C including S1 before reads, explicit selectors, --yes,
single passcode source, descriptor separation, private paths, exclusive
node lock then full installation lease, marker transitions, identity
rechecks, cancellation and reopen before final unlink. Gate on approved
P implementation. Extend `kli node init --role registrar|observer` with
mandatory --http H --no-tcp --enrollment-fd E. Export the same three
public frames with the selected role. Use P8-P provision syntax with
these roles, --expected-aid and --manifest-fd M. Add `kli node registrar
revise` and `kli node observer revise` with the mailbox revise common
options, no role flag. Require --capture-fd D only on registrar provision
and revise, a borrowed read-only private directory descriptor for C.
Check all descriptors before consuming any, including D descendants.
No implicit init, online writes by maintenance or automatic recovery.

Extend the P8-P fence role set and maintenance operations registrar-revise
and observer-revise. Require admitted matching role, absent marker and
old epoch comparison for revise, then exclusive applying with null ports.
No role change. Init and provision retain creating → awaiting → applying
→ absent. Any pending or malformed fence blocks every service after lock,
including child. Keep P8-P v1 private schema bytes unchanged. Package
separate closed node-bulk-manifest-v1 and node-bulk-result-v1 local
schemas for these branches under cli/common/schemas with .schema.json
suffix. Freeze their exact bytes with independent tests before adapter
integration. Result copies P8-P success shape with only the new valid
operation/role pairs, init pending, provision provisioned, revise revised.
For init and provision embed ordered anyOf of the full P8-P result
then bulk result, checking operation and requested role separately.
Revise embeds only bulk result. Apply P8-P E error, consent and redaction
rules. Declare init and observer revise kel-irreversible. Declare
provision and registrar revise tel-irreversible with ordered read,
local-write, kel-irreversible, tel-irreversible effects to cover P import.
No network effects offline. Reject --capture-fd on every other branch.
No evidence, credentials, ports of peers or reader lists in diagnostics.

**M.** Same strict bounded decoder and evidence checks as P8-P C. Closed
object with all fields below. Authenticate M itself by private operator
handoff and verify checkpoint and capture digest against independently
held records before admission. Never trust media as the source of pins.

| Field | Exact input |
| --- | --- |
| schema_version, operation, role, aid | "1", provision or corresponding revise operation, selected role and actual service AID |
| prior, epoch | null on provision or exact current policy epoch on revise, then fresh shared 16 random bytes lowercase hex32 distributed offline by operator to P and its O peers only |
| checkpoint | encodeCheckpoint array [issuer,masterRipSaid,tuid,lastMasterSn,lastUpdateSaid,mainRoot,kelSn,kelSaid,capturedUtc] per acdc/bulkreading.py:234–280 |
| capture | authenticated lowercase manifest SHA-256 for P, null for O |
| peers | sorted unique by aid, 1–8 O on P or exactly one P on O. Each {aid,http,end,loc,evidence} with integer port, accepted end and location reply SAIDs and P8-P three enrollment frames |
| readers | [] on P, 1–8 sorted unique {aid,evidence} on O with one signed nontransferable inception frame each |
| kel, observation | ordered signed issuer KEL frames through pin with finality evidence, independent [issuer,sn,said,observedUtc] on O or null on P |

The shared epoch alone is an explicit exception to P8-P's no input epoch
rule. Require independently coordinated random rotation, never reuse.
Stop and drain the full affected group before revision. Activate only
after matching revisions verified across participants. Mixed epochs
refuse traffic. Replace entire allow-lists. Offline exclusion revokes,
including old outstanding work. Reject identity collisions, self grants,
duplicate ports, unexpected endpoint roles or non-loopback locations.
Verify independent KEL acceptance and endpoint authorization in Baser
including exact http://127.0.0.1:H/ and evidence SAIDs. No online resolution.
Require distinct nontransferable single-key services and readers. Preserve
issuer historical thresholds and witnesses. Observation binds accepted
issuer event and original reliable time. No future timestamps. No forged
freshness on revision. Same root, issuer, master and tree only, no pin
rollback or same-height substitution. Higher pin requires verified prefix
continuity and nonregressing KEL. Preserve prior complete mirror while
advancing trusted pin. Never install operator-supplied mirror pages.

**Exact targets.** Four WRITE claims in order below R, omitting empty
base, including when running with publication read-only.

~~~text
ks    keri/ks/BASE/NAME
db    keri/db/BASE/NAME
cf    keri/cf/BASE/NAME.json
acdc  keri/acdc/reg/BASE/NAME
~~~

Create only under fresh init. Empty CF exactly {}. Use P8-P encrypted
one-habitat creation. No issuer key, legacy reg, mailbox or alias path.
Enforce W-101:130–171 and acdc/regbasing.py:77–118. Preopen existing
environments and exact named handles with create=False, checking flags,
version and ownership before writers. No generic Regery startup. Require
evts., ancs., tels., heds., maes., ooes., sits., regs. and exactly one
of bulkpub. (P) or bulkmirror. (O), no foreign application rows.
No other role may admit the bulk Baser markers, even empty or malformed.

* Baser bulkpolicy. has only binding, closed ≤16 KiB JSON per
  acdc/bulkreading.py:544–625. v=1, role publication or observer,
  root, root_dev, root_ino, name, base, alias, aid, epoch, issuer,
  master, peers (AIDs), checkpoint. Implement a separate equally strict
  observer validator. Compare all to actual retained objects and pins.
* Baser bulkbind. only binding = {v:1,aid,epoch,http,peers,readers,
  observation,capture}, peers omit evidence, readers are AIDs. ≤16 KiB.
  Baser bulkseen. per H. All three default flags, created offline only.
  Write policy, bindings and replay initialization in one Baser commit.
  Recheck accepted rows independently. Reject missing or split state.
  No transaction spans stores. The applying fence covers every commit.
* P reads D under limits. Reject pending, aliases, missing or extra
  files, mismatched manifest chain or noncanonical records. Verify
  every height from inception on fresh state. Before any unframed
  ingestion enforce W-116 (acdc/bulkreading.py:690–725), direct V2
  groupParsator framed=False processive=False on fixed bytes, immediate
  StopIteration with one result and empty buffer. Close on yield or
  refusal. Never parse by spinning. Require historical signature sets,
  exact ordered disclosures, SIT replay via ingestSitBatch, vetAnchor
  for rip and update through kelSn and cumulative roots per :835–868.
  In one bounded RegBaser transaction append immutable b: rows,
  evts.[said]=raw, tels.[_onKey(registry,sn)]=said including inception
  and children, ancs.[master event said]=Number.qb64b + Diger.qb64b
  from verified anchors. Require byte equality on existing rows.
  Check exact expected key sets, _checkLocal (:660–687), then head =
  encodeCheckpoint last. Reopen via openPublication (:775) before
  release and every start. No online publication changes.
* O starts without b: rows, tip or complete. Verify _rebuild
  (acdc/mirroring.py:334–369) on reopen, exact 1..tip, complete a
  proven prefix. Only ingestPage may advance. No seed from P stores.

## H · Fixed exchange

Use core/eventing.py:1001–1096,1098–1188,1563–1567,1835–1846,1916–1924.
HTTP/1.1 IPv4 loopback POST only, fixed numeric host and port, one request
and connection close. No query string. Each success direction has one
application/cesr Content-Type and exactly one CESR-ATTACHMENT and
CESR-DESTINATION (case-insensitive names, destination equals signed dst).
Body is exact compact V2 JSON from query or reply with pvrsn and gvrsn
Vrsn_2_0, pre=i, stamp=dt. Require standard ordered v,t,d,i,dt,r,rr,q
or v,t,d,i,dt,r,a, valid version length, SAID and exact rebuild. Use
messagize(serder,cigars=[cigar],gvrsn=Vrsn_2_0) suffix as ASCII header,
one AttachmentGroup enclosing one NonTransReceiptCouples with one
pinned nontransferable Verfer and Cigar over the exact body. Reject
duplicates, other groups, surplus bytes, padded or alternate encodings,
unverified senders, destination substitution and unknown fields before
dispatch. Bound decoding first and compare reconstructed suffix bytewise.
No ambient parser, escrow, forwarded responses or generic signer.

All q and a objects closed, required in listed order. dt is UTC with
six fractional digits and +00:00 per acdc/bulkreading.py:222. nonce
is independent fresh random CESR Noncer qb64 on each attempt. request
is the outstanding qry SAID. Arrays are inline JSON, no numeric coercion.

| Request i → dst, r, rr | q | HTTP 200 reply i → dst, r=rr, a |
| --- | --- | --- |
| O → P, /bulk/page, /bulk/result | {dst,epoch,checkpoint,cursor,nonce} | P → O, {dst,request,epoch,checkpoint,priorCursor,batch,nextCursor,done} |
| reader → O, /bulk/lookup, /bulk/observation | {dst,epoch,nonce,registry,sn} | O → reader, {dst,request,epoch,result} |

Page epoch is the shared service policy epoch. Lookup epoch is **only**
the per-start challenge below. Require exact checkpoint equality. Cursor
[masterRipSaid,tuid,afterMasterSn,afterSaid] begins at [master,tuid,0,master].
Use bulkreading.page (:937–995) verbatim for transitions. For n<head,
priorCursor equals request cursor, batch is canonical unpadded base64url
encodeRecord bytes for n+1, prior digest matches, next advances exactly
one to event SAID. done true exactly at matching height, SAID and root.
Only exact terminal request returns null, unchanged cursor and done true.
No child filtering. O allows one outstanding request. Check peer, signed
correlation, epoch, freshness, pin and prior before decoding. Consume
once, clear on failure, disconnect, cancellation or restart. Late replies
never enter ingestion. Decode with decodeRecord and W-116 then construct
Page. Only verified issuer replay can commit a page.

**Replay.** Use reliable UTC integer microseconds and independent
monotonic deadlines. Accept ±30 seconds inclusive. Refuse backward UTC,
missing, malformed or regressed state. Offline create bulkseen. key
`floor` = unsigned 8-byte big-endian UTC microseconds, initialized at
provision. P additionally holds ASCII keys `r:<epoch>:<O>:<request>`
with same-format expiry dt+30 s. No other entries. Validate full bounded
state at start. On revision preserve or advance floor, retain unexpired
rows across epochs against total capacity. Never recreate on runtime
open. O stores only floor here. Compare with the current clock under custody
and before each operation, including sweep. Normalize comparisons to
integer microseconds without float rounding at the inclusive boundary.

After authenticating P's incoming request and checking policy and pin,
before any grant or cursor lookup, serialize admission in one Baser write
transaction. Recheck floor and epoch, advance floor to now, insert key
without overwrite, require durable commit. Duplicate, lost race, full
table or uncertain write never reaches page. Count at most 4096 rows
per root, sweep at most 32 inspected rows/tick with rolling cursor, delete
only expiry < now under nonregressing persisted floor. No eviction to
make space. At O worker persist floor before sending and before accepting
each checked reply. Reject rollback on every output check. Suspected
storage rollback requires offline quarantine. Local media restoration
is outside the trust boundary.

**Grant lifetime.** FixtureAuthority (:885) remains test-only. Attach
one private live authority to verified Publication. Only the committed
admission path may install a grant object, retaining exact identity,
request, O, P, master, epoch, cursor and expiry. Under publication lock
validate _admit, mark consumed before work including busy and conflict,
limit to one outstanding per peer and four total through last write.
Use both page deadline and UTC expiry (exclusive upper bound dt+30 s
plus one microsecond). Recheck _still, identity, generation, epoch,
stop and both clocks before each write including queued fragments.
Discard unsent bytes on refusal. Release issued and consumed references
under lock in finally after transport completion or abort. Reject copied
or retired grants. Object IDs never replace durable replay. No public
mint, arbitrary cursor oracle or wallet route on P.

**Servant.** Follow app/indirecting.py:415,1040 and ADR-011 R3(b), R4,
R9. Register each resource before scheduling. Attribute a fault to one
connection only with exact owner and generation. Guard construction,
iteration, partial send and close. Contain attributed failures, close
iterators on every path. Ambiguity or failed close invalidates ready,
stops accepts and drains the node. No late write or callback after
revocation. Prove listeners, clients and workers quiescent before unlock.

| Bound | Rule including both inbound and outbound parsers |
| --- | --- |
| Transport | 16 connections, 2 accepts/tick, 16 KiB receive/client/tick clipped to remaining capacity. 24 headers, 8192 aggregate bytes including framing, 4096 attachment bytes. Bound line and partial reads within aggregate. |
| Bodies | Request ≤16 KiB, page response ≤544 KiB including base64, decoded ≤384 KiB. Lookup reply ≤16 KiB. Require one canonical Content-Length on requests. No transfer coding on requests, upgrade, redirects, keepalive, conflicting lengths or folded headers. Require exact length on responses or strict chunked alone with bounded overhead ≤8192 bytes, no extensions/trailers and exact end. Ignore incidental Date/Server only. No 204 success. |
| Work | acdc/bulkreading.py:93–102 LIMITS may only tighten. 128 updates, 512 registries, 2048 leaves, 16 children/page, 16 KiB/event, 64 KiB stream, 512 KEL events, 8 signatures and witnesses, nesting 32, 64 MiB table and 128 MiB working memory. Charge simultaneous buffers and view copies. |
| Time | From accept or fetch start through last byte ≤5 s/page, ≤1 s/local read, ≤120 s/rebuild or round. Earliest enclosing deadline wins, including startup and stop. No timeout reset on progress. |
| Failure | Empty 400 malformed, 413 oversize, 403 unauthorized or replay, 409 authenticated cursor conflict, 503 busy or unavailable. Close on ambiguous framing or after partial output. All non-200 fail fetch. Never echo data or retry in round. |

## O · Ownership and privacy

1. Under existing runtime lease authenticate and verify stores. Freeze
   detached policy, public keys and service signing selector. End every
   transaction and cursor. Transfer exclusive Baser and mirror ownership
   once to one registered non-daemon thread with a generation-tagged
   acknowledgment barrier. Before ready require openView, validated
   local prefix, functioning stop and bound listener. No network success
   required. A corrupt prefix blocks readiness with zero fetches.
2. Main Doist alone owns Keeper, listener and reader replay. Use
   Manager.sign with explicit prevalidated public verfers, indexed=False
   (app/habbing.py:1459–1482, app/keeping.py:1259). Never consult
   hab.kever or shared db from main after transfer. One capacity-one
   request/reply rendezvous for worker page signing. Main builds the
   exact signed qry from frozen peer, pin, epoch and typed cursor,
   generating dt and nonce itself. Return detached bytes and request
   SAID. Reject arbitrary bytes, route, key choice or stale generation.
   Service before reader work every tick. Reserve scheduling and signing
   time independent of reader load. Bound waits by cancellation and
   remaining deadline. No transaction held across rendezvous or fetch.
3. At startup and every 300 monotonic seconds from that origin submit
   one round if idle. Skip missed ticks and overlap, never queue catch-up.
   Worker calls mirroring.syncRound(baser=mirror,db=db,checkpoint=pin,
   fetch=fetch,budget=budget) (:524–559) unchanged. Its pre-fetch KEL
   and prefix replay must succeed. Complete pin means zero requests.
   fetch(cursor) is synchronous only here, fixed loopback, no DNS,
   proxy, redirect, fallback or implicit retry. Bound connect, send,
   receive and verification by remaining page and round time.
   ingestPage (:407) commits each verified page atomically. A later
   failure preserves that prefix. Never publish partial as complete.
4. Build openView (:615) on worker with independent KelObservation.
   Publish only detached frozen MirrorView or fault with generation
   through a synchronized capacity-one slot. Replace atomically, reject
   stale generation, never mutate a backing mapping. On transport stall
   serve previous view with real age. On verification or storage fault
   publish conflict or unknown as applicable, never silently keep a
   positive answer. Stop on lost custody. No extra environment, nested
   scheduler, shared mutable handles or asynchronous orphan.
5. Drain invalidates readiness and reader challenge first. Stop ticks,
   cancel waits and interrupt owned socket with shutdown, worker closes
   it, ends transactions and acknowledges termination. Join before
   ownership returns to main for cleanup. Never block the Doist waiting
   for network. Poll completion cooperatively then join finished thread.
   Failed join or ambiguous close is fatal, retain custody and fail
   closed pending supervised teardown. Hold O if lifecycle proof fails.
   A cooperative rewrite requires separate design review.

**Reader.** Generate 32 random bytes lowercase hex64 on each start.
Publish only to owner 0600 R/run/bulk-reader.json under held 0700 run
directory, exclusive, synced canonical {aid,generation,epoch}. Check
identity before removal. Refuse unsafe or stale file until verified
offline cleanup. Hold immutable reader allow-list and keys in memory.
Authenticate lookup independently. Require canonical registry Diger
qb64 and integer sn 0..2^63−1 excluding bool. Reject old epoch. Consume
(epoch,reader,request) once before lookup in loop-owned memory using
H's inclusive expiry, floor, sweep and 4096 cap. On rollback refuse
until reliable. Never use this challenge for P access.

Call mirroring.lookup(view=view,registry=registry,sn=sn,now=awareUtc)
(:688–729) only. Closed result in order status, checkpoint,
verifiedThrough, kelThrough, ageSeconds, lagBatches, eventSaid.
Use checkpoint array, (sn,said) pairs as arrays, unavailable values
null. Preserve precedence conflict, unknown, stale, observed,
absentAtCheckpoint. Only observed includes non-null eventSaid. Age
over 300 s, KEL observation over 120 s, any lag or newer KEL makes an
otherwise usable view stale. Sync cannot renew evidence time. Absence
is checkpoint-relative. No credential validity assertion.

**Release veto.** Reader path may never touch Baser or mirror for lookup, signal
the worker, request evidence, affect sync scheduling or log payloads.
Response signing is a separate loop-owned operation. Compare instrumented
outbound traces under identical clocks, nonce lengths and faults with
zero, repeated, missing, stale, hostile and saturating reads. Require
identical scheduled ticks, actual send times at scheduler resolution,
destination, cursors, counts and sizes. Trace sockets, DNS, queues,
signer and scheduler. A stalled fetch must allow a bounded read from
the previous view or unknown. Any wallet-triggered traffic, delay,
retry or starvation holds O.

## N · CLI and frozen resources

Extend run and start explicitly with --role registrar (v4), then observer
(v5). Retain witness default and all old forms. Require role-matched
profile or six explicit fields --head-dir --name --base --alias --http
--no-tcp, current profile precedence, no TCP/defaults, expected AID,
--yes and existing one-shot passcode controls. No inference from stores
or profile. Keep role-free status and stop. Carry selected role through
strict projection, claim recomputation, preflight, writable admission,
detached child handshake, PID/generation check, readiness and shutdown.
No ready until custody, replay, service binding, pin, worker where
applicable, listener and stop checks pass. Verify actual HTTP port
independently. No discovery. NDJSON run emits one ready item then final
record, JSON final only, start returns ready, only duration expiry
produces stopped. Preserve signals, old envelopes and global URNs.

The following executable Python 3.14 definition freezes all six byte
strings in docs by filename from the pinned v3 resources. Run at repository
root. Install each value of docs verbatim at base / name. The digest
includes the terminal LF and is the descriptor digest for the tuple
(filename, $id, digest) in cli/common/node_options.py:128–140,664–685
and profile selection in cli/common/node_addressing.py:272.

~~~python
from pathlib import Path
import json, hashlib

base = Path("src/keri/cli/common/schemas")
docs = {}
for version, role in [(4, "registrar"), (5, "observer")]:
    for stem in ("node-profile", "node-ready", "node-run-result"):
        name = f"{stem}-v{version}.schema.json"
        doc = json.loads((base / f"{stem}-v3.schema.json").read_bytes())
        doc["$id"] = f"urn:keri:kli:{stem}:{version}"
        doc["title"] = f"Standalone {role} {stem} v{version}"
        p = doc["properties"]
        p["role"] = {"const": role}
        p["schema_version"] = {"const": str(version)}
        if stem == "node-ready":
            p["oobis"] = dict(type="array", minItems=0, maxItems=0)
        raw = (json.dumps(doc, sort_keys=True, ensure_ascii=False,
                          indent=2, allow_nan=False) + "\n").encode("utf-8")
        docs[name] = raw
        print(name, len(raw), hashlib.sha256(raw).hexdigest())
~~~

~~~text
node-profile-v4.schema.json 1326 d5fb31b1fcace15245bfd8a982c22e08cf9e06719a203e6b09db969c262c59d6
node-ready-v4.schema.json 1285 afa4fc6f9d9f3edea01da890221175afcba0d32b90e913f43fd13455b5137ba8
node-run-result-v4.schema.json 789 d404888ee9fd5cd366b8500d09e39a5edf7017fc33c399186a3e0f208d578422
node-profile-v5.schema.json 1324 f7290c499f991cefecb466ee30ee8d6af3bf82eceaa5e78fe808e12ebacb253e
node-ready-v5.schema.json 1283 fb56d1140e2caad6ecb1fd8ff68149c5356086d95e195ffbee1dab5acc77a504
node-run-result-v5.schema.json 787 0e8b420c185e3cd8d6738529db150e628571ea9e4aa1ee34dd34a8f749ff52f6
~~~

For run.item_schema and start.result_schema use ready. For
run.result_schema use node-run-result. Keep start.item_schema null.
Use exactly {"anyOf":[v1,v2,v3,v4]} then append v5, complete parsed
documents in order, preserving branch-local $id and $defs (#4841/#4928).
Disjoint required const pairs select one role. jsonschema 4.26.0 oneOf
can lose local reference scope. Reject wrong order, duplicate, missing,
extra or modified branches even when a sample validates. Validate the
whole Draft 2020-12 union offline and enforce explicit role equality.
Check profile separately before projection. Freeze v1–v3 bytes.
Explicit package entries, v6+ decoys, installed wheel and rebuilt
sdist coverage required. No run-time generation or resolver access.

## Waves, ownership and gates

Supervisor pins reviewed P8-P integration and assigns native work before
edits. Each stage below has disjoint owners. Reuse of a path in the next
stage requires the preceding approved integration SHA. No partial branch
ships. Source paths below expand under src/keri, tests under tests with
the same package prefix. Keep all library imports independent of cli.

| Stage | dev-core | dev-commands |
| --- | --- | --- |
| C and B | acdc/{bulkcapture,bulkpolicy,bulkreading,mirroring}.py, cli/services/node_{custody,enrollment,planning,admission,coordination}.py and respective unit tests. Own export, provisioning, exact stores and locks. | cli/common/{node_custody_options,catalog,dispatching}.py, cli/kli.py, cli/commands/node/{init,provision,registrar/revise,observer/revise} modules and sidecars, package initializers, both private bulk resources, setup.py and matching adapter/catalog tests. |
| H and N4 | acdc/bulkreading.py private authority, app/{bulkwiring,bulkserving}.py, cli/services/node_{planning,admission,coordination,runtime,daemon}.py and their unit tests. | cli/common/{node_options,node_addressing,catalog}.py, cli/commands/node/{run,start} modules and sidecars, three v4 resources, setup.py and adapter/package tests. |
| O and N5 | app/bulkobserving.py, acdc/mirroring.py, same service files and their unit tests. Reuse H wire codec. | Same N4 adapter paths with three v5 resources. Keep v4 bytes. |
| Joined after each pair | Merge reviewed heads without source fixes. Own tests/cli/test_node_bulk_contract.py, existing cross-role CLI contract tests and docs/kli-node-bulk.md at repository root. | Supply installed artifact evidence. No edits to joined tests. |

Freeze the P8-P execute seam with additional keyword capture=None,
a checked borrowed directory capability only on P import. Services
revalidate authorization, manifest bytes, all claims and matching
capability. Adapters never open databases. Library wire codec takes
bounded bytes and detached policy and returns typed verified requests
or responses. No exposure of grant creation through CLI. Use doubles
on adapter branches and real stores on joined heads. Return defects
to the owning branch. Any extra shared path requires reassignment.

**Fixtures.** Each row is mandatory for its stage on the exact candidate.
Run only after scratch HOME and TMPDIR verification before imports,
canaries intact, isolated persistent disposable roots, synthetic identities
and fixed private peers. No external network. Record code SHA, environment,
commands, expected and actual outcomes, redacted evidence and cleanup.

| Gate | Positive and adversarial evidence |
| --- | --- |
| C1 | Two genuine anchored updates with multiple ordered children. Byte compare every returned stream. Restart P without issuer memory. Kill before and after finalize, each sync, manifest publication and pending removal. Prove gap detection, no duplicate issuance and no change to default issuer persistence. |
| C2 | Reject absent height, changed child order, truncated or appended CESR, missing historical threshold, wrong anchor, switched root, altered manifest and digest from same medium. Include W-116 intact and truncated corpus under watchdog. Verify refusal before unsafe ingest. |
| B1 | Fresh P/O init, swapped enrollment, successful provision, higher pin revise and peer removal. Inject crash between environments, forged endpoint, foreign role, rogue table, wrong flags, stale epoch, FD alias, lock contention and marker bypass in detached child. Verify read-only publication and empty mirror until sync. |
| H1 | Independent signed transcripts for first, middle, final and terminal requests. Reject changed version, body, sender, attachment, duplicate header, length ambiguity, forged correlation and cursor. Saturate every bound at limit and limit+1. Exercise slow peers, R3/R4/R9 and revocation between partial writes. |
| H2 | Race identical requests, crash after durable admission before output, replay after restart, skew ±30 s and one microsecond beyond, floor loss, rollback, full 4096 and sweep. Count zero grants before commit. Prove release of all live references on every exit. |
| O1 | Trace thread and transaction ownership at startup, fetch, signing, ingest, view swap and join. Hang peer in connect/send/read, interrupt each rendezvous and inject stale completion. No lock release with worker alive. Corrupt prefix yields zero network. Resume from committed tip only. |
| O2 | Run the privacy comparison above including reader flood during hung fetch. Check five statuses, boundary ages, independent KEL lag, absent evidence, forged reader, duplicate request and prior-start challenge. No issuer contact or read-driven task. |
| N | Validate every version alone and embedded, role swaps, extra keys, nonempty hosted oobis, TCP injection, wrong generation, descriptor tampering and packaging decoys. Exercise explicit and profile paths, foreground duration, detached start/status/stop, wrong role and child mismatch. |

Require independent review including lifecycle and privacy evidence before
enabling O. Hold affected stage on any failure. A protocol gap, expanded
issuer persistence, new dependency or changed trust boundary returns for
operator decision. No deployment or push authority.
