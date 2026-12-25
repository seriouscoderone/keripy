# W-100 · W1 standalone watcher engineering contract

Architect proposal · 2026-12-24 · [Decision sheet](W-100/SIGN-OFF.md).
[ADR-013 W1](../ADR-013-node-roles-and-parked-tracks.md) selects design.
[P7-M1](P7-M1-mailbox.md) at dda20f22 supplies the approved common node
baseline. W1 implementation requires independent review, explicit operator
choices and a reviewed mailbox join. No runtime change or upstream action here.

All code anchors below refer to weboftrust/keripy at
`e1031eb7c1cb13d1a9145cf84ecd1c5d747fd37d` in
`~/code/KERI/keripy-wt-arch/`, under src/keri unless stated. Python 3.14.7,
HIO 0.7.24, LMDB 3.0.0, Falcon 4.4.0. No new dependencies.
**Grounding.** Advisor-keri W-100/Q1, #4655, focus A–C and Q1–4,
`~/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/W-100-watcher-wave0-audit.md`.
Adopt the three-store boundary, local baseline requirement and C-i direct
adapter. E and Q below narrow the suggested shared dispatch to avoid
its persistence side effects and the audit's G-1 and G-2 findings.
These are proposed implementation decisions. The direct response
framing still needs a captured exchange before the library gate passes.

## S · Service boundary

One operator, one dedicated nontransferable watcher W, one independently
authorized nontransferable controller C per installation and up to eight
remote observed identifiers O. C may consult multiple independent watchers.
This narrow local deployment isolates subscriptions and bounds admission.
No delegated or group authority. Use V2 JSON for new exchanges, preserve
existing V1 readers. No claim of a new standard or of global freshness.

```python
# app/watching.py
def setupWatcher(*, hby, hab, httpHost, httpPort, owner, diagnostic): ...
# app/watchserving.py
def provisionWatcher(*, db, binding): ...
def readWatcherPolicy(db): ...
```

Validate before allocating. Require existing, open, persistent handles for
the same authorized root and identity, accepted local hab W, literal
127.0.0.1, native int port 1–65535 and callable owner(resource) and
diagnostic(fixed_code). No defaults, creation or fallback. Borrow hby and
hab. Return a list in order of contained HTTP server doer, EvidenceDoer,
ReplyDoer. The driver prepends HaberyDoer. One Doist owns recurrence.
Register every unbound servant, wrapper and outbound client before use.
On owner failure close the unregistered resource and propagate. Track
dynamic connections, requests, response iterators and close callbacks
through drain. Never log identifiers, lists, URLs, input or exception text.

Reuse the approved M1 bounded HTTP construction in app/indirecting.py
behind a private watcher-specific limits argument. Preserve the witness
and mailbox call contracts. Keep _witnessRegister, _TrackingServer,
_ContainedServerDoer and _ContainedStream behavior (:108–271,419–530).
R3(b) closes only an attributable failing peer in the same recurrence.
Ambiguous ownership, failed close, latched R4 error or failed integrity
check ends service through R9. No swallowed BaseException. No changes to
witness defaults. Block on incompatible M1 seams.

Fresh Falcon app, CORS off. Only GET /oobi/W/controller for W's own
verified public controller discovery material (restricted end/ending.py
adapter), PUT / for watch updates and POST / for state. Other paths 404,
other methods 405. Disable auto OPTIONS, HEAD, redirects and query strings.
No watch list, history, witness query, receipt or general OOBI endpoint.
No local mailbox or delivery dependency. No setupWitness, setupMailbox,
WitnessStart, ReceiptEnd, Respondant, Directant, MailboxDirector,
QueryEnd, generic HttpEnd, Oobiery, TEL engine, registry, issuer, verifier
for credentials or receipt cue processing. W signs only scoped discovery
and authorized observations. Poison Hab.receipt and all receipt paths,
even when a remote event names W as a witness. Never feed untrusted
messages to a general dispatcher. F-93/H-27 cannot authorize W1.

### Offline custody and private state

Under the same exclusive locks as run, provision a fresh private 0700 R
and three existing stores. Apply ADR-013 common node identity checks and the
encrypted Keeper checks of cli/services/node_admission.py:474–515.
Require signator, initialized globals and key material, one accepted local
W with sole key W, no next keys, exact alias, empty CF {}, signed controller
end (W,controller,W), exact HTTP location, no TCP or prior service duties.
Preload verified remote C and each O inception with its witness evidence.
On C provision the signed (C,watcher,W) grant and W's controller end and
location. On W import the same signed grant offline. Verify ends.allowed
is True, enabled is not False, matching eans and signed rpys, exact cid,
role, eid and /end/role/add. No grant from argv, profile or network.

Reserve one opt-in non-dupsort named LMDB table `w1.` inside Baser.
Only provisionWatcher creates it, with binding in the same transaction.
Refuse existing server role markers, mixed custody and uncertain provenance.
Check MaxNamedDBs=128 (db/dbing.py:411). Probe create=False under readonly
admission for every role. Only genuine absence permits a non-watcher.
Any w1. presence excludes witness and mailbox. A watcher requires intact
w1. and absent m1policy. Never open mbx to check this. Fail on corruption,
missing evidence, unrecognized rows, denied access or capacity error.
Keep older tools offline. No Baser defaults change, second environment,
live second writer, generic provisioning command or automatic migration.

Key `binding` holds a closed JSON object with exactly v=1, role="watcher",
root, root_dev, root_ino, name, base, alias, aid=W, http_port, controller=C,
grant_said, epoch (32 random lowercase hex), subjects. Match retained R
descriptor, validated paths, address and independently supplied expected
AID. Device and inode are nonnegative native integers. Subjects are 1–8
unique rows ordered by oid, each exactly {oid, inception_said, oobi, witnesses}.
Witnesses are 1–4 {aid,port} rows in verified inception order. Require distinct
nontransferable witness AIDs separate from W, C and O and distinct pinned
loopback ports. Require exact accepted witness locations. Oobi is the exact
string http://127.0.0.1:PORT/oobi/O/witness/B for a listed witness B.
Treat it only as a label. Never fetch it. Configuration changes require
stopped offline review and reprovisioning. Revoking operator custody means
stop, verify lock release and withdraw the grant offline. No live expansion.

All w1. keys ASCII with colon-separated qb64 fields and fixed 32-digit
lowercase hex sequence numbers. Values use strict UTF-8 JSON, sorted
keys, compact separators, no floats, duplicate members, BOM or trailing
data. Encode exact binary frames as unpadded base64url. Binding ≤16 KiB,
all other rows ≤64 KiB each. Enforce types and canonical round trips.
No LMDB transaction or buffer view across yields. Scan and validate on
restart before ready. Protect all data under the store permissions.

## E · Enrollment, removal and replay

`cli/commands/watcher/add.py:52–146` looks up a resolved OOBI in roobi.
It processes /end/role/add locally, then parses a watcher reply locally
and sends history plus that reply. `watcher/list.py:58` reads local ends.
Neither proves delivery. Restrict the tested route to W's sole controller
HTTP end. StreamPoster._chunk and sendDirect (app/forwarding.py:314–354,
404–411) concatenate messages. HTTPStreamMessenger (app/agenting.py:953–985)
sends PUT /, Content-Type application/cesr, CESR-DESTINATION W, one
Content-Length and raw stream body. No separate attachment header.
Reject alternate routes, wrappers, credentials, ambiguous lengths or
extra frames. Capture a real direct exchange. A legacy “submitted” print
has no authority. Do not silently change existing commands.

Use C's V2 JSON habitat and explicit Kinds.json on new calls. Hab.reply
(app/habbing.py:2134–2175) sets top-level i to the signer. Accept at most
one optional exact preprovisioned C inception with verified original
indexed signatures and clone metadata as inert history. Then exactly one
C-signed V2 JSON rpy. Require route /watcher/W/add with a={cid:C,oid:O,
oobi:exact_pinned_label} or /watcher/W/cut with a={cid:C,oid:O}. No extra
attributes. No history import. Verify complete framing, version, size,
SAID, canonical body and one nontransferable Cigar over the original raw
reply, matching C, i and cid. Use Parser.parse with framed input,
processive=False and independent complete-consumption checks. Reject
unverified or discarded material. Enforce applicable KRAM checks. Assert
current grant and operator binding before lookup and again before commit.
No data-dependent denial details. No pending authorization queue.

In core/eventing.py:5639–5730 processReplyAddWatched accepts via Revery,
may queue oobis and then separately pins wwas and obvs. Keep that legacy
path off W. In one Baser transaction compare the previous accepted
reply timestamp and commit `watch:C:W:O` exactly {frame,said,dt,enabled}.
Use signed outer UTC dt within ±30 s and strictly increasing per tuple.
Retain cuts as tombstones. Reject stale, equal, replayed or reordered
updates with 409. Fail closed on clock loss or rollback. Missing prior
row permits add only. A fresh cut disables even an already disabled row.
Return 204 only after commit. Only this row plus valid policy authorizes
work. No server projection into shared client obvs or wwas is needed.
For the admitted nontransferable signer enforce Revery.acceptReply's
signer and later-time rules (core/routing.py:238–295) directly against
the retained signed frame. Compare parsed UTC instants, never strings.
Require both old and new signature evidence to verify when replacing
a row. Test parity with the non-lax library on isolated valid inputs.

The library client supplies watchclient.setWatch(*, hab, watcher,
watched, enabled, owner, diagnostic). Return one owned HIO doer. Resolve
only the attested W controller location and the pinned O label. Build
the corresponding Hab.reply and PUT stream using direct framing above.
Persist a pending operation in w1client. before sending either
change. This suspends local use across crashes. On add enable local use
only after 204 and verified local acceptance. Apply the signed update to C's own wwas/obvs under its normal
local reply rules, with generic OOBI fetching disabled. Check the actual
accepted SAID and enabled flag. Treat any mismatch, partial update or
lost acknowledgement as unknown and suspend use until reconciled with
a fresh signed operation. Clear pending and record the confirmed SAID
atomically only after both checks. No automatic retry or new CLI leaf.
The unmodified legacy add can exercise delivery but cannot create this
confirmation. Follow it with a fresh setWatch before using requestState.

Bind all fetches, replies and pending sends to epoch and latest add SAID.
On cut cancel associated work and discard unsent data before acknowledging.
Recheck before scheduling, accepting fetch results, signing and writing.
On error deny and drain. Bytes already handed to transport cannot be
recalled. Preserve evidence and conflict latches across cut and re-add.
Require a new acquisition round after add or restart. Keep other O active.

## V · Bounded evidence and conflict handling

Use the existing witness GET /query?typ=kel&pre=O with no sn,
`app/indirecting.py:1672–1740`. QueryEnd clones history and can skip
failed clones. An empty 200 or a partial stream proves nothing. Never
use its TEL branch. Only connect to locations pinned to O's verified
witness list in binding. Require literal 127.0.0.1 HTTP, no proxy, DNS,
redirects, arbitrary host headers or supplied paths. Require 200,
application/cesr, one bounded Content-Length, identity encoding and a
complete body. Own each nonblocking HIO client and its doer explicitly.
Enforce budgets before buffering. No unbounded Clienter retries, shared
input queues, resolver, unsolicited push or receipt mail.

**Proposed first scope.** Require a preverified V2 transferable O with
ordinary nondelegated inception, one signing key, threshold one, no
establishment-only trait and fixed witness list with positive threshold.
Observe that inception and sequential interaction events only. Pause on
rotation, recovery, delegation, protocol change or unsupported evidence.
Do not skip across it. Expansion needs a separately reviewed transition
and historical witness policy. Preserve old state for inspection only.

1. Fetch every declared witness in each round. Check the pinned inception,
   O, contiguous sn from zero, prior digest, SAIDs, raw event integrity
   and allowed attachment classes (controller and witness indexed signatures,
   optional single FirstSeen replay couple as in db/basing.py:1818–1890). Use library SerderKERI and indexed
   signature verification (core/eventing.py:318–406). Require distinct
   valid controller indices satisfying the established threshold. Verify
   witness indices against ordered authorized nontransferable keys over
   that exact raw event. Count each index once per digest across sources.
   Reject bad signatures, extra groups, gaps and unrelated identifiers.
   Ignore remote first-seen metadata for ordering. The responding socket
   contributes no signature weight.
2. Compare every independently valid controller-signed candidate at (O,sn)
   with retained and concurrent evidence **before** advancing. Keep even
   below-threshold competing signed candidates. Detect the first divergent
   signed pair even if the rest of a response fails. A malformed attachment
   cannot displace an existing good record. Distinguish a suspected conflict
   from two independently threshold-witnessed branches. A conflicting
   signature from a witness is evidence only for its actual index.
3. Store in Baser w1. key `event:O:sn:said` exactly {raw,sigers,wigers,
   sources,first_dt}, with ordered unique qb64 signatures by index, sorted
   witness source AIDs and local first observation UTC. Keep at most two
   distinct controller-valid candidates per slot. Merge only verified
   additional evidence for identical bytes. With the second candidate
   atomically write `conflict:O` exactly {sn,left,right,dt} naming both
   event SAIDs, latch the identifier and stop collection. Never erase,
   expire, recover or auto-select a branch. Block a third candidate.
   Preserve both byte streams, source attribution and signatures through
   restart. Fail service on uncertain durability. Neither an invalid packet
   nor mere difference in height constitutes proof of duplicity.
4. Only advance a complete common chain when every source returns the same
   valid tip and each event meets its witness threshold. Disagreement in
   height, unavailable witness, incomplete threshold or timeout invalidates
   the round. Never report a prior tip as fresh. Precommit a durable
   `pending:O` marker {sn,said} with verified event evidence. Feed only
   that next eligible event to a private remote Kevery.processEvent
   (local=False, direct=False, lax=False on Kevery, isolated cue sink, no dispatch or
   escrow loop). Verify O's accepted state, kels, evts, sigs, wigs and local
   fels first-seen mapping after each step. Atomically remove pending on
   success. No nested LMDB write transaction. On crash with pending,
   partial state or inconsistency quarantine for offline review. Reject
   any attempt to rewrite a prior event. Never advance beyond the first
   unresolved point. Require a fresh full round to serve. No signed receipts
   on any path. Discard cues immediately after each call. Even direct=False
   can enqueue receipt cues (:4468,4559). Test that none are acted on.
   Require zero witness cues (:4475,4566) and abort on any such cue.
   All W1 verification engines must be non-lax.
5. In core/eventing.py:4519,4604,5987–6012,7573–7679 likely duplicity can
   enter ldes and leave escrow. db/basing.py:994–1024 defines fels, wigs,
   dels and ldes. Do not rely on automatic dels promotion or lasting escrow.
   Keep the first accepted KEL intact, isolate conflicting evidence from it
   and suppress ordinary replies on conflict even after restart. A watcher
   supplies evidence. Only the validator decides what to accept.

## Q · Direct observation and client adjudication

Require operator agreement to this paired **library** exchange before
implementing the route. No implicit change to legacy watcher CLI behavior.
In cli/commands/watcher/adjudicate.py:67–141 optional polling precedes
local adjudication. No direct request to W is established there.

C sends Hab.query(pre=O, src=W, route="ksn", query={}, version=Vrsn_2_0,
gvrsn=Vrsn_2_0, kind=Kinds.json) via app/httping.createCESRRequest.
POST /, application/cesr, one CESR-DESTINATION W, CESR-ATTACHMENT containing
the signature group, exact raw JSON body and Content-Length. Reconstruct
without reserialization. Require exactly one V2 qry, i=C, r=ksn, empty rr,
q exactly {i:O,src:W}, original valid C Cigar and signed dt within ±30 s.
Check enrollment and active policy before any evidence lookup. Serialize
requests per tuple. In one transaction require increasing UTC dt and store
`query:C:W:O` exactly {dt,said}. Require dt newer than latest add too.
Persist these floors over restart. Replay 409. Require a new signed query
on retry. No shared cues, body echo or per-controller lists.

Return 200 application/cesr with exact Content-Length and one complete
V2 JSON rpy plus its CESR signature attachment in the response body.
Use W's Hab.reply(route=f"/ksn/{W}", data=kever.state()._asdict(),
version=Vrsn_2_0, gvrsn=Vrsn_2_0, kind=Kinds.json). Require outer i=W,
route suffix W, fresh outer dt, valid SAID, one W Cigar, a.i=O and a.d
equal to the verified observed event digest. No appended KEL, evidence,
list or second reply. Validate exact KeyStateRecord keys
`vn i s p d f dt et kt k nt n bt b c ee di`, ee exactly `s d br ba`
(recording.py:59–132). Preserve hexadecimal sequence fields, local
first-seen f and original state dt. Never substitute signing time for
state time. Recheck the same generation, active grant, observation age
and absence of conflict through send. No ordinary KSN on uncertainty.

**Why a dedicated client path.** core/eventing.py:5799–5827 uses pre=O
in the generic reply. processReplyKeyStateNotice:5520–5575 can reject
behind or differing local observations, and updateKeyState:5611–5628
indexes knas[(O,W)] and ksns by event digest. Revery.acceptReply
(core/routing.py:238–295) seeks prior reply time by reply SAID.
The old event digest cannot identify a unique signed reply (H-17/F-48).
In core/eventing.py G-1 at :5544–5571 permits a write without a local matching event.
G-2 at :5523–5541 can trust the received ksr.b even in non-lax mode.
Authorize W only through C's pinned controller policy and current grant.
Never derive trust from ksr.b, a union of other controllers’ watchers,
a local subscription alone or a route suffix. Do not route these
observations through that path or change its behavior. No global writes
to knas, ksns, kdts, shared reply indexes or the validator's KEL.

```python
# app/watchclient.py
def requestState(*, hab, watcher, watched, owner, diagnostic): ...
# app/watching.py, additive method on Adjudicator
def adjudicateRound(self, *, watched, observations, toad=None): ...
```

requestState returns one owned HIO doer with a single immutable result
after completion. Expose doer.result, initially None. Freeze fields
(controller, watcher, watched, add_said, query_said, deadline, frame,
status). Retain exact verified reply bytes only for status observed.
Use empty bytes for missing, denied, conflict or unavailable. A private
one-use round registry ties the result to its actual issued request.
Expire the round 5 s after dispatch and discard late responses. Never
accept caller-created observations. Use the pinned loopback and size rules.
For responses require 200 and a single bounded 32 KiB body with
no transfer coding. Require local accepted authorization in ends and matching enabled
obvs[(C,W,O)], wwas and signed add evidence. Verify the expected W key,
exact frame, canonical KSR, context and time independently. One outstanding
request per (C,W,O), one direct response, outer dt at least request dt,
at most 5 s old with synchronized clocks. Reject replay using a durable
per-source outer dt and reply SAID floor, never a shared event digest.
Reserve an opt-in `w1client.` in the controller Baser only, provisioned
offline, key C:W:O, value exactly {dt,said,pending,confirmed,port,grant_said}.
Pin each selected W, grant and exact loopback controller port offline.
Use null initially for the first four values. dt and said are the last
verified outer reply time and SAID, pending and confirmed are operation
SAIDs. Preserve reply floors across cuts and restarts. Require null
pending and confirmed equal to the current enabled local add SAID.
At most 32 tuples plus one clock row. Create via
watchclient.provisionClient(*, db, bindings) under exclusive offline controller
custody. Reject duplicate initialization or a conflicting service marker.
Commit before use. Fail on missing table or rollback.
No new node store. Direct loopback assumes trusted local transport.
The reply signs an observation without a request nonce. It provides no
channel binding, confidentiality or assurance of the world's latest tip.

Before requesting require C's own verified local O baseline. Without
it return missing, never index a missing kever. Consult C's accepted
event at the reported sequence. A missing event leaves the signed
report uncorroborated and isolated in memory for this round only.
An inconsistent same-height digest is a divergence alert. A mismatch
against known earlier history must also raise a divergence alert.
No absent or mismatched event can become accepted state. Even an
ahead quorum only requests independent KEL verification by the caller.
Never run the legacy SeqNoQuerier against W, which serves no KEL.

Adjudicate only the current round of authenticated results. Bind them to
C, W, O, local add SAID, current request and deadline. Consume once.
Return exactly {kind,responding,missing,states}, with responding and
missing watcher ID tuples sorted and verified DiffState entries in states
sorted by W. Derive N from the locally authorized selection before
dispatch. Count each selected W with no usable frame as missing. No log or
automatic update. Keep legacy adjudicate, its queues and existing CLI
unchanged. Reuse real diffState (:180–216) against the local accepted O.
Legacy adjudicate (:80–159) can report consistency on zero responses or
emit no cue for too few ahead. Do not wait on that queue.

- Reject duplicate or unselected sources and invalid toad. Default to all
  enabled sources, native integer 1..N for N=1..4. Missing local state,
  no authorized sources or zero observations gives missing.
- Same sequence with distinct digests against local history or among verified reports
  gives keyStateDuplicitous, with evidence, ahead of threshold decisions.
  Unequal heights alone cannot establish a fork. A server's unsigned
  refusal is an unavailable result, never signed conflict proof.
- Fewer than toad good observations gives insufficient. A quorum agreeing
  ahead on the same (s,d) gives keyStateUpdate. Any other ahead set gives
  insufficient. With no ahead, any behind gives keyStateLagging.
  Require all N sources present and even for keyStateConsistent. Otherwise
  insufficient. No promotion of an observation to accepted KEL state.

## Limits, failure and lifecycle

All limits inclusive, hard and local to W1. Meter before allocation and
before parser or crypto work. Enforce across partial reads and concurrent
clients. Use monotonic time for budgets and UTC for signed timestamps.

| Scope | Bound | At saturation or failure |
| --- | --- | --- |
| HTTP | 16 connections, 2 accepts/tick, one request per connection, 1 KiB request line, 24 headers, 8 KiB aggregate headers, 4 KiB attachment, 32 KiB body, depth 12 | Close excess. 414 line, 431 headers, 413 size, 400 duplicates, transfer encoding or framing, 415 media. No keepalive. |
| Service | 4 KiB read and write per peer/tick, 2 requests/tick, 8 pending replies, 1 per tuple, 32 KiB output per peer | 429 before reservation. Pause reads under pressure. Rotate peers fairly. |
| Deadlines | 5 s total request, 2 s stalled write, 5 s direct client total | 408 if safe, else close. Never replay uncertain writes. |
| Policy | 1 controller, 8 subjects per W, 4 W per O on C, 30 s signed request skew | 403 wrong signer, route, target, grant, OOBI or inactive tuple. 409 replay or authorized conflict. Uniform empty errors, no-store. |
| Witness fetch | 2 concurrent globally, 1 per O, 8 queued subjects, 2 active rounds, 1 attempt per witness per round, 8 s/client, 60 s/round once scheduled | Coalesce only identical generation and tuple. No retry inside round. Back off 30 s on failure. Stale or missing evidence gives 503. |
| History | 64 events per O including inception, 8 KiB/frame, 512 KiB/source, 8 KiB response headers, 8 KiB read/client/tick | Abort on overflow, truncation or bad framing. No partial positive result. |
| Work | 1 event/tick globally, at most 1 controller and 4 witness signatures per event, 1 reply signature/tick | Yield fairly between units. Bound queued source data to 2 MiB/O and 4 MiB globally. Pause acquisition at capacity. |
| Freshness | Queue on enrollment and 60 s after completion, maximum usable age 90 s from successful round end | Withhold immediately after a failed round or conflict. Restart invalidates all freshness. |
| Persistence | 16 MiB logical w1. keys plus values, ≤1100 rows, reserve 256 KiB for cuts and conflict latches | Stop new work before reserve. 507 on quota or map full. Latch service failure and drain on lost evidence or ambiguous commit. No eviction, resize or automatic replay. |

Budgets are ceilings, not throughput promises. At the existing 31.25 ms
tick, 512 KiB at 8 KiB/tick needs at least 64 ticks. Test a complete
maximum-size response and round under scheduled loopback load. Schedule
subjects FIFO with at most one outstanding round per subject. If capacity
prevents timely renewal, return unavailable. No background catch-up loop.

Bound startup scan by the same limits plus one overflow probe and startup
deadline. Enforce a persistent nondecreasing UTC floor per store under
reserved key clock with {dt} on accepted operations. Refuse time reversal.
No secret-bearing errors or identifiers in external diagnostics.
Integrity failures stop the graph, ordinary attributed client errors do
not. Disable ingress, stop scheduling, invalidate readiness, cancel clients,
close iterables, verify no active children or sockets, close stores and
sink, release claims then root lock. Preserve claims if quiescence uncertain.
Test H-25 chunk failures, H-26 EPIPE, partial writes and cancellation with
GC disabled. Do not assume dependency fixes.

## N · Node and packaging contract

Implement only on the approved M1 join. Resolve role before planning.
Extend the M1 table, never filter a witness plan. Preserve public service
signatures and the six address fields. No registry discovery.

1. In cli/common/node_options.admit and node_addressing.resolve_address,
   require explicit --role watcher on run/start, --yes, --expected-aid W
   and one explicit passcode FD or file. Select --node over KLI_NODE,
   explicit head over KLI_HEAD_DIR over profile head. Require a matching
   v3 profile before six-field projection, or explicit --head-dir, --name,
   --base (empty allowed), --alias, --http and --no-tcp. No implicit role
   from profile. Require null TCP even after overrides. Preserve bounded
   65536-byte strict single-read profile and consent precedence. Default
   witness stays v1, explicit mailbox v2. Status and stop remain role-free.
2. In cli/services/node_planning.plan(address, *, role="witness") project
   exactly ks, db, cf in that order under R/keri with name, name, name.json
   below base. In node_runtime.screen, _run_node and node_daemon.start_node
   validate role and no TCP before effects. Pass role through
   node_coordination.probe_existing, run_session and _admissible. Independently
   reproduce and compare plan, ordered targets and three WRITE claims.
   Acquire exclusive R/run/node.lock first and one installation lease
   sorted by identity bytes. No lookup, stat, lock or open of reg, mbx,
   acdc, Noter or an alternate path, including error handling.
3. In node_admission._check_plan, _Survey.run and _Inspection use only
   selected stores through close. Require retained safe ancestors, owner,
   modes, distinct file identities, readonly probes, immutable empty CF,
   marker exclusion and binding checks in check_profile before writable
   access. Recheck continuity on transitions and checkpoints. Close probes
   then register fresh handles before reopen(exact="existing").
4. node_watcher.prepare(address, *, expected_aid, stores, config, passcode,
   register, diagnostic) authenticates one Habery with borrowed ks/db and
   CF snapshot. Build the S graph with aid, hab, hby, app, http, doers,
   owned and dynamic(). check_ready(graph, *, address, generation) verifies
   W, HTTP binding, location, active grant, policy, conflict index,
   client scheduler and reply doers, even with no subscriptions. Require
   post-enter and post-recurrence checks. Readiness asserts ability to
   observe, never freshness or absence of a remote fork.
5. Preserve _Node.run/drain and detached child role, resolved address,
   one-use secret pipe, original deadline, challenge and commit semantics.
   _Start.verify checks closed v3 ready, actual PID, W, generation,
   controller URL and ports before commit. Keep control v1 and PID v2.
   Only normal duration yields stopped v3. Foreground NDJSON emits one
   ready then terminal, JSON terminal only, start one committed ready.
   Keep existing envelope. No second loop or ambient secret.
6. Load and hash-check local schemas before effects in node_options,
   packaged_schemas, result_validator, ReadySink, started_check and render
   paths. Update cli/commands/node/run and start code and descriptors,
   role enum ["witness","mailbox","watcher"] with default witness. Use
   ordered oneOf [v1,v2,v3] full documents for run item and start result
   (ready), run result (stopped). Resolve local $defs under each $id.
   Reject duplicates, swapped branches and wrong request role. No network
   or service import in discovery. Add all three literal data paths in
   setup.py. Keep four node leaves and global schema catalog unchanged.
   Move unshipped-version poison fixtures to v4. Pin joined descriptor
   digests and verify both wheel and sdist.

Use P7-M1 failure precedence. Malformed role, profile mismatch and TCP
exit 2, missing store 3, unsafe path or bad passcode 4, missing binding
or inconsistent evidence 5, busy 6, timeout 7, absent consent or required
secret 8, interrupted 130, internal or packaged corruption 1. No success
or second attempt after uncertain effects.

### Frozen schemas and examples

Clone each cli/common/schemas/<stem>-v1.schema.json as <stem>-v3.schema.json.
Set $id to urn:keri:kli:<stem>:3 and title to Standalone watcher <stem> v3.
Replace properties.schema_version with {"const":"3"} and properties.role
with {"const":"watcher"}. Replace profile tcp_port and ready
ports.properties.tcp schemas with {"type":"null"}. Retain every other
v1 constraint and kind. All objects closed and all keys required.
Reject bool-as-integer. Draft 2020-12, Python json.dumps(sort_keys=True,
indent=2, ensure_ascii=False), UTF-8 and one final LF.

| Stem | Bytes | SHA-256 |
| --- | ---: | --- |
| node-profile | 1322 | 744b979c2a9548cf634c4ec148e169659bea3bfa407fc2297ad545fff64c484a |
| node-ready | 1564 | 0063b0f573f5fd23c86489dd0cf149e3c6aeca3324d4bc21eb5e5c556043df08 |
| node-run-result | 785 | 85a2d1e4a61ebdecfe8943e321e47758e4daadacd75b0d9e0fc77c3b5fc1d651 |

```json
{"schema_version":"3","kind":"keri.node.profile","role":"watcher","head_dir":"R","name":"watch","base":"east","alias":"eye","http_port":5632,"tcp_port":null}
{"schema_version":"3","kind":"keri.node.ready","role":"watcher","pid":41,"generation":"0123456789abcdef0123456789abcdef","aid":"W","ports":{"http":5632,"tcp":null},"oobis":["http://127.0.0.1:5632/oobi/W/controller"]}
{"schema_version":"3","kind":"keri.node.stopped","role":"watcher","generation":"0123456789abcdef0123456789abcdef","aid":"W","reason":"duration-expired"}
```

Substitute verified absolute R, fresh W, allocated port, actual process
PID and observed lowercase hex32 generation consistently. Never hardcode
these examples into expected live output.

## Ownership and gates

Expand braces literally from the pinned tree. + denotes new files.
M1-created files must be present at the approved join. Reconcile drift
and request scope amendment before changing any other path. Never run
parallel writers on the same file. Review each SHA and the exact join.

| Wave | Owner | Exclusive files |
| --- | --- | --- |
| 1 | dev-core | `src/keri/app/{watching,indirecting}.py`, +`src/keri/app/{watchserving,watchevidence,watchclient}.py`, +`tests/app/test_{watch_service,watch_evidence,watch_round}.py`. S factory and Q adjudicateRound in watching, HTTP helper in indirecting, S/E policy and handlers in watchserving, V in watchevidence, E/Q client in watchclient. |
| 1 | dev-commands | +`tests/app/test_watcher_wire.py` only. Real loopback recording peer for StreamPoster and signed qry, then rerun on approved library. |
| 2 | dev-core | `src/keri/cli/services/node_{planning,coordination,admission,runtime,daemon}.py`, +`src/keri/cli/services/node_watcher.py`, `tests/cli/services/test_node_{planning,coordination,admission,runtime,daemon}.py`, +`tests/cli/services/test_node_watcher.py`. |
| 2 | dev-commands | `src/keri/cli/common/{node_options,node_addressing}.py`, `src/keri/cli/commands/node/{run,start}.py`, `src/keri/cli/commands/node/{run,start}.spec.json`, +`src/keri/cli/common/schemas/node-{profile,ready,run-result}-v3.schema.json`, `setup.py`, `tests/cli/common/test_{node_options,node_addressing,packaged_catalog}.py`, `tests/cli/commands/test_node_{run,daemon}.py`. |
| 3 | dev-core | +`tests/cli/test_node_watcher_contract.py`, `tests/cli/test_{node_planning_contract,node_admission_contract,node_run_contract,node_daemon_contract,kli_agentic_contract,packaged_entrypoints}.py` and +`docs/kli-node-watcher.md`. Only integration, AST, descriptor, packaging checks and operator guidance. |

Sequence Wave 1 library items as S/E, V then Q. Test agreed direct
exchange on a recording peer before route activation. Wave 2 starts on
the complete reviewed library join, using frozen doubles across N. Neither
partial branch ships. Wave 3 requires both reviews. Discovery and execution
enable together. No upstream fix, core change or migration by implication.

## Frozen acceptance vectors

Use real persistent scratch stores. Before imports in every process verify
private HOME and TMPDIR, redirect primary, alternate, clean, temporary,
installation and custom roots, and enforce a denial canary with positive
control. Loopback only. Never use a live installation. Record versions,
SHA, pass/fail/skip counts, claim order, process, FD and socket balances
and sanitized evidence. Poison CLI imports under library work.

F0 uses distinct W, W2, C, outsider X, O, O2 and two independent witnesses
B1 and B2 with threshold two. Give each service its own root and port.
Preload O inception D0. Make interactions D1 and D2 at sn 1 and 2, and
D1x with the same prior and sn as D1 but different signed content. Use
separate isolated witness histories. Pin W as C's only direct target for
the add recording, then provision W2 for comparison tests.

| Case | Input | Required result |
| --- | --- | --- |
| F1 | Real watcher add to W via controller end, PUT / with C history and signed add. Repeat signed bytes. Restart. | Verify wire, 204, exactly one enabled remote row. Replay 409 persists after restart. Local ends/list alone and a dropped PUT produce no remote grant. Confirm with fresh setWatch before F4. |
| F2 | X signs as C, swap W, O or OOBI, append frame, replay older add after cut, request another subject or list. | 403 on authorization, 400 on malformed framing, 409 stale authorized update, 404 list. No OOBI queue, membership disclosure or unrelated write. |
| F3 | Fetch D0,D1 from B1 and B2. Cut during fetch, after validation and before response. Query after restart. | 204 cut, late work discarded, further reads 403. Independent O2 continues. Fresh re-add requires a new round. |
| F4 | C at D1. Independently supply W with D1, D2, D0 or D1x on clean histories. Query and verify actual signed W responses. | Respectively keyStateConsistent, keyStateUpdate, keyStateLagging and keyStateDuplicitous. Compare KSR and diffState and prove C's KEL unchanged. |
| F5 | Local O absent, no replies, W alone ahead with W2 missing at toad=2, forged source, stale signed reply, replay after restart. | Missing for no usable state, insufficient for one of two. Rejected frames contribute no vote. Reject a self-listed source in ksr.b. Verify no knas/ksns writes even for an ahead report with missing event. No false consistent cue, stale cache substitution or indefinite wait. |
| F6 | One W observes both D1 and D1x. Crash around evidence commit. Restart, cut and re-add. | Preserve original accepted branch if any, both signed candidates and durable conflict latch after commit. 409 for active authorized query and no KSN. Never declare invalid signatures a fork. Quarantine incomplete transitions. |
| F7 | Wrong witness index, duplicate partial signatures, missing sn, invalid prior, rotation, redirected URL, slow peer, partial body, clock rollback and limit/limit+1 for every cap. | No false fresh result, uncontrolled retries, unsigned promotion, partial positive or access beyond declared peers. Exercise cancellation and map full. |
| F8 | W named as witness, request /receipts, /query, /ext/oobi or mbx, poison excluded openers and receipt signers. | No receipt, TEL, local mailbox or extra store probe. No signing beyond scoped W responses. |
| F9 | Run and start with --role watcher --node PROFILE --expected-aid W --yes --passcode-fd FD. Repeat with six explicit options. Run with --duration 30. Challenge, status, stop with generation. | Exact v3 examples and three physical targets. Revoke marker, swap PID, role, schema, inode, ports and claims independently. Reject before writable access or child commit as applicable. No false ready or stale lock. |
| F10 | Clean wheel and sdist discovery, broken local references, failed listener, EPIPE, chunk failure, leaked child and R9 cancellation. | Unchanged v1/v2 results. No service effects during discovery. Release only after verified quiescence. |

At the joined gate repeat both offline validators, isolated CLI, affected
app, db, core, vdr, acdc and vc suites, witness and mailbox regressions,
real foreground and detached client exchange and all negative controls.
Capture the direct PUT stream and POST body, destination, attachment
counts and reply bytes. Independently parse and verify exactly one W
signature, i=W, r=/ksn/W, a.i=O and q.src=W on the corresponding query.
Demonstrate the legacy obvs/wwas and knas/ksns read path separately
with controlled fixtures. A local database seed cannot establish W1
interoperability.
Record actual wire and restart evidence. A mock, local row or submission message alone cannot pass the gate.
