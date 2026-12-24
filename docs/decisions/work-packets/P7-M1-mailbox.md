# W-97 · M1 standalone mailbox · Wave 0 contract

Proposed by architect, 2026-12-24. Operator selected **M1 W1 O2 R1 L1 S1**
on [ADR-013](../ADR-013-node-roles-and-parked-tracks.md) at e24f479a.
[Reserved implementation decisions](W-97/SIGN-OFF.md) still require independent
review then operator approval. No runtime changes in this packet.

Use the source tree at `e1031eb7c1cb13d1a9145cf84ecd1c5d747fd37d` under
`~/code/KERI/keripy-wt-arch/` for all anchors. Python 3.14.7, HIO 0.7.24,
LMDB 3.0.0, Falcon 4.4.0. No new dependencies. This is a local keripy
interoperability profile, with no claim to define a KERI standard.
Use V2 for new messages. Preserve legacy V1 reading. No application launch,
key creation, migration or live-user data access is authorized here.

**Evidence and decisions.** Advisor-keri W-97/Q1, board #4601,
`~/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/W-97-mailbox-wave0-audit.md`,
§§1–4 at the pin above. Adopt the JSON fix, both receipt exclusions, the
ownership finding and persistent restart tests. The audit is source analysis.
End-to-end acceptance below remains outstanding.

**Reserved refinement of ADR-013 M.** Kevery.processQuery at
`src/keri/core/eventing.py:5828–5844` checks a known prefix and leaves an
ownership check commented out. It supplies no per-event authorization.
Keep Kevery and Revery for offline verification. For online intake use
non-dispatching Parser, explicit signature verification and ForwardHandler.verify.
Omit general Exchanger dispatch and even the advisor's empty-allowlist
Respondant. This avoids persistence, escrow and both receipt paths before
policy checks. Use the private stream below in place of shared witness cues.
This decision covers M1 only. Existing witness authorization requires
separate operator disposition. No change to eventing.py or upstream report
is included.

## Wave 1 · Library implementation contracts

### P · Poller compatibility

Pin `src/keri/app/indirecting.py:1176–1259`, `app/habbing.py:1513–1533`
and `core/eventing.py:1001–1095` under src/keri. For an mbx query only,
when self.kind is None and the effective protocol version (self.version
or Version) is V2, set the outgoing query kwargs kind to Kinds.json.
Use Kinds and Version already imported at :23.
Do this once in Poller.eventDo before either Hab branch. Preserve explicit
kind, version, gvrsn and GroupHab signer selection. Keep MailboxDirector
propagation. Never retry a failed serialization as another kind or version.
This broader shared default is a reserved behavior change. Explicit native
CESR with an unsupported label remains a visible failure. Preserve witness
polling compatibility with redirected loopback tests, including an already
explicit JSON caller. No changes to Labeler, core serialization, query
defaults elsewhere or slash labels. The native map cannot represent these
labels under its current constraints (H-22/F-64).

### F · Assembly and transport

Proposed addition to `src/keri/app/indirecting.py` only after authorization.

```python
def setupMailbox(*, hby, hab, mbx, httpHost, httpPort, owner, diagnostic): ...
```

Before constructing anything require the admitted existing, open, persistent
handles with the same root and base, exact alias and local accepted hab,
V2, literal 127.0.0.1, integer port 1–65535, and callable owner and diagnostic.
No fallback identity, listener, Clienter or storage. Borrow all three handles.
Return exactly [contained HTTP doer, mailbox maintenance doer] in order.
The driver prepends HaberyDoer as in node_witness.py:120. Use owner(resource)
and diagnostic(fixed_code) with the existing callback conventions.
Consumption is single-threaded under the existing Doist.

- Factor only the owned HTTP construction in setupWitness:377–393 into
  `_ownedHttp(*, host, port, app, owner, diagnostic, mailbox=False)`.
  Keep existing owner-free and TLS branches and witness ordering. Reuse
  _TrackingServer, _witnessRegister, _witnessHttpError and _ContainedServerDoer.
  Register unbound servant then wrapper immediately on construction before
  enter. On registration failure close the unregistered object and propagate.
  No change to owner-only witness semantics. R3(b) at :212–239 closes only
  one attributable failed connection in the same tick. Ambiguous attribution,
  failed close and BaseException propagate to R9. Keep R4 iterable failure
  latching via _ContainedStream. Do not log exceptions, request content,
  attachment data, paths, topics, identifiers or peer values.
- `app/mailboxing.py` supplies MailboxService with a bounded maintenance
  doer for revocation, expiry and queue accounting. Use a fresh Falcon app,
  CORS off. Only POST / and GET /oobi/<M>/controller where M is the exact
  checked local AID. For GET return the existing signed controller discovery
  material via a restricted adapter to end/ending.py:520–590. No generic
  loader, wildcard, witness fallback, arbitrary resolution or redirects.
  Unknown paths 404, other methods including OPTIONS and HEAD 405.
- No ReceiptEnd, WitnessStart, Respondant, Directant, QueryEnd, generic
  endpoint reply dispatcher, Oobiery, Tevery, Verifier, Reger or receipt
  cue handler. No processing of inner events by local protocol engines.
  Poison Hab.receipt, witness signing paths, receipt cues and all TEL
  constructors. A KEL listing M as witness must never elicit a receipt.
  Even a valid signed new enrollment is refused on the data plane.

### A · Request authentication and delivery

Use a fresh bounded parser per POST. Require application/cesr, a single
Content-Length, exact CESR-DESTINATION M and one CESR-ATTACHMENT. Reconstruct
original body bytes plus attachment bytes without JSON reserialization.
Validate one complete JSON V2 outer message, framing, SAID, no duplicate
members, nonfinite numbers, leftovers or extra groups. Fail wrong type 415,
malformed framing 400. The transport destination is routing metadata only.

For qry and /fwd use Parser(version=Version).parse(ims=frame, framed=True, processive=False) and validated library
primitives to inspect without dispatch. For the M1 nontransferable profile
require one valid attached sender Cigar over the exact outer raw bytes with
verfer matching the claimed and admitted sender. Verify the accepted current
state and any applicable KRAM policy. Do not infer authentication from parser
success, KRAM being present, a cue or the SAID. No pending, partial or
unverified requests, or silent fallback to permissive processing. In
particular HttpEnd:1367–1393 queues before verification and
Kevery.processQuery:5732–5758,5828–5840 alone cannot authorize a reader.
Reuse the verification logic of Exchanger and ForwardHandler without
exposing the ordinary network path to logging, persistence or escrow before
admission. Do not run a second parser over an untrusted shared byte queue.

**Refusals.** Enforce transport limits first. Return 400 for malformed
structure, extra children, invalid SAID or inconsistent child digest. Return
403 for unsupported ilks/routes, missing or bad authentication, expired
requests, wrong destination, enrollment attempts, ungranted sender,
recipient or topic and revoked access. Check authorization before offset
or duplicate disclosure. Return empty error bodies with no-store. Close
when a response cannot be framed safely. Do not convert a denied request
to an empty successful stream.

**Freshness.** For qry and outer exn require signed dt within ±30 s of UTC
at final acceptance. Fail unavailable clock. Deduplicate by verified sender,
ilk and SAID in a separate opt-in named subdatabase `m1seen.` in mbx created
only at offline provisioning. Use ASCII keys
`sender:ilk:said` with unsigned 8-byte big-endian UTC expiry microseconds
and a reserved key `floor` holding the last accepted UTC microseconds.
Never store a second body. Verify at most 4096 markers plus floor on
startup, probing one extra for overflow. Maintain an in-memory expiry
heap under the exclusive lease.
At most 4096 live entries. Reject duplicates 409, full 503. Hold until dt
+ 30 s is past. Bound pruning to 16 entries/tick, preserve live entries
across restart and refuse clock rollback below the stored high-water time.
Queries consume their replay marker before sending headers. Forwards commit
the marker in the same mbx transaction as delivery. No cross-environment
commit. Recheck policy at that boundary. This does not supply transport
confidentiality or defend a compromised local host.

**Forward.** Require exn /fwd with signed q.pre = enrolled recipient, q.topic
one bare label from the grant after removing its single leading slash and
sender in its senders. Resolve exactly one authorized M per recipient in
this deployment. The wire envelope binds recipient and topic, not a unique
transport host. Prevent relay by exclusive designation and local policy.
Require one V2 nested stream and use ForwardHandler.verify
(`app/forwarding.py:531–561`) including the signed a.evt reference to the
verified child raw body. Never substitute the child's d for that reference.
Preserve attachments via serializeParsedSubstream. The body binding does
not authenticate every child attachment. The recipient validates the inner
message. Require SSE-safe UTF-8 with no CR, LF or NUL. Store under exactly
recipient + "/" + bare topic. Only after durable commit return 204.

Poster.forward:252–269 can prepend introduce:587–645. HTTPMessenger splits
that stream at app/httping.py:154–206. Use V2 JSON for the introducing inception
and outer envelope. HTTPMessenger passes self.wit = M to the splitter
(app/agenting.py:905–914). Capture the actual requests. In particular
verify that the nested encoding from peer/exchanging.py:1342 onward
survives splitting at a literal opening brace. Handle prior approved
history as separate requests. Verified matching duplicates of already provisioned
inception or endpoint/location replies may receive 204 as inert replays.
Require
exact existing accepted body bytes and verify original signer evidence
(indexed inception signature or signed reply as appropriate). This
exception applies only to senders on a live grant and excludes any
recipient-to-M enrollment submission. Do not ingest
new KELs, grants, locations or any unsolicited reply. No state mutation,
connection authorization carryover or receipt on this path. Prove the
actual Poster round trip, including any introductions. If the existing
splitter cannot carry the chosen nested stream, block and seek a new
library decision. Never manufacture a success by bypassing transport.

**Read.** Only qry route mbx. Require authenticated sender = top-level i =
q.i = q.pre (when present), q.src = M and each q.topics key in the current
recipient grant. Reject all unauthorized combinations uniformly 403 before
queue, lookup of delivery data or response headers. No shared SAID-only
cue queue. Bind one request, connection, sender, epoch and immutable topics
to a private iterator. Return 200 text/event-stream, no-store, initial
`retry: 5000` and blank line. Per message emit id, event, retry and data
in that order, one space after each colon, LF endings and one blank line.
Use decimal ordinal and unchanged slash topic. Never split payload across
data fields. Close on denied renewal without a final data or error item.

## Durable provisioning and revocation

**Local deployment restriction.** M1 serves a closed directory of operator
approved, individually controlled nontransferable AIDs. No group, delegated
or external signers. This keeps the first verification path narrow. It is
not a KERI restriction. Fail closed on unsupported credentials or absent
current state. Do not infer enrollment from a KEL, OOBI, port or a signed
request alone. Use a separate fresh root. No in-place conversion of witnesses.

**Offline boundary.** New `src/keri/app/mailboxing.py` owns
`provisionMailbox(*, db, mbx, binding, grants, expected_epoch=None)` and
`readMailboxPolicy(db)`. The caller owns exclusive offline custody and the
same four ordered claims and rank-zero lock as run. Provision only after
the four external stores exist. No provisioning CLI, remote management,
startup writes, new database environment or change to Baser defaults.
Preload a protected Keeper (aeid, globals, pidx, existing key parameters,
current sets and private material), signator and one accepted local M with
matching alias, sole key M, no next keys or group fields. Preserve the
checks at node_admission:474–515. Require empty CF {}, controller grant
(M,controller,M), exact HTTP location and no TCP. Import verified remote
histories and role replies offline via normal KERI processing. Remote
subjects are never local habs. Start with empty tpcs and msgs.

Reserve one opt-in Baser named database `m1policy.` (non-dupsort), single
key `binding`. Only first offline provisioning may create it. Read using
open_db with create=False in a read transaction, including on witness
admission. Absence is valid for witness only. Presence, even corrupt or
empty, forbids witness before writable reopen. Never treat permission,
capacity or decode errors as absence. Check named DB capacity (db/dbing.py:411, 128 per environment) on the
pinned LMDB build and prove no DB creation or changed witness contents.
Fail the wave if that cannot be guaranteed. First provisioning requires absent markers,
a new dedicated root with a fresh identity and no witness duties, previous
service history or mixed ownership. Fail closed if provenance is uncertain.
The binding argument supplies all fields except grants. Write the Baser
reservation first, initialize m1seen. in mbx next and publish the matching
deny control last. Refuse partial states on startup. Quarantine interrupted
provisioning for offline inspection. Never auto-complete on launch.

For offline revisions require exact expected_epoch equality in the Baser
write transaction, immutable root and identity fields, revalidated evidence
and a fresh epoch. Replace the binding atomically, preserve replay state,
ordinals and payloads, then publish the matching control. Carry denials for
retained recipients unless explicitly cleared under offline custody.
Re-enrollment of the same AID restores historical access to granted topics.
An operator must attest dedication. The marker cannot prevent use by
uncooperative older tools. Keep those offline.

The value is a closed UTF-8 JSON object of at most 65536 bytes. All fields
required, no BOM, floats, duplicate keys, nonfinite values or trailing data.
Use immutable decoded copies. Strings, IDs and integers have exact types.

| Field | Required meaning |
| --- | --- |
| v, role | integer 1, literal mailbox |
| root, name, base, alias, aid | exact validated head_dir and resolved components, local M equal to independently supplied expected AID |
| root_dev, root_ino | nonnegative device and inode from retained verified R descriptor |
| epoch | fresh 32 lowercase hex characters per provisioning revision |
| grants | 1–32 unique recipients sorted by ASCII AID. Each entry has exactly recipient, end_said, senders, topics. |
| recipient, end_said | validated remote AID and current accepted mailbox grant SAID |
| senders | 1–16 unique known remote signer AIDs, sorted ASCII |
| topics | unique nonempty sorted subset of /challenge, /credential, /delegate, /multisig, /receipt, /replay |

Match `db.ends[(recipient,Roles.mailbox,M)]` allowed exactly True and enabled
not False, matching eans and accepted signed rpys evidence. Check exact
cid, role and eid, route /end/role/add, signer authority, current key state
and pinned SAID. Reject cut, stale, missing, self-asserted and superseded
grants. Validate all rows before enabling a generation. Use Baser for
authorization evidence, Mailboxer for delivery. Never promote data from
CF, argv, profile or a received /end/role/add.

**Live removal.** Preprovision `R/mailbox-deny.json` as a local deny-only
control, never an additional store or source of grants. Closed keys v=1,
epoch matching binding, revoked (sorted unique subset of recipient AIDs,
initially empty). Same strict decoding, 4096 bytes maximum. Euid-owned
0600 single-link regular file, relative to retained R, no-follow nonblocking
open, compare fstat, size, timestamps and path identity before/after read.
For mailbox it is mandatory. Missing, unsafe, mismatched, rolled-back or
malformed control stops service through R9. Operator publishes supersets
only, via same-directory private temporary, fsync, atomic replace and
directory fsync. Latch denials for this generation, never widen live.
The operator and local storage are trusted as in ADR-011. Do not claim
rollback resistance against an owner restoring a backup.

The library derives R from the checked open stores and compares the binding
again. Reopen the deny control and re-read live grant evidence at request
admission, immediately before durable append, before each emitted event and
at least every 250 ms of scheduled service even when idle. No LMDB
transaction crosses a yield. Close affected streams and discard queued
unsent bytes on denial. No subsequent authorized unit after observation.
An already executing commit or bytes handed to the transport cannot be
recalled. For a hard cutover stop and verify lease release. Persist removal
across restart in the deny file. Additions, signed cuts and epoch changes
require stopped exclusive reprovisioning, matching accepted endpoint data,
and a matching deny file as above. Mismatched
epochs refuse even after a crash. Do not reassign old messages to new AIDs.
No live second writer to LMDB.

## Resource limits and durable delivery

These are proposed hard limits for local M1, independent of current
witness defaults. Saturation never evicts a grant, old message or cursor.
Meter before allocation, dispatch and mutation. A Falcon body check alone
is too late. Apply an M1-only bounded servant/connection adapter before HIO
buffers or parses input, preserving the R3(b) attribution checks. Prove
bounds with fragmented clients. Stop for further review if HIO hooks cannot
enforce them without changing witness or dependencies.

| Resource | Inclusive limit | Refusal or response |
| --- | --- | --- |
| TCP clients of the HTTP listener | 32 concurrent, 4 accepts per tick, no keep-alive reuse after a stream | Close excess before admission. No separate CESR TCP listener. |
| HTTP per connection | 1024 request-line bytes, 32 headers, 32768 header bytes total including request line and CRLF, 24576 attachment bytes, 16384 body bytes, 49152 receive bytes | 414 line, 431 headers, 413 body. Reject ambiguous lengths, duplicates and transfer encoding with 400 or close before parser. |
| Work | 4 complete requests/tick globally, 1 per client/tick, 8192 bytes read and 8192 written per client/tick, round robin | Pause reads under backpressure. No unbounded accept, parse or write loop. One pending request per client. |
| Request time | 5 s total from accept through complete input, 5 s blocked output, timed with monotonic clock | 408 before response if possible, else close. |
| Parser | 1 outer event, 1 nested child only for fwd, depth 1 for child streams, JSON depth 16, 8192 serialized child bytes, 1 sender per outer | 400 invalid or extra frames, 413 over size. No application escrow or unbounded pending queue. |
| SSE | 16 streams total, 2 per recipient, 1–6 authorized topics per stream, 1 event per stream and 4 total per tick, 16384 queued output bytes per client | 429 before headers. Rotate streams and topics fairly. After headers close on overflow or failed recheck, no fabricated success event. |
| SSE time | 25 s lifetime, retry 5000 ms, check expiry/revocation each scheduled tick, at most 250 ms check interval | End stream, reconnect with persisted offsets. Missed check deadline requires fresh authorization before output. |
| Delivery | 256 ordinals per recipient/topic, 4096 total, 16 MiB total logical payload bytes, repeated deliveries counted | 507 if next append would exceed any cap or LMDB full. No auto-delete, rollover, map resize or silent drop. |
| Operational errors | one constant error class per failed unit, no request echo, no peer strings, 1 MiB existing detached log ceiling | 500 for internal failures if safe. Integrity or owner uncertainty ends the graph. |

**Mailboxer extension.** Preserve legacy storeMsg. At
`src/keri/app/storing.py:100–143` index append precedes payload pin and
cloneTopicIter can skip an absent body. M1 requires a separate
`Mailboxer.appendDelivery(*, topic, msg, sender, said, expiry, now, counts)` and bounded
`readDelivery(*, topic, on)` returning a detached byte copy or end-of-log.
Use one short mbx write transaction for the message, exact next index and
the m1seen replay marker and clock floor. Use existing msgs digest key and tpcs dbing.onKey
encoding, no nested transaction via helpers opening their own write txn.
Maintain per-topic counts and total bytes in memory under the exclusive
lease, updating only after commit. Rebuild and validate at startup with at
most 4097 index entries, 4097 unique body entries and one over-limit byte
check per body. Bound each scan by startup deadline and cancellation.
Validate key shapes, exact consecutive zero-based ordinals, digest, UTF-8
round-trip and no dangling or orphan data. Gaps, identity drift or unknown
commit state block further service. Never repair. Crash before commit leaves
neither record, crash after leaves both. Reject conflicts without overwriting
an existing body. Count identical payloads separately at different indices.

Subscribe from integer 0 through next free ordinal inclusive (no bool,
float, negative or gap). Invalid shape 400, beyond tail 409. Read exact
key, never cross a topic boundary. Emit actual ordinal, increment only
after handing off the event, and retain no transaction across HIO yields.
Poller at app/indirecting.py:1289–1304
enqueues bytes, yields and then pins the ordinal in db.tops[(A,M)].
It requests last + 1. That cursor does not certify application processing. A disconnect before persistence may redeliver. No exactly-once
claim. Keep old ordinals even if a grant is removed. No history transfer
or truncation in M1.

## Wave 2 · Frozen split between services and commands

### S · Role selection and lifecycle

In `src/keri/cli/services/`, keep public run_node, start_node, run_child,
node_status, stop_node and the six NodeAddress fields unchanged. No registry
mutation at runtime. The following signatures describe private changes.

```python
# node_planning
def plan(address, *, role="witness"): ...
# node_coordination
def probe_existing(address, *, authorized, budget, select_root, preflight,
                   lock_timeout_s=None, role="witness"): ...
# run_session adds keyword-only role="witness" after existing keywords.
# node_mailbox (same driver surface as node_witness)
def prepare(address, *, expected_aid, stores, config, passcode, register, diagnostic): ...
def check_ready(graph, *, address, generation): ...
```

1. Add immutable NodePlan.role (default witness). In node_planning use a
   closed role-to-kinds table. Witness stays (ks,db,cf,reg,mbx). Mailbox is
   exactly **(ks,db,cf,mbx)** with TCP disabled. Validate the role before
   `_targets`. Project the fixed layout at lines 36–41, derive four WRITE
   claims using existing identity and order. No caller-selected kinds.
   Reject forged plans even with the right count.
2. node_runtime.screen and the immutable driver table accept exactly witness
   and mailbox. Validate role/address compatibility in both _run_node and
   node_daemon.start_node before launch or passcode consumption. Carry role
   to node_coordination._admissible at :846–853. Recompute and compare the
   complete plan to the independently requested role before preflight and
   lease. Preserve `preflight(plan, *, register, refuse)`. No library code
   imports the CLI. No driver filters a witness plan.
3. node_admission._check_plan, _Survey.run, _Inspection.open_one,
   check_profile, config_view, close_probes, open_writable and continuity
   checks use only policy-selected targets. Remove implicit iteration over
   KINDS or _STORES for mailbox, including failure cleanup. Keep exactPath
   checks, held empty CF snapshot, distinct files, no fallback and
   `reopen(exact="existing")`. No stat, lock, creation or open of reg,
   ACDC, Noter or an unselected root. The existing rank-zero R/run/node.lock
   precedes one installation lease over all four claims, sorted by ASCII
   identity. Recheck anchored directories, file identities and lease on
   each transition. Readonly LMDB probes can change lock.mdb.
4. Under both locks, perform the binding and identity checks above while
   readonly. Close probes before writable reopen. Each writable handle has
   a registered closer before open. Follow node_witness:86–115 for one
   authenticated borrowed Habery and exact alias. Pass the four inputs
   via stores (ks,db,mbx) and config (cf). Keep a graph with aid, hab,
   hby, app, http, doers, owned and dynamic() for actual live descendants.
   No dummy witness, Directant, TCP or postman. Register partial resources.
5. Reuse _Node.work/run/drain with the selected driver. Preserve both
   checks at node_runtime:390 onward, after enter and again after one
   full recurrence before publication, matching loopback HTTP and no TCP, valid
   controller location and role, active authorization, exactly the intended
   handlers, open mbx and healthy doers. No ready message on failure.
   Build stopped.schema_version from the admitted role instead of the
   literal at node_runtime:427. Keep normal duration as the only success.
6. node_daemon._run_argv passes explicit role and --no-tcp. Child uses the
   same path and original deadline. _Start.verify must validate the closed
   ready shape, version, expected PID/AID/role, ports, URL and generation
   before commit, independent of renderer validation. Reuse node_control
   frames v1 (4096 bytes including newline), PID v2, private bootstrap,
   one-use pipe, live challenge, log sink and cooperative stop unchanged.
   Keep serving control while awaiting commit. No second service loop.
   R9 ends recurrence, marks draining, invalidates ready, closes streams,
   clients and owned resources, checks quiescence, closes stores and sink,
   then releases locks. Uncertain quiescence holds claims. No false stopped
   response. A lost commit reply gives unknown effects, no replay.

### N · Admission, address resolution and result validation

Under `src/keri/cli/`, common/node_options.admit keeps role default witness.
Known gated roles remain UNSUPPORTED_CAPABILITY/2. Unknown or malformed roles
and explicit mailbox TCP are INVALID_ARGUMENT/2 before secret, spawn or
store work. Require --role mailbox, --expected-aid, --yes and one explicit
passcode file or FD. No ambient secrets, consent by profile, generic timeout
or preview. Keep existing argument/consent precedence. Keep status and stop
role-free and store-free, including generation and --yes on stop.

common/node_addressing.resolve_address adds keyword-only role="witness".
Thread request.role from node_options.resolve_address into _resolve,
_schema_validator and _validate_profile. Validate role and version **before**
projecting six fields. A v2 profile cannot silently select mailbox. A v1
profile cannot be overlaid into mailbox. Preserve the 65536-byte strict
profile reader and one immutable snapshot. Use --node over KLI_NODE and
explicit head over KLI_HEAD_DIR over profile head. For mailbox without a
profile require explicit --head-dir, --name, --base (empty allowed), --alias,
--http and --no-tcp. Missing explicit fields exit 2. With matching profile,
explicit overrides win, tcp stays null and the resulting tuple must pass
independent provisioning. No witness defaults for mailbox. No profile
reread by child. Keep witness selection and errors unchanged.

In commands/node/{run,start}.py load local schemas before effects. Update
node_options.SCHEMAS, _schema_document, packaged_schemas and result_validator, ReadySink, render_outcome, started_check and render_result to verify
both alternatives and select the one matching the admitted request. Require
exact native JSON types (bool never counts as int), expected AID, observed
PID, generation, HTTP, null TCP and single exact controller URL. Validate
before emitting any item, file or success. Keep existing v1 envelope, run
NDJSON one ready item then terminal, JSON terminal only, start one finite
result. Never add a public bootstrap control.

### Three versioned resources

For each stem below clone the corresponding `common/schemas/<stem>-v1.schema.json`
into `<stem>-v2.schema.json`. Set $id to `urn:keri:kli:<stem>:2`, title to
`Standalone mailbox <stem> v2`, properties.schema_version to {"const":"2"}
and properties.role to {"const":"mailbox"}. Replace profile tcp_port and
ready ports.properties.tcp with {"type":"null"}. Change nothing else.
Draft 2020-12, closed at every object, all keys required. Exact generation
is 32 lowercase hex digits. Preserve v1 limits and kinds. Serialize with
Python json.dumps(sort_keys=True, indent=2, ensure_ascii=False), UTF-8 plus
one final LF. Frozen byte length and SHA-256 follow.

| Stem | Keys | Bytes | Digest |
| --- | --- | ---: | --- |
| node-profile | schema_version,kind,role,head_dir,name,base,alias,http_port,tcp_port | 1322 | 9ccfd76ab0c1ffc686ecc817fafaa00739bf1d634d91112d005ab084a416c9f3 |
| node-ready | schema_version,kind,role,pid,generation,aid,ports,oobis | 1564 | 628455e7e6f7438c8cc0fc8baaaf84cd1e3487117bb52ea3116c0c054ed90032 |
| node-run-result | schema_version,kind,role,generation,aid,reason | 785 | a0b1744ed91e3c0f7b891704b71bf6779df5db935afe2c64a8f81267221f7f8b |

Add these three literal entries in setup.py package_data alongside v1.
Keep four global schema URNs. In both run/start sidecars change the role
enum to ["witness","mailbox"], retain default "witness", update summary
and role help. Embed full documents as {"oneOf":[v1,v2]} in run item
(ready), run result (run-result) and start result (ready). Resolve each
branch's local $defs under its own $id in an offline registry. Reject
duplicate, swapped, extra or substituted branches. No global registration,
network lookup or service import during help, describe or discovery.
Record new canonical descriptor digests on the joined tree. Move any
negative packaging fixture currently named node-ready-v2 to a genuinely
unshipped version. Keep node leaf count four.

**Failure table.** Preserve ADR-001 codes, error finalization and observed
effects. Missing selected store exits 3, unsafe path or passcode auth 4,
invalid binding/state 5, busy 6, timeout 7, absent consent or required
secret 8, interrupted 130, internal/schema corruption 1. No fallback or
retry after possible effects. Protocol refusals below are HTTP outcomes,
not new CLI codes. Missing control target on stop remains NODE_NOT_RUNNING/3.

## File ownership and merge gates

Paths below expand from the pinned tree. Braces list literal alternatives.
A + means a new file. No other edit without supervisor scope amendment.
Review each SHA, join only approved parents and test the exact joined tree.

| Wave | Owner | Exclusive writes and symbols |
| --- | --- | --- |
| 1 | dev-core | `src/keri/app/indirecting.py` (P and F, including setupWitness HTTP extraction, bounded M1 servant and setupMailbox), `src/keri/app/storing.py` (Mailboxer extensions), +`src/keri/app/mailboxing.py` (policy, auth, limited HTTP handlers, iterator, MailboxService and maintenance). +`tests/app/test_mailbox_service.py` and +`tests/app/test_mailbox_delivery.py`. One owner because P and F share a file. |
| 1 | dev-commands | +`tests/app/test_mailbox_client.py` only. Poller and Poster contract against loopback recording peer, then rerun against approved library. No CLI import. |
| 2 | dev-core | `src/keri/cli/services/node_{planning,coordination,admission,runtime,daemon}.py`, +`src/keri/cli/services/node_mailbox.py` (S). Matching `tests/cli/services/test_node_{planning,coordination,admission,runtime,daemon}.py` and +`tests/cli/services/test_node_mailbox.py`. |
| 2 | dev-commands | `src/keri/cli/common/{node_addressing,node_options}.py`, `src/keri/cli/commands/node/{run,start}.py` and `{run,start}.spec.json` in that directory, +`src/keri/cli/common/schemas/node-{profile,ready,run-result}-v2.schema.json`, `setup.py` (N). `tests/cli/common/test_{node_addressing,node_options,packaged_catalog}.py`, `tests/cli/commands/test_node_{run,daemon}.py`. |
| 3 | dev-core | +`tests/cli/test_node_mailbox_contract.py` for live join and `tests/cli/test_{node_planning_contract,node_admission_contract,node_run_contract,node_daemon_contract,kli_agentic_contract,packaged_entrypoints}.py` only for new role/AST, schema and descriptor pins. No production edits. |
| 3 | dev-core | +`docs/kli-node-mailbox.md` only, including offline prerequisites, delivery limits, historical access, revocation, rollback and recovery boundaries. |

Wave 1 starts only after sign-off. Use separate sequential library items
for P then F/A because both touch indirecting.py. The client tests may
proceed in parallel. Wave 3 has one integration owner for tests and docs.
First prove P in isolation and F/A with borrowed handles, then run real round trip together. No extension of shared
HTTP framing, core, db or peer modules by implication. Wave 2 branches
from that verified library join. Use recording adapters at the frozen
interfaces and the vectors below. Preserve legacy witness behavioral tests,
replacing obsolete witness-only catalog/registry assumptions with explicit
two-role assertions and a still-gated negative role. No disabled assertions
or catch-all retries. Neither half ships. Wave 3 requires both approvals.
Any contract mismatch goes back to its owner and restarts exact-SHA review.

## Frozen fixtures and acceptance

All identifiers are symbols for fresh test values. Record the generated
public transcript under isolated roots. Never commit secret values or
debug dumps. Before imports select verified private scratch HOME and TMPDIR
in every process. Redirect all primary, alternate, clean, temp, custom and
installation roots. Use a denial canary with a positive control, loopback
only and no reads or writes in a live installation.

**F0.** R is a fresh private absolute root. H is an allocated distinct
loopback HTTP port. M, A, B and S are distinct fresh V2 nontransferable
service, two recipient and sender AIDs. Only M is local in R. Each recipient
grants M, both permit S and /receipt, A alone permits /replay. Use independent
stores for A, B and S. Both recipients and S resolve only M as mailbox.
Use an HTTP-only location, no alternate delivery routes and a JSON V2
inception for S. Preload and verify the exact S introduction on M.
Pin all grants to accepted endpoint SAIDs. Supply the passcode by private
FD only. Instantiate the following templates with native numbers and
validated strings. G is the current lowercase hex32 generation, P the child
PID (foreground PID for run). No other keys.

```json
{"schema_version":"2","kind":"keri.node.profile","role":"mailbox","head_dir":"R","name":"post","base":"east","alias":"box","http_port":5631,"tcp_port":null}
{"schema_version":"2","kind":"keri.node.ready","role":"mailbox","pid":41,"generation":"0123456789abcdef0123456789abcdef","aid":"M","ports":{"http":5631,"tcp":null},"oobis":["http://127.0.0.1:5631/oobi/M/controller"]}
{"schema_version":"2","kind":"keri.node.stopped","role":"mailbox","generation":"0123456789abcdef0123456789abcdef","aid":"M","reason":"duration-expired"}
```

Replace R, M, 5631, 41 and the example generation consistently. Each line
is one document. Exercise `kli node run` and `kli node start` with
`--role mailbox --node PROFILE --expected-aid M --yes --passcode-fd FD`.
Append `--duration 30` for the duration case.
Run duration expiry yields the stopped result. Start yields committed ready.
Status verifies the live generation. Stop uses that exact generation, then
status is absent. Repeat with all six explicit address options. Expect
R/keri/ks/east/post, db/east/post, cf/east/post.json and mbx/east/box
under the same R/keri. Assert no fifth target or claim.

| Vector | Exercise | Required observation |
| --- | --- | --- |
| F1 | Resolve M controller OOBI. Send real signed Poster /fwd frames S→A receipt X,Y, S→B receipt Z and S→A replay U, distinct children. | 204 each. A/receipt indices 0,1. B/receipt and A/replay each start 0. Compare stored nested stream bytes and verify child signatures after retrieval. No KEL receipt. |
| F2 | A Poller signs V2 JSON qry with i=A, q.i=A, q.src=M, q.topics={"/receipt":0}. Disconnect after tops persists 0. Restart and query from 1. | First event id 0, event /receipt, data X. Next connection yields id 1 Y only. B receives Z only. Multi-topic A receives U on /replay. Check actual client event names, offsets and DB values. |
| F3 | While A and B streams are active revoke A, queue more work and restart. | A stream closes, A read and further S→A write 403. B continues. Restore stale or malformed policy and prove fail closed. No disclosure from queued data after the next check. |
| F4 | Change signer, recipient, endpoint, topic, grant, signed child or index. Test pending auth, duplicate headers, replay, extra nests, /end/role/add and unsolicited KEL listing M. | Exact HTTP refusals per A and limits. No durable payload, receipt, enrollment or unauthorized bytes. GET /receipts, /query and /ext/oobi 404. |
| F5 | Exercise each limit at limit and limit+1, disconnect during yield, owner failure, stuck output, map full, crash on either side of commit and held traceback with cyclic GC disabled. | Bounded work and memory, valid unrelated peer survives contained failures, no split visibility, cursor gap, uncontrolled escrow, leaked client, lease, child or false readiness. |
| F6 | Wrong schema, implicit role flip, missing binding, changed inode, foreign owner, wrong AID, collision with witness, substituted claims or excluded opener. | Exact CLI failures, before writable access for profile/admission faults. Preserve witness v1. Reject incorrect ready before commit. |
| F7 | Real wheel and sdist in clean installs, poisoned CLI under library import and poisoned service on discovery. | Four leaves, matching local resource hashes, descriptor and AST checks, no dynamic discovery side effects. Re-run ADR-011 R3/R4/R9, H-25/H-26 failure containment, isolated CLI, db, vdr, core, acdc, vc and affected app suites plus both offline validators. |

Report actual pass/fail/skip totals, SHA, versions, negative controls, process,
FD/socket and lock balances and zero outside-store changes. Never upgrade a
simulated transcript to an interoperability claim. Block if a required
platform or end-to-end path cannot be verified.
