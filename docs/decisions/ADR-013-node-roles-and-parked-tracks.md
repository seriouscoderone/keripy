# ADR-013 — Separate node roles and parked decisions

**Proposed for W-96 · 2026-12-24 · architect · independent review by reviewer-adversarial · operator approval required**

## Context and scope

Baseline `e1031eb7c1cb13d1a9145cf84ecd1c5d747fd37d` on Python 3.14.7,
HIO 0.7.24, LMDB 3.0.0 and Falcon 4.4.0. Source references below are
relative to this revision in `~/code/KERI/keripy-wt-arch/`. ADR-011 and ADR-012 remain binding for the
existing witness. This proposal grants no runtime capability, library
change, data migration or deployment permission.

## Decision

See the [operator choices](work-packets/W-96/HUMAN-DECISION.md). M2 retains
the bundled mailbox only. W2 keeps watcher commands client-side. Under M2,
W1 may study existing delivery but cannot assume a new mailbox endpoint.

Build the mailbox first, subject to M1 and the gates below. Keep witness as
the sole enabled role until the joined mailbox implementation passes review.
Split the registry question into two services with different authority.
Keep watcher design independent of registry work. Reserve observer.

**Evidence.** [W-96/Q1, advisor-keri, board #4563](/Users/seriouscoderone/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/W-96-phase7-roles-and-tracks-audit.md)
§§1–6 supplies the role audit and alternatives. The memo is local to the team.
Use its pinned library findings and check deployment practice directly against
the linked Foundation sources below. The specification distinction reported
in §2 is between validator-selected confirmation and controller-designated
witnessing. This record establishes no normative mailbox, observer or hosted
registrar API, mandatory AID transferability or universal watcher receipt rule.
The [WebOfTrust specification index](https://github.com/WebOfTrust/keri/blob/2372e929ae3878a86ee9c6c564f238db958d4a4b/README.md)
distinguishes KERI and ACDC drafts. Require primary versioned authority and
interoperability vectors before selecting any unsettled wire behavior.

**Code.** `src/keri/kering.py:380–382` names mailbox, watcher and registrar
endpoint roles. Neither observer nor backer appears in that list. A name does
not supply an implementation. Paths in this section start at `src/keri/`.
The following factories are proposed Python seams, never dynamic entrypoints.
All take keyword-only arguments, return ordered HIO doers and borrow their
open handles. Each requires an accepted local hab in hby, fixed loopback
httpHost, explicit httpPort, owner and diagnostic. No default service or TCP
listener. No factory may construct a missing store. Keep setupWitness defaults
unchanged and extract only tested shared HTTP and ownership helpers.

### M · Standalone mailbox

[Foundation mailbox practice](https://github.com/keri-foundation/kf-mailbox/blob/d88bfcc42c63a353869dbe4e4d857ad4bcfe1cd2/README.md)
supports a separate operator and registered recipients. Choose a dedicated
nontransferable AID for the first profile, a deployment limit that keeps the
existing key checks. Require **ks, db, cf, mbx** in that order. Propose
`app.indirecting.setupMailbox(*, hby, hab, mbx, httpHost, httpPort, owner, diagnostic)`.
Start from `app/indirecting.py:272–418`. Supply Parser, Kevery, Revery,
Exchanger, ForwardHandler, a contained HTTP server and a mailbox-only cue
loop. Expose POST / for CESR intake and signed mbx queries with SSE, and
scoped controller discovery. Omit general query, arbitrary OOBI resolution,
direct TCP, ReceiptEnd, /receipts, Tevery, Verifier and Reger. Do not reuse
an unrestricted Respondant. Its cueDo can sign receipts
(`app/storing.py:215–256`). No witness receipt even if a remote KEL names
the mailbox AID as a witness.

**Prerequisites.** Poster selects mailbox ends in `app/forwarding.py:87–102`.
MailboxDirector selects allowed ends in `app/indirecting.py:1052–1075`.
These are client paths. Require a provisioned recipient policy and verified
current recipient-to-mailbox endpoint authorization in Baser. Define operator
enrollment and revocation evidence in the library packet before implementation.
An arbitrary signed end-role announcement cannot enroll itself. Reject unknown,
revoked, wrong-target and unauthorized reads and writes before storage or SSE
output. Bind verified requester to the queried recipient, source endpoint,
allowed topics and indices. Validate signed forwarding and its single bound
child before storage. The digest check in `app/forwarding.py:531–561` and
known-prefix check in `core/eventing.py:5828–5840` alone cannot establish
that policy. Recheck authorization on long-lived streams. Limit retention and
metadata exposure. Store opaque delivery bytes without claiming confidentiality.

**Gate.** Resolve H-22/F-64 in the shared V2 Poller path first. Preserve
slash-prefixed topic identity without inventing a serialization or falling
back to V1. Require a real recipient designation, discovery, Poster delivery,
Poller read, reconnect at next ordinal and restart against the same Mailboxer
(`app/storing.py:100–143`). Check exact payload, ordering and isolation across
two recipients, bad bindings, revocation and disconnect. Poison every receipt
and registry path. Ready requires the selected mailbox handles, intake,
authorization checks and SSE responder active, with no witness handler.

### W · Watcher

[Foundation watcher practice](https://github.com/keri-foundation/watcher-hk/blob/c2becc352a8a3dfd2cf1a24f372a490a88e498c5/README.md)
illustrates a server distinct from client adjudication. In
`cli/commands/watcher/add.py:111–146` the role grant is parsed locally.
StreamPoster sends supporting history and a signed `/watcher/{aid}/add`
reply. Test the actual selected delivery route. A local grant or a successful
submission is insufficient proof of remote enrollment. In
`core/eventing.py:5639–5730` verified replies update wwas and obvs.
`watcher/list.py:58` under CLI commands reads local ends. Adjudication can
poll mailboxes then reads obvs, knas and ksns through
`app/watching.py:80–157`. It cannot stand up a watcher.

Propose `app.watching.setupWatcher(*, hby, hab, httpHost, httpPort, owner, diagnostic)`
with **ks, db, cf**, separate external mailbox delivery if needed, one
nontransferable service identity initially. A transferable identity needs
rotation, key continuity and reply-validation tests. Provide scoped discovery,
authenticated enrollment/removal, bounded witness history acquisition,
verification of KELs and receipts, durable conflict evidence in Baser and
authorized single-identifier state replies attributable to the watcher.
Use existing reply and ksn processing where proven (`core/eventing.py:5799–5827`).
Require an agreed V2 client exchange before choosing HTTP query routing.
Never sign witness receipts, decide for the validator or silently pick a fork.
Keep watch lists private. Restrict supplied OOBIs before queueing work.

Gate readiness on active evidence ingestion, conflict handling and reply
doers. Prove authorized add/remove, denial to outsiders, current, ahead,
behind, missing, insufficient and conflicting observations, persistence
after restart and actual client adjudication. Show no receipt or issuer
authority and no claim of global freshness. Mailbox-dependent paths inherit H-22.

### O · Observer

Q1 §3 and [Foundation observer practice](https://github.com/keri-foundation/kf-observer/blob/6f5a9bc2acbaaa755da4eec55f042bbcb7e32243/README.md)
suggest a verified TEL mirror. No distinct wire role is established here.
O1 reserves the token with no listener, factory or store opens. O2 commissions
a separate design for a scheduled bulk consumer with verified issuer KELs,
dedicated Baser and RegBaser, and a local query surface. Require independent
freshness evidence and explicit lag/unknown behavior. A wallet query must
never trigger registrar traffic. Test that property with the registrar
offline and with stale or invalid batches. Folding this into a watcher would
mix KEL monitoring and credential access policies. Defer that alternative.

### R · Backer and registrar are separate decisions

**Backer.** `vdr/eventing.py:1599–1752,2362` supplies Tevery and Reger.
The receipt cue near line 1752 is commented out. Co-hosted TEL validation
does not prove a working independent receipt service. A candidate
`setupBacker` would borrow hby, hab and reger plus the shared HTTP/owner
arguments and require **ks, db, cf, reg**. Before enabling any endpoint
require an approved registry protocol, authorized backer membership, keys,
threshold and rotation semantics, verified issuer anchors and an interoperable
receipt construction and delivery path. Test registry inception and rotation,
issuance and revocation, missing anchors, stale membership, duplicate events,
insufficient thresholds and rejected mixed versions. No KEL witness signing.

**Registrar.** `vdr/credentialing.py:35,538,852` manages issuer operations
with the older Reger stack. The separate ACDC path has Regery, Registrar and
published batch accessors in `acdc/registraring.py:125,540,648–707`.
`acdc/regbasing.py:77` uses keri/acdc/reg, distinct from keri/reg. A candidate
`setupRegistrar` would borrow hby, hab and a preopened ACDC Regery plus the
shared arguments. Require **ks, db, cf, dedicated RegBaser** with a separately
reviewed exact-path, named-handle and lease contract. Never substitute Reger.

Prefer V2 publication of already accepted history for explicitly authorized
observers. [Foundation registrar practice](https://github.com/keri-foundation/kf-registrar/blob/0ad2092705cfbc6ffe8d400843dd99ba17e5667e/README.md)
uses authenticated bulk queries. Require independent authentication and
allowlist review, anchored history verification (`acdc/regeventing.py:584`),
ordered replay, restart, denial after revocation and refusal of direct wallet
status requests. Exclude remote issuer signing, administrative mutations
and TEL receipting. No hosted wire route is approved by this ADR.

Keep H-8/F-14 closed to mixed V1 vcp and V2 identifiers. Preserve supported V1
reads. R1 selects V2 registrar design only and a separate backer feasibility
study. R2 parks both. Any new V1 writing, version conversion or authority
to issue receipts needs a separate operator ruling.

## Shared execution contract

Role selection must precede storage planning. At the pinned
revision, `src/keri/cli/services/node_coordination.py:846–865` plans by address
alone. `node_planning.py:36–41,137–164` emits five targets. In the same directory
`node_admission.py:52–61,90–125,474–544,552–570` requires all five, checks a
nontransferable witness and opens every store. Only then does
`node_runtime.py:313–337` call the selected driver. A mailbox bolted onto that
registry could still require and open an unrelated TEL database.

### One policy per invocation

1. In CLI services, make the existing closed driver table select one immutable
   policy by explicit role. It names the ordered store kinds, admissible identity,
   listeners, driver and readiness version. No plugins, caller-supplied paths per
   kind, implicit role inference from a database, or combining roles. Keep the
   existing six-field address. Preserve `plan(address)` for witnesses and add
   keyword-only `role="witness"` to planning and internal session/probe calls.
   Derive the plan and independently recheck it against that same role before
   any I/O. Refuse unknown roles, duplicate targets, missing, extra, reordered
   or substituted claims. The caller cannot specify a subset.
2. Use one preprovisioned 0700 root R per service identity and role. Keep
   `R/run/node.lock` exclusive at rank zero, then one installation lease over
   exactly the selected WRITE claims sorted by path identity bytes. Preserve
   the layout under `R/keri/<kind>/<base>/` (omit empty base). ks and db use
   name, cf uses name.json, reg and mbx use alias. In every survey, probe,
   reopen and close, iterate the selected kinds only. Never even probe a
   sibling service store to complete a profile. Existing witness keeps its
   five targets, order and lock identities.
3. Validate safe ancestry, retained descriptors, links, ownership, modes and
   distinct file identities. Check library exact paths, probe existing stores
   readonly, recheck on transition and on lease checkpoints. Readonly LMDB
   may affect lock.mdb. Keep CF a bounded held snapshot of an empty object.
   Require an encrypted Keeper, existing globals, signator and keys, one local
   accepted non-group habitat, matching alias and expected AID. Allow unrelated
   remote KELs. Check role-specific identity and independently provisioned
   service authorization before writable reopen. For a new role require a
   positive operator-controlled provisioning binding of root, name, base,
   alias, AID and role, independent of the supplied profile. Wave 0 must
   specify its durable representation, ownership, revocation and witness
   exclusion checks. Do not infer dedication from the absence of other stores.
   A controller location alone proves no service grant. If provisioning cannot establish the binding, block
   that wave. Never promote an existing witness by changing a flag.
4. Close probes first. Register each fresh handle before exact-existing reopen.
   Pass the opened Baser to any Reger. No fallback, automatic inception,
   migration, repair or key-index advancement on startup. Retain one-use
   passcode file/FD resolution, explicit consent and the original monotonic
   startup deadline. Revalidate identity, authorization and listeners before
   readiness. A failed writable open can already have effects.
5. Preserve the private `prepare(address, *, expected_aid, stores, config,
   passcode, register, diagnostic)` and `check_ready(graph, *, address,
   generation)` seams in `node_witness.py:86,157`. A driver adapts a library
   factory to the existing graph with aid, doers, owned resources and dynamic
   owner enumeration. Borrow supplied stores. The factory must register every
   acquired resource with its closer before use, including partial construction.
   Never open by name inside a factory. Only library code handles protocol
   messages. Keep `keri.{app,core,db,vdr,acdc,peer}` free of CLI imports.

### Readiness, failure and shutdown

Use Python 3.14 and the existing HIO Doist in process. Keep R3(b) connection
containment and R4 iterable failure reporting. Require owner and diagnostic
together, bounded per-tick work, bounded queues and disconnect handling.
Reject unlimited request, idle stream or escrow growth as a deployment
assumption. Agree numeric limits and saturation responses in each packet
before implementation. Use fixed diagnostic classes and counts only. The
HIO 0.7.24 HTTP and broken-pipe residuals H-25/H-26 remain open (F-87/F-85).
A loopback bind cannot constrain outbound work. Permit only approved destinations
and never dereference arbitrary supplied OOBIs automatically.

Readiness requires live owned listeners at exactly the declared endpoints,
verified service-specific routes and state, all expected doers alive through
one recurrence, and successful publication. Keep startup checks until the
detached parent's live challenge and commit complete. R9 stops recurrence,
marks draining, invalidates owned readiness, closes dynamic clients even on
failed exit, then unwinds independent closers in reverse. Prove quiescence
and sink EOF/exit before releasing claims. Hold on uncertain quiescence.
Never report stopped before clean release. Preserve generation checks,
same-user peer proof, cooperative stop, no PID signals and no speculative
restart. An unowned stale socket may remain after a crash.

Keep ADR-001 v1 envelopes and exit semantics. Unsupported capability or invalid
input exits 2, missing resource 3, unsafe access 4, invalid state 5, busy 6,
deadline 7, missing consent 8, interruption 130 and unexpected failure 1.
Preserve typed observations and cleanup warnings, with no automatic retry after
possible effects. A verified absent status succeeds. Stopping an absent node
returns NODE_NOT_RUNNING/3. Control stays independent of service stores.

### CLI, profiles and schemas

Keep exactly the four upgraded leaves. `src/keri/cli/common/node_options.py:70–75,326–332`
and `services/node_runtime.py:60–65,102–113` (under that CLI directory)
must agree on supported roles. Known gated names fail UNSUPPORTED_CAPABILITY/2
before profile, secret, filesystem, spawn or network work. Malformed and unknown
names are INVALID_ARGUMENT/2. Keep the witness default, explicit --yes and
independently supplied --expected-aid. No profile or environment can select a
different service implicitly.

For the first new role require explicit `--role mailbox` on run/start and
explicit name, alias, head, base (possibly empty), HTTP port and --no-tcp,
or supply the six address values through a selected matching v2 profile.
Preserve ADR-011 address precedence and refuse a resolved TCP port. Keep v1
profiles witness-only. Validate role equality **before** the projection to six
address fields in `common/node_addressing.py:415–426`. Pass the resolved inputs
once to the detached child. No second profile read. Status and stop still accept
only explicit head selection and their current controls.

Propose these local schema additions for the mailbox wave only. Each is closed,
all fields required. Local schema versions are independent of protocol versions.
Copy the corresponding v1 field constraints and kind,
use schema_version "2" and role constant "mailbox". Later roles require their
own reviewed alternatives. Never mutate a published schema under its old ID.

| Local URN | Exact keys and additional constraints |
| --- | --- |
| `urn:keri:kli:node-profile:2` | schema_version, kind, role, head_dir, name, base, alias, http_port, tcp_port (null) |
| `urn:keri:kli:node-ready:2` | schema_version, kind, role, pid, generation, aid, ports (http, tcp null), oobis (one exact loopback controller URL) |
| `urn:keri:kli:node-run-result:2` | schema_version, kind, role, generation, aid, reason (duration-expired) |

Keep the URL check in `common/node_options.py:853–855,918–920` and require
functional mailbox service separately. For every selected role, validate
expected version, role, AID, PID, ports, generation and URL before accepting
a ready file, NDJSON item or handoff. Parent verification in
`services/node_daemon.py:240–257` must reject wrong-version data **before**
commit. Preserve private bounded v1 frames and PID v2 identity semantics.
Run emits at most one NDJSON readiness item and one terminal result. JSON
retains just the terminal result. Start returns the committed ready object.

Ship all three versioned schema resources via `setup.py:56–59`, exact digests,
offline validation and inert discovery. Update run/start sidecar summaries,
role parameters, input checks and embedded alternatives together. Advertise
disjoint v1/v2 oneOf branches for run item/result and start result, select
exactly the requested branch at runtime and preserve v1 witness bytes. Check
the descriptor compiler, renderer, packaged loaders, ready-file reader and
child paths against both. Keep the four global schema IDs, envelope, status
and stop shapes frozen. Treat the descriptor digest change as explicit.

## Independent parked decisions

### W-12 · Keep legacy storage separate

ADR-009 §§2–4 and its W-12 decision page describe a transition hazard that
ADR-012 only resolves for newly provisioned nodes. Set S gives exact paths and
existing-only opens. Set W permits injected handles. The node driver already
passes both at `src/keri/cli/services/node_witness.py:112–119`. Retain that
solution. Do not reopen the escrow repair or make new roots depend on migration.

The defaults in `src/keri/app/indirecting.py:322–325` still select a Reger by
habitat name without base and a Mailboxer by alias with base. Keystores with
matching names or aliases can share old history. Adding base alone cannot
resolve ownership. A fresh mailbox can reuse ordinals that receivers already
passed. Sharing issuer escrow with a witness can stall issuance.

Recommend L1, leave legacy paths and startup unchanged, retain existing holds
and authorize a separate offline inventory design only. L2 adds a separately
approved migration and cutover project. Require all affected writers stopped,
an explicit complete owner map, source identities and verified recoverable
backups. Reject unknown or mixed ownership, missing data, aliases to the same
inode and populated targets. Stage to distinct fresh per-owner roots. Verify
TEL events, anchors, indexes, pending escrows and mailbox topic order, gaps,
ordinals and payload equality before coordinated cutover. Preserve originals,
prove restart and rollback for every owner, stop on partial failure and never
automatically merge, delete or redirect. No live-reader promise or implicit
legacy CLI or direct Python behavior change. Migration requires its own ADR,
interruption policy and approval before any data movement.

### H-10 · Keep sensitive intent out of public approval tokens

ADR-004 §§2–3 and `src/keri/cli/services/planning.py:287–295` define a
public, deterministic domain-separated SHA-256 plan digest. The HMAC module
only performs constant-time comparison here. This is neither a secret store
nor authorization to sign. A secret-derived identifier or digest could allow
guess checking. Omitting the private input could let a different payload pass
the same confirmation.

Recommend S1, adopt a narrow documented exclusion. Keep salt/seed initialization
and arbitrary private signing or exchange payloads ineligible for reusable
preview or token approval. Preserve current per-command controls and ordinary
execution. Unsupported requests fail usage/2 before reading a source or
performing effects. No token, preview, length, echo, derived key, hash or
secret-bearing diagnostic. No --yes bypass of unsupported combinations.
An unlock-only passcode stays outside public intent. Do not extend that
exception to key selection or creation. Keep public-plan exit 10 and stale
confirmation exit 5 under the existing lock and recheck rules.

Reject public salted hashes and metadata-only confirmations for private
intent. S2 commissions a separate protected-approval ADR. Require an explicit trust
boundary, protected key custody independent of low-entropy inputs, binding of
exact intent, operation, target, state and version, expiration and replay
policy, atomic verification under lease before writable open, and revocation
and recovery tests. Resolve the conflict between one-use state and zero-write
preview before approval. A redacted informational summary cannot authorize
execution. No new secret channel, public plan version or cryptographic scheme
is selected here.

## Delivery and acceptance

Sequence independent review and operator decisions before implementation.
Every library change needs its own approved scope. At each wave, publish a
packet with exact file ownership and dependencies, review the joined commit
and keep subsequent roles gated until their own evidence passes.

| Wave | Owner and boundary | Evidence required to advance |
| --- | --- | --- |
| 0 | Advisor and architect pin role authority, permitted traffic, numeric limits, provisioning and fixtures. Keep W-12 and H-10 independent. | Pin reference vectors and expected refusals per operation. Require actual transcripts before release. Block on any unresolved authorization or representation gap. |
| 1 | Library owner builds approved role primitives and client compatibility changes in separate items. | Direct library tests with CLI imports poisoned. Show intended messages succeed and excluded roles have no route, signing path or store effect. |
| 2 | dev-core owns CLI services, plans, admission, driver, runtime and daemon. dev-commands owns common adapters, entrypoint, node commands, packaged schemas and setup manifest. Split corresponding unit tests by directory. | Agree frozen role, output and error fixtures first. Use doubles across the boundary. Neither partial branch ships. |
| 3 | One integration owner handles cross-layer tests and documentation on the joined tree. | Real foreground and detached mailbox lifecycle and interoperability below. Enable discovery and execution together only on this reviewed tree. |
| 4 | After mailbox, run R1 backer feasibility and V2 registrar design if approved. Repeat 0–3 independently for W1 watcher. Keep O1 deferred. | No alias activation, new signer, client fallback or implied approval by completing another role. |

Use fresh processes with verified private scratch HOME and TMPDIR **before
imports**. Redirect all primary, alternate, temporary, installation and custom
roots. Deny outside access with a positive control. Use loopback peers only.
Run both offline validators and isolated CLI, database, protocol and affected
application regressions. Compare real-home canaries, descriptors, sockets,
processes and claims. Record exact versions and commits.

- **Policy and storage.** For each role compare planned targets, actual opens
  and release order. Poison every excluded opener. Refuse extra or missing
  claims, swapped identity, symlinks, changed CF, incomplete Keeper, wrong
  AID, extra habitat, cross-role reuse and a competing role on the same root.
  Prove no writable admission on failure. Preserve witness fixtures unchanged.
- **Contract.** Compare source, installed wheel and sdist discovery without
  loading a driver. Reject mixed schema versions, stale digests, duplicate
  profile fields, shadow selection and profile/role mismatches. Test wrong
  child, wrong service, forged readiness and stale generation before commit.
- **Lifecycle.** Exercise bind and partial-enter failure, cancellation before
  and after readiness, duration expiry, signal, dynamic client failure,
  malformed HTTP, sink loss and failed close. Prove R9 under held traceback
  with GC disabled. Confirm no false start, stop or stale ready success.
  Kill only owned disposable children. Verify clean generation replacement
  without deleting foreign files.
- **Parked tracks.** Under L1, new node installation and startup leave every legacy
  source untouched. Under S1, poison input readers, signing, writes and
  network on gated combinations. Check exit, stdout, stderr, files and logs
  with sentinel values, including invalid, interrupted and noninteractive
  requests. Re-run existing public preview and stale-token cases unchanged.

## Alternatives and invariant check

Q1 §6 proposes mailbox, backer, registrar, then watcher. Retain that study
order but allow watcher work to proceed if registry authority remains unresolved.
The missing receipt path makes a simple backer extraction premature.

A switch on setupWitness leaves extra handlers, signing authority and storage
in reach. A second daemon would duplicate startup, cancellation and custody.
A general plugin registry would make discovery depend on executable code.
Keep the closed role list and foreground library design. LMDB remains the sole
persistent protocol authority. There is no second journal, mandatory daemon,
new dependency, reverse import or new global CLI flag. Legacy witness and
watcher commands keep their current semantics and holds. Future changes to
wire behavior, shared library APIs, packaging or public schemas require explicit
review and approval. The proposed role policies are deployment decisions,
not additions to KERI.
