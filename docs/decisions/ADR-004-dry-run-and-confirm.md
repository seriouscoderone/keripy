# ADR-004: Zero-mutation previews and confirmation of public intent

- **Status:** Accepted for Phase 0 contracts and Phase 1 CLI packet scope; [approval provenance](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/APPROVAL-2026-12-17.md). W-39 records human2088's narrow §4a policy amendment; its text requires independent exact-SHA review.
- **Date:** 2026-12-17
- **Author:** architect
- **Reviewer:** reviewer-adversarial; original content reviews at W-2/53626c8e and W-3/22abf847, recorded in the approval provenance
- **Human Approval Required:** Granted for the approved CLI scope by human board211; human2088 selected Option A on board2077 for §4a. Separately gated scope remains unchanged.
- **Related Work Item:** W-3 (following reviewed W-2 at 53626c8e); W-39 [decision and actual-entrypoint matrix](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-39-D1-human-confirmation-amendment.md)
- **Advisory Memos Cited:** W-1 Q2/Q3/Q8/Q16; W-2/Q1; W-3/Q1 and Q2 answered; Q2a no-create correction incorporated

## Context

Revision evidence: [W-3/Q5 clarification](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-3-Q5-clarification.md) records the M1 availability correction and readonly-default scope; the original hashed memos are unchanged.

Consulted evidence snapshots: [Q1](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-3-Q1-response.md), [Q2](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-3-Q2-response.md). The safety manifest records their SHA-256 values. Advisor reproduction claims are attributed to those memos; the architect checked the cited sources and the independent W-2 HIO probes, but does not claim to have executed the W-3 CLI/LMDB reproduction suites.


Evidence is keripy `c8c1870c60744d505eba82602c83cb4796085f31`; the W-1
evaluation and W-2/Q1 snapshot are cited in ADR-001. `hab.rotate()` is a mutation,
even without witness sending: [habbing.py:3084](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/habbing.py:3084)
calls replay/rotate, [keeping.py:1242](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/keeping.py:1242)
writes keys and indices, and [habbing.py:3101](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/habbing.py:3101)
restores only the key situation on failure. Default `init` selects random keys
([init.py:101](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/init.py:101));
a future rotation SAID is therefore not predictable in general (W-1 Q2).

Opening a normal unencrypted Habery can itself write (W-1 Q3). Existing rollback
deletes records before later failures
([rollback.py:70](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/rollback.py:70),
84, 89). Preview cannot call these operations and then undo them. The absence of
witness receipts does not prove an event was never shared (W-1 Q8).

## Decision

### 1. Planner boundary and zero writes

Planning is an independent operation over immutable typed input and read-only
public observations. It does not invoke the execution handler, instantiate an
effectful doer, advance `pidx`/`ridx`, generate random future key material, sign,
submit protocol messages, drain escrows or repair records. It never opens live
Keeper, Baser or Reger for writing. It also forbids writes to configuration,
contacts and other persistent command state. No normal writable Habery/Regery is
allowed merely to produce a preview.

Use ADR-005's explicit, fail-closed read-only store session. Preflight paths before
open so a missing target is observed rather than created. Initial `init`/`incept`
plans may represent absent stores/identifiers; the planner does not create them.
If the needed pure read/derivation interface does not exist, return
`PREVIEW_UNSUPPORTED`/usage2 without running the mutation. That command cannot be
advertised as fully upgraded until its scoped hook is approved, implemented and
verified. This is a delivery gate, not a permanent exception to the charter.

The zero-write proof concerns live cryptographic/persistent data and key indices.
LMDB reader slots and advisory lock coordination are described explicitly by
ADR-005; they must not be mislabeled zero filesystem activity. If literal
immutability of lock files is required, the human must approve an alternative
snapshot mechanism before that claim is advertised. No confirmation cache is
needed by this proposal.

### 2. Preview precision

The planner reports the operation, affected AIDs, current accepted sequence/SAID,
planned next sequence, known current/next signing commitments, threshold/witness
deltas, anchors and irreversibility. It reports which checks were performed and
which require execution. A preview is not proof that the eventual network action
will succeed or that a transaction was reserved.
Only already-revealed current public keys and **digests** of next keys may be
shown. Never reveal stored `sits.nxt.pubs` before rotation (W-3/Q1 corrects W-1
Q2 here); metadata and debug output obey the same rule.

Default precision is **intent only**. Future event SAID and next-key digests are
null when not determined without mutation, with a public reason such as
`FRESH_RANDOM_KEYS`. Never substitute a throwaway clone's random SAID. An exact
public prediction may be advertised only for an operation with an independently
verified pure derivation path using unchanged public state and matching runtime
derivation parameters. No weaker `temp=True` key stretching (W-1 Q2).

A public key derived from a weak caller-supplied salt/seed can itself be a guessing
oracle (W-3/Q1); a raw digest is not a fix. Therefore raw salt/seed inputs and
private arbitrary payloads cannot enter or influence an exported public token
under this proposal. Their preview/token modes remain gated on human decision
H-10: approve a separately specified protected sensitive-intent binding design
or an explicit narrower policy. Do not silently omit a cryptographically relevant
secret and claim the token bound it. Neither `--yes` nor a prompt bypasses that
capability gate, and these modes cannot count as completed charter coverage while
the decision is unresolved. Unlocking passcodes are excluded because they do not
change intent. Existing-keystore derivation may use protected material internally
but exposes no unrevealed next keys. Random-key intent binds algorithm/count/
threshold policy, not nonexistent future random values.

### 3. Public plan and token

`contracts/preview-v1.schema.json` defines the wire preview. The immutable public
`plan` contains:

- `plan_version: "1"`, operation ID and canonical keystore identity fingerprint;
- resolved target AIDs (no aliases as authority), including explicit null for an
  identifier not yet created;
- relevant public anchors from Keeper key situation, accepted KEL/TEL state and
  affected contact/escrow records, with explicit absence for new resources;
- normalized public parameters, planned effects, prediction precision and
  performed/deferred validation labels.

Keeper anchors cover public `pidx`/`ridx`, derivation algorithm/tier and public
key commitments where relevant, not a digest of private store content. KEL/TEL
anchors identify each affected AID/registry and accepted state. Contacts/escrows
bind the exact selected public records. Command-specific schemas define these
projections; hashing an entire opaque LMDB store is not the contract.
They also bind the keripy version, protocol version/kind, resolved store paths
and `aeid`, current/next `ridx` and `kidx`, and last first-seen number where
relevant. Domain public-state projections feed `public_state_digest`; targets and
anchors are unique and sorted by registered identity/store keys. For rotation,
do not bind a changing receipt count to the token; rollback eligibility includes
its observed receipt state and escrow selection binds the selected key set.

Before planning or executing rotation, verify digests of stored next public keys
match the accepted KEL next commitments, without disclosing those keys. Digest
mismatch may independently refuse with `INVALID_STATE`/5. A leftover replay
`pubs` row at `riKey(pre, sits.nxt.ridx + 1)` is different: until approved H-5
repair ships, do not refuse rotation solely for its presence. Keep current rotate
available, including after compromise, and issue a fixed public warning that the
accepted next-key count may differ from the requested count. Do not repair private
rows or automatically retry. Blanket replay-residue refusal must not ship alone;
any stronger guard ships only with the approved repair. No emergency override.
H-5 must demonstrate a failed rotate followed by a different-count retry whose
accepted KEL commits the requested count, then a further successful rotation.
Repair must never delete keys the KEL has committed to. This availability gate
corrects the original W-3 policy (review M1 and advisor board176).

Display-only aliases are outside `plan` and cannot redirect its AID targets.
Public parameters include any input whose meaning changes the operation, such
as version, thresholds, witnesses, anchors, deletion selection and idempotency
policy. Exclude output formatting, elapsed time, unlock credentials and deadline.
Read input files once, validate duplicate JSON keys and unknown properties, then
freeze normalized values; never reread them after approval.

Canonical bytes are Python 3.14 `json.dumps(plan, sort_keys=True,
ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")`,
with strict UTF-8 and no trailing newline. This is this contract's encoding,
not a claim to implement a separate canonicalization standard. Preserve exact
validated JSON meaning; normalize domain thresholds/version values before this
step. Reject non-finite numbers and invalid Unicode without reflecting input.

`confirm_token = "v1." + sha256(b"kli-confirm-v1" + bytes([0]) + canonical_bytes).hexdigest()`;
the prefix ends with one NUL byte. Token comparison
uses constant-time digest comparison after strict syntax validation.

The token is a **public intent/stale-state check**, not a secret, permission,
authentication proof, single-use capability or evidence of human approval. Anyone
with the public plan can compute it. There is no cache, TTL or replay ledger.
If all relevant state remains identical, the same intent yields the same token.
Successful state-changing execution normally invalidates it through changed
anchors; no universal one-use promise is made. These security semantics require
explicit human approval at the Phase 0 gate.

### 4. Confirmation and execution state machine

1. Resolve and validate explicit inputs/secrets before a writable open. Determine
   the operation's exact capability and confirmation requirements from metadata.
2. For `--dry-run`, take only the read-only session needed for a coherent plan,
   return the preview and token, exit10 per proposed ADR-001. No confirmation is
   required, and no execution factory is called.
3. Except for the narrow local human-mode policy in §4a, actual KEL/TEL/destructive
   mutations require either `--confirm-token <token>` or `--yes`. They are mutually
   exclusive. Combining either with `--dry-run`
   is usage2. `--yes` explicitly approves current validated intent; it does not
   bypass domain checks, writer locks, secret policy or receipt requirements.
4. Outside §4a, non-TTY/`--non-interactive` without the needed confirmation fails8
   before any writable open. For applicable interactive human use, show a safe plan and ask on stderr;
   release shared locks while waiting. No prompt occurs inside a service.
5. Acquire the exclusive writer lock **before** any writable open. Reopen only
   approved sessions and recompute the same public plan against fresh state.
   Compare a supplied token, or the plan approved at the prompt. The §4a
   current-intent policy retains the scoped contract's fresh-plan and frozen
   resource/input-binding comparisons before the writable transition. Mismatch is
   `STALE_CONFIRMATION`/5, no writes by this invocation, and requires a fresh
   preview/approval. Do not silently refresh the token or ask for blanket consent.
6. Only then execute the already-frozen request while holding the same lock
   across all participating stores and sends. Record the accepted event/state
   and effect observations before yielding for external completion. Timeout,
   `--once` pending or SIGINT never triggers automatic rollback or another event.

Where reopening writable stores itself writes (W-1 Q3), the token comparison
must occur in the locked read-only phase **before** that transition. Revalidate
the state when transitioning using a human-approved no-side-effect lifecycle
hook; a gap cannot be bridged by opening the legacy writable Habery first.
The exclusive lock spans both phases. Any post-open failure is changed/unknown
under ADR-001, even when no new KEL event was accepted.

### 4a. Approved local human-mode exception (human2088, W-39)

Human2088 accepted Option A on board2077, relayed by Supervisor2092 and allocated
as W-39 in board2114. For **admitted typed local incept, rotate and interact only**,
OutputMode.HUMAN approves the current validated intent implicitly when neither
`--dry-run` nor `--confirm-token` is selected. Execution requires no confirmation
prompt, including closed stdin, non-TTY and `--non-interactive` use. Explicit
`--yes` remains valid. JSON/NDJSON require explicit `--yes` or `--confirm-token`;
missing required approval fails8 without a confirmation prompt even on a TTY.
Existing format/capability admission still applies; this amendment adds no format.

Validate the **original** mutually exclusive controls first. `--dry-run` alone
still previews without writes and exits10. A supplied token remains selected
regardless of truthiness, is validated/compared through its normal path, and a
stale token fails5 before any writable/creating open. Human mode cannot substitute
implicit approval for that token. Output mode is independent of interactivity;
TTY status does not select machine output or grant an exception to other leaves.

The leaf adapter selects this policy after supported local-mode classification
and passes operation-owned effective approval plus any original token to its
service binding. Preserve the original parsed controls and invocation context;
do not synthesize a global `yes=True`, alter shared RuntimeFlags/RunPolicy/execute
interfaces, or make services inspect renderer, TTY or environment. Current-intent
approval retains §1–§4 zero-write planning, complete claims, fresh readonly
comparison, frozen inputs, H-10, authentication, cancellation and cleanup rules.
It is not authorization to repair/init state or bypass a missing public hook.

The [W-34 local transition contract](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-34-BatchC-T1T5-contract.md)
retains its v2 typed / explicit-v1 human legacy boundary. Gated or explicit-v1
human delegation receives the original controls; `--yes`, `--confirm-token`,
`--dry-run` and `--once` remain forbidden by the accepted handoff. All other
commands keep their existing confirmation policy. This approval grants no new
CLI/library file ownership, wire field, feature or protocol-version capability.

### 5. Rollback, credentials and coordination

`rollback` is not a general undo operation. Its eligibility and duplicity policy
need the advisor/human decision noted in ADR-006. Preview reports the precise
selected event and irreversibility risk, never proves "unpublished" from zero
receipts, and never probes safety by deleting records. A transactional storage
repair or rewrite is separately gated; fixing one exception is not acceptable.

Credential issuance/revocation plans include the registry/TEL and anchoring AID
state. Delegation, IPEX and multisig previews inspect the relevant existing
escrows/requests without advancing them or creating protocol messages. Every
affected store must be included. Domain completion conditions and v1/v2 limits
are supplied by advisor memos and the scoped candidate list in ADR-006.
An exact TEL prediction also needs a fixed nonce and datetime reused at execution
(W-3/Q1 P3). Without already-supported explicit inputs, a stateless token cannot
recover a newly chosen timestamp/nonce: use intent-only prediction and execution-
time policy, not a new value on every preview/recompute. The current CLI v2
registry gap (H-8) remains a capability gate; planning must not instantiate a
legacy registry under a v2 AID or silently downgrade it.

`next_commands` stays empty until an independently verified non-mutating
inspection service exists (W-2 review m1). Schema-valid argv is not proof that a
command is read-only. After a reached mutation, suggest reconciliation, never
automatically repeat inception, rotation, issuance or deletion.

## Architectural Invariant Check

- **LMDB sole source of truth:** no journal, token ledger or durable plan cache.
- **In-process Python/HIO:** planning is a pure Python service; no external runtime.
- **Core intrusion:** none in W-3; required readonly/public-derivation hooks are
  explicit human-reserved candidates, not permission to copy private internals.
- **Layering/compatibility:** ADR-006's application services remain separate from
  parsing/rendering; existing signed events are never rewritten. Mandatory
  confirmation on previously immediate mutations is a human-reserved UX change;
  human2088 selected only the §4a local human-mode exception.
- **Doctrine:** bible `71fca938cd39c9af61bc3b0e51095351b85493ed`,
  [aliases](/Users/seriouscoderone/code/KERI/keri-bible/bible/07-shibboleths-and-anti-patterns.md:221)
  is unmarked practice supporting AID binding; [foundations](/Users/seriouscoderone/code/KERI/keri-bible/bible/01-foundations-and-worldview.md:36)
  describes events as first-seen, never unseen. Cancellation is not withdrawal.
  Output plan version1 remains independent of protocol v2 policy.

## Alternatives Considered

1. Mutate then undo on live stores: rejected; multiple stores and key erasure
   make this unsafe, even before witness publication.
2. Default full execution in a snapshot clone: rejected for v1. Clone correctness,
   secret material, store-set consistency, path fallback and random predictions
   need additional proof; W-1 shows `temp=True` is not equivalent. A future
   explicit validation mode needs its own reviewed contract.
3. Treat a plan hash as authorization or store a parallel approval journal:
   rejected. Approval is explicit CLI policy and public intent is revalidated
   against LMDB under the lock; no duplicate state system is introduced.

## Failure Modes & Security / Cryptographic Risks

Missing store writes, key-index drift, leaked derivation material, noncooperating
writers, alias remapping and stale previews are primary risks. Public projection
and consistency are service checks beyond JSON Schema (W-2 m1-m4). Read-only
access that fails must stay failed; no writable fallback. A known committed
state remains known after cleanup failure; uncertainty elsewhere is explicit.

## Observable Acceptance Criteria

1. Snapshot **all** live Keeper/Baser/Reger data and key-index/public/private row
   sets before/after every preview path, including malformed input, missing stores,
   encrypted/unencrypted keystores, random/salted keys and cancellation. No live
   data changes; no new live directory. Test coordination files separately.
2. Poison every execution factory and writable-open path; every successful plan
   still works using the approved readonly session. Random plans have null future
   SAID/digests and a reason; no secret or raw secret digest enters the plan.
3. Verify token determinism, domain separation, full public parameter binding,
   stale AID/KEL/TEL/key-index/contact/escrow anchors, alias remapping, and input
   file changes. Comparison precedes any writable lifecycle. Tampered plans fail5.
4. Confirm mutually exclusive flags and missing-required-approval refusal before
   writes. For §4a, test immediate HUMAN execution with closed stdin and
   --non-interactive, machine missing-approval/8, readonly dry-run/10, explicit
   token stale/5 and unchanged v1 human delegation. Interactive approval and all
   scoped fresh-plan/resource bindings remain invalidated by relevant state drift.
5. Verify accepted read-back state, receipt policy and partial effects after timeout,
   `--once` pending, failed rotation and SIGINT; no automatic retry or rollback.
6. Apply T1-T9 to the exact commit. Documentation fixtures prove schema/digest
   examples only, not runtime zero writes, concurrency or cryptographic safety.

## Human-Reserved Decisions

Human211 approved the Phase 0 public token/confirmation contract and CLI packet
scope recorded in the approval provenance. Human2088 approved only the §4a
exception; W-39 records it for independent review without seeking approval again.
Separate library-hook/rollback and remaining command gates in ADR-006 still
require their exact approved scope and native implementation/review allocation.
