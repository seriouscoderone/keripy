# ADR-015 · Read the same KERI evidence from shell and terminal

Proposed 2026-12-27 by architect for W-149. Independent review by
reviewer-adversarial and explicit operator approval required. Neither
approval nor implementation is implied. Record decisions against the exact
commit in Synapse. The companion W-149 packet names the gates and scope.

## Context and limits

P9-A at `97d5b734cdf447a0fe9cbb1f87b30a0db732c24c` found 43 upgraded
descriptors and 67 legacy leaves. Even upgraded handlers supply mode and
credential checks. Exposing every descriptor as callable would bypass
those checks. Use the existing typed list operation and a single read-only
observation. Prove that a user can leave one interface and reconstruct
the same group event in another while an independent owner progresses it.

Source coordinates refer to `e613f0328276932ce896f02cddc9f5a8de32472d`.
C means `src/keri/cli/`, S means C plus `services/`, K means `src/keri/`
and T means `tests/cli/`. Target Python 3.14.7, HIO 0.7.24 and lmdb 3.0.0.
Preserve ADR-001 through ADR-014 and subsequent operator rulings.
W-148/Q1 (#6568, #6577, #6585) establishes the evidence limits. A committed
escrow may survive a process. It can also disappear without completion.
Advisor-keri reviewed the proposed invariants in W-149/Q1 (#6613,
Synapse artifact `W-149-Q1-advisor-response.md`). The proof remains
unexecuted. The following rules incorporate the intermediate witness
escrow and qualify timing against the source.

## Decision proposed for the foundation

Shell and terminal adapters call a small Python gateway above S. It binds
local authority, negotiates capabilities, validates public inputs and selects
a fixed operation factory. The service owns the HIO graph and accesses
existing library stores. Library packages never import the CLI. No UI,
transport, parser, environment, output, catalog or plugin dependency enters
S. Keep ADR-006:29–43. Never dispatch by a module name from input.

One invocation returns one terminal result. No resident sessions, RPC,
listeners, new environment, schema migration, durable operation metadata,
parallel workflow or event journal. The fixture is the only active protocol
participant in the proof. Observers never send, sign or process an escrow.

### Python interface v1

Use frozen records, keyword-only parameters and immutable defensive copies.
The following signatures specify semantics. They introduce no new wire format
for existing commands.

```python
discover(*, versions: tuple[int, ...]) -> Manifest | ServiceFailure
invoke(*, version: int, capability: str, request: ListRequest | GroupRequest,
       credential: Credential | None, policy: RunPolicy,
       budget: ExecutionBudget) -> ServiceOutcome
```

* A nonempty offer of distinct positive plain integers containing 1 selects
  1. Otherwise reject with invalid_input / INCOMPATIBLE_VERSION and advertise
  supported version 1. Discovery returns a typed negotiation failure in this
  case. Do not open stores, import
  an adapter, resolve secrets or start HIO for discovery. Recheck version on
  invoke. Missing, unknown or disabled capability is UNSUPPORTED_CAPABILITY.
* Manifest has version and ordered tuple of descriptors. Each descriptor
  has id, revision 1, summary, input and output field definitions (name,
  type, required, default, bounds and enum where applicable), effect read,
  view hint, events empty and interactions empty. No user data or secrets.
  Generate from the same closed definitions used for validation. Gate C
  publishes only list. Gate D adds the group descriptor through a fixed
  first-party binding. An unavailable required binding fails closed.
  A client ignores unknown optional display hints and renders a plain
  table or record. Hide unsupported revisions. Reject unknown required
  semantics. Breaking changes require a new version. No code loading.
* `identifiers.list` v1 takes exactly S `identifiers.py:100–159`
  KeystoreSelector(name, base default empty), verbose bool default false,
  optional positive plain integer limit, optional nonempty opaque cursor
  and optional nonempty distinct tuple from LIST_FIELDS at line 59.
  Retain prefix and canonical field order. Reject an overridden operation
  ID, type confusion or unknown fields. Return identifiers, truncated and
  next_cursor from lines 640–673. Cursor is a position in current key order,
  valid only within the same view. Reset on target change or reconnect.
  Never treat a page as a durable snapshot or change feed.
* `groups.inception` v1 takes GroupRequest extending OperationRequest with
  that constant operation, the same keystore, pre, sn and said. Require
  canonical fully consumed qualified strings for a self-addressing group,
  plain integer zero and said equal to pre. No alias fallback. Output
  exactly pre, sn, said, state and reason as defined below. No raw events,
  signer list, signatures, EXN payload, credentials or database handles.
* One trusted call creates one process-local operation, identified by its
  own budget/cancellation object and a client-local increasing attempt
  number for rendering. No caller-supplied retry key or shared handle.
  States are requested, running and terminal value or failure. A cancelled
  attempt is terminal only when acknowledged. Duplicate reads are fresh
  samples and may differ. A stale reply is discarded. No mutation retry,
  exactly-once, running-job transfer or crash recovery promise.
* Return S `types.py:118–166` ServiceOutcome, exactly one value or
  ServiceFailure plus observation and public warnings. Reject bad requests
  before operation creation. Translate only at the edge via C
  `common/errors.py:40–74,266–302`. Preserve internal 1, usage 2, missing
  resource 3, authentication 4, conflict 5, busy 6, deadline 7, required
  input 8, verification 9 and interrupt 130. A successful observation exits
  0 even if protocol evidence is pending or unknown. No preview of a read.

### Identity, custody and runtime

The trust boundary is a local process acting with its OS user's existing
wallet access. No untrusted Python inside it. Derive authority from effective
OS access, permitted read capability, validated selector and existing
keystore authentication. A caller cannot supply a principal, permission,
factory, lock root, path override or node address. Deny unsupported requests
before probing resources. Repeat admission on every sample. Exclude isolated
node roots and offline provisioning. Do not share credentials across clients.

Keep the original list adapter's environment precedence, protected source
resolution, applicability guard, bounded terminal retries and rendering
(C `commands/list.py:35–72,109–149,175–206`). Replace only its execution
handoff. Every attempt enters the gateway with the original budget. No
alternate direct builder path. Existing shell compatibility includes
unbounded list selection, JSON, NDJSON and human output. The new TUI selects
a finite page size. S `identifiers.py:440–446,640–673` materializes records
before slicing. Do not claim a constant-memory scan.

New adapters accept explicit name/base only. For protected stores allow a
single borrowed passcode FD above 2 for one sample via S `secrets.py:232`
and Credential (S `identifiers.py:62–85`). No terminal echo, argv secret,
passcode environment fallback or persistence. Missing required input is 8.
Do not reuse a consumed FD or cache the credential for refresh. Require
fresh authorized invocation for another protected read. The continuous
proof uses disposable unencrypted fixtures. Redact by allowlist on all
errors, terminal output, debug and test captures. Release references on
every exit. Do not promise memory erasure.

Resolve the single installation lock root per C `common/runtime.py:301–312`
in trusted composition, outside S. Use I/O-free public request checks before gateway resource access.
Use S `identifiers.py:243–258,334–383` for canonical shared Keeper and
Baser claims and admitted readonly opens. Check selected paths still match
the claims under lease, reject target drift, never repair or upgrade.
Require cooperating writers and stable trusted directories. Reuse the
existing Operation factory contract (S `types.py:280–305`). No public
callback registry. If the existing service cannot enforce the required
identity, stop for a separately scoped change before widening ownership.

One serialized sample per process. Do not reopen an environment concurrently
in that process. Run S `runtime.py:155–228,228–282,325–358` once per attempt
with one finite monotonic budget including secret intake and lock wait.
Check cancellation before entry and between recurrences. Preserve recorded
effects and primary failures across cleanup. Drain nested Doers, close owned
resources in reverse and release claims last. No borrowed view escapes.
Workers install no signal handlers. Main-thread interrupt requests cancellation.
Never nest Doists or wait for UI input with handles open. Cancellation is
cooperative and cannot preempt a blocking call.

LMDB read snapshots are per transaction (K `db/dbing.py:1014,1049`).
Application locks still exclude a cooperating writer (S `locking.py:122–160`,
T `common/test_locking.py:68–86`). Fail fast for new views with lock timeout
zero. Mark busy and retry only by a new sample. No cross-store atomicity
claim. Bound reader lifetime. Reader slots may change lock.mdb, never waive
checks on data.mdb, owner, mode or lock identity.

### What one group snapshot means

Only an existing local nonexternal group with a local member, v2 inception,
no delegation and no witnesses qualifies. Inspect the exact group record
and event under read claims. Check version, ilk, digest, prefix, sequence,
member linkage and witness policy from stored evidence. Do not require a
current Kever to see a pending inception (S `identifiers.py:426–449,483–506`,
T `services/test_identifiers_read.py:239–251`). Refuse known unsupported
modes with usage 2. A missing wallet or local group is a resource miss.
Malformed data, contradictory markers or a different accepted digest are
invalid_state / STATE_INVALID (5). Never select a replacement fork.

For one authorized target evaluate these rows in order after validation.
The states and reasons are closed string pairs. A read failure supplies no
snapshot.

| State | Reason | Required evidence |
|---|---|---|
| complete | local_completion | Matching accepted inception body and last digest at sn 0, consistent first-seen ordinal in both directions and matching Counselor completion. |
| accepted | local_kel | Same accepted evidence without cgms, including the gpwe interval. Counselor completion is unknown. |
| pending | partial_signatures | Matching inception body and committed partial signature processing escrow, without acceptance or completion. |
| unknown | insufficient_evidence | Insufficient matching evidence, including disappearance of the pending row alone. |

Join Baser `evts[(pre,said)]`, `kels.getLast(keys=pre,on=0)`,
`fons[(pre,said)]` and `fels.get(keys=pre,on=fn.num)` at that ordinal (K
`app/watchevidence.py:940–945`). Match the pair (Number,
Diger) within `gpse` values for pre and compare
`cgms[(pre,Number(sn=0).qb64)]` to the exact digest. Ordinal zero is valid.
Treat a completion marker without matching KEL or incomplete accepted
index links as invalid state. With no acceptance markers and no body,
report unknown. Conflicting positive evidence fails closed. Never infer missing
signers or remote delivery. See K `core/eventing.py:3665–3719`,
`app/grouping.py:87–105,141–192,237–255`, C `commands/multisig/incept.py:202–228`
and T `commands/test_tier2_multisig.py:874–888,1073–1081`.

Read `db.gpwe` through its typed attribute (physical subkey `gdwe.`).
Match Number and Diger exactly as for gpse (K `db/basing.py:1118–1133`).
A matching gpwe is post-acceptance processing, never a pending signature
or proof of completion. Require accepted evidence for it, otherwise
report invalid state. Reject conflicting digests at the target sequence.
Acceptance takes precedence over residual matching gpse. Never require
an observer to see an intermediate row. K `app/grouping.py:135–139`
calls both processors in order. Lines 189–192 and 237–255 permit an
unwitnessed group to enter and leave gpwe in one call once accepted.

The existing writer alone may turn Kevery and Counselor. KERI messages
are independent one-way actions. Only matching authoritative evidence,
including KEL, TEL, EXNs, seals, receipts or live escrows where applicable,
can describe protocol progress. No inference from an empty queue, timeout,
transport ACK or notice. Poster events and cues can disappear, mailbox
position can advance before parsing and expiry can remove a row
(K `app/forwarding.py:41–44,110–118`, `app/indirecting.py:1628–1633`,
`peer/exchanging.py:535–609`). No delivery field in this capability.

### Two adapters, independent lifetimes

Keep the installed `kli` command tree and all 110 descriptors unchanged.
Add two opt-in modules outside command discovery. No new console entry.
Both support help without opening a store. The proposed invocations are

```text
python -m keri.cli.observe --name NAME [--base BASE] --pre PRE --said SAID [--passcode-fd N] [--samples N]
python -m keri.cli.terminal --name NAME [--base BASE] [--passcode-fd N]
```

The shell module fixes sn to zero and prints one compact UTF-8 JSON object
per successful sample, with exactly version 1, sample (positive integer
starting at 1) and value (the group record). This is a separate observation
module, outside the frozen kli envelope. Default one sample. Explicit
samples 1–60 at one-second minimum spacing after each read, no overlapping
requests. Reject repeats with a credential FD. First failure stops with
the mapped exit and fixed code on stderr. Previous lines remain historical.
Flush each line before waiting. No stdin, prompts, ANSI, daemon or implicit restart. On busy reconnect by
explicit invocation. No streaming mode added to kli.

The terminal requires stdin and stdout TTYs. Refuse otherwise with usage 2
before opening stores. Use line input, stable labels, keyboard navigation,
help and no reliance on cursor control, color or pointer. Show negotiated
commands and constraints. Support `list` (20 rows), `next` on an available
cursor, `group PRE SAID`, `refresh`, `help` and `quit`. Display state and reason
in text. Escape untrusted control, bidi and terminal sequences, never
truncate an identity into a different selectable value. EOF detaches.
A protected sample ends that invocation. Idle input holds no lease or
credential. When an FD is supplied, permit help and quit before the first
sample but never read the secret until a valid operation is selected.
New adapters use RunPolicy(timeout_s=30, lock_timeout_s=0)
per sample (S `types.py:77–89`). A terminal busy response permits a manual
refresh. No implicit retry of errors.

Session identity is the authorized local store and entity, reselected on
each attachment. Neither adapter can attach to a live handle. Allocate a
fresh client generation on attach or target change. Each read increments
its sample counter. The snapshot version is the local (generation, sample)
pair, never comparable across clients. Compare normalized evidence by
target across processes. No subscription, delta history, portable cursor
or snapshot-to-stream race. Replace the entire view only for the currently
authorized generation and latest request. On gaps, restart or uncertainty
discard cursors and take a full snapshot. Mark prior output stale with
last successful sample time on transient failure. Clear active data on
denial. Previously printed terminal history cannot be revoked. Keep drafts,
layout and scroll local. No session file.

### Deliberately unavailable capabilities

An interaction would require an opaque interaction ID, owning operation,
target and exact plan identity, schema revision, permitted responders,
monotonic expiry and explicit pending, resolved, cancelled or expired
status. Reauthorize the answer and atomically consume one pending choice.
Reject wrong principals, stale plans and second answers. Timeout, cancel
or loss of all eligible clients cannot grant consent. Never carry secrets
in an interaction. Preserve ADR-004 dry-run and token revalidation. In v1
advertise no such capability and reject every answer before effects.
Existing list passcode handling stays local. No mutation, cross-client
prompt or live-operation transfer is authorized by this design.

Reconsider an optional local HIO owner only for demonstrated continuous
polling, active local execution or shared interaction needs that an existing
owner cannot satisfy. Require a separate ADR and operator approval for
authenticated local IPC, finite queues and backpressure, writer-owned safe
points, custody, idle shutdown, explicit stop and crash reconciliation.
A second host cannot read through the writer lease. Never repurpose
`R/run/ctl-<gen>` or an isolated node runtime. A host adds no evidence
of a peer's action. Prefer the standard-library terminal to a local web
listener with origin/session risks or a desktop toolkit with new packaging
and event-loop constraints. Defer plugin loading and SDK distribution.

### Compatibility, rollback and assurance

No changes to core, stores, package dependencies, node roles, provisioning,
catalog, envelope v1 or CLI flags. Keep L2, R1a, H-11, H-29, H-30 and all
P9-A holds. Leave existing v1 reads intact. Unsupported versions of the
new group query fail closed. Roll back by stopping clients and restoring
the previous approved application build. Never rewind protocol data,
delete locks or reissue an action. A required library hook, new dependency,
expanded authority or failed predicate returns to design review.

The eight gates in `work-packets/W-149/P9-staged-plan.md` are mandatory.
They distinguish a tested read-only handoff from full UI hot swapping.
Until exact integrated evidence exists all new behavior is proposed.
