# ADR-005: Bounded HIO execution and LMDB concurrency

- **Status:** Accepted for Phase 0 contracts and Phase 1 CLI packet scope; [approval provenance](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/APPROVAL-2026-12-17.md)
- **Date:** 2026-12-17
- **Author:** architect
- **Reviewer:** reviewer-adversarial; original content reviews at W-2/53626c8e and W-3/22abf847, recorded in the approval provenance
- **Human Approval Required:** Granted for the approved CLI scope by human board211; separately gated scope remains unchanged
- **Related Work Item:** W-3; ADR-001 defines reporting, ADR-004 defines planning, ADR-006 defines services.
- **Advisory Memos Cited:** reviewed W-1 Q2/Q3/Q5 and W-2/Q1; answered W-3/Q1/Q2/Q3, with the no-create limit below retained pending Q2a clarification.

## Context

Revision evidence: [W-3/Q5 clarification](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-3-Q5-clarification.md) records the M1 availability correction and readonly-default scope; the original hashed memos are unchanged.

Consulted evidence snapshots: [Q1](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-3-Q1-response.md), [Q2](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-3-Q2-response.md), [Q3](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-3-Q3-response.md). The safety manifest records their SHA-256 values. Advisor reproduction claims are attributed to those memos; the architect checked the cited sources and the independent W-2 HIO probes, but does not claim to have executed the W-3 CLI/LMDB reproduction suites.


Source evidence is at `keripy c8c1870c60744d505eba82602c83cb4796085f31`, `hio==0.7.21`, `lmdb==2.3.0`, Python 3.14. The
reviewed [W-1
evaluation](/Users/seriouscoderone/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/W-1-advisor-pilot-eval.md) and
[review](/Users/seriouscoderone/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/W-1-review.md) demonstrate that a
scheduler limit is not a wall-clock deadline and that opening stores can write before a nominally read-only command
runs. The [W-2/Q1 memo
snapshot](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-2-Q1-response.md) adds cleanup
masking, swallowed interruption, false receipt success and failed-rotation residue. Answered snapshots:
[W-3/Q1](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-3-Q1-response.md),
[W-3/Q2](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-3-Q2-response.md), and
[W-3/Q3](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-3-Q3-response.md). The advisor's
reproductions are not a claim of independent review of this ADR.

| Exact baseline evidence | Architectural consequence |
| --- | --- |
| [Controller:606-611](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/directing.py:606) constructs `Doist(limit=expire)` and discards it. | Own the runner and terminal result; `expire` is insufficient. |
| hio `base/doing.py:229-260` enters doers, advances scheduler time, swallows `KeyboardInterrupt` during recurrence, then calls `exit`. | Observe cancellation independently and account for entry/cleanup failures. |
| hio `base/doing.py:476-489,1351-1364` catches only `StopIteration` during close; `:502-505,1377-1380` registers extensions after entry completes. | One close/entry failure can strand nested resources; one `exit()` call is insufficient. |
| [HaberyDoer:990-997](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/habbing.py:990) closes only when initialized and `free`. | Explicit resource ownership is required; default doer presence proves no closure. |
| [LMDB constructor/reopen:410-454](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/db/dbing.py:410) loses constructor `readonly` and opens through a creating path helper. | Explicit readonly/reuse works only for an unchanged existing path; race-safe no-create needs LC-RO. |
| [Manager setup:773-774](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/keeping.py:773), [salt update:820-822](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/keeping.py:820) writes for an empty `aeid`. | An unencrypted existing Habery is not safely read-only at this pin. |
| [Baser reload:1431-1460](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/db/basing.py:1431) removes damaged habitat records. | Read-only failure must not trigger repair or writable fallback. |
| [Rotation:206-243](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/rotate.py:206) writes before receipts; [LMDB close:497-501](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/db/dbing.py:497) suppresses close errors. | Timeout is not rollback; cleanup reporting has a narrow meaning. |

The hio locators refer to the pinned installed dependency, not a proposed patch. Their behavior and reproductions are
recorded in W-2/Q1. This ADR specifies required implementation evidence; no production runner, lock or read-only hook is
shipped here.

## Decision

### 1. One monotonic operation deadline

Upgraded execution accepts `--timeout <seconds>` / `KLI_TIMEOUT`; CLI overrides environment, otherwise default **30.0
seconds**. Accept only finite positive numbers; reject zero, negatives, NaN and infinity with usage/2 before opening
stores. Zero never means infinite. Discovery/help does not start an execution deadline.

At execution admission, before secret/input resolution, set `deadline = time.monotonic() + timeout`. The same absolute
deadline governs lock acquisition, store setup, local operations, network/escrow work and execution waiting. Do not
reset it for a stage or retry. Track elapsed time with the same clock; scheduler `tyme`, UTC and `Doist.limit` are not
substitutes. Check the deadline before each acquired resource, operation stage and scheduler recurrence, and immediately
after control returns.

The runner must drive bounded scheduler steps and wait no longer than the remaining budget between steps. A nested doer
cannot evade the deadline by remaining pending. Blocking input, synchronous network/file/library calls and blocking
finalizers cannot be preempted safely by this in-process design. Upgraded services must avoid prompts in non-interactive
mode and use bounded, cooperative I/O. A timeout requests cancellation at the next control boundary; it is not an
unconditional hard wall-time guarantee for arbitrary blocking code. Report the actual elapsed time if a call overruns.
No process killer or required background process is introduced to make a stronger promise.

Expiry while acquiring the writer lock is `KEYSTORE_BUSY`/6; other operation deadline expiry is a registered timeout/7.
Stop scheduling new work, capture known effects, then attempt cleanup. Expiry never erases keys, KEL/TEL records or
sends.

### 2. `--once`, cancellation and positive completion evidence

Advertise `--once` only where a service implements one bounded inspection or scheduler pass. It performs that pass,
observes accepted state, and exits without waiting for peers or starting an unbounded follow-up loop. The same timeout
still applies, including entry. It does not disable validation, confirmation or locking.

If an execution command's goal remains unmet, return `OPERATION_PENDING`, category `conflict`, exit **5**, with actual
partial state. A pure inspection whose goal is to report pending work may succeed/0 with pending observations in its
data; it must not say the underlying mutation or coordination completed.

The runner owns an explicit cancellation observation independent of HIO's return or `.done`. The CLI scopes its SIGINT
observer before bounded input loading and passes the same cancellation observation through the shared budget. A
main-thread direct `execute` call owns a scoped cooperative observer unless its caller supplies an equivalent one;
worker-thread calls never install global signal handlers and use caller-provided cancellation. Restore prior handlers on
every exit. Observed cancellation yields interruption/130 after attempted cleanup even if HIO swallows
`KeyboardInterrupt`. During the event loop and library commits the observer sets a flag only: it never raises into
`hab.rotate()`, whose recovery catches `Exception` rather than `BaseException` (W-3/Q1 P5). Check cancellation/deadline
immediately before a commit and after it returns, not by interrupting it midway. Input-only prompts use
bounded/interruptible input before any writable access; this separate input phase may raise on interruption to unblock
the terminal, never inside a commit. Do not assume an outer `except KeyboardInterrupt` sees interrupts in `recur`.
Unhandled process termination cannot promise a terminal envelope or completed cleanup.

Store typed terminal outcomes and stage/effect observations in a runner-owned slot **before** unwinding into HIO. A
generator's return value, truthy `.done`, empty deeds queue or normal return proves no command success. If no terminal
result exists, use observed cancellation/expiry or internal/1, as specified by ADR-001.

For event publication/registry issuance, success requires accepted event/state read back from the authoritative stores
and any required stored receipts checked against the command's explicit receipt policy. Count unique valid receipts for
the exact AID/event and applicable witness set, not arbitrary rows or HTTP 200s. Do not report receipt success because
`Receiptor` returned or a child doer ended. Changing an existing receipt policy is separately reserved; H7 below records
the gap. Threshold satisfaction and dissemination are separate: stopping when TOAD is met can skip the existing
all-witness redistribution step, so report propagation incomplete unless independently established. `ctel` records
queued TEL dissemination, not TEL witness receipt:
[credentialing.py:827-849](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/vdr/credentialing.py:827) calls it
fire-and-forget. Credential completion uses `ccrd` after `ctel`; neither proves TEL delivery. Delegation/group
completion uses accepted `cdel`/`cgms` state. Own Registrar/Counselor/MailboxDirector and run required Regery escrows;
one escrow processing pass can accept/remove records and is a write, never a readonly `--once` shortcut (W-3/Q3).

Before planning or executing rotation, readonly integrity checks verify stored `sits.nxt.pubs` against the accepted
KEL's next-key digests using the commitment's digest codes/order, and inspect `pubs` at `riKey(pre, sits.nxt.ridx + 1)`
for residue ([keeping.py:1713-1720](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/keeping.py:1713)).
A digest mismatch may independently return `INVALID_STATE`/5 before writable access. Do not apply that refusal merely
because a replay row exists. Until approved H-5 repair ships, keep current rotate available and emit a fixed public
warning that the accepted next-key count may differ from the requested count. Blanket residue refusal alone would
remove the current replay recovery path, including after compromise; any stronger guard must ship with the repair.
Safe output may report residue count and committed digests, never stored future public keys. No private-row repair,
automatic retry or emergency override. H-5 evidence must fail a rotate, retry with a different next-key count, verify
that the accepted KEL commits that count, and then rotate again successfully. Never delete KEL-committed keys.

### 3. Resource ownership and cleanup that continues after errors

The outer execution runner owns all injected stores and closes each in its own guarded cleanup attempt, including after
failed Habery/Regery construction. Doers borrow store handles; their nested/dynamic resource graphs must also have
explicit ownership reachable independently of a failed parent finalizer. Every acquired resource has one explicit owner
and a registered close action. Register ownership before entry/extension can fail, including nested/dynamically added
doers, stores, sockets and the writer lease. Factories must guard partially constructed resources too. Upgraded service
composition must expose this ownership to the runner; arbitrary untracked legacy doers cannot inherit a cleanup
guarantee.

On exit, stop recurrence and close entered resources in reverse acquisition order. Capture each close failure and
continue through independently tracked siblings and nested resources. Merely repeating `Doist.exit()` cannot reach deeds
abandoned inside a nested `DoDoer`; use the ownership registry to reach them. Do not depend on garbage collection,
`free=False`, or a successful parent close. Do not monkeypatch HIO/library internals to hide failed close/entry paths.

Preserve a stored command error if cleanup also fails; mark cleanup failed, append a redacted `CLEANUP_FAILED` warning
and set retryable false. Cleanup failure after apparent success is internal/1 with the already observed effect state. Do
not let a close exception replace the primary recorded command failure. `__context__` is diagnostic fallback, not the
result channel.

ADR-001's `cleanup: complete` means every entered doer was closed with no observed exception. It does **not** certify
that every underlying LMDB handle closed: `LMDBer.close` suppresses `env.close` failures. Record attempted resource
cleanup and unresolved uncertainty honestly. If observable closure is required, propose the scoped library hook through
H6/ADR-006; do not claim certainty the API cannot provide.

Cleanup is attempted even when the execution deadline has elapsed; do not skip finalizers to manufacture a timely
success. Finalizers must themselves be bounded and non-blocking, but this ADR cannot preempt a stuck finalizer. The
writer lease outlives scheduling and store close attempts. Release it only after owned work is quiescent. `execute` must
not return a plain outcome while owned work can still advance or a deferred finalizer may write. Only audited bounded
resource graphs are admitted; untracked legacy graphs are unsupported. A non-quiescing finalizer violates that service's
acceptance gate: ownership/lease stays with the blocked invocation, no successful/clean outcome is promised, and that
service cannot be advertised upgraded. A close error with independently established quiescence may return the ordinary
failure outcome after all remaining close attempts.

### 4. Real read-only stores; fail closed on unsupported lifecycle

Resolve and preflight the existing intended storage hierarchy without invoking a creating opener. Missing keystore/data
directories return not-found/3 and create no directories. Reject unsafe paths or ambiguous storage fallback before
access. Construct store objects with `reopen=False`, set the verified existing `store.path`, then call
`reopen(readonly=True, reuse=True)` and verify the resulting environment is read-only. On an unchanged existing path,
`reuse=True` avoids HIO's directory creation/chmod (W-3/Q2 R10). It is **not** an atomic no-create guarantee:
`hio/base/filing.py:212-223` still calls remake if the path disappeared before its existence test. Every advertised
race-safe no-create read path therefore requires an approved non-creating opener (LC-RO), not just a preflight and
reuse. Until then direct reads have only the narrower stable-path guarantee and cannot be advertised as satisfying the
full no-create charter criterion. The constructor keyword `readonly=True` alone is insufficient at this pin.

Preflight must cover the intended existing Keeper, Baser and, when required, Reger paths and their existing data files,
using the same canonical path rules as locking. The approved opener must fail closed on races; baseline preflight/reuse
alone cannot satisfy that guarantee. Corrupt/missing named databases fail without repair. Do not retry with a writable
open, migrate, repair `habs`, initialize state or create a missing keystore to make an inspection work. Actual stored
state is the source of truth.

The existing unencrypted Habery path calls `Manager.setup`, which rewrites salt. Injecting read-only stores does not
make that lifecycle supported. Initially an upgraded read service may inspect supported stores directly through their
public read APIs without constructing a Habery/Manager, and state exactly what it reads. For the narrower healthy
encrypted Habery/Regery injection case, supply verified readonly `ks`, `db`, `reger` **and configuration**. A default
Configer opens its own file
([habbing.py:184-188](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/habbing.py:184)); config `dt`/OOBI
processing writes at [851-865](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/habbing.py:851), and missing
signator initialization writes at
[901-908](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/habbing.py:901). Unsupported setup state fails
rather than initializing, substituting empty configuration or downgrading access. Healthy encrypted injection does not
remove the path-race/LC-RO gate or establish general readonly coverage. It must not rebuild private library
initialization, monkeypatch writes into no-ops, copy unsafe internals, or label a writable fallback a read-only
inspection. Full existing-keystore coverage requires scoped human-approved read-only library hooks under H6, including
non-creating paths, no-write initialization/reload and observable cleanup if the contract requires it. The actual CLI
registry store is [Reger:2313,2420-2513](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/vdr/eventing.py:2313).
`acdc.RegBaser` ([regbasing.py:16](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/acdc/regbasing.py:16)) is a
separate v2 store unused by these CLI commands. Do not silently substitute it, change registry lifecycle or present it
as current Reger coverage (W-3/Q2/Q3).

Normal LMDB read-only access may coordinate reader slots in `lock.mdb`; that coordination is distinct from cryptographic
data mutations in `data.mdb` and named databases. This ADR proposes **zero persistent cryptographic data writes**,
including zero salt, key-index, key-material, KEL/TEL, migration or repair changes. It does not silently reinterpret a
literal zero-writes-to-any-file requirement. Human must approve whether reader-slot/lockfile coordination is permitted
or require a different approved storage strategy. Do not bypass LMDB locking with `lock=False` to make byte comparisons
pass. Record this decision explicitly at H6/Phase 0.

### 5. Cooperative cross-process writer lease

On supported POSIX local filesystems, use stdlib `fcntl.flock` on a stable lockfile. Acquire `LOCK_EX | LOCK_NB` before
**any** writable Keeper, Baser or Reger open, including existence probing, setup, migration, dry-run clone preparation
that would otherwise touch live stores, and mutation handler construction. One lease protects the full multi-store
operation through quiescence/close attempts, not one LMDB transaction.

Identity is the canonical selected storage root/hierarchy, base/name and actual Keeper directory path, never a
changeable alias or AID label. Resolve configured root aliases once, select the actual primary/alternate hierarchy
before acquiring the lease, and prohibit fallback to another hierarchy after locking. Canonically equivalent paths must
contend on the same lock inode; different keystores must not. For initialization, canonicalize the trusted existing
ancestor plus validated new components before any store is created.

Use one protected installation lock directory and an unambiguous digest of that canonical identity as the lock basename.
Create directories with 0700 and regular lockfiles with 0600; verify ownership and reject unsafe existing permissions.
Open relative to a verified directory descriptor with exclusive creation when new, no symlink following, and
`fstat`/directory identity checks. Validate components and reject traversal beneath the trusted resolved root. Never
trust a pre-check followed by an unchecked reopen; detect replacement of the directory/inode before writable access. Do
not log secrets in lock metadata.

**Never unlink, rotate or replace the lockfile**, including after normal release, timeout, stale PID detection or
process death. Different inodes would permit concurrent writers. The kernel releases `flock` on closing the
descriptor/process exit; PID text is not authority to steal a lock. Hold the same descriptor throughout the operation
and release in the owned cleanup path.

Omitted `--lock-timeout` uses the remaining global deadline. An explicit value must be finite and nonnegative: **0 means
exactly one non-blocking attempt**. Otherwise `lock_deadline = min(operation_deadline, lock_start + lock_timeout)`.
Retry without busy-spinning, honoring cancellation and the remaining budget. Exhaustion while waiting maps to lock/6
before writable access, even when the global deadline ends there. Permission/path failures map to auth/4 or usage/2, not
contention. Unsupported locking platforms fail closed before writable open; thread-only locks or unverified
network-filesystem behavior do not satisfy this contract.

Do not hold the lease across an interactive confirmation prompt. ADR-004 releases it, then reacquires and compares a
freshly observed plan before authorization; stale state never auto-confirms. A held lease is neither user consent nor
proof of transaction atomicity across separate LMDB environments.

### 6. Readers, snapshots and coexistence with legacy writers

Pure read services open LMDB read-only and do not acquire the exclusive writer lease; parallel readers remain possible.
An LMDB transaction supplies a snapshot of its one environment, not an atomic Keeper+Baser+Reger snapshot. A result may
claim separate observations only, unless its cross-store coherence is established.

Where a coherent multi-store snapshot is required, use a shared lease on the same stable lock inode while holding the
necessary read transactions, or use another explicitly approved consistency mechanism. Shared readers can coexist.
Missing coordination files cannot be silently created by a promised zero-filesystem-write preview; fail closed or use
the approved H6 policy. Revalidate state after moving from read observation to an exclusive mutation lease. Shared-lease
acquisition honors the same remaining deadline/lock-timeout and returns lock/6 on contention. Comparing transaction IDs
is at most an extra check: it cannot detect a writer paused between its Keeper and KEL updates (W-3/Q2).

At the upgraded CLI entrypoint, legacy execution that may access a keystore conservatively acquires the same exclusive
writer lease before handler import/construction; it is not classified read-only from its command name. The inert
catalog's internal resource profile identifies audited keystore-free operations (`time`, `salt`) and conditional modes
(`version` without a resolved keystore), which need no invented keystore or lease. Resolve the real identity from
declared public inputs/environment before dispatch. An unknown profile or unresolvable required identity fails before
construction; never choose a dummy default. This profile is internal bootstrap metadata, not a new public descriptor
field. This serializes native legacy CLI mutations too without claiming their other upgraded guarantees. Direct library
callers and old CLI processes still ignore the lease. Do not claim safety against such writers; concurrent
non-participating mutation must be excluded operationally. A shared lease cannot make cross-store observations coherent
against a non-cooperating writer. The human must approve this global legacy-dispatch locking behavior before Phase 1
enables it.

### 7. Scoped candidates and ownership

No library edit is authorized in W-3. The candidate matrix in
[ADR-006](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-006-command-service-boundary.md) owns exact
scope/approval packets; the required gates include:

| Gate | Candidate / implication |
| --- | --- |
| H5 | Failed-rotation key residue (`habbing.py:3101-3105`, `keeping.py:1242-1250,1713-1720`; W-2/Q1 K1). No automatic repeat of rotate after entry. |
| H6 | Genuine existing-keystore read-only lifecycle and non-creating reopen, damaged-record policy, observable closure, and exact zero-write interpretation. Mandatory for full read coverage. |
| H7 | Stored receipt policy versus all-witness waiting/zero-receipt false success (`agenting.py:96-115,361,379`). Report measured state; no unapproved receiptor change. |
| H4 | Dangling existing `klid` entry point (`setup.py:114`); no new process/service scope is implied. |
| D-W2-1 | Query serialization-kind defect reported in W-2/Q1; a purported recovery command is not safe advice until its path is fixed/reviewed. |

Proposed core-owned services are `keri.cli.services.types`, `.runtime`, `.storage`, `.locking`, and `.planning`. They
import no `cli.common`, command modules, parsers or renderers. Core also owns compatibility adapters in
`common/existing.py`, `common/runtime.py`, and `common/locking.py`; command migrations call approved service interfaces
without editing those core-owned files. ADR-006 gives exact worktree paths and interfaces; Supervisor assigns
implementation packets.

## Architectural Invariant Check

- LMDB remains authoritative; no alternate event journal is created. Lockfiles are coordination only.
- Python 3.14/HIO execution remains in-process; no added third-party dependency or mandatory service.
- No reverse dependency from `keri.{core,db,app,vdr,peer}` into CLI services; library candidates need human approval.
- At bible pin `71fca938cd39c9af61bc3b0e51095351b85493ed`, [witness doctrine:151](/Users/seriouscoderone/code/KERI/keri-bible/bible/02-security-model-and-threat-posture.md:151) attributes M-of-N agreement to the specification and all-witness waiting to code. These are not interchangeable.
- [Version targeting:194,200](/Users/seriouscoderone/code/KERI/keri-bible/bible/04-cesr-and-the-wire.md:194) distinguishes normative legacy-v1 reading from the bible's synthesis to emit v2. Cancellation/storage metadata changes neither protocol nor event versions.
- [Pre-rotation:64,68](/Users/seriouscoderone/code/KERI/keri-bible/bible/03-key-management-and-identifier-lifecycle.md:64) cites the specification's next-key commitment/hiding rationale. Only committed digests enter public output; stored unrevealed next public keys do not.
- Existing human behavior changes through default bounded waits and `--once` semantics require the reserved approval; unmodified legacy commands are not advertised as upgraded.

## Alternatives Considered

1. Pass the timeout to `runController(expire=...)`: rejected; scheduler time and discarded outcomes cannot meet wall-clock, SIGINT or cleanup requirements.
2. Trust constructor `readonly=True`, or retry failed reads writable: rejected by W-1 Q3 and because opening itself can mutate stores.
3. Use only LMDB's writer lock or a per-process mutex: rejected; multi-environment operations span transactions and independent processes.
4. Repeat `Doist.exit()` until empty or infer success from `done`: rejected by nested cleanup and false-success evidence in W-2/Q1.

## Failure Modes and Security / Cryptographic Risks

- Timeout/SIGINT can follow a committed event or key write: retain observed state, never promise rollback, and never suggest repeating the mutation automatically.
- Cleanup may mask the initiating failure or strand nested doers: record first, track ownership, continue independent closure and report uncertainty.
- A lock-path alias/replacement or an unlocked writable open splits protection: canonicalize, verify inode ownership and test races before claiming upgraded safety.
- A read can trigger initialization/repair or observe mixed stores: fail closed; approval is required for hooks and any coordination-file exception.

## Observable Acceptance Criteria

1. T1/T3: Default 30-second and explicit positive deadlines use a fake monotonic clock; zero/negative/non-finite inputs fail before stores. Cover entry, recurrence, lock waiting, network pending, `--once` and delayed cooperative return.
2. T2/T3: Closed stdin never reaches prompts; CLI and direct-main-thread SIGINT observation survives HIO, worker calls install no handlers, and commit-window signals only set flags. Cancellation after a commit reports changed/unknown and accepted AID/sn/SAID.
3. T3/T5: Typed failure plus throwing cleanup preserves the primary error, drains independent nested resources and redacts diagnostics. Apparent success plus cleanup failure returns1; no terminal slot never returns success.
4. T4: Real readonly writes fail. Stable-path/reuse avoids chmod; preflight-to-open disappearance demonstrates the existing limitation, and full no-create claims stay gated on LC-RO race tests. Include config/OOBI/signator and failed injected-open cleanup, missing/migrating/damaged stores, and separate coordination metadata from cryptographic data.
5. T6: Two processes targeting equivalent keystore paths serialize or return6; independent keystores proceed. Test contention0, deadlines, cancellation, permissions, symlink/inode replacement, process death and persistent lockfile reuse before any writable open.
6. T6/T7: Concurrent readers use no exclusive lease; cross-store coherence is proved or not claimed. Catalog features reflect implemented hooks/platforms, not the proposed H6 coverage.
7. T8/T9: Next-key digest mismatch may refuse independently without exposing next public keys. Until approved H-5, leftover replay rows alone must not block current rotate; test the public count-mismatch warning. H-5 must prove different-count retry, accepted requested count and a further successful rotate without deleting KEL-committed keys; no emergency override. Receipt/ctel/ccrd/once tests distinguish accepted state, effects and delivery. No runtime/library change is asserted here.
