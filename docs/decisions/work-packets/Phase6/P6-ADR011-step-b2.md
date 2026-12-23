# W-76 · Phase 6 · ADR-011 Step (b2) · isolated fixture admission

Operator sequence recorded in #3786. After independent packet approval,
exercise coordination and existing readonly admission on disposable,
already provisioned graphs only. W-72's pure Step (b) remains unchanged.
This restores the deferred effects from W-69 at 75800e54 in a separate
private caller. Residual Step (a), foreground Step (c) and full regression
follow separately. No main changes, push or live adoption.

All implementation paths and line numbers are relative to keripy at
**19bd3352e72fd7267d55b14e55369e112b7c21b4** (approved W-75).
Python 3.14, HIO 0.7.21, LMDB 2.3.0. Apply ADR-001/002/003/005/006/007/008,
[ADR-011](../../ADR-011-isolated-node-runtimes.md) Decisions 1–5 and H1
(#2475), [ADR-012](../../ADR-012-node-library-hooks.md) Sets S and W,
[W-72](P6-ADR011-step-b.md) and [W-69/Q1](../../advisories/W-69-Q1-node-admission.md).
Advisor answers #3556 and #3562, team artifact W-69-Q1-advisor-response.md,
F-73 and F-74 govern the probes below. Reconsult advisor-keri for changed
store, version or lifecycle assumptions. Stop and escalate any contract drift.

## Parallel work and sole integration point

Both workers start at the exact pin above. These new files are exhaustive.

| Assignment | Production file | Test file |
| --- | --- | --- |
| Part 1 · dev-core · keripy-wt-core | `src/keri/cli/services/node_coordination.py` | `tests/cli/services/test_node_coordination.py` |
| Part 2 · dev-commands · keripy-wt-commands | `src/keri/cli/services/node_admission.py` | `tests/cli/services/test_node_admission.py` |
| Join · dev-core · separate item | none | `tests/cli/test_node_admission_contract.py` |

Claim one native item at a time. Each part must pass independently.
No production peer imports, fallback implementations, shared initializer,
dependency, library, adapter, packaging, command or catalog edits. Services
never import common, commands or presentation. No reverse library imports.
Join only after both exact SHAs are approved. Check both parent diffs and
empty intersection, integrate only those SHAs locally without conflict
edits, then add just the Join test. Return scope changes to Supervisor.

## Frozen private seam

The Join test is the host. Create one services.types.ExecutionBudget
(:201–222, monotonic start, deadline and Cancellation) before implementation
imports or input. Default startup is 30 finite positive seconds. Check stop
and expiry around input. Use unchanged common/node_addressing.py:488
`resolve_address(argv, *, environ)` once with explicit inputs, then
services/node_planning.py:98–162 `NodeAddress(**fields)`. Never reread the
profile. Preserve sanitized KliError before service entry. No duplicate
parser, layout, schema, port rules, environment selection or digest logic.
Preserve literal dollars (#3699), empty base and literal CF suffix.

After explicit consent the host supplies a trusted zero-argument selector
`select_root` calling common.runtime.installation_lock_root(Keeper)
(:292–303). Pin both candidate namespaces to scratch in every process.
Never take a lock root from a profile. Compose as follows.

```python
outcome = node_coordination.probe_existing(
    address, authorized=True, budget=budget, select_root=select_root,
    preflight=node_admission.preflight, lock_timeout_s=None,
)
```

- **Part 1** exports exactly this call shape, positional address, all other
  parameters keyword-only and required except lock_timeout_s default None.
  Validate budget, timeout and callbacks, recompute `plan(address)` once,
  require `authorized is True` before invoking either callback or doing I/O.
  Use the resulting frozen NodePlan throughout. Only Part 1 owns the locks,
  PID lifecycle, cleanup stack and terminal ServiceOutcome.
- **Part 2** exports `preflight(plan, *, register, refuse)`. Inspect metadata
  only. Return a per-call private object with `recheck()` and `open_one(kind)`,
  each returning None on success. No live data handles before open_one.
  The coordinator calls open_one exactly once per kind in targets order
  on success. Part 2 retains the borrowed Baser reference for Reger only
  for this invocation. No locks, PID, ambient inputs or own deadline.
- **Part 1 supplies** `register(close)` which records a zero-argument closer
  immediately and returns None. A closer returns None on verified success,
  raises on false or uncertain close. Register each CF fd and constructed
  store before further fallible work. Locally scoped inspection descriptors
  close in finally. `refuse(kind, code, *, cleanup_failed=False)` never
  returns. It raises Part 1's private stop with the table's fixed strings.
  Part 2 translates native failures at source, passes cleanupFailed through,
  and keeps callback stops outside translation handlers. Unexpected errors
  propagate for the owner's internal failure handling. No exception text.
- Unit tests may supply recording callbacks or a no-store inspection object
  for the absent peer. Part 2 tests performing real opens first hold the
  fixture node flock and real installation Lease in order in the harness.
  Join uses both actual parts, selector, parser, planner, Lease and stores
  with no substitutes on positive paths. Return after cleanup only, with
  success value exactly `{"checked": true}` or failure and null value.
  Never expose handles, paths, capabilities, readiness or reusable authority.

For example, a migration refusal calls
`refuse("invalid_state", "INVALID_STATE")`. Fixed codes only, no arbitrary
exception or caller details. The inspection object owns no independent
cleanup stack and cannot be reused after the invocation.

## Part 2 · confirm the planned graph

Use the planner's existing lexical checks. R is head_dir. Reject
`~` anywhere in R (db/dbing.py:484). R and R/run must already be real
canonical euid-owned directories, mode 0700. Empty base omits one component.
Verify these five targets in plan order. Use each LMDB class's public
`exactPath(R, base, leaf)` (db/dbing.py:464) before I/O.

| Kind | Required path | Source in src/keri | Probe success |
| --- | --- | --- | --- |
| ks | R/keri/ks/base/name | app/keeping.py:231,272 Keeper | True and gbls |
| db | R/keri/db/base/name | db/dbing.py:402, db/basing.py:968 Baser | env and habs |
| cf | R/keri/cf/base/name.json | app/configing.py:86–114 | checked read-only regular file descriptor |
| reg | R/keri/reg/base/alias | vdr/eventing.py:2421,2469 Reger | env and tvts |
| mbx | R/keri/mbx/base/alias | app/storing.py:21–48 Mailboxer | env and tpcs |

Reserve R/keri/not/base/name for Noter (app/notifying.py:190) and
R/keri/acdc/reg/base/name for RegBaser (acdc/regbasing.py:74). Neither
is a dependency, claim or open in this graph. Do not silently add stores.
Run coordination lives in R/run, outside the protocol stores. No flat tails,
class mutation, default-head probing for data, alternate, temp, clear, clean,
custom CF, legacy adoption, repair or migrations. Equal names across distinct
roots are expected. A profile and matching paths cannot prove ownership.

For CF use the literal suffix under B2, e.g. east.1 → east.1.json. The old
common/runtime.py:256 helper infers an extension. Do not use it to choose
a different file or rely on Configer's default base main, r+b or HJSON
opening. Verify the file descriptor and path under claim. No parsing,
Configer.reopen, rewrite or semantic setup certification in this step.
Activation needs an approved binding to those exact checked CF bytes.

Consume plan.targets directly. Compare the four public exactPath results
to those paths without generating a second graph. Check the five existing
claims against services.storage.canonical_path (:72) after rejecting links
and services.locking.lock_identity(path=path) (:45). Require five distinct
physical targets and WRITE identities in ASCII order. Refuse any difference
instead of normalizing, merging claims or selecting a fallback.

Walk from / with retained parent directory fds during inspection, no-follow
and close-on-exec. Require trusted root/euid ancestors without group/other
write, exact directory entry spellings even on folding filesystems, euid
ownership and no group/other write from R down. Reject aliasing, unexpected
nesting, non-directories, symlinks and unsafe file kinds. Snapshot dev/ino
for every component including run, CF, each leaf, nonempty data.mdb and
any lock.mdb. Require regular single-link files. Compare fresh walks to
the snapshot on every recheck. Verify CF using a nonblocking read-only
no-follow fd relative to its checked parent, match fstat and directory entry,
retain until reverse close. No CF creation or content interpretation.

Record absence of lock.mdb explicitly. Only across that store's own native
open may absence become a safe present file. Pin it immediately on return,
including inspection on failure, then enforce the same identity. An existing
reader table can change contents. No other disappearance, appearance at
a watched absent path, substitution or permission drift is accepted. Detect
observed races without promising protection against nonparticipants or ABA.

### W-49 Set S wiring and refusal

For each LMDB use a new persistent instance with explicit
`name=leaf, base=base, headDirPath=R, temp=False, reopen=False`.
Construct in plan order. Pass the same probed Baser as `db=` to Reger
for KEL context (vdr/eventing.py:2455–2461). This does not select its path.
Never instantiate an implicit Tever/Tevery (defaults at :839 and :1632).
Register each independent closer immediately, before public subclass
`reopen(exact="existing", readonly=True)`. Never pass exact to a constructor,
preset path/reuse via services/storage.py:133–157, or omit readonly on retry.
Verify the return by identity (True for Keeper, its own env for each other
LMDB), opened, readonly, selected exact mode, path, env.path(), named handles
and accepted version. See tests/db/test_exact_stores.py:41–46,84–89,161–249.
Never call private opening primitives. CF is separate from Set S.

The base checks the actual environment before named stores
(db/dbing.py:665–851). Missing, malformed or ahead versions refuse. A behind
creation version alone does not prove migration is needed. Baser.reload
(db/basing.py:1426–1458,1557) checks current and can attempt orphan removal.
A missing named DB, migration, orphan repair attempt or unproven readonly
path fails closed. Map `lmdb.ReadonlyError` and `lmdb.NotFoundError` during
named setup and `keri.kering.DatabaseError` from the migration gate in
`Baser.reload` (db/basing.py:1437–1438) to `invalid_state` / `INVALID_STATE` / 5.
Classify by exception type and stage without matching exception text.
Never retry writable. Native reader locking may create
or change lock.mdb. No data creation, restamp, migration or named DB repair.
A successful probe proves only these checks. No second simultaneous LMDB
handle to one physical directory in the process. Own each returned handle
until close, including a failed Baser subclass reopen after base success.
No Habery, Manager, signing, network, setupWitness or business operation. Close all probes before return.
No live handle cache or later reuse of a successful probe as authority.

## Part 1 · one owner and one deadline

1. After validation and consent, freeze the selected canonical installation
   root and call preflight. The host guarantees a dedicated R separate from
   primary and alternate data trees. Reject overlap with the lock namespace.
   Independently pin R and run via a safe walk under the same directory
   rules, retain the run fd and compare fresh walks. Check trusted installation
   ancestors before creation. Allow the existing Lease to create its private
   lock directory under a verified parent. Pin the existing or newly created
   0700 euid directory and check installation lockfiles for single links,
   euid, regular kind, 0600 and stable identities. Repeat select_root and
   compare to the frozen choice at checkpoints. Never switch namespaces.
2. Freeze the complete order before coordination creation. Take only
   plan.node_lock at rank zero with exclusive nonblocking flock and bounded
   retries, then one `services.locking.Lease(root, plan.claims)` at rank one
   (:122–229). Match existing common/runtime.py:268–303 claims. Never hash
   the node inode, acquire another node, upgrade, nest a runtime lease or
   take a global lock. Use Lease.held to verify the whole ordered set.
3. Require finite nonnegative numeric lock_timeout_s when supplied, excluding
   bool. At lock start compute one absolute deadline, the earlier of startup
   deadline and lock start plus explicit timeout, otherwise startup deadline.
   Pass it to both ranks and `acquire(deadline=..., once=..., cancel=budget.cancel)`.
   Explicit zero gives one nonblocking pass per resource, still bounded by
   startup. Check cancellation and time before and after phases, between
   attempts, after grants and blocking calls. Cap sleeps and reject late
   grants. Waiting exhaustion is busy/6, other startup expiry deadline/7.
   No new budget, signal handler or background work. Cooperative checks
   cannot preempt a blocked native call.
4. Under all locks check the retained descriptors, path identities, root
   selection and Part 2 recheck before starting publication, before and
   after each open_one and again before success. Reinspect after failed
   opens without losing the primary failure. Never continue on drift.
   Record possible native effects before entry. Keep all protection
   through draining and every data closer, including on cancellation.

### PID and crash discipline

Open relative to retained verified run descriptor. Coordination files
must be regular, euid-owned, single-link, 0600 with no-follow and close-on-exec.
Create node.lock exclusively if absent, otherwise verify and use the existing
inode. Recheck after flock and around publication and cleanup. Never truncate,
unlink, rotate or replace it. Never send signals to a recorded PID.

After acquiring the whole set and before data opens publish R/run/node.json.
Closed private JSON, UTF-8, maximum 4096 bytes, exactly four required fields:

```json
{"schema_version":"1","pid":123,"generation":"0123456789abcdef0123456789abcdef","state":"starting"}
```

Use current positive integer pid and newly random 128-bit lowercase hex
generation per acquisition. States starting, ready, draining, stopped.
Only starting → draining → removal for this finite internal probe. Never
publish ready or a ready file. No addresses, paths, secrets or protocol data.
Use a fresh exclusive same-directory temporary, write completely, fsync,
verify identity, atomically publish and fsync the directory. Before replacing
stale node.json require the stable lock and verified safe prior inode. Read at most 4097 bytes for overflow detection. Refuse
unsafe, changed or malformed metadata. Recheck immediately before replacing.
Track publication even if directory sync fails. On exit attempt draining,
close each resource, then remove only the verified owned inode and generation
and sync the directory. Track each new inode after atomic replacement.
Clean only this attempt's verified temporaries. Preserve unknown or replaced
files, record cleanup failure and continue. No unconditional unlink by name.
Checks are observational, not atomic compare-and-swap against a hostile UID.

A crash may leave metadata. A successful nonblocking shared lock probe is
negative liveness evidence only, release it immediately. Busy means unknown.
A ready record from A may still match its PID and generation when B acquires
the lock but has not published yet. Neither metadata nor flock proves current
readiness. No journal, PID authority, auto-restart or stale-lock stealing.

On every failure including partial subclass opens, attempt every independent
closer in reverse order without clear. Retain failed handles for supervised
cleanup, prohibit reopen, preserve the primary error, record secondary
cleanup failures and never report success on uncertain release. Do not drop
protection while work remains active. Unwind on BaseException without
converting arbitrary process termination into successful completion.

### Errors and compatibility

Keep public v1 contracts unchanged. INVALID_PERMISSIONS is proposed only
for this internal path classification. Confirm any new public code with
the operator at Step (c). These are mappings for tests and future
adapter use, not new advertised responses. Use existing ServiceFailure kinds
and Observation (services/types.py:15–20,92–132). No raw paths or exception
payloads. Kering ExactTarget errors are at src/keri/kering.py:479–530.

| Observation | Kind / public code / exit |
| --- | --- |
| invalid options, profile shape or resolved values | invalid_input / INVALID_ARGUMENT / 2 |
| absent profile file or required member on initial check, ExactTargetMissing | missing_resource / INPUT_FILE_NOT_FOUND (profile) or KEYSTORE_NOT_FOUND (store) / 3 |
| unsafe permissions, ownership or link, unsafe lock | authentication / LOCK_UNSAFE (lock) or INVALID_PERMISSIONS (path) / 4 |
| observed change after preflight, version, migration, missing named store, stale conflict | invalid_state / INVALID_STATE / 5 |
| busy or timed out waiting for claims | busy / KEYSTORE_BUSY / 6 |
| other startup expiry | deadline / OPERATION_TIMEOUT / 7 |
| absent alias or absent authorization | needs_input / INPUT_REQUIRED or CONFIRMATION_REQUIRED / 8 |
| cooperative interruption | interrupted / INTERRUPTED / 130 |
| unexpected native failure or cleanup-only failure | internal / INTERNAL_ERROR or CLEANUP_FAILED / 1 |

Check post-admission changes before classifying missing. Respect native error
precedence. Preserve cancellation and primary failure through cleanup. Use
stage bootstrap, network not-started and null aid/sn/said. Record unchanged
only if proven, changed for known lasting effects and unknown for uncertain
opens or partial publication. Honor cleanupFailed and lease release failures.
No rollback claims, automatic retries or secret-bearing diagnostics.

### Terminal custody

In finally attempt draining for owned publication, then registered closers
(mbx, reg, CF, db, ks for a full graph), verified PID/temp cleanup,
Lease.release(), node unlock and descriptor close last. Keep going after
each failure. Confirm exact close returns True, env is None and opened is
False (db/dbing.py:889–916). Preserve failed objects privately for
supervised disposal in the isolated process. Never reopen or publish them.
Do not suppress termination exceptions. For Lease inspect returned failed
identities and raised exceptions. Its internal partial-acquire unwind
(:167–172) discards release results. Observe that call as well, e.g. with
a local Lease subclass overriding only release to record super's result
or raise and then forwarding it unchanged. A later empty release cannot
erase earlier evidence. Do not claim proof about unobservable OS failures.
Use cleanup failed for observed failures and unknown for unresolved custody.
Only complete cleanup allows success. Map ExactTargetChangedError and
ExactTargetVersionError to invalid_state, ExactTargetUnsafeError to
authentication absent observed change, and LeaseUnsafe to LOCK_UNSAFE.
Use the same table for Part 2 refusal callbacks. The host alone handles
profile and alias errors. No exit or rendering inside either module.

## Observable acceptance on each implementation SHA

Run in fresh processes. Before any project or HIO import set and verify
scratch HOME and TMPDIR, redirect primary, alternate, clean, temporary,
config, mailbox, notification and installation lock roots in the isolated
test harness before construction. Use a private canonical sandbox parent
with safe ancestors, never a symlinked temp path or live /usr/local/var.
Make default paths inaccessible to the process or instrument and deny
out-of-sandbox store effects. No live ~/.keri access, no network. Fail
setup if this cannot be shown. Include path/open spies and positive controls,
canary trees with inode, mode, size, mtime and content comparisons, and
resource counts. A path-only diff cannot detect recreation (INC-2026-12-21-HOME-DB-MAIN).
Use W-49 exact fresh only in disposable fixture preparation. Never repair
a failing fixture in the code under test.

The numbers refer to ADR-011, distinct from the existing CLI T1–T9 suite.
Score the following subset now. Record the remaining service assertions
as gated, never as passing or skipped implementations.

| Check | Worker and required observations |
| --- | --- |
| T2 paths/version | Part 2 opens two complete graphs with identical labels and distinct roots, empty/nonempty base and dotted names. Assert the exact five targets, matching claims and zero Noter/RegBaser/default accesses. Remove each member, inject missing named DB, migration, orphan, ahead/missing version, unrelated same-name versions, changed ancestor/data/lock, symlink or hard link. Verify no fallback, named creation, data writes, stamping, Habery setup or CF creation. Confirm lock.mdb effects separately. Require the T2 migration case below. |
| T3 custody/leases | Part 1 and Join use independent processes and barriers. Same R with even different labels contends before stores. Distinct roots proceed. For each actual path hold an existing installation Lease and prove reciprocal contention. Assert order and no second acquisition window. Fault each acquisition, constructor, pre/post-open, subclass after base success, close and release. Verify reverse attempts, no skipped siblings, true cleanup state and stable lock inode. |
| T4 time/stop | Part 1 and Join use injected clock and cancellation before/during input, between locks, after blocking opens and at publication. Check one absolute budget, zero lock wait, invalid timeout types, cancellation, primary failure and cleanup despite expiry. No new handlers, no service loop. |
| T5 wire boundary | Join validates both profile and resolved constraints offline. Join proves zero listener binds, ready files, stdout/stderr, NDJSON items and service results. Poison setupWitness and renderer. Verify help, discovery, current routes and catalog revision unchanged with invalid node environment selectors. No positive readiness assertion. |
| T6 metadata/crash | Part 1 kills a disposable holder after publication. Restart and pause immediately after flock with old matching metadata in place. Observe only busy/unknown. Test reused PID/new generation, partial or oversized JSON, swapped run/lock/metadata, foreign inode with same generation, symlink, short write, fsync or rename failure and post-publication cancellation. Retain foreign entries, never signal a PID, always preserve lock inode. |
| T7 domain/boundary | Join exercises both inputs through the real call chain, consent denial before coordination, stale selection, simultaneous nodes, every error class and successful reverse close. Direct service entry must work with adapters, environment selectors, handlers and presentation poisoned. Capture streams and configured loggers including exceptional paths. Preserve accepted KEL, TEL, mailbox, keys and config bytes. Recheck no reverse imports, existing holds and one-shot regression. |

**T2 migration case (Part 2 and Join, W-69/Q1 #3562).** Reproduce
tests/db/test_exact_stores.py:222–236 on a disposable Baser with stored
version 1.0.0 and no recorded completion of the required migration.
The base exact open succeeds. Observe `keri.kering.DatabaseError` from
`Baser.reload` with `opened=True` and a live environment. Assert that
the probe returns `invalid_state` / `INVALID_STATE` / 5 after its
`finally` closes the registered handle. Verify `env is None`,
`opened=False`, byte-identical data.mdb, no writable retry and no
migration or stamp. Preserve the separate orphan and missing named DB
refusals. A behind version alone is insufficient to trigger this case.

Part 1 faults the callback boundary with recording closers. Part 2 faults
real constructors and subclass opens under harness claims. Join demonstrates
the composition including migration refusal, reverse close and primary plus
cleanup failure. Include a valid populated Baser, dropped Mailboxer msgs.,
missing and pre-existing lock.mdb, CF FIFO/unsafe mode, exact 4096 and 4097
metadata bytes, duplicate JSON keys and real contention on each identity.
Reject malformed metadata including bool PID and wrong generation format.
Test the lock-holder crash using a harness-owned child only, never a PID
read from metadata. Use independently started processes, no inherited LMDB.

Run each new test module on its own SHA. Part 1 reruns tests/cli/common/test_locking.py
and tests/cli/services/test_node_planning.py. Part 2 reruns tests/db/test_exact_open.py and
tests/db/test_exact_stores.py. Join runs all three new modules, the W-75
Step (b) suite including tests/cli/test_node_planning_contract.py,
standalone tests/cli/test_kli_agentic_contract.py, full tests/cli, tests/db
and tests/vdr under the isolation guard. Run both offline validators in
the approved docs worktree (validate_contracts.py and validate_safety_contracts.py
under docs/decisions). Submit exact SHAs, diffs, commands, dependency versions,
counts, negative controls, custody and canary evidence for independent
review. No assertion weakening or added skips. Stop after two correction
cycles and return to Supervisor and architect.

## Deferred boundaries

Residual Step (a) must resolve Set W ownership, nested HIO failures,
WSGI streams and configured loggers. Step (c) still needs separately
reviewed dedicated ownership, provisioning, exact CF binding, complete
no-repair setup, injected stores, listener and endpoint checks, startup
and drain, consent, readiness and packaging under ADR-011 T1–T7.
H1 applies only to existing writable LMDB under cooperative claims with
before/after leaf and data identity checks. It gives b2 no writable opening
authority. No fresh service, writable retry, automatic cleanup of foreign
files, legacy history transfer, or assumption that readonly means no effects.
No Step (c) foreground leaf or Step (d) background process, status or stop
control (#3794) in this slice. Preserve witness start restrictions, witness
and multisig demo holds, P4-D4, W-12 parking and all one-shot routes.
