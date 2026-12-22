# W-69 · Phase 6 · ADR-011 Step (b) implementation packets

**Decision requested.** Build two internal components in parallel and prove
their composition on disposable, already provisioned fixtures. Keep every
installed command on its current route. Only Step (c) may expose a new leaf.
This packet proposes work. It grants no code, deployment or release authority.

## Baseline and launch dependencies

Paths and line numbers below are relative to keripy
`729726bd94333736b3c6a95b7b4bb5a21e50623c` (W-66). Use Python 3.14,
HIO 0.7.21 and LMDB 2.3.0. Apply ADR-001/002/003/005/006/007/008,
[ADR-011](../../ADR-011-isolated-node-runtimes.md) Decisions 1–5 and H1
(d4580356, #2361/#2475) and [ADR-012](../../ADR-012-node-library-hooks.md)
Sets S and W (W-49 ea3c17d9, W-50 970b1732). The Phase 6 brief #3537
splits addressing and coordination from service launch. Preserve ADR-011's
service requirements across that split. Storage rationale follows the
[W-44 advisor findings](../../advisories/W-44-Q1-advisor-response.md)
on read probes and version semantics and the W-49 subclass tests below.
[W-69/Q1](../../advisories/W-69-Q1-node-admission.md) was answered in #3556 and #3562.
The T2 migration case incorporates the advisor’s correction. No new library hook is assumed.

Wait for independent W-69 approval, VS Code operator decisions below and
accepted W-70 Phase 5b integration (W-67 diagnostics and W-68 isolation). Supervisor
pins that clean common descendant of W-66 for both workers, records its SHA
and rechecks the cited interfaces and packaging tests. Stop on drift affecting
the contract. No Step (b) edits on the live Phase 5b branches. Each worker
claims one native item, supplies its own clean local commit, parent diff,
commands, negative controls, isolation proof and results for reviewer-adversarial.
Two correction cycles maximum before re-evaluation. No main merge or push.

### Launch decisions for the operator

| ID | Recommended A | Alternative B and cost |
| --- | --- | --- |
| B1 scope | Authorize the two private packets and their integration test only. No advertised capability. | Defer until service blockers close. Exposing a public probe or retargeting one-shots needs a new effects, output, compatibility and consent decision. |
| B2 addressing | Keep the approved absolute profile-file selector. Package its exact domain schema privately. Use literal `name + ".json"` for CF even for dotted names. Require pre-existing private R/run. | Defer CF admission and profile packaging for another decision. A nickname registry, implicit current node, automatic run creation or extension inference changes the contract. |
| B3 effects | Authorize the ordered exclusive node and installation locks, bounded PID publication, CF descriptor and Set S existing-readonly probes below on isolated fixtures only. | Ship no effects. Limit work to pure planning and parser tests, reissue Part A and its acceptance criteria before claiming it. |

Require an explicit recorded answer before coding. B1–B3 do not authorize
fresh provisioning, live-store adoption, writable setup, a new dependency,
library changes, public schema/exit changes, service activation or lifting holds.
Reconsult advisor-keri on changed store, version, lifecycle or HIO assumptions.
Return any broader choice, ambiguous ownership or extra file to Supervisor.

## Disjoint ownership and join

The lists are exhaustive. A and B build and pass independently on the same
base. No copied service implementation, runtime test double, optional import
fallback or shared initializer edit. New modules are internal.

**A · dev-core · keripy-wt-core · feat/kli-core-runtime**

- `src/keri/cli/services/node_admission.py` — immutable address, graph, checks, Set S probes and typed outcome
- `src/keri/cli/services/node_coordination.py` — ordered ownership, checked descriptors and metadata
- `tests/cli/services/test_node_admission.py`
- `tests/cli/services/test_node_coordination.py`

**B · dev-commands · keripy-wt-commands · feat/kli-commands-upgrade**

- `src/keri/cli/common/node_addressing.py` — private parser, profile read and resolution
- `src/keri/cli/common/schemas/node-profile-v1.schema.json` — exact copy
- `setup.py` — add only this filename to the explicit list at 49–56
- `tests/cli/common/test_node_addressing.py`
- `tests/cli/common/test_packaged_catalog.py` — extend the resource digest map and packaging checks only

**Join · dev-core · separate assignment after both approvals.** Compare each
diff with the recorded parent, require empty intersection, integrate exact
accepted SHAs locally without conflict edits. Sole new path
`tests/cli/test_node_admission_contract.py`. Use both real components with
no parser/lease/store stubs on the positive path. No command, sidecar,
catalog registration, new entry point or dependency. Stop on unexpected edits.

### Interface frozen for the join

1. The host creates one `services.types.ExecutionBudget` before implementation
   imports or input. It supplies a frozen execution context and explicit
   authority. B exposes `resolve_address(argv, *, environ, budget)` where argv
   contains only the address options below. Return a fresh immutable mapping
   of exactly `head_dir, name, base, alias, http_port, tcp_port` with native
   str/str/str/str/int/int-or-None values. No defaults from process state.
   Raise sanitized `common.errors.KliError` on bad input. B needs no A imports.
2. A exposes frozen keyword-only `NodeAddress(**fields)` with the same six
   fields, no ambient inputs or public repr of paths. Validate even direct
   callers. `plan(address)` is pure lexical derivation returning frozen
   `NodePlan(address, targets, run_dir)` with ordered immutable (kind, path)
   pairs. No filesystem lookup or constructor. Bad direct arguments raise
   fixed TypeError/ValueError without values. Execution recomputes the plan.
3. Join calls `probe_existing(address, *, authorized, lock_root, budget,
   lock_timeout_s=None)` from A. Require literal True before coordination
   or store effects. The host supplies `common.runtime.installation_lock_root(Keeper)`
   after consent and before entry, never a value from the profile.
   The join fixture pins both installation candidates under scratch.
   Return `services.types.ServiceOutcome` (:92,118,145) after cleanup.
   Success value is exactly `{"checked": true}` for this private fixture
   check. No handles, readiness, authentication or reusable authorization.
   The join harness consumes it directly. No CLI rendering in Step (b).
   A imports neither common nor commands. No library imports CLI. Keep
   existing one-shot services/runtime.py:155–214 and its lease owner intact.

## B · selection and immutable input

`--node /absolute/profile.json` selects a named file. It is never a lookup
key. Resolve selector first, validate the entire selected file even if every
field will be overridden, then resolve each row independently by **presence**.
An invalid selected value fails immediately. Ignore shadowed environmental
values, including a bad KLI_NODE under explicit --node. Validate the resulting
tuple again. No fallback to another file, HOME or a prior invocation.

| Field | Explicit option | Defined environment | Profile | Last default for future witness leaf |
| --- | --- | --- | --- | --- |
| profile | --node | KLI_NODE | — | absent |
| head_dir | --head-dir | KLI_HEAD_DIR | head_dir | missing → usage/2 |
| name | --name | — | name | witness |
| base | --base | — | base | empty string |
| alias | --alias | — | alias | missing → input-required/8 |
| http_port | --http | — | http_port | 5631 |
| tcp_port | --tcp or --no-tcp | — | tcp_port | 5632 |

Use an absence sentinel, exact long options, no abbreviations, silent
non-exiting parse, no positionals. Reject repeated scalar options even if
equal, repeated switches and --tcp with --no-tcp. Empty base is valid.
Only --no-tcp and profile null disable TCP. Empty selector/head/name/alias,
unknown fields or switches, invalid components or ports yield usage/2.
Do not read KLI_KEYSTORE_NAME, KLI_KEYSTORE_BASE or new port aliases here.
Reject a tilde anywhere in head_dir, including in profile data.
Do not add selectors to shared parsers. KLI_NODE/KLI_HEAD_DIR remain inert
for all current commands including init, witness and demos. Unsupported
execution flags must not silently retarget any existing command. Help,
schema, capabilities and describe never load a profile or access R.

**Profile v1.** Copy [node-profile-v1](../../contracts/node-profile-v1.schema.json)
byte-for-byte (SHA-256 `bce5be600a30183feb525d7789fb63b87872b07419a39830d835454b63372f4e`).
Use importlib.resources and local Draft 2020-12 validation with internal
references only. Keep common/catalog.py:44–49 and the four public URNs
unchanged. A missing or corrupt packaged schema fails closed as internal
error. No runtime dependency on a checkout. Closed object, all nine required:

```json
{"schema_version":"1","kind":"keri.node.profile","role":"witness","head_dir":"/srv/nodes/east","name":"witness","base":"","alias":"east","http_port":5631,"tcp_port":null}
```

Use 1–128 ASCII components matching `[A-Za-z0-9][A-Za-z0-9_.-]*` in full
except empty base. CLI ports are ASCII decimal digits, parsed as decimal.
Require 1..65535, distinct enabled ports, no bool, float or string in JSON.
Apply cross-field rules to the file and to the resolved tuple. Host is fixed
127.0.0.1. No URLs, hosts, includes, inheritance, interpolation, credentials,
secret selectors, consent, executable fields or mutable current-node state.
No writes to argv, environment or configuration. Secrets remain ADR-003.

Require normalized absolute POSIX paths of 2–4096 characters outside /,
no double separators, traversal, control characters, backslashes, lone
surrogates, line separators or expansion. Walk from / with directory FDs,
no-follow, close-on-exec, trusted root/euid-owned ancestors without group
or other write. Apply the same ancestor rule to R and run. Use canonical
private test parents outside world-writable temp ancestors for these fixtures.
For the profile require an effective-UID-owned single-link
regular file without group/other write. Reject special files before blocking
on open, use nonblocking no-follow access, match stat/fstat and recheck
ancestor and leaf identities and size/mtime after reading. Close all FDs.
Read only the selected file once with a 65537-byte detection bound, reject
over 65536 bytes, BOM, invalid UTF-8, duplicate keys anywhere, nonfinite
numbers, malformed or trailing non-whitespace input, recursion and unknown
keys. Freeze validated input and discard raw content after resolution.
The profile is descriptive only. It cannot redirect the installation lock
root or override verified consent. Runtime metadata fails the closed profile schema.
No profile path, bytes, values, validation text or exception chains in
diagnostics, logs or output. No reread after selection. Checked paths and
snapshots detect observed races only.

## A · one closed graph per address

Use the same lexical checks at the typed boundary. R is head_dir. Reject
`~` anywhere in R (db/dbing.py:484). R and R/run must already be real
canonical euid-owned directories, mode 0700. Empty base omits one component.
Compute these five targets in order. Use each LMDB class's public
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

### One order and one deadline

1. Validate request and consent first. Preflight by safe metadata inspection
   only. The host must ensure the installation namespace matches existing
   cooperating commands, reject changed selection before any open, and keep
   the fixture root dedicated and separate from primary/alternate data.
   Reject unsafe ancestors, links, noncanonical/duplicate paths,
   aliased physical targets and unexpected nesting. Walk below R via
   checked directory descriptors without following links. Require euid
   ownership, no group/other write, actual directories and regular single-link
   CF/data/lock files, nonempty data.mdb. Capture device/inode per component,
   CF, data and any lock.mdb. Do not create missing node directories.
   Refuse aliases from case or normalization mismatches by checking the
   actual component spellings on filesystems that fold names. The only
   permitted external coordination namespace is the cooperating installation
   lock root (common/runtime.py:292–303). Keep that selection fixed even if
   permissions change. Refuse unsafe changes. No per-node replacement for it.
   Installation lock creation remains subject to services/locking.py:62–121.
   Verify trusted ancestors and recheck the selected directory identity.
   A test override must cover every cooperating process.
2. Freeze one acquisition list before creating any coordination file.
   Rank zero is the single exclusive R/run/node.lock, then rank one is the
   five WRITE ResourceClaims in ascending ASCII identity order. Use
   `services.storage.canonical_path` (:72) after rejecting links and
   `services.locking.lock_identity(path=path)` (:45) only. Kind is metadata.
   This matches deployed common/runtime.py:268–289 and
   common/dispatching.py:400–405. Keep the same physical contention with
   existing commands. Use one composite owner, node flock then one existing
   `Lease(lock_root, claims)` (:122–229). Never acquire a second node,
   reverse order, open stores early, take nested runtime leases or upgrade.
   Existing Lease sorts only the rank-one subset. Its hashed lock cannot
   substitute for the stable node inode. No global lock across nodes.
3. Check startup expiry/cancellation before and after every bounded phase.
   Default startup is 30 finite positive seconds measured from host entry.
   Explicit lock timeout must be finite and nonnegative. Compute once
   `min(budget.deadline, lock_start + lock_timeout_s)`, omitted means the
   budget deadline. Pass the same absolute bound and cancellation through
   both ranks. Zero means one nonblocking attempt per resource, still
   subject to startup expiry. Cap waits, check stop between attempts and
   detect a late grant. Waiting exhaustion is busy/6, expiry outside waits
   deadline/7. No new budget after input, per lock or on cleanup.
4. Recheck the full graph and retained descriptor/path identities under
   all locks before publication, again before and after each open and
   before reporting success. Fail on disappearance, retargeting or new
   claims. Keep leases until all work is quiescent and every closer attempted.
   Unwind partial acquisition in reverse, release node.lock last. Inspect
   Lease.release() failures as well as exceptions. Exclusive access is
   cooperative, with no guarantee against nonparticipants or ABA replacement.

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
stale node.json require the stable lock and verified safe prior inode. Refuse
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
No Habery, Manager, signing,
network, setupWitness or business operation. Close all probes before return.
No live handle cache or later reuse of a successful probe as authority.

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
| T1 addressing/privacy | B tests every matrix row alone and combined, duplicate and shadowed controls, valid empty base, null/no TCP, collision after override, CLI name with dotted extension, bad selected profile despite all overrides, missing file, no implicit profile reads, no KLI_KEYSTORE_* leakage. Exercise 65536 and 65537 bytes, malformed UTF-8/BOM, duplicate keys, NaN, booleans, float, 0/65536 ports, secret keys and sentinel values, symlink, FIFO, hard link, unsafe permissions, replacement during read and no reread after freeze. Two consecutive and concurrent resolutions cannot share a selection. Installed wheel, sdist, rebuilt wheel and isolated noneditable install must contain the exact schema and exclude decoys. |
| T2 paths/version | A opens two complete graphs with identical labels and distinct roots, empty/nonempty base and dotted names. Assert the exact five targets, matching claims and zero Noter/RegBaser/default accesses. Remove each member, inject missing named DB, migration, orphan, ahead/missing version, unrelated same-name versions, changed ancestor/data/lock, symlink or hard link. Verify no fallback, named creation, data writes, stamping, Habery setup or CF creation. Confirm lock.mdb effects separately. Require the T2 migration case below. |
| T3 custody/leases | A uses independent processes and barriers. Same R with even different labels contends before stores. Distinct roots proceed. For each actual path hold an existing installation Lease and prove reciprocal contention. Assert order and no second acquisition window. Fault each acquisition, constructor, pre/post-open, subclass after base success, close and release. Verify reverse attempts, no skipped siblings, true cleanup state and stable lock inode. |
| T4 time/stop | A+B use injected clock and cancellation before/during input, between locks, after blocking opens and at publication. Check one absolute budget, zero lock wait, invalid timeout types, cancellation, primary failure and cleanup despite expiry. No new handlers, no service loop. |
| T5 wire boundary | B validates both profile and resolved constraints offline. Join proves zero listener binds, ready files, stdout/stderr, NDJSON items and service results. Poison setupWitness and renderer. Verify help, discovery, current routes and catalog revision unchanged with invalid node environment selectors. No positive readiness assertion. |
| T6 metadata/crash | A kills a disposable holder after publication. Restart and pause immediately after flock with old matching metadata in place. Observe only busy/unknown. Test reused PID/new generation, partial or oversized JSON, swapped run/lock/metadata, foreign inode with same generation, symlink, short write, fsync or rename failure and post-publication cancellation. Retain foreign entries, never signal a PID, always preserve lock inode. |
| T7 domain/boundary | Join exercises both inputs through the real call chain, consent denial before coordination, stale selection, simultaneous nodes, every error class and successful reverse close. Direct A must work with adapters, environment selectors, handlers and presentation poisoned. Capture streams and configured loggers including exceptional paths. Preserve accepted KEL, TEL, mailbox, keys and config bytes. Recheck no reverse imports, existing holds and one-shot regression. |

**T2 migration case (A, W-69/Q1 #3562).** Reproduce
tests/db/test_exact_stores.py:222–236 on a disposable Baser with stored
version 1.0.0 and no recorded completion of the required migration.
The base exact open succeeds. Observe `keri.kering.DatabaseError` from
`Baser.reload` with `opened=True` and a live environment. Assert that
the probe returns `invalid_state` / `INVALID_STATE` / 5 after its
`finally` closes the registered handle. Verify `env is None`,
`opened=False`, byte-identical data.mdb, no writable retry and no
migration or stamp. Preserve the separate orphan and missing named DB
refusals. A behind version alone is insufficient to trigger this case.

From the approved isolated Python environment run each packet's new pytest
modules, A with tests/db/test_exact_open.py and tests/db/test_exact_stores.py,
B with tests/cli/common/test_packaged_catalog.py and tests/cli/test_packaged_entrypoints.py.
Join runs its test, both sets, standalone tests/cli/test_kli_agentic_contract.py,
full tests/cli, tests/db and tests/vdr, and both docs/decisions/validate_contracts.py
and docs/decisions/validate_safety_contracts.py. Record exact revisions, interpreter and
dependencies, pass/fail/skip counts, custody and filesystem evidence. Never
relax an existing assertion, add an xfail or widen a worker's list to get green.

## Boundaries left for separate approval

**Residual Step (a).** W-50 Set W provides injection and partial ownership.
See src/keri/app/indirecting.py:139 and team artifact W-50-evidence.md:151–162.
HIO serviceReqs stderr, wsgi.errors, Responder iteration and shared configured
loggers remain unresolved. Verifier's internal Tevery lacks the sink.
L-6 still includes unpublished Clienter clients, Respondant Poster messengers,
raising exit skipping siblings and interrupted nested deeds. Require separate
human-approved HIO/library and diagnostic work with adversarial fault tests.
No stream redirection, logger muting, copied graph or assumption that owner
callbacks prove cleanup. W-49 solves environment opening only.

**Step (c) gate.** Obtain a separate exact-SHA review and operator launch
decision on provisioning and ownership evidence for a dedicated existing
node, checked CF and complete no-repair setup, residual Step (a) closure,
service driver, packaging, exposed flags and exact command routing.
Do not infer ownership from a profile, PID or layout. No implicit transfer of
legacy history. H1 #2475 covers only cooperative existing writable LMDB opens
with before/after leaf and data identities. A nonparticipant can cause native
file creation despite create=False. Refuse observed changes, report possible
effects and leave ambiguous files alone. It grants no such exception here.

The first candidate remains foreground `kli node run`, witness only.
Existing `witness start` restrictions and both witness and multisig demo
holds stay exactly as in common/runtime.py:82,333–369. W-12 stays parked.
Any unhold needs its own decision. Before any real launch additionally prove
the rest of ADR-011 T1–T7, including all of the following.

- Explicit --yes in every mode, ADR-003 intake, full effects, no --once,
  --dry-run or --confirm-token, no generic --timeout/KLI_TIMEOUT. No change
  to finite one-shots. Keep startup through publication, duration from ready,
  first-signal observation, SIGINT/SIGTERM 130 after drain and handler restoration.
- Existing nontransferable witness AID, independently authorized controller,
  explicit injection of owned stores and Set W hooks. Pass httpHost and tcpHost
  loopback and httpPort/tcpPort by keyword, including None for disabled TCP.
  Check actual post-enter sockets, second bind failures, routes, dynamic owners
  and exact locs keys and URL matrix from ADR-011 Decision 4. No TLS, public
  deployment, endpoint rewriting, protocol downgrade or new server role.
- Register and verify [ready](../../contracts/node-ready-v1.schema.json)
  and [stopped](../../contracts/node-run-result-v1.schema.json) only then.
  Test AID/port equality, one NDJSON ready item then terminal, JSON final
  only, duration success after quiescence and no readiness from PID/files.
  Refuse pre-existing ready-file before data opens. Test no-clobber,
  generation-bound cleanup, publication order and broken sinks. Local
  readiness never proves receipt, delegation, quorum or remote reachability.
