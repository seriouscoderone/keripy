# W-72 · Phase 6 · ADR-011 Step (b) · planning and parsing only

**Operator decision #3639 in response to #3635.** This reissue supersedes
the executable scope of W-69 at `75800e54`. Only the private interfaces,
files and tests below are authorized for subsequent allocation. No command
is added, advertised, enabled or redirected.

| Decision | Binding consequence |
| --- | --- |
| B1=A | Two private components and one test-only Join. Existing CLI routes, capability catalog and holds stay unchanged. |
| B2=A | Absolute file selector, private packaged profile v1 and literal CF suffix. R/run must already exist with mode 0700 for future admission. This slice derives its name without checking or creating it. |
| B3=B | A and Join are pure. B alone may read the explicitly selected profile and packaged schema. No node I/O, coordination or service execution, even against disposable fixtures. |
| B4=B | Finish W-71 test isolation before branching. No implementation until independent approval of both W-71 and W-72. |

## Pinned dependencies and ownership

Paths below are relative to keripy. Source pin W-70
`a7c49c1ba93aa11e1c8c499b9dab55d400f26cc2` includes W-67 and W-68.
The implementation parent is the **accepted W-71 SHA**, a descendant of
that pin. Supervisor records the exact clean common parent and verifies
the four-file test-only W-71 diff and cited interfaces before opening A
and B in parallel. Neither worker edits W-71 files. Stop on scope drift.
Python 3.14, HIO 0.7.21, LMDB 2.3.0. Follow ADR-001/002/003/005/006/007/008,
[ADR-011](../../ADR-011-isolated-node-runtimes.md) Decisions 1–5 and H1,
[ADR-012](../../ADR-012-node-library-hooks.md) Sets S and W. No new dependency.

Each list is exhaustive. Workers claim one native item at a time. Submit
the exact local SHA, parent-relative diff, commands, negative controls and
isolation evidence to reviewer-adversarial. After two correction cycles
return to Supervisor and architect. No main merge or push.

**A · dev-core · keripy-wt-core · feat/kli-core-runtime**

- `src/keri/cli/services/node_planning.py` — immutable address, lexical plan and prospective claim order
- `tests/cli/services/test_node_planning.py` — pure tests only

**B · dev-commands · keripy-wt-commands · feat/kli-commands-upgrade**

- `src/keri/cli/common/node_addressing.py` — private parser, bounded profile read and field resolution
- `src/keri/cli/common/schemas/node-profile-v1.schema.json` — byte-identical copy
- `setup.py` — add only this filename to the explicit resource list at 49–56
- `tests/cli/common/test_node_addressing.py` — parser and profile cases
- `tests/cli/common/test_packaged_catalog.py` — resource digest and packaging checks only

**Join · dev-core · separate item after approval of A and B.** Verify empty
path intersection and both parents. Integrate only the two exact accepted
commits locally, without manual conflict edits. The only additional file is
`tests/cli/test_node_planning_contract.py`. No production glue. A and B
must build and test independently without optional peer imports or stubs.

## A · pure address and plan

Use a frozen keyword-only `NodeAddress(head_dir, name, base, alias,
http_port, tcp_port)`. All six fields are required. Use exact native
str/str/str/str/int/int-or-None types, including rejection of boolean ports.
Perform the same component, head and port checks as B below on direct calls.
Reject type errors with TypeError and domain errors with ValueError using
fixed messages without input values. No implicit coercion, filesystem-based
validation or CLI exception in A. Suppress path-bearing repr and logging, including nested claim paths in
the plan repr. Pure error helpers, if used, may classify only supplied
validation failures as invalid_input / INVALID_ARGUMENT. Do not classify
migration, lock, deadline or service outcomes in this slice.

`plan(address: NodeAddress) -> NodePlan` accepts only a validated address.
Return a frozen value with exactly these fields, no mutable children:

- `address` is the immutable address.
- `targets` is a tuple of five (kind, absolute POSIX path) string pairs
  in the table order below. R denotes head_dir. Omit empty base entirely.
- `run_dir` is R/run. `node_lock` is R/run/node.lock, a string only.
- `claims` is a tuple of five frozen ResourceClaim values in prospective
  acquisition order, independent of target table order.

| Kind | Lexical path | Tail evidence in src/keri |
| --- | --- | --- |
| ks | R/keri/ks/base/name | app/keeping.py:231 Keeper |
| db | R/keri/db/base/name | db/dbing.py:402 Baser |
| cf | R/keri/cf/base/name.json | app/configing.py:86 Configer |
| reg | R/keri/reg/base/alias | vdr/eventing.py:2421 Reger |
| mbx | R/keri/mbx/base/alias | app/storing.py:21 Mailboxer |

Use lexical POSIX joins consistent with W-49 `LMDBer.exactPath`
(db/dbing.py:464–495, tilde check at 490). Use the listed literal tails
without importing or constructing stores. Always append ".json" to name,
including `east.1 → east.1.json` and `east.json → east.json.json`.
Do not infer an extension via common/runtime.py:256. Noter
(R/keri/not/base/name) and RegBaser (R/keri/acdc/reg/base/name) remain
reserved, absent from targets and claims. No additional graph members.

Use `services.types.ResourceClaim(kind=kind, path=path,
mode=AccessMode.WRITE, identity=lock_identity(path=path))` (:225–249,
services/locking.py:45–53). WRITE describes future exclusivity only.
No kind in the digest. Reject duplicate candidate paths or identities.
Sort by identity ascending ASCII bytes. The conceptual order is the one
rank-zero node_lock followed by these rank-one claims. Never hash node_lock
as a sixth installation claim. Use the existing pure digest function only.
No lock root selection, canonicalization, physical identity assertions or
live AccessProfile. Symlinks, case aliases, permissions and ownership remain
unknown. Never hand a lexical plan directly to a lease or runtime.

No `probe_existing`, coordinator, store imports, `exact=` calls, filesystem
queries (including stat, exists, realpath, cwd or home expansion), environment
or clock reads, PID, randomness, signal handling, locks, I/O or mutations.
No adapters, commands, rendering, or HIO loop. Inputs alone determine
equality, paths, ordered claims and validation failures. Return no admission,
consent, readiness or execution result.

## B · private address parser and schema

`resolve_address(argv, *, environ)` receives a tuple of address options and
an explicit string mapping. Return a fresh immutable mapping with exactly
`head_dir, name, base, alias, http_port, tcp_port` in A's native types.
No A imports, budget, ambient environment or sys.argv reads. Use a
fixed parser program name. Avoid implicit sys.argv, gettext file probes
and argument-file expansion in the in-memory path. With no
profile selector, resolve entirely in memory. For a selected file, only
the profile read with ancestor checks and the packaged schema read below
are allowed. No profile discovery or reads of paths supplied as node fields.
No lock, writes, CF access, store use or service calls. Never follow
a head_dir value to locate the profile or a schema. Use distinct external
profile fixtures, never node files as test inputs.

Raise sanitized common.errors.KliError with fixed public messages.
Use INVALID_ARGUMENT / usage / 2 for invalid or missing required address
syntax, INPUT_FILE_NOT_FOUND / not-found / 3 for absent selected file,
INVALID_PERMISSIONS / auth / 4 for unsafe profile access, INVALID_STATE /
conflict / 5 for observed replacement, INPUT_REQUIRED / input-required / 8
for missing alias, INTERNAL_ERROR / internal / 1 for corrupt packaging.
These are private classifications only. No printing or process exits.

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
references only. Keep src/keri/cli/common/catalog.py:44–49 and the four public URNs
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
surrogates, line separators or expansion. For the selected profile file only,
walk from / with directory FDs,
no-follow, close-on-exec, trusted root/euid-owned ancestors without group
or other write. Never inspect head_dir or run. Use canonical
private test parents outside world-writable temp ancestors for these fixtures.
For the profile require an effective-UID-owned single-link
regular file without group/other write. Reject special files before blocking
on open, use nonblocking no-follow access, match stat/fstat and recheck
ancestor and leaf identities and size/mtime after reading. Close all FDs.
Read only the selected file once with a 65537-byte detection bound, reject
over 65536 bytes, BOM, invalid UTF-8, duplicate keys anywhere, nonfinite
numbers, malformed or trailing non-whitespace input, recursion and unknown
keys. Freeze validated input and discard raw content after resolution.
Profile data grants no authority to open a node.
No profile path, bytes, values, validation text or exception chains in
diagnostics, logs or output. No reread after selection. Checked paths and
snapshots detect observed races only.

## Join · pure composition only

Use the real parser and planner over explicit in-memory inputs. Omit --node
and KLI_NODE. Never read a profile, schema, root or environment during this
call. Exercise profile precedence and schema resources in B's tests only.
The same six-field mapping is the seam for every resolution source.

```python
fields = resolve_address(
    ("--alias", "east", "--base", "", "--no-tcp"),
    environ={"KLI_HEAD_DIR": "/virtual/east"},
)
address = NodeAddress(**fields)
result = plan(address)
assert result.run_dir == "/virtual/east/run"
assert result.targets[2] == ("cf", "/virtual/east/keri/cf/witness.json")
assert result.address.tcp_port is None
```

Use imaginary absolute paths. No mkdir, existence check, test store, service
operation, lease or PID fixture. Verify that invalid input ends at the
appropriate boundary without calling any later stage. Matching typed inputs
must yield identical plans regardless of selection source. No globals,
current-node registry, new command handler, sidecar or catalog registration.

## Observable Step (b) acceptance

T1–T7 below are the authorized subset of ADR-011. A negative test installs
a tripwire and proves it fires with a harmless synthetic call. It never
performs the prohibited effect. A and Join use in-memory fixtures only.
B's harness alone may prepare disposable profile fixtures and build scratch
packages. The parser cannot write even to scratch. Keep resource loading
lazy so the no-profile path works with all filesystem reads denied.

| Check | Required observations on exact SHA |
| --- | --- |
| T1 addressing/privacy | B covers each precedence row, shadows, missing vs empty, null TCP, CLI conflicts and duplicate options, no name/base env aliases, invalid selected file despite overrides, absent file, 65536/65537 bytes, strict UTF-8/JSON, duplicate keys, unknown and secret fields, FIFO, hard link, symlink, unsafe ancestors, replacement and FD cleanup. Spy one bounded read and no head or run lookup. Verify no input echo or cross-invocation state. |
| T2 lexical layout | A asserts all five exact path strings and reserved exclusions with empty/nonempty base, different alias and name, dotted names, identical labels under distinct roots and nonexistent R/run. Reject traversal, tilde, unsafe characters, wrong types, oversized components, invalid or colliding ports. Neither successful nor invalid requests query a path. No version or migration test in this slice. |
| T3 prospective order | A checks rank-zero path, five distinct WRITE claims, digest parity with path-only lock_identity and independent ASCII sorting. No Lease object, installation lock selection, filesystem canonicalization, descriptor or flock. |
| T4 deterministic execution | A and Join repeat valid and invalid calls with process state, time, signal, random and runtime entry points denied. Test unchanged inputs and immutable nested results. No budget, waits, deadlines or handler installation. |
| T5 schema and CLI boundary | B checks the frozen digest, Draft 2020-12, wheel, sdist, rebuilt wheel, isolated noneditable install and decoy exclusion. Existing public URNs, flags, routes and revision stay unchanged. Check help/discovery with poisoned selectors. No command activation, binds, ready files or service output. |
| T6 no coordination | A and Join deny open/stat/realpath, mkdir, writes, flock, PID, metadata, cleanup and store construction. B limits reads to the selected profile, checked ancestors and packaged schema. No run directory access, generation or stale-state handling. |
| T7 composition and layering | Join checks the six exact keys, matrix without profile, deterministic equivalence to direct A, no aliasing between calls and typed failures. Direct A works with common, commands, store and renderer entry points poisoned. Capture both streams and logs with sentinels. No reverse imports, no touched live data. |

Before pytest or packaging, set and verify isolated scratch HOME and TMPDIR
before imports. Defend primary, alternate and user roots, including
/usr/local/var/keri and ~/.keri, with deny guards. Keep test fixture
preparation separate from monitored invocations. Use canaries and positive
controls without touching live stores. No external network. Fail the run if
isolation is unproven. Run each worker's listed pytest modules and Join's
test plus both worker suites after integration. Record exact parent, SHA,
file intersection, interpreter, package parity and pass/fail/skip totals.
No new skips or weakened tests. Existing broader regression work needs
its own isolated allocation. No live or disposable node admission exercise
is authorized by this packet.

## Deferred effects · separate operator gate, no implementation here

The following remain design constraints from W-69 and ADR-011/012. They
require a new reviewed packet and explicit approval even in scratch.
Do not add dormant executors or runnable effect tests under A, B or Join.

- Prove separate ownership and existing complete resources. Check canonical
  R and pre-existing R/run (euid, 0700), safe ancestors, no aliases, CF and
  LMDB identities under claims. Recompute physical claims and the shared
  installation namespace before using a plan. No fallback or adoption.
- Gate stable exclusive node.lock, the ordered installation Lease, real
  contention, startup budget, signals and cleanup. Gate node.json PID and
  generation publication, replacement, fsync and crash handling. PID text
  and contention never prove readiness. Never signal arbitrary PIDs.
- Gate checked CF descriptors and parsing, Set S existing-readonly subclass
  opens, lock.mdb effects, writable admission and all provisioning. Preserve
  [W-69/Q1](../../advisories/W-69-Q1-node-admission.md), advisor #3556/#3562
  and review #3585. Future migration tests must map a Baser.reload
  `keri.kering.DatabaseError` to invalid_state / INVALID_STATE / 5,
  close the live handle in finally and prove unchanged data.mdb. A behind
  version alone is insufficient. Preserve missing-named-store and orphan
  refusals. No repair, version stamping or writable retry.
- Defer all remaining ADR-011 T1–T7 effects, including store isolation,
  concurrency, deadlines, readiness, metadata, service shutdown and
  protocol-state evidence. Do not score deferred checks as passed.

## Remaining service gates · outside Step (b)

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
