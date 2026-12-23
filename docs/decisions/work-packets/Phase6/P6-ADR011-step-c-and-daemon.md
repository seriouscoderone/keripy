# W-80 · Residual Set W, foreground nodes and detached supervision

**Design for review, not release authority.** #3786, #3794, #3796 and
#3848–49 authorize the sequence and expanded role scope. This packet
proposes narrow additions to [ADR-011](../../ADR-011-isolated-node-runtimes.md)
Decisions 2–5 and [ADR-012](../../ADR-012-node-library-hooks.md) Set W.
Keep the existing v1 schemas and Step (b2) four-field PID contract intact.
The decision register below identifies changes requiring operator notes.
No code, dependency, upstream disclosure, main merge or push in W-80.

## Evidence and launch pins

Implementation paths below are relative to keripy. Source references use
**19bd3352e72fd7267d55b14e55369e112b7c21b4**, Python 3.14, hio 0.7.21,
py-lmdb 2.3.0 and Falcon 4.3.1. Keep all pins. Read
[Step (b)](P6-ADR011-step-b.md) and [Step (b2)](P6-ADR011-step-b2.md)
at e09c8ea3, ADR-001 through ADR-008 and the advisor memos under
`~/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/`:

- `W-77-residual-step-a-audit.md`, R1–R9 and F-75/F-76 (#3824).
  Reproduced HIO behavior and owner-mode proposals have different evidence.
  In particular R3(b) remains a containment hypothesis.
- `W-80-services-and-daemon-audit.md`, W-80/Q1 and F-77. Its source
  inventory governs supported roles. Use the audited factory at
  app/indirecting.py:139, with **explicit** ADR-011 CLI ports.
  The factory's default port order differs from the CLI.
- `W-80-Q2-advisor-response.md` (#3852 and #3858, F-78 and F-79) adds the activation
  proofs P1–P6 below. These are required runtime evidence, not results
  obtained in this documentation review.

Start A only on the **approved W-79 Join**. Supervisor records full SHA,
verifies ancestry to the pin and reconciles W-77/78 APIs and W-79 tests
against e09c8ea3 including #3831 and #3838–39. C starts on approved A Join,
D on approved C Join. At each wave record one clean common parent, verify
interfaces, compare parent-relative diffs with the exact lists below,
and stop on drift. No guessing future hashes. Each worker claims one item,
builds independently, delivers its local SHA and obtains adversarial review.
Join integrates only the two approved SHAs, with empty path intersection
and no manual conflict edits, then adds only its listed files. Review Join
independently. Escalate after two correction cycles or on extra paths.
Retest the entire integrated tree before release. Do not unpark W-12,
P4-D4, witness start restrictions, witness demo or multisig demo holds.

## Operator notes required before the affected wave

| Note | Proposed choice and boundary | If declined or unresolved |
| --- | --- | --- |
| A1 | Opt-in R3(b) and R4 only. Preserve legacy behavior. Operator owns private upstream reporting and any dependency decision. | Keep service entry closed. |
| C1 | Accept the named R1/R2/R5, outbound DNS and R9 evidence limits below for dedicated processes only. No acceptance permits secret disclosure or a false clean result. | Hold C and D. No HIO patch or global workaround. |
| C2 | Dedicated, externally provisioned existing graph with independent operator custody and expected AID. Approve aeid-protected Keeper only, empty CF snapshot, no live OOBI preload and verified setup profile below. | No writable activation or implicit provisioning. |
| C3 | Approve witness-only registry, new run descriptor, public ready/stopped schemas, signal 130 for both signals and duration semantics, explicit consent and restricted passcode channels. | Keep descriptors private and routes disabled. |
| D1 | Approve detached exec, private FD transfer, extra control socket, PID v2 and bounded log handling, including retention/privacy limits. | Foreground only. |
| D2 | Approve start/status/stop descriptors, closed result shapes, generation-targeted cooperative stop, scope and timeout semantics below. | No detached discovery or stop. |

No note authorizes a library edit outside A, changing crypto, auto-upgrade,
a new public error category or a new server role. Reconsult advisor-keri on
changed semantics. Report missing hooks to Supervisor before coding.

## Exact file ownership

The prefixes in this table expand literally. K = `src/keri/app/`,
S = `src/keri/cli/services/`, M = `src/keri/cli/common/`,
N = `src/keri/cli/commands/node/`, T = `tests/cli/`, L = `tests/app/`.
Each comma-separated name takes the displayed prefix. All other paths are
frozen. Each parallel pair has disjoint files, including tests. Sequential
waves may extend only explicitly re-listed paths on their approved parent.

| Wave | Owner | Exhaustive allowlist |
| --- | --- | --- |
| A | dev-core | K: indirecting.py · L: test_node_http_owner.py |
| A | dev-commands | L: test_node_dynamic_owners.py, test_node_verifier_boundary.py |
| A | Join | T: test_node_set_w_contract.py |
| C | dev-core | S: node_coordination.py, node_admission.py, node_runtime.py, node_witness.py · T: services/test_node_runtime.py, services/test_node_witness.py |
| C | dev-commands | `src/keri/cli/kli.py`, `setup.py` · M: catalog.py, runtime.py, dispatching.py, node_options.py, schemas/node-ready-v1.schema.json, schemas/node-run-result-v1.schema.json · N: __init__.py, run.py, run.spec.json · T: commands/test_node_run.py, common/test_node_options.py, common/test_packaged_catalog.py, common/test_upgrade_catalog_growth.py |
| C | Join | T: test_node_run_contract.py, test_packaged_entrypoints.py, test_kli_agentic_contract.py |
| D | dev-core | S: node_daemon.py, node_control.py, node_coordination.py, node_runtime.py · T: services/test_node_daemon.py, services/test_node_control.py |
| D | dev-commands | M: node_options.py · N: run.py, start.py, start.spec.json, status.py, status.spec.json, stop.py, stop.spec.json · T: commands/test_node_daemon.py, common/test_upgrade_catalog_growth.py, common/test_packaged_catalog.py |
| D | Join | T: test_node_daemon_contract.py, test_packaged_entrypoints.py, test_kli_agentic_contract.py |

Keep S independent of M/N. No library imports CLI. No stubs in production.
Adapters use lazy service imports only on execution. Boundary unit tests
can inject recording callables. Join must prove the real installed chain.
Existing test edits are additive or exact catalog inventory/digest deltas
only. No fixture weakening, skip, xfail or legacy seed change.

## A · selected owner mode only

Use existing setupWitness keyword arguments owner and diagnostic. Require
both in C. Preserve constructor defaults, Set W borrowed Reger and mailbox,
owner registration before fallible operations and fixed diagnostic payloads.
The legacy path sees identical classes, callbacks, streams and exceptions.
No copied server loop, global monkeypatch, logger suppression or dependency
change. New diagnostics are fixed private codes with no peer material.

- **R3(b)** at app/indirecting.py:248–250 select a local HTTP ServerDoer
  subclass for owned operation. Guard service recurrence only. For an
  attributable failed parser or responder, close the implicated connection
  via server.closeConnection within this tick, emit one fixed diagnostic
  and allow the next healthy peer. Prove attribution against pinned HIO
  request and responder state. A finished generator alone can also denote
  normal completion. Never drop arbitrary healthy peers or spin on the
  same failed entry. Unattributable errors or failed close escape to the
  owner for failure and drain. Never swallow BaseException. If attribution
  cannot be proved, decline containment and gate C. This leaves the
  dependency root cause and legacy witness path unresolved.
- **R4/F-76** carry selected containment into HttpEnd and both class
  iterators QryRpyMailboxIterable and MailboxIterable (:1242,1270–1352).
  On selected iteration Exception latch ended, issue one fixed diagnostic,
  raise StopIteration and remain exhausted. Preserve ordinary completion,
  healthy SSE and BaseException. Verify actual Responder ends, repeated
  ticks remain quiet, and drain closes open streams without waiting for
  mailbox timeout. Cover application-call failure outside HIO's iterator
  guard separately (serving.py:445,470–471).
- **R6/F-75** test only. Spy on Verifier's own tvy.processEvent, psr and
  processCredential (vdr/verifying.py:144–145), with a positive spy control.
  Exercise HTTP and TCP witness processing, receipts and escrow recurrence.
  Prove active Tevery paths carry the sink and internal Verifier paths remain
  unreached. Any hit requires fresh consultation. No Verifier edit.
- **R7/R8** test only. Trace Clienter.request through construction, extend,
  publication, no-response exit and closeClients (app/httping.py:279–364).
  Trace Respondant.postman (storing.py:165), Poster.sendDirect and forward
  (forwarding.py:179–236), removal, raising exit and TCPMessenger's failed
  second enter (agenting.py:747). Track actual sockets and dynamic deeds,
  including interruption between extend and publication. Keep legacy
  sendDirect unchanged. Return a proved leak for a new scoped decision.
  A Join exercises the selected factory, legacy controls and independent
  owner callbacks together. A does not claim R9 closure.

**Residuals.** HIO serviceReqs can write directly to stderr (:766,772).
The Falcon selected handler covers ordinary errors, not every wsgi.errors
writer or Request/Response constructor (R2). R5's shared hio.help.ogling
logger is import-order sensitive and syslog may open at import. Test fresh
processes with default and configured handlers. Compare post-import level,
handlers and sinks through exit. Never call ogler reopen/reset/getLogger
to silence failures. No global stderr substitution in foreground. Disclose
peer-controlled diagnostics, possible syslog, and outbound DNS/network even
on loopback. Separate stdout framing from any claim of diagnostic silence.

## C · one foreground service

### C adapter contract

Use the upgraded sidecar path (common/catalog.py:134–154,302–346,
common/dispatching.py:113–161, kli.py:918–944,1106 onward). Inert discovery
must work without implementation imports. Add an exact node service branch
after metadata validation, before finite dispatch, using the original main
monotonic start. Preserve command spelling, selector diagnostics, one
terminal guard and existing one-shot observers. No legacy fallthrough,
second budget, discovery effects or changes to other commands.
Reserve only the four exact node paths for this branch. D paths do not
exist or appear until their own descriptors ship. Keep original ordered
leaf tokens to detect duplicate switches before defaults or dict collapse.
C uses the existing run_cli(parsed, *, flags, budget, renderer) shape
with the service observer and original tokens bound only for that call in
M/node_options.py. Validate stripped controls too, including repeated
lock timeouts and explicit_timeout from common/runtime.py:189–199.
Reject unsupported controls on control-only leaves before any service
callback. Validate options on descriptors without evaluating defaults.

`kli node run` accepts the Step (b) address options and precedence unchanged,
plus optional `--role witness` (default witness), required `--expected-aid`
from independent custody records, `--yes`, optional `--startup-timeout S`
(default 30), `--lock-timeout L`, `--duration D`, `--ready-file NAME`,
existing output controls, non-interactive mode and the C3 passcode sources.
S and D are finite positive seconds, L finite nonnegative. Reject bool,
nonfinite values and duplicates. Reject --once, --dry-run, --confirm-token,
generic --timeout or selected KLI_TIMEOUT, TLS/host flags, secret argv
values and unlisted options (usage/2). Reject unsupported roles before
profile input, secret reads, locks, launch or graph construction. Use
UNSUPPORTED_CAPABILITY/2 for known unsupported roles. Bad syntax is
INVALID_ARGUMENT/2. Missing consent in every format is CONFIRMATION_REQUIRED/8
before effects. No automatic retry. Declare conservative local read/write,
KEL/TEL and network effects, no preview or token equivalence.
Use all five common/catalog.py:59 effects with network-coord mutability
for run/start. Status declares read only (local IPC observation), stop
declares read and local-write (same-host lifecycle mutation). Describe
process, IPC and log effects explicitly in help without adding effect enums.

Pass only address tokens to unchanged resolve_address(argv, environ=...).
Construct NodeAddress once. Never read the profile twice. C3 proposes
explicit --passcode-file or --passcode-fd only (including explicit stdin
per ADR-003), no ambient KLI_KEYSTORE_PASSCODE, prompt or cleartext argument.
Reject forbidden selected sources and conflicts before reading. Use
common/secrets.py:97–177 and services/secrets.py:20,89–162 guarded framing
once, 4096 bytes maximum, deadline, cancellation, duplicate borrowed FD,
strict UTF-8, no TTY or output fd. Supply a single-use redacted capability
or None. Missing required input is input-required/8, failed authentication
auth/4. Never use legacy name-based applicability probing. No secrets,
config contents, source paths, exception strings or raw diagnostics in
public data, repr, tracing or artifacts.

### Frozen C seam and registry

S/node_runtime.py exports the following internal call. The adapter imports
it lazily and calls it with these exact keywords.

```python
def run_node(address, *, role, expected_aid, authorized, budget, lock_timeout_s,
         duration_s, ready_name, passcode, select_root, publish, observe): ...
```

Return services.types.ServiceOutcome only after drain. Immutable inputs,
optional values None, select_root as in b2. passcode is a zero-argument
consume-once callable returning the guarded scalar, never stored in a
request repr. publish(ready) synchronously flushes one validated immutable
mapping to the selected adapter sink or raises. observe() returns the
first observed signal number or None, with budget.cancel shared. No argv,
renderer, process environment or system exit in service code. The adapter
installs and restores flag-only SIGINT/SIGTERM observers on the main thread
around implementation loading, input, execution and rendering.

Use a closed immutable map of role token to driver in S/node_runtime.py.
Only witness maps to S/node_witness.py. Each driver supplies
`prepare(address, *, expected_aid, stores, config, passcode, register, diagnostic)`
returning owned graph evidence (accepted habitat, ordered doers, listener
references and route evidence), and `check_ready(graph, *, address, generation)`
returning ready-v1 or raising a typed refusal. The runtime owns claims,
clock, phases, cancellation, cleanup and data projection. Drivers never
select roots or format output. No dynamic imports by user string or role
fallback. Additional roles need a reviewed factory, access graph, lifecycle,
diagnostic policy, readiness evidence, schema and tests of their own.

Witness co-hosts mailbox delivery/SSE, OOBI serving, TEL backer processing
and KEL/TEL queries on one graph (indirecting.py:186–275). TCP lacks the
HTTP Exchanger. Watcher adjudication (watching.py:35,163), mailbox polling,
Registrar and Credentialer are client or library operations. Refuse
standalone watcher, observer, mailbox, backer, registrar, registry, OOBI
and query requests. No extra ports, fabricated servers or role aliases.
Adapt Set W owner(resource) to the private closer stack explicitly.
Use closeClients for Clienter, close for each server/servant, and track
the corresponding resource identity. Do not pass b2 register(close) as
owner. Registration failure must leave the object with the factory's
local cleanup path (indirecting.py:106–119).

### Continuous admission and setup

Factor the existing b2 owner into a private session reused by both paths.
Preserve probe_existing signatures, effects, four-field PID and all tests.
Never call the finite probe and reacquire. One exclusive stable node.lock
then the same five ordered installation WRITE claims, one generation from
starting publication through drain. Keep W-76 refusal precedence, lock
deadline and zero-pass rules. Refuse a colliding ready destination before
any store opens. Verify identities and namespace throughout.

1. Under all locks perform W-49 existing readonly admission and hold CF
   by descriptor. Verify every named DB and version including Baser.reload
   migration refusal/5 and finally close after partial subclass publication.
   No fallback or writable retry. Record native reader-table effects.
2. C2 proposes a minimal dedicated fixture profile. Require externally
   established ownership, matching expected non-transferable accepted AID,
   existing alias, complete manager globals and key state, signator mapping
   and material (habbing.py:285,874–913), no missing indexes, no auto-init,
   migration, default creation or legacy transfer. Validate prerequisites
   while readonly. Require encrypted, initialized Keeper with nonempty
   aeid and existing pidx, algo, salt and tier (keeping.py:758–785).
   Missing aeid can invoke updateAeid. Require the passcode capability
   before any writable open. Refuse incomplete or ambiguous state before writable
   setup. Do not infer ownership from storage, PID, profile or a prefix.
3. For C only, read the checked CF fd once, bounded 65536 bytes plus one
   overflow detector. Recheck identity, size and mtime. Require strict
   UTF-8 JSON empty object, reject duplicates, BOM, trailing content and
   nonempty configuration. Supply a snapshot view with opened=True,
   temp=False, get() returning a fresh empty mapping and idempotent
   close(clear=False) invalidating the view. The owner keeps the fd.
   No Configer construction. Prove actual consumers use only this contract.
   Habery.loadHabs invokes reconfigure (habbing.py:318,361,851,1198).
   Empty input must cause zero OOBI, endpoint or signed configuration writes.
4. Close all readonly environments successfully before opening any writable
   instance. Preserve the session, CF and lease. Use fresh persistent
   instances, explicit R/base/leaf, reopen=False, register before
   reopen(exact="existing", readonly=False), inject the actual Baser into
   Reger. Compare leaf and data identities immediately before and after
   each open under H1. Never reuse a closed probe. Refuse observed changes,
   retain possible effects, do not delete ambiguous files. H1 cannot stop
   noncooperating replacement or native creation. Retire read-phase size
   and mtime comparisons only for authorized writes, never inode checks.
5. Inject ks, db and checked cf into Habery (habbing.py:172–184), retain
   independent closers through constructor failures and parent double-close.
   Construction runs setup immediately on opened stores. Pass explicit
   name, base, headDirPath, temp=False, clear=False and free=False.
   Use one HaberyDoer with the initialized Habery and keep the independent
   store owner responsible for final closure.
   Verify authentication and setup before graph entry. Prove Manager,
   Signator and habitat loading do not initialize, rotate, repair or rewrite
   accepted records on the admitted profile. Check both logical records
   and actual write calls. If the pinned APIs cannot prove this or require
   another store, stop and return a scoped ADR request. No direct database
   patch, private bypass, implicit W-12 adoption or fresh provisioning.
6. Use setupWitness with explicit hby, alias, mbx, reger, owner, diagnostic,
   httpHost=tcpHost="127.0.0.1", httpPort and tcpPort by keyword. HTTP
   defaults to 5631 and TCP to 5632, None disables TCP. No TLS or wildcard.
   Register before open/bind/enter including dynamic clients. No copied
   factory or parallel controller. Preserve v2 behavior and readable v1
   state without downgrade.

### C2 activation proofs from W-80/Q2

Before enabling the leaf, submit all six in C core and repeat in Join.
Use separate already-populated encrypted fixtures and pre-provision OOBIs
in the database. Never silently substitute empty input for nonempty CF.

| Proof | Required observation |
| --- | --- |
| P1 | Empty snapshot suppresses writes through both reconfigure calls. Instrument logical writes and compare db before/after setup, before recurrence. No endpoint generation or OOBI reload from CF. |
| P2 | Trace Kever(state=...) in db/basing.py:1437–1460 on real accepted state. Require no writes during reconstruction, byte-identical data.mdb through readonly admission, lock.mdb differences separately disclosed. Orphan and migration controls fail for their actual stages. |
| P3 | Protected Keeper startup has no ks delta. Reject empty aeid before writable setup. A separate disposable library control demonstrates the updateAeid setter path (keeping.py:821–833). No key material in evidence. |
| P4 | Spy on all constructors and calls. Explicit non-None borrowed Reger and Mailboxer opened only after registration and closed probes, no default creation even under faults. |
| P5 | Compare checked CF bytes with the provisioned snapshot and verify only get, close(clear=False), temp and opened used. Prove no CF creation or second read. |
| P6 | Trace dynamic owners through R9 and prove protection lasts through quiescence. |

### R9, clocks and wire

Drive one real-time HIO Doist (directing.py:620–625 cadence 0.03125)
with explicit enter/recur/exit. Install custody before entry. Keep the
startup budget from main through every ready flush. Check before and after
blocking work and every tick. Record duration origin at first complete
ready predicate. Retire startup only after publication. A missing duration
means run until stop or failure. Unexpected graph exhaustion is internal/1.

Apply ADR-011 Decision 4 verbatim. Verify actual post-enter sockets,
components, parser/routes, independent controller authorization and exact
own db.locs HTTP and TCP keys, plus bounded (pre, "") scan. HTTP must be
literal loopback and actual canonical port with at most one final slash.
TCP may be absent, must match when present and enabled, must be absent or
nullified when disabled. Reject any other active scheme or malformed own
key. No prefix HTTP lookup, URL normalization, self-repair or remote
readiness claim. Construct exactly one /oobi/<aid>/controller URL from
observed values. Validate AID, ports and generation across sinks.

Package byte-identical [ready](../../contracts/node-ready-v1.schema.json)
and [stopped](../../contracts/node-run-result-v1.schema.json) explicitly
via setup.py and local registry. NDJSON emits one ready item then a
terminal on writable transport. JSON is final-only. HUMAN is adapter-owned.
Optional ready file is a safe single basename directly under run, excluding
node.lock, node.json, node.log, control and temporary names. Use descriptor
relative 0600 atomic no-clobber, fsync and owned inode+generation invalidation.
Check stop and deadline around each publication. No multi-sink atomicity.
A broken sink forces drain, never a false success. Duration success only
after clean drain. Later failure has null data. No new envelope fields.

Stop recurrence and intake, mark draining, invalidate ready and snapshot
reachable owners before destructive exit. Retry Doist.exit and each nested
DoDoer.exit depth-first on remaining deeds, bounded by initial non-marker
count plus one per owner, with identity deduplication and no-progress
detection. Include registered and newly discovered Reactants, Clienter,
Respondant.postman and messengers. Continue siblings after raises, then
independent owners in reverse, stores before leases. HIO doing.py:447–490,
1216–1286,1335–1381 can drop an unpublished deed. Never treat GC or an
empty top deque as proof. Require separate resource evidence. Unresolved
active owners retain custody and protection until process teardown, never
clean success or in-process restart. Preserve primary failure, record
secondary cleanup, disable retry. Cleanup-only failure is CLEANUP_FAILED/1.
Either signal requests drain and interrupted/130. First failure wins,
signal defeats provisional duration success, freeze once after cleanup
before terminal serialization and restore handlers even on sink errors.

## D · detached lifecycle proposal

### D seam and process boundary

D reuses the C entrypoint and budget path. M/node_options.py separates
start from control selection and N adapters call these S/node_daemon.py
functions by keyword. All return ServiceOutcome. No control process opens
a store. No ambient selection in S.

```python
def start_node(address, *, role, expected_aid, authorized, budget, lock_timeout_s,
           duration_s, ready_name, passcode, observe): ...
def node_status(head_dir, *, budget): ...
def stop_node(head_dir, *, generation, authorized, budget, observe): ...
```

Start accepts C run's inputs with identical authority, addressing and
effects plus process creation, IPC and logging. Reuse the exact resolved
inputs once. The parent owns neither claims nor service execution. Launch
only from a fresh CLI process that never opened LMDB or entered HIO. No
fork with live environments, inherited readers or inherited service graph,
no double fork, shell, preexec_fn or multiprocessing fallback. Use
subprocess.Popen with start_new_session=True, close_fds=True and a minimal
pass_fds allowlist to exec the trusted installed interpreter and entrypoint
for **kli node run**. No PATH lookup, arbitrary executable or plugin.
Use explicit non-secret address options including --no-tcp as appropriate,
expected AID, role, timing, noninteractive and consent. No profile reread.
Pass a minimal trusted environment with the same installation selection,
no KLI_* or injected code paths. Verify scratch isolation in children.
Run all subprocesses including OS identity helpers before LMDB open or in
separate store-free controllers. No fork from running graph code.

D1 proposes a private inherited socketpair for bootstrap and a separate
anonymous pipe for the secret. The installed entrypoint's private child
bootstrap supplies already-open FD numbers to N/run.py, never accepts
an authority bypass from ordinary argv or environment. In D, N/run.py
calls S/node_daemon.py `run_child(channel, secret_fd, log_read_fd, *, invoke)` only
in that bootstrap. Use a fixed installed launcher function in N/run.py
invoked by the trusted interpreter in isolated mode, with only descriptor
numbers as private transport arguments. It enters kli.main with the
ordinary node run arguments. Pass child context for that call only, clear
in finally. No hidden user-selectable command or ambient marker. invoke
is the normal run path with a validated original
budget origin/deadline, internal publication sink and fresh signal token.
Require the same --yes, role, expected AID and admission checks. No extension
of the public run flags. Deny mixed or unexpected descriptor types, aliases,
extra fields and reentry. Use bounded private frames for protocol v1 (one UTF-8
JSON object per line, 4096 bytes including newline, no duplicates, nonfinite
numbers, unexpected keys or raw errors). Expiry includes spawn and handoff.
The C dispatcher uses an execution-local adapter context, never new global
flags. D extends that context in M/node_options.py. The fixed bootstrap
in N/run.py supplies the original start/deadline before kli.main dispatch
and passes a zero-argument invoke that enters that dispatcher once.
run_child owns the private descriptors, uses a scoped context for the
child's runtime hooks, and resets it in finally. Neither side imports a
peer implementation at module load. Use the child pipe as the sole
explicit borrowed --passcode-fd for the normal resolver and close its
original in the bootstrap immediately after resolution. No second decode
in run_child. Never accept private transport options on public CLI paths.
Use a fixed version-1 bootstrap exchange. Every frame carries v=1, op
and the same nonce. The parent's begin also carries started and deadline
as finite monotonic seconds. Child ready carries only the ready object
in addition. Parent commit and child committed carry only generation
in addition. Parent cancel has no extra fields. Failure carries only a
validated kind/code pair and local, network and cleanup observations.
Reject duplicates, out-of-order frames and unknown combinations. A private
cancel marks the same stop token without inventing a received signal.

Only the start parent resolves the operator source, exactly once. Write its validated scalar
once to the dedicated pipe with partial-write, cancellation and deadline
handling. Never send it over the control socket, argv, environment, temp
file or log. Close unused ends immediately. Child consumes one bounded
ADR-003 frame through EOF, closes the pipe and invalidates custody before
graph entry. No prompt or second source. Scrub mutable buffers in finally,
make no guarantee about interpreter copies. fd 0 is /dev/null throughout.
Missing/extra bytes, blocked pipe, early EOF, parent cancellation or broken
channel before commit cause refusal and drain. Never retry launch.

Parent retains process handle and private channel through start. During
handoff the child must service bounded control traffic while waiting for
commit, never block the only responder awaiting the parent's check. Count
this exchange against startup, preserve the original duration origin and
drain on expiry before commit. Challenge
with fresh 128-bit nonce and require a single matching ready-v1 from the
same child PID after the full C predicate and all selected sinks. Require
matching OS identity and live control response below. Parent acknowledges
handoff, child confirms commit, then close launch FDs. Before acknowledgement
loss of parent means drain. After acknowledgement a lost final reply means
unknown effects, no replay or speculative kill. On failure report only
typed sanitized fields and reap exited children. Use cooperative cancellation
through the retained channel and bounded waiting. Start success reports
an observed ready generation, never eventual duration completion.

### Identity, metadata and cooperative control

Only the detached child publishes D1 PID v2. Extend W-76's exact four fields
by setting schema_version to "2" and adding exactly start_time and boot_id,
each a nonempty bounded opaque ASCII string (1–128 printable characters,
no surrounding whitespace). Preserve total 4096-byte bound and all b2
directory, identity, mode, no-follow, fsync, atomic replacement and cleanup
rules. No secrets, arguments, log paths or protocol state in metadata.
Foreground and b2 publish only v1. In D teach the shared stale reader both
closed shapes. Neither a v1 nor a stale v2 grants control. Never delete
foreign metadata, steal locks, reuse generations or infer readiness from
files. Generate a fresh 32-character lowercase hex generation under lease.

- Linux uses a bounded /proc/<pid>/stat read, parse field 22 after the
  final parenthesized comm delimiter, reject dead/zombie or malformed
  records, and /proc/sys/kernel/random/boot_id. Darwin uses absolute
  /bin/ps -p PID -o lstart= and /usr/sbin/sysctl -n kern.boottime with
  fixed C locale, UTC, bounded output, validated status and remaining
  deadline. Cache self tokens before opening LMDB. Controllers independently
  sample, verify owner and reject missing, ambiguous or changing tokens.
  No elapsed-time token, pid-only signal or kill(pid, 0) authority.
- A busy node.lock plus matching metadata still has ADR-011's stale-holder
  race. Bind a private AF_UNIX stream socket at R/run/ctl-<generation>
  under retained verified run and exclusive claims. Require platform path
  fit before launch, no truncation, symlink, collision or external fallback.
  Private 0700 parent, restricted creation mask in dedicated child, euid
  socket mode 0600, verified inode before use and owned cleanup only.
  Refuse unverifiable peers. Use OS peer credentials for same uid and
  server PID where supported. Threat model excludes a hostile same UID.
  No network control listener. Use bounded nonblocking HIO polling, finite
  per-tick work, client count and idle expiry. Register before bind.
- Status and stop take only an explicit absolute --head-dir, output mode,
  optional positive --startup-timeout (30 default) and noninteractive
  control. Stop additionally requires --yes and --generation matching
  lowercase hex32. Reject profiles, address overrides and secret options.
  Validate R/run via the same safe walk. Never create a file or acquire
  installation claims. Probe existing stable lock shared nonblocking and
  release immediately. Verified free means no cooperating holder at that
  instant. Busy alone is unknown. Unsafe metadata fails closed.
- Require current PID, start_time, boot_id and generation equality before
  control, before accepting replies and at stop acceptance. Send exactly
  op (status or stop), nonce (fresh hex32), pid, start_time, boot_id and
  generation on one connected channel. Response echoes all six plus state
  (starting, ready or draining). Child checks against its own frozen tokens,
  current lease, generation, metadata and stop flag on that tick. Recheck
  directory/socket identities across connect. On mismatch or missing proof
  status cannot report ready and stop refuses. No PID signaling at all.
  This avoids check-to-kill reuse even within Darwin's same-second window.
- A stop first performs a status exchange, then targets the same verified
  channel and generation with a new nonce. Child marks cooperative stop,
  answers draining and closes intake. Keep the accepted reply channel
  independent of graph teardown. Require a final matching stopped frame
  after clean drain and release, then verify old holder gone or replaced
  without touching a successor. Timeout, disconnect, cleanup failure or
  ambiguous replacement never means success. No forced kill or auto-restart.
  Report the requested stop to the running child as interrupted/130,
  separately from a successful stop caller. Real signals retain C priority.

### Log and output proposals

D1 redirects detached fd 1/2 to R/run/node.log through a bounded local
pipe sink. No inherited terminal, direct unbounded append or LMDB-wide
file-size limit. The child starts a store-free sink before any LMDB open.
It owns only pipe input, a private descriptor channel and the checked
append fd. The parent creates the log pipe before exec, assigns the write
end to child stdout/stderr, passes the read end for immediate sink launch
and closes both parent copies. The sink has detached stdio and no pipe
write end. Close the child read copy immediately after launching the sink.
On drain end output, close writers, observe sink EOF and successful exit
before releasing the node lease. Keep final control replies independent
of the log pipe. Start the sink from the same trusted installation with
no secret or node-control fds.
For an absent log use exclusive creation. For an existing file verify
0600 single-link euid regular status using the retained run fd before
opening. Use no-follow, nonblocking append and close-on-exec, then verify
fstat and path again. Open only for the lease winner before graph entry. Pass the
verified descriptor to the sink over a private descriptor channel, never
by a caller-controlled path. Before binding, drain into bounded counters.
Log only fixed event classes/counts, never raw child bytes, peer content,
tracebacks or secret-bearing output. Cap at 1 MiB total under the single
writer, discard excess while continuing to drain and report saturation.
No automatic rotation or deletion. Test sink loss, descriptor replacement,
full disk, blocked writes, EOF and child crash. Treat uncertain sink custody
as failure. No helper that forks from an LMDB-owning process. If a retained
sink cannot be supervised and closed, block D1 for another design.

D2 proposes closed inline result schemas in the three sidecars. All keys
listed are required, no extras. No item streams for these finite commands.
Use existing envelope, error and NDJSON terminal rules. For both waves
use common/errors.py finalize_outcome and common/outputting.py:240–275
item/result/error. Convert frozen mappings to plain JSON-safe containers
only at the adapter. Keep retryable false after possible effects. Keep
public error details frozen. Include no new next-command suggestions.

| Leaf | Success data |
| --- | --- |
| start | Exact ready-v1 object for the committed generation |
| status | schema_version "1", kind "keri.node.status", state in absent, unknown, starting, ready, draining, pid and generation. Both null for absent/unknown, otherwise verified positive integer and hex32. |
| stop | schema_version "1", kind "keri.node.stop", generation hex32, state "stopped" |

Missing graph/control target on stop is missing_resource/3. Stale,
unverifiable, foreground-only or mismatched stop is invalid_state/5.
Missing stable lock in a verified empty run directory means absent.
Conflicting residue without the lock means unknown. Unsafe access is
auth/4. Preserve busy/6, timeout/7, confirmation/8, interrupted/130 and
internal/1 distinctions. No success after uncertain startup or shutdown.

## Acceptance and handoff

All runs use isolated fresh processes. Verify canonical private scratch
HOME and TMPDIR **before imports**, redirect primary, alternate, clean,
temp, custom, CF, mailbox, Noter and both installation roots before
construction in every process. Deny any outside store access with a
positive control. Compare inode, mode, size, mtime and content canaries,
fd and socket counts, live descendants and acquired/released claims.
No real home, existing identity, external network, published credentials
or live daemon. Use disposable loopback endpoints, private ancestors,
controlled local DNS and isolated syslog observation. Fail setup if
isolation cannot be demonstrated. No fork-with-open-store experiment.
Exercise crashes only on owned disposable children. Evidence must be
sanitized. No process-global test patch leaking to pytest or siblings.

| Gate | Required evidence on exact integrated SHA |
| --- | --- |
| T1 · C adapter | Full option matrix, duplicate and shadowed controls, address/profile freeze, expected AID, bad role and consent refusal before effects. Help, describe, schema and capabilities offline with poisoned imports, secrets, HOME and selectors. Wheel, sdist, rebuilt wheel and noneditable install include only intended resources and exact schema digests. |
| T2 · C core | Two roots with identical labels, empty/nonempty base and dotted names. Every b2 drift and migration negative including finally close. Remove each manager prerequisite and signator, test missing alias, wrong passcode, transferable or mismatched AID, orphan and populated graphs, bad CF, replaced descriptor and H1 changes. Zero silent provisioning, repair, default opens or configuration writes. |
| T3 · A and C core | Independent barrier processes demonstrate same-R exclusion, each physical writer contention and distinct-R concurrency. No release gap. Fault every open, second bind, enter/rebind, client extend, Poster exit, nested sibling close, lock release and cleanup. Require R3 attribution and next healthy request, R4 bounded end, R6 spy and R7–9 resource proofs. Demonstrate non-quiescence prevents clean release. |
| T4 · C Join | Fake clock plus real signal subprocesses across input, KDF, leases, opens, ready flush, duration, drain and rendering. One budget, zero lock pass, late grants, no generic timeout, both signals, repeated signals, handler restoration, close despite expiry, first failure and finalization race. |
| T5 · C Join | Actual sockets and routes, HTTP only and HTTP+TCP, exact controller and own URL matrix including https prefix trap, disabled controller, bad key arity, unrelated AID and mismatched port. Validate standalone and embedded schemas, one ready item, contiguous terminal, final-only JSON, human path, broken pipe and late failure. No remote health assertion. |
| T6 · C and D | Kill between acquisition and publication, stale matching old files, unsafe paths, inode substitution with same generation, partial writes, rename/fsync failure, stale ready no-clobber before data opens, retained foreign artifacts, stable lock inode. No file-only positive liveness. |
| T7 · all Joins | Real in-process domain calls with adapters poisoned, no reverse imports. Capture stdout/stderr, diagnostics and shared logger probes on success and failure. Record R1/R2/R5 separately. Prove holds, accepted v1 paths, v2 behavior and one-shot contracts unchanged. |
| D3 · launch | Trace new session, exec identity and FD allowlist. No parent/helper LMDB, no child inherited maps, no TTY. Sentinel missing from argv, env, output, log, metadata and artifacts. Fault blocked pipes, bad framing, EPIPE, parent loss on each side of commit, early child death, wrong nonce/PID, timeout, simultaneous starts, log saturation, swap and sink death. |
| D4 · control | On Linux and Darwin verify real tokens and simulate PID reuse, same-second collision, changed boot, zombie, v1, unknown owner, bad credentials, stale socket, excessive path length, replay, child replacement mid-stop and stop during drain. Prove no signal syscall against metadata and no successor mutation. Exercise start → live status → targeted stop → absent and duration exit. |
| D5 · integration | Run two independent installed nodes and the reciprocal writer matrix. Verify parent exit leaves one service per node, bounded owned logging, explicit child cleanup, no orphan sink, no cross-node control or installations, no synthetic success on loss of final confirmation. |

Each worker runs its listed test modules and affected existing suites.
A Join repeats W-49/W-50 storage and owner coverage. C and D Joins repeat
all prior wave tests, W-75/W-79, standalone tests/cli/test_kli_agentic_contract.py,
all tests/cli, tests/db and tests/vdr plus both offline docs validators.
Final regression additionally runs the entire approved isolated repository
suite with existing exclusions reported explicitly. Keep runtime demo holds.
Record OS, package versions, hashes, exact commands, pass/fail/skip counts,
negative controls and unresolved risks. Unsupported platform coverage
remains pending. No inferred passes. A design approval cannot substitute
for operator notes, implementation review or runtime evidence.
