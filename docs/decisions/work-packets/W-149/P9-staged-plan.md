# P9-C through P9-F · Proposed packets and fitness gates

No active implementation assignment. Require independent ADR-015 review,
operator approval of the exact package, reconciled charters and supervisor
creation of native work items. The supervisor and reviewer agree the isolated
runner and gate commands before assignment. Record exact parents and
results in Synapse. Never push or merge under this proposal.

All paths below are relative to the target keripy checkout. C means
`src/keri/cli/`, T means `tests/cli/`. Only the listed files belong to a
packet. All are additions except C `commands/list.py`. Preserve the
e613f032 baseline, ADR-001–015 constraints and all P9-A holds. No setup,
core, database, common CLI or charter changes. One active implementation
per developer, at most two review correction cycles. Each packet requires
independent reviewer-adversarial approval of its exact SHA. The architect
reviews contract changes. A mismatch stops dependent work.

## C · dev-core · common admission and list

**Target.** Remove the adapter's exclusive ownership of list execution.
Implement ADR-015 negotiation, immutable descriptors, capability and type
checks, target binding, budget and single dispatch. Preserve the CLI adapter
and all old input and output contracts.

**Ownership and deliverable.** C `gateway.py`, C `commands/list.py`,
T `test_p9_gateway.py`. The generic gateway owns a closed table. C ships
list only. Use deferred annotations for the D request type. Reserve one explicit first-party import for D, activated only
when its module is present. During C, absence of that exact module disables
only group. Never swallow a transitive import error or accept caller
registration. At integration require both. Keep discovery inert using
constant field metadata. No arbitrary imports or command callbacks.

**Acceptance.** Gates 1–3, 5 and 7 for list. Compare typed, shell and
headless behavior on the same fixtures. Deny a forged operation field and
unsupported versions before service creation. Verify one execution per
attempt including legacy prompt retries on the original budget. Preserve
discovery and lazy imports. Report any unavoidable need to edit a service
before proceeding.

## D · dev-commands with advisor-keri · group observation

**Target.** After approved C, project a single local v2 group inception
without loading a legacy Doer or attempting protocol progress.

**Ownership and deliverable.** C `services/group_observation.py` owns
GroupRequest and group_operation. C `group_capability.py` supplies the
fixed descriptor and lazy binding consumed by C. T `p9_fixture.py` owns
the isolated real writer and orchestration barriers. T
`test_p9_group_observation.py` covers every ADR-015 state and refusal.
Expose a test-only fixture API for E to create independent member stores,
return public target coordinates, pause under writer claims, release and
inspect accepted evidence. No test socket or fixture hook in runtime code.

**Acceptance.** Gates 1, 2, 4 (writer prerequisite only), 5 and 7. Prove
the exact v2 exchange below before E. In a separate fixture stop after
Kevery acceptance and Counselor.processPartialSignedEscrow, verify matching
gpwe and no cgms, close and release. Require accepted/local_kel with
completion unknown. Test a mismatching digest as conflict. Never require
a fixed tick count. Show that readonly opens work while
the group is pending and on cold reopen. Test missing and contradictory
rows separately from the positive fixture. A v1-only vector, fabricated
completion or required repair blocks the packet.

## E · dev-core · shell and terminal proof

**Target.** After approved C and D, exercise two independent presentations
with no shared process state. C `observe.py` and C `terminal.py` are the
only adapter additions. T `test_p9_clients.py` owns PTY, subprocess and
reconnect tests. `docs/kli-presentation-proof.md` documents invocation,
human walkthrough, trust boundary, limitations and rollback.

**Acceptance.** All gates 1–7. Test installed module entry, non-TTY and
redirected paths, EOF, interrupt, malformed input, expired budget, missing
credentials, stale views, denied capability and no network. Demonstrate
keyboard-only operation with redacted terminal transcript. Expose no new
kli leaf or machine format. Optional features remain unavailable.

## F · reviewer-adversarial · independent candidate gate

**Target.** After C–E approvals, supervisor identifies the exact clean
candidate containing all approved changes. Prefer a linear chain of reviewed
parents. Any integration action needs separate authority. No repository
file ownership. Reviewer writes only a Synapse evidence artifact and
reports findings to supervisor. No self-approval of fixes.

**Acceptance.** Rerun gates 1–8 on an independent clean export or worktree.
Compare installed packages and source against the pinned baseline. Record
full SHA, parent chain, diff, environment, commands, exit codes, per-gate
evidence, canary and limitations. For each finding give severity, violated
invariant, source coordinate, reproduction, remedy and disposition. Route
fixes back to owners. A changed candidate invalidates affected approvals.

## Eight measurable fitness gates

1. **Boundaries.** Static import scan and import traps show zero reverse
   library imports of the CLI, zero S imports of adapters, gateway, terminal,
   catalog or output helpers. Execute both capabilities with no UI module,
   TTY, network, stdin read or process output. Count exactly one operation
   factory per admitted sample and zero for denied requests.
2. **Contracts.** Compare both stable IDs, closed fields, defaults and
   required constraints with table-driven good and bad vectors. Test empty,
   duplicate, boolean, incompatible and overlapping version offers. Unknown
   view hints fall back to text. Wrong operation, extra fields, mismatched
   store, disabled mutation and interaction answers fail closed. Compare
   normalized direct and adapter values, observations and failure codes.
   Validate group records against the four state/reason pairs. No IPC claimed.
3. **Shell parity.** Run identical fixture scripts under e613f032 and
   candidate. Diff stdout, stderr and status for help, list human, JSON,
   NDJSON, fields, paging, environment precedence, closed input, expired
   budget and errors. Normalize only documented nondeterminism and retain
   raw redacted evidence. Require zero unapproved changes. Compare all 110
   descriptor paths and revisions. Verify packaging from wheel and sdist.
4. **Real clients.** Execute the choreography below with both detach orders
   and independent OS PIDs. Require matching pending and complete identities,
   one accepted inception, zero reader writes or external sends and zero
   repeated writer actions. Attach only to the same protocol target. No
   shared job or interaction is being transferred.
5. **Concurrency and recovery.** Force exclusive overlap with a barrier,
   observe exit 6 on a separate shell probe and busy in the TUI, release
   and resample. Test simultaneous readers, duplicate refresh, changed
   target, stale generation, timeout 7, interrupt 130 before and during
   recurrence, EOF and process kill. Distinguish terminal success that won
   a cancellation race. Verify cleanup, fresh reopen, no retained lease,
   no implicit retry and no false completion on missing escrow. No concurrent
   answer or host recovery claim. Verify those capabilities are absent.
6. **UX and performance.** Walk help → list → next → group → refresh →
   quit using keyboard only, narrow and resized terminals, no ANSI and
   adversarial labels. Verify full selectable identity, visible freshness,
   busy and corrective guidance. Record environment, fixture size, count,
   median and maximum startup, first result, refresh, reconnect and render
   latency over ten runs. Compare list to baseline, measure refresh rate,
   peak memory, open FDs and outstanding reads under 60 samples. Require
   one outstanding read, no accumulating handles and enforcement of sample
   and page limits. Report regressions to operator without invented latency
   thresholds. Record human walkthrough separately if available.
7. **Security and data.** Try wrong credentials, missing FD, path aliases,
   traversal, target replacement, node roots, unauthorized target, injected
   control characters and invalid records. Check secret sentinels absent
   from output, repr, exceptions, trace and logs. Check data.mdb digests,
   index values, lock identity and permissions across quiescent read-only
   windows. Allow normal reader slot changes only. Audit no new listener,
   child service, journal, dependency or migration. Reopen unchanged stores
   with the baseline after client shutdown. Never restore a live store.
8. **Exact integration.** Independent reviewer records G1–G7 and regression
   results on the same full SHA and installed artifacts. Include failed,
   skipped, environment-blocked and NOT TESTED cases explicitly. No silent
   deselection, no approval by absence. Any exception needs exact scope,
   operator decision, owner, risk, mitigation and review trigger. Supervisor
   reports evidence, no release action.

### G4 reproducible choreography

Use T `p9_fixture.py` to adapt the real member signatures in
`tests/app/test_grouping.py:137–200` to explicit v2 and test v2 partial
signature handling per `tests/core/test_escrow_v2.py:31`. The original
group vector is v1. The explicit 2.0 variant in
`tests/cli/commands/test_tier2_multisig.py:1242–1271,1375–1395` is
delegated and cannot establish this nondelegated path. Treat this exact
proof as new coverage. Use Vrsn_2_0 and Kinds.json consistently for every
member, group and Counselor, with matching v2 framing and Parser version.
Inject signed inception bytes directly, without an EXN wrapper. Verify
decoded version, kind, identical inception body and distinct signer indices.
Fail on mixed versions or serialization.
Create independent disposable member wallets and exchange verified member
KELs. Select a two-of-three threshold without witnesses or delegation.
Acquire the complete writer claim set before opening any writable store.
Have member one start Counselor on the partially signed group inception.
Record public pre, sn 0 and SAID, verify committed matching gpse, close
writer and release. No hand-inserted rows on the positive path.

Start the shell module with finite repeated samples and a real terminal
module in its own PTY. Synchronize on parsed shell results and observed
terminal lines, never sleep as a readiness test. Show matching pending
before detaching A. Kill A in one run and cleanly detach in the other.
Keep B alive. Independently sign the identical event as member two. Under
reacquired exclusive claims recheck the frozen target, feed that signature
through the v2 Parser and Kevery, then drive the existing Kevery and
Counselor escrow machinery with bounded HIO. Require matching cgms,
accepted body, KEL and both first-seen links with gpse and gpwe cleared
before normal writer release. On deadline fail the proof and clean up.
Drain, close and release.
Require B to observe completion and reattach A in a new process with no
cached state. Compare both with direct Baser evidence and verify no extra
KEL event or signer action. Repeat on fresh fixtures reversing the roles.

For deterministic shell survival, suspend its process between completed
samples at the output barrier while the writer holds the lease, then
resume after release. Capture the shell PID, coordinate via the fixture
harness and check the same PID emits the next successful sample. Verify no lock is held at the barrier. Always resume
or reap children in teardown. Exercise forced contention separately in G5
because the shell exits on a failed sample. A job owner surviving UI exit,
portable prompts, live network polling and browser or GUI clients are
outside this proof.

### Proposed verification commands

Run only after authorization under the established W-68 canary and W-146
isolation procedure. For every child, before application imports, require
a fresh scratch HOME, TMPDIR and store heads, verified effective paths and
a guard against any real-home access. Fail before running if isolation
cannot be established. Use the pinned interpreter in a clean environment
with imports verified against the selected revision. Keep baseline and
candidate stores physically separate. Run only the applicable new files
until F. These commands are the inner steps of that guarded runner.

```sh
python -m pytest -q tests/cli/test_p9_gateway.py
python -m pytest -q tests/cli/test_p9_group_observation.py
python -m pytest -q tests/cli/test_p9_clients.py
python -m pytest -q tests/cli
python -m pytest -q tests/cli/test_packaged_entrypoints.py tests/cli/common/test_packaged_catalog.py tests/cli/common/test_upgraded_dispatch.py
python -m pytest -q tests/acdc
python -m pytest -q tests/app --ignore=tests/app/test_agenting.py
python -m pytest -q tests/app/test_agenting.py
python -m pytest -q tests/db tests/core tests/vdr tests/vc tests/peer
python -m pytest -q tests/tools
python -I -B docs/decisions/validate_contracts.py
python -I -B docs/decisions/validate_safety_contracts.py
```

Use separate guarded partitions and the existing 600 s watchdog for
test_agenting.py. Check port availability, leave existing services alone
and report collisions. A Phase 8 exception is evidence for comparison
only. Verify entry modules from the installed wheel outside the source
tree, repeat from rebuilt sdist and capture the independent reviewer’s
actual commands. No result is asserted by this plan.
