# P9-A · Which KLI operations can a second interface safely use?

W-148 · Design audit only · 2026-12-27 · baseline `e613f0328276932ce896f02cddc9f5a8de32472d`
(Python 3.14.7, HIO 0.7.24, lmdb 3.0.0). No implementation, charter change,
dependency, deployment or release authority. The binding charter and ADR-001–014
with later operator rulings remain in force. This is the evidence for P9-B.

**Recommendation.** Start with a bounded local identifier list and a separate
read-only protocol projection in two processes. A line-oriented TUI can prove
reattachment without a listener. Keep active protocol work with its existing
owner. No background service is needed merely to wait for another signer.

## What the catalog promises

Coordinates below resolve at that commit. C = `src/keri/cli/`, S = C +
`services/`, T = `tests/cli/`, K = `src/keri/`. In both tables the command
excludes `kli`. Replace spaces with slashes and append `.py` under
C `commands/` for the adapter. The number in the second column locates its
entry, handler binding or refusal. Discovery instead cites C `kli.py`.

Reproduce statically with C `common/catalog.py:407–452`. Key the commands
in C `common/legacy-catalog.json` by path, overlay every unique
`commands/**/*.spec.json` by path, count leaves only. An isolated catalog.catalog() check matched all 110 paths, statuses and adapter
coordinates against these tables. All 43 sidecars
advertise human and JSON. Only `list` and `node run` add NDJSON. Discovery
and describe are inert even for legacy metadata. Execution separately checks
status, format, inputs and policy (C `kli.py:869–1004,1189–1213`,
`common/dispatching.py:142–171,191–229`). See T `test_kli_agentic_contract.py:599–662,950–1010`
and `common/test_upgraded_dispatch.py:353,427,544`.

### Upgraded leaves (43)

Service coordinates use I = S `identifiers.py`, L = `lifecycle.py`,
O = `operations.py`, A = `contacts.py`, V = `credentials.py`, N =
`node_runtime.py`, D = `node_daemon.py`, F = `node_custody.py`.
I/L/O/A/V construct typed operations where indicated. N/D/F have dedicated
entrypoints and ownership contracts. None of these labels grants UI authority.

For rows marked **plan**, dry-run previews exit 10. Machine execution needs
explicit yes or a matching token (missing approval 8). Keep the human differences
below confined to their original routes. Never inherit immediate human consent
from a display preference. Unsupported modes fail closed.

| Command | Entry | Service | Mode boundary and adapter responsibilities |
|---|---:|---|---|
| `aid` | 28 | I675 | Default namespace alias required. Missing alias is a typed miss. |
| `capabilities` | 869 | catalog | Inert descriptor enumeration, no service factory. |
| `contacts delete` | 47 | A502 | Plan. Human asks. Verify signed record, retain image. |
| `contacts find` | 57 | A376 | Field/value filter on stored contacts, no remote lookup. |
| `contacts get` | 138 | A316 | Resolve AID or exact alias. Reject ambiguity or invalid signature. |
| `contacts list` | 41 | A341 | Signed projection, invalid records by AID only. |
| `contacts rename` | 47 | A502 | Plan. Human immediate. Preserve other fields, existing signator. |
| `contacts replace` | 47 | A502 | Plan. Human immediate. Known prefix, alias-only replacement discards prior fields. |
| `escrow clear` | 92 | O410 | Plan. Human asks, force aliases yes. Fixed Baser set only, TEL risk warning. |
| `escrow list` | 66 | O304 | Selector over supported tables, no registry creation or proof of completion. |
| `event` | 41 | I715 | Local current accepted event. Output selectors render views of that event. |
| `incept` | 619 | L1630 | Plan on local subset. Merge file, config, proxy and endpoint options before gating. |
| `init` | 421 | L2635 | Plan on public local subset. Plain human has wider typed access, see below. |
| `interact` | 231 | L1630 | Plan on local subset. Gate endpoint and authentication inputs. |
| `list` | 35 | I640 | Projection, opaque pagination, NDJSON items and terminal record. |
| `node client provision` | 31 | F477 | Offline client manifest, expected AID, local effects. |
| `node init` | 32 | F477 | Role/address selection, protected enrollment output, creates pending custody. |
| `node mailbox deny` | 31 | F477 | Offline matched deny, local effect, H-29 remains. |
| `node mailbox revise` | 31 | F477 | Offline mailbox revision, irreversible effects possible. |
| `node observer revise` | 32 | F477 | Offline observer revision, no registrar capture. |
| `node provision` | 34 | F477 | Role-specific manifest. Maximum effects include TEL for registrar only. |
| `node registrar revise` | 32 | F477 | Offline registrar revision, optional protected capture. |
| `node run` | 49 | N138 | Foreground bounded startup, duration policy, NDJSON ready then terminal. |
| `node start` | 36 | D109 | Detached child startup handshake, no general job submission. |
| `node status` | 28 | D431 | Root-scoped generation probe, no wallet query. |
| `node stop` | 30 | D471 | Exact generation and explicit consent, no generic cancellation. |
| `notifications list` | 123 | O552 | Store-wide signed notices. Invalid by record ID only. |
| `notifications mark` | 48 | O701 | Plan. Human single immediate, all asks. Re-sign with existing signator. |
| `notifications rem` | 154 | O701 | Plan. Same human choices. Verify before Noter removal. |
| `oobi clean` | 85 | L633 | Plan. Human can select and confirm. Machine needs explicit OOBI. Queue only. |
| `oobi generate` | 42 | L301 | Stored endpoint formatting. Multiple identifiers require alias. |
| `passcode generate` | 28 | L210 | File publisher or human terminal exception, see below. |
| `rotate` | 354 | L1630 | Plan on local subset. Merge file and CLI, gate witness changes and proxy. |
| `salt` | 42 | L210 | Same destination and terminal gate as passcode generation. |
| `schema` | 869 | catalog | Inert canonical path lookup, no operation. |
| `sign` | 46 | L387 | Current local keys only, no groups or external identifiers. Reject preview before payload. |
| `status` | 34 | I699 | Local accepted public state. Unsupported records stay errors. |
| `time` | 20 | I582 | UTC value, no store. Reject secret flags. |
| `vc export` | 179 | V474 | Human bytes or machine base64. Files bind working directory, new 0600 only. No preview. |
| `vc registry list` | 41 | V146 | Read existing registry without Regery or protocol processing. |
| `vc schema import_` | 80 | V238 | Plan. Human immediate. Bound file to 1 MiB and validate before opening. |
| `verify` | 41 | L469 | Current-key indexed signatures individually, invalid exit 9. No historical or threshold verdict. |
| `version` | 25 | I599 | Software alone or selected store opened readonly. |

### Where a direct service call would change behavior

* C `commands/list.py:115–193` supplies environment defaults, checks secret
  slots, validates the descriptor, constructs the selector and controls terminal
  retries. C `commands/salt.py:45–82` permits raw generation only for interactive
  human input **and** output TTYs, otherwise requires a new file or exits 8.
  Do not expose the raw generator. C `commands/sign.py:46–52` and
  `commands/vc/export.py:159–192` refuse previews. Export files also require
  a bound directory. Never infer preview support from a flag or safety from
  read mutability (sign uses private keys).
* C `commands/incept.py:464–542,591–619,666–674`, `rotate.py:335–368`
  and `interact.py:214–236` select local v2 intent, including the default,
  after merge. Local plain human execution approves immediately. Witness,
  delegation, other versions, nonlocal options or stored state can take the
  legacy Doer continuation **only** in human mode without once, preview,
  yes or token. Otherwise refuse (2). Check L1263–1278,1630 and T
  `services/test_lifecycle.py:1067,1102,1108,1293,1352`. Preserve v1 reading.
  C `commands/init.py:8–26,421–549` stays typed even for human-only temp,
  v1, salt/seed or network work. These modes refuse machine/control paths.
* Preserve selection, public plan binding and revalidation under lease.
  See C `commands/escrow/clear.py:70–106`, `notifications/rem.py:95–154`,
  `vc/schema/import_.py:57–93`, T `services/test_operations.py:125–159,489–512`,
  `services/test_credentials.py:191–252`, `services/test_contacts.py:127–214`
  and `test_kli_agentic_contract.py:662–738,892–941`.
* Node admission is separate. C `common/catalog.py:309–405` and
  `common/node_custody_options.py:1292–1326,1390` restrict flags, consent,
  protected passcode input and borrowed enrollment/manifest/capture descriptors.
  Run and start admit only the closed witness, mailbox, watcher, registrar
  and observer roles (C `commands/node/run.py:5–21`). Keep every offline custody command out of generic forms. Capture is confined
  to registrar provision/revise. Never silently clear a pending fence (F93,
  186,253–312,477). See T `test_node_custody_contract.py:382–458`,
  `test_node_bulk_contract.py:172`, `test_node_run_contract.py:235` and
  `test_node_daemon_contract.py:271`.

### Legacy leaves (67)

All refuse machine execution (2). D in this legacy table means human legacy handler and
Doer path, including doified functions, subject to admission. It makes no
claim that the handler succeeds, is read-only or is safe to embed. X is
a human refusal too (T `commands/test_tier2_ipex.py:52–74`). C `kli.py:593–680,742–838` owns preflight, claims,
parser agreement and execution. C `common/runtime.py:322–343,378` and T
`common/test_runtime.py:564–600` qualify the final report's broad witness
hold. Preserve the narrow unbased exception only in its existing route.

| Command | Entry | Human path |
|---|---:|---|
| `challenge generate` | 17 | D |
| `challenge respond` | 20 | D |
| `challenge verify` | 29 | D |
| `clean` | 30 | D |
| `contacts add` | 22 | D |
| `contacts query` | 23 | D · missing both selectors returns empty list (51–57) |
| `decrypt` | 18 | D |
| `delegate confirm` | 32 | D |
| `delegate request` | 25 | D |
| `did generate` | 21 | D |
| `ends add` | 28 | D |
| `ends export` | 22 | D |
| `ends list` | 22 | D |
| `exn send` | 27 | D |
| `export` | 22 | D |
| `import_` | 23 | D |
| `introduce` | 18 | D |
| `ipex admit` | 29 | D |
| `ipex agree` | 24 | X · unsupported handler |
| `ipex apply` | 23 | X · unsupported handler |
| `ipex grant` | 30 | D |
| `ipex join` | 29 | D |
| `ipex list` | 33 | D |
| `ipex offer` | 24 | X · unsupported handler |
| `ipex spurn` | 28 | D |
| `kevers` | 25 | D |
| `local watch` | 24 | D |
| `location add` | 31 | D |
| `mailbox add` | 23 | D |
| `mailbox debug` | 24 | D |
| `mailbox list` | 22 | D |
| `mailbox update` | 20 | D |
| `migrate list` | 31 | D |
| `migrate run` | 32 | D |
| `migrate show` | 30 | D |
| `multisig continue_` | 74 | D · missing version with required mailbox poll refused (112–121) |
| `multisig demo` | 8 | X · held before handler |
| `multisig incept` | 71 | D |
| `multisig interact` | 50 | D |
| `multisig join` | 97 | D |
| `multisig notice` | 46 | D |
| `multisig rotate` | 64 | D |
| `multisig shell` | 17 | D |
| `multisig update` | 50 | D |
| `nonce` | 14 | D |
| `oobi resolve` | 21 | D |
| `passcode remove` | 20 | D · H-11 deferred |
| `passcode set` | 22 | D · H-11 deferred |
| `query` | 24 | D |
| `rename` | 21 | D |
| `rollback` | 25 | D · D-3 deferred |
| `saidify` | 18 | D |
| `ssh export` | 26 | D |
| `vc create` | 56 | D |
| `vc import_` | 67 | D |
| `vc list` | 29 | D |
| `vc registry incept` | 52 | D |
| `vc registry status` | 17 | D |
| `vc revoke` | 40 | D |
| `watcher add` | 23 | D |
| `watcher adjudicate` | 27 | D |
| `watcher list` | 22 | D |
| `witness authenticate` | 25 | D |
| `witness demo` | 28 | X · held before handler |
| `witness list` | 20 | D |
| `witness start` | 29 | Special runner. X with base or pre-existing unowned registry. Empty base and absent registry can proceed. |
| `witness submit` | 21 | D |

The existing hardening of multisig and credential Doers grants no typed
network route. T `commands/test_tier2_multisig.py:1472–1580` exercises
preflight refusal, timeout, interruption and recheck. Keep the network
coordination and delegation seams deferred. Do not adapt a handler by
redirecting stdout or wrapping its generator.

## Evidence a projection may report

Advisor verification W-148/Q1, board #6568, Synapse artifact
`W-148-phase9-protocol-state-audit.md`, sections A–G. The source checks
below narrow receipt, expiry and cursor claims to what a reader can prove.

A signed action stands alone. Correlate another action only by verified
protocol references in the authorized store. Keep four separate observations
in a view — protocol evidence, outbound transport, local execution and UI
attachment. A fact on one axis cannot settle another. No workflow rows,
copied event log, synthesized remote RPC, durable UI checkpoint or automatic
retry. The following coordinates use K and the repository test tree.

| Question and key | Durable local evidence and limit | Source and test witnesses |
|---|---|---|
| Which event at (AID, sn, SAID)? | Compare `kels.getLast` at the sequence with the expected digest and `evts` body by prefix/digest. Inspect applicable `sigs`, `wigs`, witness state and seals. Escrow can already have stored a body. Do not decide from body, tip, signature count or first-seen order alone. | `core/eventing.py:3665–3719,6225–6244`, T `services/test_identifiers_read.py:239–251`, T `commands/test_tier2_multisig.py:874–888` |
| Has this group event completed locally? | Match **both** Number and Diger within prefix-keyed `gpse` (partial signature processing), `gdee` (delegation), `gpwe` (witness processing). Check `cgms[(pre, Number(sn).qb64)]` against SAID and accepted event. Counselor can remove a prefix row before subsequent checks. Its witness branch can also need a volatile elected-member cue. | `app/grouping.py:87–105,135–192,194–255`, `tests/app/test_grouping.py:137–200`, T `commands/test_tier2_multisig.py:1034–1046` |
| Is delegation recorded? | Anchorer tracks `dpwe`, `dune`, `dpub` by delegated prefix and digest. Check exact delegator KEL seal, matching `aess` and local `cdel` at numeric sn with matching digest. Group followers may take the separate Counselor path. Publication and approval have distinct evidence. | `app/delegating.py:88–106,146–175,228–248`, `app/grouping.py:200–228`, `tests/app/test_delegating.py:30–44`, T `commands/test_tier2_multisig.py:1376–1436` |
| Was EXN X accepted here? | `epse/epsd` and `emse/emsd` carry pending partial-signature and missing-schema evidence with timing. Check `exns[X]`, SAID and verified attachments. Temporary `esigs` alone are insufficient. Follow `erpy` only as an index and validate the related message, route, prior and parties. IPEX grant, admit, spurn and credential verification are distinct facts. | `peer/exchanging.py:450–492,550–609,723–775,803–819,1269–1299`, `acdc/ipexing.py:521,933–982`, `tests/peer/test_exchanging.py:724,878,921,1158`, `tests/acdc/test_ipexing.py:155,669` |
| What registry state exists? | Match registry or credential TEL prefix, sequence and digest to accepted TEL body and controlling KEL anchor. In the vdr path distinguish `tpwe/tmse/tede` from `ctel`. The latter records local processing after queuing publication. Credential `cmse/ccrd` and verifier `mce/mse/mre` (chain/schema/registry), `saved` have separate meanings. Check current issuance/revocation evidence separately. Keep the v2 registry store’s sequence, body, anchor and head distinct from vdr tables. | `vdr/credentialing.py:780–849,961–993`, `vdr/verifying.py:694–765`, `acdc/registering.py:49–107`, `tests/vdr/test_credentialing.py:145,218,337`, `tests/vdr/test_verifying.py:90,182`, `tests/acdc/test_registering.py:14` |

### Cross-checks before a positive claim

* Baser `fons` maps event to first-seen ordinal. Cross-check with `fels`
  for accepted group inception. Keep nontransferable receipts (`rcts`),
  transferable receipts (`vrcs`) and indexed witness signatures (`wigs`)
  separate. K `db/basing.py:993–1008,1028,2057–2072` compares wigs to
  the current Kever threshold in fullyWitnessed. Do not apply that shortcut
  across witness changes or sum unrelated receipts. Counselor may require
  all witnesses even when threshold is lower. See K `core/eventing.py:3714`
  and `tests/core/test_escrow_v2.py:31,327,950`.
* In Reger resolve `tels` to `tvts` and check `ancs` against the actual
  accepted KEL event and seal. A stored credential body in `creds` is
  distinct from the verifier's `saved` index (K `vdr/eventing.py:2480–2519`).
* A witness Mailboxer can store and replay a topic (K
  `app/storing.py:164–200`, `tests/app/test_storing.py:17`). Retention
  policy is unknown. Controller polling may not yet have retrieved it.
  A verified reciprocal EXN proves only the action its signer attested.

### Loss and refusal are observable limits

* **Pending** requires a matching live escrow row. **Accepted** names the
  local evidence and its scope. A completion marker inconsistent with the
  accepted digest blocks the positive claim. A changed or ambiguous history
  requires review. Never switch forks in a reader.
* **Expired** needs positive expiry evidence for that exact record and the
  applicable clock rule. EXN replay can use elapsed time, an absolute
  deadline or a route override (`peer/exchanging.py:35–36,535–547,569–609,642–712`).
  The 10 s partial-signature and 20 s missing-schema defaults do not
  guarantee a purge time. KEL out-of-order and partial-signature defaults
  are 1200 and 3600 s (`core/eventing.py:4225–4226,6307,6432`).
  A purged record without retained reason is **unknown**. So are gaps,
  cleared escrows and unsupported correlations. A UI deadline ends a local
  attempt only.
* **Unsent** requires observed non-dispatch of a particular attempt, such as
  rejection before enqueue. **Delivered** requires evidence identifying the
  exact destination, layer and message. No end-recipient delivery claim is
  available from a local Poster cue. Its event and cue decks disappear on
  exit, and endpoint errors can skip a send (`app/forwarding.py:41–50,80–118,153–164`,
  `tests/app/test_forwarding.py:204,320`). After ambiguous handoff report
  unknown. A transport acknowledgement proves at most its own hop.
* Mailbox `tops` records topic position. Bytes can still be in Poller.msgs,
  director buffers or the parser when a process stops. A cursor can advance
  before acceptance. See `app/indirecting.py:1288,1320,1373,1420,1526,1628–1633`,
  `tests/app/test_indirecting.py:633–677` and T `commands/test_tier2_multisig.py:1398–1410`.
  Preserve the supplied-msgs limitation at line 1526. Lost cues, witness
  publication queues and local notices cannot be reconstructed as deliveries.
* **Blocked** names a known obstacle such as authorization, lease contention,
  missing prerequisite or a mismatched completion digest. Distinguish blocked
  observation from blocked processing. Do not leak store existence to a denied
  principal. A stale view must show its age and cannot authorize a write.

## Execution ownership and admission

ADR-001–004 preserve envelopes, discovery, protected input and approval.
ADR-005–010 govern budgets, service direction, packaged resources, physical
identity, routing and diagnostic sinks. ADR-011–014 isolate node roles and
offline custody. Apply the later decision records with each ADR. The Phase 8
final report sections 3A–C still apply, including inventory-only L1, held L2,
R1a no-go, H-29 root reopening and H-30 witness-changing recovery. Keep
public exposure, migration, recovery changes and held network commands out.

**Smallest common interface to evaluate in P9-B.** Place a versioned,
allowlisted admission function above S (ADR-006:29–43). Each adapter supplies
structured public input and its authenticated local context. Derive effective
permissions from the trusted local owner, authorized physical store, command,
mode and requested projection. A caller-provided role, path, capability
descriptor or token alone cannot grant access. Deny unknown versions, modes,
fields and resources before opening a store. Negotiate only supported views.
Keep argv, environment, TTY, formatting and exit mapping outside S. Enforce
shared validation, access, target and effect policy even on direct invocation.
Return typed values and fixed diagnostic codes, never parsed human output.
Library packages cannot import the CLI.

Keep credentials in a protected local channel per invocation. Never serialize
them into inputs for discovery, snapshots, prompts shared across clients,
tracebacks, telemetry or logs. Closed input fails without prompting. Defer
portable interactions. Any future mutation needs an authorized, scoped,
expiring choice bound to the exact plan and target, rechecked under exclusive
claims. One eligible answer wins atomically. Reject stale, duplicate or
conflicting answers. Disconnect, timeout and silence grant nothing. Reconcile
uncertain effects from evidence before any deliberate new action.

**One owner per operation.** Use S `runtime.py:155–228,294–358` with one
monotonic budget including lock wait, cancellation observation and bounded
HIO recurrence. Register before opening, drain nested Doers, close in reverse,
release claims last. Preserve recorded effects on failure. Cancellation is
cooperative. A blocked synchronous call cannot promise preemption. Main thread
owns signals, workers use cancellation tokens. Stop only the requesting view's
read and wait for outcome. No UI owns another process's exchange.

Use canonical installation claims in deterministic order (S
`locking.py:122–155`). I243–258,334–383 and S `storage.py:102–162` give
shared Keeper and Baser claims, protected passcode verification and noncreating
readonly opens. Bind the exact authorized selector and resolved targets,
recheck under lease and refuse drift or migration. No raw LMDB access by a UI,
second environment for the same path in one process, transaction or borrowed
view across refreshes. Serialize same-process requests. Independent readers
may share across processes. Return detached values after cleanup. Readonly
can touch LMDB reader locks. Do not promise immutable lock bytes or atomic
cross-store snapshots. Require cooperating writers, otherwise decline
consistency. See T `common/test_locking.py:60–86`,
`common/test_storage.py:143–219`, `common/test_runtime.py:206–344`,
`test_kli_agentic_contract.py:829–844`.

| Requirement | One-shot reads plus independent owner | Optional local HIO host |
|---|---|---|
| Pending evidence survives exit | Reopen authoritative stores after writer releases. No resident cost. | Same evidence. Residency adds no proof. |
| Continuous mailbox processing without a client | Requires an already authorized actor. Observation alone advances nothing. | Justified only if an owned graph must stay active through detach. |
| Writer holds lifetime lease | Report busy (6), mark stale, back off with a bounded refresh policy. | Only the authorized writer itself could project at a safe point. A competing host still gets busy. |
| Local execution survives UI exit | No guarantee. Interrupted or unknown work is never resubmitted. | Needs separate authority, authenticated local transport, limits, shutdown, crash reconciliation and secret lifetime design. |

Select one-shot for this proof. Revisit only for a demonstrated continuous
owner requirement. An optional host would need one graph per admitted resource
set, bounded queues, coalesced invalidations and full snapshot on gap or
restart. No durable operation engine. Never borrow a node's Keeper, lease,
listener or private `R/run/ctl-<gen>` socket. Preserve node lock and generation
checks through drain (S `node_coordination.py:876–898`, D385–471, T
`services/test_node_coordination.py:502–535`).

## Proposed proof and decision gates

| Reference adapter | Interaction and accessibility | Exposure and dependencies | Reproducible second client |
|---|---|---|---|
| Line-oriented TUI | Keyboard refresh, stable plain text, explicit stale/busy labels, no color dependency. Limited dense navigation. | Existing Python terminal I/O. Escape untrusted controls, no listener. | Separate PTY and process. Exercise resize, EOF, detach, reconnect and non-TTY refusal. |
| Local web | Rich parallel views and semantic controls. Requires browser focus and keyboard testing. | Origin, session, CSRF, script injection and listener controls need review even on loopback. | Browser plus server lifecycle, independent sessions and restart tests. |
| Desktop GUI | Native controls and assistive technologies if toolkit supports them. | Toolkit availability, packaging and UI thread integration need proof per platform. | Real display sessions and platform automation required. |

Prefer the TUI for the first proof because it adds no network boundary or
dependency and can be independently driven in a terminal. Exclude arbitrary
plugins, browser exposure and a general SDK. Require operator scope approval
before building even this adapter.

1. **Typed read.** Compare shell `kli list` with direct and TUI invocation of
   I640–673 using the same bounded ListRequest and projection. Match identity,
   order, pending groups, errors, warnings and pagination. C `commands/list.py:35–57`
   retains human, JSON and NDJSON rendering. T `services/test_identifiers_read.py:179,239–309`
   covers the cursor. It orders records only. It cannot resume notifications
   or guarantee a stable inventory during writes. Limit bounds output, while
   I651–659 materializes records. Keep fixtures small and measure refresh cost.
2. **Observation only.** Pin one nondelegated, unwitnessed multisig inception
   by authorized store, group AID, sn 0 and SAID. Reuse the real signing and
   escrow sequence in `tests/app/test_grouping.py:137–200`. That vector uses
   v1. Require a v2 fixture before acceptance and retain v1 reading. T
   `commands/test_tier2_multisig.py:874–888,1376–1410` provides digest checks
   and versioned precedent, not a dual-client test. No multisig mutation
   becomes available through the proposed interface.
3. **Independent clients.** Before imports isolate HOME, TMPDIR and all store
   heads in verified scratch space, with an external unchanged-home canary.
   Have the fixture owner establish genuine partial signatures and Counselor
   escrow under exclusive claims, close and release. Attach a shell inspection
   session and a separate TUI via the proposed projection. Verify matching
   pending evidence. Detach one. The independent writer reacquires, rechecks
   the target, parses the second member's independently signed event and drives
   Kevery and Counselor escrows, then closes and releases. No synthetic
   completion pins. Have the survivor observe contention during the write and
   matching KEL, body, first-seen index and cgms after release. Restart the other client cold
   and compare the same evidence. Repeat with the opposite client detached.
4. **Resync.** Each authorized refresh replaces the whole projection. Use
   one outstanding read per view, discard stale generations and reauthorize
   on reconnect. No incremental stream or persistent cursor. A failed refresh
   cannot manufacture progress. Drop sensitive views on revocation. Only
   protocol-state continuity is claimed, with gaps during exclusive ownership.
5. **Negative gate.** Exercise wrong digest, missing body, stale or cleared
   escrow, duplicate signed evidence, held lease, unavailable network, denied
   selector, incompatible versions, closed stdin, timeout, cancellation,
   crash and secret sentinels. Assert no signing, enqueue, store repair,
   mutation or leaked handles by readers. Verify unchanged flags, envelopes
   and exits, including no machine fallback. Run real PTY and shell clients
   plus regression suites in independent clean review at the integrated SHA.

These are proposed acceptance tests. Existing unit and command coordinates
establish components only. P9-B still needs an exact scope amendment,
reviewed contracts, owner assignments and operator decisions before execution.
