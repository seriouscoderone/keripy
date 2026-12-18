# Work Packet — W-19/P2-T1-reads: Tier-1 inspection and keystate retrieval

- **Status:** preparation packet; not an implementation claim or activation.
- **Objective / Phase:** Phase2 — migrate `status`, `list`, `aid`, `event`, `kevers`, `version`, `time` to typed services and truthful descriptors.
- **Owner Role / Member:** dev-commands; **Reviewer:** reviewer-adversarial.
- **Dependencies:** approved W-18 `1b76401da9a3debf4d434edf874d12fa6c46a722`; independently accepted W-7 and the separately assigned core execution-dispatch handoff described below. Supervisor supplies their native IDs, exact SHAs and interpreter before claim.
- **Applicable ADRs:** [ADR-001](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-001-envelope-and-exit-codes.md), [ADR-002](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-002-schema-introspection.md), [ADR-003](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-003-secret-hygiene.md), [ADR-004](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-004-dry-run-and-confirm.md), [ADR-005](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-005-hio-timeouts-and-lmdb-locking.md), [ADR-006](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-006-command-service-boundary.md), [ADR-007](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-007-cli-resource-packaging.md), [ADR-008](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-008-persistent-resource-identity.md).
- **Worktree & Base Revision:** `/Users/seriouscoderone/code/KERI/keripy-wt-commands`, branch `feat/kli-commands-upgrade`; Supervisor integrates the accepted Phase1/core-handoff tips before activation. Known accepted P2 predecessor is `d8ba23da2922ae063ada88dfb1d09c0a5f1034bc`, not an adequate substitute for accepted W-7.
- **Evidence pins:** library source `c8c1870c60744d505eba82602c83cb4796085f31`; bible `71fca938cd39c9af61bc3b0e51095351b85493ed`; Python3.14.7 / hio0.7.21 / lmdb2.3.0. Source findings below are not runtime acceptance.

## Scope & Ownership

Brace sets enumerate exact files, not directory-wide grants. All implementation paths below are in the commands worktree:

- `/Users/seriouscoderone/code/KERI/keripy-wt-commands/src/keri/cli/commands/{status,list,aid,event,kevers,version,time}.py`.
- The seven adjacent `/Users/seriouscoderone/code/KERI/keripy-wt-commands/src/keri/cli/commands/{status,list,aid,event,kevers,version,time}.spec.json` files.
- `/Users/seriouscoderone/code/KERI/keripy-wt-commands/src/keri/cli/services/identifiers.py` for these inspection/retrieval operations and their operation-specific frozen request types only.
- `/Users/seriouscoderone/code/KERI/keripy-wt-commands/tests/cli/commands/{test_status,test_list,test_aid,test_event,test_kevers,test_version,test_time}.py`.
- `/Users/seriouscoderone/code/KERI/keripy-wt-commands/tests/cli/services/test_identifiers_read.py`.

The mutation packet owns `services/lifecycle.py` and entirely different leaves/tests. Neither packet owns `kli.py`, `common/*`, catalog seeds, shared `services/{types,runtime,storage,locking,secrets,planning}.py`, package `__init__.py` files, packaging, contract schemas, existing aggregate tests, or `src/keri/{core,db,app,vdr,peer}/`. New fixtures are generated under scratch by the named tests; tracked fixture additions need explicit allocation.

**Allowed interface changes:** operation-specific immutable request/result projections in `identifiers.py`, returning the existing `Operation`/`ServiceOutcome` contracts. Services have no argparse/Namespace/env/config/prompt/stream/catalog/common/commands dependency. CLI leaves resolve input and render. No live Habery, kever, transaction or iterator escapes its session. No dynamic handler reference is serialized into a sidecar.

**Explicit non-goals:** no mutation repair, migration, protocol rewriting, new library hook, registry-family substitution, parallel journal, process service, dependency or out-of-scope repository analysis. `kevers` is an exception to the informal “reads” label: its baseline behavior includes network and cache writes, as specified below.

## Infrastructure admission and frozen APIs

Claim only a Supervisor-created implementation item after W-7 exact-SHA approval and the core handoff. W-19 approval does not activate dev-commands.

At accepted d8, [main:872–875](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/kli.py:872) refuses machine execution. W-7 reopens routing only for discovery. Core confirmed in board1343 that a migrated-leaf machine route is **not** in W-7. Supervisor board1344 allocates the [P1-upgraded-dispatch bridge packet](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/work-packets/Phase2/P1-upgraded-dispatch.md) to core first. It must supply lazy upgraded execution, token-aware strict parsing/normalization/validation, public outcome/error rendering and the exact adapter/factory callable contract before this packet is claimable. It must avoid eager sibling imports; changing root/group package initializers belongs to that core item. Core also owns any central fixed-error-template additions and the aggregate tests that temporarily assert exactly97 legacy plus2 upgraded. Do not edit or skip those tests from this packet. A sidecar alone cannot enable machine execution.

Consume the accepted interfaces, with no signature changes:

```python
begin_budget(policy: RunPolicy) -> ExecutionBudget
execute(operation: Operation, *, policy: RunPolicy, budget=None) -> ServiceOutcome
plan(operation: Operation, *, session: ReadSession) -> PublicPlan
confirmation_token(plan: PublicPlan) -> str
```

At d8, `Operation(request, access, factory, finish, planner=None)` is side-effect free; `request` subclasses `OperationRequest`; `factory(scope)` is lazy; `scope.own(resource, closer="close")` registers resources and `scope.record(outcome)` records the first terminal outcome. `AccessProfile`/`ResourceClaim` declare the complete physical graph. The four P1 policy/outcome types stay frozen. Verify final W-7 planning/catalog signatures against its accepted SHA rather than its live working tree. Pure local reads need no HIO/network graph even if represented by the shared execution contract.

## Baseline evidence and selected behavior

All leaf locators below point into the arch tree containing the pinned library/command baseline.

| Leaf | Audited source | Required migration boundary |
|---|---|---|
| status | [status.py:44–65](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/status.py:44): writable Habery, alias prompt, verbose history, swallowed error | Read actual accepted public state; missing alias/resource is a typed failure, never dereference-and-print success. Preserve the tested human layout. |
| list | [list.py:22–43](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/list.py:22): ignored verbose option and writable habitat load | Implement B7's verbose behavior with explicit public fields. Retain exact local habitat/accepted-versus-pending semantics; raw stored rows alone are not loaded habitats. |
| aid | [aid.py:43–51](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/aid.py:43): missing alias prints then continues | Resolve the default alias namespace to the authoritative AID; aliases remain display/selection inputs, not identity authority. |
| event | [event.py:52–81](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/event.py:52): invalid alias crash and generator return failure | Fix B6/B8. Read the current accepted event via state/digest; preserve original bytes and protocol version. Existing raw mode is body-only, not a signed-message export. No historical selector is introduced implicitly. |
| kevers | [kevers.py:45–68](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/kevers.py:45): Habery plus MailboxDirector in both modes; poll adds waiting | Preserve existing retrieval intent. Both baseline modes may use network/cache writes; a local-state projection is not a replacement for either. Use network-coord effects, complete claims and independent ownership for the reached mailbox graph. Do not add a local-only flag or change defaults under this packet. |
| version | [version.py:33–37](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/version.py:33): package version; selected name also opens a database | Package-only output opens nothing. Store-version selection reads the actual public database version; environment-selected name is resolved only during execution and never enters discovery defaults. Buffer machine success until all requested observations succeed. |
| time | [time.py:26](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/time.py:26), [nowIso8601:210](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/help/helping.py:210) | Return UTC time through the typed result; no keystore, secret or lease is invented. |

B9 common display typo/color and B10 common config ownership were handled by Phase1; consume those accepted fixes. Leaf error/verbose fixes do not reopen the common modules. The baseline aggregate [status snapshot:230–248](/Users/seriouscoderone/code/KERI/keripy-wt-arch/tests/cli/test_kli_commands.py:230) is a compatibility constraint, not a file grant.

Public data routes include [Baser tables:993–1057](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/db/basing.py:993) (`names`, `habs`, `states`, `evts`, `wigs`, `aess`) and existing public get/iteration APIs. [Habery.loadHabs:321–359](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/habbing.py:321) treats member/signing/group records specially; [habByName:806–809](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/habbing.py:806) shows alias resolution. Cover supported record variants explicitly, including pending groups; unsupported/corrupt state fails without repair. Do not copy private initialization or silently present a partial raw table as the complete loaded identifier inventory.

History [clonePreIter:1762–1787](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/db/basing.py:1762) can skip missing/serialization failures. Verify selected accepted anchors/sequence coverage before claiming a complete history; iterator exhaustion alone is insufficient. A missing event referenced by accepted state is an invalid-state failure, not an empty successful history.

## Readonly and network gates

[ADR-005:156–185](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-005-hio-timeouts-and-lmdb-locking.md:156) permits supported direct public-store inspection, including an unencrypted store, without constructing Habery/Manager. It does **not** authorize unencrypted Habery setup, which rewrites salt. Accepted `ReadSession.open` uses closed construction, a verified existing path and `reopen(readonly=True, reuse=True)`; it is stable-path-only. Missing/migrating/orphaned/incompatible state never triggers writable retry, repair, config initialization or new directories for convenience. Full race-safe/no-create coverage remains LC-RO and needs a separate human-approved library item. Do not falsely advertise that stronger guarantee.

Prefer one Baser observation when sufficient. Multi-store coherent views use the accepted shared physical claims and original budget; a transaction-ID comparison alone cannot detect an inter-store writer pause. Normal `lock.mdb` reader coordination is reported separately from `data.mdb` mutation; never use `lock=False`. Preserve H12 and accepted input/source admission for any selected credentials; a public projection is not permission to silently change tested human authentication behavior.

`kevers` MailboxDirector [543–578](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/indirecting.py:543) includes polling/parsing/escrows; topic cursors persist at [839](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/indirecting.py:839). This graph cannot use a read-only profile. Q1 confirms it ingests **all local mailboxes across seven topics**, not a witness query for the selected prefix. --poll adds five seconds; the leaf then removes the director and returns. Even without --poll, director entry may have network/write effects. Preserve those semantics unless human selects a concrete change. The resulting prefix state is a **local snapshot**, not evidence of a completed remote query or fresh remote state. A finite window ending says only that the window ended. `--once` unmet requested work is pending/5, timeout is7, interruption130; neither a doer nor an empty queue manufactures completion. If no supported pure/owned graph meets that contract, keep this leaf legacy and record the exact coordination/library follow-up; do not silently substitute a local-only command or introduce a new global hold. The other six eligible migrations need not wait for a separately gated kevers mode.

Any migrated writable kevers path also inherits the mutation packet's **open-time signator/orphan and pre-writable-consent gates**. A missing `hbys[SIGNER]` must not silently create another AID/key/KEL before the admitted intent is executed; unsupported existing state fails planning before writable setup. Mailbox ingest must declare its full selectable effect/resource union, not just the printed prefix's Baser row. No local-snapshot test or CLI quarantine clears those gates. A pure local service projection may be tested independently, but replacing either current CLI mode with it still needs the concrete compatibility decision above.

## Deliverables and metadata

Deliver an exact implementation SHA, the seven leaf/sidecar pairs only where their advertised modes actually pass, the identifiers service, and the named focused tests. Preserve legacy entries for unresolved leaves; partial packet delivery must enumerate them, not claim all Tier-1 coverage. Each new sidecar overrides its own seed path without shared-registry edits, preserves path/underscore spelling and group help, and declares actual input/result/item schemas, formats, effects, protocol reads/emits, exit codes and implemented features.

Normalized public results allow only the selected command data: resolved AID/alias display, accepted SN/SAID/current public state and requested receipt/history observations; current event body/seal representations; package/store version; or UTC time. Unrevealed next public keys, Keeper private rows, unlock credentials and arbitrary configuration contents are excluded. Schema and adapter must agree exactly. Existing raw/JSON event options keep their human meaning; machine output always uses the frozen envelope, never raw text before/after it.

Projection applies to command data, retaining envelope/error/identity fields. Collections use a deterministic public order and explicit implemented bounds/cursors; unsupported projection/pagination is usage2, never ignored. Truncated results carry a non-null cursor; complete results null. NDJSON requires a real item schema and exactly one terminal envelope with correct sequence/status. No NDJSON claim follows merely from printing rows. New limits must not silently change tested human defaults; a breaking change needs the concrete human compatibility decision.

## Observable Acceptance Criteria

1. Each advertised mode is callable directly with frozen typed input and through the accepted core adapter. Discovery/describe imports no handler, store, input or scheduler. Direct services import no CLI presentation/common modules and emit neither stream on success or failure; unavoidable library prints remain LC-DIAG gated.
2. Missing alias/prefix/store, damaged accepted-state references and unsupported record variants produce fixed typed categories with exact process/envelope agreement. B6/B8 paths cannot silently return0; B7 verbose is tested. Explicit help remains text/0. Existing protected human snapshots and the full CLI suite pass without unauthorized test edits.
3. Local views run with network/normal Habery constructors poisoned. Real encrypted and unencrypted scratch stores demonstrate supported direct reads; data/named-DB snapshots and directory listings remain unchanged. Missing/migration/orphan/readonly failure cases create no fixture data, repair nothing and never open writable. State the LC-RO race limit separately.
4. Cover normal/default aliases, invalid names, member/signing records, accepted and pending groups, current event bytes/version/body-only raw semantics, verbose history gaps, and explicit store-version selection. Do not equate an unknown record with a missing alias or omit it silently.
5. Selected credentials obey accepted source precedence, framing, file/fd safety, redaction and H12. Closed stdin/noninteractive never prompts. One budget/cancellation token begins before input and lasts through resource/lease finalization; direct and worker callers retain their documented observer behavior.
6. Actual kevers network tests isolate all cache/store roots and sockets/endpoints. Prove the declared goal, pending/timeout/interrupt observations, signator/orphan refusal before writable setup, complete ingress effect/claim union and independent close of all mailbox/Habery resources. Pure local API tests do not count as kevers network acceptance. Library diagnostic impurity, missing safe transition or unsupported closure remains an explicit gate.
7. Shared reads and concurrent cooperating writers use the accepted canonical identities/claims; readers never acquire an unnecessary exclusive writer lease. Alias/root aliases do not select different lock inodes. Returned data contains no closed-session object or deferred writer. Cleanup failure preserves primary failure and actual effect observations.
8. Validate every advertised descriptor against frozen schemas and semantic checks, recompute full catalog revision, and run installed-wheel cold parity for the changed sidecars. Existing97 paths remain; only actually migrated leaves change status. Core owns changed aggregate assertions.

## Adversarial Verification Focus (T1–T9)

| Check | Required evidence |
|---|---|
| T1 | JSON/error purity; NDJSON sequencing; no ANSI; selected event raw compatibility stays at the human adapter. |
| T2 | Closed stdin, poisoned prompts, missing inputs and group/missing alias paths terminate with exact categories. |
| T3 | Original budget across read/lease/network/finalization; cancellation and cached-versus-remote completion are honest. |
| T4 | Real readonly data snapshots and no creating/repair fallback. This packet has no domain mutation preview; unsupported dry-run fails2. |
| T5 | Secret sentinels across argv/env/file/fd/debug/discovery and public projections; no unrevealed next keys. |
| T6 | Concurrent public reads/cooperating writes, complete kevers exclusive claims, alternate/canonical identities and close errors. |
| T7 | Exact flags/arity/duplicates, schema-normalized input, metadata-only describe and honest coverage/cursors. |
| T8 | Exact allowlist, one-way imports, focused tests plus full CLI and installed-resource parity. |
| T9 | Original accepted event bytes/v1 reads/v2 reporting, public AID authority, no claimed remote state from cache or receipts counted as publication proof. |

Run the named focused tests, then the complete `/Users/seriouscoderone/code/KERI/keripy-wt-commands/tests/cli/` suite using the Supervisor-approved Python3.14 environment. All real-store tests force **primary and alternate** Keeper/Baser/Reger/config/noter/mailbox heads, custom paths, HOME and outputs under scratch before constructing anything. HOME alone is insufficient. No live stores, production endpoints or remote publish are needed.

## Consultation & Escalation Triggers

Consult advisor-keri for record-kind/public-read completeness, kevers goals/ownership, protocol versions, readonly lifecycle or diagnostic uncertainty. [W-19/Q1 request](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/work-packets/Phase2/W-19-Q1-request.md), [Q1 response](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/work-packets/Phase2/W-19-Q1-response.md), [W-3/Q2](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-3-Q2-response.md) and [W-3/Q3](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-3-Q3-response.md) constrain this design. Q1's “version: no store” row applies to package-only output; the explicit selected-database branch in version.py:35–37 remains in scope as the source table above records. Missing group-member state is unsupported, not a false unanchored status. Orphan Baser habitats fail readonly-write-attempt without repair.

Route shared infrastructure/test/template gaps to a native dev-core handoff. Human-reserved library hooks (LC-RO/LC-CLOSE/LC-DIAG), breaking tested human behavior and dependencies require concrete separate approval through Supervisor. PKG-ENTRY H4 remains a separate packaging decision, not a read prerequisite or permission to edit setup.py. Preserve ChoiceX's three holds and human800 H1/H2; this packet neither extends nor removes them. W-12 stays parked.

## Budget & Stopping Conditions

One active implementation item per developer; claim before edits; at most two correction cycles before Supervisor/Architect/Reviewer re-evaluation. Native work tracks incomplete modes and core/library follow-ups. A gated mode is not a completed charter goal. Submit an exact clean SHA and reproducible evidence for independent review; no self-approval, main edit, merge or push. Scope is weboftrust/keri-foundation only.
