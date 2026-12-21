# ADR-009: Repair operational registry and witness routing before admission

- **Status:** Proposed draft; not ready for implementation or human approval.
- **Date:** 2026-12-17
- **Author:** architect
- **Reviewer:** reviewer-adversarial; independent exact-SHA review pending.
- **Human Approval Required:** Yes: witness library/default-path changes, transition refusals and any additional repair scope. Existing Decision B is already approved.
- **Related Work Items:** W-12; W-13 independently reviews the escrow packet. W-10/W-6 remain held.
- **Advisory Memos:** [W-12/Q1](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-12-Q1-response.md), [W-12/Q2](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-12-Q2-response.md), [W-12/Q3](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-12-Q3-response.md), [W-12/Q4](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-12-Q4-response.md). All answered; [scope re-evaluation](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-12-scope-reevaluation.md) now blocks finalization.

## Context and authority

Human board487/488 selected Option 2, repair operational commands first. This is
direction to prepare the repair scope. It does not approve arbitrary library or
data changes. [The operator requirements](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-12-operator-requirements.md)
preserve the exact later response, board516, without completing its clipped last
word. Board525/528 prohibit another clarification popup now.

The source baseline is `c8c1870c60744d505eba82602c83cb4796085f31`, with Python
3.14.7, hio 0.7.21 and lmdb 2.3.0. This work changes documentation only.
Compatibility analysis is restricted to keripy and weboftrust/keri-foundation
projects. No deployment inventory is inferred from source call sites.

[Q4's addendum](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-12-Q4-addendum.md)
takes precedence over the unchanged Q4 snapshot: the pending-event hazard is a
recoverable silent stall, and post-open path checking is withdrawn as an admission
solution. An exact-path library hook remains required. The advisor now prefers
investigating dedicated witness storage, with every data-bearing witness needing
transition and `kli migrate`/inspection coverage. That advice is not scope approval.

| Source | Present behavior and consequence |
| --- | --- |
| [escrow/list.py:50](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/escrow/list.py:50) | Opens a separate Reger with the Habery name but no base, and does not close it. Based escrow inspection can select the wrong registry. |
| [indirecting.py:59](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/indirecting.py:59) | Witness Reger uses the witness alias and omits base. Different Haberies can share one physical registry. `db=hab.db` supplies a KEL dependency, not a storage namespace. |
| [indirecting.py:62](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/indirecting.py:62) | Mailboxer already receives base, but uses alias. Same-base, same-alias Haberies can share mail and message numbers. This is an owner-name defect, not another missing-base defect. |
| [TEL query:1267](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/indirecting.py:1267), [TEL storage:1342](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/vdr/eventing.py:1342) | The registry serves durable accepted TEL history and pending state. Starting with an empty replacement can return HTTP 200 with no history, including no stored revocations. |
| [mailbox polling:789](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/indirecting.py:789), [Mailboxer:115](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/storing.py:115) | Receivers ask after their saved per-witness topic ordinal. Resetting a moved mailbox to zero can silently hide subsequently received messages until numbers catch up. |
| [witness startup:113](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/witness/start.py:113), [setup:53](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/indirecting.py:53) | CLI opens Keeper before setupWitness; setupWitness may create the witness AID before the registry and ports. A guard placed only immediately before Reger construction is too late for a claim of no earlier application writes. |
| [BaserDoer:2226](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/db/basing.py:2226), [setup doers:132](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/indirecting.py:132) | The current registry doer closes its handle. Default mailbox has no closing doer. Setup exceptions can leak stores before any doers are returned. |

## Proposed repair boundaries

### 1. Escrow base and owned close: standalone W-13

Use the independently reviewed [escrow packet](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/work-packets/W-12/P1-escrow-base-close.md)
at `8b297b354e0cd6434fcb023e2ffc0857aa82278e` (reviewer board567/568).
Only `escrow/list.py` and its focused real-store test are allocated. Pass
`base=hby.base` and close the successfully constructed Reger in a `finally`
inside `existingHby`; keep the borrowed Baser open until its owner closes it.

W-13 is packet approval, not implementation authority or its human gate. The
Supervisor assigns a separate dev-core item on the accepted linear Phase 1
branch. This repair remains writable, may create a missing intended registry,
and does not provide concurrent readonly inspection. Missing-store exit status,
escrow clearing, missing credential bodies and general lifecycle hooks remain
outside that packet.

### 2. Witness default owner and borrowed handles

The initial proposed owner is the Habery, matching ordinary Regery identity.
This candidate is **not frozen**: Q4 establishes issuer/witness coexistence costs
that require a namespace decision before review.

```python
# Proposed setupWitness additions/defaults, not an implemented patch.
reger = reger if reger is not None else Reger(
    name=hby.name, base=hby.base, db=hby.db, temp=hby.temp)
mbx = mbx if mbx is not None else Mailboxer(
    name=hby.name, base=hby.base, temp=hby.temp)
```

Add an optional `reger=None` argument without changing existing positional
argument meanings. Preserve explicit `mbx` and `reger` objects exactly. Reject a
closed injected handle or a Reger bound to a different Baser; do not reopen,
replace or close borrowed handles. An injected handle is the caller's explicit
storage choice, not proof of correct historical ownership.
Q4 confirms `reger.tevers.db is hby.db` on the pin, not a direct `reger.db`
attribute. Reject a supplied Reger with nonempty `registries`; the caller must
never share it with an issuer Regery or populate local membership during its
borrowed lifetime. The entry check alone cannot enforce that invariant.

Only stores created by setupWitness receive owned closing doers. Setup must
unwind those stores and listeners on every failure before returning the graph,
without closing the caller's Habery or either borrowed store. After handoff,
doer ownership must close each owned handle once after work quiesces. Retaining
a reference or counting mock `close()` calls is insufficient evidence.

This proposes one Habery registry where witness and issuer roles coexist.
Do not copy an old witness registry over a populated issuer destination. Two
aliases within one persistent Habery must share a caller-opened Reger; otherwise
two default opens of one physical LMDB path fail. Callers that need independent
mailboxes per alias inject them explicitly. These are public library behavior
changes, not just CLI path corrections. No alias-equals-name requirement is added.
Q4 reproduces that the issuer-owned handle and fresh Reger are **not**
interchangeable. A nonlocal witness using the issuer handle removes pending
anchor-escrow membership; a fresh handle processes that fixture normally. This
leaves raw event/anchor records in place. Q4a reports that a subsequent issuer
pass or Regery reopen over the retained Habery does not retry automatically;
resubmitting the retained fixture event through issuer checks accepts it.
This packet supplies no recovery command or operation. A default witness
cannot coexist in one process with the open issuer environment at the same path.
That limitation needs explicit approval or another namespace. A dedicated witness
storage family is an alternative, not an allocated patch; it moves currently
unchanged witnesses too.

### 3. Transition check: required design, not yet implementation-ready

The CLI must check applicable old registry/mailbox paths after acquiring the
complete approved resource claims and **before Keeper construction**. This
precedes its application store/configuration opens, witness AID creation and
listeners; it does not claim to precede lease files or the earlier optional
log-file open. setupWitness also checks at entry before `habByName/makeHab` for
direct callers. That library check cannot undo a caller's earlier Habery writes.
The check for an explicitly injected component is omitted; that component's
transition and lifetime remain the caller's responsibility.

For a persistent default component, compare canonical physical old and target
paths, not names alone. Registry old identity is `reg/<alias>`; mailbox old
identity is `mbx/<base>/<alias>`. Target identities are respectively
`reg/<base>/<name>` and `mbx/<base>/<name>`. Evaluate both primary and fallback
roots. No fallback or additional resource acquisition occurs after admission.
Temporary fixtures must not probe real persistent roots. Arbitrary custom heads
need an explicit supported profile; this change does not silently propagate them.

| Observed transition state | Proposed response requiring human approval |
| --- | --- |
| Actual old and target paths are identical | Continue with the existing store; make no relocation claim. |
| Different paths, old store genuinely absent or every application table empty | Continue; leave old files in place. |
| Different old path has data, regardless of target contents | Stop before witness setup effects. An approved restoration/retirement is required. |
| Old path clear but target has data | Q4 recommends admission without owner verification; this policy is not adopted or approved. Resolve its scope before implementation. |
| Old registry has issuer/credential rows, ownership is mixed/unknown, or an inventory cannot be read safely | Stop; report paths/table counts without private bodies. |

This table is not permission to delete, move, filter, re-sign, renumber or reset
any data. A stopped witness serves no receipts or queries. The previous build
can still use its previous paths, but restoring code is not a migration and must
not overwrite data produced by either build.

Q4 proposes retiring the old source by an approved rename outside active store
namespaces after verified copying. This permits target writes/restarts without
a marker, but is not a complete cutover contract: retiring one shared source
after restoring only its first owner can make another owner's guard see absence
and start empty. All confirmed owners, unknown-owner cases and both component
transitions need coordinated activation. Absence alone is not proof of
restoration. Same-path identity does not certify historically unmixed content.

Q2 demonstrates a direct `lmdb.open(..., readonly=True, create=False)` inventory
that avoids Filer creation/chmod in its scratch cases. It may touch `lock.mdb`;
it is not zero filesystem writes. The sample is evidence, not the finished
guard. The remaining implementation contract must cover one consistent read
transaction, all named tables and unexpected main-table records, existing
unreadable/incomplete folders, canonical path identity/replacement and both
roots. A skipped `__version__` value is metadata, not evidence of ownership.
Q4 sketches one-transaction table counts and malformed/main-record checks. Empty
folders or only `lock.mdb` are no-data candidates; unexpected content must fail.
Its code does not consistently reject extra files beside a valid `data.mdb`, so
it is not the finished guard. The addendum requires allowing only `data.mdb` and
`lock.mdb` in a nonempty store folder. The probe cannot establish that old
noncooperating writers stopped. Operator quiescence remains a prerequisite.

Q4 confirms another library gate: existing openers can silently select a fallback
root. Comparing `.path` afterward detects this only after effects may occur and
cannot satisfy ADR-008. A scoped exact-path/no-fallback opener is required before
affected profiles activate. Post-effect cleanup is insufficient. No hio patch,
dependency change or private initialization copied into the CLI is authorized.

### 4. Restoration is a separate gated dependency

A path change alone does not restore a data-bearing witness. The candidate
restoration is an exact LMDB copy into an empty destination, preserving every
table byte and mailbox ordinal. Replay is a projection: Q2 reproduces changed
first-seen times/state timestamps and omitted escrows. It cannot be described
as equivalent restoration.

No copy command, automatic startup migration or install/swap mechanism is
allocated by this ADR draft. Before approving such a tool, scope owner
confirmation, operator quiescence, old/new claims, version equality, unexpected
issuer/credential rows, independent anchor validation, exact table comparison,
populated destinations, mixed mail, idempotence and crash recovery. Do not filter
or renumber a mixed mailbox. A whole copy can retain another owner's messages;
that is a separate explicit operator decision, not an isolation repair.

The advertised target of only two demo holds is therefore **not achieved** by
these path edits. W-6/W-10 remain held until the human accepts a concrete
transition policy and the Supervisor records the necessary implementation and
restoration dependencies, or explicitly returns a narrower availability scope
for review. Neither Option 2 nor W-13 approved the additional startup refusals.

## Inspection and service concurrency

The later [decision page](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/work-packets/W-12/HUMAN-DECISION.md)
must distinguish routing repair from concurrent inspection:

- **Path 2A:** routing/transition work first; genuine readonly inspection follows.
  The already approved ADR-005 lifetime lease can still make same-keystore legacy
  inspection wait and return contention/6 while a protected service is active.
- **Path 2B:** also finish a scoped LC-RO design and implementation for `escrow
  list`, `list` and `status` before W-6 activation. This is additional unapproved
  scope, including noncreating public library hooks where required. It cannot be
  achieved by passing a discarded constructor `readonly=True` argument.

Different independent keystores may already run independently under complete
claims. Neither path promises concurrent writes on one keystore. No idle human
coordination or actively serving witness is itself an error outcome.

**Separate research, not a routing selection:** “2C” would release the writer
lease between complete mutation sections. Q3 recommends **not adopting it now**.
Its separate-process fixture reports conflicting KEL entries at the same
sequence number after another process changes state; a per-action flock alone
does not prevent that. [Baser's cache:76](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/db/basing.py:76)
reloads a Kever only on a cache miss. Clearing that cache and calling
`db.reload()` improves the tested own-AID interaction sequence, but does not
establish complete refresh of Habery AIDs, held object references, pending work
or Reger state. [Reload:1459](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/db/basing.py:1459)
can also remove damaged records, so it is not a readonly workaround.

Q3 corrects advisor board530: legacy commands exiting zero beside a running
service is not proof of safe concurrency. Do not present that result as a safe
baseline. A future 2C proposal needs public complete-refresh/quiescence hooks,
H-5 recovery repairs, callback/batch ownership, independent final-state checks,
an ADR-005 amendment and a human decision. Dropping a lease at HIO yields or
resetting the original budget is not authorized.

Separate witness/controller keystores can avoid primary-lease contention after
shared companion paths are repaired. This is a deployment choice, not permission
to relocate an existing witness or proof of transition safety. A pending command
may release its lease by exiting after safely persisting/reporting partial state,
but a resumable `multisig join` service is not supplied by this draft or its legacy
loop. Fresh reopen/resume and idempotence need the later command's own packet.
Neither alternative changes the approved single finite operation budget or
creates an unlimited service mode. Even with future H-5 work, replay rows alone
must not trigger the blanket rotation refusal forbidden by ADR-005 section 2.

## Architectural invariant check

- LMDB remains the only protocol state. No duplicate journal or plan authority.
- In-process Python 3.14/HIO and existing dependencies only; no required service.
- Public witness helpers and storage rules belong in the library. CLI admission,
  argument parsing and transition rendering stay above it. No reverse imports.
- ADR-001..008 retain their public schemas, exits, budgets, secrets and ownership
  contracts unless a separate explicit approval changes one. H-14 Decision B
  (human428/432) remains approved with its original notice/old-note limitations.

## Alternatives considered

1. Add base but retain alias for Reger: leaves same-base alias collisions and
   aliases that match another keystore's registry name.
2. Move only Reger and leave mailbox indefinitely: a smaller possible step,
   but the complete witness graph remains shared by alias; not the claimed repair.
3. Start new empty stores with a warning: loses visible TEL history or mailbox
   continuity while the service appears healthy.
4. Keep legacy paths with complete locks: protects cooperating concurrent access,
   but does not separate owners or repair preexisting mixed data.
5. New witness-only storage family: can separate issuer/witness roles, but moves
   every witness and needs a separate namespace/transition design.
6. Replay or merge automatically: changes historical records or numbering and
   cannot establish ownership. Requires a distinct approved data policy.

## Failure modes and acceptance requirements

All tests force **both** persistent roots into scratch, close fixture handles
before reopening paths, stub listeners/network, and record exact source/runtime.
The advisor's small v1 fixtures do not establish backer, v2, large-store or crash
recovery behavior. [Independent baseline validation](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-12-independent-validation.md)
ran Q1/Q2/Q3/Q4 successfully (21, 15, 13 and 17 checks) and records harness
limits; it verifies neither the guard/copy/retirement tool nor a complete refresh
or 2C design. Retirement sketches do not establish crash safety.

1. Escrow: implement only its separate accepted packet and test actual based
   selection, wrong-store absence, closed LMDB handles and borrowed Baser lifetime.
2. Witness identity: persistent same-alias/different-owner and different-base
   cases isolate actual Reger/Mailboxer paths; preserve unchanged-path content and
   explicit injection. Test alias different from Habery name and same-Habery
   multi-alias shared-registry use without a second LMDB environment open.
3. Ownership: setup failure at each constructor/listener stage closes every
   acquired owned resource and preserves borrowed handles. Doer completion and
   forced cancellation leave no owned writable environment or open listener.
4. Transition: every stop case fails before CLI Keeper/config/Habery/listener
   effects and before library witness-AID creation, with the stated earlier
   logging/caller-Habery limits. Test both roots, ambiguous existing data,
   malformed/unreadable stores, unexpected tables and path replacement.
5. History: verify accepted TEL query bytes including revocation and saved
   mailbox receiver positions. A path-only test is insufficient. A future copy
   tool needs separate preservation/failure/crash acceptance before release.
6. Admission: retain complete deterministic claims and the original total budget.
   Remove an operational hold only after its exact repair and transition
   dependency is independently accepted; no blanket permission to dispatch an
   unresolved graph. Final W-6 packet must identify every remaining case honestly.

## Open gates

Supervisor scope re-evaluation after Q4, a concrete namespace/exact-path opener
contract, coordinated transition scope, exact-SHA review and one reviewed human
decision page are outstanding. This draft is not an approval request. No source
patch, data operation, new popup or W-6 release follows from its existence.
