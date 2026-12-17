# ADR-006: In-process application services and the extractable CLI boundary

- **Status:** Accepted for Phase 0 contracts and Phase 1 CLI packet scope; [approval provenance](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/APPROVAL-2026-12-17.md)
- **Date:** 2026-12-17
- **Author:** architect
- **Reviewer:** reviewer-adversarial; original content reviews at W-2/53626c8e and W-3/22abf847, recorded in the approval provenance
- **Human Approval Required:** Granted for the approved CLI scope by human board211; separately gated scope remains unchanged
- **Related Work Item:** W-3; reviewed contract baseline W-2 at 53626c8e
- **Advisory Memos Cited:** W-1 Q1-Q8/Q10/Q15-Q17, W-2/Q1, answered W-3/Q1-Q4 and Q4a correction

## Context

Revision evidence: [W-3/Q5 clarification](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-3-Q5-clarification.md) records the M1 availability correction and readonly-default scope; the original hashed memos are unchanged.

Consulted evidence snapshots: [Q1](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-3-Q1-response.md), [Q2](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-3-Q2-response.md), [Q3](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-3-Q3-response.md), [Q4](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-3-Q4-response.md), [Q4a](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-3-Q4a-response.md). The safety manifest records their SHA-256 values. Advisor reproduction claims are attributed to those memos; the architect checked the cited sources and the independent W-2 HIO probes, but does not claim to have executed the W-3 CLI/LMDB reproduction suites.


The pin is keripy `c8c1870c60744d505eba82602c83cb4796085f31`; bible is
`71fca938cd39c9af61bc3b0e51095351b85493ed`. Current command handlers return
doers and may open stores during construction
([incept.py:95](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/incept.py:95),
158-183). The entrypoint mixes parsing, execution and printing
([kli.py:17](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/kli.py:17)).
The ordinary runner discards scheduler results
([directing.py:606](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/directing.py:606)).
Typed application operations must therefore exist independently of rendering and
must retain outcome/effect evidence before HIO unwinding (ADR-001 and W-2/Q1).

## Decision

### 1. One-way package boundary

Provide a reusable **application-service library shipped with the CLI** under
`keri.cli.services`. This is a packaging choice, not an addition to protocol-core
authority. It calls existing `keri.{core,db,app,vdr,peer}` APIs. Those library
packages never import `keri.cli`, including its service types. A future standalone
CLI distribution can carry this entire application layer over an unchanged
keripy library. Moving the package later must not require duplicating operation
logic or adding a library-to-CLI import.

The service package has no `argparse`, Namespace, environment/config resolution,
TTY prompt, stdout/stderr, envelope, ANSI, exit-code or command-catalog dependency.
It does not import `keri.cli.common` or `keri.cli.commands`. Its `__init__` is
inert; importing it constructs no stores, handlers or HIO scheduler. Existing CLI
package lazy-import corrections from ADR-002 apply to this path as well.

CLI commands are adapters: resolve/validate input, request any human interaction,
build immutable typed requests, call application services, and render/map their
outcome through ADR-001. Services never call the CLI adapter back for input.
Missing required domain input produces a typed failure or explicit pending state;
an interactive adapter may collect input and start a newly validated operation.

Existing library prints are a separate impurity: `app/agenting.py:115` and
`vdr/credentialing.py:594` can write during execution (W-3/Q3). The CLI adapter
quarantines library stdout/stderr into a bounded **discarding/redacting** sink
around its single-threaded library execution; never forward arbitrary text to
stderr as a substitute for redaction. Render typed public diagnostics afterward.
This process-global redirection is CLI isolation only, not proof of pure service
behavior or a safe concurrent embedding technique. A direct-service path with
unavoidable library prints cannot satisfy the no-presentation contract until
audited diagnostic controls or the scoped LC-DIAG hook below are implemented.

### 2. Minimal Python API

The following names and responsibilities are proposed public contracts; no
implementation is added by W-3. Python 3.14 stdlib dataclasses/enums/protocols
suffice. Public mappings are immutable defensive copies, not live Namespace or
LMDB objects. Secret material is separated and redacted by ADR-003.

```python
# keri.cli.services.types
@dataclass(frozen=True)
class RunPolicy:
    timeout_s: float = 30.0          # finite, > 0
    lock_timeout_s: float | None = None  # finite >= 0, capped by deadline
    once: bool = False

@dataclass(frozen=True)
class Observation:
    local: str                      # unchanged | changed | unknown
    network: str                    # not-started | started | complete | unknown
    cleanup: str                    # complete | failed | unknown (ADR-001 meaning)
    stage: str                      # registered public stage
    aid: str | None
    sn: int | None
    said: str | None

@dataclass(frozen=True)
class ServiceFailure:
    kind: str                       # domain failure, not process exit status
    code: str                       # registered stable public identifier
    public_details: Mapping[str, object]

@dataclass(frozen=True)
class ServiceOutcome:
    value: Mapping[str, object] | None
    failure: ServiceFailure | None  # exactly one of value/failure is present
    observation: Observation
    public_warnings: tuple[Mapping[str, str], ...]

# keri.cli.services.runtime
begin_budget(policy: RunPolicy) -> ExecutionBudget
execute(operation: Operation, *, policy: RunPolicy,
        budget: ExecutionBudget | None = None) -> ServiceOutcome

# keri.cli.services.planning
plan(operation: Operation, *, session: ReadSession) -> PublicPlan
confirmation_token(plan: PublicPlan) -> str
```

`OperationRequest` is an operation-specific frozen dataclass (for example
`RotateRequest`), not an untyped dictionary of CLI flags. It identifies resolved
AIDs, public validated parameters, immutable input payloads and separately held
secrets. Public input JSON is validated before library-type conversion. Do not
require callers to construct parser objects or call `kli.main`.

`Operation` is a side-effect-free factory/specification carrying its typed
request, planner, access/effect declaration and lazy root-doer factory. Creation
must not open stores. The factory receives an owned execution scope only after
capability, input, confirmation and access checks. This is application workflow
code calling library objects, not a second protocol implementation.
The shared `plan` function calls the operation's explicit pure planner with its
typed request and session; there is no global operation registry, handler import
or dependency on the CLI catalog. A leaf service factory supplies these callables.
P2 may add the approved request/operation/scope/budget types sequentially to
`services/types.py`; the four existing P1 outcome/policy types remain unchanged.

The execution scope owns the monotonic deadline, cancellation observation,
outcome slot, nested doers, stores and coordination lock. All execution resources
are registered as acquired. The service writes its result/failure and stage
observation to the slot before unwinding. Results require accepted read-back
state/receipts per ADR-001. Absence of a stored result is never success.
`ExecutionBudget` holds the immutable monotonic start/deadline and caller-owned
cancellation observation. The CLI creates one before secret/input resolution
and passes it through loaders and execution; passing it must never reset it.
Direct Python callers may omit it to start a budget at `execute` admission, or
create it earlier to include their own bounded input work. An expired budget
fails immediately. Discovery/help uses no execution budget.
During mutation execution, main-thread callers use the runtime's scoped flag-only
SIGINT observer (restoring the previous handler) or a verified caller-owned
equivalent. Non-main-thread execution accepts caller cancellation without
installing process-global handlers. Raising into a library commit is forbidden;
this cooperation requirement is explicit for direct callers as well as the CLI.
`execute` returns a normalized outcome only after best-effort cleanup. The CLI
maps it to process exit codes; direct Python callers inspect the same domain
outcome. Unexpected programming failures are recorded as public internal failure
without exposing arbitrary exception text.

`ServiceFailure.kind` is one of `internal`, `invalid_input`, `missing_resource`,
`authentication`, `invalid_state`, `busy`, `deadline`, `needs_input`,
`verification`, `interrupted`, or `pending`. The adapter maps these respectively
to ADR-001 categories/exits (pending is conflict/5). No reverse process-exit
dependency enters the service package. Services are always non-interactive;
terminal policy is solely an adapter concern.

`ReadSession` owns explicitly read-only handles; `WriteSession` additionally
requires the writer lease. Both expose accepted public observations and defined
library objects only within a context-managed lifetime. Never return a live
LMDB transaction, kever, Habery or generator referencing closed stores to a caller.
No background doer survives `execute`. A subsequent invocation reconciles using
LMDB state, not an in-memory operation journal.

### 3. File ownership and reusable infrastructure

Proposed Phase 1 `dev-core` files under `src/keri/cli/`:

- `services/{__init__,types,runtime,storage,locking,secrets,planning}.py`:
  shared pure application types, owned runner/access, safe secret byte I/O and
  public planning/token infrastructure;
- `common/{outputting,errors,terming,catalog}.py`, `common/legacy-catalog.json`:
  presentation/error mapping, terminal policy and inert metadata;
- existing `kli.py`, `__init__.py`, `common/{__init__,parsing,existing,config,displaying}.py`:
  entrypoint, compatibility/lazy-import adapters and audited common fixes;
- thin `common/{runtime,locking,secrets,dryrun}.py` compatibility adapters only
  where existing callers require them. They delegate to `services`; they must
  not grow a duplicate implementation;
- `commands/{capabilities,schema}.py` and their `.spec.json` sidecars.

After Phase 1, `dev-commands` owns assigned leaf command modules, adjacent
`<stem>.spec.json` descriptors and operation-service modules such as
`services/{identifiers,lifecycle,credentials,coordination,contacts}.py`, plus
their operation tests. It does not edit core-owned infrastructure or common
modules. New infrastructure needs a scoped handoff to `dev-core`, not cross-editing.
These modules are created only when their corresponding native work packet is
assigned; this ADR does not authorize a sweeping command rewrite.

Shared result/input types are explicit interfaces. Each descriptor's normalized
input properties match its request adapter, and its result schema allowlists
public result fields. Catalog sidecars override the matching legacy seed without
a shared registry edit (ADR-002). Global defaults, effect semantics and secret
policy stay in the infrastructure; leaf adapters supply domain facts.

### 4. Semantic validation beyond JSON Schema

W-2 review m1-m4 correctly distinguishes shape validation from safety. Before a
descriptor is advertised upgraded, the catalog compiler/runtime must check:

1. Canonical command/path equality; unique paths, input names and flags; static
   defaults only; embedded schemas valid with local references only.
2. Conservative `mutability` versus `effects`: read has only read; local-write
   includes local-write and no irreversible/network effect; kel-irreversible
   includes KEL/TEL irreversible effects; network-coord includes network effects
   and discloses all local/irreversible effects. Underclassification fails closed.
3. Secret inputs are `writeOnly` and have no default, example or effective value
   in metadata. Public result/error/hint/warning fields use explicit allowlists;
   a regex for secret-looking strings is not sufficient (ADR-003).
4. Recompute the advertised full-catalog digest; a string of 64 hex characters
   alone proves nothing. Verify installed resources and catalog parity.
5. Suggested recovery argv names an implemented, independently tested read-only
   inspection mode; until then use an empty list. Schema-valid `kli rotate`
   remains forbidden recovery advice. Suggestions never authorize execution.

These are implementation gates; W-3 documentation tests do not certify them.

### 5. Scoped library and packaging candidates for the human gate

Each entry below is a **proposed scoped ADR decision**, not permission to modify
library code. The supervisor must seed a separate native work item with exact
approved files, acceptance and independent review before implementation. No CLI
monkeypatch, duplicated private method or writable downgrade is an alternative.

| ID / decision | Exact baseline scope and proposed boundary | Alternatives, failure/compatibility, acceptance |
|---|---|---|
| LC-RO (required for full readonly coverage; H-6) | `db/dbing.py:373-453` readonly propagation; `app/keeping.py:773-822` initialized unencrypted Manager setup; `db/basing.py:1459-1460` no repair on readonly load; Habery/Regery setup/read lifecycle, as scoped by the Q2 hooks below. | Prefer explicit readonly/no-create/no-repair lifecycle over a CLI copy of private methods. Writable behavior must remain unchanged. Accept only encrypted/unencrypted/reopened/missing/damaged-store tests proving no live data writes or fallback directory creation. |
| LC-ROT (H-5) | `app/habbing.py:3084-3111`, `app/keeping.py:1242-1250,1713-1720`: failed rotate leaves replay material. | Proposed library-owned validation-before-key-commit or complete failed-rotation recovery; do not invent a CLI cleanup of private rows. Validate failed rotate, different-count retry committing the requested count in the KEL, then a further successful rotate; protect every KEL-committed key. Retain current rotate with a count-mismatch warning until that repair; no standalone blanket residue refusal or emergency override. Exact algorithm awaits scoped advisor design/human approval. |
| LC-CLOSE (conditional) | `db/dbing.py:497-501` silently ignores close errors. | If strong resource-close evidence needs an observable close hook, add one through a scoped library change. Otherwise keep ADR-001's narrow observed-doer cleanup flag. Preserve ordinary close compatibility; inject close failures and verify visible failure without abandoning other resources. |
| LC-RECEIPT (optional library policy; H-7) | `app/agenting.py:96-115,361,379`: missing/non-200 endpoint may still finish; alternate path waits for all. | Required CLI service read-back of stored receipts is distinct from changing the library's wait policy. Preserve current requested policy until human selects threshold/all behavior. Test zero, below-threshold, threshold and all receipts plus false completion/timeout. Any library change gets its own packet. |
| LC-QUERY (D-W2-1) | `core/eventing.py:55,1008` query kind and the actual receipt-query callers identified by Q3. | Prefer explicit kind propagation at the owning API, never rewriting signed events or silently changing global defaults. A CLI-only fix is eligible only if supported public parameters reach the query. Verify submit does not advance sn and added-witness failure reports the already committed event. Core edits require approval. |
| LC-GROUP (Phase 3, D-V2-1) | `app/grouping.py:628`, `cli/commands/vc/create.py:256`, `vdr/credentialing.py:908-919`. | Group exchange body is fixed v1 while credential version follows registry. A named v1 interoperability limitation or a version-aware library API requires human decision. Do not change only attachment version and claim v2 body. Test both versions and v1 reading without reserializing signed history. |
| PKG-ENTRY (H-4) | `setup.py:114` points `klid` to an absent module. | Proposed remove only the dangling entry point rather than build a new runtime. This changes installed command availability and needs human approval. Test built-wheel entry points; retained `kli` entry works. No service process is introduced. |

Additional source-confirmed candidates from W-3 consultations:

| ID | Scoped proposal / decision and acceptance |
|---|---|
| LC-RO details | H-6a: preserve the constructor readonly value via `LMDBer.reopen(readonly=None, ...)`; test bare reopen remains readonly. H-6b: `Habery(..., readonly=False)` retains today's writable behavior unchanged; only explicit `readonly=True` skips salt rewrite, orphan repair, config/OOBI writes and signator creation. H-6c: explicit Regery readonly propagation (existing encrypted injection already works). H-6d: observable close failures if required. Add an atomic non-creating open path; `reuse=True` alone still remakes a vanished path in hio `filing.py:212-223` (Q2a). Each exact signature/change needs its own approved packet and writable-regression tests. |
| LC-ROT details | H-5a stale replay material and H-5b validation-before-persistence or BaseException-safe restoration are separate proposals. A next-key digest mismatch may independently refuse. Until approved H-5 repair ships, do not refuse solely for leftover replay rows: retain current rotate and warn that the accepted next count may differ. Never ship blanket residue refusal alone; no emergency override. H-5 must fail a rotate, retry a different count that the accepted KEL commits, and then rotate again successfully; never delete KEL-committed keys. Flag-only cancellation is not a crash-safe library repair. |
| LC-REG (H-8, required before v2 credential migration) | `vdr/credentialing.py:315-324,908-920` follows identifier/registry versions, but legacy `vcp` construction fails on a v2 identifier (Q3). Human must choose a separately designed v2 registry migration using `acdc/registraring.py`/`acdc/regbasing.py`, or a named explicit compatibility policy supported by protocol evidence. Do not silently force v1 under a v2 KEL. Test before-anchor failure and both actual registry families. This decision is not authorized by the shared Phase 1 substrate. |
| LC-DIAG (required where direct services cannot suppress library presentation through an existing supported API) | Owning library APIs gain an optional safe diagnostic/event sink or remove presentation from the reached path; initial exact sites include `app/agenting.py:115`, `vdr/credentialing.py:594`. No library dependency on CLI types. Test direct API with both streams poisoned and unknown/secret diagnostics; changing all logging globally is out of scope. |
| H-10 sensitive previews | Public plan hashes/derived keys can expose low-entropy private inputs. Raw salt/seed/private arbitrary payload preview-token modes remain unsupported pending a separately reviewed protected binding design or explicit narrower policy. Do not claim all command modes upgraded or omit sensitive intent while claiming it is bound. |
| H-11 CLI passcode changes | `cli/commands/passcode/set.py:22,60` and `remove.py:20` have broken dispatch and incompatible new-passcode derivation. A scoped CLI repair must use the approved opening-compatible derivation and prove close/reopen/signing. Do not make the broken body reachable first. |
| LC-ENC / H-12 | `app/keeping.py:773-774,825-840` can mark an unencrypted store encrypted without converting existing private rows. Mandatory CLI admission refuses a selected passcode on an existing empty-aeid store before writable open. A deliberate unencrypted-to-encrypted transition needs a separately approved complete library re-encryption path; no copied private-row repair. |

For D-W2-1 an existing CLI-only boundary is available:
`app/indirecting.py:513,538,798-799` accepts/forwards `kind`; pass
`kind=Kinds.json` to the owned `MailboxDirector` and verify the real submit and
added-witness paths. Changing a library default remains a distinct optional
candidate, not necessary authority granted to a command migration.

Rollback is a separate high-risk command decision: zero receipts do not establish
nonpublication. Do not execute it until advisor/human define eligibility and an
atomic repair strategy across the actual stores. Review all failing lines, not
only `rollback.py:57` (W-1 Q8). The supervisor's D-3 packet must include the
duplicity constraint and failing-after-deletion cases.

### 6. Version and escrow discipline

Normalize public `"1.0"`/`"2.0"` input before converting to library `Versionage`
(`common/parsing.py:129-139`; `kering.py:24` defaults to v2). Validate membership
again for direct Python inputs; constructing `Versionage` alone accepts unknown
values, including `[9,9]` from current inception options (Q3 V1).

The project targets v2 and reads v1, but the runtime must report actual versions
per message rather than claim universal v2 support:

| Message family | Proposed behavior at this pin |
|---|---|
| Key events | v2 default; existing explicit v1 choice stays named. |
| Signed history | Preserve exact original serialization/version. |
| Registry/credential TEL | Gate v2-identifier registry creation on H-8; no silent v1 coercion. Existing explicit v1 flows remain visibly v1. |
| Group/delegation/IPEX wrapper exchanges | Bodies remain v1 at their documented library builders pending LC-GROUP/H-9; do not label a v2 attachment a v2 body. |
| Mailbox forwarding wrappers | Report existing v1 body until a scoped version-aware hook is approved. |

No target is changed merely to avoid an error. Unimplemented v2 capabilities stay
unadvertised and fail before mutation; the human resolves the named gap. The
CLI envelope's version1 is unrelated.

At the bible pin,
[version targeting](/Users/seriouscoderone/code/KERI/keri-bible/bible/04-cesr-and-the-wire.md:194)
quotes the normative legacy-v1-read requirement; line200 calls emitting v2 the
bible's synthesis. [Verify the code](/Users/seriouscoderone/code/KERI/keri-bible/bible/07-shibboleths-and-anti-patterns.md:283)
requires separating source observations from normative claims. Answered W-3/Q3 confirms ownership of Regery, Counselor/Anchorer, mailbox, credential and IPEX
doers before the corresponding services migrate. Pending escrow state is data;
`--once` is not permission to declare underlying issuance/delegation complete.
Q3 supplies the required ownership/completion boundaries: witnessed events use
owned Receiptor/WitnessReceiptor and accepted `wigs`; delegated events own
Anchorer/MailboxDirector/Poster and observe `aess`; groups own Counselor and its
children and observe `cgms`; issuance owns Registrar/Counselor/MailboxDirector
and processes Regery escrows, observing `ctel` then `ccrd` for credentials.
`ctel` alone does not establish TEL witness delivery. Processing one escrow pass
may accept/remove records and is a write; merely listing escrows is read-only.
The current CLI uses `vdr.eventing.Reger`, not the distinct v2
`acdc.RegBaser`; any adopted family must be added to the same ownership,
locking, plan-anchor and zero-data-write proofs.

## Architectural Invariant Check

- **LMDB sole source of truth:** outcome slots exist for one invocation only;
  no execution journal or duplicate event/state database.
- **In-process Python/HIO:** the same typed API is callable directly in Python;
  no CLI subprocess, mandatory daemon or external wrapper is required.
- **Library boundary:** no reverse imports, monkeypatches or copied private
  protocol engines; all library candidates are explicitly gated above.
- **Compatibility:** existing handler adapters and human snapshots remain until
  approved migration; stricter flags, secret policy, confirmation and removed
  packaging entry points are separately visible decisions.

## Alternatives Considered

1. Keep workflow logic in argparse handlers: rejected; direct callers inherit
   prompts, output side effects and an unreliable outcome boundary.
2. Add a library import of CLI request/renderer types: rejected; it prevents
   extraction and reverses the dependency direction.
3. Add a new core command-service subsystem immediately: rejected absent a
   concrete missing domain API. The application layer can reuse current library
   services; missing hooks are narrower human-approved candidates.

## Failure Modes & Security / Cryptographic Risks

Effectful construction, returned live handles, nested doers abandoned on cleanup,
metadata underclassification, false receipt success and partial key writes can
all cross an apparently clean type boundary. Type definitions do not prove these
properties. Independent operation-level tests, storage gates and source truth are
required. W-2 review m5 cites verify's actual invalid-signature line70; no global
mapping by exception class or message is permitted. m6 limits which advisory
reproductions the reviewer independently verified.

## Observable Acceptance Criteria

1. Cold-import and direct-Python service tests with parser/TTY/stdout/network/store
   constructors poisoned prove separation; operate through typed requests, not
   a CLI subprocess. AST import checks forbid reverse imports and services-to-
   common/commands/parser/render imports.
2. Every acquired doer/store/lock is registered and resolved before execute
   returns. Fault injection covers nested enter/recur/exit, deadline, SIGINT,
   close failures and missing terminal results; accepted effects stay truthful.
3. Input/descriptor/request/output mappings agree. Semantic checks reject W-2
   m1-m4 counterexamples even when JSON Schema accepts their shape.
4. Direct API and CLI produce equivalent domain outcomes; only the adapter
   renders or chooses exits. Preserve intentional human snapshots and exact
   signing/protocol behavior unless human-approved changes say otherwise.
5. Each library candidate remains blocked until its specific native work item,
   human decision, exact-SHA independent review and domain regression evidence.
6. T1-T9 plus existing CLI regressions apply to implementation packets. W-3
   documentation approval certifies none of those runtime behaviors by itself.

## Handoff

Phase 1 packets W-3/P1-P3 are published in team artifacts with exact file
ownership and gate conditions. The supervisor assigns native implementation IDs
and the exact approved base SHA. Developers claim one at a time and do not start
from this proposal or an acknowledgement alone. Human approval must identify
which library/packaging candidates, if any, are in the authorized scope.
