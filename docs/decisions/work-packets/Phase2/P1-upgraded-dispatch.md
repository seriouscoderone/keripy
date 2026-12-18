# Work Packet — W-19/P1-upgraded-dispatch: Core bridge to migrated leaves

- **Status:** proposed core-owned bridge, authorized for packet preparation by Supervisor board1344; not a runtime claim.
- **Objective / Phase:** Phase1→2 integration — execute a separately migrated leaf through its descriptor and CLI adapter without eagerly importing legacy siblings.
- **Owner Role / Member:** dev-core; **Reviewer:** reviewer-adversarial.
- **Dependencies:** exact independently accepted W-7 SHA, approved W-19 packet SHA, accepted P2 predecessor `d8ba23da2922ae063ada88dfb1d09c0a5f1034bc`. Supervisor creates this bridge's native item and exact base after W-7 review. It precedes commands-worktree activation.
- **Applicable ADRs:** [ADR-001](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-001-envelope-and-exit-codes.md), [ADR-002](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-002-schema-introspection.md), [ADR-003](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-003-secret-hygiene.md), [ADR-004](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-004-dry-run-and-confirm.md), [ADR-005](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-005-hio-timeouts-and-lmdb-locking.md), [ADR-006](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-006-command-service-boundary.md), [ADR-007](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-007-cli-resource-packaging.md), [ADR-008](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-008-persistent-resource-identity.md).
- **Worktree & Base Revision:** `/Users/seriouscoderone/code/KERI/keripy-wt-core`, branch `feat/kli-core-runtime`; actual accepted W-7 base recorded by Supervisor before claim. Library/source evidence pin remains `c8c1870c60744d505eba82602c83cb4796085f31`; Python3.14.7 / hio0.7.21 / lmdb2.3.0.

## Scope & Ownership

Only these enumerated files are proposed for the separate core claim:

- `/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/kli.py`, **only** upgraded execution routing and the shared bounded CLI input/observer/normalization bridge; preserve accepted discovery and legacy dispatch behavior.
- `/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/common/dispatching.py` (new), implementing the CLI-only adapter contract below through existing catalog/input/runtime/rendering APIs.
- `/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/commands/__init__.py`, plus `/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/commands/{challenge,contacts,delegate,did,ends,escrow,exn,ipex,local,location,mailbox,migrate,multisig,notifications,oobi,passcode,ssh,vc,watcher,witness}/__init__.py` and `/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/commands/vc/{registry,schema}/__init__.py`, **only** inert/lazy package initialization with compatible exports/group parser behavior. Empty initializers need no edits. This is not leaf ownership.
- `/Users/seriouscoderone/code/KERI/keripy-wt-core/tests/cli/common/{test_upgraded_dispatch,test_command_lazy_imports,test_upgrade_catalog_growth}.py` (new focused tests).
- `/Users/seriouscoderone/code/KERI/keripy-wt-core/tests/cli/common/test_kli_entrypoint.py`, **only** the two inventory/descriptor tests originally at64–85, to replace transitional fixed-status assumptions with baseline-plus-installed-sidecar invariants. Every unrelated test stays unchanged.

No Phase2 leaf `.py`/sidecar, `services/identifiers.py`, `services/lifecycle.py` or operation test is owned. No shared service type/runtime/storage/planning signature, output/error schema, legacy effect/admission policy, packaging/dependency or library file is reopened. Common catalog/compiler and error-template changes beyond the accepted APIs return to Supervisor as an exact additional core allocation, not a silent extension. W-7 itself is not broadened by this packet.

**Allowed interface addition:** the CLI-only `run_cli` hook below, consumed by subsequent leaf packets. No new service outcome type, wire field, serialized handler reference or global operation registry.

**Explicit non-goals:** no command promotion, domain mutation, automatic receipt-policy change, readonly/library workaround, second scheduler, daemon, duplicate journal, new dependency or protected aggregate-test weakening. Generated test modules/sidecars live only in scratch copies or test-built distributions, not in production command resources.

## Exact bridge contract

Each upgraded executable leaf exposes a CLI adapter in its own module:

```python
def run_cli(parsed, *, flags, budget, renderer) -> int:
    ...
```

`parsed` is a defensive immutable mapping of **explicitly supplied CLI values** from the descriptor-backed fresh syntax parse; it is not a Namespace, handler, fully merged request or live store. Preserve token-aware option presence: parser-synthesized false/zero/default values must not override environment/config values as if explicitly supplied. It may contain untrusted input/source references and is never logged or treated as public result data. `flags` is the existing immutable `RuntimeFlags`; `budget` is the original `ExecutionBudget`; `renderer` is the existing selected `Renderer`. None crosses into a pure service. The adapter finishes bounded source resolution, public-value normalization and full merged-schema validation using accepted helpers, then separates private material, builds its operation-specific frozen request and calls the existing service `execute`/planning contracts. It renders only after the operation and resource/lease finalization complete, returns the renderer's exact status and performs no effectful work afterward. Human primary formatting belongs to this adapter; `Renderer.result` alone intentionally prints nothing in human mode.

The hook is **not** the legacy `handler(args)->doers` contract. Keep legacy/direct callers compatible through their existing wrapper; never run returned legacy doers to fake an upgraded outcome. Domain factories remain side-effect-free until `execute` admits the full `Operation.access` graph. The existing frozen service APIs and P1 outcomes stay unchanged.

Entrypoint order:

1. Use inert packaged catalog/arity data for token-aware selectors, command identity, describe/help and strict fresh syntax/arity parsing. Full normalized type/required/combination validation occurs after one-time source merge, not before a permitted environment/config source can supply a value. Preserve `--`/payload boundaries, duplicate selectors, JSON fallback and explicit-help text/0 behavior. Describe rejects execution/source options even if the existing bootstrap stripped them. No handler/package/source is loaded for discovery.
2. Keep capabilities/schema and all describe routes metadata-only. Legacy machine/unsupported-feature requests still fail2 before target imports; ordinary legacy human execution keeps its accepted path, ChoiceX holds, H14 warning and H2 timeout policy.
3. For executable upgraded metadata, check requested formats/features and the preserved applicable holds, start one finite typed budget and install the accepted input/flag-only observer **before leaf import or input/secret resolution**. Creating this context opens no protocol store or execution graph. Do not put a legacy static writable profile/LegacyRun around a typed operation: its declared actual access graph governs `execute`.
4. Derive the import target from the validated canonical path under the installed `keri.cli.commands` namespace; preserve underscore spellings. Resolve only that adapter after metadata validation. Do not trust a descriptor-supplied arbitrary module, file path or callable. Parent packages must not initialize siblings. Missing/non-callable `run_cli` is a fixed internal/catalog error, never a fallback to legacy execution or a new capability claim.
5. Invoke `run_cli` once with the original context. The adapter handles its leaf-specific validated public/private inputs, confirmation and typed operations, while the bridge maintains the same observation window through rendering. No source is reread or budget restarted between layers. Worker/direct service callers keep their existing caller-owned cancellation contract; no process-global stream redirection or signal delivery is introduced into services.
6. Central unexpected-error handling uses existing fixed/redacted templates and selected output. Machine adapters emit exactly one terminal envelope; no missing terminal result, raw human output, duplicate final record, late write or escaped background task is accepted. Internal programming failures must not expose exception/argv/Namespace text. Test exit/envelope equality for every supported path.

Only the two discovery commands are upgraded in the production tree at bridge acceptance. Later sidecar+leaf commits enable their own routes without a shared dispatch-registry edit. A sidecar's claim is independently reviewed with the leaf; the bridge does not certify domain safety by discovering metadata.

## Inert packages and compatibility

Baseline [commands/__init__.py:7–32](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/__init__.py:7) and nested [oobi](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/oobi/__init__.py), [passcode](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/passcode/__init__.py), [vc](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/vc/__init__.py) eagerly import handlers. Normal import of a migrated leaf therefore reaches siblings unless package initialization changes.

Use supported Python import/lazy-export mechanisms without constructing legacy handlers. Preserve existing exported names, final collision winners and group parser metadata. The root's `status` comes from status.py after aid.py; `emptyOptions`/`mergeArgsWithFile` come from rotate after incept; ends `RoleDoer` comes from list after add. Root `event` and `passcode` are function exports despite same-named children. Preserve module-valued imports too, such as commands.init, witness.start and vc.list/create. Importing a child automatically installs a module attribute on its parent; a plain `__getattr__` is insufficient once that attribute exists. Test compatibility both before and after selected-child imports and in both import orders. Do not delete public exports or change function/module meaning. If a concrete compatibility case cannot be preserved in this scoped bridge, report it before broadening or changing callers.

Ordinary human legacy/group-help parsing may still intentionally load the old tree. That permission does not extend to metadata or upgraded execution. No arbitrary filesystem source loader, synthetic replacement protocol package, copied private module initialization or hidden global rebinding is the default escape hatch.

## Deliverables and Observable Acceptance Criteria

1. Exact clean bridge SHA on the accepted W-7 base, exact changed-path list and reproducible evidence. Production legacy/upgraded counts remain as accepted W-7; no Tier1 service is implemented in core.
2. A cold scratch leaf plus sidecar at a root and nested canonical path proves generic machine **and human** routing through the exact hook. Poison unrelated command imports, old handler/LegacyRun, sources, stores, HIO and network during metadata/capability rejection. Only the requested executable adapter imports on actual execution; metadata imports none.
3. Fresh descriptor parser and normalized validation handle unknown flags/properties, arity/payloads, duplicate selectors/singletons, environment/default timing and describe-versus-execution correctly. Source sentinels never reach error text, logs, discovery or revisions.
4. Synthetic accepted/failed/pending/out-of-budget/cancelled operations prove one original budget and observer before input, no source fallback/reread, no double scheduling and exact typed cleanup/exit/envelope behavior. The fixture is infrastructure evidence only, not LMDB/domain acceptance.
5. Cold package/export tests preserve every baseline public reexport and group parser, including name collisions and child-module attribute installation. Full legacy CLI tests and explicitly requested help retain their accepted behavior. No group/underscore command disappears.
6. Catalog-growth tests preserve all97 baseline paths, sorted uniqueness and sidecar override/duplicate rules. Each path without an upgraded sidecar stays legacy; valid scratch migrations can replace individual legacy entries without changing the shared seed or hardcoded dispatch list. Every descriptor still validates; legacy-only schema/format/effect assertions remain enforced for remaining legacy entries. Do not weaken effects or other protected tests.
7. Wheel/source installed cold-subprocess parity proves the same generic routing and package laziness outside the checkout. Use existing ADR007 packaging; no new entry point, resource glob, dependency or version change.
8. Run the three named bridge test files, the two narrowed aggregate tests and the complete CLI suite with the approved Python3.14 environment. All generated packages/resources and any store/output fixtures stay under scratch; no live stores or production network is required. Independent reviewer approves the exact bridge SHA before Supervisor integrates it into the commands worktree.

## Adversarial Verification Focus (T1–T9)

| Check | Required bridge evidence |
|---|---|
| T1 | Generic success/failure JSON, NDJSON sequencing where declared, human primary output and exactly one final record. |
| T2 | Closed stdin, absent/poisoned source/confirmation paths and inert help/describe. |
| T3 | Original finite budget/observer across the adapter window, no legacy scheduler wrapper or reset. |
| T4 | Metadata/rejection/factory admission opens no store; no claim of a domain dry-run from synthetic fixtures. |
| T5 | Redacted source/argv/error diagnostics, no effective defaults or secret values in metadata. |
| T6 | Preserve existing operation access/lease semantics; no pre-acquired legacy write lease around readonly operations. |
| T7 | Descriptor-driven routing and strict arity/feature validation before import; generic installed sidecar growth. |
| T8 | Core-only allowlist, public export compatibility, no reverse library imports, full regressions and installed parity. |
| T9 | Bridge changes no protocol, event bytes, receipt policy, source-of-truth store or domain safety gate. |

## Consultation & Escalation Triggers

Architect reviews adapter/interface ambiguity before coding. Advisor consultation is required if implementation reaches new HIO/lifecycle/storage behavior; this bridge is not permission to redesign those layers. New shared types, library/package compatibility breaks, new dependencies or changes to frozen wire/exit semantics return through Supervisor and the applicable human gate. Exact missing files or common templates require a native scope amendment before edits. Never bypass public package initialization through private import machinery to conceal unresolved ownership.

## Budget & Stopping Conditions

One dev-core implementation item after W-7, two correction cycles maximum, exact-SHA independent review, no main edits/merge/push. W-19 remains docs-only. Supervisor's sequence is accepted W-7 → accepted bridge → commands-worktree integration → reads → mutations, with any command/library gates separately honored. This packet's core allowlist and both command-packet allowlists must remain disjoint.
