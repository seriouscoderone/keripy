# Work Packet — W-3/P1: Entrypoint, public outcomes and presentation substrate

- **Status:** Draft packet; not a native implementation item or permission to start.
- **Objective / Phase:** Phase 1 — centralize stream/exit contracts and establish shared service types.
- **Owner Role / Member:** dev-core; **Reviewer:** reviewer-adversarial.
- **Dependencies:** Independent W-3 exact-SHA approval and explicit human Phase 0 freeze, including named selected library/compatibility decisions.
- **Applicable ADRs:** ADR-001/002/003/006 in `/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/`; the frozen W-3 SHA controls.
- **Worktree & Branch:** `/Users/seriouscoderone/code/KERI/keripy-wt-core`, `feat/kli-core-runtime`.
- **Base:** Reviewed W-2 `53626c8e6f2039e85ff6d48dca30be299f9e80da` plus the exact independently reviewed and human-approved W-3 SHA supplied by Supervisor.

## Admission and Scope & Ownership

Supervisor must create the actual native work item, record the exact approved base/interpreter, and fast-forward the core feature branch to that documentation base before claim. Never edit `main`, implement under W-3, infer approval from this packet, or reuse a different member's claim.
Claim the assigned native item before edits; stop if refused. P1 is the only active implementation item for its developer.

**Files / Modules Owned** (brace lists enumerate the only allowed files):

- `/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/kli.py` and `/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/__init__.py`.
- `/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/common/{__init__,outputting,errors,terming,displaying}.py`.
- `/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/common/catalog.py` and `/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/common/legacy-catalog.json` (minimal inert bootstrap catalog).
- `/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/services/{__init__,types}.py`.
- `/Users/seriouscoderone/code/KERI/keripy-wt-core/tests/cli/common/{test_outputting,test_errors,test_kli_entrypoint}.py`.

**Allowed Interface Changes:** `main(argv=None) -> int`; ADR-006's frozen `RunPolicy`, `Observation`, `ServiceFailure` and `ServiceOutcome`; ADR-001 serialization/error mapping and terminal policy; ADR-002 `catalog()`, `describe(path)` and `build_parser(spec)` boundary. No new wire fields or public runtime hooks.
Service types are inert, immutable public contracts with defensive mappings; exactly one outcome value/failure is present. No namespace, live store, secret representation or CLI process-exit dependency enters them.
Defer effectful imports so `keri.cli.services` and future metadata paths import no handler/store/scheduler. Preserve the `keri.cli.main` callable and existing command adapters.
Implement all 97 baseline path/arity entries as inert metadata so the real bootstrap respects payloads/`--` and rejects unsupported legacy machine requests without importing handlers. Preserve group grammar and underscore paths; do not build a second temporary catalog.
P3 reopens these two catalog files sequentially after accepted P1 and P2 SHAs to finish descriptor compilation/semantic validation. No complete introspection platform or upgraded legacy leaf is advertised here. Ordinary legacy human dispatch remains explicitly legacy.

**Explicit Non-Goals:** No operation migration, store lifecycle, locking implementation, secret loader, planner, full discovery commands, new dependency, library edit or required service process. No bulk handler import merely to discover format/metadata.
Audited **B9** belongs here: fix the `Local Indentifier` typo and unconditional ANSI in `common/displaying.py`, preserving approved primary human output; B10 config handles belong to P2.

## Deliverables

- Exact commit SHA on `feat/kli-core-runtime`, changed-file list, ADR mapping and reproducible validation results; no approval is claimed by the author.
- Central ADR-001 envelope renderer and context-aware domain-failure mapping, including explicit verification9 versus malformed-input2/not-found3; never classify by exception message or broad exception class alone.
- Frozen shared types for P2/P3; downstream work consumes these definitions rather than swapping them under another active claim. A missing type field returns to Architect/Supervisor for an explicit amendment.
- Actual token-aware entrypoint errors/unsupported-legacy guards driven by the inert seed; adapters consume the same execution budget before input loading when P2 integrates. No unguarded machine request runs a legacy handler.

## Observable Acceptance Criteria

1. JSON success/error is one valid UTF-8 terminal object/newline; NDJSON is zero or more valid items plus exactly one result, monotonic sequence and matching exit. Reject non-finite payloads before writing; items never imply terminal success.
2. Implement the frozen 0..10/130 table, dry-run10 semantics and console/`python -m` parity. No normal -1/255; parser/help `SystemExit` differs from unexpected handler `SystemExit`.
3. Exercise malformed/duplicate output selectors, environment precedence, `--` and option payloads that resemble selectors in real cold-process bootstrap tests using the 97-entry seed. Do not scan secret text for flags; P3 adds full descriptor/introspection integration.
4. Preserve explicit human help/0, bare human invocation help/0 and explicit machine no-command2. Errors/progress/prompts use stderr; tested signatures/status/result text remain primary output unless the human gate explicitly changes them.
5. Honor non-TTY/`NO_COLOR`/`CLICOLOR=0`/`TERM=dumb`; no machine ANSI. Verify B9's corrected label. Projection/pagination never removes identity/error/envelope fields or silently accepts unsupported features.
6. Public diagnostics, hints, warnings and recovery argv use installed allowlists. Poison nested exceptions/debug frames with known and previously unknown secret sentinels; neither stream may reflect them. Recovery suggestions remain empty until verified read-only services exist.
7. Preserve stored outcome/effect evidence when cleanup/serialization/transport fails. Test missing terminal outcome, cleanup-after-success and broken stdout; missing output never certifies rollback or success.
8. Prove cold imports/services types construct no stores, handlers, HIO scheduler or prompts; AST checks preserve one-way library-to-CLI separation. `services` imports no common/commands/parsers/renderers.

Run from Supervisor's approved activated Python 3.14 environment; these are future implementation checks, not W-3 results:

```sh
python -m pytest /Users/seriouscoderone/code/KERI/keripy-wt-core/tests/cli/common/test_outputting.py /Users/seriouscoderone/code/KERI/keripy-wt-core/tests/cli/common/test_errors.py /Users/seriouscoderone/code/KERI/keripy-wt-core/tests/cli/common/test_kli_entrypoint.py
python -m pytest /Users/seriouscoderone/code/KERI/keripy-wt-core/tests/cli/
```

## Adversarial Verification Focus (T1–T9)

- **T1/T2/T5/T8:** stream purity, early parse/non-TTY errors, redaction, import direction and exact human regressions are critical P1 checks.
- **T3/T4/T6:** inject outcome/cleanup fixtures only; do not claim real deadlines, zero-write previews or lock safety before P2/P3 operation evidence.
- **T7:** verify all 97 inert paths/arities, declared catalog interface and real unsupported-legacy guard; installed discovery/semantic compiler is P3.
- **T9:** envelope version1 stays distinct from protocol v2; typed outcomes/formatting never rewrite signed history or establish receipt success.

## Consultation & Escalation Triggers

- Consult advisor-keri on HIO result/cleanup context or protocol classifications; use reviewed W-1 and W-2/Q1 evidence rather than `.done` as success.
- Block for unresolved ADR/types/catalog integration, required unowned files, failed quality gates, or changes to tested human behavior not covered by explicit approval. Ask Architect/Supervisor; do not edit P2/P3 files.
- Library `LC-*` candidates and packaging **PKG-ENTRY** require separate scoped human-approved native items. This packet authorizes neither core changes nor removing the dangling `klid` entry point or creating a daemon.

## Budget & Stopping Conditions

One active implementation item; at most two review correction cycles, then Supervisor re-evaluates with Architect/Reviewer. Each new commit invalidates prior exact-SHA approval.
Commit only under the assigned item's authority and global Joseph identity; no self-approval, merge or push. Settle honestly with test commands/results and exact SHA, then hand off to Reviewer and Supervisor. P2 starts only after independent acceptance of the exact P1 SHA and a new claim.
