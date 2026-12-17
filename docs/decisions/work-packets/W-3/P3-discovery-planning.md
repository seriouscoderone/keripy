# Work Packet — W-3/P3: Inert discovery and zero-mutation planning substrate

- **Status:** Draft packet; not a native implementation item or permission to start.
- **Objective / Phase:** Phase 1 — installed command schemas/capabilities and pure public plan/token infrastructure.
- **Owner Role / Member:** dev-core; **Reviewer:** reviewer-adversarial.
- **Dependencies:** Independently accepted exact P1/P2 SHAs, W-3 review and explicit human Phase 0 freeze, including selected storage/confirmation/packaging decisions.
- **Applicable ADRs:** ADR-001..006 and schemas under `/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/`; frozen W-3 SHA controls.
- **Worktree & Branch:** `/Users/seriouscoderone/code/KERI/keripy-wt-core`, `feat/kli-core-runtime`.
- **Base:** W-2 `53626c8e6f2039e85ff6d48dca30be299f9e80da` plus exact approved W-3/P1/P2 integration SHAs supplied and fast-forwarded by Supervisor; never `main`.

## Admission and Scope & Ownership

Supervisor creates the actual native item with exact accepted base/interpreter and any authorized packaging change before claim. Claim before edits; stop if refused. Do not implement under this draft correlation or assume generic approval covers a specific LC-* candidate.
P1 shared types and P2 execution/access APIs are immutable inputs to this claim. This packet explicitly reopens only P1's core-owned catalog/seed files, sequentially after exact P1 review and accepted P2. Other needed changes return to Supervisor as a new/reopened item; never edit another active claim.

**Files / Modules Owned** (brace lists enumerate the only allowed files):

- `/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/common/{catalog,dryrun}.py` and `/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/common/legacy-catalog.json`.
- `/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/services/planning.py`.
- `/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/commands/{capabilities,schema}.py` and `/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/commands/{capabilities,schema}.spec.json`.
- `/Users/seriouscoderone/code/KERI/keripy-wt-core/tests/cli/common/{test_catalog,test_planning}.py` and `/Users/seriouscoderone/code/KERI/keripy-wt-core/tests/cli/commands/test_introspection.py`.
- `/Users/seriouscoderone/code/KERI/keripy-wt-core/setup.py` **only if** explicit human/Supervisor approval scopes resource inclusion; otherwise block an installed-wheel resource failure. No other packaging-file edit is implied.

**Allowed Interface Changes:** ADR-002 `catalog() -> tuple[dict,...]`, `describe(path: tuple[str,...]) -> dict`, `build_parser(spec) -> ArgumentParser`; ADR-006 `plan(operation: Operation, *, session: ReadSession) -> PublicPlan` and `confirmation_token(plan) -> str`. Common dryrun is an adapter, not a duplicate planner.
Implement against the exact frozen envelope/command/capabilities/preview schemas with local-reference resolution only. Types, wire fields, token bytes and digest rules are not redesign opportunities.
Only the two new discovery commands may be advertised upgraded here. Existing leaves remain legacy until their separate operation migration and tests satisfy all applicable safety contracts.

**Explicit Non-Goals:** No bulk command rewrite, live mutation preview, random-key generation/signing, escrow draining, token journal/cache, library-private-method copy or core hook. No new dependency or required process service.

## Deliverables

- Exact commit SHA, installed/source catalog comparison and reproducible test evidence; core platform handoff for later command packets.
- Complete P1's minimal catalog and 97-entry seed into the descriptor compiler and semantic validator without changing path/arity truth. Adjacent upgraded `<stem>.spec.json` resources override matching seed entries; duplicate upgraded paths fail, ordinary leaf migration needs no shared registry edit.
- Descriptor-backed cold-process integration of P1 output selection and P2 budgets/access, editing only the explicitly reopened catalog/seed from P1. Other integration changes require an explicit infrastructure handoff.
- Public planning/token code callable directly from Python using typed immutable requests and approved ReadSession, with honest unsupported-capability handling instead of fabricated full command previews.

## Observable Acceptance Criteria

1. Discovery reads packaged metadata only: no handler/module import, store setup, secret/config/input read, prompt, HIO or network work. `schema` with no path equals capabilities; leaf schema equals `--describe`; group subsets and unknown-path usage2 are exact.
2. Inventory 97 baseline leaves plus new discovery commands and preserve group help. Legacy schemas/protocol_versions are null, formats `["human"]`, features/exit_codes empty; conservative effects are audited metadata, not readonly proof. Unsupported machine requests fail with 2 before legacy import/construction; no false upgrade through captured text.
3. Fresh upgraded parsers and normalized schema validation agree on flags/types/enums/required combinations; no abbreviation or unknown property is silently accepted. Token-aware output selection respects catalog arities, payloads and `--`; duplicate/invalid selectors use ADR-001 behavior.
4. Validate semantic invariants beyond JSON shape: canonical command/path match; unique paths/flags/input names; conservative effects; static public defaults; secret `writeOnly` without defaults/examples, including nested schemas; safe recovery allowlists; recomputed full-catalog SHA256. Group subsets retain the full revision.
5. Installed wheel contains the schemas/seed/sidecars and emits the same catalog as source. Existing package flags are not evidence that resources ship. Resource inclusion in `setup.py` is conditional on scoped approval; **PKG-ENTRY** removal of dangling `klid` is a distinct decision/item, never a daemon implementation.
6. Plans call no execution factory and write no live Keeper/Baser/Reger/config/contact state or directories. Supported direct-store ReadSession observations are real readonly; missing LC-RO/public derivation hooks return `PREVIEW_UNSUPPORTED`/2 and block affected command promotion.
7. Public plans bind canonical keystore identity, resolved AIDs, relevant Keeper/KEL/TEL/contact/escrow anchors and complete normalized public intent. Freeze input once; aliases/display/elapsed/output/unlock credentials do not authorize or alter the token. No secret/raw secret hash or stored unrevealed next public key enters plans. H-10-sensitive modes stay gated; do not omit relevant secret intent and claim it is bound.
8. Random-key previews are intent-only with null future SAID/digests and reason; exact prediction requires independent pure-path evidence. Compute token with the exact ADR-004 canonical JSON/domain-separated SHA256 bytes; public token is not authentication, consent or universally single-use.
9. Confirmation flags are mutually exclusive; noninteractive missing approval fails with 8 before writes. Reacquire the exclusive lease after any prompt, compare a fresh readonly plan before writable lifecycle, reject stale state with 5 without writable fallback. No domain mutation is implemented here merely to demonstrate confirmation.

From the approved activated Python 3.14 environment:

```sh
python -m pytest /Users/seriouscoderone/code/KERI/keripy-wt-core/tests/cli/common/test_catalog.py /Users/seriouscoderone/code/KERI/keripy-wt-core/tests/cli/common/test_planning.py /Users/seriouscoderone/code/KERI/keripy-wt-core/tests/cli/commands/test_introspection.py
python -m pytest /Users/seriouscoderone/code/KERI/keripy-wt-core/tests/cli/
```

Record separate installed-wheel build/install/cold-subprocess commands from the approved repository packaging workflow, using a fresh throwaway environment and HOME; no remote publish. Required examples include `kli capabilities --output json`, `kli schema vc --output json`, and `kli schema --describe --output json`.

## Adversarial Verification Focus (T1–T9)

- **T1/T2/T5/T7/T8:** introspection stdout/error validity, closed stdin, poisoned imports/input loaders, secret sentinels, exact schema/semantic checks, installed resources and regressions are mandatory.
- **T3/T6:** discovery never starts execution; planning honors inherited budget/readonly consistency and never substitutes an exclusive read lock or asserts coherence against noncooperating writers.
- **T4:** real throwaway LMDB before/after snapshots prove supported planning paths; frozen JSON/digest fixtures prove shape/token examples only, not operation zero writes, cryptographic predictions or mutation safety.
- **T9:** public identity and accepted anchors determine intent; output version1 is separate from protocol versions. No false receipt or issuance completion, event rewrite, rollback claim or new v2 capability is inferred from metadata.

## Consultation & Escalation Triggers

- Consult advisor-keri before domain planning/readonly/derivation/escrow ambiguity. Use accepted W-3 advisory snapshots; unsupported hooks are delivery gates, not permanent exceptions to full migration goals.
- Block for unapproved LC-RO/LC-ROT/LC-RECEIPT/LC-QUERY/LC-GROUP needs, uncertainty about literal-zero-filesystem writes, changed schema/token semantics, missing wheel resources or required unowned-file edits. Escalate reserved choices to human via Supervisor.
- Later dev-commands packets own only assigned leaf `.py`/sidecar files and operation services `services/{identifiers,lifecycle,credentials,coordination,contacts}.py`; common/shared infrastructure stays core-owned. No blanket ownership transfer occurs here.

## Budget & Stopping Conditions

One active implementation item; at most two review correction cycles before Supervisor/Architect/Reviewer re-evaluation. Commit only with assigned-item authority/global Joseph identity; no self-approval, merge, push or unapproved packaging edits.
Every new commit needs fresh exact-SHA review. Report tests, interpreter, actual supported/gated capabilities and downstream native items. Supervisor supplies the approved integrated Phase1 SHA to dev-commands before any command migration claim.
