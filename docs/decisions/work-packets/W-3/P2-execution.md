# Work Packet — W-3/P2: Secret input, owned execution and storage access

- **Status:** Draft packet; not a native implementation item or permission to start.
- **Objective / Phase:** Phase 1 — shared budget, bounded secret I/O, HIO outcomes and cooperative LMDB access.
- **Owner Role / Member:** dev-core; **Reviewer:** reviewer-adversarial.
- **Dependencies:** Independently accepted exact P1 SHA, W-3 review and explicit human Phase 0 freeze, including selected compatibility/library candidates.
- **Applicable ADRs:** ADR-001/003/004/005/006 in `/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/`; frozen W-3 SHA controls.
- **Worktree & Branch:** `/Users/seriouscoderone/code/KERI/keripy-wt-core`, `feat/kli-core-runtime`.
- **Base:** W-2 `53626c8e6f2039e85ff6d48dca30be299f9e80da` plus exact approved W-3/P1 integration SHAs supplied and fast-forwarded by Supervisor; never `main`.

## Admission and Scope & Ownership

Supervisor supplies an actual native work ID, exact accepted base and approved interpreter before claim. Never implement under W-3/P2's draft correlation alone. Claim before edits; stop if refused.
The four P1 policy/outcome types are frozen inputs. This packet explicitly reopens core-owned services/types.py sequentially to ADD the approved OperationRequest/Operation/ExecutionScope/ExecutionBudget contracts from ADR-006; do not change the existing four types or P1 entrypoint/output modules. Other integration changes require a scoped follow-up/reopened item.

**Files / Modules Owned** (brace lists enumerate the only allowed files):

- `/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/common/{parsing,existing,config,secrets,runtime,locking}.py`.
- `/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/services/{types,runtime,storage,locking,secrets}.py`.
- `/Users/seriouscoderone/code/KERI/keripy-wt-core/tests/cli/common/{test_secrets,test_runtime,test_locking,test_storage,test_config}.py`.

**Allowed Interface Changes:** ADR-006 `begin_budget(policy) -> ExecutionBudget` and `execute(operation, *, policy, budget=None) -> ServiceOutcome`; owned `ReadSession`/`WriteSession`; ADR-003 redacted `SecretBundle` and explicit source-handle loaders. Common modules are adapters to those services, not duplicate engines.
Create the CLI budget **before** secret/public input resolution; pass its immutable monotonic start/deadline and cancellation observation through loaders and execution without resetting. Direct callers may start it at execution admission.
Main-thread direct execution owns a scoped cooperative SIGINT observer unless the caller supplies an equivalent one; worker threads never install global handlers. CLI input and execution share the same budget/clock/observation; only bounded input-before-writes may raise to unblock, while commits use a flag-only observer.
`Operation` construction is effect-free; register owned stores/doers/lock before factory entry can fail. Services accept typed requests and explicit sources, never argv/environment, prompts, renderers or exit codes.
Audited **B10** common-config file handles belong here: use owned/context-managed files on success and parse/validation failure. Leaf `vc/create.py` handles remain with its later command packet. B9 display belongs to P1.

**Explicit Non-Goals:** No leaf operation migration, planner implementation, discovery catalog, new dependency, library monkeypatch, copied private initialization or approved-looking writable read fallback.
**LC-RO/LC-CLOSE** are library candidates, not permission to edit `core/`, `db/`, `habbing.py`, `keeping.py` or other unowned library files. Missing approved hooks block affected read/preview coverage; direct supported readonly inspection is not full Habery support.
Apply answered [W-3/Q1](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-3-Q1-response.md), [Q2](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-3-Q2-response.md), and [Q3](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-3-Q3-response.md); preserve the source-verified Q2a no-create caveat in ADR-005.

## Deliverables

- Exact commit SHA, changed files and fault-injection/subprocess evidence against the frozen ADRs; independently reviewable shared execution/storage APIs.
- One budget/deadline and one resource tree covering nested/dynamic doers, store lifetime and cooperative writer lease; typed outcome/effect slot recorded before HIO unwinding.
- Bounded secret loading/publication and a compatibility adapter preserving audited derivation; no service prompts or raw traceback/logging leakage.
- Where explicitly human-approved, legacy keystore dispatch acquires the cooperative writer lease **before handler import/construction or any writable open**. Preserve ADR-005's audited `time`/`salt` and conditional `version` resource profiles without dummy stores. This does not relabel old commands upgraded or constrain old processes/direct-library writers.

## Observable Acceptance Criteria

1. Enforce the default 30-second, finite positive operation timeout; reject zero, negatives and non-finite numbers before input/store work. One global monotonic deadline includes secret reads, lock wait, setup and execution. A stalled blocking syscall remains an explicit limitation, not a claimed hard preemption guarantee.
2. `--once` is one bounded pass: unmet execution goal is pending/conflict, exit 5; inspection may return 0 while accurately reporting pending. Escrow processing can accept/delete rows and needs writer access. SIGINT is observed independently of HIO; test CLI/main-thread direct calls, worker cancellation, input interruption, flag-only commit windows and handler restoration.
3. Record outcomes before unwind. The outer runner owns injected stores and independently reachable nested graphs, including failed constructor/extension cleanup. Do not return a plain outcome while work or deferred finalizers can still write. `.done`, HTTP200, `ctel` and generator completion do not prove delivery; require accepted state and exact receipt policy (`ccrd` is credential-local completion, not TEL witness proof).
4. Stable existing-path reads use `reopen=False`, verified preset `store.path`, then `reopen(readonly=True, reuse=True)` to avoid directory chmod. HIO still remakes a disappeared path: all advertised race-safe no-create paths require approved LC-RO, not preflight alone. Test encrypted injection with readonly config/no config-OOBI/signator writes; unencrypted/migrating/damaged/unsupported paths fail closed. Use current `vdr.eventing.Reger`, never silently adopt separate `acdc.RegBaser`.
5. Lock canonical selected root/base/name/actual Keeper identity before all writable Keeper/Baser/Reger opens; no alias key or post-lock path fallback. A stable `0600` lockfile in a protected directory is never unlinked/replaced; test inode/symlink/permission races and process death.
6. Omitted lock timeout shares the remaining global budget; an explicit finite value >= 0 is capped, and 0 means one `LOCK_NB` attempt. Contention expiry is exit 6 before writes; cancellation is 130, other execution expiry 7. Concurrent readonly readers have no exclusive lease; cross-store coherence is proved with the approved mechanism or explicitly not claimed.
7. All secret slots obey one explicit-source/env precedence with no fallback after selected-source failure; 4096/4097-byte bounds, LF/CRLF framing, UTF-8/NUL/embedded-newline cases, duplicate witness keys/AIDs and invalid secret-config properties are tested.
8. Secret files require safe path/fstat owner0600 checks; fd input preserves caller descriptor/flags while documenting consumption; open pipes time out on the shared budget. Atomic no-clobber generator publication preserves observed publication across cleanup errors; no output secret/digest.
9. Read aeid through the approved noncreating readonly path before ANY writable open. Existing empty-aeid plus any selected passcode (explicit or environment) fails usage2. Test the H-12 damage guard, seed/aeid/passcode conflicts and nopasscode conflicts before expanding fallback. Never fix passcode set/remove dispatch without the H-11 derivation/reopen decision. Noninteractive missing input fails with 8 before prompts or writable opens. Derivation compatibility is unchanged; unsafe transformation or missing KERI lifecycle hooks requires advisor/human resolution. DEBUG/logging and bundle representations expose only public allowlisted information.
10. Implement the readonly next-key digest consistency check; a digest mismatch may independently fail `INVALID_STATE`/5. Until approved H-5 repair ships, do not refuse solely for a leftover replay row: keep current rotate available and warn publicly that the accepted next-key count may differ. No private-row repair, automatic retry, emergency override or unrevealed next public key output. H-5 must prove failed rotate -> different-count retry whose accepted KEL commits that count -> further successful rotate, never deleting KEL-committed keys. A stronger residue guard cannot ship alone.

From the approved activated Python 3.14 environment:

```sh
python -m pytest /Users/seriouscoderone/code/KERI/keripy-wt-core/tests/cli/common/test_secrets.py /Users/seriouscoderone/code/KERI/keripy-wt-core/tests/cli/common/test_runtime.py /Users/seriouscoderone/code/KERI/keripy-wt-core/tests/cli/common/test_locking.py /Users/seriouscoderone/code/KERI/keripy-wt-core/tests/cli/common/test_storage.py /Users/seriouscoderone/code/KERI/keripy-wt-core/tests/cli/common/test_config.py
python -m pytest /Users/seriouscoderone/code/KERI/keripy-wt-core/tests/cli/
```

## Adversarial Verification Focus (T1–T9)

- **T1/T2/T3/T5/T6/T8:** subprocess errors/partial state, poisoned prompts, deadline/SIGINT, secret sentinels, independent-process contention and existing regressions are required evidence.
- **T4:** demonstrate readonly access invariants with throwaway real LMDB stores; full operation dry-run proof belongs to P3/later migrations. Never replace real readonly evidence with mocked constructors.
- **T7:** unsupported storage/locking paths cannot advertise corresponding features; installed catalog assembly follows P3.
- **T9:** accepted state and exact receipt policy determine success. LC-ROT/LC-RECEIPT/LC-QUERY and escrow/version issues stay explicitly gated; cancellation is never rollback.

## Consultation & Escalation Triggers

- Consult advisor-keri before HIO cancellation/cleanup, Keeper/Habery/Regery readonly work or derivation changes; apply the frozen W-3 advisory snapshots and W-2/Q1 evidence.
- Block on unapproved LC-RO/LC-CLOSE requirements, literal-zero-write coordination ambiguity, noncooperating-writer assumptions, new platform limitations, failed tests or a need to change P1 types/entrypoint. Do not invent a fallback.
- Human-reserved legacy locking/strict secret/generator behavior needs explicit approval. **PKG-ENTRY** is a separate packaging item, not this claim and not permission for a daemon or new installed command.

## Budget & Stopping Conditions

One active implementation item; maximum two review correction cycles before Supervisor/Architect/Reviewer re-evaluation. Each new commit invalidates prior review.
Commit only under the actual assigned item's authority/global Joseph identity. No self-approval, merge or push. Report exact SHA, interpreter/test results, supported versus blocked coverage and remaining native follow-ups. P3 starts only after independent exact-P2 acceptance and a new claim.
