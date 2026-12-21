# W-17 — Consolidated W-6 source audit

Audit target: **`0c2645fd4a56b03742893a2ff051ec95dd4f21f5`**, parent `59a23e035ac88cb9281f358da5bf483346898a84`, in `/Users/seriouscoderone/code/KERI/keripy-wt-core`.

This completes Supervisor #1107's remaining source sweep. It is a source-audit report, **not a new contract, W-6 approval, a runtime test report, or permission to edit outside W-6 ownership**. Findings refer to this immutable Git object, not attempt 9's changing working tree. Reviewer-adversarial retains implementation acceptance authority. Source matches below are not independently executed acceptance tests.

## Authority and evidence

- Approved W-3/P2: `22abf847`, human #211; [execution packet](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/work-packets/W-3/P2-execution.md).
- Approved W-9/ADR-008: `2c87f9a8`; Decision B #428/#432, Choice X #680 and accepted W-14 `37d5834d` remove the based escrow-list hold. [Admission packet](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/work-packets/W-9/P2-resource-admission.md). Historical draft headers/options do not supersede these rulings.
- Approved W-15 `0b361400`: [conformance memo](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-15-W6-plan-conformance.md).
- Approved W-16 `168bdae8`: [runner/cleanup contract](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-16-W6-runner-seam-decision.md).
- Human #800: existing empty-base `reg/<alias>` remains inactive, including alias==name; legacy execution is bounded only for explicit `--timeout`/`KLI_TIMEOUT`. Secret/lock waits remain bounded. Worker cancellation remains caller-owned; no broadcast (#1019).
- All 22 changed paths versus accepted runtime base `37d5834d` are in W-6's current allowlist. No new dependency, P1 renderer/error/catalog edit, reverse library import, or library edit beyond the approved Notifier line was found. The four P1 classes are AST-identical to the accepted base; `execute(operation, *, policy, budget=None)` is preserved.
- Three private read-only tracks covered runtime/lifecycle, secret/input, and access/storage; architect checked integration and the 16 packet criteria. No helper modified files or posted to the team board.

[Probe script](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-17-source-probes.py) and [results/source hashes](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-17-source-probes.json) use Python **3.14.7**, exact Git objects, extracted definitions and stdlib only. They reproduce three counterexamples: witness default bypass, differing identities for one physical resource, and a 4608-byte overflow detection read. They also verify the four unchanged P1 classes. They import no KERI/HIO/LMDB module, open no protocol store, and use only disposable files/symlinks under `/tmp`; no socket/network operation occurs. No pytest or real CLI operation was run for W-17.

## Consolidated actionable findings

### G01 — A late cancellation replaces a recorded execution failure

Known #1097: [normalization](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/kli.py:470) checks `cancel.requested` before restoring `run.raised`. A typed/generic runner failure followed by SIGINT during cleanup becomes interruption/130, losing its original category and possibly stronger effect observations. The dispatcher correctly suppresses a duplicate escape identical to `run.raised`, so it cannot restore the lost error later. A18's raised rows use `cancel=False`.

**Basis:** W-16 c/d and ADR-005 primary preservation. **Validation:** recorded typed/generic failures with late cancellation, both the same rethrow and a distinct cleanup exception; preserve the first failure, effects, non-retryability and actual cleanup state. Cancellation after mechanical completion still yields 130. This is already included in attempt 9's plan.

### G02 — The shared observer excludes admission and final lease cleanup

Known #1102: [admission](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/kli.py:625) resolves secrets at 547 and acquires the lease at 553 before the observer at 657. The observer ends before normalization/rendering at 673–674 and final lease release at 678. A prior/default handler is not the shared observation required by W-15 E5. [Lease.release](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/services/locking.py:168) removes an fd before unlock/close; a raising SIGINT can lose its ownership and skip siblings. Ordinary unlock/close `OSError`s are also silently swallowed, so BaseException safety alone does not provide cleanup evidence.

**Basis:** ADR-005 §§1–3, W-15 E5, W-16 c. **Validation:** SIGINT during explicit input, lock wait, and lease finalization; every descriptor is attempted, no asynchronous raise splits finalization, and the final reported result includes observed cancellation and real cleanup failures. Normalize/render after the relevant cleanup observations; do not render a pristine result that lease cleanup can subsequently invalidate.

### G03 — Explicit secret sources ignore caller cancellation

Known #1103: [resolve_slot](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/common/secrets.py:108) passes only `deadline` to file/fd loaders. [read_bounded](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/services/secrets.py:125) has no token check and can select for the entire remaining deadline. A marked token on an idle explicit pipe is ignored until input/EOF/timeout; the adapter has no pre/post cancellation check. Lock polling does receive the token.

**Basis:** original shared budget/observation contract, P2.1–2/8 and W-15 E5. **Validation:** cancellation before, during and as an explicit secret read completes, with preserved caller fd/flags, no fallback,130 and no secret diagnostic. H2 does not waive secret-input cancellation.

### G04 — A supplied budget disables direct-main-thread protection

[execute:147](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/services/runtime.py:147) sets `own_observer = budget is None and _is_main_thread()`. Supplying `begin_budget(...)` does not establish that an equivalent observer exists. A direct main-thread call with an explicit budget therefore lacks the promised flag-only protection.

**Basis:** ADR-006 direct-call rule, P2.2 and W-15 E5. **Validation:** direct execution with an explicit budget and SIGINT inside a synchronous commit surrogate; the commit completes, interruption is observed, prior handler restores. Workers still install no global handler and use their own token. Do not infer observer ownership from budget presence.

### G05 — Typed execution misses before/after-stage stop checks

[Factory expansion goes directly to enter](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/services/runtime.py:213). A factory can consume the deadline/mark cancellation, yet new entry work still starts. After recurrence, [finish/success/once/empty-deeds handling](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/services/runtime.py:256) precedes stop checks at 266–270. Thus a last recurrence can produce a new success/pending result instead of the already observed stop. Finalizer cancellation also needs explicit precedence coverage; selecting an outcome before cleanup is not itself proof of a violation when an authoritative typed terminal slot was already recorded.

**Basis:** ADR-005:54–58/81–90, P2.1–2, W-15 E5. **Validation:** stops during factory prevent new entry while already acquired resources are closed; stops during last recurrence cannot be erased by mechanical completion/once. Preserve an already authoritative recorded terminal slot, including the stored failure G01 reset. Exercise finalizer cancellation separately and keep its semantic terminal-result precedence frozen; do not impose the legacy mechanical-finish rule on an earlier authoritative typed result.

### G06 — Typed error normalization and cleanup evidence are incomplete

The factory/entry exception branch at [runtime:215–216](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/services/runtime.py:215) overwrites a previously recorded scope failure with `INTERNAL_ERROR`. `operation.finish()` at 250/256 can throw outside normalization and escape public `execute`. A naturally finishing doer with throwing `exit()` and no finish result takes the internal-failure path at 249–254 without marking cleanup failed; the popped deed no longer reaches later draining. `_with_cleanup_failed:125–134` does not add the required warning.

At adapter boundaries, [_open_habery](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/common/existing.py:117) and `existingHby:252–255` retain close failures only as exception notes, which the normalizer does not consume. [ReadSession.__exit__:149–151](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/services/storage.py:149) can replace a body failure with `CloseFailed`. Reopen-close failure notes at 126–132 are discarded when H12/Q5 replace `StoreUnsupported` with a fresh public error.

**Basis:** ADR-005 §§2–3, ADR-006 normalized boundary, P2.3, W-16 c. **Validation:** recorded failure then factory/entry/finish failure; finite bad-exit doer with no terminal result; original typed/generic/read failure plus failing store/lease close. Keep the primary, attempt siblings, carry redacted `CLEANUP_FAILED`, failed cleanup and retryable=false. After apparent completion, failed cleanup is internal/1. Notes alone are not the result channel.

### G07 — Independently reachable ownership/admission is not implemented end to end

[Typed cleanup](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/services/runtime.py:220) drains root deeds and then explicitly excludes abandoned nested children at 231–234. LegacyRun likewise has root tracking plus the named pure-close pre-entry owners, not demonstrated complete nested/dynamic ownership. Both release leases afterward. Generic `scope.own` is an ownership registry, but the implementation/evidence does not establish complete registration before acquisition for the admitted graphs or prevent failed parents from abandoning writable children.

There is also no profile-bound mediated store-request/open path: `ReadSession.open` accepts arbitrary class/name/base; `ExecutionScope` offers generic `own`/`record`; `_preflight` checks supported/lock-root metadata, not actual requested store paths. Existing profile/factory conformance evidence is already contradicted by G09. A concrete legacy failure is [vc create:152–158](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/commands/vc/create.py:152): Habery opens, an unknown alias fails before its HaberyDoer exists, and dispatch has no owned graph.

**Basis:** P2.3, W9.4, W-15 E1/E4, ADR-005:122–152. **Validation:** failed nested construction/extension/close with independently reachable siblings/dynamic children; undeclared mediated requests and fallback reject before open; actual audited factory footprints match claims. This mandates no particular new registry/open API and does not demand a sandbox for arbitrary Python I/O: existing explicit ownership can suffice when admitted factory conformance is demonstrated. If a legacy graph needs unavailable scope/hooks, return the exact case to Supervisor; neither an unsupported claim nor a new blanket hold is silently authorized.

### G08 — Missing static defaults bypass the witness hold and lease

[Inert parser construction](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/common/catalog.py:182) omits static defaults. `_admit:533–534` supplies environment name/base only; [profile_for:245–246](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/common/runtime.py:245) returns resource-free for `name=None`, before the based-witness hold. The real leaf defaults name to `witness`.

The isolated exact-source probe reproduces **`kli witness start --base b --alias a`** yielding inert `name=None`, profile mode `none`, no hold and zero claims; the real parser later supplies `witness`. `_check_prescan` ignores expected `None`. This bypasses the approved hold, H12 and lease entirely.

**Basis:** W-15 A1, W9.3/5. **Validation:** omitted/static-default/environment/explicit name/base combinations with poisoned witness handler imports and constructors. Resolve actual semantics before admission, without editing the frozen catalog. Cached legacy parser environment defaults also need agreement across repeated in-process invocations; an internal mismatch is not successful support for the configured invocation.

### G09 — Claims do not describe the actual writable resource graph

- Generic Configer claims at [runtime:262](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/common/runtime.py:262) use directory-style path construction, omitting `.json`; [Configer defaults](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/app/configing.py:92) are filed/json.
- [Incept:158–167](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/commands/incept.py:158) always opens an unbased Configer named after the keystore with `headDirPath=args.config`. The profile claims based cf/name and treats that directory option as a config filename at 269–271. `_config_claim:229–233` also unconditionally appends `.json`, ignores fallback/existing extensions and the default base `main` of witness's custom Configer.
- `REGERY_SITES:75–79` omits accepted [escrow list:52](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/commands/escrow/list.py:52), which opens Reger(name=hby.name,base=hby.base).
- Output claims are absent for [export --files:87/104](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/commands/export.py:87), `vc/export.py:123/133/150`, and `ssh/export.py:65/76`. `saidify.py:44–45` overwrites an input file, yet saidify is classified resource-free.

**Basis:** ADR-008 actual resources, W-15 A2, W9.1/4/5. **Validation:** compare declared claims to actual constructor/file footprints under scratch primary and alternate roots, including configuration overrides, file extensions and output modes. Do not treat descriptor mutability/import inventories as proof and do not add blanket holds to hide missing coverage.

### G10 — One physical resource can acquire different locks

[_candidate:58–59](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/services/storage.py:58) uses lexical `abspath/expanduser`, not physical canonicalization. `_claim:222–226` hashes `kind` plus that path using [lock_identity:45–53](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/services/locking.py:45). The probe reproduces different identities for symlink aliases of one physical path and for different kind aliases of the identical path. The whole set also uses a lock directory selected from the primary Keeper's head (`runtime:263`), so profiles with different primary heads can place a shared companion lock in different directories.

**Basis:** W9.1/2, ADR-005 canonical physical coordination, W-15 A2. **Validation:** real subprocess contention for path/kind aliases and a shared companion across differing primary heads. Disjoint profiles still proceed. Deduplication/sorting by the current digest is present but cannot repair differing identities/inodes.

### G11 — Protected-directory and inode stability checks are incomplete

[_ensure_root and _open_lockfile](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/services/locking.py:68) use checked pathnames, not a retained verified directory fd. `O_NOFOLLOW` applies only to the final lockfile component. There is no root identity or post-flock replacement verification before writable access. Store components reject absolute paths but still accept traversal (`storage:79–82`).

**Basis:** W9.2, W-15 A2, ADR-005 stable protected lock metadata. **Validation:** directory swap and lockfile replacement across check/open/flock, ancestor symlinks and traversal inputs; verify before any writable store access. Existing final-symlink/mode and unchanged-inode death-reuse tests do not cover these races.

### G12 — Resolved paths can deterministically differ from writable openers

[resolve_store_path:85–91](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/services/storage.py:85) selects an existing alternate before a missing primary. HIO 0.7.21 `Filer.remake:343–394` tries usable/creatable primary first and falls back only on failure. Conversely, an existing inaccessible primary is selected without matching the actual fallback decision. No later writable-path reconciliation/pinning establishes equality.

**Basis:** W9.4, W-15 A2/A3. **Validation:** alternate exists while primary is missing but creatable; primary exists but is unusable; compare declarations/read guards to actual writable paths entirely in scratch. This is separate from the already acknowledged LC-RO disappearance race.

### G13 — H12 state is stale after waiting for the lease

[_admit:551–553](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/kli.py:551) observes aeid/missing status before acquiring the exclusive lease; only Q5 is revalidated after it. `init.py:113` opens raw Habery, not setupHby's fresh guard. A's encrypted init can observe missing; B creates an unencrypted store before A gets the lease; A then opens that existing empty-aeid store with a supplied passcode.

**Basis:** actual-missing creation exception, W-15 A3, ADR-005 exclusive-transition revalidation, P2.9. **Validation:** orchestrated cooperating creation race; H12 rejects before A's writable open after B's empty-aeid creation. No blanket init exemption.

### G14 — A free lock can be acquired after budget expiry

[_flock_until:151–166](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/services/locking.py:151) checks deadline only after contention. An expired ordinary operation budget can still acquire every free claim, including after expiry between claims.

**Basis:** P2.1/6, W9.2 and the original before-each-resource rule. **Validation:** fake monotonic expiry before/between free claims, with partial release. Preserve the separately approved explicit zero-lock-timeout one-pass behavior; zero is not ordinary expired-budget success.

### G15 — Secret-source selections can be repeated or silently discarded

[Runtime flag parsing:139/142](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/common/runtime.py:139) overwrites repeated file/fd options; literal passcodes use ordinary argparse store. ADR-003:64–65 requires repeated singleton sources to conflict even when values match. The bridge strips salt/seed/new file/fd flags and attaches them only to its preliminary Namespace, but [resolves passcode only](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/kli.py:547) and forwards only `bran` to the actual handler. `init --salt-file ...` can silently fall back to random derivation (`init:94–102`). Deferred leaf wiring does not authorize accepting and ignoring an explicit source.

**Basis:** ADR-003 source/secret-config rules, P2.7/9. **Validation:** repeated literal/file/fd sources before any read; exact selected values reaching supported operations; unimplemented new source flags must not silently succeed with different material. Resolve within ownership or truthfully reject the unsupported new feature before effects, not an entire old leaf. Test the required forbidden-secret-config classification; generic unknown-field rejection alone does not establish it.

### G16 — Noninteractive policy and init conflicts are not enforced before prompts

`flags.non_interactive` affects H12's existing-store check but is not passed into [the input gate:654](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/kli.py:654). Missing-store init passes creation admission and then [calls getpass inside HIO:83–87](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/commands/init.py:83); the gate can implicitly read a piped secret. `--nopasscode` plus a selected bran is not conflict-checked: prompt is skipped, but bran is still forwarded at 96. Seed/aeid/passcode conflicts are likewise not established by current admission.

**Basis:** ADR-003 §1a, P2.9, W-16 noninteractive rule. **Validation:** real init admission with poisoned prompt/read/HIO/constructor sentinels, absent credentials and conflicting inputs; missing required input yields 8 before prompts/writable setup, implicit stdin is not an explicit secret source. Existing human interactive behavior remains available in its allowed mode.

### G17 — Overflow detection consumes more than 4097 bytes

[read_bounded:144–153](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/services/secrets.py:144) reads another512 bytes after accumulating4096, then rejects. The isolated probe consumed **4608** bytes from a larger source before `SECRET_TOO_LARGE`.

**Basis:** ADR-003:140–141, P2.7/8. **Validation:** count total source consumption for inputs well beyond4097; overflow detection consumes at most 4097, while preserving caller descriptor/flags and strict framing.

### G18 — Publication traversal and combined failure evidence are incomplete

[publish_secret_file:326](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/services/secrets.py:326) opens the full parent pathname once; `O_NOFOLLOW` does not protect symlinked ancestors. Following a write/link failure, a subsequent staging-unlink failure is swallowed at 391–395, leaving no cleanup-failure evidence; the original write/link failure still propagates. A directory-fd close error at 396 can replace an already linked `written=True` result with a raw exception. Successful-link unlink/fsync evidence is implemented but does not cover these combined paths.

**Basis:** ADR-003 safe directory traversal/publication-state rules, P2.8. **Validation:** symlinked ancestor creates no staging/destination; combined link+unlink failures retain redacted cleanup state; post-link directory-close failure retains final publication. Never delete the final link or imply it can be recreated safely.

## Exact Q5 applicability follow-up, not a new blanket refusal

[rotation_integrity:194–200](/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/services/storage.py:194) skips groups and unknown state, checks equal lengths/order/digest codes and warns rather than refusing for residue. Those parts source-match. Nontransferable identifiers can nevertheless report `checked=True`/match; the current test asserts that. Missing `sits` reports a match when accepted `state.n` is empty. The corrected W-15/Q1 table says nontransferable is not applicable and a known local single-controller missing `sits` is invalid state. Reconcile those precise cases with advisor-keri; this note authorizes neither a broader refusal nor unrevealed public-key output. The four documented indirect rotation sites remain the approved explicit coverage gap.

## Criterion coverage

| Packet criterion | Source assessment at audit SHA |
|---|---|
| P2.1 finite/default budget | Numeric validation and one budget present; G02–05/G14 leave stage/observation gaps. |
| P2.2 once/cancellation/direct/worker | Per-thread input routing and caller tokens present; G02–05 leave observer/direct/post-step gaps. Legacy once remains explicitly unmigrated. |
| P2.3 outcome/ownership/cleanup | Signature/types match; G01/G05–07 leave primary, nested ownership and cleanup evidence gaps. |
| P2.4 readonly storage | Closed construct → preset path → readonly/reuse and no writable retry present; G06/G12 plus acknowledged LC-RO limit. |
| P2.5 canonical writer protection | Pre-handler lease bridge present; G08–12 prevent complete physical coverage. |
| P2.6 lock waits/zero/reads | Shared passed deadline, zero-once and cancel polling present; G14/G02/G10–11 remain. Legacy readers' exclusive lease and unproved cross-store snapshots are explicit limits. |
| P2.7 all secret sources/framing | Scalar framing/bundle redaction/input-file checks present; G15/G17 and forbidden-config classification need evidence. |
| P2.8 file/fd/publication | Safe input component walk and borrowed-fd handling present; G03/G17/G18 remain. |
| P2.9 H12/input/conflicts/B10 | Existing-store H12 and context-managed B10 JSON reads present; G08/G12–13/G15–16 remain. |
| P2.10 next-key guard | Post-lease production call and ordered code-aware comparison/residue non-refusal present; exact applicability follow-up above. |
| W9.1 actual physical contention | G09–10/G12 unmet. |
| W9.2 order/partial/inode/deadline | Identity sorting/exclusive-wins/partial release present; G02/G10–11/G14 remain. |
| W9.3 pre-import holds | Explicit-name approved hold branches present; G08 defeats default-name admission. |
| W9.4 actual declared access/fallback | G07/G09/G12 and readonly cleanup in G06 remain unmet/unproved. |
| W9.5 inert/free modes | Inert descriptors/machine guard present; G08/G09 misclassify actual resource use. |
| W9.6 H14 routing/warning | Approved one-line based Noter change, empty-base/injection behavior and exact pre-handler warning source-match; independent persistent-store tests not rerun here. |

## Disposition and limits

The W-17 source sweep is complete; the implementation is not thereby accepted. Attempt 9 must be reevaluated against this whole batch rather than only G01–03. Every listed gap has an existing contract basis; this report grants no new public flag/type/error schema, dependency, library edit, migration, hold or refusal. Repairs inside current ownership can proceed only under the active claim. A needed leaf extension, library hook, unknown ownership disposition or unsupported graph returns through Supervisor/advisor and the existing reserved-decision process with the exact case.

Known limits remain separate: blocking syscalls are not safely preemptible; LC-RO's disappeared-path race is not fixed; LMDB's own suppressed close errors cannot be certified by a wrapper; legacy readers are still writable/exclusive; generator publication is not leaf-wired; Mailboxer and pre-Habery Configer ownership gaps are recorded, not repaired; H11 dispatch, H5 repair and four indirect rotation sites remain out of scope; old Notifier data is not migrated. W-12 stays parked. None is a license to misreport observed cleanup or lease coverage.

There was no execution of protocol/library lifecycle repros, no full regression run, and no adversarial T1–T9 acceptance in W-17. The three executed stdlib counterexamples and P1 AST comparison are narrowly identified above. Source absence/unproved conformance is labeled as such. The next independently reviewed W-6 SHA, its controlled real-store/fault/subprocess evidence, and explicit scope decisions remain the acceptance basis.
