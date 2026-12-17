# ADR-008: Persistent resource identity and lease admission

- **Status:** Proposed; W-9/Q1 answered; no implementation authority
- **Date:** 2026-12-17
- **Author:** architect
- **Reviewer:** reviewer-adversarial; exact-SHA review pending
- **Human Approval Required:** Yes: Decision A's named compatibility holds and narrow P1 reopening; Decision B's H-14 library edit and notification transition policy
- **Related Work Item:** W-9; W-6 depends on this contract; H-14 needs explicitly extended W-6 ownership, other library corrections need separate items
- **Advisory Memos Cited:** [Immutable W-9/Q1 response](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-9-Q1-response.md), board343, and [Q1a transition clarification](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-9-Q1a-transition-clarification.md), board369; Q1 corrects board313/F-16 via F-17

## Context

Accepted [ADR-005 section 5](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-005-hio-timeouts-and-lmdb-locking.md:198)
groups an operation's stores behind a canonical Keeper lease. That is insufficient
when library defaults open a companion store outside that identity or when one
handler opens several keystores. Unknown resource profiles already fail before
construction; this supplement makes the required evidence for a known profile explicit.

The source pin is `c8c1870c60744d505eba82602c83cb4796085f31`, unchanged by the
documentation branch through `d277de7348622524de586680502c6922de7f81d4`.

| Source evidence | Consequence |
| --- | --- |
| [Notifier default](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/notifying.py:354) supplies name/temp but omits Habery base. | Same-name, different-base owners can share one physical Noter. A base/name lease does not protect that overlap. |
| [Noter path classes](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/notifying.py:190) use primary `keri/not` or alternate `.keri/not`. | `~/.keri/not` is a fallback, not a universal location. HOME-only test isolation is insufficient. |
| [Notification verification](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/notifying.py:463) uses the selected Habery's signator; [removal](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/notifying.py:394) deletes before verification. | `Notifier.getNotes` fails on foreign signatures, but CLI notifications list bypasses that verification and displays both owners' notes. Serialized access cannot separate mixed ownership; removal is not a safe migration filter. |
| [Multisig demo](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/multisig/demo.py:16) constructs three group services; [witness demo](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/witness/demo.py:56) constructs six witness identities. | One caller `--name` cannot cover the graph, and constructors can open stores before scheduling. |
| [Escrow registry](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/escrow/list.py:50) omits base; [witness setup](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/indirecting.py:59) omits Reger base and uses the witness alias. | `db=hby.db` supplies a cache reference, not the Reger storage identity. Actual CLI paths need separate correction/admission. |
| Default [Verifier](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/vdr/verifying.py:125) omits Reger base; default [Respondant](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/storing.py:164) omits mailbox base/temp. | Current CLI call sites bypass these default branches through injection (W-9/Q1); actual injected paths still need auditing, including the witness Reger above. These defaults alone add no CLI refusal reason. |

The current binding [introspection standard](/Users/seriouscoderone/code/KERI/agent-teams/kli-agentic-upgrade/assessment/agentic-cli-standards.md:73)
requires honest capabilities. Catalog effects disclose a conservative union;
they are not an ownership or lease profile. Primary `mutability` cannot authorize
reads or select confirmation: irreversible checks use the full effects set.

The advisor reproduced the signed-note collision and the CLI's unverified mixed
listing, distinguished in its memo as N1 versus C4. Architect independently ran
the isolated library subset N0–N11/E1/E2; CLI/network traces remain attributed to
the advisor. The [validation record](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-9-constructor-validation.md)
also contains a separate no-LMDB constructor-argument check. No production store
or network flow is used by architect's checks.

## Decision A: CLI resource admission and complete lease sets

This supplements only ADR-005 sections 5/6 and the associated P2 ownership and
acceptance criteria. All existing deadline, signal, readonly/no-create, secret,
cleanup and public output contracts remain in force. No public descriptor field,
RunPolicy/outcome field, process exit code or `execute` signature is added.

1. **Declare before construction.** An immutable internal operation/access profile identifies every persistent store/file that the selected mode can open, including hidden/nested factories, companion stores, all keystores and configuration writes. Resolve actual selected primary/alternate roots, base/name, injected-store identities and physical paths from frozen validated inputs. Do not instantiate a handler or writable store to discover its footprint. Input-file resolution shares the original budget and secret rules.
2. **Check ownership before locking.** A known misrouted or unresolved store cannot receive a safe-ownership claim. After explicit human approval of the named holds below, unsupported execution returns `UNSUPPORTED_CAPABILITY`, usage/2, before command implementation import, constructors, data-directory creation or network activity. No dummy identity, runtime fallback, global lock or extra path lease legitimizes a store owned by another keystore. The profile is internal metadata, not a new public schema or an inference from `effects`. Do not enable a new refusal of another working command without listing it for human approval.
3. **Preserve the canonical keystore lease.** Use the existing ADR-005 identity/inode for each affected keystore. In addition, require a lease claim for every actual persistent path that may be written, including companion Noter/Mailboxer/registry/configuration resources. Reuse that same physical-path identity wherever profiles overlap. Pure read observations need no exclusive lease; a claimed coherent multi-store observation takes matching shared claims for its resource set.
4. **Acquire one closed set.** Canonicalize and deduplicate all claims before effects; exclusive wins over shared for the same identity. Use an unambiguous kind-qualified identity in the protected installation lock directory, preserving existing keystore-lock identities. Sort by the canonical lock identity bytes globally and acquire in that order. No lock upgrade, surprise acquisition or post-lock path fallback is allowed after effects begin. Unsupported expansion aborts before construction rather than discovering a larger graph at runtime.
5. **Keep one budget and lifetime.** One `lock_deadline = min(operation_deadline, lock_start + explicit_lock_timeout)` covers the entire set; an omitted timeout uses the remaining operation deadline. Zero means one nonblocking pass, at most one attempt per unique claim. On contention, cancellation, permission error or other failed acquisition, release every claim already acquired, without opening data stores. Retain all claims through the existing owned cleanup/quiescence contract and release in reverse acquisition order. Stable inodes are never unlinked/replaced. Existing exits 6/130/4/2 and the original deadline rules apply.
6. **State the supported coverage.** The preferred W-6 scope includes Decision B, so the eighteen direct Notifier callers are not refused merely for using `--base`. It proposes only the four named compatibility holds below. An additional unresolved legacy profile blocks activation/release of that coverage and returns to Supervisor/human with the exact affected invocation; it is not a blanket permission to shut down more commands. A source-pattern scan is not proof of a complete nested profile. Generic typed service scopes still reject undeclared requests under the existing API contract.

### Named compatibility holds requiring explicit approval

| Invocation | Proposed W-6 behavior and release condition |
| --- | --- |
| `kli multisig demo` | Refuse before options-file/handler construction until a separate migration freezes the file once and declares/owns every resource. The baseline opens twelve stores across three identities from one file read; preflight parsing followed by the unchanged handler would reopen that pathname. |
| `kli witness demo` | Refuse before configuration/store creation or port binding until separately migrated. The baseline creates eighteen stores/config files before the loop, then can add twelve registry/mailbox stores and twelve ports. |
| `kli escrow list` with nonempty `--base` | Refuse until the separately scoped D-ESCROW-BASE change routes and owns/closes the correct Reger. No false empty result from the unbased registry. Empty-base handling still needs an otherwise valid profile. |
| `kli witness start` with nonempty `--base`, or an empty-base profile whose alias registry belongs to another keystore | Refuse until a separate witness-Reger routing decision resolves ownership. An extra lock on `reg/<alias>` is not a fix for ignoring base or opening another owner's registry. |

These holds require the human to approve their names and conditions, not merely
approve "better locking". W-6 must wait if that approval is absent. The full
supported/held profile inventory accompanies its implementation review. Existing
help/discovery remain available, and no descriptor is promoted by a profile.

An empty-base witness invocation is not implicitly covered by its caller's
`--name` lease. Its actual profile must include `Reger` at `reg/<alias>` and
`Mailboxer` at `mbx/<base>/<alias>`, separately from the selected Habery name.
That alias-named registry may already belong to another keystore. Establish the
actual ownership/overlap: a known foreign registry is unsupported under the fourth
named hold and must not be opened. If attribution is unresolved, keep that exact
case inactive and return it to the human before activation under the rule for
additional coverage above. No blanket empty-base refusal or alias-equals-name rule is inferred.

Different primary keystores still have different primary lock identities. They
may contend on an additional physical-resource claim only when that actual
resource is shared under an explicitly valid profile. Wrong-owner aliasing is
rejected instead. Direct library callers and old nonparticipating CLI processes
remain outside the cooperative guarantee; no isolation or atomic transaction
claim is added for them.

The effect-free `Operation` from [ADR-006](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-006-command-service-boundary.md:117)
already carries an access declaration. P2 may define the internal frozen claim
and scope types there without changing the four existing P1 policy/outcome
types. Services receive typed requests and resolved claims; environment/argv and
catalog lookup remain in the CLI adapter. Library packages never import this code.

These are conformance obligations for audited cooperating factories, not a Python
filesystem sandbox. The owned scope rejects undeclared resource requests before
opening them. Opaque library constructors need source-pinned footprint and
lifetime evidence before admission; if that evidence is unavailable, reject the
profile. Do not claim that this API can intercept arbitrary Python or direct
library I/O after it has already happened.

## Decision B: H-14 notification base propagation and transition notice

The preferred human-reserved library change, verified by W-9/Q1, changes only
Notifier's default store branch:

```python
self.noter = noter if noter is not None else Noter(
    name=hby.name, base=hby.base, temp=hby.temp)
```

`Noter` already forwards `base` through `**kwa`; no constructor signature or
injection behavior changes. Empty-base routing remains unchanged. This candidate
does not propagate arbitrary custom storage heads, make Noter readonly, fix
Notifier removal verification, migrate notes or repair the other constructors.
Those are separate decisions. No current CLI command supplies a custom Habery
head (advisor source audit); direct Python callers with custom roots must use
explicit owned injection or retain unsupported coverage rather than receiving a
false root-isolation claim.

Preexisting nonempty-base notifications may be in the old shared unbased store.
Changing the default location can make the new correct store initially empty;
that is a compatibility decision, not evidence that no notifications existed.
Never move, merge, re-sign, discard or delete the shared legacy rows implicitly,
and never use `Notifier.rem` to select owners. Empty-base stores keep their old
contents, including any already mixed rows; H-14 does not repair that history or
the CLI's existing raw-note verification behavior.

Authorize this only with an explicit pre-upgrade transition decision: operators
finish/reconcile prior pending requests with the **previous kli/application and
previous keripy version before upgrading**. The changed based CLI cannot show
those old notes, so its runtime warning is too late to perform that prerequisite.
Existing shared rows stay byte-for-byte in place; a migration/ownership tool
requires separate design and approval. If upgraded use has already created new
notes, switching versions hides one store or the other: inspect/reconcile both
under a separate plan rather than automatically downgrading.

The library edit affects **every Python consumer using Notifier with a nonempty
base**, not just `kli`; the Q1a source audit independently confirms Locksmith's
main vault is one such consumer when configured with a nonempty base.
Only the CLI adapter emits the warning below. The library stays presentation-free
and other applications get no automatic notice. Human Decision B must therefore
cover the shared-library behavior and coordination of affected application
upgrades; no application code change or broad upgrade is authorized here.

For CLI execution that uses Notifier with a nonempty base, emit the following
public static warning once per invocation, **before any affected Noter open or
notification read/write, including `notifications list` without a note mutation**:

```json
{"code":"NOTIFICATION_NAMESPACE_CHANGED","message":"Notification storage now follows --base. Older shared notices are not moved. Pending requests must be reconciled with the previous kli before upgrading; this invocation cannot show or migrate those notices."}
```

Use the existing human stderr/typed warning path; future upgraded machine output
uses the unchanged warning shape. Do not read, expose or count old shared notes
to produce it; no warning on help/discovery. This notice is not a new consent
flag or an approval bypass. Its output/visibility change is part of the explicit
human Decision B. Prefer landing B before or with W-6; do not substitute a
lock-only mixed-ownership interim or refuse its eighteen callers without another
explicit human choice. H-14 fixes routing only, not their lifecycle/feature claims.

## Other Scoped Findings

`escrow list` needs its own CLI correction to pass `base=hby.base` to Reger and
to own/close that independent handle. A base-only edit is not a readonly fix.
Verifier, Respondant and witness-setup defaults are separate library candidates.
None is included in W-6 or authorized by Decision B. Do not copy library
initialization into the CLI or monkeypatch constructors as a workaround.

## Architectural Invariant Check

- **LMDB sole source of truth:** Coordination files contain no duplicate event/notification journal or migration authority.
- **Python 3.14 / HIO:** Existing stdlib flock and owned execution remain; no dependency or persistent service is introduced.
- **Library boundary:** Decision B is a narrow proposed library fix; CLI services, transition rendering and resource profiles stay above the library.
- **Backward compatibility:** Primary leases, public schemas and command spelling are unchanged. The four named holds, transition warning and nonempty-base data visibility require explicit human approval. No unrelated subcommand shutdown is authorized.

## Alternatives Considered

1. Lock only base/name or the caller's keystore: misses physical companion aliases and multiple constructor-opened keystores.
2. Add only a Noter-path lock: serializes shared data but does not establish owner/signator correctness.
3. Lock every invocation globally: hides unresolved ownership, serializes independent keystores and still cannot separate mixed rows.
4. Acquire additional leases as constructors reveal stores: loses the before-writes guarantee and permits inconsistent acquisition order.
5. Silently migrate/filter old notices or patch every missing-base call together: expands behavior/data scope without an approved repair design.

## Observable Acceptance Criteria

1. Two independent processes with distinct primary keystores and one declared legitimate shared physical resource contend on that resource; unrelated complete profiles proceed independently. Canonical aliases contend on one verified inode. Wrong-owner Noter/Reger/Mailboxer profiles fail before any implementation import/open.
2. Test reversed input claim order, duplicate/shared/exclusive claims, partial acquisition failure, zero-timeout one-pass behavior, shared total lock deadline, cancellation, unsafe paths and process death. All partial claims release; stable files remain. Existing P2 inode/race and noncooperating-writer limits still apply.
3. Both demo commands fail usage/2 before constructors in W-6; no live LMDB/config/file/network side effects occur on rejection. Enabling either requires a separately scoped migration/profile and review. Public options-file inputs cannot silently select a new graph after admission. Verify both named nonempty-base registry holds and do not invent extra command refusals.
4. Scope-mediated undeclared requests, root fallback and lease upgrades reject before opening resources. Instrument opaque nested/failing constructors only in disposable tests: a footprint mismatch invalidates the profile, which then rejects before dispatch. Do not claim production interception of arbitrary Python I/O. No successful outcome is returned with active write-capable cleanup or released protection.
5. Prove the admission bridge runs before legacy command-tree import; source environment/secret resolution remains bounded under the original budget. Preserve help/discovery behavior and all P1 output/policy/outcome tests.
6. Decision B, if approved: isolate every primary/alternate test root under scratch; prove same-name/different-base Noter paths and signatures separate, explicit injection and empty-base behavior remain, and old shared store bytes are unchanged. Include persistent tests, since independent temporary heads can mask the alias. Verify the exact static warning before every affected Noter open/read/write, explicitly including notifications list without a note mutation; no old-note reads and no help/discovery warning. Pre-upgrade instructions name the previous application/library version and disclose that non-CLI consumers receive no automatic warning. Do not claim custom-head, verified legacy-note display or migration coverage from the base-only patch.

W-9 is documentation only. No runtime conformance, library fix, data migration
or broad safe-dispatch coverage is asserted by this ADR.
