# ADR-012 — Exact LMDB targets and witness library hooks

**Proposed · W-44 · 2026-12-19 · architect → reviewer-adversarial → human via Supervisor in VS Code**

[ADR-011, lines 147–164](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-011-isolated-node-runtimes.md:147) at `48a4c7ff20b9ee9fc159e17e96bc743ba0cfdbc1` is the approved policy (#2361). This proposal defines a subset of step (a). It grants no edits or runtime clearance. Per #2404/#2406, decide H1 separately from H2 below. Even accepting both leaves startup blocked.

## Evidence and scope

Python 3.14, keripy `c8c1870c60744d505eba82602c83cb4796085f31`, HIO 0.7.21, lmdb 2.3.0, Falcon 4.3.1. Apply diagnostic deltas against accepted W-38 `b927de98df7d5a96980405fed3ff9d901d953196`, including its existing Clienter and Oobiery signatures. Reconcile both pins on an accepted integration parent before allocating work. [D1 source inventory](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-44-D1-source-obligations.md) records native file flags, control paths and evidence limits. This is source analysis only.

- [Q1](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-44-Q1-exact-target-request.md) and [advisor #2396/#2427 including A and B](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-44-Q1-advisor-response.md), SHA256 `251e75b150cb5b41f2b72a428c58593fca6237e5b3e8677e5506748374016401`.
- [Q2](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-44-Q2-witness-composition-request.md), [Q3](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-44-Q3-witness-diagnostics-request.md) and [advisor #2408/#2411 including A](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-44-Q2Q3-advisor-response.md), SHA256 `494a3e6c66c81fe089eb50b1ccb4f91c85461211fff59d4b37cb588614b6dafa`.

These snapshots preserve earlier alternatives and qualifications. The following contracts govern the proposal. Python library services own behavior, HIO owns scheduling and LMDB remains authoritative. No CLI dependency, additional persistence, protocol change or new dependency.

## L-7 and L-9 — one exact environment at a time

```python
# LMDBer
@classmethod
def exactPath(cls, headDirPath, base, name) -> str: ...
def reopen(self, readonly=False, *, exact=None, **kwa): ...
def close(self, clear=False): ...  # same signature
```

[LMDBer:373–528](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/db/dbing.py:373) checks existence independently of the selected head, delegates to fallback-capable Filer, caches versions and suppresses environment close failures. Preserve all of that on unselected objects. Reserve `exact` on reopen only. Reject its presence even as None in constructor kwargs with TypeError `exact is reopen-only` before Filer can drop or forward it. This deliberately reserves a previously undocumented pass-through name. No new positional argument or subclass signature. Audit keyword collisions before landing.

1. Construct a new persistent instance with explicit head, base, name and `reopen=False`. Register its closer before calling the public **subclass** reopen. Use the pure classmethod for claims before opening. It returns exactly `join(headDirPath, cls.TailDirPath, base, name)` without expansion, probes or alternate tails. Require a normalized absolute POSIX head other than /, no double leading slash, tilde or NUL. Require single nonempty components excluding dot, dot-dot, slash, backslash and NUL for name, base and each relative class-tail part. Empty base alone omits a component. The node caller additionally enforces ADR-011 schema, canonical head and ancestor safety, complete precomputed [ADR-008 claims](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-008-persistent-resource-identity.md) and rechecks under lease.
2. None on an unselected instance preserves legacy behavior. First selection requires a closed unused instance (path and env None, opened false). Accept only string `existing` or `fresh`. Require boolean readonly, false for fresh. On selected calls allow only boolean false temp/clean/clear/filed/extensioned, boolean reuse (ignored), identical headDirPath and perm if repeated. Check effective instance settings too. Require integer private directory mode 0700 or 01700. Reject other kwargs. Wrong types and unknown keywords raise TypeError, bad values, state and retargeting raise ValueError, fixed `invalid exact target`. Validate before close or I/O. These checks apply at the base API boundary, preserving earlier constructor validation.
3. Latch `self.exact` and target tuple including perm immediately after validation, before the first filesystem check. None or omission then retains selection even after failure or close. Reject mode changes and mutated target inputs. Explicitly pass readonly every time since omission still means writable. Close a live selected environment before reopening. Reset _version before each attempt. Never call exists, Filer.reopen, remake, alternate selection, legacy clearing or temp cleanup. Publish path as the selected path, env as the actual handle and opened true on base success. Return True at base and preserve subclass return values. Fresh becomes existing only on base success. A subsequent subclass failure does not undo that transition.
4. Require an existing trusted head. Walk below it with directory descriptors, no-follow opens and component checks. Require real directories owned by effective uid without group/other write. Require regular, single-link, same-owner, non-group/other-writable data and lock files where present. No chmod of existing paths. Use default LMDB locking, class MaxNamedDBs and MapSize, mode=self.perm, explicit readonly and `create=False` in both modes. Compare Environment.path() to the selected path and recheck filesystem identities before version work. A pathname cannot attest to the identity of an open descriptor.

Only checked filesystem operations are translated. If native open itself fails, its original exception takes precedence over any subsequent observation.

**Existing.** Require the leaf and nonempty data.mdb before open. Record leaf and data (device, inode), and lock identity if present. Repeat safety checks after open and refuse observed disappearance or replacement, including changed preexisting lock. A previously absent lock may appear. Reader coordination can write. Decode getVer() from this environment before named stores. Reject missing, malformed UTF-8, invalid semver or ahead major/minor/patch using [Baser comparison semantics](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/db/basing.py:1569). Cache the actual accepted string. Never call setVer, migrate or stamp here. A behind creation version alone does not invalidate every store. Baser still requires its own current/migration verdict.

**Fresh, provisioning only.** Create missing intermediate directories one component at a time with mode 0700, revalidating concurrent existing intermediates. Exclusively mkdir the final leaf with self.perm, even an empty existing directory loses. Open the newly owned directory without following links, verify identity and apply its mode by descriptor. Require absent data and lock before native open. Recheck leaf identity and resulting files after open. Require no preexisting version, write `self.version = __version__` once and verify readback. This resolves **D-INIT-FRESH-PATH at environment level** even with same-name default or alternate stores. No caller-created leaf, copied private version row or guessed freshness. A failure leaves all partial files in place. A failed base attempt stays fresh, so retry refuses a surviving leaf. No automatic retry, deletion or adoption. A stamped store does not certify complete provisioning.

### Errors and custody

Add `ExactTargetError(KeriError)` in [kering.py](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/kering.py), fixed message `exact target failure`. Direct subclasses and literal messages follow.

| Class | Message | Condition |
| --- | --- | --- |
| ExactTargetMissingError | exact target missing | missing required head, existing component or data at admission |
| ExactTargetExistsError | exact target exists | fresh final mkdir collision, including symlink |
| ExactTargetUnsafeError | exact target unsafe | unsafe kind, permissions, ownership, zero-length existing data or filesystem inspection/creation error |
| ExactTargetChangedError | exact target changed | observed change after admission, unexpected fresh contents or failed identity comparison |
| ExactTargetVersionError | exact target version invalid | rejected version or fresh readback mismatch |

Chain translated filesystem/decode/parse errors as causes. Preserve native lmdb.Error including ReadonlyError, subclass exceptions and cancellation unchanged. No raw exceptions or chains in public output. On translated errors set boolean instance fields `created` (this call won final mkdir) and `cleanupFailed` (close failed), default False. Neither proves absence of effects. Treat unknown effects conservatively for native errors, intermediates and partial writes.

Selected close rejects clear=True before effects (ValueError as above), closes the environment directly, clears env/opened/cache on success and returns True including repeated closed calls. On close failure propagate it, keep the handle reachable for cleanup, mark opened false, prohibit reopen on that instance and report uncertain release. On any base failure after acquisition attempt close even for BaseException. Release temporary directory descriptors on every path, including validation failures. Preserve the first failure, chain any secondary cleanup failure as context without losing the original cause, never format either. On failure after base return, including named store setup or reload, the pre-registered caller owns cleanup. Never rely on destructor timing.

**Remaining admission duty.** Under the same claims, prove complete existing stores via separate readonly probes before writable access, close probes first and recheck identities. [Baser.reopen](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/db/basing.py:968) and other subclasses can still create named databases or mutate records. Verify current, orphan-free state, all required named stores, configuration and setup prerequisites independently. A missing named database, unsupported readonly path or unproven setup remains a refusal. This hook covers neither Configer nor whole-graph non-repair.

## L-5, L-6 and L-8 — witness construction

```python
def setupWitness(hby, alias="witness", mbx=None, aids=None, tcpPort=5631, httpPort=5632,
                 keypath=None, certpath=None, cafilepath=None, *, reger=None,
                 httpHost=None, tcpHost=None, owner=None, diagnostic=None, **kwa): ...
def closeClients(self): ...  # Clienter, explicit terminal operation
```

Preserve all nine positionals, parser version selection, forwarded legacy kwargs and list return of [setupWitness:42–132](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/indirecting.py:42). Consume new names before makeHab or HIO. Only None means omitted. With all omitted retain creation of missing alias, unbased Reger(name=hab.name, db=hab.db, temp=hby.temp), mailbox defaults, TLS helper, eager binds and subsequent reopens, doer order, exceptions and existing cleanup limitations. Individual controls change only their stated dimensions. No change to public createHttpServer.

**Validation order.** Check diagnostic first as below. Then validate owner callable or None, host types and values, TLS combinations, injected stores and owner prerequisites before alias lookup, route mutation, construction or bind. Use TypeError for wrong type, ValueError for missing required argument, unsupported combination or bad state, fixed text `invalid witness configuration`. Existing failures after validation propagate unchanged. Missing owner-mode alias after lookup raises ValueError `witness alias not found`.

- Explicit hosts are nonempty strings without whitespace or NUL, passed directly to the corresponding HIO server. None preserves HTTP 0.0.0.0 (Windows 127.0.0.1) and TCP empty host. Reject selected httpHost or owner with any non-None TLS path because [the TLS servant](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/indirecting.py:148) ignores the wrapper host. TCP None port disables TCP even with a valid tcpHost. Owner mode requires valid effective ports (integers 1–65535 excluding bool, distinct when both enabled, HTTP required). Node caller always passes both port keywords and 127.0.0.1 hosts, validates actual binds and advertised locations independently. No advert writes.
- Explicit Reger must be an open Reger with live env, borrowed by identity through Verifier, HTTP and TCP Tevery and QueryEnd. No regDoer, reopen, rename, migration or close of that store. Caller supplies the correct Baser association at Reger construction, verifies namespace, writability and lifecycle. Injection alone retains legacy eager binding. Never silently substitute a default for a falsey supplied instance.
- Owner mode additionally requires an open Mailboxer with live env, injected Reger, and an already initialized caller-owned Habery with existing alias. Check hby.inited and open ks/db before lookup. Never create stores or call makeHab here. The caller checks nontransferability and domain admission. Borrow all three through exit. This extends only previously unreserved kwargs. Audit external forwarding collisions, especially makeHab and DoDoer options.

### Owner mode sequence and failure semantics

1. For each constructed resource immediately invoke `owner(resource)` synchronously in construction order, **Clienter, raw HTTP servant, HTTP wrapper, optional raw TCP server**. Register once per identity. No registration of borrowed stores. A trusted non-reentrant owner retains a strong reference and commits registration atomically on normal return (result ignored). No callback-driven opens. Async and generator callbacks are unsupported. If registration raises any BaseException, locally attempt the unregistered resource's closer, retain any cleanup failure as context and re-raise the registration failure. Earlier registrations stay with the caller on every later failure, including construction before a list exists.
2. Construct plain unbound servers only. Inject the independently registered HTTP servant via public servant=, matching effective host, port, buffer, timeout and transport defaults. Construct TCP last if enabled. No eager reopen. Constructor work may read state, build routes and resolve addresses. Do not promise effect-free setup. Return optional [directant, serverDoer] then [httpServerDoer, rep, witStart, receiptEnd, *oobiery.doers]. Existing ServerDoer.enter performs the first bind once per entry. HIO can discard a false reopen result. Require post-entry socket and graph verification before readiness and unwind on failure, even if enter returned normally.
3. Both plain servants use one private serving.Server subclass in indirecting. Override accept() to call super once, retain each returned socket by strong object identity before returning the unchanged pair, and close locally if tracking fails. No fd-number keys. Wrap public serviceAxes() without copying protocol logic. After successful service, prune closed sockets (fileno == -1) and independently close tracked sockets absent from both queued axes and current ixes Remoter.cs, including replaced connections. On service failure retain custody through mandatory drain. On close(), snapshot listener and sockets, attempt parent close, then independently attempt each still-live tracked, queued and indexed socket and listener even after parent failure. Retain failed live handles for cleanup. Repeated close of released resources is safe. Report first error after all attempts. This covers plain sockets after successful accept return, including popped-before-Remoter failures, without claiming TLS or HIO generator ownership.
4. On failure or stop cease scheduling, attempt HIO exit, then independently close registrations in reverse order even after failed enter/exit. For [Clienter](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/httping.py:227) invoke closeClients(), otherwise close(). closeClients snapshots clients, attempts each distinct represented client.close() in reverse acquisition order, removes successfully closed entries and retains failed entries, returns None or raises first failure after all attempts. No automatic call for existing users, no rescheduling or generator-drain semantics. The wrapper can fail before servant close, so registering only the wrapper is insufficient.
5. Across cleanup attempts retain the original failure or first cleanup failure as primary, record later failures privately, never swallow cancellation or declare success on uncertain cleanup. Borrowed stores close separately in ADR-011 order after dependent users stop. Hold leases through quiescence. [Clienter.request](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/httping.py:241) extends before publishing its tuple, [Respondant](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/storing.py:165) owns a Poster with dynamic messengers, and HIO exit can stop at a failing sibling. Unpublished clients, Poster sockets, interrupted nested deeds and failed request/response teardown remain **L-6 blockers**. Garbage collection and process exit cannot prove library quiescence.

## LC-DIAG — instance and event boundaries

Apply [ADR-010 rules 1–5](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-010-diagnostic-sinks.md:57) at every new entry. Exact additional signatures, with constructors shown as calls, follow.

```python
WitnessStart(hab, parser, kvy, tvy, rvy, exc, cues=None, replies=None,
             responses=None, queries=None, *, diagnostic=None, **opts)
ForwardHandler(hby, mbx, *, diagnostic=None)
Directant(hab, server, verifier=None, exchanger=None, doers=None, *, diagnostic=None, **kwa)
Reactant(hab, remoter, verifier=None, exchanger=None, doers=None, *, diagnostic=None, **kwa)
Tevery(reger=None, db=None, local=False, lax=False, cues=None, rvy=None, *, diagnostic=None)
Tever(cues=None, rsr=None, serder=None, seqner=None, saider=None, bigers=None,
      db=None, reger=None, noBackers=None, estOnly=None, regk=None, local=False,
      *, diagnostic=None)
Tever.update(self, serder, seqner=None, saider=None, bigers=None, *, diagnostic=None)
Tever.issue(self, serder, seqner, saider, sn, bigers=None, *, diagnostic=None)
Tever.revoke(self, serder, seqner, saider, sn, bigers=None, *, diagnostic=None)
Tever.valAnchorBigs(self, serder, seqner, saider, bigers, toad, baks, *, diagnostic=None)
```

First action validates None or callable, else TypeError `diagnostic must be callable or None`. None preserves every original expression, exception and downstream call shape (omit new keywords). A falsey callable selects. Invoke the trusted synchronous bounded sink with one literal per reached site, ignore returns and contain only ordinary Exception from that call. No fallback, interpolation, repr, traceback, metadata or queue. Preserve BaseException and all surrounding failures. Caller owns sink lifetime. Never mutate a borrowed processor's settings.

| Site | Selected behavior |
| --- | --- |
| [WitnessStart:192](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/indirecting.py:192) | `witness.start.initialized` after the existing wait, no readiness assertion |
| [ForwardHandler:531](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/forwarding.py:531) | `forwarder.payload.empty` only on the empty V1 path, same return |
| [Tever:1401](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/vdr/eventing.py:1401) | `tever.anchor.backer` once per original loop iteration before verification |
| setupWitness Falcon App | `witness.http.unhandled` once in the selected generic handler |

Pass the selected reference to **both** W-38 Clienter and Oobiery borrowing it, preserving their existing codes, plus WitnessStart, ForwardHandler, HTTP Tevery and [Directant → each future Reactant](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/directing.py:314) → its Tevery. Preserve the absent TCP Exchanger. Store the sink on owning processors only. [Tevery.processEvent](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/vdr/eventing.py:1650) passes it per invocation to new Tever or cached/restored Tever.update. Forward through vcp construction, vrt update, bis issue and brv revoke into valAnchorBigs. Never store it on Tever or change rbdict restoration. Interleaved Teverys sharing a Reger retain independent behavior.

For a selected App only, install `app.add_error_handler(Exception, handler)` with `handler(req, resp, ex, params)`. Emit the code and raise a fresh falcon.HTTPInternalServerError() from None for framework serialization. Preserve specific HTTPError/HTTPStatus routing and default App behavior. Never use request.log_error or expose exception details here.

**Still blocked.** Falcon request/response construction can precede handling. HIO http/serving.py:690 supplies stderr as wsgi.errors, 766/772 write peer-triggered errors directly, and Responder:445–471 invokes the app and logs iteration errors outside this protection. Configured KERI and HIO loggers can expose protocol input independently (Q3 inventory). Filtering by default severity cannot establish purity. Require separate reviewed hooks and fault evidence before LC-DIAG closure. No process-wide stream redirection, logger mutation, dependency patch or copied service loop.

## Future edit boundaries

Exactly two independently assignable sets under `/Users/seriouscoderone/code/KERI/keripy-wt-arch/`. Brace alternatives expand literally. Only the named changes above and focused tests belong in them. No grants in W-44.

| Set | Library | Tests |
| --- | --- | --- |
| S — L-7/L-9 | `src/keri/db/dbing.py`, `src/keri/kering.py` | new `tests/db/test_exact_open.py` and `tests/db/test_exact_stores.py` |
| W — L-5/L-6/L-8 and named diagnostics, single owner | `src/keri/app/{indirecting,directing,forwarding,httping}.py`, `src/keri/vdr/eventing.py` | `tests/app/test_{indirecting,directing,forwarding,httping}.py`, `tests/vdr/test_eventing.py` |

Keep setup and propagation together to avoid concurrent edits to indirecting. No Oobiery edit. No optional L-1 through L-4, subclass overrides, provisioning, dependency, CLI, schema, adapter or driver changes. Stop and rescope if the pinned public interfaces fail the tests.

## Future acceptance evidence

Use isolated Python 3.14 processes. Before imports redirect HOME, temporary, primary, alternate, custom, CF, mailbox and Noter roots under scratch, including class constants computed on import. Use disposable loopback ports and synthetic sentinels only. No live stores or external peers. Each set must pass its applicable rows and report failures, skips and remaining gates separately.

| Test | Required observations |
| --- | --- |
| T1 ABI and defaults | Compare public signatures, legacy positional calls and kwargs spies against pins. Check omitted and None branches, constructor exact guard with both reopen values, fallback, temp/clean/reuse, cache and close behavior, TLS, missing alias, default mailbox and registry, eager binds, doer order, exceptions and stream bytes. Validate rejected types before effects, including falsey and hostile repr objects. |
| T2 existing targets | Exercise LMDBer, Keeper, Baser, Reger, Noter, Mailboxer and RegBaser with two heads, equal names, empty/nonempty base and decoy primary/alternate stores. Check class paths, named handles, returns, readonly and writable, close and bare reopen. Poison fallback/remake/version writes. Fault each component, hard links, symlinks, permissions, missing/empty data, absent lock, corrupt or ahead version, behind/current and stale cache. Demonstrate Baser migration/orphan refusal and distinguish named-store creation from base effects. |
| T3 races and fresh | Barrier two fresh creators, require one exclusive winner, one stamp at that leaf, untouched decoys. Preexisting empty leaf refuses. Inject failure after each mkdir, native open, version read/write and subclass step. Check sticky retries, partial files, changed identities and no deletion. Remove directory or data before and between checkpoints for both readonly and writable. Record native files actually left, including locks. Exercise ABA as a limit. Never label detection as atomic prevention. |
| T4 store custody | Spy registration before subclass reopen, reject retarget, mode switch and clear before close. Fault environment close alone and during validation failure, named DB open, reload and cancellation. Check exception identity, context, created/cleanupFailed, uncertain handles, no implicit retry, lease retention and independent reverse cleanup. |
| T5 composition | Verify identity through all consumers, no regDoer for injection, no close of borrowed stores, no implicit makeHab/store in owner mode. Exercise TLS refusals, platform defaults, TCP disabled, distinct loopback binds, wrong alias and invalid ports. Instrument each constructor, owner callback and enter. No pre-return listener, one bind per entry, false or raising second bind never ready. |
| T6 partial graph | Fail each registration, wrapper construction, accept tracking, queued/popped sockets, Remoter construction, replacement, parent and sibling closes, double close and fd reuse. Verify continued drain and descriptor counts under churn. Force Clienter failure before publication and after multiple tuples, Poster activity and nested exit faults. Evidence must separate covered closures from residual L-6 failures. |
| T7 propagation | Poison streams at selected named sites, exercise falsey/raising sinks, cancellation, natural counts and order, alias/backer/payload sentinels, V1/V2 forwarding, four TEL paths, cached/restored and shared Tevers, HTTP and two later TCP Reactants, absent TCP Exchanger, both W-38 children. Compare mailbox, TEL, receipt and parser outcomes. |
| T8 WSGI boundary | Generic exception yields one fixed code and sanitized 500, default App retains existing logging, HTTPError and HTTPStatus keep normal behavior. Capture malformed requests, WSGI writes, iteration errors and configured logger sentinels separately as residual evidence. A passing named-site test cannot certify a clean graph. |
| T9 integration | Check exact diff per set, source and installed imports with CLI poisoned, unchanged assertions, all named test modules, existing DB/app/VDR and full CLI regressions including W-29/W-38/W-40. Report dependency versions and reproducible commands. Require independent review of exact implementation commits and separate ADR-011 end-to-end evidence before activation. |

## Alternatives and human decisions

A head-aware exists check still permits remake and misclassifies empty directories. A precreated leaf or manual version copy loses exclusive ownership. An injected registry alone leaves binds outside custody. A returned doer list misses failures before return. Global silence and a copied witness graph would change unrelated users or duplicate protocol behavior.

**H1 — retain or amend ADR-011 line 43.** Default retain. Pinned [wrapper and engine evidence](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-44-D1-source-obligations.md) shows create=False suppresses directory creation. Readonly data open uses O_RDONLY, writable uses O_RDWR | O_CREAT, lock coordination may create a lock file in either mode. If a nonparticipant removes data after inspection, writable open can create a new file before refusal. No approved atomic existing-only writable open is available. Retaining the rule keeps that use blocked pending stronger backend evidence or separately approved work.

The narrow amendment offered for explicit human choice applies **only to existing writable environment opens under the approved cooperative claims**. Refuse pre-observed absence, never remake directories or fall back, and refuse observed leaf/data identity changes between checks. Report possible new files or other effects, leave ambiguous files untouched and deny readiness. No guarantee against inode reuse, restored replacements (ABA), ancestor swaps or path escape by nonparticipants. No relaxation for missing members at admission, named-store repair, version changes, fresh provisioning or readonly data creation. This proposal does not edit ADR-011.

**H2 — accept or reject the two scoped API sets and test obligations.** Acceptance permits planning separately claimed implementations subject to H1, independent exact review and explicit human scope. Rejecting leaves affected capabilities parked. Silence grants no approval. No Step (a) completion until storage admission, dynamic custody and diagnostics residuals are resolved. No witness/demo release, W-12 resumption, main merge or push.
