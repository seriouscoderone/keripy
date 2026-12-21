# ADR-010: Optional instance diagnostic sinks

- **Status:** Proposed for independent exact-SHA review; W-35 documentation only. Supervisor2003/2004 updated the native scope to include all six adjacent logger sites (L1–L6), preserving default calls and excluding OobiRequestHandler. Separate VS Code human approval still precedes any library implementation.
- **Date:** 2026-12-19
- **Author / reviewer:** architect / reviewer-adversarial
- **Human approval required:** Yes. Human1856 BC-3B authorizes this draft only.
- **Related work:** W-35; accepted W-34 `9cb572a77cbeb49a5a72f7ac761117d3251cad44`; LC-DIAG in [ADR-006:239](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-006-command-service-boundary.md:239).
- **Pins / evidence:** library `c8c1870c60744d505eba82602c83cb4796085f31`, Python3.14.7, hio0.7.21, lmdb2.3.0. [W-35/Q1 request](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-35-Q1-request.md) and [frozen advisor response](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-35-Q1-response.md), advisor1975, SHA256 `299921c9c1d964e6716ac3a8e1f6081072f575efc6f12c67720202f0165ae0c9`. Source inspection, not runtime or command acceptance.

## Context

Direct application services cannot promise presentation-free execution while reached library code prints, emits tracebacks or logs private input. [ADR-006:53–61](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-006-command-service-boundary.md:53) distinguishes CLI stream quarantine from direct-library purity; [ADR-003:254–260](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-003-secret-hygiene.md:254) requires fixed public diagnostics. Globally redirecting streams or logging cannot provide an instance-local embedding contract.

Default library callers must retain their existing presentation and failure behavior. Explicit callers need a small control at the owner, including internally created children. This decision adds that control at fourteen sites in five classes, plus one propagation-only constructor. It changes no protocol/state algorithm, CLI schema, exit code, flag or catalog capability.

## Exact source inventory and fixed codes

Each row identifies one executable call at c8. In default mode keep its original expression, arguments, stream/logger, severity and position relative to state changes. In selected mode substitute only the literal code shown. No fields accompany a code.

| Site | Owner.method / condition | Default presentation | Selected code |
| --- | --- | --- | --- |
| B1 [agenting:115](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/agenting.py:115) | Receiptor.receipt; response status !=200 | stdout: status and witness AID | `receiptor.receipt.bad_status` |
| B2 [indirecting:779](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/indirecting.py:779) | Poller.eventDo; MissingEntryError from httpClient | traceback.print_exception(e, file=sys.stderr), then existing yield/continue | `poller.client.missing_entry` |
| B3 [oobiing:487](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/oobiing.py:487) | Oobiery.processOobis; ValueError | stdout: exception and URL | `oobiery.url.invalid` |
| B4 [oobiing:503](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/oobiing.py:503) | Oobiery.processClients; status404 | stdout: URL not found; before retry-escrow writes | `oobiery.response.not_found` |
| B5 [oobiing:509](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/oobiing.py:509) | Oobiery.processClients; status neither404 nor200 | stdout: status; before failure writes | `oobiery.response.bad_status` |
| B6 [oobiing:625](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/oobiing.py:625) | Oobiery.request; client is None | stdout: URL; after pending-row removal | `oobiery.client.unavailable` |
| B7 [oobiing:730](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/oobiing.py:730) | Authenticator.processMultiFactorAuth; existing success predicate | stdout: well-known URL succeeded; before authentication writes | `authenticator.mfa.succeeded` |
| B8 [httping:261](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/httping.py:261) | Clienter.request; caught client-construction Exception | stdout: exception; then return None | `clienter.connect.failed` |
| L1 [agenting:97](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/agenting.py:97) | Receiptor.receipt; client creation fails | ogler logger.error: witness and exception | `receiptor.client.create_failed` |
| L2 [indirecting:824](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/indirecting.py:824) | Poller.eventDo; event missing a required key | ogler logger.error: event mapping | `poller.event.malformed` |
| L3 [indirecting:831](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/indirecting.py:831) | Poller.eventDo; empty id/data/name | ogler logger.error: event mapping | `poller.event.malformed` |
| L4 [oobiing:588–589](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/oobiing.py:588) | Oobiery.processClients; unsupported content type | ogler logger.error: content type | `oobiery.response.bad_content_type` |
| L5 [oobiing:445](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/oobiing.py:445) | Oobiery.processOobis; already-resolved retry | stdlib logging.info: URL | `oobiery.url.already_resolved` |
| L6 [oobiing:715](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/oobiing.py:715) | Authenticator.processWoobis; URL fails well-known route match | stdlib logging.error: URL | `authenticator.woobi.invalid` |

There are seven active print calls, one traceback call and six logger calls. [oobiing:710](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/oobiing.py:710) is a comment. Receiptor is distinct from WitnessReceiptor; Clienter is the actual HTTP owner. The seven prints retain ordinary stdout, space separation and trailing newline in default mode. B2 retains the same traceback API, exception identity and current stderr; traceback source line numbers naturally reflect the built revision.

L5/L6 call stdlib module functions, not ogler. Python3.14.7 [logging.error:2160–2168](/Users/seriouscoderone/.local/share/uv/python/cpython-3.14.7-macos-aarch64-none/lib/python3.14/logging/__init__.py:2160) and [logging.info:2193–2201](/Users/seriouscoderone/.local/share/uv/python/cpython-3.14.7-macos-aarch64-none/lib/python3.14/logging/__init__.py:2193) call basicConfig when root has no handlers, so even a filtered INFO call can install a global handler. Selected mode must not call either function at all. Default mode preserves the old calls, including this side effect. Ogler's default level is not a quiet-mode guarantee: [keri.help initialization:29](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/help/__init__.py:29) and [hio initOgler:18](/Users/seriouscoderone/code/KERI/keripy-wt-core/.venv/lib/python3.14/site-packages/hio/help/ogling.py:18) can be overridden by a host; [getLogger:334–348](/Users/seriouscoderone/code/KERI/keripy-wt-core/.venv/lib/python3.14/site-packages/hio/help/ogling.py:334) attaches handlers according to that configuration.

## Decision: one optional constructor keyword

The conceptual type is `Callable[[str], None] | None`, using only the standard library. These are the complete new public signatures; existing positional parameters keep their order and defaults:

```python
Receiptor(hby, msgs=None, gets=None, cues=None, *, diagnostic=None)
Clienter(*, diagnostic=None)
Oobiery(hby, rvy=None, clienter=None, cues=None, version=None, *, diagnostic=None)
Authenticator(hby, clienter=None, *, diagnostic=None)
MailboxDirector(hby, topics, ims=None, verifier=None, kvy=None, exc=None,
                rep=None, cues=None, rvy=None, tvy=None, witnesses=True,
                version=None, gvrsn=None, kind=None, *, diagnostic=None, **kwa)
Poller(hab, witness, topics, msgs=None, retry=1000, version=None,
       gvrsn=None, kind=None, *, diagnostic=None, **kwa)
```

1. The first executable constructor action after its docstring validates `diagnostic is None or callable(diagnostic)`. Otherwise raise TypeError with fixed text `diagnostic must be callable or None`, without formatting the rejected object. Validate before assigning other state, touching a router, reading Habery state, creating children or calling HIO superclasses. In particular [Oobiery:312–315](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/oobiing.py:312) currently registers reply routes before creating its child. Consume the new keyword before forwarding existing **kwa to HIO.
2. Only None selects legacy presentation. At each listed site, `if self.diagnostic is None` executes the original expression; the else branch invokes the sink with exactly one literal code argument. A falsey callable remains selected. Never first build the old message, repr/str an exception, inspect its chain, or pass a URL/status/body/mapping/traceback into the selected branch. No structured event object, metadata map, serialization hook or new public helper module is added. Small private helpers inside the four owned modules are implementation choices; they cannot wrap/change default expression evaluation or its failure behavior.
3. A no-op synchronous callable is quiet mode. The caller owns the sink; the library stores its reference, never closes it or changes its configuration. Return values are ignored. The supported sink is synchronous, bounded, nonblocking and does not yield, schedule work, reenter or mutate the domain resources. Async/generator sinks and live reconfiguration are outside this contract. These are trusted embedder obligations, not an execution sandbox or an enforceable timeout around arbitrary Python.
4. Catch ordinary Exception around **only** the selected sink call; discard it and continue the original branch. Do not format it or fall back to print/log/traceback, a second callback or a new queue. Do not catch BaseException: GeneratorExit, KeyboardInterrupt and SystemExit remain visible to existing owners/HIO. Default print/logger/traceback calls remain unwrapped, including existing BrokenPipeError/handler failure behavior.
5. Codes above are a closed library notification vocabulary for these sites, not CLI outcome/error codes. L2/L3 intentionally share one code. One notification occurs per reached site, with repeats on existing retries; a branch can reach more than one site (for example B8 then B6). Notifications do not authorize retries, receipt success, authentication success or state transitions. They are not a durable journal and are never required for protocol progress.

Swallowing an ordinary sink error is deliberate: B4/B5 have already consumed a response and removed its client, B6 has removed an input row, and B7 has not yet persisted authentication. Propagating an observer error would change those transitions or be caught as a URL ValueError elsewhere. [HIO Doer:766–771](/Users/seriouscoderone/code/KERI/keripy-wt-core/.venv/lib/python3.14/site-packages/hio/base/doing.py:766) aborts/re-raises ordinary generator exceptions. Diagnostic loss is preferable to that new domain failure; this does not swallow an exception from the original operation, surrounding state writes or default presentation.

## Owned-child propagation and compatibility

| Owner | Exact edge to preserve/configure |
| --- | --- |
| [Receiptor:31–49](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/agenting.py:31) | Its owned Clienter at :45 receives the selected sink. With None, retain the old zero-argument Clienter() call. |
| [Oobiery:302–331](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/oobiing.py:302) | Preserve `clienter or Clienter()` truthiness semantics; only a newly constructed fallback Clienter receives the sink. With None retain the old child call. |
| [Authenticator:654–663](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/oobiing.py:654) | Preserve `clienter if clienter is not None else Clienter()` semantics; only the newly owned child inherits. |
| [MailboxDirector:512](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/indirecting.py:512) | Store the sink and propagate to every Poller creation: mailbox endpoints [627](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/indirecting.py:627), witnesses [635](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/indirecting.py:635), public addPoller [643](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/indirecting.py:643), including later habitats. With None omit the new child keyword, preserving the original call shape. |

Never read, overwrite, wrap or validate an injected Clienter's diagnostic setting. The caller must explicitly configure that dependency too. For example, Oobiery(diagnostic=noop, clienter=Clienter()) still has a default-printing child; the parent neither silently repairs it nor emits a warning. Constructor validation concerns only the new parent argument, not borrowed object internals.

Default calls keep their original child construction, positional ABI, HIO options, messages, log levels/destinations and error surfaces. One compatibility qualification is explicit: Poller/MailboxDirector previously accepted diagnostic through **kwa and HIO silently ignored it; the new keyword now has meaning. The c8 source has no such callers; external applications are unknown. This is part of the public addition proposed for human approval, not a claim that arbitrary previously ignored keywords preserve their old meaning.

## Coverage boundary and invariants

This is an LC-DIAG **enabler**, not witnessed/OOBI CLI acceptance or a graph-wide purity certificate. A selected sink controls only the listed sites and configured owned children; arbitrary callbacks, injected objects and other library owners can still write. No CLI adapter/service is changed by the future library packet. Follow-on callers must explicitly select a safe sink and independently prove all reached branches, inputs, cleanup, budgets, claims and accepted state.

- Non-inheriting parents remain outside the packet: Anchorer creates Receiptor at [delegating:46](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/delegating.py:46), Counselor at [grouping:59](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/grouping.py:59), Registrar at [credentialing:565](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/vdr/credentialing.py:565). [Witness setup:65–66](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/indirecting.py:65) creates a separate shared Clienter/Oobiery graph. Those graphs gain no automatic quiet propagation.
- Other presentation stays outside: OobiRequestHandler's event print at [oobiing:221](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/oobiing.py:221), WitnessStart at [indirecting:192](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/indirecting.py:192), other owners' logging and previously audited credentialing/forwarding/basing prints. No module-wide replacement or global logger/stream configuration is authorized.
- Preserve MailboxDirector's [all-accepted-hab discovery:595–612](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/indirecting.py:595), receipt/delegation/all-witness policies, client cleanup, retry cadence, yields, queues, response predicates and version/framing. In particular do not fix Authenticator's existing `200 >= response["status"] <= 399` predicate at :729 or move Clienter's urlparse into its catch at :253. These are separate behavioral questions, not diagnostic changes.
- LMDB remains the sole state authority. No new store, journal, transaction, lock, key derivation, constructor lifecycle, readonly/LC-RO or exact-fresh-path hook is introduced. Python3.14/HIO stays in process; no daemon, wrapper runtime, dependency or additional scheduler. Library modules never import CLI/services/types or inspect argv, environment, output modes or streams to select behavior. Existing ADR-001 through ADR-008 remain in force; no KERI/CESR/ACDC semantic change or new spec-gap resolution is claimed.

## Alternatives and failure limits

Boolean quiet loses safe notification codes while requiring the same branches. A new event/helper module expands public surface without need. Raw-message callbacks leak the very data being contained. Global stream/logger redirection reaches other instances and can leave root logging side effects. Propagating callback exceptions changes state-machine behavior; wrapping default presentation changes compatibility. All are rejected for this packet.

A sink can still block, write, retain codes indefinitely or mutate through an external closure; the library cannot enforce trusted-callback discipline. Ordinary sink exceptions intentionally lose that notification with no fallback. Process-control exceptions can interrupt an existing partially mutated operation; its owner remains responsible for cleanup and truthful state reporting. Default callers retain existing raw diagnostics, including sensitive text; only explicit supported selection avoids formatting/emitting them. No universal secret-hygiene or stream-purity claim follows from adding the keyword.

## Future implementation allocation

After independent ADR review and separate human approval, Supervisor must allocate a native library work item, an isolated worktree and an exact accepted integration base. Its entire implementation allowlist is the following eight repository files (links point at this read-only source-evidence checkout):

| Library file | Focused test file |
| --- | --- |
| [agenting.py](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/agenting.py) | [test_agenting.py](/Users/seriouscoderone/code/KERI/keripy-wt-arch/tests/app/test_agenting.py) |
| [indirecting.py](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/indirecting.py) | [test_indirecting.py](/Users/seriouscoderone/code/KERI/keripy-wt-arch/tests/app/test_indirecting.py) |
| [oobiing.py](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/oobiing.py) | [test_oobiing.py](/Users/seriouscoderone/code/KERI/keripy-wt-arch/tests/app/test_oobiing.py) |
| [httping.py](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/httping.py) | [test_httping.py](/Users/seriouscoderone/code/KERI/keripy-wt-arch/tests/app/test_httping.py) |

No other class's behavior in those files, new module, package initializer, CLI file, shared helper/schema, core/db/vdr file, dependency or protected aggregate test is allocated. Source edits are limited to these six constructors, owned-child edges and fourteen diagnostic substitutions. Extra required files/graphs return to Supervisor and the applicable ADR/human gate. W-35 itself edits only this ADR and W-35 advisory documents.

## Observable future acceptance — T1–T9

| Check | Required evidence on the exact implementation SHA |
| --- | --- |
| T1 streams | Exercise **all fourteen** sites in default, recording-sink, no-op and raising-sink modes. Default seven print texts/separators/newlines and logger calls remain exact; B2 spy sees the original exception and stderr. Selected mode emits only the registered code to the callback, with stdout/stderr and old print/traceback/logger entrypoints poisoned. Multiple reached sites/retries retain their natural count/order. |
| T2 construction | Old positional signatures/call forms, omitted keyword and explicit None remain supported. Invalid noncallable raises the fixed TypeError before any router registration, Habery read, child construction or HIO superclass side effect. Falsey callable remains selected. No prompt, environment lookup or output-mode inference is introduced. |
| T3 HIO/failure | RuntimeError and ValueError from the selected sink do not escape or get reclassified by Oobiery's outer ValueError handler; no fallback output. GeneratorExit/KeyboardInterrupt/SystemExit are not swallowed. Existing owner/doer cleanup, yields, retries and cancellation behavior remain. Callback execution adds no queue, thread, async task or scheduler. Default presentation failures still propagate as before. |
| T4 state equivalence | With deterministic fake clients/responses, compare the same domain transitions across None/no-op/recording/raising sinks. B4: coobi to eoobi; B5/L4: failed roobi; B6: oobis removed, no coobi; B7: wkas/mfa/rmfa and client removal; L6: invalid woobi removal; L2/L3: skip malformed event without a new topic write. Default/selected diagnostics must not alter these predicates or write ordering. This is not a new zero-write dry-run proof. |
| T5 privacy | Put sentinels in exception messages/chains, URL userinfo/query, headers/content type and event mappings. Poison __str__/__repr__ where source behavior permits: selected branches must not evaluate old formatting, include values in codes or forward private data. A throwing sink's message/chain never reaches fallback logs/errors. Test each code's exact literal value and no extra arguments. |
| T6 isolation/ownership | Two live instances with distinct sinks and one default instance do not affect each other. Verify owned Clienter propagation and **all three** Poller creation sites, including late addPoller/new habitats. Default child spies receive their original call shape. Injected child identity/configuration and Oobiery's falsey-clienter versus Authenticator's None rule are unchanged; parent quiet alone cannot certify a borrowed child. No new locks/store opens or sink close/ownership transfer. |
| T7 logging | In isolated fixtures, snapshot/restore root and ogler handlers/levels/propagation. Start with no root handlers and also with a configured root handler. Selected L5/L6 must call neither module-level logging function nor basicConfig and must leave configuration unchanged; default preserves the old calls/side effect. Exercise ogler calls at enabled ERROR level so filtering cannot hide leaks. No process-global logging patch in production. |
| T8 scope/regressions | Exact eight-file diff, no weakened existing assertions. Add focused deterministic faults to the four named test files, run all four, relevant existing application regressions and the full tests/cli suite; report real skips and failures. Compare source/installed package imports and public signatures. Import this library surface in a clean process with keri.cli imports poisoned. All real-store fixtures force primary/alternate/custom/CF/mailbox roots and HOME beneath scratch before import/construction; no live store or external-network probe. |
| T9 domain boundary | Verify receipt responses, OOBI/MFA queue results, version/framing, existing success/status predicates and mailbox coverage remain unchanged. State explicitly which parent/injected graphs lack propagation. The review accepts only this diagnostic hook: no witnessed/OOBI command, full Batch C, Phase3, all-hab narrowing, LC-RO or fresh-init completion follows. |

Existing tests provide regression patterns, not these new proofs: [Receiptor fake-client tests:264](/Users/seriouscoderone/code/KERI/keripy-wt-arch/tests/app/test_agenting.py:264), [Oobiery graph:139](/Users/seriouscoderone/code/KERI/keripy-wt-arch/tests/app/test_oobiing.py:139), [Authenticator:582](/Users/seriouscoderone/code/KERI/keripy-wt-arch/tests/app/test_oobiing.py:582), [indirecting receipt/query tests:249](/Users/seriouscoderone/code/KERI/keripy-wt-arch/tests/app/test_indirecting.py:249), and [httping formatting tests:20](/Users/seriouscoderone/code/KERI/keripy-wt-arch/tests/app/test_httping.py:20). New B8 faults target the HIO client factory; B2 targets MissingEntryError; B3 targets a request ValueError; B4/B5/L4/B7 and L2/L3 use fake response/event queues. New tests need no external network; unchanged existing loopback fixtures remain isolated.

## Review and human decision sequence

W-35 supplies this proposed ADR plus the frozen consultation, with no source/tests edits or runtime acceptance. Reviewer-adversarial verifies the exact docs SHA. Only afterward does Supervisor open this concrete ADR in VS Code and request human approval of the optional API, fourteen-site scope, failure policy and eight-file future packet. Human1856 is not that approval. Independent library implementation review then precedes any separately allocated caller integration. No self-approval, main merge or push is authorized here.
