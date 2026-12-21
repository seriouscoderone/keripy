# W-41/D1 — Documentation validation and operative qualifications

- **Scope:** docs-only ADR-011 proposal, parent df696b6ee75abd62ea60f1dc8b4ff6dc0d018bd6. No application imports, real stores, sockets, network requests or signal experiments. No implementation/hold acceptance follows.
- **Deliverable:** [ADR-011](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-011-isolated-node-runtimes.md) and its three standalone domain schemas. Existing four global contracts, manifest, packaging, source and tests are unchanged.
- **Consultation:** board2226/2227/2275/2278/2280 answered2251/2252/2256/2283. [Frozen advisor memo](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-41-Q1Q2-advisor-response.md), including addenda A/B/C: 45716 bytes; SHA256 `91b6daed0b50492fbe907856cd62fc50ef05fb6ca391b6987958e1094e86325f`. Source-only consequences remain attributed as inferred, not reproduced.

## Offline checks

The reproducible [offline checker artifact](/Users/seriouscoderone/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/W-41-offline-check.py) has SHA256 `e0912601dfa9cf9d387578e4e8867f27f2b7c2c158232f3917be2f725bf801f6`. Run:

```sh
/Users/seriouscoderone/code/KERI/keripy-wt-core/.venv/bin/python -I /Users/seriouscoderone/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/W-41-offline-check.py
```

It uses already installed jsonschema and bundled Draft202012 metaschemas; every new schema reference is local. It imports no keri/hio application modules. The isolated Python interpreter is3.14.7. The checker verifies the frozen memo hash and the pinned HIO filing.py hash, compares every referenced own-checkout library source with c8, compares cited CLI sources with accepted6567, and compares bible sources with71fca93. It does not treat an existing HIO path as an independent runtime proof.

Results: **20 accepted / 132 rejected** schema fixtures. These cover all required top-level properties, unknown secret-shaped fields, bad component/path/role/port/generation values, final CR/LF/Unicode line separators, valid port-range boundaries, malformed/overrange/private/query OOBI URLs and nested unknown ports. Ready item, successful stopped result and interrupted/130 failure validate against the unchanged envelope; invented record_type=ready and exit143 reject. Runtime cross-field AID/port equality, filesystem confinement, CESR validity and lifecycle predicates remain future implementation checks, not claims made by schema validation.

The six new Markdown files have **72 absolute links / 54 valid line anchors**. Exact source comparisons cover **17 keripy c8 files, two accepted6567 CLI files and three pinned bible files**. Four referenced HIO files exist; filing.py matches SHA256 `daa3c47fbf61a5967b1ed2ed245bcb6f0206c8ad9ad5292678039943c01c234f`. Staged whitespace and exact docs-only ownership are checked before commit. No CLI/runtime suite was needed for source-free documentation changes; no runtime acceptance is claimed.

## Qualifications incorporated before submission

1. Public injection makes broad L-1..L-4 propagation edits optional. Injected stores can still be closed by their parents; independent custody protects sibling/partial failure, not a fictitious borrowed-only library ABI. RegBaser is a separate conditional graph, never an automatic witness replacement for Reger.
2. L-7/L-9 exact-target semantics cover existing and fresh stores. Readonly version equality cannot prevent setVer, and head-only Filer.exists still consults an alternate. A global change is not proven default-compatible; an opt-in path preserves the existing default. Source inference is not a reproduced bug trace.
3. Existing complete-node eligibility needs separately approved provisioning/ownership evidence, beyond matching layout or an accepted AID. Ambiguous legacy/issuer histories remain W-12. No new marker, migration or old-command refusal is invented.
4. Readiness is post-entry because HIO rebinds. The own witness OOBI uses the controller route, supported by keripy practice, not a normative URL quote. Direct-loopback advertised/bound equality is a new deployment policy; outbound network work is still possible. Existing witness/demo behavior stays under its current authority/holds.
5. Startup checks retire after successful selected ready publication/flush; running uses stop/optional duration. A final signal/outcome snapshot precedes terminal bytes. Readiness uses the publisher's checked creation/fsync mechanics with its own invalidation rule, rather than importing generator-secret destination retention.
6. Busy flock plus matching old generation files cannot bind metadata to the current holder. The A-ready/crash/B-acquire-before-metadata counterexample prevents that false claim. File/PID metadata remains observational; positive invocation binding uses a supervised live channel, and ongoing detached health remains separately gated.
7. ADR-010 is an enabler. WitnessStart, ForwardHandler, Tever/Tevery and explicit setupWitness sink propagation need their own scoped hooks; configured logging and WSGI/Falcon error paths remain unproven. No global logger/stream patch or broad print deletion is authorized.

## Attempt2 — M1 and N1/N2 incorporated in the ADR

The [review of b68ab3f3](/Users/seriouscoderone/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/W-41-review-b68ab3f3.md), reviewer2333, requested determinate own-location equality (M1), explicit port keywords (N1) and the function anchor414 (N2). Advisor2310/2318/2325 concurred with the precise canonical/nullification/TCP policy and warned that a raw http prefix also returns https. The original SHA is not approved.

The replacement docs candidate puts the full rule in Decision4: exact HTTP/TCP keys; accepted-state provenance; raw canonical strings plus at most one final slash; no DNS, implied-port or HTTPS fallback; empty URL as nullification; explicit enabled/disabled TCP and unsupported-scheme handling; bounded other-scheme enumeration; no endpoint rewriting. T5 lists the distinguishing cases. Decision2 now requires explicit httpPort/tcpPort including None; the L-7/L-9 link points at414. Pinned bible citations remain unchanged (N3). W-29 is now recorded as accepted, without changing its authority or independence.

These are source-checked contract choices, **not an executed endpoint-matching implementation**. The offline checker validates schema fixtures, hashes, links and source pins; it does not run this future predicate or prove its socket/store behavior. No domain schema, frozen consultation byte, source or test changed during this rework. Two private source-only checks found the new rule/anchors consistent; they do not replace independent review of the new exact SHA.

Supervisor requests the reserved human decision in VS Code only after that new review. Human2233 acknowledges the initial scope only. W-29/W-40, ADR-008 holds and parked W-12 remain independent and unchanged.
