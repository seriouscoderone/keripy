# W-44/Q2 — Exact witness injection, host and ownership contracts

- **Requester / blocking:** architect; required before freezing ADR-012 composition APIs; independent analysis may continue.
- **Authority / pins:** docs-only W-44 on48a4c7ff; keripy c8c1870c60744d505eba82602c83cb4796085f31, Python3.14.7, hio0.7.21. Existing approved ADR-011 design is not implementation approval.
- **Question:** What exact opt-in setupWitness ABI and ownership interface can expose its Reger, hosts and partially created graph safely before any fallible open/bind/entry, preserving all default behavior?

## Required contract

1. Freeze keyword-only `reger=None`, `httpHost=None`, `tcpHost=None` on [setupWitness:42](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/indirecting.py:42) without changing old positional arguments or forwarding these control keywords into makeHab/HIO. None keeps the existing alias-keyed unbased Reger and platform-specific HTTP/TCP hosts. Explicit callers pass both resolved port keywords, including tcpPort=None. Define validation timing/type/error rules and injected object compatibility without writes/repair or implicit namespace adoption.
2. Recommend the smallest exact pre-open ownership API: caller callback/owner protocol versus a separate builder/handle. Merely returning owners on success is insufficient. Inventory each closed/constructed/opened resource, when an independent closer is registered, and who closes it on success, bind failure, partial constructor failure, failed HIO enter and parent finalizer failure.
3. Distinguish borrowed injected Reger/Mailboxer/Habery from default-owned resources. setupWitness currently wraps Reger in BaserDoer while Mailboxer has no closer. Freeze injected/default ownership on every path, whether selected mode suppresses a doer's duplicate close, callback exceptions, repeated close behavior and failure precedence. Do not claim a failed Python constructor exposes an object unless the factory really does so.
4. Trace dynamic nested children, TCP connections and resources opened before first yield. An owner callback that receives only a successful parent does not establish independent cleanup of failed/unentered children. State exact supported graph/limits and all additional library or HIO seams needed; no global monkeypatch or copied CLI witness graph.
5. Give exact future library/test file allowlists and T1-T9 evidence, preserving default return shape/order, bindings, routes, scheduling, diagnostics, exceptions, namespace and close behavior. Optional L-1..L-4 stay out unless proven unavoidable. No unhold, W-12 release or fresh provisioning authority.

Source-only response is sufficient initially; no store, bind, signal or network experiment is requested. If a later reproduction is necessary, use fully isolated roots before application import and disposable loopback ports only.
