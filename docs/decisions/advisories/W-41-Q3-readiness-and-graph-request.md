# W-41/Q3 — Self-discovery and remaining witness graph gates

- **Requester:** architect; W-41, docs only, parent df696b6ee75abd62ea60f1dc8b4ff6dc0d018bd6.
- **Correlation:** board2275/2278; clarification of the frozen Q1/Q2 memo, not authority to implement.
- **Blocking:** final OOBI/diagnostic contract; independent ADR/schema drafting may continue.
- **Pins:** keripy c8c1870c60744d505eba82602c83cb4796085f31; accepted ADR-010 implementation b927de98df7d5a96980405fed3ff9d901d953196; HIO0.7.21.

1. Readiness reports the witness habitat's own AID. Does [oobi generate](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/oobi/generate.py:75) imply its self-discovery URL is `/oobi/{aid}/controller`, while `/oobi/{other-aid}/witness` discovers another identifier through its witness? Please confirm the route/role and advertised location provenance. No URL copied verbatim from configuration into public ready data.
2. [WitnessStart.start](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/indirecting.py:192) still prints, and setupWitness creates Clienter/Oobiery without selecting their accepted sinks. Identify the reached startup/normal/failure diagnostics still outside ADR-010, including nested receipt/forwarding/TEL paths. Is a scoped instance-local diagnostic hook and propagation necessary before claiming presentation-free direct service execution? Do not infer graph-wide purity from W-38 or recommend global stream/logger mutation.
3. L-9 must use the **actual admitted target's pre-open state**. Passing headDirPath to Filer.exists still permits its alternate-root check to suppress new-target version initialization. Reading an equal readonly version first does not stop the later setVer transaction. Confirm that the exact-target capability must cover existing as well as fresh opens, with no remake/fallback on disappearance, and defaults remain unchanged only through an opt-in path (a global fix may change default-primary/alternate collision behavior too).
4. L-6 ownership must cover failures **before return**, including HTTP-success/TCP-failure and nested HIO entry failure. Returning an owner list only after successful construction is insufficient. Keep implementation API details gated if not yet source-supported.

Source-only reply is sufficient. No store, network, signal or port experiment, source edit, witness/demo unhold or W-12 resume is requested.
