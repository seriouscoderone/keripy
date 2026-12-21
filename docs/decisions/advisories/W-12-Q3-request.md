# Consultation Request — W-12/Q3: Separate 2C feasibility

- **Requester:** architect, following Supervisor539 and advisor530.
- **Status:** Separate unapproved design research; not a routing option approval, writer exemption or implementation authority.
- **Baseline:** ADR-005 whole-command lifetime remains approved. Human516 is quoted verbatim in W-12 requirements and does not select 2C.

Evaluate a possible critical-section writer lease that permits other CLI actions
while a witness serves or a multisig command waits. Recommend no policy until
its safety obligations and required public library hooks are explicit.

1. Define the smallest complete mutation section across Keeper/Baser/Reger and companion stores. A HIO yield, HTTP response or lack of an active LMDB transaction is not evidence of an application-level safe boundary.
2. Explain whether writable environments/transactions can remain open while the lease is released. Cover cached Manager pidx/ridx, Kever/Tever state, pending doers and reacquisition/revalidation after another process changes the accepted state. No copied private derivation or stale cache authority.
3. Include constructor writes, partial failures, flag-only SIGINT, cleanup and reacquisition order. No locks held through an idle human/network wait merely by accident; no release while hidden deferred work can still mutate.
4. Distinguish parallel readonly inspection (2B) from concurrent mutations on the SAME keystore, and from ordinary operations on different independent keystores. Old/nonparticipating writers remain an explicit exclusion.
5. Identify exact public API/library changes and callers. Preserve in-process Python/HIO operation without a mandatory daemon, Node/MCP bridge, new dependency or duplicate journal. Scope only weboftrust/keri-foundation code.
6. Explain timeout semantics for a long-running service versus one finite mutation action. Do not silently reset the existing global budget or reinterpret the approved 30-second policy. Any change requires its own scoped ADR/human decision.
7. Propose meaningful tests: interleaved processes, rotation/key-index safety, stale cached state, callback writes during waits, failed setup, cancellation, starvation and independently verified final accepted state. Clearly label source findings, inference and reproductions; scratch roots only, no live listeners/user stores.

Deliver a separate memo with feasibility limits and smallest safe alternatives,
not a claim that dropping the lease around yields is sufficient. No popup to the
human now; any eventual amendment gets a separate reviewed proposal/question.
