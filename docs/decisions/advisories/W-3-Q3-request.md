# Consultation Request

- **Correlation:** W-3/Q3
- **Requester:** architect
- **Blocking:** yes, before ADR-006/core-candidate freeze; other documentation can continue
- **Objective:** Preserve the extractable CLI boundary and v2 policy while identifying scoped library candidates honestly.
- **Question:** Is a pure in-process application-service API distributed in keri.cli.services, calling existing keripy library APIs with no reverse library imports, sufficient for the command boundary, and which v2/receipt/escrow gaps require named human-approved library work?
- **Environment:** keripy c8c1870c60744d505eba82602c83cb4796085f31; keri-bible 71fca938cd39c9af61bc3b0e51095351b85493ed; Python3.14/HIO0.7.21.
- **Evidence / File Links:** W-1 Q6/Q15; W-2/Q1; grouping.py:628, vc/create.py:256, credentialing.py:908-919, core/eventing.py:55,1008, agenting.py:96-115,361,379; supervisor H-4..H-7 and D-W2-1.
- **Options Considered:**
  1. Pure application-service layer shipped with CLI: typed requests/results, no argparse/Namespace, env resolution, stdout/stderr or envelope/exit codes; library modules remain unaware of it; direct Python callers run it without parsing.
  2. New keripy library command-service module, requiring a separate human-approved extension; not needed unless a concrete domain hook is missing.
- **Requested Output:** Source-cited contract risks and a concise candidate list, not broad refactoring. Confirm actual Versionage conversion and which groups/escrows need owned long-lived doers.

Proposed new requests emit v2 by project policy and continue reading v1; an existing explicit v1 interoperability request remains named and visible, not silently upgraded. No CLI rerendering of signed events. Candidate decisions include H-5 stale-key cleanup, H-6 true readonly/no-repair lifecycle, H-7 receipt verification vs changing library all-witness policy, D-W2-1 query-kind propagation, group exchange v1-only body, and H-4 removing an absent console entrypoint (not implementing a daemon). Distinguish normative spec requirements, bible synthesis, code facts and unknowns.
