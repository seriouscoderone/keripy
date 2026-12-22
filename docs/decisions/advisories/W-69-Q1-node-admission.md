# W-69/Q1 • Step (b) admission

- Requester architect, nonblocking consultation for Phase 6 prep.
- Pin keripy 729726bd, Python 3.14, HIO 0.7.21, LMDB 2.3.0.
- Objective: exercise exact existing admission without creating service state.
- Question: which of Keeper, Baser, Reger, Mailboxer and CF can be probed safely under leases with Set S readonly and a checked CF descriptor, and what additional preconditions block writable or service entry?
- Evidence: ADR-011 Decisions 1–2, ADR-012 L-7/L-9, tests/db/test_exact_stores.py and W-50 evidence.
- Options: closed typed graph with readonly probes under claims or pure address and claim planning only where unsafe. No Habery setup, provisioning, service launch or library edits.
- Requested output: verify constructors, return values, no-repair limits and any ownership traps for the packet.
