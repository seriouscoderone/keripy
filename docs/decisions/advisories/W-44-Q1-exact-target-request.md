# W-44/Q1 — Exact-target LMDB opening and version semantics

- **Requester / blocking:** architect; required before freezing ADR-012 storage APIs. Independent source/contract analysis may continue.
- **Authority:** W-44 docs-only, claimed attempt1, parent human-approved ADR-011 48a4c7ff20b9ee9fc159e17e96bc743ba0cfdbc1. No library/dependency change or hold removal is allocated.
- **Environment:** keripy c8c1870c60744d505eba82602c83cb4796085f31; Python3.14.7; hio0.7.21; lmdb2.3.0. Existing accepted CLI behavior and D-INIT-FRESH-PATH remain.
- **Question:** What minimal exact opt-in public signature and error/default contract can implement L-7/L-9 for existing and fresh actual-target environments, without alternate/remake/version-stamp bugs or an unsupported atomic no-create claim?

## Required evidence

1. Trace [LMDBer ctor/reopen](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/db/dbing.py:370), [version write](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/db/dbing.py:458), HIO Filer construction/remake/reuse, and Keeper/Baser/Reger/Noter/Mailboxer/RegBaser reopen overrides/kwargs. Recommend exact public keyword names/types/defaults, selection/conflict rules, where target identity comes from, and how subclasses preserve the mode on every reopen. None/default must retain old positional ABI, argument forwarding, fallback and version behavior exactly.
2. Separate existing-environment no-create, fresh exclusive creation, ordinary readonly and named-database creation. Define target data.mdb versus directory existence, version initialization on a newly owned target, and no re-stamp/migration/repair on existing targets. Explain exactly how the fresh branch resolves D-INIT-FRESH-PATH without pre-mkdir/private version-row copying in CLI.
3. Specify whether the installed CPython LMDB backend offers an environment-level atomic existing-only open. Source-only lead: lmdb cffi.py documents create=False as not creating a missing directory; its implementation gates mkdir then calls mdb_env_open. Do not assume this prevents data.mdb creation inside an existing directory or named-DB repair. CPython source is not bundled. Distinguish proven public guarantees, source-derived inference, and unavailable evidence. A flag name alone is not proof.
4. Cover missing/replaced/symlinked target and parent, existing empty directory, default/alternate same-name collisions, concurrent fresh attempts, exceptions after environment/version/subdb opens, and ownership of partial files. No post-open realpath check is prevention of earlier effects. State cooperative-lock/same-UID/filesystem limits and identify any guarantee impossible with current dependencies. Do not weaken approved ADR-011 silently; surface the exact residual gate/options.
5. Freeze exact errors (classes, fixed messages if appropriate, preservation of underlying exceptions/cleanup, allowed partial effects), default-preservation tests and the smallest future library/test allowlist. No global class/root patch, CLI reverse import, new dependency, private init copy or general readonly-Habery claim.

## Requested output

Source-pinned recommendation and exact proposed signatures/semantics, alternatives, failure truth table and isolated future acceptance tests. Source-only first. If an isolated reproduction or external source acquisition is needed, name it and fully redirect primary/alternate/custom/CF/mailbox/temp roots and HOME before any application import. No live store or external service probe is requested.
