# Consultation Request

- **Correlation:** W-3/Q2
- **Requester:** architect
- **Blocking:** yes, before ADR-005/006 commit; independent drafting continues
- **Objective:** Storage and HIO lifecycle contracts that can be implemented without false read-only or cancellation claims.
- **Question:** What minimal explicit readonly lifecycle hooks are needed for ordinary encrypted/unencrypted Habery and Regery reads at this pin, and what conservative HIO ownership/cleanup boundary is sufficient to preserve outcomes without changing the dependency?
- **Environment:** keripy c8c1870c60744d505eba82602c83cb4796085f31, Python 3.14, hio 0.7.21, lmdb 2.3.0.
- **Evidence / File Links:** W-1 Q3/Q5; answered W-2/Q1; dbing.py:410-441,497-501; keeping.py:773-774,820-822; basing.py:1459-1460; hio doing.py:250-260,476-489,1351-1364.
- **Options Considered:**
  1. Pure direct-store reads through explicit reopen(readonly=True) after existence preflight, escalating full lifecycle hooks for Habery/Regery instead of patching their internals in CLI.
  2. Scoped library readonly/no-repair hooks (and observable resource-close failures if required), explicitly human-approved; no silent downgrade to writable reads.
- **Requested Output:** Source-cited minimal hook candidates/signatures, Reger lifecycle/store paths that must be covered, and limitations of the proposed writer lock / cooperative runner. Please do not run concurrent LMDB-heavy suites.

Proposed execution: one shared monotonic finite deadline (default30s), explicit signal observation (not doist.done), outcome slot before unwind, owned nested-doer/resource registry, best-effort closure continuing after failures. Blocking I/O must have bounded/nonblocking calls; do not claim Python can preempt arbitrary blocking code. Writer flock is held before any writable open across all stores, keyed by canonical keystore paths, stable lockfile never unlinked. Pure reads have no exclusive writer lock, but multi-store consistent snapshots may need a short shared coordination lock or detect/retry; is that compatible with the public-source model? LMDB lock.mdb reader-slot coordination is distinct from cryptographic data writes; please identify the literal zero-write limits.
