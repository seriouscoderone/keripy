# W-12/Q4: Activation after restoration, destination ownership and guard contract

Q1/Q2 baseline reproductions passed independently (21 and 15 checks) on pinned
arch source, Python 3.14.7 / hio 0.7.21 / lmdb 2.3.0. They do not verify a new
guard or copy tool. Before finalizing ADR-009, please resolve these four material
contract gaps in a separate response. Scope stays keripy/weboftrust/keri-foundation;
scratch only, no live network/stores or source edits.

1. **Completed restoration and restart.** Q2 stops when old and new contain
   data, but its copy leaves the old source intact and populates the new target.
   How does startup recognize successful restoration, including after later
   writes to the target? Equality to a source snapshot cannot remain true.
   Identify the smallest explicit activation/retirement rule and its persistent
   evidence, including crashes and old writers. Do not treat a disposable cache
   or marker as cryptographic state authority; any new migration record or
   operator-controlled archival step needs its own scoped approval.
2. **Existing destination and issuer coexistence.** Another keystore's old alias
   can equal the new owner name for Reger or Mailboxer. Old-source absence/emptiness
   does not establish destination ownership; same path does not prove unmixed
   history. What can be safely admitted without a historical owner record?
   Also inspect shared issuer-registry behavior: Regery.loadRegistries
   (`credentialing.py:84-105`) populates `reger.registries`; a fresh Reger starts
   it empty (`eventing.py:2406`); nonlocal Tevery rejects local registry events
   (`eventing.py:1637`), and escrow handlers remove rows on other exceptions
   (`eventing.py:2224`). Is injecting a Regery-owned Reger semantically different
   from reopening that same path afresh? Do not assume namespace equality makes
   issuer/witness roles interchangeable.
3. **Finished bounded probe/path plan.** The Q2 inventory treats an existing
   folder without regular `data.mdb` as absent, while its memo says existing
   failed probes stop. It reads tables in separate transactions; G3 has an open
   environment but no concurrent mutations. Specify a consistent bounded probe,
   all named/unknown tables/main metadata, primary+fallback identities, missing/
   malformed/unreadable paths and path replacement/disappearance. Account for
   complete old/new physical claims before opens, no late fallback, the original
   budget, temp/custom-head cases, and a public library preflight shared by CLI
   and setupWitness. Readonly open may touch lock.mdb and cannot prove old-writer
   quiescence. Identify unresolved library hooks rather than overclaim atomic
   no-create behavior from path string checks.
4. **Construction ownership and injected validation.** Is two-stage
   `reopen=False` construction followed by tracked `reopen()` sufficient to own
   partial Reger/Mailboxer failures before return? Track every listener and the
   exact ownership handoff to closing doers; caller stores never close. Q2 says
   check `reger.db`, but Reger exposes the dependency via `reger.tevers.db`
   (`eventing.py:2409-2420`). Confirm the supported check or required public API,
   and preserve all existing positional setupWitness arguments.

Evidence limits to carry forward: O2 asserts mailbox openness only; O4's retry
proves an open leaked Reger, not independently both leaks. F1 compares named
rows, omitting main `__version__` and database flags; F2 checks source table keys
only and one state row. Copy/activation, backers, broader escrows, v2, populated
destinations and crash recovery remain unproved. Anchor mismatch must prevent
activation; anchor validation alone is not a historical owner record.

No additional human popup now. Q3 remains separate unapproved 2C research. W-13
escrow scope is independently accepted and is not blocked by this question;
W-12/W-6/W-10 remain gated.
