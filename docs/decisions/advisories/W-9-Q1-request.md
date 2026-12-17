# Consultation Request — W-9/Q1

- **Requester:** architect
- **Blocking:** Yes for finalizing the library candidate and safe dispatch coverage; independent source/contract review may continue.
- **Objective:** Scope notification-store isolation and actual resource leases without presenting serialization as a data-isolation repair.
- **Environment:** keripy `2.1.0-dev1` at `c8c1870c60744d505eba82602c83cb4796085f31`; Python 3.14.7, HIO 0.7.21, LMDB 2.3.0. Architect documentation head is `d277de7348622524de586680502c6922de7f81d4`; no implementation changes in this item.

## Question

What is the smallest source-backed library change and CLI admission rule that
keeps notification-store identity aligned with the owning Habery, while preserving
preexisting signed notes and protecting every actual persistent store before any
constructor opens it?

## Evidence

- Board313 / fact F-16 report a reproduced same-name/different-base notification collision and signature failure.
- [Notifier default store](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/notifying.py:354) passes name/temp to Noter but omits base; explicit `noter` injection already exists.
- [Escrow registry open](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/escrow/list.py:50) passes name/db/temp but omits base.
- [Multisig demo](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/multisig/demo.py:16) constructs three group services with fixed keystore names. Board311 confirms three writable identities; witness demo similarly has six.
- [ADR-005 lease identity](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/ADR-005-hio-timeouts-and-lmdb-locking.md:198) currently groups stores behind one canonical Keeper identity and refuses unknown resource profiles before construction.

## Options Considered

1. Propagate `hby.base` only to Notifier's default Noter; preserve explicit injection, default-base paths and existing legacy bytes. Nonempty-base existing-data behavior needs an explicit decision; do not silently move/filter/delete shared notes.
2. Add a lease on the actual aliased Noter path. This prevents concurrent participating access but cannot separate notes signed by different Haby signators; it is insufficient alone.
3. Refuse affected or unresolved resource profiles before handler import/construction until the independently reviewed library correction and a safe data policy are human-approved. Multiple-keystore graphs similarly require every lease up front or refusal.

## Requested Output

Provide a durable memo with exact source/line anchors and reproducible commands
(no real user stores/secrets):

1. Verify Noter/Habery base and head-directory path resolution, default versus explicit Noter construction, and the exact minimal proposed source delta. Does base alone cover every supported root override?
2. Give the notification collision/signature reproduction and actual involved paths; distinguish your runs from source-only findings.
3. Recommend treatment of preexisting shared/default-base notes without silently attributing them to one keystore. Identify whether relocation or migration is independently gated.
4. Inventory affected CLI/library constructors, including hidden notification stores, and identify any safe CLI-only injection path that needs no library edit.
5. Confirm all store identities for the two demo graphs, and how options-file inputs must be frozen before determining their footprint. Explain unsupported cases rather than assuming one caller name covers them.
6. Confirm the escrow Reger base omission, exact CLI-only correction candidate and lifecycle/readonly limitations; this must not bypass LC-RO or expand W-6 file ownership.

Recommend only. No implementation, approval or migration authority is delegated.
