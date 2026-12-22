# W-63 • Phase 5a hardening

Human #3364 (FINAL-D1=A, FINAL-D2=B), supervisor #3366. Pending independent review.
Both workers start from `5ff4214a5bbeaa73bd9edc2b792ad38fc8514568`.
All paths and source lines below refer to that tree. Each list is exhaustive.
Keep integration local on `feat/kli-core-runtime`. No main merge or push.
Preserve P4-D4 holds, parked W-12, legacy routes, approval and replay rules,
and all other backlog. Escalate any need for another file before editing it.

## Part 1 • W-64 • dev-core • H-24 / F-71

- `src/keri/db/dbing.py` (only `LMDBer.putOnIoDupVals` and its docstring)
- `tests/db/test_dbing.py`
- `tests/vdr/test_eventing.py`

At dbing.py:3164–3212 the pre-read at 3193 defaults to ordinal zero and
period separator, precedes the writer and misses repeats in the same batch.
An unrelated row can suppress a new value, or retries can grow without bound.
The advisor’s W-59-retry-growth-advisor-note.md (F-71) and dev-core’s
W-59-escrow-growth.md
in the team artifacts document the retry path through vdr/eventing.py:1564,2147.
The two-site single-value workaround would leave other callers and batches exposed.

Keep the API, dupsort database, error translation and disk format. In **one**
LMDB write transaction seek exactly `onKey(key, on, sep=sep)`, collect unprefixed
payload bytes for that key only and obtain the highest existing proem there.
No helper opening a second transaction. Append first occurrences in input
order, starting at zero or last ordinal plus one, keeping the 32 hex digits
and literal period even for custom key separators. Grow the seen set with
each inserted payload. Return true iff anything was added. Preserve gaps,
existing duplicates and siblings byte-for-byte. No migration, historical
cleanup, new locks, changes to other primitives or production VDR edits.

### Evidence required (#3212, #3231)

1. Extend real dupsort tests near test_dbing.py:786. For ordinals 0, 1, 2
   on one prefix, period and a custom separator, independently put [A,A,B]
   then [B,C,C,A]. Expect true twice and exact ordered [A,B,C] at each
   composite key. Replays and empty inputs return false. Check another prefix,
   delete the middle sibling and append D without recycling the last index.
   Inspect raw proems. Seed two old copies with distinct proems and prove
   replay adds none and deletes neither. Demonstrate cross-key suppression
   and duplicate growth on the parent. Verify the read and append share a writer.
2. Use temporary real Reger/Tevery and signed events with the W-59 helpers
   (test_eventing.py:1194–1340). In separate fixtures queue an sn=1 revocation
   in `oots` missing its sn=0 issuance with valid anchor evidence, and one
   in `taes` with predecessor present and a recorded KEL couple that does
   not seal it. Count physical rows by prefix, sn and digest, never via a set.
   Show growth on the parent. After each of four real retry passes and
   redelivery expect exactly one pending copy and no accepted sn=1 event.
   Supply the missing issuance or correct sealing evidence in the fixture.
   For taes, pin the genuine new sealing couple at the event digest key
   in the test only (advisor W-59-retry-growth-repro.py:49). The original
   ancs.put preserves an existing couple. Verify the replacement by readback.
   Require drain, one matching accepted sn=1 TEL entry and stability on
   another pass. Retain F-66 missing-couple retention, missing-couple OOO
   rejection, F-67 digest-specific removal and independent sibling/order tests.
3. Run the full DB, VDR and CLI suites with isolated roots. Report parent
   failures,
   per-pass counts, drain evidence and regression totals.

## Part 2 • W-65 • dev-commands • ADR-002 and ADR-004

Only the following eight sidecars (nine field additions) and five supporting
files may change. Edit only `input_schema.required` in the sidecars.
Create the array for aid and event and populate the six empty arrays.

| File | Add |
| --- | --- |
| `src/keri/cli/commands/aid.spec.json` | alias |
| `src/keri/cli/commands/event.spec.json` | alias |
| `src/keri/cli/commands/incept.spec.json` | alias |
| `src/keri/cli/commands/interact.spec.json` | alias |
| `src/keri/cli/commands/rotate.spec.json` | alias |
| `src/keri/cli/commands/contacts/find.spec.json` | value |
| `src/keri/cli/commands/contacts/rename.spec.json` | alias |
| `src/keri/cli/commands/contacts/replace.spec.json` | alias, prefix |

- `docs/decisions/contracts/preview-v1.schema.json`
- `src/keri/cli/common/schemas/preview-v1.schema.json`
- `tests/cli/common/test_packaged_catalog.py` (preview digest pin and provenance only)
- `tests/cli/test_kli_agentic_contract.py`
- `docs/kli-agentic-contract.md`

### Required inputs

T7 (test_kli_agentic_contract.py:812–880) records nine late
`MISSING_ARGUMENT` failures after a keystore read (#3314–16). Empty
`UNPUBLISHED_REQUIRED` and remove the late-read branch. Require exact
two-way agreement for every upgraded command with unconditional parser
requirements excluding env-backed options. Preserve conditional choices
and defaults. Parser imports stay test-only. Check describe, schema and
capabilities agree including the recomputed catalog revision.

Run all 17 single omissions in both modes through real dispatch with otherwise
valid inputs, removing each replace field separately. Require exit 2,
JSON usage/`INVALID_ARGUMENT` with null data, matching exit metadata and
empty stderr, and human diagnostic with empty stdout. No prompt, lease,
mutation or store/input/config file open. Retain per-invocation Filer.reopen
and open/os.open sentinels under the isolated installation, snapshots and
positive schema-file/store read control. Show parent late reads and zero
opens after the fix. Keep successful invocations and env-backed name working.

### Shared preview

ADR-004 line 93 defines the wire shape. At both copies' line 37 append
`contact`, `baser-escrows`, `notices`, `schema` to
`$defs.anchor.properties.store.enum`. Preserve keeper, kel, tel, contacts,
escrow and every other constraint, version and URN. These are existing
values from src/keri/cli/services/contacts.py:497, operations.py:404,666
and credentials.py:231. Renaming emitted values would change public plans
and token inputs. Leave producers, command result schemas and tokens intact.

Validate actual successful dry-run **data** in the contract suite against
both the packaged Draft 2020-12 preview and each command's result schema.
Cover all 12 upgraded preview paths (T1 exit 10 and T2/T4 previews).
Preserve unsupported dry runs for sign and vc export (sign.py:50 and
vc/export.py:183). Demonstrate the parent
shared-schema failures and observe all four added labels in real previews
(contacts, escrow clear, notifications and vc schema import_). Exercise
all five old values and reject an unknown store and an extra anchor field.
Keep token determinism, stale/replay refusal and zero-mutation checks.

Require byte-identical copies. Recompute only the preview SHA-256 pin
(test_packaged_catalog.py:19). Verify package resources, wheel/sdist and
installed catalog parity. Update the guide's introspection, known gaps
and T7 text to match the observed behavior. Run the standalone T1–T9 suite,
full CLI regression including packaged catalog and entrypoints, and both
unchanged validators
`python docs/decisions/validate_contracts.py` and
`python docs/decisions/validate_safety_contracts.py` (the latter exercises
preview fixtures). Keep real user stores untouched.

## Review

Each worker supplies exact SHA, parent-relative changed paths and red/green
evidence for independent review. No new skips or expected failures. Verify
empty path intersection before integration and rerun the combined gate on
the local integration SHA. Report any remaining mismatch without widening scope.
