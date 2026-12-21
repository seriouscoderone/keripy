# ADR-001: Output envelope v1 and semantic exit codes

- **Status:** Accepted for Phase 0 contracts and Phase 1 CLI packet scope; [approval provenance](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/APPROVAL-2026-12-17.md)
- **Date:** 2026-12-17
- **Author:** architect
- **Reviewer:** reviewer-adversarial; original content reviews at W-2/53626c8e and W-3/22abf847, recorded in the approval provenance
- **Human Approval Required:** Granted for the approved CLI scope by human board211; separately gated scope remains unchanged
- **Related Work Item:** W-2; W-3 supplies the remaining safety/runtime contracts
- **Advisory Memos Cited:** reviewed W-1 Q1, Q2, Q5, Q6, Q15, Q16; W-2/Q1 answered and source/repro checked

## Context

All source evidence below is at keripy `c8c1870c60744d505eba82602c83cb4796085f31`.
The binding inputs are the team's assessment, CLI standards and full charter at
`/Users/seriouscoderone/code/KERI/agent-teams/kli-agentic-upgrade/`.

- [kli.py](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/kli.py:17)
  parses outside its exception boundary, prints errors on stdout, returns -1,
  and discards the return under `python -m` (lines 17-40).
- [existing.py](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/common/existing.py:31)
  opens stores before checking existence and raises `SystemExit(-1)` (31-39).
- [status.py](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/status.py:48)
  dereferences a missing alias; returning -1 from the later generator path does
  not communicate failure (48-65).
- [directing.py](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/directing.py:606)
  discards scheduler results (606-611). Reviewed W-1 Q1 reproduces false success.
- [rotate.py](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/rotate.py:206)
  commits locally before later witness waits (206-243). A timeout is not rollback.
- [verify.py](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/verify.py:63)
  uses `ValidationError` for different failure causes. Exception class alone
  cannot determine the public error category.

Advisory evidence: [W-1 memo](/Users/seriouscoderone/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/W-1-advisor-pilot-eval.md)
and [independent review](/Users/seriouscoderone/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/W-1-review.md).
[W-2/Q1 request](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-2-Q1-request.md)
was answered in the
[advisor memo snapshot](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-2-Q1-response.md),
whose SHA-256 is recorded in the contract manifest.
The architect independently reproduced typed failure/remaining cleanup, cleanup
masking, swallowed interruption and negative-return false success in hio 0.7.21,
and checked the cited rotation/close source. Live receipting and the advisor's
additional CLI repros are not claimed as independently executed by the architect.

## Decision

### 1. Contract artifacts and scope

The exact Draft 2020-12 schemas are `contracts/envelope-v1.schema.json`,
`contracts/command-v1.schema.json` and `contracts/capabilities-v1.schema.json`.
`contracts/manifest-v1.json` records the proposed choices and approval state.
These files, not illustrative snippets, are the schema baseline. Resolve their
URN references from a local registry; validation must never fetch remote schemas.
The existing `jsonschema==4.26.0` dependency suffices (`setup.py:82`).

`schema_version: "1"` versions the CLI envelope. It is independent of KERI,
CESR or ACDC protocol versions. Command payloads have separate descriptor
schemas under ADR-002. Changing required fields, enums, meanings or exit codes
requires an amended ADR and reserved approval. Consumers reject unknown major
envelope versions; they must not infer compatibility from a protocol version.

Guarantees apply to upgraded command adapters and central parser/dispatch errors.
An explicit machine request on a legacy command fails before handler import or
construction with `UNSUPPORTED_CAPABILITY`, category `usage`, exit 2. Capturing
legacy text does not qualify a command as upgraded. ADR-002 exposes that boundary.

### 2. Streams and format selection

Default output remains `human`; piping does not silently select JSON. Selection
precedence is an explicit `--output human|json|ndjson` over `KLI_OUTPUT` over
`human`. No output config-file lookup is needed to format an early parse error.
The flag works before or after the command path. Repeated selectors, including
identical ones, are usage errors. `--output=json` and the two-token form agree.

Bootstrap is token-aware and uses the inert catalog's option arities. It respects
`--` and option payloads, including strings that look like flags. It must never
scan the contents of a file, JSON value, `--text` argument or secret for flags.
An unknown option is not allowed to consume another recognized option; the full
parser still rejects it. A selector following an option with unbounded arity is
an option only at the grammar's normal option boundary. Catalog/parser drift is
a startup contract error, not a reason to guess. ADR-002 tests this lexer.

Error rendering uses the first unambiguous valid explicit selector, otherwise a
valid environment selector, otherwise `human`. A malformed/missing explicit
selector with no earlier valid selector, or an invalid `KLI_OUTPUT` with no valid
CLI override, selects JSON for that usage error. An explicit valid CLI selector
overrides an invalid environment value. Do not echo the invalid value.

In machine mode, stdout contains only UTF-8, RFC 8259 JSON with a final newline;
serialize with `allow_nan=False`. No BOM, ANSI, progress, prompts, raw exception
text or Python reprs. Reject invalid non-finite payload numbers as internal
serialization failure before writing the terminal object. Diagnostics go to
stderr, with redaction, regardless of output mode. Do not concatenate stderr
back into stdout. Human errors and usage go to stderr too.

Explicit `--help` is a documented exception: ordinary help text goes to stdout,
exit 0, and no envelope follows. Resolve the command path and validate output
selection first; help skips required execution arguments, not malformed global
flags or unknown command paths. With no command, bare `kli` retains help/exit 0;
an explicit machine invocation with no command returns `COMMAND_REQUIRED`/2.
`kli schema` and `--describe` provide machine-readable discovery instead of help.

Human renderers preserve existing primary-result text. In particular the exact
numbered signatures, verify sentence and status layout at
[test_kli_commands.py](/Users/seriouscoderone/code/KERI/keripy-wt-arch/tests/cli/test_kli_commands.py:208)
(208-248), and `Sent EXN message` at
[test_send.py](/Users/seriouscoderone/code/KERI/keripy-wt-arch/tests/cli/commands/exn/test_send.py:81)
(81-82, 133-134), remain primary outcome text. Moving diagnostics is required;
changing a tested primary outcome needs explicit approval. Suppress color for
machine modes/non-TTY and honor `NO_COLOR`, `CLICOLOR=0`, `TERM=dumb`.

### 3. Exact envelope semantics

Every record has exactly `schema_version`, `ok`, `command`, `data`, `warnings`,
`meta`, `error`. `command` is `kli` plus catalog path tokens, never reconstructed
argv; before resolving a leaf use the longest known group path or `kli`.

- `data` is an object on success and null on failure. Commands put collections
  inside documented object properties; they do not vary the envelope shape.
- `warnings` is an array of `{code, message}` from public, redacted templates.
- `meta` always contains `keystore` (validated name or null), `duration_ms`
  (nonnegative monotonic elapsed milliseconds), `dry_run`, `truncated`,
  `next_cursor`, `record_type`, `sequence`, and `exit_code`.
- Unknown keystore metadata is null, not a reason to open a store or reflect an
  invalid name. Pagination is payload-level: truncated results have a non-null
  opaque next cursor; complete results have null. `--fields` projects command
  data only, never removes envelope/error/identity fields; unsupported projection
  or pagination fails with exit 2 rather than being ignored.
- `error` is null on success. On failure it has all fields from section 5.

For JSON there is exactly one terminal `record_type: "result"`, `sequence: 0`.
Its `meta.exit_code` equals process status. Buffer/validate the terminal value
before emission, so serialization failure can still produce an internal-error
envelope. Service state cannot be inferred from whether serialization succeeded.

NDJSON is advertised only for commands with a declared item schema. Emit zero
or more `item` records followed by exactly one `result` record. Sequence starts
at 0 and increases by 1 across the entire stream. Items have `ok: true`, null
`error`, object `data`, null exit code and no pagination/dry-run flags; they are
observations, not proof of command success. The terminal data is a documented
summary, not a repetition of all items. Empty streams still emit one result.
Failure after any number of items ends with one error result/nonzero exit.
Flush complete lines only; no pretty-printed multiline records or progress
records. A client must see the terminal result AND process status before it
treats a stream as successful. JSON and NDJSON use the same envelope schema.

### 4. Semantic exit table (proposed)

| Exit | Meaning / category | Stable examples |
|---:|---|---|
| 0 | Successful execution | `ok: true`, `dry_run: false` |
| 1 | `internal` | `INTERNAL_ERROR`, `SERIALIZATION_ERROR`, `CLEANUP_FAILED` |
| 2 | `usage` | `INVALID_ARGUMENT`, `UNKNOWN_COMMAND`, `UNSUPPORTED_CAPABILITY` |
| 3 | `not-found` | `KEYSTORE_NOT_FOUND`, `ALIAS_NOT_FOUND`, `AID_NOT_FOUND` |
| 4 | `auth` | `AUTHENTICATION_FAILED`, `PERMISSION_DENIED` |
| 5 | `conflict` | `ALREADY_EXISTS`, `INVALID_STATE`, `STALE_CONFIRMATION` |
| 6 | `lock` | `KEYSTORE_BUSY` |
| 7 | `timeout` | `WITNESS_RECEIPT_TIMEOUT`, `OOBI_TIMEOUT` |
| 8 | `input-required` | `INPUT_REQUIRED`, `CONFIRMATION_REQUIRED` |
| 9 | `verification` | `SIGNATURE_INVALID` for well-formed but invalid proof |
| 10 | Successful zero-mutation preview | `ok: true`, `dry_run: true` |
| 130 | `interrupted` | `INTERRUPTED` after SIGINT |

Malformed proof encoding is usage/2; a known missing verification key is
not-found/3; a well-formed proof failing cryptographic verification is 9.
Unsupported modes use 2, not 9. Code strings are uppercase stable identifiers;
command descriptors document any additional command-specific code strings.
Never classify by matching exception messages or by mapping every library
`ValidationError` alike. Translate at the operation boundary with context.

Proposed dry-run status is **10**, chosen to distinguish “previewed” from
“executed” in process-only integrations. It is a successful envelope despite
nonzero status. Shell callers using `set -e` must handle 10 deliberately. Exit 0
was considered and remains a human choice before freeze; it is not silently
selected by the implementer. A failed dry-run uses its actual failure category,
with `meta.dry_run: true`. Neither 10 nor a preview object certifies safety until
ADR-004's zero-write proof passes.

No normal error returns -1/255. Both console entrypoint and `python -m` return
the same integer. `main(argv=None) -> int` is the CLI adapter; module execution
uses `raise SystemExit(main())`. Parser/help `SystemExit` is handled separately
from command failures. Unexpected legacy `SystemExit` during dispatch is
internal/1, except explicit normalized interruption; it is not proof of success.

### 5. Recoverable errors without unsafe retries

Required error fields: `code`, `category`, `message`, `retryable`, `details`,
`partial_state`, `suggested_action`, `next_commands`. Messages are redacted
public templates, not `str(exception)`. `details` has only canonical `argument`,
registered `did_you_mean` candidates and `resource_type` (nullable as specified).
No raw argv, config, exception repr, payload or secret value is reflected there.

`partial_state` always has:

- `local`: `unchanged | changed | unknown` for writes by this invocation across
  its persistent stores, not a claim that other processes left the stores static;
- `network`: `not-started | started | complete | unknown`;
- `cleanup`: `complete | failed | unknown`;
- `stage`: a registered service stage name, not arbitrary exception content;
- `aid`, `sn`, `said`: last **observed committed** public identity/event or null.

Never claim `unchanged` or a committed SAID merely from an absent callback.
Uncertainty is `unknown`. Cancellation stops further work; it does not erase
completed writes or network effects. A rotation awaiting receipts is locally
changed even when its request fails. ADR-004 supplies preview detail and ADR-005
supplies bounded scheduler/cleanup behavior; this ADR supplies their wire shape.

Use `local: unchanged` only before any writable store open, or when all stores
used were read-only. Opening an unencrypted Habery itself writes (W-1 Q3); a
rotation that raises can leave key material behind (W-2/Q1 K1). After a writable
open, use changed if a write is known, otherwise unknown. Read back accepted
`aid`, `sn` and `said`; a normal `hab.rotate()` return does not prove acceptance,
because `habbing.py:1393-1400` catches `MissingSignatureError`.

`cleanup: complete` means every entered doer was closed without an observed
exception. It does not certify that the underlying LMDB environments closed:
`dbing.py:497-501` swallows `env.close()` failures. Resource-close guarantees and
any required library hook must be addressed explicitly in ADR-005; they cannot
be inferred from this flag.

`retryable` means safe to automatically repeat the *same invocation*, not merely
that a fault may disappear. It may be true only for lock/timeout failures with
local unchanged, network not-started, cleanup complete, and an operation-specific
proof of safe repetition. Otherwise false. Reconcile changed/unknown state first.
`next_commands` contains `{argv: ["kli", ...], purpose}` objects for supported,
non-mutating inspection only. Never emit a shell string or include secrets;
consumers must not execute suggested commands automatically. Bind identity to
the resolved AID; aliases are labels, not identity guarantees. `suggested_action`
may describe an operator decision without supplying an unsafe rerun command.

Require an explicit terminal service result supported by observed accepted state
and, when required, stored receipts meeting the requested receipt policy. A
generator returning -1, its truthy `.done`, completion of an auxiliary doer or
lack of an exception does not prove success. The service stores its typed
outcome and stage/effect record in a runner-owned slot **before** unwinding into
HIO cleanup. A typed command failure is mapped once after cleanup; unexpected
failures become internal/1. Preserve the stored error if cleanup also fails, mark
`cleanup: failed`, add redacted `CLEANUP_FAILED` warning, force retryable false.
If cleanup alone fails after apparent success, report `CLEANUP_FAILED`/1 with
the known effect state. HIO details depend on W-2/Q1 and ADR-005.
`__context__` is diagnostic fallback, not the primary outcome record. No stored
terminal result means failure even if HIO returned normally: use an explicitly
observed interruption/timeout when present, otherwise internal/1. A witnessed
command's generator completion is not receipt evidence. These requirements do
not change the command's receipt policy or authorize a library fix.

At hio 0.7.21, `hio/base/doing.py:250-251` catches `KeyboardInterrupt` and
breaks, while `:476-485` can stop cleanup on an exception other than
`StopIteration`. An isolated architect reproduction confirmed both this and
negative-return false success. Therefore merely wrapping `Doist.do()` in a
`try/except KeyboardInterrupt` cannot meet this contract. ADR-005 must provide
an explicit interruption observation and cleanup/failure accumulator, verified
against W-2/Q1, before execution is advertised as upgraded. No HIO dependency
patch or library modification is authorized by this document.

### 6. Limits of output guarantees

SIGINT attempts cleanup and one terminal error/130. Broken pipe or unwritable
stdout attempts cleanup, returns 1, suppresses secondary flush tracebacks, and
may only report to stderr; the missing envelope must not be treated as success.
Neither SIGKILL, process crash nor a closed transport can guarantee valid final
output. No claim of rollback follows from missing output. Signal/cleanup bounds
are settled by ADR-005; no background process is introduced here.

## Architectural Invariant Check

- **LMDB sole source of truth:** schema/metadata only; no journal or durable
  execution state. Public observation in an envelope is not a replacement log.
- **In-process Python 3.14 + HIO:** thin parsing/rendering adapter around typed
  command results; no mandatory service or new dependencies.
- **Core keripy intrusion:** none. Only CLI files are in later implementation
  packets. Any missing library hook gets a separate ADR and human decision.
- **Layering:** `keri.{core,db,app,vdr,peer}` never imports `keri.cli`. Wire
  envelopes are presentation objects; library services return domain results.
- **Protocol doctrine:** v1 CLI output is not protocol v1. W-1 Q15 and bible
  `71fca938cd39c9af61bc3b0e51095351b85493ed`,
  [version-targeting](/Users/seriouscoderone/code/KERI/keri-bible/bible/04-cesr-and-the-wire.md:190),
  distinguish the normative v1-read requirement from the bible's synthesis to
  emit v2. This ADR changes no protocol serializer. Alias caution comes from
  [aliases](/Users/seriouscoderone/code/KERI/keri-bible/bible/07-shibboleths-and-anti-patterns.md:221),
  an unmarked practice statement, not a new normative spec claim.

## Alternatives Considered

1. Capture stdout and wrap old text: rejected; it cannot recover typed failure,
   state certainty or safe cancellation and can capture secrets.
2. Reuse protocol event/version fields as the CLI envelope: rejected; presentation
   and cryptographic serialization have different lifecycles.
3. Map each library exception class globally: rejected; `ValidationError` has
   different meanings at different operation boundaries.
4. Exit 0 on previews: good `set -e` ergonomics, but loses process-only executed
   vs previewed distinction. Proposed 10 requires explicit human approval.
5. Add every progress line to NDJSON: rejected; protocol data and diagnostics
   remain separate and terminal success must be unambiguous.

## Failure Modes & Security / Cryptographic Risks

Secret reflection through parser errors, exception strings, schema defaults or
recovery commands is prevented by public-field allowlists and ADR-003 redaction.
Unobserved state must stay unknown. A terminal formatter failure can occur after
an irreversible effect; data-delivery failure never permits blind repetition.
Backpressure and blocking work remain ADR-005 concerns, not proof of bounded
behavior supplied by this document.

## Human-Reserved Decisions and Handoff

Approve or amend the envelope/error schemas, exit table (especially 9 and 10),
format-error fallback/help exceptions, stricter flag rejection, and movement of
error output/statuses. Existing human primary-output snapshots remain protected.
New output modes are opt-in; direct handler adapters remain until their migration.
No implementation begins on the assumption that review alone freezes these.

Dev-core owns later `src/keri/cli/kli.py`, `common/outputting.py`,
`common/errors.py`, and focused runtime subprocess tests. Dev-commands owns
assigned leaf adapters/result payload schemas after the platform gate. Final
service interfaces and remaining packets are supplied by ADR-006; no module
outside the CLI is authorized by W-2.

## Observable Acceptance Criteria

1. Validate every schema with Draft 2020-12 and local references; positive and
   negative examples prove exit/ok/dry-run/category/record-shape consistency.
2. Subprocess tests cover success and each exit class through both entrypoints;
   exactly one JSON value plus newline, matching exit, no ANSI/progress/noise.
3. Cover selectors before/after path, equals form, duplicates, missing/invalid
   values, invalid env, precedence, payload lookalikes and `--` boundaries.
4. Check help/no-command exceptions explicitly. Parser errors and unsupported
   legacy machine modes must not import/construct handlers or open stores.
5. NDJSON empty, multi-item, failed and interrupted streams validate each line,
   have contiguous sequence and exactly one terminal result. Item observations
   alone never imply command success.
6. Secret sentinels in argv/env/errors and `DEBUG_KLI` never appear in either
   stream. Registered hints and recovery argv contain no raw unknown tokens.
7. Exercise typed doer failure, missing terminal result and cleanup failure;
   timeout/SIGINT after local commitment reports changed/unknown correctly.
8. Broken stdout/late flush returns 1 without secondary traceback. Preserve all
   exact human output/deprecation tests unless a specific change is approved.
9. Reviewer applies T1 stream, T2 input, T3 timeout/partial-state, T4 preview,
   T5 secrets, T6 concurrency, T7 schema, T8 scope/regression, T9 doctrine checks
   to the exact commit. For this documentation item, T2-T6 are contract coverage
   checks, not claims that runtime behavior has been implemented or tested.

Documentation validation: run
`python /Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/validate_contracts.py`
with the pinned Python 3.14 / jsonschema 4.26.0 environment. At draft time it
checked 3 metaschemas, accepted 27 positive fixtures and rejected 158 negative
fixtures, using offline references. These are schema/framing examples, not CLI,
LMDB, signal or regression test results. No `tests/cli/` suite is claimed here.
