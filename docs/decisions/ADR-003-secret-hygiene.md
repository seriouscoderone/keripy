# ADR-003: Secret Ingestion, Generation, and Public Output Hygiene

- **Status:** Accepted for Phase 0 contracts and Phase 1 CLI packet scope; [approval provenance](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/APPROVAL-2026-12-17.md)
- **Date:** 2026-12-17
- **Author:** architect
- **Reviewer:** reviewer-adversarial; original content reviews at W-2/53626c8e and W-3/22abf847, recorded in the approval provenance
- **Human Approval Required:** Granted for the approved CLI scope by human board211; separately gated scope remains unchanged
- **Related Work Item:** W-3; implementation requires Supervisor-assigned packets.
- **Advisory Memos Cited:** W-1 Q4/Q14; W-2/Q1; answered W-3/Q1/Q4 plus the Q4a correction.

## Context

Consulted evidence snapshots: [Q1](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-3-Q1-response.md), [Q4](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-3-Q4-response.md), [Q4a](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-3-Q4a-response.md). The safety manifest records their SHA-256 values. Advisor reproduction claims are attributed to those memos; the architect checked the cited sources and the independent W-2 HIO probes, but does not claim to have executed the W-3 CLI/LMDB reproduction suites.


Baseline: `keripy c8c1870c60744d505eba82602c83cb4796085f31`, Python
`~=3.14.0`, `hio==0.7.21`, `lmdb==2.3.0`. These are source observations:

| Exact baseline evidence | Contract consequence |
| --- | --- |
| [Parsery:47-52](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/common/parsing.py:47) captures `KLI_KEYSTORE_PASSCODE` as the parser's `bran` default. | Resolve secrets on execution, never in catalog/parser defaults. |
| [Init flags:41-53](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/init.py:41) expose salt/seed on argv; [83-92](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/init.py:83) prompt without a TTY guard. | Add alternative inputs and reject unavailable input before prompts or writable opens. |
| [Existing keystore:46-59](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/common/existing.py:46) normalizes passcode hyphens, prints caught errors, and prompts again. | Keep derivation compatibility separate from transport; never print the underlying error. |
| [Habery:262-268](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/habbing.py:262) derives a seed from the first 21 passcode characters; [Manager:753-754](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/app/keeping.py:753) can include a salt in an exception. | Do not change derivation or trust exception text as public data. |
| [Passcode set:23](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/passcode/set.py:23), [49-66](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/passcode/set.py:49) accepts `--new`, prompts, and performs its own derivation. | The new passcode is a separate secret slot; derivation discrepancies require advisor guidance and scoped approval. |
| [Rotation:213-221](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/rotate.py:213) accepts witness codes on argv or prompts after the rotation at line 206. | Resolve required authentication inputs before an irreversible mutation. |
| [Salt:27](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/salt.py:27) and [passcode generation:29-33](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/passcode/generate.py:29) print generated secrets. | Machine generation must use a private file destination. |
| [CLI:29-35](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/kli.py:29) emits exception text or an unrestricted `DEBUG_KLI` traceback. | Public diagnostics require a typed allowlist, including debug mode. |

The reviewed [W-1 memo](/Users/seriouscoderone/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/W-1-advisor-pilot-eval.md)
Q4 identifies eight custom passcode parsers without environment fallback; witness
start already inherits it. Q14 identifies raw generator output and derivation
material. [W-2/Q1](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/advisories/W-2-Q1-response.md)
requires recording outcomes before cleanup and forbids assuming a writable open
was unchanged. This ADR proposes no cryptographic derivation change; the W-3
Q4/Q4a consultations resolve transport/normalization facts; derivation changes still require human approval.

At bible pin `71fca938cd39c9af61bc3b0e51095351b85493ed`, the custody discussion
at [chapter 07:35](/Users/seriouscoderone/code/KERI/keri-bible/bible/07-shibboleths-and-anti-patterns.md:35)
places remaining reliance on controller key custody and primitives. Its
[verify-code section:283-285](/Users/seriouscoderone/code/KERI/keri-bible/bible/07-shibboleths-and-anti-patterns.md:283)
calls for checking actual code behavior. These are the bible's unmarked synthesis,
not new normative requirements. This ADR's filesystem and redaction rules are
proposed engineering policy, not claims about a protocol specification.

## Decision

### 1. Secret slots and source precedence

Every upgraded command declares the secret slots it actually consumes. The
following spellings are the proposed uniform vocabulary, not new flags on every
command regardless of purpose:

| Slot | Mutually exclusive explicit sources | Environment fallback |
| --- | --- | --- |
| Existing passcode | `--passcode`, `--passcode-file`, `--passcode-fd` | `KLI_KEYSTORE_PASSCODE` |
| Keystore derivation salt | `--salt`, `--salt-file`, `--salt-fd` | `KLI_SALT` |
| Init encryption seed | `--seed`, `--seed-file`, `--seed-fd` | `KLI_SEED` |
| Replacement passcode | `--new`, `--new-file`, `--new-fd` | `KLI_KEYSTORE_NEW_PASSCODE` |
| Witness-code map | repeated `--code`, or one `--code-file`, or one `--code-fd` | `KLI_WITNESS_CODES` |

For each slot: one explicit source wins over its environment variable; otherwise
use that variable if present; otherwise a permitted TTY prompt may supply a
required value. Repeated singleton sources or mixed explicit sources fail with
`SECRET_SOURCE_CONFLICT`/usage/2, even if values would match. Repeated `--code`
entries form one source and must have distinct witness AIDs. A selected empty,
invalid, unreadable, or timed-out source fails; never fall back to a lower source.
Environment presence, including an empty value, is distinct from absence.

Secrets have no default. Secret-valued configuration properties are rejected
before execution with `SECRET_CONFIG_FORBIDDEN`/2; secret references in config
are also unsupported in v1. This deliberate exception to public-input precedence
avoids storing secrets in ordinary reusable config. Non-secret CLI/environment/
config/default precedence is unchanged. Preserve the existing passcode variable
and `--passcode`/`bran` compatibility at the adapter boundary.

No secret is required on argv. Explicit argv sources remain available during
migration, with a fixed `SECRET_ON_ARGV` warning on stderr identifying only the
canonical flag and safe file/fd alternative. Do not include its value, length,
digest, prefix, path, or parser namespace. The warning cannot remove exposure
already present in process listings or shell history.

### 1a. Existing-store and derivation admission guards

W-3/Q4 found that supplying a passcode to an existing **unencrypted** store can
mark it encrypted while leaving private material plaintext, even via an inherited
environment variable. Before **any writable open**, read the existing `aeid`
through ADR-005's approved non-creating readonly path. Empty `aeid` plus any
selected passcode source is `PASSPHRASE_NOT_APPLICABLE`/usage2, before passing it
to Habery. Refuse both explicit and environment-only cases; never ignore it or
implicitly convert the store. Set `aeid` with no supported credential is
input-required/8; missing stores are not-found/3 except an explicit initialization
operation. This guard (H-12, renamed from the advisor's initial H-10) must precede
expanding environment fallback to the eight custom passcode parsers.

Transport does not unify derivation. Preserve these audited distinctions:

- Existing-store opening removes passcode hyphens, then uses the first21
  characters through Habery's existing prefix/derivation (existing.py:46-50,
  habbing.py:262-271). Reject short/invalid material in a pure no-store check
  before the legacy opener can create directories. Validate through the same
  existing constructor; do not silently reject an accepted character such as
  `+` by inventing a stricter alphabet. Never expose the exception text.
- Init and first witness creation keep hyphens today. Proposed policy rejects
  a hyphen in the first21 characters before creation rather than changing the
  derived key. Existing affected stores need a separate recovery decision;
  do not retry hidden normalization variants.
- Salt/seed are complete CESR values; never remove hyphens or truncate them.
  `--seed` is an init-only slot, requires explicit `--aeid`, and conflicts with
  passcode from **any** source. Seed-created stores are not opened by the existing
  passcode-only CLI adapters; a complete seed-credential path or an explicit
  restriction needs approval before that mode is promoted. An inherited `KLI_SALT` selects salted derivation;
  expose the selected algorithm as public intent, never the salt.
- Proposed `init --nopasscode` conflicts with any passcode/seed source, including
  environment. Fail2 before creation rather than silently create an encrypted
  store. Explicit empty secret sources also fail2 rather than mean "none".

`passcode set/remove` have broken dispatch (set.py:22, remove.py:20). A dispatch-
only fix is forbidden: set.py:60 derives from22 characters without the opening
prefix and can lock a store out. H-11 proposes matching the established opening
derivation and proving close/reopen/signing with the new credential. A deliberate
unencrypted-to-encrypted transition remains gated on a library-owned fix:
keeping.py:825-838 only re-encrypts per-prefix salts/private keys when an old
decrypter exists. CLI byte transport must not copy that private-row logic. Any
recovery or change of derivation/encryption state needs explicit human approval.
Q4a supersedes Q4's blanket CLI-only claim: encrypted-to-encrypted and
encrypted-to-unencrypted happy paths were reproduced by the advisor, but
unencrypted-to-encrypted needs a library fix. Multi-row re-encryption is not
crash-atomic today; defer cancellation during that section and require an approved
atomic/recoverable design before promotion. A backup-based alternative would need
a separate secret-safe contract, not an undocumented copy of the keystore.

### 2. Bounded loading and prompt rules

Services accept an explicit finite, future absolute `time.monotonic()` deadline;
the CLI supplies ADR-005's invocation deadline before input resolution. Reject
nonpositive/nonfinite timeout settings with usage/2. An elapsed read deadline is
`SECRET_READ_TIMEOUT`/timeout/7; no writable store may have opened at this stage.

One source is at most **4096 encoded bytes**, including any final newline. Read
at most 4097 bytes to detect overflow; do not perform an unbounded `.read()` or
wait indefinitely for EOF. Scalar sources are strict UTF-8: remove exactly one
terminal LF or CRLF, reject empty content, NUL, and any remaining CR/LF, and do
not trim spaces, Unicode-normalize, truncate, or reinterpret JSON escapes.
Apply the same framing to argv/environment sources. Existing library-compatible
passcode display normalization stays in its audited adapter; this ADR does not
unify the distinct derivations in `existing.py`, `Habery`, and `passcode set`.

Witness-code file/fd/environment sources use one bounded UTF-8 JSON object
mapping full witness AID strings to nonempty scalar code strings. Reject duplicate
JSON keys, invalid AIDs, extra structure, and duplicate argv AID entries. Codes
and their JSON text remain secret; valid AIDs alone may enter public state.

`--*-file -` means fd 0. `--*-fd N` requires a nonnegative decimal descriptor;
fd 1/2 and TTY descriptors are refused. Explicit secret stdin cannot also serve
another input or another secret slot. No implicit stdin read occurs. Regular
fd inputs meet section 3's `fstat` owner/type/mode checks; path-resolution checks
apply to `--*-file` paths, not previously opened borrowed fds. Pipes are accepted
only as explicit fd inputs.
Other descriptor kinds fail closed. The caller grants exclusive read ownership
for the call; data consumption and shared file offsets are documented effects.
Duplicate a borrowed fd, close only that duplicate, and never change the caller's
blocking flags or close/reopen/rewind its descriptor. Use readiness waits bounded
by the remaining deadline for pipes, bounded chunks, and deadline checks between
reads; EOF completes the source. A writer that keeps the pipe open times out.

The deadline bounds readiness waits and cooperative reads; it cannot interrupt
a stalled kernel filesystem syscall. Do not claim a hard deadline for arbitrary
network/FUSE filesystems. Native local regular-file inputs are the supported
filesystem case; a stronger platform guarantee needs a separate approved design.

Missing required input with `--non-interactive` or non-TTY stdin returns
`INPUT_REQUIRED`/8 before `input()`, `getpass()`, HIO start, or a writable open.
Explicit file/fd inputs work in noninteractive mode. Interactive prompts go to
stderr, suppress echo, honor the same deadline, and allow at most three attempts;
do not call blocking `getpass()` where a bounded terminal reader is unavailable.
In that environment return 8 with fixed file/fd remediation. Resolve all required
passcodes and witness codes before mutation; no prompt follows a committed event.

### 3. Native secret files

Open through directory descriptors without following symlinks, including path
components; use `O_NOFOLLOW`, `O_CLOEXEC` and `O_NONBLOCK` where available, then
`fstat()` the opened descriptor. Reject unsupported safety primitives rather than
substitute check-then-open. The final object must be a regular file owned by the
effective UID, with mode exactly `0600`. Reject symlinks, directories, devices,
sockets, FIFOs, and extra permission/special bits; do not chmod a supplied input.
Open before deciding from `fstat`, so a path swap cannot select a different inode
after a successful check. Check size and enforce the byte bound during the read.

Missing source files map to not-found/3; unsafe owner/mode/path or permission
denial to auth/4; malformed framing/encoding/content to usage/2. These are typed
errors with `details.argument` set to the canonical flag and resource type `file`;
never print the raw path or underlying `OSError` message. No secret input file
contents enter command schemas, confirmation plans, journals, or logs.

### 4. Generator destinations and compatibility

`salt` and `passcode generate` accept `--write-file PATH`. An advertised machine
generation format without that destination returns `INPUT_REQUIRED`/8 **before generation**. With
a destination, return only `{kind, path, mode: "0600", written: true}` in the
command data, with the independently validated requested output path. No secret,
secret digest, recovery value, or content-derived identifier is returned.

For atomic publication with no overwrite: open the destination directory safely
as above; require it owned by the effective UID and not group/other writable.
Create a randomly named same-directory staging inode with `O_CREAT|O_EXCL`, mode
`0600`; enforce `0600` on that new inode with `fchmod`. Write the complete secret
plus one LF, flush/fsync it, then `os.link` it to the final basename using the
held directory fd. Linking fails if any destination already exists, including a
symlink. Unlink the staging name and fsync the directory. An overwriting rename
or an existence check followed by creation is not this contract. An existing
destination is conflict/5; there is no implicit clobber or `--force` path.

On failure remove only this call's staging file; never remove an existing final
destination. Record observed publication before cleanup; a later output/fsync/
cleanup failure must not claim the destination was absent or safe to recreate.
Private files left after uncertain cleanup are reported with a public fixed
warning and observed state, never their contents.

Proposed human compatibility: without `--write-file`, retain current raw-secret
primary output only when both stdin and stdout are TTYs and `--non-interactive`
is false; otherwise return 8.
That refusal changes existing redirected generator behavior and requires human
approval before migration. Terminal display uses the existing generator format;
a fixed stderr warning recommends file output. Safe machine mode never silently
falls back to that human path. No generation algorithm or entropy choice changes.

### 5. Public data allowlists and diagnostics

JSON Schema validates shape; it does not prove that a string is public or a
suggestion safe. W-2 review m1/m4 therefore require these additional checks:

- `common` adapters map typed service outcomes to explicit per-command public
  fields; never serialize `vars()`, whole namespaces, exception objects, service
  internals, or `dataclasses.asdict(SecretBundle)`. Public AID/SAID values must be
  validated protocol encodings from an authorized result field, not arbitrary
  strings copied from an error or secret. Stored unrevealed next public keys
  (`sits.nxt.pubs`) are not public output; expose only their already-committed
  digests (W-3/Q1 corrects W-1 Q2). Secret fields are never projectable.
- A catalog validator follows local schema references and rejects secret-property
  defaults/examples/const values, including nested alternatives. Secret inputs
  are `writeOnly: true`; environment metadata contains names only. Non-secret
  defaults/examples require an explicit static public-property allowlist. The
  `parameters.secret` boolean alone is insufficient evidence.
- `did_you_mean`, `details.argument`, warning codes, and command names come only
  from installed public command/flag tables. Never interpolate an unknown token,
  secret, exception text, arbitrary pathname, or resolved environment value.
- `next_commands` remains empty until an implemented, verified read-only service
  exists. Later entries require a separate inspection-command allowlist plus
  validated public argument types; schema-valid argv beginning with `kli` is not
  authorization. Recovery suggestions are never automatically executed.

All diagnostics use fixed public templates and typed codes. Do not call
`str(error)`, `repr(error)`, format its arguments, or render exception chains.
`DEBUG_KLI` permits only a safe diagnostic record: public error code and known
installed-module/function identifiers with line numbers. Omit source lines,
locals/globals, raw filenames, argv, environment, exception messages and reprs;
suppress unknown frames. Apply the same policy to logging formatters and caught
library errors. No library/service `print(e)` or raw traceback reaches a stream.
Sentinel replacement is defense in depth, never the primary redaction mechanism:
unknown, transformed, encoded, or derived secrets must also remain absent.

### 6. In-process service seam and lifetime

Proposed core-owned `keri.cli.services.secrets` provides bounded loaders and a
`SecretBundle` whose `repr`/`str` is constant redacted text and whose secret
members are excluded from default representations, comparisons, and public
serialization. Its APIs accept explicit source handles, byte bounds, deadline,
and cancellation context; they do not inspect argv/environment, parse CLI flags,
prompt, render, or import `common`/`commands`. `common/secrets.py` resolves CLI
source precedence, environment names and TTY policy, then calls that same service.
Direct Python callers supply the bundle and service context without parsing.
`common/existing.py` becomes a compatibility adapter, not a second loader.

Keep mutable byte buffers scoped to the call, overwrite them in `finally`, and
release references after use. Decode to immutable strings only where an existing
library API requires one; never cache them in result or runtime state. Python,
its allocator, library internals, exception frames, environment, and OS facilities
can retain copies: this is best-effort lifetime reduction, **not guaranteed memory
zeroization**. File/fd input reduces argv exposure; environment compatibility is
not a claim that environment secrets have private process-level custody.

The package remains in-process Python over existing libraries. Other proposed
service modules (`types`, `runtime`, `storage`, `locking`, `planning`) and leaf
service ownership are specified by ADR-006; no service imports parsing/rendering
adapters, and no library module imports `keri.cli`. These ownership allocations
need Supervisor-approved implementation packets, not concurrent shared edits.

## Architectural Invariant Check

- **LMDB sole source of truth:** No duplicate event/state journal; explicit
  generated-secret output files are caller-owned destinations, not a protocol store.
- **In-process Python 3.14 + HIO first:** Standard-library filesystem/I/O support
  only; input loading precedes HIO/store work and adds no required process service.
- **Core intrusion:** None authorized. Derivation/lifecycle changes discovered
  by consultation require their own scoped library ADR and human approval.
- **Backward compatibility:** Existing passcode env/argv spellings remain;
  new source strictness, secret-config rejection, secure-file requirements, and
  non-TTY generator refusal require explicit approval where existing behavior changes.

## Alternatives Considered

1. Put resolved secrets in parser defaults or ordinary config: rejected because
   introspection and diagnostics could expose values before execution is selected.
2. Replace known secret substrings in arbitrary tracebacks: rejected because
   partial/encoded/derived values and library-internal material are not enumerable.
3. Write directly to a final path, or rename over it: rejected because consumers
   could see partial content or existing secrets could be overwritten.
4. Duplicate secret loading in command handlers: rejected because direct Python
   callers and CLI adapters would acquire inconsistent safety/lifetime behavior.

## Failure Modes & Security / Cryptographic Risks

- Unsafe files, concurrent readers, inherited environment, terminal echo, debug
  messages and metadata can disclose secrets before cryptographic verification.
- Trimming/truncation or altered passcode derivation can select a different key;
  transport framing must not silently repair invalid values or change library rules.
- A pipe that never reaches EOF consumes the deadline; a stalled filesystem
  syscall is outside the cooperative bound and must not be advertised as preemptible.
- Published secret files remain published after later failure; preserve that
  evidence and refuse clobber rather than report an unchanged filesystem.

## Observable Acceptance Criteria

1. Parameterize all slots/sources: precedence, conflicts, empty/invalid selected
   source, duplicate witness AIDs/JSON keys, and no lower-source fallback.
2. Test exactly 4096/4097 bytes, UTF-8 errors, NUL, terminal LF/CRLF, embedded
   newline and preserved spaces. Existing passcode/env behavior uses throwaway
   stores; no derivation equivalence is claimed until advisor guidance is accepted.
3. With closed/non-TTY stdin and `--non-interactive`, monkeypatch prompts,
   writable store constructors and doer start to fail if reached; input-required
   cases return 8 first. An open idle pipe expires within the cooperative budget.
4. Source file checks reject symlink components/final symlink, FIFO/device,
   wrong UID/mode and path-swap attempts; caller fds stay open with unchanged
   flags, while consumed offsets and duplicate closure match the API contract.
5. Generator success writes complete `0600` files atomically without clobber;
   injected publication/cleanup failures preserve existing targets and accurate
   observed state. Machine stdout contains metadata only; absent destination is 8.
6. Apply T5 to secrets in every source and nested exception/chain/logging case,
   including `DEBUG_KLI`, invalid library material, and unknown-secret sentinels.
   Check both streams, catalog defaults/examples, hints, recovery argv, bundle
   representations and results; direct Python results contain no CLI presentation.
7. Reject schema-valid but unsafe recovery argv and secret defaults/hints from
   W-2 m1/m4 using public policy validation; passing JSON Schema alone is insufficient.
8. T1/T2/T3/T5/T8 are implementation evidence requirements, not runtime results
   claimed by this documentation. Independent exact-SHA review and the human
   gate precede freeze; no library edit or dependency addition is authorized.
