# ADR-002: Runtime Schema and Capability Introspection

- **Status:** Accepted for Phase 0 contracts and Phase 1 CLI packet scope; [approval provenance](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/APPROVAL-2026-12-17.md)
- **Date:** 2026-12-17
- **Author:** architect
- **Reviewer:** reviewer-adversarial; original content reviews at W-2/53626c8e and W-3/22abf847, recorded in the approval provenance
- **Human Approval Required:** Granted for the approved CLI scope by human board211; separately gated scope remains unchanged
- **Related Work Item:** W-2; successor implementation packets require Supervisor assignment.
- **Advisory Memos Cited:** W-1 Q1, Q3, Q6, Q15 and its independent review, listed below.

## Context

The baseline is `keripy c8c1870c60744d505eba82602c83cb4796085f31`
(`2.1.0-dev1`), Python 3.14, `hio==0.7.21`, `lmdb==2.3.0`.
Machine callers currently have neither a capability catalog nor parameter/output
schemas. Scraping imported parsers would expose resolved environment defaults,
miss effects hidden in constructors, and overstate the guarantees of legacy commands.

The following locators describe that exact baseline, not a proposed API:

| Evidence | Consequence |
| --- | --- |
| [CLI entry point:18-27](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/kli.py:18) builds a `multicommand` tree and invokes `args.handler`. | Discovery must not invoke handlers. |
| [Package entry:8](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/__init__.py:8), [CLI import:11](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/kli.py:11), [command reexports:7-32](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/__init__.py:7) eagerly reach implementations. | A metadata-only path needs deferred command imports at the CLI edge. |
| [Keystore parser:31-52](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/common/parsing.py:31) captures environment values, including a secret, and changes `--name` requiredness. | Publish source names and static constraints, never effective defaults. |
| [Inception parser:23-26](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/incept.py:23) requires an alias; [constructor:158-183](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/incept.py:158) opens configuration and stores. | Description must precede execution validation and construction. |
| [Credential listing:27-39](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/vc/list.py:27), [71-80](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/vc/list.py:71), [101-105](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/vc/list.py:101) vary effects with `--poll`. | A command name cannot establish its mutability. |
| [Protocol conversion:129-139](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/common/parsing.py:129), [library version:23-26](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/kering.py:23). | Public input strings and library `Versionage` values are separate representations. |
| [Dependency declarations:80-82](/Users/seriouscoderone/code/KERI/keripy-wt-arch/setup.py:80) pin `multicommand==1.0.0` and existing `jsonschema==4.26.0`. | No added dependency is needed. |

The reviewed [advisor evaluation](/Users/seriouscoderone/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/W-1-advisor-pilot-eval.md)
and [independent review](/Users/seriouscoderone/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/W-1-review.md)
establish that read-only store construction is not reliable at this pin (Q3),
and that KERI message versions differ from CLI output-contract versions (Q6/Q15).
Introspection therefore needs no store or HIO lifecycle at all.

## Decision

### 1. Authoritative artifacts and scope

The exact, versioned shapes are defined by the sibling contract artifacts:

- [Envelope schema](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/contracts/envelope-v1.schema.json).
- [Command descriptor schema](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/contracts/command-v1.schema.json).
- [Capabilities schema](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/contracts/capabilities-v1.schema.json).
- [Contract manifest](/Users/seriouscoderone/code/KERI/keripy-wt-arch/docs/decisions/contracts/manifest-v1.json).

These schemas are authoritative for required fields, nullability, enums and closed
objects. The manifest connects their versions and the semantic exit-code table.
W-2 changes contracts only; it adds no runtime hook or command implementation.
Implementation must package equivalent resources and pass the criteria below
before advertising a command as upgraded. A schema being present proves no safety property.

### 2. Pure catalog boundary

The proposed `keri.cli.common.catalog` interface is:

```python
catalog() -> tuple[dict, ...]             # fresh, sorted JSON-compatible descriptors
describe(path: tuple[str, ...]) -> dict   # exact leaf; unknown path is a usage error
build_parser(spec: dict) -> ArgumentParser  # fresh parser; no environment resolution
```

Catalog and description load only packaged public metadata. They must not import
command implementation modules, construct handlers/doers, inspect stores, resolve
secrets, read configuration/input files or stdin, perform network I/O, or run HIO.
`build_parser` creates a fresh parser without resolving environment/config sources
or converting values into library objects. Effective input resolution occurs only
on the execution path, after output selection, capability checks and secret policy.

The baseline eager-import chain must be deferred on this path. In particular,
reading a resource must not import the `commands` package or a nested package:
[escrow package:10-11](/Users/seriouscoderone/code/KERI/keripy-wt-arch/src/keri/cli/commands/escrow/__init__.py:10)
imports implementations too. Locate resources from the CLI package without
initializing command packages. Preserve the public `keri.cli.main` callable.
Dispatch references remain outside serialized descriptors and are resolved only
after validation. Library packages never import the catalog, parser or renderer.

### 3. Exact descriptor meaning

Each descriptor has all fields in the command schema:

| Field | Meaning |
| --- | --- |
| `contract_version` | Literal string `"1"`; independent of protocol/package versions. |
| `command`, `path` | Canonical `kli` command string and exact path tokens, excluding `kli`. |
| `status` | `legacy` or `upgraded`; a claim about implemented contracts, not intended work. |
| `summary` | Static public description. |
| `mutability` | Conservative primary class: `read`, `local-write`, `kel-irreversible`, `network-coord`. |
| `effects` | Conservative union of `read`, `local-write`, `kel-irreversible`, `tel-irreversible`, `network-coord`. |
| `input_schema` | Schema of normalized public input values, or `null` for legacy commands. |
| `parameters` | Array of `{name, flags, arity, secret, env}`; arity is `"0"`, `"1"`, `"*"`, or `"+"`. |
| `result_schema`, `item_schema` | Command result and streaming item schemas; unavailable schemas are `null`. |
| `formats`, `features` | Implemented output formats and supported feature flag names; no aspirational flags. |
| `exit_codes` | Declared semantic exit codes from ADR-001, not inferred from output text. |
| `protocol_versions` | Audited `{reads: [...], emits: [...]}` message versions, or `null` when not established. |

`parameters.name` maps flag spellings to a public normalized input property; it need
not equal an internal parser destination such as `bran`. Repeated flags normalize
to the declared array type. Arity describes token consumption, not semantic type.
The input schema supplies types, enums, bounds, required combinations and rejection
of unknown properties. Do not serialize Python callables, namespaces or private
`argparse` fields. Use JSON-compatible protocol input strings, e.g. `"1.0"`/`"2.0"`,
and convert to `Versionage` only after validation.

Input roots use `additionalProperties: false`; explicitly declared protocol data
maps may remain open where their semantics require it. Result/item schemas
allowlist public output properties. Validate embedded schemas against Draft
2020-12 before loading a descriptor. Permit only internal references and URNs
registered from packaged metadata; an unregistered or remote reference is a
catalog error, never a reason to fetch data or import a handler. Check that
`command == "kli " + " ".join(path)`, parameter names/flags are unique, and
parameter names map to input properties for upgraded entries. The JSON Schema
alone cannot enforce these cross-field equalities.

Environment entries are variable names only. Non-secret defaults are static
documented defaults; effective environment/config values never enter schemas.
Secret input properties carry `writeOnly: true`, with no default or example values.
No secret value appears in descriptions, revisions, errors or suggestions.

The effects array covers all selectable modes. For a mode-dependent command such
as credential listing, disclose the union conservatively and explain mode changes
in the static summary. Metadata cannot authorize a mutation, promise a read-only
open, or replace ADR-004/ADR-005 enforcement.

### 4. Command routes and output

All responses use ADR-001's selected envelope/stream; the table describes `data`.

| Invocation | Successful `data` |
| --- | --- |
| `kli capabilities` | Capabilities object containing the complete installed catalog. |
| `kli schema` | Exactly the same capabilities object. |
| `kli schema <full leaf path...>` | That command's descriptor. |
| `kli schema <group path...>` | Capabilities object with only that group's descendant leaf descriptors. |
| `kli <full leaf path...> --describe` | Exactly the same descriptor as the corresponding `schema` route. |

The capabilities object has `contract_version: "1"`, `catalog_revision`, `platform`,
`commands`, and `exit_codes`. `platform` has `python_requires`, `hio`, `lmdb`, and
`output_schema_version`. `commands` is sorted by exact path tokens and contains no
duplicates. `catalog_revision` identifies installed public metadata, not runtime
verification or a secret/configuration snapshot; a metadata change changes it.
Compute it as SHA-256 of the UTF-8 JSON encoding of `{platform, commands,
exit_codes, contract_version}` for the full installed catalog, with sorted object
keys, `ensure_ascii=False`, `separators=(",", ":")`, `allow_nan=False`, and no
trailing newline. Group subsets retain this full-catalog revision. The digest is
an identity for metadata bytes, not an authentication or authorization proof.

Unknown paths and invalid introspection options are usage errors (exit 2), without
guessing a command. Description accepts only the command path, `--describe`, the
output selector and explicit help. Supplying execution flags with `--describe` is
exit 2; required execution arguments are never demanded. It must work with absent
keystores, unreadable input paths, closed stdin, and no passcode.

`--output` works before or after a command path. Its token-aware bootstrap uses
declared option arities and respects `--`; it never interprets an option's payload
as a selector or command. Duplicate selectors are usage errors. An invalid output
selection uses the JSON usage-error fallback specified by ADR-001. No substring
scan of raw argv may choose output mode or leak input into an error.

### 5. Honest coverage and staged migration

Inventory all 97 baseline leaves, including `import_`, `vc import_`,
`vc schema import_` and `multisig continue_`. Preserve group paths/help as well;
the `escrow/__init__.py` parser is not a 98th leaf. Add the two introspection
commands as upgraded commands once implemented; describe them through the same catalog.

Legacy descriptors have `input_schema`, `result_schema` and `item_schema` set to
`null`, `formats: ["human"]`, and `features: []`. An unavailable schema is not an
empty permissive schema. Conservative audited effects are metadata, not a claim
that the old handler meets read-only, secret, timeout or cancellation contracts.
Do not fabricate semantic guarantees from legacy parser defaults or command names.
Legacy `exit_codes` is an empty array and `protocol_versions` is null, meaning
unavailable/unestablished, rather than falsely promising ADR-001 compliance.
Central parse/capability failures still follow ADR-001; that does not make the
legacy handler itself compliant.

A request for a machine format or an unsupported feature on a legacy command
fails with a structured usage error (2) before its handler can run. Preserve
ordinary legacy human invocation during staged migration. Do not translate old
text into a success envelope or run a legacy handler to discover capabilities.
Exit 9 means verification failure under ADR-001, not an unsupported capability.

### 6. Strict validation and compatibility

Set `allow_abbrev=False` at every parser level. Unknown flags/commands, wrong
arity, invalid enum/type values, duplicate singleton options and invalid field
combinations fail before handler construction. Optional spelling hints may use
known public command/flag names, but never change the operation or echo secrets.

For upgraded commands, the descriptor drives both fresh parsers and normalized
input validation using the existing `jsonschema` dependency. Validate merged
CLI/environment/config/default values against the input schema before conversion
to library types. Do not validate away legitimate protocol-specific threshold
unions by guessing an integer-only type. Command services retain domain validation.

Preserve [existing parser/handler regression tests](/Users/seriouscoderone/code/KERI/keripy-wt-arch/tests/cli/test_kli_commands.py:33)
and [keystore parser behavior](/Users/seriouscoderone/code/KERI/keripy-wt-arch/tests/cli/common/test_parsing.py:10)
through compatibility adapters until the assigned command migrates. Do not silently
rename underscore commands or change existing human flags/output. Disabling
previously accepted abbreviations is an intentional compatibility change requiring
human approval; describe's new grammar and machine modes are explicit new surfaces.

### 7. Proposed work packet allocation

This allocation is a proposal for Supervisor-approved packets, not a role override:

- `dev-core`: CLI bootstrap/lazy imports, common parser/catalog implementation,
  the static `common/legacy-catalog.json` seed with 97 paths and option arities,
  `commands/capabilities.py`, `commands/schema.py` and their sidecars, plus their
  platform tests. All these paths are under `/Users/seriouscoderone/code/KERI/keripy-wt-core/src/keri/cli/`.
- `dev-commands`: assigned leaf `.py` files and adjacent `<stem>.spec.json`
  descriptors under `/Users/seriouscoderone/code/KERI/keripy-wt-commands/src/keri/cli/commands/`,
  plus the assigned command tests. No `common/*` edits.
- A catalog loader matches an upgraded sidecar by canonical path to supersede its
  legacy seed entry. Duplicate upgraded paths fail closed. Normal command migration
  needs no shared registry edit. Group metadata remains core-owned.
- Resource packaging and installed-wheel parity are core verification duties; any
  required packaging-file change must be scoped by Supervisor before implementation.

## Architectural Invariant Check

- **LMDB sole source of truth:** Introspection reads packaged public metadata only;
  no event journal, lock cache, keystore open or persisted runtime state is added.
- **In-process Python 3.14 + HIO first:** Introspection is ordinary Python; command
  execution stays behind the existing library boundary, with no service process required.
- **Core intrusion:** None. CLI import cleanup does not modify library internals.
- **Version alignment:** At `keri-bible 71fca938cd39c9af61bc3b0e51095351b85493ed`,
  [version targeting:194](/Users/seriouscoderone/code/KERI/keri-bible/bible/04-cesr-and-the-wire.md:194)
  cites the specification's requirement to read legacy v1 version strings;
  [line 200](/Users/seriouscoderone/code/KERI/keri-bible/bible/04-cesr-and-the-wire.md:200)
  identifies emitting v2 as the bible's synthesis. Record actual per-command
  behavior; do not relabel the synthesis as normative or advertise unimplemented v2 paths.

## Alternatives Considered

1. Reflect imported `argparse` objects: rejected because environment values and
   callables leak into metadata, eager imports reach handlers, and effects remain unknown.
2. Hand-maintain a schema unrelated to parsers: rejected for upgraded commands
   because flag/type/requiredness drift would mislead callers. Legacy inventory is
   explicitly partial metadata until each descriptor-driven migration is verified.
3. Execute a command to discover its result: rejected because even construction
   can open stores or prompt, and discovery must be safe without a keystore.

## Failure Modes and Security / Cryptographic Risks

- Secret-valued defaults or echoed argv contaminate catalog/error output: omit
  effective defaults and test with environment/file/argv sentinels.
- Eager imports or file/secret loaders run during description: make constructors
  and input reads fail in introspection tests; test a cold interpreter too.
- A legacy command is mislabeled upgraded or read-only: require independent
  migration evidence; descriptors cannot grant authorization or prove zero writes.
- Duplicate sidecars, missing wheel resources or stale schemas cause drift: reject
  conflicting descriptors and compare source/install catalogs and parser constraints.
- Upgraded CLI schemas differ from protocol semantics: validate public JSON first,
  then library domain rules; escalate any required library hook through a scoped ADR.

## Observable Acceptance Criteria

| Check | Required implementation evidence; this ADR does not claim a runtime pass |
| --- | --- |
| T1 stream purity | Every introspection success/error validates against ADR-001; descriptor/capabilities `data` validates against the sibling schemas, with no ANSI/progress output. |
| T2 non-interactive | `schema`, `capabilities`, and `--describe` finish with closed stdin and missing credentials; prompts/file loaders/handler constructors patched to raise are never reached. |
| T3 bounded execution | Introspection never starts HIO/network work; no timeout guarantee is claimed for legacy execution. |
| T4 zero mutation | Cold-process introspection with absent stores creates no directories; populated-store LMDB content remains unchanged. Metadata-only tests do not establish dry-run safety for mutations. |
| T5 secrets | Secret environment/argv/file sentinels never appear in descriptions, defaults, errors, revisions or tracebacks; secret schema properties are `writeOnly` without defaults/examples. |
| T6 concurrency | Parallel catalog requests need no keystore writer lock or LMDB open; no claim about legacy writer safety. |
| T7 introspection | Inventory all 97 leaves plus groups; new commands describe themselves; schema/describe leaf data is equal; group subsets are exact; duplicate descriptors fail; installed-wheel catalog equals source catalog. |
| T8 boundary/regression | Preserve existing CLI tests unless a human-approved change states otherwise; no reverse library imports; no command-module import or handler construction during discovery; reject abbreviations/unknowns before dispatch. |
| T9 doctrine | Per-command protocol metadata follows audited code, distinguishes v1-read requirement from v2-emission policy, and never equates output-contract version `"1"` with protocol v1. |

Human-reserved approval is required to freeze these v1 schemas, approve strictness
changes, or change tested human behavior. No approval for library edits, new
dependencies, merges or pushes is requested or implied. Independent exact-SHA
review and the Phase 0 human gate precede implementation contract freeze.
