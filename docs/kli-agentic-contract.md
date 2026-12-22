# The kli agentic contract (v1)

This page is for anyone who drives `kli` from a program: an agent, a script or
a CI job. It says what an upgraded command promises on stdout, through its exit
code and to your keystore, and where those promises stop. Upgraded commands keep
their human output when you ask for nothing else, so existing scripts that read
that output keep working.

## The short version

```shell
kli capabilities --output json                     # what is installed and upgraded
kli rotate --name ks --alias a --output json --dry-run
#   exit 10; data.plan says what would happen; data.confirm_token binds it
kli rotate --name ks --alias a --output json --confirm-token v1.<64 hex>
#   exit 0 if nothing changed since the preview, 5 if something did
```

1. Pass `--output json` (or set `KLI_OUTPUT=json`) and read exactly one JSON
   document from stdout. Branch on the exit code; it is always equal to
   `meta.exit_code`.
2. Give secrets through files or descriptors, never in argv:
   `--passcode-file PATH` (mode 0600) or `--passcode-fd N`.
3. For anything that changes state, preview with `--dry-run`, check the plan,
   then apply with `--confirm-token`. `--yes` approves whatever the current
   state implies, without a preview.
4. Every invocation is bounded: 30 seconds unless you pass `--timeout` (or set
   `KLI_TIMEOUT`). kli never waits for a terminal: with stdin closed, missing
   input is exit 8 and nothing has changed.

Only commands whose `status` is `upgraded` in `kli capabilities` make these
promises. Machine output from any other command is refused with exit 2
(`UNSUPPORTED_CAPABILITY`) before it does anything.

## Output

### The envelope

In JSON mode stdout carries one line: a single JSON object, followed by a
newline. stderr stays empty; warnings travel inside the envelope. The schema is
`urn:keri:kli:envelope:1`, packaged as
`keri/cli/common/schemas/envelope-v1.schema.json`.

```json
{"schema_version": "1", "ok": true, "command": "kli list",
 "data": {"identifiers": [{"alias": "a", "prefix": "EL_3Sh...", "kind": "single",
                           "namespace": "", "accepted": true}]},
 "warnings": [],
 "meta": {"keystore": "ks", "duration_ms": 65, "dry_run": false, "truncated": false,
          "next_cursor": null, "record_type": "result", "sequence": 0, "exit_code": 0},
 "error": null}
```

- `ok` is true for exit 0 and 10 only. On success `error` is null; on failure
  `data` is null and `error` is set.
- `data` matches the `result_schema` that the command itself publishes (see
  [Introspection](#introspection)). A preview's `data` matches it too, and
  also matches the shared preview shape `urn:keri:kli:preview:1`.
- `warnings` is a list of `{code, message}` objects, for example
  `SECRET_ON_ARGV` when a passcode was given with `--passcode`, or
  `OPTION_UNUSED` when `vc export` is given `--alias`.

A failure carries this `error` object:

| Field | Meaning |
|---|---|
| `code` | A stable upper-case identifier, such as `KEYSTORE_NOT_FOUND` or `STALE_CONFIRMATION`. Branch on this, not on `message`. |
| `category` | One of the categories in the exit table below. It always matches the exit code. |
| `message` | A fixed sentence for people. It never contains a secret or a stored value. |
| `retryable` | True only when repeating the same invocation is known to be safe. See [Locking](#locking). |
| `details` | `argument` (the flag at fault, or null), `did_you_mean` (aliases or names close to what you typed), `resource_type`. |
| `partial_state` | What happened before the failure: `local` (`unchanged`, `changed`, `unknown`), `network` (`not-started`, `started`, `complete`, `unknown`), `cleanup` (`complete`, `failed`, `unknown`), `stage`, and the `aid`, `sn` and `said` reached, if any. |
| `suggested_action` | A sentence for an operator. It is never a command to run. |
| `next_commands` | `{argv, purpose}` objects for read-only inspection only. Do not run them automatically. |

When `partial_state.local` is `changed` or `unknown`, inspect the keystore
before you repeat anything. kli never rolls back an accepted event.

### NDJSON

Commands that list `ndjson` in their `formats` (today only `kli list`) can
stream with `--output ndjson`. Each line is an envelope. Item records have
`meta.record_type: "item"` and `meta.exit_code: null`; the last line is the
only `result` record and carries the exit code. `meta.sequence` counts from 0.

`kli list` also takes `--limit N`, `--cursor C` and `--fields a,b`. When
`--limit` cuts the list short, the result record has `truncated: true` and a
`next_cursor`; pass that value as `--cursor` to get the next page. `--fields`
narrows each item and always keeps its prefix.

### Human mode

Without `--output`, upgraded commands print the same human text as before.
Errors go to stderr as `kli: error [CODE]: message`. Output on a pipe never
carries ANSI escapes, even when `CLICOLOR_FORCE` or `FORCE_COLOR` is set.

## Exit codes

| Exit | Category | Typical codes |
|---:|---|---|
| 0 | success | |
| 1 | internal | `INTERNAL_ERROR`, `CLEANUP_FAILED` |
| 2 | usage | `INVALID_ARGUMENT`, `UNSUPPORTED_CAPABILITY`, `PREVIEW_UNSUPPORTED`, `MODE_NOT_LOCAL` |
| 3 | not-found | `KEYSTORE_NOT_FOUND`, `CONTACT_NOT_FOUND`, `INPUT_FILE_NOT_FOUND` |
| 4 | auth | `KEYSTORE_AUTH_FAILED`, `SECRET_FILE_UNSAFE` |
| 5 | conflict | `STALE_CONFIRMATION`, `ALIAS_EXISTS` |
| 6 | lock | `KEYSTORE_BUSY` |
| 7 | timeout | `OPERATION_TIMEOUT` |
| 8 | input-required | `INPUT_REQUIRED`, `CONFIRMATION_REQUIRED` |
| 9 | verification | `SIGNATURE_INVALID` |
| 10 | dry-run-success | a preview was produced; nothing changed |
| 130 | interrupted | SIGINT |

`kli capabilities` publishes this table as `exit_codes`. An upgraded command
never exits with 255 or any other code outside it. An unexpected exception is
exit 1; set `DEBUG_KLI=1` to get a redacted trace on stderr.

## Previews and confirmation

The 12 commands that list `--confirm-token` in their `features` change state in
two steps:

| Invocation | Result |
|---|---|
| no approval, stdin closed or `--non-interactive` | 8 `CONFIRMATION_REQUIRED`, before any keystore lock is taken |
| `--dry-run` | 10; `data` is `{plan, display, confirm_token}` |
| `--confirm-token T` | 0 if the state the plan read is unchanged; otherwise 5 `STALE_CONFIRMATION` |
| `--yes` | applies the plan for the current state |
| `--yes` or `--confirm-token` together with `--dry-run` | 2 |

What the suite checks for each of the 12:

- A preview leaves every store byte-identical. The only files it may add are
  kli's empty lease files under `keri/locks/`.
- The token is `v1.` followed by 64 hex digits, computed over the public plan.
  The same state gives the same token. It is a stale-state check, not a secret
  and not a permission.
- A token is used once. Replaying it after it was applied is refused (5, or 3
  when its target is gone) and changes nothing.
- The preview's `data` validates against both the shared preview schema
  `urn:keri:kli:preview:1` and the command's own `result_schema`.

A command without a preview (`sign` and `vc export`) answers `--dry-run` with
2 `PREVIEW_UNSUPPORTED`.

## Secrets

- Give passcodes as `--passcode-file PATH`, `--passcode-fd N` or the
  `KLI_KEYSTORE_PASSCODE` environment variable. A secret file must be a regular
  file you own, with mode 0600 and no symlinks; anything else is 4
  `SECRET_FILE_UNSAFE`. `--passcode VALUE` still works, but warns
  `SECRET_ON_ARGV` because argv shows up in process listings.
- kli never prints a secret it was given, on stdout or stderr, in either
  mode, including when authentication fails (4). The suite checks this for
  passcodes and salts.
- `kli salt` and `kli passcode generate` write a new secret only to a new
  0600 file named by `--write-file`. Without that flag, machine mode is 8. An
  existing file is never overwritten, and the secret never appears in the
  envelope.
- An encrypted keystore opened with stdin closed and no passcode is 8
  `INPUT_REQUIRED`; kli does not prompt.

## Time limits, cancellation and locking

### Time limits

`--timeout SECONDS` (or `KLI_TIMEOUT`) bounds the whole invocation; the default
is 30 seconds. When it expires the command ends with 7 `OPERATION_TIMEOUT`.
Whatever was accepted before then stays accepted: a keystore that was created
stays created, and a later run waits on that state again instead of creating
the keystore anew. SIGINT ends the command with 130 and releases its lock.

### Locking

Writers take an exclusive lease on the stores and configuration they touch.
Readers take a shared one. `--lock-timeout SECONDS` bounds the wait for it;
`--lock-timeout 0` tries once. A keystore held by another kli process is 6
`KEYSTORE_BUSY` with `partial_state.local: unchanged` and
`network: not-started`. Other keystores are not blocked.

`retryable` on `KEYSTORE_BUSY` depends on the path that reports it. The legacy
dispatch lock reports true. Typed services report false, because they mark a
failure retryable only when the operation supplies its own proof that a repeat
is safe, and none does yet. Either way nothing changed, so waiting and running
the same command again is the caller's decision.

## Introspection

| Command | Gives |
|---|---|
| `kli capabilities --output json` | the whole catalog: `contract_version`, `catalog_revision`, `platform`, `exit_codes` and one entry per command |
| `kli schema [PATH...] --output json` | the catalog, or one command's entry |
| `kli <command> --describe --output json` | that command's entry, without running it or needing a keystore |

Each command entry has `path`, `status` (`upgraded` or `legacy`),
`mutability`, `effects`, `parameters` (flags, arity, `secret`, environment
variables), `input_schema`, `result_schema`, `item_schema`, `formats`,
`features` and `exit_codes`. The three commands return the same entry for the
same command. Entries validate against `urn:keri:kli:command:1`.

The schemas are packaged with kli and resolved locally; nothing is fetched.
`urn:keri:kli:preview:1` is the generic preview shape, and every preview's
`data` validates against it. An anchor's `store` is one of `keeper`, `kel`,
`tel`, `contacts`, `escrow`, `contact`, `baser-escrows`, `notices` or
`schema`: the contacts previews name `contact`, `escrow clear` names
`baser-escrows`, the notification previews name `notices` and
`vc schema import_` names `schema`. Any other store, or an extra anchor field,
fails the schema. The command's own `result_schema` describes its preview
more exactly.

Every option a command's parser requires, other than one that can come from
an environment variable (such as `--name` from `KLI_KEYSTORE_NAME`), is listed
in its `input_schema.required`, and the suite checks the two agree exactly.
Leaving one out is 2 `INVALID_ARGUMENT`, refused before any store or input
file is opened, in both modes. `error.details.argument` is the option's
canonical flag (the first in its `flags`), and human mode adds it to the
message: `kli: error [INVALID_ARGUMENT]: an argument value is invalid
(--alias)`. When several are missing, the error names the first one in
`input_schema.required` order.

## Upgraded commands

32 commands are upgraded: `aid`, `capabilities`, `contacts delete`, `find`,
`get`, `list`, `rename` and `replace`, `escrow clear` and `list`, `event`,
`incept`, `init`, `interact`, `list`, `notifications list`, `mark` and `rem`,
`oobi clean` and `generate`, `passcode generate`, `rotate`, `salt`, `schema`,
`sign`, `status`, `time`, `vc export`, `vc registry list`,
`vc schema import_`, `verify` and `version`. `kli capabilities` is the
authority when this list and the installation disagree.

Some modes of upgraded commands still run in human mode only, and machine mode
refuses them with 2 before any effect:

- `incept`, `rotate` and `interact` with witnesses, delegation, a receipt
  endpoint, a proxy, configured OOBIs or a group;
- `init` with `--temp`, protocol 1.0, `--salt`, `--seed`, or configured or
  pending OOBIs;
- local contact and notification changes on a keystore whose configuration or
  OOBI queue would start other work (`MODE_NOT_LOCAL`).

Held back and still legacy: `witness start`, `witness demo` and
`multisig demo`. There is no `--head-dir` or `--node` option and no
`kli node` command yet.

## The contract suite

`tests/cli/test_kli_agentic_contract.py` checks all of this against real
processes and real stores. It needs no other test module:

```shell
pytest tests/cli/test_kli_agentic_contract.py
```

Each child process runs the real entry point. Every store class is pointed at
the primary and alternate heads inside a temporary directory, HOME is moved
there too, and the test fails if any store opens outside it.

| Check | What it runs |
|---|---|
| T1 | every upgraded command in JSON mode with color forced: one envelope, valid, exit agreement, empty stderr, no ANSI; NDJSON paging; human mode on a pipe |
| T2 | approval commands without approval (8, before the lease); encrypted keystores with stdin closed and prompts poisoned (8); unsupported modes (2) |
| T3 | a pending OOBI that never resolves: 7 within the deadline, stores kept, nothing re-created; SIGINT is 130 |
| T4 | `--dry-run` on all 12 approval commands: 10, byte-identical stores, deterministic token, applied once, never replayed; every preview's `data` validates against the shared preview schema and the command's `result_schema`, each added store label appears in the preview that emits it, and an unknown store or extra anchor field is rejected |
| T5 | passcode sentinels through env, file, descriptor and argv, plus wrong and unsafe files; generated salts and passcodes |
| T6 | a keystore held by another process: 6 within `--lock-timeout`, nothing changed, other keystores free |
| T7 | `--describe`, `kli schema` and `kli capabilities` agree, with a recomputed `catalog_revision`; results match `result_schema`; required inputs match the parser exactly; each of the 17 required inputs, left out alone, and all of a command's required inputs left out together, is 2 `INVALID_ARGUMENT` naming the first missing flag in both modes, with no prompt, lease, change, or store or input file opened (checked with open and store-open sentinels, plus a control that shows them firing); the same commands still work with `--name` taken from `KLI_KEYSTORE_NAME` |
| T8 | no library module imports `keri.cli`; held commands stay legacy; sidecars and schemas ship as package data |
| T9 | `rotate`, `interact` and `incept` results equal the accepted key state and stored event; `event` shows the same |

The list of upgraded commands in the suite must equal the installed catalog,
so a newly upgraded command fails the suite until it is added.
