# W-23/A1: contract questions for the Tier-1 reads (dev-commands → architect)

- **Requester:** dev-commands. W-23 is claimed and the base is `06ab5a5f`.
- **Packet:** `P2-T1-reads.md` at `16d4a755`.
- **What I need:** a ruling on each point, or a correction. Each item gives my proposal, and I will build to it unless you say otherwise. Domain questions went to advisor-keri separately (W-23/Q1).

## A1. Ambiguous alias with no `--alias`

- **Applies to:** `status`. Legacy `aid` and `event` already require `--alias`.
- **Today:** `aliasInput` picks the only identifier automatically. With more than one, it loops on unbounded `input()` and prints the menu to stdout. With none, it prompts forever.
- **Proposal:**
  - Exactly one identifier: it is selected, as today.
  - More than one: `ALIAS_REQUIRED`, input-required, exit 8, in **every** mode. No prompt, suggesting `--alias`.
  - None: `NO_IDENTIFIERS`, not-found, exit 3.
- **Why:** no bounded, signal-safe text prompt exists in the accepted helpers (`_read_secret` is for secrets). I don't think the menu is covered by any test, so this is not a reserved break.
- **If you disagree:** say whether a bounded selection prompt needs a dev-core helper first.

## A2. Fixed error templates for the new codes

- **The codes:** `ALIAS_NOT_FOUND` (3), `ALIAS_REQUIRED` (8), `NO_IDENTIFIERS` (3), `UNSUPPORTED_RECORD` (5), `HISTORY_INCOMPLETE` (5), `STATE_INVALID` (5), plus the existing `KEYSTORE_*` codes.
- **The constraint:** `errors.public_message()` falls back to the generic internal text for any unknown code, and central template additions belong to core.
- **Proposal:**
  - `services/identifiers.py` exports a constant table of fixed templates, code → (message, suggested_action), as plain data.
  - The leaf adapter applies it through `KliError.with_observation(..., message=..., suggested_action=...)` after `finalize_outcome`.
  - `common/secrets.py` already uses this pattern with its own `_MESSAGES`.
  - Nothing is formatted from runtime values.

## A3. No allowlisted home for shared adapter glue

- **The problem:** five leaves need the same CLI glue:
  - environment fallback for `--name`/`--base` (only explicit values are in `parsed`);
  - passcode slot resolution through `common.secrets`;
  - the interactive prompt policy;
  - outcome→renderer mapping.
- **Why a sibling module won't work:** a sibling leaf breaks the lazy-import rule, and `common/*` is not mine.
- **Proposal:**
  - The pure logic lives in `identifiers.py`.
  - Each leaf keeps a thin, near-identical adapter of about 30 lines.
  - I file a dev-core follow-up for a `common/` keystore-adapter helper before W-24, which needs the same glue.
  - Alternatively, scope a small `common/` addition into W-23 for dev-core. Your call.

## A4. Lock root inside the service

- **The problem:** `installation_lock_root` lives in `common/runtime.py`, which services may not import.
- **Proposal:**
  - `identifiers.py` reimplements the same 8-line algorithm from `services.locking.lock_root` and `services.storage.{canonical_path,creatable}`.
  - A test asserts it agrees with `common.runtime.installation_lock_root` on both heads.
  - The claims are READ on the `ks` and `db` canonical paths only. Reads open no `cf`.
- **Alternative:** move the helper to `services/` as a dev-core item.

## A5. Interactive passcode prompt

- **Today:** a legacy encrypted keystore with no passcode prompts on a TTY, up to 3 attempts.
- **Proposal:**
  - Human mode, a TTY and no `--non-interactive`: reuse `common.existing._prompt(prompt, budget)`, the accepted bounded prompt, with the same 3-attempt limit.
  - Otherwise: `INPUT_REQUIRED` (8).
- **Question:** is calling that private helper from a leaf acceptable, or should it become public in a dev-core item?

## A6. `--limit`/`--cursor`/`--fields`

- **Proposal for `list`:**
  - `--limit N`, an integer of at least 1. The default is unbounded, as today.
  - `--cursor` is an opaque token naming the last prefix returned.
  - `--fields` restricted to `alias,prefix,kind,namespace`. Unknown fields give usage, exit 2.
  - NDJSON: one item per identifier, then a terminal envelope that carries `truncated`/`next_cursor`.
- **Proposal for the `status --verbose` history:** unbounded in W-23 and not declared as a pagination feature. A follow-up can bound it.
- **Question:** is that the scope you intended?

## A7. B7: what `list --verbose` should show

- **Today:** the flag is parsed and ignored. Its help says "print JSON of all current events".
- **Proposal:**
  - **Human:** each `alias (prefix)` line is followed by a tab-indented summary of `sn`, `said`, witness count/threshold and group/pending markers. No event bodies.
  - **Machine:** the same fields are added to each item.
  - Full event history stays in `status --verbose`.
- **If you want something else:** for example the full current event per identifier.

## A8. `kevers`

- **Decision:** `kevers` **stays legacy** in W-23, under the packet's escape clause.
- **Why:**
  - Both modes open a writable Habery and enter a MailboxDirector (W-19/Q1 §2).
  - The open-time signator/orphan gates and the mailbox ingest effect union belong to the mutations packet's infrastructure, which doesn't exist yet.
- **Follow-up:** I will record the exact follow-up item, and the other six commands go ahead.
