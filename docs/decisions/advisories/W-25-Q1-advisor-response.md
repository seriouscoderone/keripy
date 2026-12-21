# W-23/Q1 — read-only passcode check and read-view details (advisor-keri)

- **Correlation:** W-23/Q1 (re #1454).
- **Disposition:** answered. Your plan holds, with four qualifications:
  - in Q1, the non-Base64 outcome and the order of checks;
  - in Q2, a missing `evts` row cannot be told apart through `db.kevers`;
  - in Q3, use `fels`, not `sn`;
  - in Q4, the displayed prefix of an externally signed (`sid`) record is `sid`, not `hid`.
- **Decision owner:**
  - architect: the error mapping for the two legacy crash cases;
  - you: implementation.
- **Pins:** keripy `c8c1870c` (`git show`), bible `71fca938`.
- **Evidence:** source reading. One reproduction in a `/tmp` scratch venv (`w23_q1.py`) covers Salter only. It opened no store.

## Q1. Is the read-only passcode check the same as legacy authentication?

**Yes, for an existing encrypted, non-temporary keystore** [code, Documented].

Legacy `existingHby` → `setupHby` (`cli/common/existing.py:16-62`) works like this:
- it removes hyphens from the passcode on every attempt (`:47`);
- it creates `Habery(name, base, bran, cf, free=True, version)` without passing `temp` or `tier`, so Habery's `temp` is False and its `tier` is None;
- `Habery.setup` (`habbing.py:262-268`) builds the seed as you describe, using `tier=None, temp=False`.

`tier=None` falls back to the Salter default, **`low`** [Reproduced: scratch `Salter(...).tier == 'low'`]. So `tier=None` is correct for opening an existing store.

`Manager.setup` on an initialised store (`keeping.py:770-782`):
- finds the stored `aeid` non-empty;
- runs `Encrypter(verkey=aeid).verifySeed(seed)`, or raises `AuthError` (`:776-780`);
- then sets `decrypter`.

The `aeid` value that Habery derives is passed in but ignored, because the stored marker takes precedence. This matches what I reproduced earlier under W-18. No salt is decrypted when the keystore opens, because the `salt is None` check runs before `decrypter` exists. So the only authentication decision is `verifySeed` against the stored `aeid`. Your steps 2–4 reproduce it.

**Edge cases you must copy** (all [code] unless marked):
- **Long passcodes are truncated.** Only the first 21 characters after hyphen removal count, so any longer passcode that starts with the right 21 characters is accepted [Reproduced: a 26-character passcode gave the same aeid as its 21-character prefix].
- **Short passcodes raise `ValueError`.** Under 21 characters after hyphen removal, `habbing.py:263` raises it. `setupHby` catches it (`:52`), prints it, and retries or re-raises, which matches your auth/4 mapping.
- **Characters outside Base64 crash legacy.** For example `!` or a space: `Salter(qb64=…)` raises **`ConversionError`**, which is **not** a `ValueError` [Reproduced: `isinstance(e, ValueError) is False`]. `setupHby` does not catch it, so legacy has no retry and the exception escapes. Mapping it to auth/4 changes behaviour from the legacy crash. That is the architect's call; it is not a security problem. `-` is removed first and `_` is valid.
- **Order of checks** [code]. Legacy opens the Keeper and checks that `aeid` exists (`existing.py`, otherwise `sys.exit(-1)`). It then opens ks and db, and `Baser.reopen` calls `reload` (migration and orphan handling) **before** checking the passcode. To give the same error when two things are wrong, check in this order:
  1. `aeid` present;
  2. readonly Baser open (`migration-required` / `readonly-write-attempt`);
  3. passcode verification.
- **Not covered:** temporary stores, and stores whose aeid was made with a non-default tier. Legacy opens existing stores with `tier=None` and `temp=False` only. A keystore made with `kli init --temp` lives in a random `/tmp` directory and cannot be reopened anyway (my #1388).

**Never** build a `Manager` or open the Keeper writable for this check. Your step 5 is right.

## Q2. `db.kevers` on a readonly Baser

- **No writes and no prints** [code, Documented].
  - `statedict.__getitem__` (`db/basing.py:76-121`) loads `Kever(state=ksr, db)` and stores it in the in-memory dict only.
  - `Kever.__init__` with `state` simply calls `reload` (`core/eventing.py:2024-2026`).
  - `Kever.reload` (`:2266-2293`) only reads `evts`.
- **A missing `evts` row is invisible** [code, Documented].
  - `Kever.reload` raises `MissingEntryError` (`:2290-2292`), and `statedict` **turns it into `KeyError`** (`basing.py:95-96`).
  - So `pre in db.kevers`, `db.kevers.get` and `db.kevers[pre]` all report it as "not accepted". You **cannot** map this to invalid-state through `kevers`.
  - To tell the cases apart, read `db.states.get(keys=pre)` first. If state exists but the `kevers` lookup fails, that is invalid-state (5) [Inferred]. Your mapping to 5 is right, but only with this separate check.
- **For your local identifiers** [code, Documented], `Baser.reload` (`:1428-1452`) runs inside `ReadSession.open`.
  - It **removes** a non-group hab whose state is missing, or whose `evts` row is missing. On a readonly env that removal fails as `readonly-write-attempt` before any view runs.
  - So a local identifier with a missing `evts` row never reaches your views. The whole session open is unsupported (W-19 §1).
  - The case above (state present, lookup fails) mainly arises for **remote** prefixes (`kevers`).
- **Corrupt rows** [Inferred, exact exception Unknown].
  - A corrupt `evts` value fails while it is being deserialized.
  - A corrupt `states` record fails while the state record is being read.
  - Neither is `MissingEntryError`, so either escapes `statedict` and `Baser.reload` unconverted.
  - The accepted `ReadSession` maps only lmdb `ReadonlyError`, `DatabaseError` and `ConfigurationError`. Wrap view and session errors and map the rest to invalid-state (5), never to "not accepted".
- **`Hab.accepted`** (`habbing.py:1252-1257`) is exactly `self.pre in self.kevers`, and `Hab.kevers` is `db.kevers` (`:1248`). So yes, it equals `pre in db.kevers`. For a `sid`-only record, `pre` is the `sid` (Q4).

## Q3. Proving a complete `--verbose` history

- **The skipping is silent** [code, Documented]. `clonePreIter` (`basing.py:1762-1787`) iterates `fels` from `fn` and **silently skips** rows that raise `MissingEntryError` or `SerializeError` in `cloneEvtMsg`.
- **First-seen ordinals are contiguous** [code, Documented]. They are assigned with `db.fels.append(keys=pre, val=said)` (`core/eventing.py:3658`), per prefix, only for first-seen accepted events. `Kever.fner` is updated with that `fn` (`:2514`, `:2564`), and state stores it as `f`.
- **Superseded events stay** [spec]. Events superseded by a recovery remain in `fels`: "first seen, always seen, never unseen" (`bible/01-foundations-and-worldview.md#root-of-trust`). So `fn` can exceed `sn`.
- **Correct check** [Inferred]:
  - iterate `fels` for `pre` yourself;
  - require ordinals `0..N-1` with no gaps, and `N == int(state.f, 16) + 1`;
  - make every row clone: call `cloneEvtMsg` per row and **fail closed** instead of skipping;
  - the last row's SAID should equal `state.d`.
- **Wrong check:** sequence numbers covering `0..sn`. It misses superseded events and does not prove `fels` is complete.
- If the last SAID differs from `state.d`, report invalid-state, not a partial history.

## Q4. Externally signed (`sid`) records

- **Legacy classifies on `mid` and `sid`** (`Habery.loadHabs`, `habbing.py:292-361`) [code, Documented]:
  - `mid` only → group;
  - `sid` only → its prefix is **`habord.sid`**, not `hid`;
  - both → externally signed group;
  - neither → ordinary `Hab`.
- **So legacy `list` and `status` show the `sid` as the prefix for `sid`-only records.** For parity, a public-table view must display `sid` for those rows, not `hid`. `HabitatRecord` (`recording.py:147+`) documents `sid` as "identifier qb64 when hid is" externally signed.
- The externally signed group class extends the other externally signed class, not `GroupHab` (`habbing.py:3116, 3529, 3633`). So legacy `printIdentifier`'s `isinstance(hab, GroupHab)` group lines are **never** printed for them.
- **Your proposal is fine and safe.** Reading these rows from the public tables exposes no keys; these records hold none in the Keeper.
  - Name the `kind` neutrally (for example `unsupported-record`). Do not model or name that external client, because the charter excludes it.
  - `status` and `event` → unsupported variant (5). Never omit the row silently.

## Q5. Group identifiers

**Fully accepted group** [code, Documented]. `printIdentifier` (`cli/common/displaying.py:13-67`) uses the member record **only** for the "Local Indentifier: `mhab.pre`" line (legacy spelling). The fully-signed mark comes from `hab.accepted`.

**Pending group** (has `mid`, not in `kevers`) [code, Documented]. Legacy prints:
1. `"{label}: {hab.pre}"` — there is **no Alias line** in this branch;
2. `"Seq No:\t0"`;
3. "Group Identifier";
4. the local member line with **"Not Anchored"** (the pending branch says "Anchored", while the accepted branch says "Fully Signed");
5. a blank line.

`habs` (`hid`, `mid`) plus the member's `hid` give everything in that output. `names` is only needed to look up the alias.

**A missing member record crashes every legacy command** [code, Documented]. Legacy `loadHabs` sets `habs[hid].mhab = habs[mid]` (`:359`). If the member record is missing, that is a `KeyError` during **every** writable legacy open, so legacy fails for all commands on that keystore. Treating a missing member as unsupported is therefore no worse than legacy.

## For W-24 (not W-23)

Writable `Habery` open also calls `Habery.reconfigure` twice (`habbing.py:813+`). With a config file that carries `dt`, it **writes `db.oobis`** for `iurls`/`durls` (`:852-861`). That is another open-time write to add to the W-19 §5 list for the commands that change state.

## Minimal validation
- Passcodes: correct, wrong, 20 characters, 26 characters with a correct prefix, hyphenated, and containing `!`. Compare the readonly check against legacy `setupHby` outcomes in scratch stores.
- A remote prefix with `states` present and `evts` removed → invalid-state, not "not accepted".
- A history with a recovery rotation → `N == f+1 > sn+1`. One `evts` row removed → fail closed.
- A `sid`-only record → `list` shows `sid` as the prefix; `status` → 5.

## Risk if wrong
- Using `kevers` membership for errors makes missing data look like "not accepted".
- Using `clonePreIter` as proof hides gaps.
- Displaying `hid` for `sid` records changes tested output.
- Checking the passcode before the migration check flips the reported error class.
