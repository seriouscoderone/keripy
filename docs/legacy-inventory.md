# Inventorying legacy witness registry and mailbox stores offline

`tools/legacy_inventory.py` counts what a legacy witness's registry store
(Reger, under `keri/reg`) and mailbox store (Mailboxer, under `keri/mbx`)
hold. It works only on an immutable snapshot you have already captured and
mounted read-only, and it changes nothing. The result is a redacted summary
per store owner: whether the checks ran, why not if they did not, and how
many gaps, dangling references, orphans, digest mismatches and pending
escrows were found.

It can also take part of a Habery's other stores into account without
reading them: the database (`keri/db`), the keystore (`keri/ks`) and the
ACDC registry (`keri/acdc/reg`). For these it only finds the store, checks
its files and reports which owners share it. It never opens them (see
[Metadata-only stores](#metadata-only-stores)).

It is a standalone library, not a `kli` command, and nothing imports it.
It is an inventory only. It does not migrate, repair, renumber, back up,
move, delete or cut anything over, and it gives no migration-readiness
verdict. All of those are separate (L2) operator actions with their own
review.

## What you must prepare first

The library never creates, mounts, copies or locks anything. You supply
all of the following, and it refuses to run without them.

1. **Shutdown.** Every issuer, witness, `kli` process and direct writer
   that uses the stores was verified stopped before capture and stays
   stopped until the inventory ends.
2. **An immutable point-in-time snapshot on a read-only mount.** Capture
   it with your own tooling, verify it, and mount it read-only. The
   library checks the mount through `fstatvfs` (`ST_RDONLY`) and refuses
   anything writable before it opens any store. Never point it at a live
   store or a writable copy. There is no writable fallback: the library
   opens LMDB with locking off, which is safe only on a quiescent,
   immutable snapshot. A `chmod` or a quiet moment proves nothing.
3. **Recoverable backup evidence**, held outside the snapshot.
4. **A complete owner manifest**, kept private and in memory (see
   [Declaring owners](#declaring-owners)).

You attest to items 1 to 3 with `Evidence(shutdown=True, image=True,
backup=True)`. Each field must be exactly `True`. Any other value refuses
the whole run with `evidence-absent`.

On macOS, a UDRO disk image attached with `hdiutil attach -readonly` gives a
suitable mount; the test suite builds its fixtures this way. A surviving
`lock.mdb` in the snapshot cannot tell you whether a writer was active, so
the shutdown attestation is what counts.

## Calling it

The module lives in `tools/`, which is not a package; put that directory on
`sys.path` (or load the file by path) to import it.

```python
import os
from legacy_inventory import Budget, Evidence, Owner, inventory

fd = os.open("/Volumes/legacy-snapshot", os.O_RDONLY | os.O_DIRECTORY)
try:
    summaries = inventory(
        snapshot_fd=fd,
        owners=[Owner(...), ...],
        budget=Budget(evidence=Evidence(shutdown=True, image=True, backup=True)),
    )
finally:
    os.close(fd)
```

- `snapshot_fd` is a descriptor for the snapshot's root directory. The
  library borrows it and never closes it.
- `owners` is a list or tuple of `Owner`.
- `budget` is a `Budget`.

The call returns a tuple of `Summary`, one per owner, in input order. An
empty or non-sequence `owners` returns an empty tuple.

### The checked wrapper

An empty tuple cannot tell you that the owner list itself was wrong. To
get that refusal explicitly, call `checked_inventory_v1` with the same
keywords:

```python
from legacy_inventory import checked_inventory_v1

result = checked_inventory_v1(snapshot_fd=fd, owners=[Owner(...), ...],
                              budget=Budget(evidence=Evidence(shutdown=True, image=True, backup=True)))
if result.reason is not None:
    ...   # the whole run was refused; result.summaries is ()
```

It returns a frozen `CheckedInventory` with exactly two fields:

| Field | Meaning |
| --- | --- |
| `reason` | `None` if the owner list was accepted. Otherwise the whole-run refusal code (one of `WHOLE_RUN`). |
| `summaries` | One `Summary` per owner, in input order, when `reason` is `None`. Empty otherwise. |

Before it reads any entry, the wrapper checks the collection itself:

- `owners` must be exactly a `list` or `tuple`, so subclasses and other
  iterables are refused. It must also be non-empty. Otherwise the reason is
  `owners-invalid`.
- It must have at most 32 entries (the `owners` maximum), or the reason is
  `owners-over-limit`.

It then copies the list once and runs exactly as `inventory` does. The
remaining whole-run checks below run in the same order, and each one
appears as `reason` with no summaries. Per-owner refusals, such as
`owner-invalid` and `duplicate-slot`, stay inside an accepted run's
summaries, with `reason` `None`. So `owners-invalid`, `owners-over-limit`,
`duplicate-slot` and `owner-invalid` are always distinct.

`inventory` itself is unchanged and still returns a tuple.

The module exports `inventory`, `checked_inventory_v1`, `Owner`,
`Evidence`, `Budget`, `Summary` and `CheckedInventory`. It also exports
six frozen tables you can check against this guide:
- `LIMITS`: the maximum limits;
- `REASONS`: the reason codes;
- `STATUSES`;
- `MANIFEST`: the pinned tables;
- `TAILS`: the metadata-only store tails;
- `WHOLE_RUN`: the whole-run refusals, in check order.

Supported platforms are macOS and Linux. On any other platform the run is
refused with `unsupported-platform`.

## Declaring owners

Each `Owner` is exactly these ten fields:

| Field | Meaning and accepted form |
| --- | --- |
| `opaqueSlot` | Your label for this owner, 1 to 64 characters from `A-Z a-z 0-9 _ -`. It is the only owner value copied into the output, so never use a name, alias, AID or path. Slots must be unique. |
| `role` | One of `witness`, `issuer`, `watcher`, `controller`, `other`. |
| `headSlot` | The head directory, relative to the snapshot root. |
| `base` | The Habery base. It may be empty. |
| `haberyName` | The Habery name. |
| `habName` | The habitat's actual `hab.name`. |
| `alias` | The habitat's alias. |
| `kind` | One of `default-reger`, `default-mailboxer`, `explicit-reger`, `explicit-mailboxer`, or one of the metadata-only kinds `metadata-db`, `metadata-ks`, `metadata-acdc`. |
| `actualRelativePath` | Where the store really is, relative to `headSlot`. |
| `originIdentity` | `(device, inode)` of the original store directory, recorded at capture. Snapshot copies can have different inodes, so this is what links them back. Two non-negative integers. |

`haberyName`, `habName`, `alias` and a non-empty `base` must be 1 to 128
characters from `A-Z a-z 0-9 _ . -` and must not start with `.` or `-`.
Path fields are `/`-separated segments of at most 255 characters from
`A-Z a-z 0-9 _ . -`, not starting with `-`. Absolute paths, empty segments,
`.` and `..` are refused. Declare each of the three names separately; the
library never infers one from another.

### The default paths, and where collisions come from

For a default kind, `actualRelativePath` must be the path that kind always
uses:

| Kind | Path under the head | How two owners can collide on it |
| --- | --- | --- |
| `default-reger` | `keri/reg/<habName>` | The base is not part of the path. The same `hab.name` under different bases or owners, or an issuer using the same registry, shares one store. |
| `default-mailboxer` | `keri/mbx/<base>/<alias>`, or `keri/mbx/<alias>` when `base` is empty | The same base and alias across different Haberies or roles share one store. |
| `explicit-reger`, `explicit-mailboxer` | Only the declared location | Different path strings can still reach the same directory. |
| `metadata-db` | `keri/db/<base>/<haberyName>`, or `keri/db/<haberyName>` when `base` is empty | The same base and Habery name under different roles or owners share one database. |
| `metadata-ks` | `keri/ks/<base>/<haberyName>`, or `keri/ks/<haberyName>` when `base` is empty | As for `metadata-db`, for the keystore. |
| `metadata-acdc` | `keri/acdc/reg/<base>/<haberyName>`, or `keri/acdc/reg/<haberyName>` when `base` is empty | As for `metadata-db`, for the ACDC registry. |

If a default owner declares a different path, the owner is `ambiguous`
with `path-mismatch`, and the store is not opened. Map alternative roots,
such as a `.keri/reg` tree, only with an explicit kind. The library never
searches HOME, walks other trees or treats a missing store as empty.

Before opening anything, the library groups owners that share any of:

- the declared path;
- the original `(device, inode)`;
- the snapshot `(device, inode)`.

Three kinds of owner take no part in grouping and have no `group`
number:

- owners refused, for their input or path, before their store was found;
- owners whose path could not be read while it was walked (`io-error`);
- owners whose walk was stopped before their store was found, or never
  started, because of cancellation or a limit (see [Statuses](#statuses)).
  Owners whose store was already found when the run stopped keep their
  `group` number.

Every other owner gets a `group` number, and owners sharing a store share
it. What each one reports depends on how far it got:

- An owner whose store was found, in a group of two or more, is
  `ambiguous` with `shared-store`, and that store is never opened. This
  holds only while the run is still going. If the run stopped first,
  because of cancellation or a limit, the owner is `incomplete` with
  `cancelled` or `over-budget` instead (keeping `path-mismatch` if it had
  it), and the store is still not opened.
- An owner that had already stopped as `incomplete` before its store was
  found, for example with `store-missing` or `data-missing`, keeps that
  status and reason; it is not relabelled `ambiguous`. Its claim still
  counts, so an owner whose store was found but which shares a declared
  path or original identity with it is `ambiguous`.

Entries are never assigned to one claimant. Disjoint keys, empty tables or
matching AIDs are not treated as proof of ownership.

### Metadata-only stores

The three metadata-only kinds declare a Habery's database (`metadata-db`,
the Baser), keystore (`metadata-ks`, the Keeper) and ACDC registry
(`metadata-acdc`, the RegBaser). Their paths come from `TAILS` plus the
optional `base` and the `haberyName`, as in the table above. `habName` and
`alias` must still be valid names, but these kinds do not use them.

A metadata-only owner goes through every step a legacy owner does, short of
opening the store:

- the same no-follow walk and on-disk checks (see
  [What the library checks on disk](#what-the-library-checks-on-disk));
- the same grouping by declared path, original `(device, inode)` and
  snapshot `(device, inode)`, compared separately;
- the same re-check, after grouping, that the directory's, `data.mdb`'s and
  `lock.mdb`'s identity and the directory's entry names have not changed.

It is never opened. No LMDB call of any kind, `lmdb.open` or its alias
`lmdb.Environment`, is made for these kinds. `data.mdb` and `lock.mdb` are
examined with `stat` through the directory descriptor, and are themselves
never opened. A metadata-only owner that passes every check is `complete`
with the informational reason `metadata-only`, no `tables` and no counts.

Sharing is reported, never resolved. Owners of one store, whatever their
kinds, are each `ambiguous` with `shared-store` and a common `group`. That
includes a Reger or Mailboxer owner that claims a metadata-only store's
original identity. No owner in such a group is opened, legacy owners
included.

A Reger or Mailboxer owner whose `headSlot` and `actualRelativePath`
together name a metadata-only tree is refused with `metadata-store` before
its path is walked. A tree is named when a `keri` or `.keri` segment is
followed by `db`, `ks`, `acdc` or `clean`. This covers the alternate
`.keri` trees and the `keri/clean/db` copies, so none of those stores can
be opened as a registry or mailbox. A metadata-only owner declared at
another path is `ambiguous` with `path-mismatch`, like a default kind.

## What the library checks on disk

For each owner it walks `headSlot` and then `actualRelativePath` one
segment at a time from the snapshot descriptor, without following links.
It refuses that owner, and only that owner, if:

- any segment is a symbolic link (`link-traversal`) or not a directory
  (`special-file`);
- the walk crosses onto another device (`mount-transition`);
- a directory is group- or world-writable and owned by someone else
  (`foreign-writable`);
- the store directory holds anything except `data.mdb` and `lock.mdb`
  (`unexpected-entry`);
- either file is a link (`link-traversal`), is not a regular file
  (`special-file`), has more than one hard link (`multiple-links`) or is on
  another device (`mount-transition`).

A missing `data.mdb` gives `data-missing`. A missing `lock.mdb` is reported
as `lock-missing` and never created; a stale one is left alone.

On mounts that present every file as owned by the mounting user, such as
hdiutil images attached with `noowners`, the `foreign-writable` check
cannot fire.

Before and after reading, the library records the device, inode, mode,
owner, size, mtime and ctime of the store directory, `data.mdb` and
`lock.mdb`, plus the directory's entry names. If anything differs, the
owner is `incomplete` with `changed-during-read`.

## How stores are read

The library never instantiates Reger, Mailboxer, LMDBer, Baser, Habery,
Keeper, RegBaser or node admission. It opens only Reger and Mailboxer
environments, never a metadata-only store, one at a time, only after all
the checks above, with:

```python
lmdb.open(path, subdir=True, readonly=True, create=False, lock=False,
          max_dbs=128, max_spare_txns=0, readahead=False)
```

It uses one read transaction (`buffers=True`) and `open_db(name, txn=txn,
create=False)`. It never retries with weaker settings, syncs, writes,
creates a table or cleans up.

The path for `lmdb.open` is read back from the verified directory
descriptor. The library then re-checks that the directory's and
`data.mdb`'s device and inode match the walk.

Named tables are compared with a manifest pinned from this tree's own
Reger and Mailboxer (`MANIFEST`), including each table's dupsort flag:

| Store | Tables |
| --- | --- |
| Reger | `ancs.` `baks.`* `cancs.` `ccrd.` `cmse.` `creds.` `ctel.` `issus.`* `mce.` `mre.` `mse.` `oots`* `regs.` `saved.` `scgs.` `schms.`* `stts.` `subjs.`* `taes`* `tede.` `tels.` `tets.` `tibs.`* `tmse.` `tpwe.` `tsgs.` `tvts.` `twes`* `txn.-cgs.` `txn.-dts.` `txn.-nas.` `txn.-nes` `txn.-sgs.` `txn.-sns.` |
| Mailboxer | `msgs.` `tpcs.` |

\* dupsort tables. The undotted names (`oots`, `twes`, `taes`, `txn.-nes`)
are the real names. The `__version__` entry in the main database is
metadata, not a table.

A table the manifest does not list is counted in `unsupported` and never
opened. A listed table with the wrong flags gives `flags-mismatch`. Every
listed table is counted from `txn.stat`. Only these are read entry by
entry:

- **Reger:** `tvts.` `tels.` `ancs.` `baks.` `tibs.` `stts.` `regs.`, and
  the pending escrows `oots` `twes` `taes` `tpwe.` `tmse.` `tede.`.
- **Mailboxer:** `tpcs.` `msgs.`.

Credentials are never extracted, and issuer authority is not revalidated.

## Reading a summary

`Summary` is frozen and has these fields:

| Field | Meaning |
| --- | --- |
| `slot` | Your `opaqueSlot`. It is `""` if the entry was not an `Owner` or its slot was not valid. |
| `status` | `complete`, `incomplete`, `ambiguous` or `refused`. |
| `reasons` | A sorted tuple of the fixed reason codes below. |
| `tables` | `(table name, entry count)` for every manifest table of the store's kind. The count is `None` when the table is absent, which is different from `0`. Empty unless the store was read to the end. |
| `unsupported` | The number of named tables not in the manifest. `None` for a metadata-only owner. |
| `gaps`, `dangling`, `orphans`, `mismatches`, `pending` | Integers once a store is read to the end; otherwise `None`. |
| `group` | The collision group number. Owners sharing a store share a number. It is `None` for the owners that take no part in grouping: refused before their store was found, unreadable while walked, or whose walk was stopped before their store was found, or never started, by cancellation or a limit. |

A summary never contains a path, Habery name, hab name, alias, base, key,
AID, topic, payload or fingerprint. Every string in it is your slot, a
status, a reason code or a manifest table name, and every count is an
integer or `None`.

### What the counts mean

| Count | Reger | Mailboxer |
| --- | --- | --- |
| `gaps` | Per registry prefix in `tels.`: missing sequence numbers below the highest one. | Per topic in `tpcs.`: missing ordinals below the highest one. |
| `dangling` | `tels.` entries naming an event that `tvts.` lacks, plus `ancs.`, `baks.` and `tibs.` keys with no `tvts.` event. | `tpcs.` entries naming a digest that `msgs.` lacks (a lost body). |
| `orphans` | Always 0. | `msgs.` bodies that no `tpcs.` entry names. |
| `mismatches` | Always 0. | `msgs.` bodies whose Blake3-256 digest, computed in memory, differs from their key. |
| `pending` | Entries in `oots`, `twes`, `taes`, `tpwe.`, `tmse.` and `tede.`. | Always 0. |

`tpcs.` keys are decoded exactly as topic, `.`, then a 32-digit lowercase
hex ordinal. Duplicate index entries stay distinct and nothing is
renumbered. A topic whose lowest ordinal is not 0 adds
`topic-nonzero-start`. Do not "fix" that by resetting to zero: a receiver
may already hold a later ordinal, and resetting can hide new mail.

### Statuses

- **`complete`**: every declared check ran. It is not a health verdict. A
  complete summary can still report gaps, dangling references, orphans and
  mismatches, or carry `lock-missing` or `topic-nonzero-start`. For a
  metadata-only owner it means only that the store was found, its files
  passed the on-disk checks, it shares with no other owner and it did not
  change; it then carries `metadata-only` and no counts.
- **`incomplete`**: data was missing, corrupt, unreadable, interrupted or
  over budget, so the checks did not all run. A store with an expected
  table absent, or with an unknown table, is also incomplete, even though
  its counts are reported.
- **`ambiguous`**: ownership is unresolved. The store was not opened.
- **`refused`**: the input or custody was unsafe. Nothing was opened.

A run stops at the first cancellation or exceeded limit. The cause,
`cancelled` or `over-budget`, then decides every result not yet settled:

- The owner being walked or read when it happens is `incomplete` with
  that cause. One being walked has no `group` number; one being read keeps
  its group.
- Owners not yet walked are `incomplete` with only that cause, and have
  no `group` number.
- Owners walked but not yet read are `incomplete`, with the cause added to
  any `path-mismatch`. Their stores are not opened, and this applies even
  to owners that share a store.
- Owners already reported `complete` are downgraded to `incomplete`, with
  the counts removed and the cause added.
- Owners already reported `ambiguous`, `refused` or `incomplete` keep
  their result.

A partial scan never reports a clean inventory.

### Reason codes

Whole-run refusals give every owner the same reason, before any store is
touched. The checks run in this order:

| Code | Cause |
| --- | --- |
| `owners-invalid` | `owners` is empty or not a list or tuple. `inventory` then returns an empty tuple, so this code never appears in a summary; `checked_inventory_v1` reports it as `reason`, and also refuses list and tuple subclasses. |
| `budget-invalid` | The budget is not a `Budget`, its evidence is not an `Evidence`, a limit is out of range, or `cancelled` or `clock` is not callable. |
| `owners-over-limit` | More owners than the budget allows. |
| `unsupported-platform` | Neither macOS nor Linux. |
| `evidence-absent` | An `Evidence` field is not exactly `True`. |
| `snapshot-not-directory` | `snapshot_fd` is not an open directory. |
| `snapshot-not-readonly` | The snapshot's mount is not read-only. |

Per-owner refusals:

| Code | Cause |
| --- | --- |
| `owner-invalid` | A field has the wrong type or form, or the entry is not an `Owner`. |
| `duplicate-slot` | The slot repeats an earlier owner's. |
| `unsafe-path` | An absolute path, an empty, `.` or `..` segment, a disallowed character, or a segment that cannot be opened safely. |
| `link-traversal` | A symbolic link on the path or for a store file, or a re-check after opening that does not match the walk. |
| `special-file` | Something on the path is not a directory, or a store file is not a regular file. |
| `mount-transition` | The path or a store file is on another device. |
| `foreign-writable` | A group- or world-writable directory owned by someone else. |
| `unexpected-entry` | The store directory holds more than `data.mdb` and `lock.mdb`. |
| `multiple-links` | A store file has more than one hard link. |
| `metadata-store` | A Reger or Mailboxer owner's head and path name a metadata-only tree (`keri` or `.keri` followed by `db`, `ks`, `acdc` or `clean`). Refused before the walk. |

Ambiguous:

| Code | Cause |
| --- | --- |
| `shared-store` | Another owner shares the declared path, original identity or snapshot identity. |
| `path-mismatch` | A default kind declared at a path other than its default. |

Incomplete:

| Code | Cause |
| --- | --- |
| `store-missing` | The declared path does not exist. |
| `data-missing` | No `data.mdb`. |
| `table-absent` | An inspected table is missing. |
| `flags-mismatch` | A table's flags differ from the manifest. |
| `unsupported-table` | The store has a table the manifest does not list. |
| `malformed-key` | A key, value or main-database record does not have the expected shape. |
| `lmdb-error` | LMDB reported an error, including a failed close. |
| `io-error` | An entry could not be read. The error, which may name the entry, is not passed on. |
| `changed-during-read` | Store metadata or names differed after reading. |
| `cancelled` | `Budget.cancelled` returned true. |
| `over-budget` | A limit was exceeded. |

Informational, carried with any status that reaches them:

| Code | Cause |
| --- | --- |
| `lock-missing` | The store has no `lock.mdb`. Nothing is created. |
| `topic-nonzero-start` | A mailbox topic's lowest ordinal is not 0. |
| `metadata-only` | A metadata-only owner passed every check. Its store was not opened and has no counts. |

## Limits and cancellation

`Budget` holds the evidence (`evidence`), an optional `cancelled`
callable, a `clock` (by default `time.monotonic`) and these limits. You may lower any limit but
never raise one; a value above the maximum, zero, negative or of the wrong
type refuses the run with `budget-invalid`.

| Field | Maximum and default | What it bounds |
| --- | --- | --- |
| `owners` | 32 | Owners per call. |
| `environments` | 64 | Stores opened. |
| `tables` | 128 | Named tables per store, known or not. |
| `file_bytes` | 1 GiB | Size of one `data.mdb`. |
| `total_bytes` | 4 GiB | Combined size of the `data.mdb` files opened. |
| `entries` | 100000 | Entries read in total, including main-database records. |
| `key_bytes` | 511 | One key. |
| `value_bytes` | 1 MiB | One value. |
| `memory_bytes` | 64 MiB | Bytes the library retains while counting (see below). |
| `seconds` | 120 | Time from the start of the call, measured with `clock`. |

`seconds` may be an integer or a float. The other limits must be plain
integers; `True` and `False` are refused.

Cancellation and the time limit are checked before each owner's walk,
before each store is opened, before each metadata-only owner's re-check
and before each entry. Entry, key and value
limits are checked on each raw entry before anything is copied. The first
limit hit or cancellation ends the run.

Metadata-only owners count toward `owners` and `seconds` only: they open
no store, so `environments`, `tables`, `file_bytes`, `total_bytes`,
`entries`, `key_bytes`, `value_bytes` and `memory_bytes` never apply to
them.

Memory is a declared accounting, not a process measurement. It counts
retained digest keys and event keys, each payload only while it is being
digested, and the topic or registry prefix plus 8 bytes for each index
entry.

If `cancelled` raises, the exception propagates. Every descriptor, cursor,
transaction and environment is still closed, including when the caller
keeps the traceback and with the cyclic garbage collector disabled.

## What this does not do

- It does not create, mount, copy or verify snapshots, and it does not
  check your backups or shutdown; it relies on your attestation.
- It never writes: no sync, no repair, no deletion, no lock file, no
  report file. The output exists only in memory.
- It does not change legacy startup, witness sharing, escrows, paths or
  data.
- It does not decide whether a store is ready to migrate. Backup, move,
  repair, deletion, renumbering and cutover are L2 operator actions that
  need their own review.
