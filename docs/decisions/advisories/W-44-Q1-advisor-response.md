# W-44/Q1: exact-target LMDB opening and version semantics (L-7 + L-9)

- **Correlation:** W-44/Q1 (requests #2385 and #2390; request file `keripy-wt-arch/docs/decisions/advisories/W-44-Q1-exact-target-request.md`).
- **Disposition:** answered, with one **escalation**. An atomic "existing data only" writable open is not available from the pinned dependencies. ADR-011's wording "existing opens cannot create on disappearance" therefore cannot be met literally. §6 states the closest achievable guarantee, and the human decides whether to accept it.
- **Decision owners:** the human (the §6 residual, library edits in `src/keri/db/` and `kering.py`); the architect (ADR-012 contract).
- **Pins:** keripy `c8c1870c`, hio 0.7.21, py-lmdb 2.3.0 (installed `cpython` backend; `cffi.py` ships beside it), Python 3.14.7. All findings come from reading source; nothing was executed.

## 1. What c8 and hio do today ([code] Documented unless marked)

- **`LMDBer.__init__(self, readonly=False, **kwa)`** (`dbing.py:373-411`) sets `env`, `_version` and `readonly`, then calls `Filer.__init__(**kwa)`.
  - With `reopen=True`, `Filer.__init__` immediately calls `self.reopen(clear=, reuse=, clean=, **kwa)` (hio `filing.py:91-153`).
- **`LMDBer.reopen(self, readonly=False, **kwa)`** (`dbing.py:414-461`) runs in this order:
  1. `exists = self.exists(name, base)`: class head plus alternate, ignoring the instance head (438; F-33, Addendum B-2).
  2. `Filer.reopen(**kwa)` runs: `close`; then `remake` if `not self.path or not os.path.exists(self.path) or not reuse` (`filing.py:212`).
  3. `remake` does `os.makedirs` on a missing path. On `OSError` it falls back to `AltHeadDirPath`/`.keri/...`, and an existing path without R/W access also falls back to the alternate. Finally it does `os.chmod(path, perm)` (`filing.py:232-403`).
  4. `if readonly is not None: self.readonly = readonly` (440). The default `readonly=False` **resets a readonly instance to writable on every bare `reopen()`**. This is pre-existing; keep it.
  5. `lmdb.open(self.path, max_dbs=128, map_size=, mode=self.perm, readonly=)` (453). `create` is left at its default, True.
  6. `if opened and not readonly and (not exists or temp): self.version = __version__` (458-459).
  7. The `version` setter always calls `setVer`, which runs a write transaction `cursor.replace` (478-488, 519-529; Addendum B-3).
- **Subclasses** keep their constructor positionals and forward `**kwa` to LMDBer:
  - Baser 959; Keeper 269-270 (also forwards `perm`); Noter 206; Mailboxer 46; RegBaser 90-91; Reger `vdr/eventing.py:2411`.
  - Each `reopen(**kwa)` calls `super().reopen(**kwa)` **first** and then creates its named sub-databases. Examples: Keeper 276ff; Baser 987ff, then `reload()`.
- **Named databases:**
  - Every `Komer`/`Suber` runs `self.db.env.open_db(key=subkey, dupsort=...)` (`koming.py:63`, `subing.py:144`), with py-lmdb `open_db(..., create=True)` as the default (`lmdb/cffi.py:1265-1266`).
  - On a writable environment, any missing sub-database is created silently.
  - On a readonly environment it cannot be created. The exact exception type is **Unknown** (cffi 1576/1600 shows a readonly create branch); the tests should pin it.
- **Baser version gate:**
  - `reload()` runs `if not self.current: raise DatabaseError(...)` **after** the sub-databases were created (1431-1438).
  - `current` (1557-1585) returns True when the version equals `__version__`. If the stored version is ahead after stripping prereleases, it raises `ConfigurationError`. Otherwise it returns True only when the last migration is recorded in `migs`.
  - A `None` version therefore gives False, then `DatabaseError`.
  - Keeper, Reger, Mailboxer, Noter and RegBaser have **no** version check; their stored version is written once at creation and never updated by `migrate`. **[code] Inferred** from the absence of any version check or write in their modules.

### py-lmdb `create` (request item 3)

- **[code] Documented (installed `lmdb/cffi.py:721-790`):** `create` only gates `os.mkdir(path, mode)` when `create and subdir and not readonly` (752-757). It is never turned into an LMDB flag; the flags come only from subdir, readonly, metasync, sync, map_async, readahead, writemap, meminit and lock (764-783). `mdb_env_open` is called regardless (788).
- **[architect] reported, not independently verified:** the CPython backend that is actually loaded behaves the same (`cpython.c` 1664-69 and 1706-39 at tag 2.3.0, #2390). Only the compiled `.so` is installed here, so I cannot read it.
- **[architect] reported:** bundled `lib/mdb.c` opens the data file with `O_CREAT` on a writable open (4072, selected at 4814-16).
- **Conclusion:** "`create=False` gives an existing-data-only open" is **not** a py-lmdb or LMDB guarantee.
  - A writable open of an existing directory whose `data.mdb` is missing creates and initialises a new `data.mdb`. [code]/[architect]; Inferred.
  - A **readonly** open has no `O_CREAT` on the data file, so it fails instead of creating. **Inferred; please confirm the `MDB_RDONLY` branch at the same mdb.c lines.**
  - `lock.mdb`: I believe LMDB opens the lock file with create flags even for a readonly open. That is **Unknown at this pin**; please confirm the lock-file open flags in the bundled mdb.c. Until confirmed, treat lock-file creation as a possible effect of every exact open.
- There is no environment-level atomic existing-only open in py-lmdb 2.3.0 or in LMDB's public flags. Basis: [code] Documented for the cffi flag set, Inferred for C.

## 2. Recommendation: one opt-in keyword on `LMDBer` ([proposal])

```python
class LMDBer(filing.Filer):
    Existing = "existing"
    Fresh = "fresh"

    def __init__(self, readonly=False, *, exact=None, **kwa): ...

    @classmethod
    def exactPath(cls, headDirPath, base, name) -> str: ...   # pure; no I/O
```

### Signature and selection

- **`exact`** is keyword-only, `None | "existing" | "fresh"`, default `None`. With `None`, behaviour is byte-for-byte today's: same positional ABI, `**kwa` forwarding, `exists` and alternate fallback, remake and the version rule.
- It is consumed in `LMDBer.__init__` **before** `super().__init__(**kwa)`. That keeps it from reaching Filer or the hio `Mixin`, and sets `self.exact` before Filer's constructor-time `reopen`.
- No subclass edit is needed: every subclass forwards `**kwa` (§1). Inferred from the signatures; the tests must prove it for all six subclasses.
- **Validation happens before any filesystem effect** and raises `ValueError` or `TypeError` with fixed messages. When `exact` is not None:
  - `headDirPath` must be a `str` with `os.path.isabs`, equal to `os.path.normpath` of itself, and with no `~` (no `expanduser` is applied).
  - `temp`, `clean` and `clear` must be falsy. `filed` and `extensioned` must be false.
  - `name` and `base` must be single safe components; `base` may be `""`, which omits that component.
  - `exact="fresh"` with `readonly=True` is a `ValueError`.
  - `reuse` is meaningless in exact mode; it is accepted and ignored, as documented.
- **Target identity:** `exactPath(headDirPath, base, name) = os.path.join(headDirPath, cls.TailDirPath, base, name)`.
  - Never the alternate or the clean tail. No `expanduser` or `abspath` rewriting beyond the validated input.
  - The CLI calls the same pure classmethod to compute ADR-008 claims **before** opening, so the tail logic is not copied into the CLI.
  - `self.path` is set to this value by the exact path. Filer's `reopen`, `remake` and `exists` are **never** called while `self.exact` is not None.
- **Preserving the mode:**
  - `exact` lives on the instance, so every later `reopen()`, including subclass and `reopenDB` reopens, takes the exact path.
  - A `reopen(temp=True | clean=True | clear=True | headDirPath=<different>)` on an exact instance raises `ValueError` before closing anything.
  - After a successful `fresh` open, `self.exact` becomes `"existing"`, so a later reopen never tries exclusive creation again.

### `exact="existing"` (L-9; used by node run)

Before `lmdb.open`, with no writes:
1. Walk each component below `headDirPath` with `os.lstat`: `TailDirPath` parts, then `base`, then `name`. Each must be a directory and not a symlink. The head and its ancestors are the CLI's ADR-008/ADR-011 duty.
2. The target directory must be owned by `os.geteuid()` and not group- or world-writable. No `chmod`: unsafe permissions refuse.
3. `data.mdb` must exist (`lstat`), be a regular file, not a symlink, have `st_nlink == 1`, be owned by the euid and have `st_size > 0`. Record `(st_dev, st_ino)`.
4. If `lock.mdb` exists, it must be a regular file and not a symlink. If it is missing, that is allowed (§5).

Then:
- Call `lmdb.open(target, create=False, readonly=self.readonly, max_dbs=, map_size=, mode=self.perm)`. With `create=False`, a vanished target directory is not recreated.
- Re-`stat` `data.mdb`. If its `(dev, ino)` differs, close the environment and raise `ExactTargetChangedError`. This is **detection, not prevention** (§6).
- **Version, never written:**
  - Read `getVer()`.
  - `None`, not parseable as semver, or ahead of the library (the same prerelease-stripped comparison Baser uses, `basing.py:35` and 1569-1577) closes the environment and raises `ExactTargetVersionError`.
  - This runs inside `LMDBer.reopen`, i.e. **before** any subclass creates sub-databases.
  - A "behind" version is **not** refused generically. Keeper, Reger and the others legitimately keep their creation version after upgrades (§1), and Baser's own `current`/migration gate still runs in `reload`.
  - The version setter and `setVer` are never reached in existing mode.
- **Recommended composition for Baser** (CLI order; no library change):
  - First open Baser `exact="existing", readonly=True`. Its `reload` → `current` runs with no write possible: a missing sub-database fails, and an orphan `habs` row raises `lmdb.ReadonlyError` (F-30, already mapped in B3).
  - Close it, then reopen it writable. This keeps an out-of-date Baser from getting new sub-databases before the migration verdict.

### `exact="fresh"` (L-7; D-INIT-FRESH-PATH; provisioning only, never node run)

1. Create the missing components between the head and the parent of the target with `os.mkdir(component, 0o700)`, one at a time, using directory-fd-relative operations with no symlink following.
   - `EEXIST` on an **intermediate** is accepted only after the same `lstat` checks as in existing mode. Those directories are shared by sibling stores.
   - The head itself must already exist (ADR-011).
2. Create the final component with `os.mkdir(target, perm)` and then `os.chmod(target, perm)`. **`FileExistsError` raises `ExactTargetExistsError`** with no further effect. That is the concurrency arbiter: of two concurrent fresh attempts, exactly one wins.
3. Record the new directory's `(dev, ino)`, then call `lmdb.open(..., create=False)`. The directory exists, and LMDB creates `data.mdb` (we own the directory).
4. Write the version **once**: `self.version = __version__`. That is the only write, on a target this call created.
5. On any exception inside `LMDBer.reopen` after step 2:
   - close the environment;
   - if the target's inode still matches, unlink only `data.mdb` and `lock.mdb`, then `rmdir(target)`;
   - `rmdir` intermediates created by this call only while they are empty;
   - never use `rmtree`;
   - re-raise the original exception, with any cleanup failure attached as `__context__` and an `ExactTargetError.cleanupFailed` flag.

This settles D-INIT-FRESH-PATH: the library makes the exact directory exclusively and stamps only its own new target. The CLI never pre-creates directories and never copies a version row.

Failures **after** `LMDBer.reopen` returns (a subclass's sub-database creation, Baser `reload`) leave a stamped, partially initialised store that the library cannot see. That is owned at **node-root granularity** by the separately approved provisioning operation:
- it creates a fresh R exclusively under the lease;
- on failure it removes only what it created, verified by inode;
- it marks R complete only after the whole graph succeeds.

A store-level two-phase stamp would need edits to `basing.py`, because Baser's `reload` requires the version before it returns. I do not recommend it (Alternative C).

## 3. Errors (proposed, in `src/keri/kering.py`)

```python
class ExactTargetError(KeriError):          # base; fixed messages; no path text
    cleanupFailed = False
class ExactTargetMissingError(ExactTargetError): ...   # existing: dir or data.mdb absent
class ExactTargetExistsError(ExactTargetError): ...    # fresh: final component exists
class ExactTargetUnsafeError(ExactTargetError): ...    # symlink, non-dir, non-regular, nlink>1, owner/perm, size 0, bad head
class ExactTargetChangedError(ExactTargetError): ...   # post-open (dev, ino) mismatch
class ExactTargetVersionError(ExactTargetError): ...   # existing: None, unparseable or ahead
```

- These subclass `KeriError`, **not** `DatabaseError`. Existing handlers catch `DatabaseError` for migrations, and the CLI's typed mapping must stay deliberate.
- Messages are fixed literals; paths are kept off the message (ADR-011 output hygiene). Underlying `OSError`s are chained with `raise ... from ex`.
- **`lmdb.Error` from `lmdb.open` and `open_db` propagates unchanged** after the environment is cleaned up, so the accepted B3 mapping of `lmdb.ReadonlyError` keeps working.
- Validation misuse is `ValueError`/`TypeError`.

## 4. Failure truth table (effects allowed before the error)

| Case | existing | fresh | Effects |
|---|---|---|---|
| head relative, non-normalised or `~` | ValueError | ValueError | none |
| intermediate is a symlink, a file, or foreign-owned | Unsafe | Unsafe | fresh: intermediates this call created earlier are rolled back if empty |
| target missing | Missing | create | none / new directory |
| target is an empty existing directory | Missing (no `data.mdb`) | Exists | none |
| target is a symlink | Unsafe | Exists (`mkdir` EEXIST) | none |
| `data.mdb` missing, symlink, hard-linked, size 0 or foreign | Missing / Unsafe | n/a | none |
| `data.mdb` replaced or unlinked between check and open | Changed, after open | n/a | **possible new `data.mdb` and `lock.mdb` left behind (§6)** |
| same name/base under the default or `~/.keri` root | ignored (never consulted) | ignored | none |
| two concurrent fresh attempts | n/a | loser: Exists | loser none |
| version None, unparseable or ahead | Version | n/a | the environment was opened and maybe `lock.mdb` created; no data write |
| version behind (Baser) | passes LMDBer; Baser `reload` raises DatabaseError in the readonly probe | n/a | none, if the readonly probe is used |
| exception in `lmdb.open` | lmdb.Error | lmdb.Error, rolled back | existing: maybe `lock.mdb`; fresh: created files removed |
| exception in a subclass sub-database step | propagates | propagates; provisioning cleans R | existing writable: **missing sub-databases may already be created** (§5) |

## 5. Allowed and residual effects in exact existing mode

- `lock.mdb` creation and reader-table slots (LMDB's own coordination; not data). Basis: Inferred, pending the mdb.c lock-flag check.
- **Named-database creation on a writable existing open that passed the version checks.** Komer/Suber call `open_db` with create left at its default. A current-version store missing a sub-database gets it silently. That is keripy's normal schema-evolution model, not a repair of data, but it is a write.
- Preventing it needs `create=False` plumbed through `Komer`, `Suber` and every caller (`koming.py`, `subing.py`, all `db/` users): Alternative B. I recommend documenting this as an allowed effect and pinning it in tests, not prevention.

## 6. Escalation: what is impossible with the current dependencies

- **Impossible:** guaranteeing that a writable existing-mode open never creates `data.mdb` when a non-participating process removes it between the pre-check and `mdb_env_open`. No py-lmdb or LMDB flag provides an existing-only data open (§1).
- **Achievable:** prevention for everything observed before the open; `create=False` for the directory; detection afterwards by inode comparison (`ExactTargetChangedError`). Under ADR-008 leases no *participant* deletes `data.mdb`, so the window is open only to non-participants, which ADR-011 already disclaims ("Cooperative locks do not sandbox arbitrary library code or nonparticipating writers").
- **Requested wording change, which needs the human:** ADR-011's "existing opens cannot create on disappearance" should read: *cannot create on disappearance observed before open; a concurrent non-participant removal is detected after open and refused, and any LMDB-created file is left in place and reported, not cleaned.*
- Deleting a file we cannot prove we created is unsafe, so there is no cleanup in that case.
- The alternatives are a new dependency or HIO/LMDB change (human-reserved; not recommended), or accepting the residual.

## 7. Pitfalls

- **Case-insensitive filesystems** (macOS APFS default): `name="Wit"` and `"wit"` under one R are the same directory. ADR-008 claims must compare physical identity (`dev`/`ino`, or `realpath` after creation), never strings. Inferred.
- The `readonly=False` default on `reopen` silently returns an instance to writable (§1, step 4). The composition must pass `readonly=` explicitly on every reopen.
- **`Configer` is not an LMDBer.** It is a filed hio `Filer` (`app/configing.py:40`) with the same `remake`/alternate/`os.access` fallback. **L-7/L-9 do not cover the CF**, so ADR-011's exact CF path needs its own exact-file capability, scoped separately (`configing.py`, or hio). Basis: [code] Documented for the class; the gap is Inferred.
- NFS and network filesystems are unsupported by LMDB locking, and these checks do not change that.
- `cffi.py` refuses a second open of the same `realpath` in one process (759-762). The loaded CPython backend's behaviour is Unknown. Exact mode must close before it reopens (the readonly probe, then writable).

## 8. Alternatives

- **A (recommended):** the §2 keyword on LMDBer plus the §3 errors, with the §6 residual accepted.
- **B:** A plus `create=False` sub-database plumbing to make writable existing opens schema-frozen. This needs a much larger allowlist (`koming.py`, `subing.py`, every `db/` class).
- **C:** a store-level two-phase fresh stamp ("version last"). This needs `basing.py` changes because Baser's `reload` needs the version, and node-root provisioning already gives atomicity at the right granularity.
- **D:** a global `exists`/`remake` fix. This changes default-primary versus alternate collisions for existing callers (ADR-011, already rejected).

## 9. Smallest future allowlist

- `src/keri/db/dbing.py`: the `exact` keyword, `exactPath`, the exact reopen branch, the version rule.
- `src/keri/kering.py`: the five error classes.
- `tests/db/test_dbing_exact.py` (new).
- `tests/db/test_exact_subclasses.py` (new): Baser, Keeper, Reger, Mailboxer, Noter and RegBaser forward and preserve the mode.

No other `src/` file, and no CLI import in the library.

## 10. Minimal validation (future; isolated)

Every test must:
- redirect `HOME` and set the class `HeadDirPath`/`AltHeadDirPath` equivalents for the test **before importing** keri, so the hio alternate is computed under scratch;
- use a fresh temporary R per test;
- open no live store, port or network.

Tests:
- **Defaults:** `exact=None` reproduces the current `exists`/remake/alternate fallback and version behaviour, including the F-33 cases. Positional `LMDBer(True)` keeps its meaning. `exact` never reaches Filer or the Mixin.
- **Existing:** every row of the §4 table; a same-name default and `~/.keri` store is never touched and never suppresses or forces a stamp; `setVer` is spied and never called; the readonly Baser probe refuses out-of-date and orphan stores with no write; named-database creation on writable opens is pinned as the documented effect.
- **Fresh:** exclusive creation; two processes racing; a fault injected after `mkdir`, after `lmdb.open` and in `setVer` rolls back only owned files; intermediates are preserved when shared; a second reopen is existing-mode.
- **Change detection:** replace `data.mdb` between check and open with a test hook, expect `ExactTargetChangedError`, and assert the residual files are reported, not deleted.
- **Subclasses:** all six round-trip in both modes; `reopen(temp=True)` and similar refuse with no close side effect.

---

## Addendum A: refinements after the architect's ledger (#2392, `W-44-D1-source-obligations.md`)

- **A1. Select the mode on `reopen` only, and make it sticky.** This replaces §2's keyword on the constructor.
  - Use `LMDBer.reopen(self, readonly=False, *, exact=None, **kwa)`. Do not add an `__init__` keyword.
  - In the W-34 contract the caller constructs stores closed (`reopen=False`) and reopens them itself; `Habery.setup` only requires `ks.opened and db.opened` (`habbing.py` about 257). So the constructor keyword is unnecessary, and the allowlist is smaller.
  - The first successful `reopen(exact=...)` stores `self.exact`. Any later `reopen()` with `exact=None` keeps the stored mode and **never** falls back to the legacy path. That covers `BaserDoer.enter`'s bare `reopen()` (`basing.py` 2209-2213) and `reopenDB`.
  - `fresh` becomes `existing` once it succeeds.
  - Constructing with `reopen=True` stays legacy, so the composition must construct with `reopen=False`.
- **A2. Failed fresh opens leave files in place and report them.** This replaces §2 step 5 and the `fresh` cell in §4.
  - Do not delete owned partial files inside the library. Raise the original error, after closing the environment, with `ExactTargetError.created = True` (or chain the original as the cause) when the leaf directory was created by this call.
  - Cleanup belongs to the provisioning operation at node-root granularity. Silent deletion is avoided, which matches the ledger.
- **A3. Version cache.** `LMDBer.version` is cached in `_version` and never reset on reopen (`dbing.py:465-472`). The exact path must set `self._version = None` before it reads `getVer()` on every reopen, so the version check reflects the environment actually opened. [code] Documented; the need is Inferred.
- **A4.** §1's evidence is now the architect's immutable tag commit `f72b02ad`: `cpython.c` 1664-1669 and 1706-1739, and `mdb.c` 4072 with selection at 4814-4816. My statements about the readonly and lock-file flags still need those mdb.c lines to confirm them, so they stay "Inferred" / "Unknown".

## Addendum B: confirming #2423 for the API freeze

- **B1. A constructor guard is required. Confirmed.**
  - hio `Filer.__init__` passes `**kwa` to `Mixin.__init__`, which ignores it (`hioing.py:28-29`). Then, when `reopen=True`, it calls `self.reopen(clear=, reuse=, clean=, **kwa)` (`filing.py:151-153`).
  - So with `reopen=True`, an `exact=` passed to a constructor would reach `reopen`. With `reopen=False` it would be **silently dropped** by the Mixin, and a later bare `reopen()` would run the legacy path.
  - `LMDBer.__init__` must therefore reject `exact` among its kwargs with a fixed `TypeError` ("exact is reopen-only") before calling `super().__init__`. Test it for every subclass.
  - Basis: [code] Documented; the hazard is Inferred.
- **B2. Latch the mode at validation, not on success. Agreed; this replaces A1's "first successful".**
  - `reopen(exact=...)` stores `self.exact` immediately after its argument checks pass, before the first `lstat` or `mkdir`.
  - A later `reopen()` with `exact=None` always takes the latched mode. A different explicit `exact` raises `ValueError`. The latch is never cleared.
  - A failed `fresh` stays latched as `fresh`, so retrying hits `ExactTargetExistsError` if it created the leaf, or tries again if it did not. It never falls back to the legacy path.
  - `fresh` becomes `existing` only after it succeeds.
- **B3. Residual wording for the human. Agreed; this narrows §6.**
  - The promise is **checkpoint detection only**: `(dev, ino)` of `data.mdb` is compared at the pre-open check and after the open. A change between those two points is refused.
  - It does **not** detect a swap that is restored before the second check (ABA).
  - It does **not** detect an ancestor directory replaced between component checks.
  - It does **not** promise that the string path stays confined.
  - Under ADR-008 leases this window is open only to non-participating writers, which ADR-011 already disclaims.
  - Proposed wording: *"Exact existing opens prevent creation for any absence observed at the pre-open checkpoint, and refuse when the data file's identity differs between the pre-open and post-open checkpoints. They do not guarantee detection of replacements restored between checkpoints, ancestor swaps, or path confinement against non-participating writers."*
