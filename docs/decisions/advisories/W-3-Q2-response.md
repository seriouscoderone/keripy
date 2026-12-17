# Advisory Response (`advisor-keri`)

- **Correlation:** `W-3/Q2` (board seq 113)
- **Disposition:** `answered`. Library hooks need human approval.
- **Decision Owner:** architect, then human
- **Pins:** keripy `c8c1870c60744d505eba82602c83cb4796085f31`, hio 0.7.21, lmdb 2.3.0, Python 3.14.7, keri-bible `71fca938cd39c9af61bc3b0e51095351b85493ed`. Paths are under `src/keri/` unless noted. IDs such as P1 are checks in `W-3-repro.py`.

## Recommendation

**Use option 1 now and propose option 2 for full `Habery` reads of unencrypted keystores.** The runner you describe works with public HIO calls and no dependency change (C1, C2).

### Read paths available today

| Need | Works now? | How |
|---|---|---|
| Direct reads, any keystore | Yes (R4) | `Keeper`/`Baser`/`Reger` with `reopen=False`, then `.reopen(readonly=True)` |
| `Habery` + `Regery`, encrypted | Yes (R1) | Inject read-only `ks`, `db` and `reger` |
| `Habery`, unencrypted | **No** (R3) | Needs a hook |
| Store needing migration | **No** (R13) | Report `INVALID_STATE`; never migrate during a read |

**Open each store this way**, or a "read-only" open still changes the filesystem:
1. Resolve the path and check that `data.mdb` exists. If not, return not-found.
2. Set `store.path` to that path, then call `store.reopen(readonly=True, reuse=True)`. This skips HIO's directory creation and `chmod` (R10).
3. Assert `store.readonly` is true. Never retry in writable mode.

**Limit (corrected after W-3/Q2a):** this is not race-safe. `Filer.reopen` checks the path again, and if the directory has vanished since step 1 it recreates it even with `reuse=True`. I reproduced this: the open failed, but an empty directory was left behind. Every `kli` process that takes the shared lock is protected from the others, but not from outside programs. I found no public alternative that also sets up the store's sub-databases. Claim "does not create directories" only for a path that stays in place, and gate the stronger claim on H-6e.

Without step 2, opening a missing store leaves an empty directory (R5), and opening an existing one resets its permissions. That re-granted write access to a directory I had made read-only (R7).

An injected `Habery` still creates its config file object unless `cf` is supplied, so cover that path too. If the config has `dt` with OOBI URLs, setup also writes them to the database.

### Candidate library hooks

| ID | Minimal change | Evidence |
|---|---|---|
| H-6a | `LMDBer.reopen(self, readonly=None, **kwa)`: the default becomes `None`, so the constructor flag is kept | Worked when patched in memory (R11) |
| H-6b | `Habery(..., readonly=False)`: pass it to `ks` and `db`; skip `updateAeid`, orphan removal, config-driven writes and signator creation | Skipping `updateAeid` alone was enough for a healthy store (R12) |
| H-6c | `Regery(..., readonly=False)`: pass it to `Reger` | Injection already works (R1), so this is convenience |
| H-6e | A non-creating open: fail if the path is missing, with no `remake`, `chmod` or alternate path | Race reproduced for W-3/Q2a; no public alternative found |
| H-6d | Report `env.close()` failures instead of discarding them | `db/dbing.py:497-501` |

H-6a also means a store opened read-only stays read-only on a later bare `reopen()`. Review existing callers for that.

**Reger coverage:** `vdr/eventing.py:2313`, `2420-2513`. `kli` uses this store. The separate v2 store, `acdc.RegBaser` (`acdc/regbasing.py:16`), is a different path and no CLI command uses it. The charter's "RegBaser" should read `Reger` for today's commands.

### Runner boundary

- **The runner owns the stores, not the doers.** Open them before the loop and close each one in its own `try` afterwards. A nested `DoDoer` can abandon its own children during cleanup, and an outer runner cannot reach them.
- **Drive the loop directly:** `doist.enter()`, repeated `doist.recur()`, then `doist.exit()` until `deeds` is empty, collecting errors. Check the signal flag and `time.monotonic()` deadline between cycles.
- **Signal handling needs two modes:**

| Section | SIGINT handler |
|---|---|
| Event loop, and around `hab.rotate()` and other commits | Set a flag only |
| Blocking prompt such as `input()` | Set the flag **and** raise |

A flag-only handler leaves `input()` blocked (C3). A raising handler inside `hab.rotate()` can leave the identifier unable to rotate (W-3/Q1, P5).

- **The deadline is cooperative.** Check it before a commit, never during one. It cannot interrupt blocking DNS, connect or prompt calls.
- After a failed `Habery` open, close the injected stores yourself. The failure leaves them open in the process, and LMDB refuses a second open (R3b, R9).

### Locking

- **Writer:** one exclusive `flock`, held for the whole command. Receipt waits also write. Take it before any writable open.
- **Lock file:** keep it outside the store directories, for example beside them under a hash of the resolved paths, so `init` can lock before anything exists.
- **Single-store reads:** no lock needed.
- **Reads across stores:** take the same lock in shared mode. Comparing `env.info()["last_txnid"]` before and after detects commits during the read, but not a writer paused between its keystore and KEL writes. Use it as an extra check, plus the digest check from W-3/Q1.
- A shared lock will wait while a writer waits for receipts. Honour `--lock-timeout` and return 6.
- This fits the public-source model: the lock is local coordination and has no protocol meaning. It protects only against programs that also take it.

### Honest zero-write wording

Claim: "no `data.mdb` content is changed". Do not claim "no filesystem writes". LMDB readers update `lock.mdb`, and the advisory lock file is itself a file. Do not use `lock=False` to avoid that while writers may be active.

## Evidence & Provenance Basis (Rule 36)

**Documented `[code]`**
- `db/dbing.py:410-411`, `440-441`: flag set, then reset to `False`.
- hio `base/filing.py:212-223`, `343-352`, `399-400`: path reuse, directory creation, `chmod`.
- `app/keeping.py:773-774`, `820-822`: unencrypted open rewrites the salt.
- `db/basing.py:1437-1438`: migration check. `1459-1460`: orphan removal.
- `app/habbing.py:184-188`: config file opened. `851-865`: config-driven writes. `901-908`: signator created if absent.
- hio `base/doing.py:1351-1364`: a nested cleanup failure abandons the remaining children.

**Reproduced `[code]`**: R1-R13 and C1-C3 pass. R1 compared all three `data.mdb` files before and after. R8: a read-only open fails if a named sub-database is missing, so a store created before a sub-database was added may be unreadable this way.

**Inferred / Unknown**
- Abandoned children may run their cleanup later, at garbage collection, after stores are closed.
- `flock` on network filesystems, concurrent writers and `SIGTERM` were not tested. No concurrent LMDB load was run, as you asked.
- H-6b's other skips come from reading the code; only `updateAeid` was tested.

## Spec-vs-`keripy` Gaps (Rule 37)

- None. These are implementation defects, not spec gaps.

## Alternatives & Tradeoffs

- **Patch keripy internals from the CLI:** works in a test, but it is hidden coupling. Rejected.
- **Support only encrypted keystores for `Habery` reads:** no library change, but `--nopasscode` users lose those commands. A clear error is better than a silent writable open.
- **Release the writer lock while waiting for receipts:** better concurrency, but receipts are written during that wait. Not recommended.

## Pitfalls & KERI Invariants

- `Reger(reopen=True, readonly=True)` opens writable without an error (R2).
- Draining `doist.exit()` does not prove that every nested resource closed. Keep `cleanup: complete` as defined in ADR-001.

## Minimal Validation Procedure

```sh
# <python> = an environment with keri @ c8c1870c. Throwaway HOME, no network, about 10 s.
DYLD_FALLBACK_LIBRARY_PATH=/opt/homebrew/lib <python> \
  /Users/seriouscoderone/code/KERI/.herdr-synapse/kli-agentic-upgrade/artifacts/W-3-repro.py
# Expect only PASS lines, then: ALL PASS
```

## Risk If Wrong

A "read-only" command could rewrite a keystore's salt record, loosen permissions, or create stores that later look valid. A signal at the wrong moment could leave an identifier that cannot rotate.
