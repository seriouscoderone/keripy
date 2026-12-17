# W-6 Implementation Plan — Phase 1/P2: secret input, bounded HIO execution, advisory LMDB locking, readonly storage, B10, admission bridge, H-14

> **For agentic workers:** REQUIRED SUB-SKILL: beads-superpowers:executing-plans (inline, TDD per task). Each Task is a bead under the W-6 epic. Checkboxes are for human readability.

**Goal:** Land, on top of accepted W-14 SHA `37d5834d`, the core-owned P2 substrate so that `kli` runs every legacy command under one monotonic budget, a cooperative writer lease acquired before any writable open, bounded secret loading with the H-12 guard, readonly-store sessions that create nothing on a stable path, the Q5 rotation digest check, the B10 config fix, the three approved admission holds, and the Decision B Noter base fix with its exact transition warning.

**Architecture:** `keri.cli.services.{types,runtime,storage,locking,secrets}` are pure Python 3.14 stdlib + keripy/hio library calls (no argparse, env, prompts, streams, exit codes, no `keri.cli.common` imports). `keri.cli.common.{secrets,runtime,locking}` are thin adapters that resolve CLI sources/env/TTY policy, map typed service failures to `KliError`, and emit public warnings through the P1 `Renderer`. `kli.py` gains a narrow bridge: parse global runtime flags, start the budget, resolve the keystore profile and holds, acquire the lease, then import/construct the legacy handler and run it through the bounded runner.

**Tech Stack:** Python 3.14.7 (`keripy-wt-core/.venv/bin/python`), hio 0.7.21 (`Doist.enter/recur/exit` driven directly), lmdb 2.3.0, `fcntl.flock`, `select`, `os.open` with `O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK`, pytest.

**Working from:** `.herdr-synapse/kli-agentic-upgrade/artifacts/W-3-P2-execution.md`; `keripy-wt-arch/docs/decisions/work-packets/W-9/P2-resource-admission.md` @2c87f9a8; `W-10-W-12-W-13-human-decision.md`; ADR-001/003/004/005/006/008; advisories W-3 Q1/Q2/Q3/Q4/Q4a/Q5, W-9 Q1/Q1a.

## Global Constraints

- Base: `37d5834d68689f66777c9304900e83041cfcf9b7` (accepted W-14). Branch `feat/kli-core-runtime`, worktree `keripy-wt-core`.
- Allowed files only: `src/keri/cli/common/{parsing,existing,config,secrets,runtime,locking}.py`, `src/keri/cli/services/{types,runtime,storage,locking,secrets}.py`, `src/keri/cli/kli.py` (narrow bridge), `src/keri/app/notifying.py` (one line: `base=hby.base`), `tests/cli/common/{test_secrets,test_runtime,test_locking,test_storage,test_config,test_kli_entrypoint}.py`, `tests/app/test_notifying.py`. `common/__init__.py` lazy map may gain names only if a test needs a public re-export (not planned).
- Frozen: P1 `services/types.py` four types (append only), `errors.py`, `outputting.py`, `terming.py`, `catalog.py`, `legacy-catalog.json`, `displaying.py`, all other `keri/{core,db,app,vdr}`, `setup.py`.
- New error codes are constructed with `KliError(code, Category.X, message, suggested_action=...)` from the adapters; `errors.py` is not edited. Codes used: `INVALID_TIMEOUT`(2), `INVALID_LOCK_TIMEOUT`(2), `KEYSTORE_BUSY`(6), `OPERATION_TIMEOUT`(7, existing), `OPERATION_PENDING`(5), `SECRET_SOURCE_CONFLICT`(2), `SECRET_MALFORMED`(2), `SECRET_FILE_NOT_FOUND`(3), `SECRET_FILE_UNSAFE`(4), `SECRET_READ_TIMEOUT`(7), `PASSPHRASE_NOT_APPLICABLE`(2), `INPUT_REQUIRED`(8), `KEYSTORE_NOT_FOUND`(3), `INVALID_STATE`(5), `UNSUPPORTED_CAPABILITY`(2, existing), `CONFIG_INVALID`(2), `CONFIG_NOT_FOUND`(3). Warnings: `SECRET_ON_ARGV`, `NOTIFICATION_NAMESPACE_CHANGED`, `ROTATION_RESIDUE_COUNT_MAY_DIFFER`, `CLEANUP_FAILED` (existing).
- Default timeout 30.0 s, finite positive only. One `time.monotonic()` deadline for secrets + lock wait + setup + execution + cleanup budget check. Lock expiry → 6, other expiry → 7, SIGINT → 130, `--once` unmet goal → 5.
- Holds (ADR-008 Decision A, Choice X #680): `multisig demo`, `witness demo`, `witness start` with nonempty resolved base or empty-base profile whose `reg/<alias>` is owned by another keystore → `UNSUPPORTED_CAPABILITY` usage/2 before legacy handler import. `escrow list` is NOT held (W-14).
- H-12: readonly aeid read before any writable open; empty aeid + any selected passcode (explicit/file/fd/env) → `PASSPHRASE_NOT_APPLICABLE`/2. Missing store → `KEYSTORE_NOT_FOUND`/3 (except `init`, `witness start` first run which are creation operations and skip the guard but still take the lease).
- Q5: digest mismatch → `INVALID_STATE`/5; replay residue alone → public warning only.
- Not implemented: Q1 line-22 count refuse, H-11 passcode set/remove, note migration, LC-RO library hooks, planner (P3), generator `--write-file` publication is implemented in services (criterion 8) but NOT wired to `salt`/`passcode generate` commands (human-reserved UX change; left to a command packet).
- Never print secrets; lockfile never unlinked; tests force `HeadDirPath`/`AltHeadDirPath` of Keeper/Baser/Reger/Configer/Noter/Mailboxer and the lock root into scratch.
- Commit identity Joseph; `Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>`; bead ids in commit messages.

---

## File Structure

| File | Responsibility |
|---|---|
| `services/types.py` (+) | `Cancellation`, `ExecutionBudget`, `AccessMode`, `ResourceClaim`, `AccessProfile`, `OperationRequest`, `Operation`, `ExecutionScope` protocol-ish dataclass |
| `services/locking.py` | canonical lock identity, lock root selection, `Lease` ordered acquisition/release, `LeaseBusy` |
| `services/storage.py` | `resolve_store_path`, `ReadSession`, `open_readonly`, `read_aeid`, `store_exists`, `rotation_integrity` (Q5) |
| `services/secrets.py` | `SecretBundle`, `SecretSourceError`, `read_bounded`, `frame_scalar`, `load_file`, `load_fd`, `load_literal`, `load_code_map`, `publish_secret_file` |
| `services/runtime.py` | `begin_budget`, `sigint_observer` (flag-only), `interrupting_observer` (flag+raise for input phases), `quarantine_streams`, `Runner`/`execute` |
| `common/secrets.py` | slot/source precedence, env names, TTY policy, legacy passcode compatibility (`resolve_passcode`), H-12 guard call, `KliError` mapping |
| `common/runtime.py` | runtime flag parsing (`--timeout`, `--lock-timeout`, `--once`, `--non-interactive`), `ExecutionBudget` for CLI, dispatch profile table (`profile_for(path, args)`), holds, `NOTIFICATION_NAMESPACE_CHANGED` warning, legacy handler run through `execute` |
| `common/locking.py` | adapter: build claims from a profile, `acquire_lease(profile, budget, lock_timeout)` → `KliError(KEYSTORE_BUSY)` |
| `common/parsing.py` | `Parsery.keystore()` adds `--passcode-file`, `--passcode-fd`; `--passcode` no longer captures env in the parser default; `Parsery.runtime()` global parent (flags only, no env) |
| `common/existing.py` | `setupHby` uses the readonly aeid read (no print/sys.exit), noPrompt path raises `KliError`, prompt bounded by budget; `existingHby/Hab` unchanged signatures |
| `common/config.py` | B10: `with open(...)` in `parseData`/`loadFileOptions`; typed `KliError` on not found / invalid JSON instead of print |
| `kli.py` | bridge in `_dispatch_legacy`: runtime flags → budget → parse → profile/holds → secrets → H-12 → lease → handler → `execute` |
| `notifying.py:354` | `Noter(name=hby.name, base=hby.base, temp=hby.temp)` |

Lock root: `<head>/keri/locks/` where `<head>` is the head that the selected Keeper path resolves to (primary `LMDBer.HeadDirPath` when `<head>/keri` exists and is writable or creatable, else `AltHeadDirPath` with `.keri/locks/`). Directory created 0700 if missing (the only creation the lock path performs). Lockfile `<digest>.lock` opened `O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC`, mode 0600, fstat-verified regular, owner uid, mode exactly 0600, same inode as a `lstat` of the path after open; never unlinked.

Canonical identity bytes: `b"kli-lock-v1\0" + json.dumps({"kind":..., "path": realpath}, sort_keys=True, separators=(",",":")).encode()`; digest sha256 hex. One claim per physical store path. Keystore lease identity also carries `root/base/name` so `init` can lock before the path exists: `{"kind":"keystore","root":head,"base":base,"name":name}`.

---

### Task 1: services/types additions (budget, cancellation, claims, operation)

**Files:** Modify `src/keri/cli/services/types.py` (append). Test: `tests/cli/common/test_runtime.py` (new, section A).

**Interfaces produced:**
```python
class Cancellation:            # mutable, thread-safe flag; not a dataclass
    def mark(self) -> None
    @property requested -> bool
@dataclass(frozen=True) class ExecutionBudget:
    started: float; deadline: float; cancel: Cancellation
    def remaining(self, now=None) -> float      # may be negative
    def expired(self, now=None) -> bool
class AccessMode(str, Enum): READ="read"; WRITE="write"
@dataclass(frozen=True) class ResourceClaim: kind: str; path: str; mode: AccessMode; identity: str  # identity = sha256 hex
@dataclass(frozen=True) class AccessProfile: claims: tuple[ResourceClaim,...]; supported: bool=True; reason: str|None=None
    # __post_init__: dedupe identical identity keeping WRITE over READ; sorted by identity bytes
@dataclass(frozen=True) class OperationRequest: operation: str   # subclasses add fields
@dataclass(frozen=True) class Operation:
    request: OperationRequest; access: AccessProfile
    factory: Callable[["ExecutionScope"], Iterable]      # returns doers; may call scope.own(store)
    finish: Callable[["ExecutionScope"], ServiceOutcome | None]   # None => goal unmet (pending)
    planner: Callable | None = None
```
`ExecutionScope` is defined in `services/runtime.py` (Task 5) because it is runtime-owned mutable state; types only references it by name in annotations.

**Acceptance Criteria:** P1 four types unchanged (test asserts their `dataclasses.fields` names/defaults); `AccessProfile` dedupes and orders; `ExecutionBudget` is frozen and `remaining` uses injected `now`; `Cancellation.requested` flips once; `Operation` construction with a factory that would open a store does NOT call it.

Steps: RED tests `test_p1_types_unchanged`, `test_budget_remaining_and_expired`, `test_cancellation_mark_idempotent`, `test_access_profile_dedupes_write_wins_and_sorts`, `test_operation_construction_is_effect_free` → run (ImportError) → implement → GREEN → commit `feat(cli): P2 service types (W-6, <bead>)`.

### Task 2: services/secrets — bounded loaders, framing, SecretBundle, publication

**Files:** Create `src/keri/cli/services/secrets.py`; Test `tests/cli/common/test_secrets.py` (service section).

**Interfaces produced:**
```python
MAX_SECRET_BYTES = 4096
class SecretSourceError(Exception): kind: str ("missing_resource"|"authentication"|"invalid_input"|"deadline"); code: str
class SecretBundle:   # __slots__; repr/str == "SecretBundle(<redacted>)"; __eq__ identity; no __dict__
    def __init__(self, **slots: str|None); get(slot) -> str|None; slots() -> tuple of names present; clear()
def frame_scalar(data: bytes) -> str          # strict UTF-8; strip exactly one LF/CRLF; reject empty, NUL, CR/LF remaining
def read_bounded(fd: int, *, deadline: float, now=time.monotonic) -> bytes   # select()-bounded chunks, 4097 limit → invalid_input SECRET_TOO_LARGE
def load_literal(text: str) -> str            # same framing as files (argv/env)
def load_file(path: str, *, deadline) -> str  # dir-fd walk, O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK, fstat regular/uid/0600, size ≤ 4096
def load_fd(fd: int, *, deadline) -> str      # fd 1/2/tty refused; dup; fstat regular (0600/uid) or FIFO/pipe; read_bounded; close dup only
def load_code_map(text: str) -> Mapping[str,str]  # JSON object; duplicate keys rejected via object_pairs_hook; keys valid AIDs (Prefixer parse); nonempty str values
def publish_secret_file(path: str, secret: str) -> Mapping   # O_EXCL staging 0600 + fsync + link + unlink staging + dir fsync; returns {"path","mode":"0600","written":True}; existing → SecretSourceError("invalid_state","DESTINATION_EXISTS")
```
`SecretSourceError.kind` for publication adds `"invalid_state"` (conflict/5) — mapped by the adapter.

**Acceptance Criteria (ADR-003 §2/3/4, P2 crit 7/8):** 4096 OK/4097 rejected, LF/CRLF stripped once, embedded CR/LF/NUL rejected, spaces preserved, invalid UTF-8 rejected; file symlink (final + component), FIFO path, wrong mode 0640, directory → `authentication`/`SECRET_FILE_UNSAFE`; missing → `missing_resource`; fd: caller fd stays open with unchanged `fcntl` flags, offset consumed; pipe with open writer times out at the deadline (`deadline` kind); duplicate JSON keys rejected; publication no-clobber, staging removed on injected link failure, existing target preserved.

### Task 3: services/locking — lease identity, lock root, ordered acquisition

**Files:** Create `src/keri/cli/services/locking.py`; Test `tests/cli/common/test_locking.py`.

**Interfaces produced:**
```python
def lock_identity(**fields: str) -> str                       # sha256 hex of canonical bytes
def lock_root(head: str, alt: bool) -> str                    # <head>/keri/locks or <alt>/.keri/locks
class LeaseBusy(Exception)
class LeaseUnsafe(Exception)                                   # lockfile/dir failed fstat checks
class Lease:
    def __init__(self, root: str, claims: tuple[ResourceClaim,...])
    def acquire(self, *, deadline: float, once: bool=False, now=time.monotonic, sleep=time.sleep) -> None
    def release(self) -> None
    held -> tuple[str,...]  # identities in acquisition order
    __enter__/__exit__
```
Acquisition: ensure root dir exists 0700 (mkdir, then lstat: dir, uid, mode 0700, else `LeaseUnsafe`); for each claim in sorted order: open lockfile, verify, `flock(LOCK_EX|LOCK_NB)` for WRITE / `LOCK_SH|LOCK_NB` for READ; on `BlockingIOError` retry with `sleep(min(0.05, remaining))` until `now() >= deadline` → release all, raise `LeaseBusy`; `once=True` → single attempt. Same fd held until release; never unlink.

**Acceptance (P2 crit 5/6; W-9 crit 1/2):** two `Lease` objects in one process for the same identity contend (flock is per open file description, so two opens contend); subprocess evidence test spawns `python -c` holding the lock and asserts `LeaseBusy` within the deadline and success after release; reverse input order yields same acquisition order; injected failure on 2nd claim releases 1st; `once` makes exactly one attempt (counted `sleep` calls == 0); symlinked lockfile → `LeaseUnsafe`; lockfile with mode 0644 → `LeaseUnsafe`; killing the holder (subprocess `kill`) lets the next acquire succeed with the same inode (no unlink).

### Task 4: services/storage — path resolution, readonly sessions, aeid, Q5 check

**Files:** Create `src/keri/cli/services/storage.py`; Test `tests/cli/common/test_storage.py`.

**Interfaces produced:**
```python
@dataclass(frozen=True) class StorePath: klas: type; name: str; base: str; path: str; exists: bool; alt: bool
def resolve_store_path(klas, *, name: str, base: str="") -> StorePath   # mimics hio remake selection without creating: primary if exists; else alt if exists; else primary if head dir creatable/writable else alt
class StoreMissing(Exception); class StoreUnsupported(Exception)   # unsupported: unencrypted Habery readonly, migration needed, damaged
class ReadSession:   # context manager; owns readonly handles; closes in reverse order
    def open(self, klas, *, name, base="", **kwa)  -> store   # reopen=False, set .path to verified existing path, reopen(readonly=True, reuse=True), assert .readonly
    def close(self)
def read_aeid(name: str, base: str="") -> str | None     # None when keystore missing; "" unencrypted; else aeid
def rotation_integrity(ks, kever, pre: str) -> tuple[bool, bool]   # (digests_match, residue_present)
```
`rotation_integrity`: `sit = ks.sits.get(keys=pre)`; digests `[Diger(ser=p.encode(), code=d.code).qb64 for p, d in zip(sit.nxt.pubs, kever.ndigers)]` compared to `kever.ndigs` (length + values); residue `ks.pubs.get(keys=riKey(pre, sit.nxt.ridx+1)) is not None`. Exact attribute names confirmed with advisor (consultation W-6/Q1); adjust only if the advisor corrects them.

**Acceptance (P2 crit 4/9/10; ADR-005):** opening a missing store raises `StoreMissing` and creates NO directory (assert tree snapshot unchanged); opening an existing persistent Keeper readonly leaves `data.mdb` bytes and directory mode unchanged (snapshot sha256 + `stat` before/after); `store.readonly is True`; writes via the handle raise `lmdb.ReadonlyError`; `read_aeid` returns `None`/`""`/aeid for missing/unencrypted/encrypted scratch stores; `rotation_integrity` on a fresh incepted hab returns `(True, False)`; after tampering `sits.nxt.pubs` (test-only direct write on a writable handle, then reopen readonly) returns `(False, False)`; after inserting a `pubs` row at `ridx+1` returns `(True, True)`. All real-store tests use the `roots` fixture forcing primary/alt heads to scratch and asserting every `Filer.reopen` path is under scratch.

### Task 5: services/runtime — budget, observers, quarantine, bounded runner

**Files:** Create `src/keri/cli/services/runtime.py`; Test `tests/cli/common/test_runtime.py` (section B).

**Interfaces produced:**
```python
def begin_budget(policy: RunPolicy, *, cancel: Cancellation|None=None, now=time.monotonic) -> ExecutionBudget
@contextmanager def sigint_observer(cancel: Cancellation)        # main thread only: flag-only handler, restores previous; other threads: no-op
@contextmanager def interrupting_observer(cancel: Cancellation)  # main thread: flag + raise KeyboardInterrupt (input phases only)
@contextmanager def quarantine_streams(limit: int = 65536)       # replaces sys.stdout/sys.stderr with a bounded discard sink; restores
class ExecutionScope:
    budget: ExecutionBudget; lease: Lease|None; once: bool
    def own(self, resource, closer: str="close") -> resource   # registers for reverse-order cleanup
    def record(self, outcome: ServiceOutcome) -> None          # slot; second record ignored (first wins)
    outcome -> ServiceOutcome|None
def execute(operation: Operation, *, policy: RunPolicy, budget: ExecutionBudget|None=None,
            lease: Lease|None=None, tock: float=0.03125) -> ServiceOutcome
```
`execute`: budget = given or `begin_budget(policy)`; if expired → `deadline` failure immediately; if `not operation.access.supported` → `invalid_input`/`UNSUPPORTED_CAPABILITY`; scope; `doers = list(operation.factory(scope))` inside try (constructor failure → cleanup owned, `internal`); `doist = Doist(real=True, tock=tock)`; `doist.enter(doers=doers)`; loop: `doist.recur()`; `time.sleep` up to tock; `if cancel.requested` → interrupted; `if budget.expired()` → deadline; `out = operation.finish(scope)`; if out → record, break; if `policy.once` → after first full recur pass, record `pending` (`OPERATION_PENDING`) and break; `if not doist.deeds` → finish or `NO_TERMINAL_RESULT` internal. Cleanup: `doist.exit()` guarded; owned resources closed reverse order each guarded; any failure → outcome `observation.cleanup="failed"` + `CLEANUP_FAILED` warning (built via `dataclasses.replace`). Lease released last by the caller (adapter) — `execute` does not release a lease it did not acquire. `quarantine_streams` wraps factory+loop+exit.

**Acceptance (P2 crit 1/2/3; ADR-006 crit 2):** nonpositive/non-finite timeout rejected by `RunPolicy` (already) before any store work; a doer that never finishes → `deadline` failure at ~timeout with cleanup complete; `cancel.mark()` from a thread → `interrupted` with cleanup; `once=True` with unmet goal → `pending`; a doer whose `exit` raises → outcome kept, `cleanup="failed"` + warning; an owned store whose `close` raises → same; factory raising after owning one store → that store closed, `internal`; `finish` returning an outcome before deeds empty → returned, remaining doers exited; `sigint_observer` in main thread sets flag without raising and restores handler; in a worker thread installs nothing; `interrupting_observer` raises `KeyboardInterrupt`; `quarantine_streams` swallows `print()` from a doer and bounds growth; outcome recorded before `doist.exit` is called (order assertion via recording doer).

### Task 6: common/secrets adapter + Parsery changes + existing.py compatibility + H-12

**Files:** Create `src/keri/cli/common/secrets.py`; Modify `common/parsing.py`, `common/existing.py`; Test `tests/cli/common/test_secrets.py` (adapter section).

**Interfaces produced:**
```python
# common/secrets.py
SLOTS = {"passcode": dict(flags=("--passcode","--passcode-file","--passcode-fd"), dest=("bran","bran_file","bran_fd"), env="KLI_KEYSTORE_PASSCODE"), ...salt/seed/new/code}
def resolve_slot(name: str, values: Mapping[str, object], *, env: Mapping[str,str], budget: ExecutionBudget, interactive: bool, prompt: str|None=None) -> tuple[str|None, tuple[warning,...]]
def resolve_passcode(args, *, env, budget, non_interactive: bool) -> tuple[str|None, tuple]   # legacy compat: fills args.bran; applies SECRET_ON_ARGV; does NOT remove hyphens (existing.py keeps that)
def guard_passcode_applicability(name: str, base: str, passcode_selected: bool, *, creating: bool) -> None   # H-12: read_aeid; raise KliError
def map_secret_error(err: SecretSourceError, *, argument: str) -> KliError
```
`Parsery.keystore()`: `--passcode` default `None` (env resolved at execution), add `--passcode-file` (dest `bran_file`), `--passcode-fd` (type int, dest `bran_fd`). `Parsery.runtime()`: `--timeout`, `--lock-timeout`, `--once`, `--non-interactive` (used only by the bridge; legacy parser gets them as a parent on the root via `_patch_parsers`? No: the bridge strips them from argv before legacy parsing so legacy parsers are untouched).
`existing.setupHby`: replace `Keeper(reopen=True)` aeid probe with `storage.read_aeid(name, base)`; `None` → `KliError(KEYSTORE_NOT_FOUND, NOT_FOUND)`; `""` with `bran` → `KliError(PASSPHRASE_NOT_APPLICABLE)`; keep hyphen removal and `Habery(...)` call; `except (AuthError, ValueError)`: never `print(e)`; `noPrompt` → `KliError(AUTH, "KEYSTORE_AUTH_FAILED")`; interactive → bounded `getpass` under `interrupting_observer`, max 3 attempts.

**Acceptance (P2 crit 7/9; ADR-003 crit 1/3):** explicit beats env; env present-but-empty is selected and fails (`SECRET_MALFORMED`) with no fallback; two explicit sources → `SECRET_SOURCE_CONFLICT`; `--passcode-file -` reads fd 0; non-interactive + missing required → `INPUT_REQUIRED` before `getpass` (monkeypatched to fail) and before any Habery construction (monkeypatched to fail); H-12: scratch unencrypted store + `KLI_KEYSTORE_PASSCODE` set → `PASSPHRASE_NOT_APPLICABLE` and no `Habery` constructed and store bytes unchanged; encrypted store without passcode → `INPUT_REQUIRED`; missing store → `KEYSTORE_NOT_FOUND`; `SECRET_ON_ARGV` warning names only the flag; `str(err)`/repr of KliError contains no passcode; `Parsery.keystore()` parser default for `bran` is `None` even when env set.

### Task 7: common/config B10

**Files:** Modify `src/keri/cli/common/config.py`; Test `tests/cli/common/test_config.py`.

Changes: `parseData`: `with open(path) as f: data = json.load(f)`; `FileNotFoundError` → `KliError("CONFIG_NOT_FOUND", NOT_FOUND, ..., argument="--data", resource_type="file")`; `JSONDecodeError` → `KliError("CONFIG_INVALID", USAGE, ...)`. `loadFileOptions`: same with `with`; `TypeError` from `options_class(**config)` (unknown property) → `CONFIG_INVALID`. `loadConfig`: `with` already; add same typed mapping. No `print`. `checkRequiredArgs`: replace `print` with typed `KliError("MISSING_ARGUMENT", USAGE, argument=f"--{name.replace('_','-')}")`.

**Acceptance:** `ResourceWarning` not emitted (run with `warnings.simplefilter("error", ResourceWarning)` and `gc.collect()`); handles closed on success and on invalid JSON (track via `builtins.open` wrapper); typed errors; existing callers (`incept.py`, `rotate.py`) still receive same successful values (tests call with real files).

### Task 8: common/runtime + common/locking adapters — flags, profiles, holds, warning

**Files:** Create `src/keri/cli/common/runtime.py`, `src/keri/cli/common/locking.py`; Test `tests/cli/common/test_runtime.py` (section C), `tests/cli/common/test_locking.py` (adapter section).

**Interfaces produced:**
```python
# common/runtime.py
@dataclass(frozen=True) class RuntimeFlags: timeout: float; lock_timeout: float|None; once: bool; non_interactive: bool; argv: tuple
def parse_runtime_flags(argv, env) -> RuntimeFlags         # strips the four flags (and KLI_TIMEOUT env) ; invalid → KliError INVALID_TIMEOUT / INVALID_LOCK_TIMEOUT
def start_budget(flags) -> ExecutionBudget                 # begin_budget(RunPolicy(...))
@dataclass(frozen=True) class DispatchProfile: path: tuple; mode: str ("none"|"read"|"write"|"create"); claims: tuple[ResourceClaim,...]; hold: str|None; aeid_guard: bool; notifier_based: bool
def profile_for(lexed_path: tuple, args: argparse.Namespace) -> DispatchProfile   # source-audited table
def namespace_warning() -> Mapping   # exact NOTIFICATION_NAMESPACE_CHANGED text
def run_legacy(handler_result_doers, *, budget, lease, once) -> ServiceOutcome   # wraps legacy doers in an Operation whose finish() returns success when doist.deeds empty
# common/locking.py
def acquire_lease(profile: DispatchProfile, *, budget, lock_timeout: float|None) -> Lease   # KEYSTORE_BUSY on LeaseBusy; AUTH on LeaseUnsafe
```
Profile table (internal metadata, not catalog): keystore-free `("time",)`, `("salt",)`, `("nonce",)`, `("passcode","generate")`, `("version",)` (conditional: no keystore args) → mode `none`, no claims. `("init",)`, `("witness","start")` first run → `create` (lease on keystore identity by root/base/name; no aeid guard). Known read-only listers with a keystore → still `write` lease for Phase 1 (legacy handlers open writable Habery) — mode `write`; documented: readers get no exclusive lease only once they run through readonly services (P3+). Commands constructing default `Notifier` (18, from W-9/Q1 C1 list, re-audited by grep of `Notifier(hby` in `commands/`) → `notifier_based=True`, claim on `not/<base>/<name>` WRITE. `witness start`: claims `ks/db/cf` of `name/base`, `reg/<alias>` (unbased, F-19), `mbx/<base>/<alias>`; hold when base nonempty; when base empty and `reg/<alias>` exists and is NOT the registry of keystore `<name>` (ownership check: `alias != name` and a keystore named `<alias>` exists at the same root) → hold; if ownership cannot be established (reg exists, no keystore `<alias>`, `alias != name`) → `UNSUPPORTED_CAPABILITY` with reason `ownership-unknown` and a board escalation (inactive case, per supplement). `multisig demo`, `witness demo` → hold always.

Warning emission: `namespace_warning()` is emitted via `renderer.diagnostic` (human) or collected into the envelope warnings (machine; machine mode currently never reaches legacy, so human path only) **before** `args.handler(args)` for `notifier_based` profiles with nonempty base.

**Acceptance (W-9 crit 1/3/4/5):** `parse_runtime_flags` rejects `0`, `-1`, `nan`, `inf`, `abc`; `KLI_TIMEOUT` env used when flag absent; flags removed from argv; holds return `UNSUPPORTED_CAPABILITY` before poisoned `keri.cli.commands.multisig.demo` import (sys.modules sentinel raising on import) and with no directory created; empty-base `witness start` with scratch foreign `reg/<alias>` owned by keystore `<alias>` → hold; same with own alias → not held; `time`/`salt`/`version` → no lease, no claims; profile claims for `aid` with `--base b --name n` include `ks/db/cf/not` paths all under scratch; `acquire_lease` on a held lock (subprocess) → `KEYSTORE_BUSY` exit 6 within the lock deadline; `--lock-timeout 0` → one attempt.

### Task 9: kli.py bridge + notifying.py Decision B + entrypoint tests

**Files:** Modify `src/keri/cli/kli.py` (`_dispatch_legacy` and `main` argv handling), `src/keri/app/notifying.py:354`; Test `tests/cli/common/test_kli_entrypoint.py` (additions), `tests/app/test_notifying.py` (additions).

Bridge order inside `_dispatch_legacy(renderer, lexed)`:
1. `flags = parse_runtime_flags(lexed.argv, os.environ)`; `budget = start_budget(flags)` (before any secret/input).
2. `profile = profile_for(lexed.path, pre_args)` — needs name/base/alias/bran source presence: a tiny `argparse` pre-scan of `--name/-n/--base/-b/--alias/-a/--passcode/--passcode-file/--passcode-fd` with `parse_known_args` on the stripped argv (no legacy import). Hold → `UNSUPPORTED_CAPABILITY`.
3. Secrets: `resolve_passcode(...)` → passcode value + warnings; `guard_passcode_applicability` (H-12) for `read/write` modes; `INPUT_REQUIRED` for encrypted + no passcode + non-interactive.
4. `lease = acquire_lease(profile, budget=budget, lock_timeout=flags.lock_timeout)` for `write/create` modes.
5. Only now `_legacy_parser()` import + `parse_args(flags.argv)`; set `args.bran` to the resolved passcode when the leaf uses `Parsery.keystore()` (attribute exists).
6. Emit `NOTIFICATION_NAMESPACE_CHANGED` if `profile.notifier_based and base`.
7. `with sigint_observer(budget.cancel)`: `doers = args.handler(args)`; `outcome = run_legacy(doers, budget=budget, lease=lease, once=flags.once)`; map outcome: success → 0; failure kinds → `KliError` via `KIND_TO_CATEGORY` with `errors.finalize_outcome`; `interrupted` → 130; `deadline` → 7; `pending` → 5.
8. `finally`: `lease.release()`; `--help`/no-handler paths skip 2–7 (effect-free).

Human-mode exceptions from the handler (KliError/SystemExit/Exception) keep P1 mapping.

`notifying.py` line 354: `Noter(name=hby.name, base=hby.base, temp=hby.temp)`.

**Acceptance (W-9 crit 3/5/6; P2 crit 1/2/6; ADR-008 B):** entrypoint: `kli time`, `kli salt`, `kli version` run with no lease file created and no keystore; `kli --timeout 0 time` → 2; `kli multisig demo` → 2 before import sentinel; `kli witness start --name w --base b ...` → 2; held keystore (subprocess holding the lease) + `kli status --name x --lock-timeout 0.2` → 6 within budget; `--once` passthrough; SIGINT delivered (pty subprocess or `os.kill` of a child) → 130 with handler restored; existing P1 tests all pass. notifying: persistent `Habery(name="same", base="a")` and `base="b"` under scratch get distinct `Noter` paths `not/a/same`, `not/b/same`; empty base → `not/same` (unchanged); injected `noter=` unchanged; pre-existing unbased `not/same` data untouched byte-for-byte after a based Notifier add; `notifications list --base b` emits the exact warning text to stderr before any `Noter` construction (sentinel wraps `Noter.__init__`) and does not open `not/same`.

### Task 10: evidence, full regression, handoff

Run: `python -m pytest tests/cli/common/test_secrets.py tests/cli/common/test_runtime.py tests/cli/common/test_locking.py tests/cli/common/test_storage.py tests/cli/common/test_config.py` and `python -m pytest tests/cli/ tests/app/test_notifying.py`; also `FORCE_COLOR=0`. Verify `git diff --name-only 37d5834d..HEAD` ⊆ allowlist. Write `artifacts/W-6-evidence.md` (SHA, interpreter, profile inventory, holds, subprocess contention transcript (redacted), unsupported coverage list: readers still take exclusive lease; unencrypted Habery readonly unsupported; no race-safe no-create; generator `--write-file` not wired; custom heads unsupported). `herdr-synapse work done W-6 --outcome succeeded`, handoff to reviewer-adversarial + supervisor.

## Self-review

- Spec coverage: P2 criteria 1–3 → T5/T9; 4 → T4; 5–6 → T3/T8/T9; 7–8 → T2/T6; 9 → T4/T6/T9; 10 → T4 (check) + T8 warning hook (rotation warning emitted by bridge for `rotate` profile via `rotation_integrity` readonly before lease? — No: the check needs the kever; run it inside `run_legacy`? The legacy `rotate` handler opens its own Habery. Decision: for Phase 1 the check is implemented and tested as a service (T4) and called by the bridge for `("rotate",)` using a `ReadSession` on Keeper+Baser **before** the lease/legacy open, emitting `INVALID_STATE` or the residue warning; requires encrypted or unencrypted Keeper readonly read of `sits`/`pubs` (no Manager setup needed, plain Komer reads) and Baser readonly `kever` reconstruction via `Kevery`? — too heavy; use `db.states.get(keys=pre)` (`KeyStateRecord`) `.n` digests directly. Confirm with advisor.) W-9 criteria 1–6 → T3/T8/T9. B10 → T7. Decision B → T9.
- Placeholders: none intended; exact attribute names flagged for advisor confirmation (`kever.ndigers`, `db.states`, `Diger(ser=..., code=...)`).
- Type consistency: `ResourceClaim.identity` is the sha256 hex used by `Lease`; `ExecutionBudget.cancel` is the `Cancellation` the observers mark.
