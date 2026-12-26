# -*- encoding: utf-8 -*-
"""
keri.cli.services.node_coordination module

ADR-011 Step (b2) Part 1 (P6-ADR011-step-b2.md at e09c8ea3): one owner and
one deadline for checking an existing, already provisioned node graph.

probe_existing validates its inputs and the caller's consent, recomputes the
node plan once, then owns everything with an effect: the frozen installation
lock root, the pinned R and R/run directories, R/run/node.lock at rank zero,
one installation Lease over the plan's WRITE claims (five for a witness,
four for a mailbox) at rank one, the
bounded R/run/node.json PID/generation record (starting, then draining, then
removal), the cleanup stack of closers registered by the caller's preflight
inspection, and the single terminal ServiceOutcome.

run_session (ADR-011 Wave C, P6-ADR011-step-c-and-daemon.md at 22ba121a,
"Continuous admission and setup") reuses the same private session for the
foreground node: identical validation, consent, lock order, claims, readonly
admission and cleanup custody, then hands the admitted session to one work
callable that keeps the same generation from starting publication through
drain. probe_existing is unchanged in behavior.

Private internal module. It never renders, exits, logs, installs a signal
handler, starts a thread, signals a recorded PID, opens a store itself or
returns a path, handle, capability or readiness claim. Checks against other
local processes are observational: they detect races, they do not prevent
them against programs that skip the locks.
"""
import errno
import fcntl
import json
import math
import os
import re
import secrets
import stat
import time

from ...kering import (ExactTargetChangedError, ExactTargetError, ExactTargetMissingError,
                       ExactTargetUnsafeError, ExactTargetVersionError)
from .locking import Lease, LeaseBusy, LeaseCancelled, LeaseUnsafe
from .node_planning import NodeAddress, NodePlan
from .node_planning import plan as _plan
from .types import ExecutionBudget, Observation, ServiceFailure, ServiceOutcome

# Private seams. Tests replace these on this module only, never on os/fcntl.
_now = time.monotonic
_sleep = time.sleep
_flock = fcntl.flock
_write = os.write
_fsync = os.fsync
_rename = os.rename
_unlink = os.unlink
_listdir = os.listdir

_RETRY = 0.05                 # longest single sleep while waiting for a lock
_LOCK = "node.lock"
_META = "node.json"
_META_MAX = 4096
_FILE_MODE = 0o600
_DIR_MODE = 0o700
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_GENERATION = re.compile(r"[0-9a-f]{32}")
_STATES = ("starting", "ready", "draining", "stopped")
_FIELDS = frozenset(("schema_version", "pid", "generation", "state"))
# Wave D PID v2 (P6 22ba121a "Identity, metadata and cooperative control"):
# only the detached child publishes it; foreground and b2 publish only v1.
_FIELDS_V2 = _FIELDS | frozenset(("start_time", "boot_id"))
_TOKEN = re.compile(r"[\x21-\x7e](?:[\x20-\x7e]{0,126}[\x21-\x7e])?")
_HEAD_MAX = 4096
_DENIED = (errno.EACCES, errno.EPERM)
_NOT_DIR = (errno.ELOOP, errno.ENOTDIR, errno.EACCES, errno.EPERM)

# The packet's error table: the only (kind, code) pairs a stop may carry.
_PAIRS = frozenset({
    ("invalid_input", "INVALID_ARGUMENT"),
    ("missing_resource", "INPUT_FILE_NOT_FOUND"),
    ("missing_resource", "KEYSTORE_NOT_FOUND"),
    ("authentication", "LOCK_UNSAFE"),
    ("authentication", "INVALID_PERMISSIONS"),
    ("invalid_state", "INVALID_STATE"),
    ("busy", "KEYSTORE_BUSY"),
    ("deadline", "OPERATION_TIMEOUT"),
    ("needs_input", "INPUT_REQUIRED"),
    ("needs_input", "CONFIRMATION_REQUIRED"),
    ("interrupted", "INTERRUPTED"),
    ("internal", "INTERNAL_ERROR"),
    ("internal", "CLEANUP_FAILED"),
})

_INVALID_INPUT = ("invalid_input", "INVALID_ARGUMENT")
_NO_CONSENT = ("needs_input", "CONFIRMATION_REQUIRED")
_MISSING = ("missing_resource", "KEYSTORE_NOT_FOUND")
_UNSAFE_PATH = ("authentication", "INVALID_PERMISSIONS")
_UNSAFE_LOCK = ("authentication", "LOCK_UNSAFE")
_CHANGED = ("invalid_state", "INVALID_STATE")
_BUSY = ("busy", "KEYSTORE_BUSY")
_DEADLINE = ("deadline", "OPERATION_TIMEOUT")
_INTERRUPTED = ("interrupted", "INTERRUPTED")
_INTERNAL = ("internal", "INTERNAL_ERROR")
_CLEANUP = ("internal", "CLEANUP_FAILED")

# The continuous node (run_session) adds only existing public pairs: an
# unsupported role, failed keystore authentication, an existing ready file and
# a failed ready publication.
_RUN_PAIRS = _PAIRS | frozenset({
    ("invalid_input", "UNSUPPORTED_CAPABILITY"),
    ("authentication", "KEYSTORE_AUTH_FAILED"),
    ("invalid_state", "DESTINATION_EXISTS"),
    ("internal", "PUBLICATION_FAILED"),
})


class _Stop(Exception):
    """Private terminal stop carrying one fixed (kind, code) pair from the
    packet table and whether the raiser already observed a cleanup failure.
    It never carries exception text, paths or caller details."""

    def __init__(self, pair, cleanup_failed=False):
        super().__init__(*pair)
        self.kind, self.code = pair
        self.cleanup_failed = cleanup_failed


class _ObservedLease(Lease):
    """Installation Lease whose every release result is recorded before it is
    forwarded unchanged, including the release that Lease.acquire performs
    and discards when a partial acquisition unwinds."""

    def release(self):
        evidence = vars(self).setdefault("evidence", [])
        try:
            result = super().release()
        except BaseException as exc:
            evidence.append(exc)
            raise
        evidence.append(result)
        return result


def _observation(local="unchanged", cleanup="complete", network="not-started"):
    return Observation(local=local, network=network, cleanup=cleanup, stage="bootstrap",
                       aid=None, sn=None, said=None)


def _refused(pair, local="unchanged", cleanup="complete", network="not-started"):
    return ServiceOutcome(value=None, failure=ServiceFailure(kind=pair[0], code=pair[1]),
                          observation=_observation(local, cleanup, network))


def _valid_timeout(value):
    if value is None:
        return True
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return math.isfinite(value) and value >= 0


def _trusted(st):
    """An ancestor: a directory owned by root or the euid, no group/other write."""
    return (stat.S_ISDIR(st.st_mode) and st.st_uid in (0, os.geteuid())
            and not st.st_mode & (stat.S_IWGRP | stat.S_IWOTH))


def _owned(st):
    """R and below: a directory owned by the euid with mode exactly 0700."""
    return stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == _DIR_MODE


def _private_file(st):
    """A coordination file: regular, euid owned, single link, mode 0600."""
    return (stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and st.st_nlink == 1
            and stat.S_IMODE(st.st_mode) == _FILE_MODE)


def _key(st):
    return st.st_dev, st.st_ino


def _close_all(fds):
    for fd in reversed(fds):
        try:
            os.close(fd)
        except OSError:
            pass


def _walk(path, *, owned_from, unsafe, missing, partial=False):
    """Open every directory of the absolute path from / relative to its parent
    descriptor (no-follow, close-on-exec), require the exact entry spelling in
    the parent listing, and check the rules: trusted before component index
    owned_from, owned 0700 from it (owned_from None: trusted throughout).

    Returns (fds, keys). With partial=True a missing component ends the walk
    and the existing prefix is returned. Raises _Stop(unsafe) for an unsafe
    entry or an alias, _Stop(missing) for a missing one, and an unrelated
    error such as EIO as internal."""
    parts = [p for p in path.split("/") if p]
    fds = []
    try:
        try:
            fd = os.open("/", _DIR_FLAGS)
        except OSError as ex:
            raise _Stop(unsafe if ex.errno in _DENIED else _INTERNAL) from None
        fds.append(fd)
        st = os.fstat(fd)
        if not _trusted(st):
            raise _Stop(unsafe)
        keys = [_key(st)]
        for index, name in enumerate(parts):
            try:
                names = _listdir(fd)
            except OSError as ex:
                raise _Stop(unsafe if ex.errno in _DENIED else _INTERNAL) from None
            if name not in names:
                folded = name.casefold()
                if any(n.casefold() == folded for n in names):
                    raise _Stop(unsafe)            # a case or folding alias of the planned spelling
                if partial:
                    return fds, keys
                raise _Stop(missing)
            try:
                fd = os.open(name, _DIR_FLAGS, dir_fd=fd)
            except FileNotFoundError:
                if partial:
                    return fds, keys
                raise _Stop(missing) from None
            except OSError as ex:                 # symlink, non-directory or denied; EIO is internal
                raise _Stop(unsafe if ex.errno in _NOT_DIR else _INTERNAL) from None
            fds.append(fd)
            st = os.fstat(fd)
            owned = owned_from is not None and index >= owned_from
            if not (_owned(st) if owned else _trusted(st)):
                raise _Stop(unsafe)
            keys.append(_key(st))
        return fds, keys
    except BaseException:
        _close_all(fds)
        raise


def _parse(data):
    """The closed node.json record, or _Stop(invalid_state) for anything else."""
    if len(data) > _META_MAX:
        raise _Stop(_CHANGED)

    def pairs(items):
        record = {}
        for key, value in items:
            if key in record:
                raise ValueError("duplicate key")
            record[key] = value
        return record

    def constant(_name):
        raise ValueError("non-finite constant")

    try:
        record = json.loads(data.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise _Stop(_CHANGED) from None
    if type(record) is not dict or set(record) not in (_FIELDS, _FIELDS_V2):
        raise _Stop(_CHANGED)
    pid, generation, state = record["pid"], record["generation"], record["state"]
    version = "1" if set(record) == _FIELDS else "2"
    if version == "2" and not (_token(record["start_time"]) and _token(record["boot_id"])):
        raise _Stop(_CHANGED)
    if (type(record["schema_version"]) is not str or record["schema_version"] != version
            or type(pid) is not int or pid <= 0
            or type(generation) is not str or not _GENERATION.fullmatch(generation)
            or type(state) is not str or state not in _STATES):
        raise _Stop(_CHANGED)
    return record


def _token(value):
    """A PID v2 identity token: 1-128 printable ASCII, no surrounding space."""
    return type(value) is str and len(value) <= 128 and _TOKEN.fullmatch(value) is not None


def _read_meta(run_fd):
    """(key, record) of the present node.json, or None when absent. Unsafe
    kind, owner, mode or link count refuses as unsafe; a record that is not
    one of the closed shapes refuses as invalid state."""
    try:
        entry = os.stat(_META, dir_fd=run_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    except OSError:
        raise _Stop(_UNSAFE_PATH) from None
    if not _private_file(entry):
        raise _Stop(_UNSAFE_PATH)
    try:
        fd = os.open(_META, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=run_fd)
    except OSError:
        raise _Stop(_UNSAFE_PATH) from None
    try:
        st = os.fstat(fd)
        if _key(st) != _key(entry) or not _private_file(st):
            raise _Stop(_CHANGED)
        data = b""
        while len(data) <= _META_MAX:
            chunk = os.read(fd, _META_MAX + 1 - len(data))
            if not chunk:
                break
            data += chunk
    finally:
        os.close(fd)
    return _key(entry), _parse(data)


class _Run:
    """State of one invocation. Built after validation and consent, used once."""

    def __init__(self, nplan, budget, select_root, lock_timeout_s, pairs=_PAIRS, identity=None, role="witness"):
        self.role = role              # the independently requested role (W-97 P7-M1 S.2)
        self.pairs = pairs
        self.identity = identity      # (start_time, boot_id): the detached child publishes PID v2
        self.plan = nplan
        self.budget = budget
        self.select_root = select_root
        self.lock_timeout_s = lock_timeout_s
        self.root = None
        self.inspection = None
        self.closers = []            # registered zero-argument closers, in registration order
        self.retained = []           # closers whose close failed or was uncertain: never reused
        self.node_fds, self.node_keys = [], []
        self.root_fds, self.root_keys = [], []
        self.lockfile_keys = ()
        self.node_fd = None
        self.node_key = None
        self.node_locked = False
        self.lease = None
        self.generation = secrets.token_hex(16)
        self.published = None        # (dev, ino) of the node.json this run owns
        self.temps = []              # (name, dev, ino) of this run's temporaries
        self.seq = 0
        self.created = False         # a lasting change: an entry created or a stale record replaced
        self.uncertain = False       # possible native effects or uncertain publication
        self.cleanup_failed = False
        self.cleanup_unknown = False
        self.finished = False
        self.state = None            # the last node.json state this run published
        self.hold = False            # unresolved active owners: keep custody until process teardown
        self.network = "not-started"

    # -- callbacks handed to the preflight inspection ----------------------

    def register(self, close):
        """Record a zero-argument closer immediately. Returns None."""
        if self.finished or not callable(close):
            raise _Stop(_INTERNAL)
        self.closers.append(close)
        return None

    def refuse(self, kind, code, *, cleanup_failed=False):
        """Never returns: raises the private stop for a table pair."""
        if (kind, code) not in self.pairs or type(cleanup_failed) is not bool:
            raise _Stop(_INTERNAL, cleanup_failed=cleanup_failed is True)
        raise _Stop((kind, code), cleanup_failed=cleanup_failed)

    # -- time and stop ------------------------------------------------------

    def check(self):
        """Outside the lock phase: cancellation, then startup expiry."""
        if self.budget.cancel.requested:
            raise _Stop(_INTERRUPTED)
        if _now() >= self.budget.deadline:
            raise _Stop(_DEADLINE)

    def check_wait(self, limit):
        """Inside the lock phase every expiry is waiting exhaustion."""
        if self.budget.cancel.requested:
            raise _Stop(_INTERRUPTED)
        if _now() >= limit:
            raise _Stop(_BUSY)

    # -- the whole admission, in order ---------------------------------------

    def body(self, preflight, guard=None):
        self.pin_plan()
        self.check()
        self.root = self.choose_root()
        self.check()
        inspection = preflight(self.plan, register=self.register, refuse=self.refuse)
        if not (callable(getattr(inspection, "recheck", None)) and callable(getattr(inspection, "open_one", None))):
            raise _Stop(_INTERNAL)
        self.inspection = inspection
        self.check()
        self.pin_node()
        self.check_overlap()
        self.check_root_parent()
        self.check()
        self.lock()
        self.pin_root()
        self.check_fence()            # under rank zero, before PID publication (P8-P §B)
        self.checkpoint()
        self.check()
        self.publish("starting")
        self.checkpoint()
        if guard is not None:
            guard(self)               # under every lock, before any store opens
            self.checkpoint()
        for kind, _path in self.plan.targets:
            self.check()
            self.checkpoint()
            self.uncertain = True     # the native open may create or change lock.mdb
            if self.inspection.open_one(kind) is not None:
                raise _Stop(_INTERNAL)
            self.checkpoint()
        self.check()
        self.checkpoint()

    def pin_plan(self):
        """Before preflight and the lease: the complete plan, recomputed, is
        exactly the one for the independently requested role."""
        try:
            fresh = _plan(self.plan.address, role=self.role)
        except (TypeError, ValueError):
            raise _Stop(_INTERNAL) from None
        if type(self.plan) is not NodePlan or self.plan.role != self.role or fresh != self.plan:
            raise _Stop(_INTERNAL)

    # -- installation lock root ----------------------------------------------

    def choose_root(self):
        root = self.select_root()
        if type(root) is not str:
            raise _Stop(_INTERNAL)
        if not root.startswith("/") or root == "/" or os.path.realpath(root) != root:
            raise _Stop(_UNSAFE_LOCK)
        return root

    def check_overlap(self):
        head, root = self.plan.address.head_dir, self.root
        if root == head or root.startswith(head + "/") or head.startswith(root + "/"):
            raise _Stop(_UNSAFE_LOCK)

    def check_root_parent(self):
        """Trusted installation ancestors before the Lease may create anything."""
        fds, _keys = _walk(self.root, owned_from=None, unsafe=_UNSAFE_LOCK, missing=_UNSAFE_LOCK, partial=True)
        _close_all(fds)

    def pin_root(self):
        """After acquisition: the whole lock root chain, the root itself 0700 and
        every claim's lockfile private, single-link and stable."""
        fds, keys = _walk(self.root, owned_from=None, unsafe=_UNSAFE_LOCK, missing=_UNSAFE_LOCK)
        self.root_fds, self.root_keys = fds, keys
        st = os.fstat(fds[-1])
        if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != _DIR_MODE:
            raise _Stop(_UNSAFE_LOCK)
        self.lockfile_keys = self.lockfiles(_UNSAFE_LOCK)

    def lockfiles(self, pair):
        keys = []
        for claim in self.plan.claims:
            try:
                st = os.stat(claim.identity + ".lock", dir_fd=self.root_fds[-1], follow_symlinks=False)
            except OSError:
                raise _Stop(pair) from None
            if not _private_file(st):
                raise _Stop(pair)
            keys.append(_key(st))
        return tuple(keys)

    # -- R and R/run ---------------------------------------------------------

    def pin_node(self):
        owned_from = len([p for p in self.plan.address.head_dir.split("/") if p]) - 1
        self.node_fds, self.node_keys = _walk(self.plan.run_dir, owned_from=owned_from,
                                              unsafe=_UNSAFE_PATH, missing=_MISSING)

    @property
    def run_fd(self):
        return self.node_fds[-1]

    # -- rank zero and rank one ----------------------------------------------

    def lock(self):
        start = _now()
        timeout = self.lock_timeout_s
        deadline = self.budget.deadline if timeout is None else min(self.budget.deadline, start + timeout)
        once = timeout == 0
        limit = self.budget.deadline if once else deadline     # zero wait: one pass, still bounded by startup
        self.open_node_lock()
        self.flock_node(deadline, once, limit)
        self.check_wait(limit)                                  # no late grant
        self.verify_node_lock(_UNSAFE_LOCK)                     # unchanged across flock
        self.lease = lease = _ObservedLease(self.root, self.plan.claims)
        before = self.coordination_entries()
        try:
            lease.acquire(deadline=deadline, once=once, cancel=self.budget.cancel,
                          now=lambda: _now(), sleep=lambda s: _sleep(min(s, _RETRY)))
        except LeaseBusy:
            raise _Stop(_BUSY) from None
        except LeaseCancelled:
            raise _Stop(_INTERRUPTED) from None
        except LeaseUnsafe:
            raise _Stop(_UNSAFE_LOCK) from None
        finally:
            if self.coordination_entries() != before:
                self.created = True
        self.check_wait(limit)                                  # no late grant
        if lease.held != tuple(claim.identity for claim in self.plan.claims):
            raise _Stop(_INTERNAL)

    def coordination_entries(self):
        names = [self.root] + [os.path.join(self.root, c.identity + ".lock") for c in self.plan.claims]
        return tuple(os.path.lexists(name) for name in names)

    def open_node_lock(self):
        flags = os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
        try:
            fd = os.open(_LOCK, flags | os.O_CREAT | os.O_EXCL, _FILE_MODE, dir_fd=self.run_fd)
            self.created = True
        except FileExistsError:
            try:
                fd = os.open(_LOCK, flags, dir_fd=self.run_fd)
            except OSError:
                raise _Stop(_UNSAFE_LOCK) from None
        except OSError:
            raise _Stop(_UNSAFE_LOCK) from None
        self.node_fd = fd
        st = os.fstat(fd)
        self.node_key = _key(st)
        self.verify_node_lock(_UNSAFE_LOCK)

    def flock_node(self, deadline, once, limit):
        while True:
            self.check_wait(limit)
            try:
                _flock(self.node_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self.node_locked = True
                return
            except OSError as ex:
                if ex.errno not in (errno.EWOULDBLOCK, errno.EAGAIN, errno.EACCES):
                    raise _Stop(_UNSAFE_LOCK) from None
            if once:
                raise _Stop(_BUSY)
            remaining = deadline - _now()
            if remaining <= 0:
                raise _Stop(_BUSY)
            _sleep(min(_RETRY, remaining))

    def verify_node_lock(self, pair):
        try:
            st = os.fstat(self.node_fd)
            entry = os.stat(_LOCK, dir_fd=self.run_fd, follow_symlinks=False)
        except OSError:
            raise _Stop(pair) from None
        if not _private_file(st) or _key(st) != self.node_key or _key(entry) != self.node_key:
            raise _Stop(pair)

    # -- checkpoints ----------------------------------------------------------

    def check_fence(self):
        """W-127 · P8-P §B: any presence of R/run/.custody-v1 or its staging
        name, whatever its kind or content, refuses invalid_state. Only ever
        read under the held node lock through the retained run descriptor;
        never removed, repaired or retried."""
        from .node_custody import fenced          # lazy: node_custody builds on this module
        if fenced(self.run_fd):
            raise _Stop(_CHANGED)

    def checkpoint(self):
        """Under all locks: retained descriptors, fresh walks, root selection,
        lock identities and our record, the custody fence, then the
        inspection's own recheck."""
        try:
            self.verify_retained()
        except OSError as ex:
            raise _Stop(_CHANGED if ex.errno in (errno.ENOENT,) + _NOT_DIR else _INTERNAL) from None
        if self.node_locked:
            self.check_fence()
        if self.select_root() != self.root:
            raise _Stop(_CHANGED)
        if self.inspection.recheck() is not None:
            raise _Stop(_INTERNAL)

    def verify_retained(self):
        fds, keys = _walk(self.plan.run_dir, owned_from=len(self.node_keys) - 3,
                          unsafe=_CHANGED, missing=_CHANGED)
        _close_all(fds)
        if keys != self.node_keys or [_key(os.fstat(fd)) for fd in self.node_fds] != self.node_keys:
            raise _Stop(_CHANGED)
        if self.root_fds:
            fds, keys = _walk(self.root, owned_from=None, unsafe=_CHANGED, missing=_CHANGED)
            _close_all(fds)
            st = os.fstat(self.root_fds[-1])
            if (keys != self.root_keys or _key(st) != self.root_keys[-1]
                    or stat.S_IMODE(st.st_mode) != _DIR_MODE or self.lockfiles(_CHANGED) != self.lockfile_keys):
                raise _Stop(_CHANGED)
        if self.node_fd is not None:
            self.verify_node_lock(_CHANGED)
        if self.published is not None and self.meta_key() != self.published:
            raise _Stop(_CHANGED)

    def drifted(self):
        """Fresh inspection after a failure, so an observed change outranks
        missing or unsafe. Never replaces the primary failure otherwise."""
        if self.node_keys:
            try:
                self.verify_retained()
                if self.select_root() != self.root:
                    return True
            except _Stop as stop:
                return (stop.kind, stop.code) == _CHANGED
            except OSError as ex:
                return ex.errno in (errno.ENOENT,) + _NOT_DIR
            except Exception:  # noqa: BLE001 - the primary failure stands
                return False
        if self.inspection is not None:
            try:
                self.inspection.recheck()
            except _Stop as stop:
                return (stop.kind, stop.code) == _CHANGED
            except Exception:  # noqa: BLE001 - the primary failure stands
                return False
        return False

    # -- node.json -------------------------------------------------------------

    def meta_key(self):
        try:
            return _key(os.stat(_META, dir_fd=self.run_fd, follow_symlinks=False))
        except FileNotFoundError:
            return None

    def read_meta(self):
        """(key, record) of the present node.json, or None when absent."""
        return _read_meta(self.run_fd)

    def publish(self, state):
        """Write the closed record to a fresh exclusive temporary, sync it,
        verify it, recheck the lock and the prior entry, atomically replace
        node.json and sync the directory."""
        prior = self.read_meta()
        if state == "starting":
            expect = None if prior is None else prior[0]          # a stale record under our held lock
        else:
            if prior is None or prior[0] != self.published or prior[1]["generation"] != self.generation:
                raise _Stop(_CHANGED)                              # not ours any more: preserve it
            expect = self.published
        record = {"schema_version": "1", "pid": os.getpid(), "generation": self.generation, "state": state}
        if self.identity is not None:
            record.update(schema_version="2", start_time=self.identity[0], boot_id=self.identity[1])
        data = json.dumps(record, separators=(",", ":")).encode("utf-8")
        name = f".node.json.{self.generation}.{self.seq}.tmp"
        self.seq += 1
        self.uncertain = True
        try:
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, _FILE_MODE,
                         dir_fd=self.run_fd)
        except OSError:
            raise _Stop(_INTERNAL) from None
        try:
            st = os.fstat(fd)
            temp = (name, st.st_dev, st.st_ino)
            self.temps.append(temp)
            view = memoryview(data)
            while view:
                written = _write(fd, view)
                if not isinstance(written, int) or written <= 0:
                    raise OSError(errno.EIO, "write made no progress")
                view = view[written:]
            _fsync(fd)
            st = os.fstat(fd)
            entry = os.stat(name, dir_fd=self.run_fd, follow_symlinks=False)
            if not _private_file(st) or st.st_size != len(data) or _key(entry) != _key(st):
                raise _Stop(_CHANGED)
            self.verify_node_lock(_CHANGED)
            if self.meta_key() != expect:
                raise _Stop(_CHANGED)
            _rename(name, _META, src_dir_fd=self.run_fd, dst_dir_fd=self.run_fd)
            self.temps.remove(temp)
            self.published = _key(st)
            self.state = state
            if state == "starting" and expect is not None:
                self.created = True       # the verified stale record is gone for good (architect #3831)
        finally:
            os.close(fd)
        _fsync(self.run_fd)
        if state == "starting":
            self.uncertain = False

    def remove_meta(self):
        """Remove only the verified inode and generation this run published."""
        found = self.read_meta()
        if found is None or found[0] != self.published or found[1]["generation"] != self.generation:
            raise _Stop(_CHANGED)
        if self.meta_key() != self.published:
            raise _Stop(_CHANGED)
        _unlink(_META, dir_fd=self.run_fd)
        self.published = None
        _fsync(self.run_fd)

    def remove_temps(self):
        failed = False
        removed = False
        for temp in list(self.temps):
            name, dev, ino = temp
            try:
                st = os.stat(name, dir_fd=self.run_fd, follow_symlinks=False)
            except FileNotFoundError:
                self.temps.remove(temp)
                failed = True
                continue
            if (st.st_dev, st.st_ino) != (dev, ino):
                failed = True                      # replaced: preserve the unknown file
                continue
            _unlink(name, dir_fd=self.run_fd)
            self.temps.remove(temp)
            removed = True
        if removed:
            _fsync(self.run_fd)
        if failed:
            raise _Stop(_CLEANUP)

    # -- terminal custody --------------------------------------------------------

    def cleanup(self):
        """Draining, closers in reverse, record and temporaries, Lease release,
        node unlock and descriptors last. Every step is attempted; a
        termination exception is re-raised only after the last one."""
        pending = []

        def attempt(step):
            try:
                step()
            except Exception:  # noqa: BLE001 - observed failure, keep going
                self.cleanup_failed = True
            except BaseException as exc:  # noqa: BLE001 - finish custody first
                self.cleanup_failed = True
                pending.append(exc)

        if self.published is not None and self.state != "draining":
            attempt(lambda: self.publish("draining"))
        if self.hold:
            # Active owners could not be shown quiescent: stores, record, lease and
            # node lock stay held until process teardown, never a clean result.
            self.cleanup_failed = True
            self.finished = True
            if pending:
                raise pending[0]
            return
        for close in reversed(self.closers):
            def step(close=close):
                try:
                    result = close()
                except BaseException:
                    self.retained.append(close)
                    raise
                if result is not None:
                    self.retained.append(close)
                    self.cleanup_unknown = True
            attempt(step)
        if self.published is not None:
            attempt(self.remove_meta)
        if self.temps:
            attempt(self.remove_temps)
        if self.lease is not None:
            attempt(self.lease.release)
            for result in vars(self.lease).get("evidence", ()):
                if isinstance(result, BaseException) or result:
                    self.cleanup_failed = True
        if self.node_fd is not None:
            attempt(self.unlock_node)
        attempt(self.close_descriptors)
        self.finished = True
        if pending:
            raise pending[0]

    def unlock_node(self):
        """Verify the lock entry is still our inode, then unlock and close it
        whatever the verification found. The lockfile itself is never touched."""
        fd = self.node_fd
        try:
            self.verify_node_lock(_CHANGED)
        finally:
            self.node_fd = None
            try:
                if self.node_locked:
                    self.node_locked = False
                    _flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def close_descriptors(self):
        fds = self.root_fds + self.node_fds
        self.root_fds, self.node_fds = [], []
        failed = False
        for fd in reversed(fds):
            try:
                os.close(fd)
            except OSError:
                failed = True
        if failed:
            raise _Stop(_CLEANUP)

    # -- classification and the outcome -------------------------------------------

    def classify(self, exc):
        cleanup = bool(getattr(exc, "cleanupFailed", False)) if isinstance(exc, ExactTargetError) else False
        if isinstance(exc, (ExactTargetChangedError, ExactTargetVersionError)):
            pair = _CHANGED
        elif isinstance(exc, ExactTargetUnsafeError):
            pair = _UNSAFE_PATH
        elif isinstance(exc, ExactTargetMissingError):
            pair = _MISSING
        elif isinstance(exc, LeaseUnsafe):
            pair = _UNSAFE_LOCK
        else:
            pair = _INTERNAL
        return _Stop(pair, cleanup_failed=cleanup)

    def execute(self, preflight, work=None, guard=None):
        stop = None
        value = None
        try:
            try:
                self.body(preflight, guard)
                if work is not None:
                    value = work(self)
            except _Stop as caught:
                stop = caught
            except Exception as exc:  # noqa: BLE001 - mapped by type, no text kept
                stop = self.classify(exc)
            if stop is not None:
                if stop.cleanup_failed:
                    self.cleanup_failed = True
                if stop.kind == "missing_resource" or (stop.kind, stop.code) == _UNSAFE_PATH:
                    if self.drifted():
                        stop = _Stop(_CHANGED)
        finally:
            self.cleanup()
        return self.outcome(stop, value, work is not None)

    def outcome(self, stop, value=None, continuous=False):
        if self.cleanup_failed:
            cleanup = "failed"
        elif self.cleanup_unknown or self.retained:
            cleanup = "unknown"
        else:
            cleanup = "complete"
        if self.created or self.published is not None or self.temps:
            local = "changed"
        elif self.uncertain:
            local = "unknown"
        else:
            local = "unchanged"
        if stop is None:
            if cleanup == "complete":
                if not continuous:
                    value = {"checked": True}
                return ServiceOutcome(value=value, failure=None,
                                      observation=_observation(local, cleanup, self.network))
            stop = _Stop(_CLEANUP)
        return _refused((stop.kind, stop.code), local, cleanup, self.network)


def role_fits(address, role):
    """False only when a NodeAddress cannot serve a role it names (a mailbox
    or a watcher with TCP, W-97 P7-M1 S.1, W-118 P7-W1 N.2): the caller
    refuses invalid_input before any consent, secret or I/O. Anything else is
    left to the session's own validation. Pure: no I/O."""
    if type(address) is not NodeAddress or type(role) is not str:
        return True
    try:
        _plan(address, role=role)
    except (TypeError, ValueError):
        return False
    return True


def probe_existing(address, *, authorized, budget, select_root, preflight, lock_timeout_s=None, role="witness"):
    """Check one existing node graph under its node lock and installation
    lease, then release everything. Returns a ServiceOutcome whose value is
    exactly {"checked": True} on success, otherwise a fixed failure pair.
    Nothing is invoked and no I/O happens before validation and consent.
    role selects the planned kinds from the closed table (witness default)."""
    nplan = _admissible(address, authorized, budget, select_root, preflight, lock_timeout_s, role)
    if isinstance(nplan, ServiceOutcome):
        return nplan
    return _Run(nplan, budget, select_root, lock_timeout_s, role=role).execute(preflight)


def _admissible(address, authorized, budget, select_root, preflight, lock_timeout_s, role):
    """The plan for role, or the refusal ServiceOutcome: nothing is invoked
    and no I/O happens before validation and consent."""
    if (type(budget) is not ExecutionBudget or not callable(select_root) or not callable(preflight)
            or not _valid_timeout(lock_timeout_s)):
        return _refused(_INVALID_INPUT)
    try:
        nplan = _plan(address, role=role)
    except (TypeError, ValueError):
        return _refused(_INVALID_INPUT)
    if authorized is not True:
        return _refused(_NO_CONSENT)
    if budget.cancel.requested:
        return _refused(_INTERRUPTED)
    if _now() >= budget.deadline:
        return _refused(_DEADLINE)
    return nplan


def run_session(address, *, authorized, budget, select_root, preflight, work, guard=None, lock_timeout_s=None,
                identity=None, role="witness"):
    """Admit one existing node graph exactly as probe_existing does, then call
    work(session) under the same locks, claims and generation. work returns the
    success value (a mapping, or None) or raises through session.refuse. The
    session releases nothing until work returns, unless work set session.hold,
    which keeps every custody until process teardown and is never a clean
    result. guard(session), when given, runs under every lock after the
    starting record and before the first store opens. Returns the single
    terminal ServiceOutcome. identity, given only by the detached child
    (Wave D), is its frozen (start_time, boot_id): the record is then PID v2.
    role selects the planned kinds (W-97 P7-M1 S.2); the plan is pinned to it
    again before preflight and the lease."""
    if not callable(work) or not (guard is None or callable(guard)):
        return _refused(_INVALID_INPUT)
    if identity is not None and not (type(identity) is tuple and len(identity) == 2
                                     and all(_token(t) for t in identity)):
        return _refused(_INVALID_INPUT)
    nplan = _admissible(address, authorized, budget, select_root, preflight, lock_timeout_s, role)
    if isinstance(nplan, ServiceOutcome):
        return nplan
    return _Run(nplan, budget, select_root, lock_timeout_s, pairs=_RUN_PAIRS,
                identity=identity, role=role).execute(preflight, work, guard)


# ---------------------------------------------------------------------------
# Wave D: a store-free, claim-free view of R/run for status, stop and start
# ---------------------------------------------------------------------------

class RunRefused(Exception):
    """inspect_run's typed refusal: .pair is a fixed (kind, code) pair."""

    def __init__(self, pair):
        super().__init__(pair[1])
        self.pair = pair


def _head_ok(head_dir):
    return (type(head_dir) is str and head_dir.startswith("/") and head_dir != "/" and len(head_dir) <= _HEAD_MAX
            and not any(ord(c) < 0x20 or ord(c) == 0x7f for c in head_dir)
            and os.path.normpath(head_dir) == head_dir and not head_dir.startswith("//"))


def _probe_lock(run_fd):
    """missing, free or busy: the existing stable node.lock probed shared and
    nonblocking, released immediately. Never creates it."""
    try:
        fd = os.open(_LOCK, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=run_fd)
    except FileNotFoundError:
        return "missing"
    except OSError:
        raise RunRefused(_UNSAFE_LOCK) from None
    try:
        st = os.fstat(fd)
        entry = os.stat(_LOCK, dir_fd=run_fd, follow_symlinks=False)
        if not _private_file(st) or _key(st) != _key(entry):
            raise RunRefused(_UNSAFE_LOCK)
        try:
            _flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except OSError as ex:
            if ex.errno in (errno.EWOULDBLOCK, errno.EAGAIN, errno.EACCES):
                return "busy"
            raise RunRefused(_UNSAFE_LOCK) from None
        _flock(fd, fcntl.LOCK_UN)
        return "free"
    except OSError:
        raise RunRefused(_UNSAFE_LOCK) from None
    finally:
        os.close(fd)


class RunView:
    """The pinned R/run descriptor chain plus one observation of the node lock,
    the node.json record and the entry names. Holds no lock."""

    def __init__(self, head_dir, fds, keys):
        self.head_dir = head_dir
        self.fds, self.keys = fds, keys
        self.lock = None             # missing, free or busy
        self.meta = None             # (key, record), None when absent, or "malformed"
        self.entries = ()

    @property
    def run_fd(self):
        return self.fds[-1]

    def refresh(self):
        self.lock = _probe_lock(self.run_fd)
        try:
            self.meta = _read_meta(self.run_fd)
        except _Stop as stop:
            if (stop.kind, stop.code) == _UNSAFE_PATH:
                raise RunRefused(_UNSAFE_PATH) from None
            self.meta = "malformed"
        self.entries = tuple(sorted(_listdir(self.run_fd)))
        return self

    def unchanged(self):
        """The path still names the retained directories."""
        try:
            fds, keys = _walk(self.head_dir + "/run", owned_from=len(self.keys) - 3, unsafe=_CHANGED,
                              missing=_CHANGED)
        except _Stop:
            return False
        _close_all(fds)
        return keys == self.keys and [_key(os.fstat(fd)) for fd in self.fds] == self.keys

    def close(self):
        fds, self.fds = self.fds, []
        _close_all(fds)


def inspect_run(head_dir):
    """Validate R/run under an explicit absolute head with the same safe walk
    as a run (no creation, no installation claims), then observe it once.
    Raises RunRefused for invalid, unsafe or missing paths."""
    if not _head_ok(head_dir):
        raise RunRefused(_INVALID_INPUT)
    owned_from = len([p for p in head_dir.split("/") if p]) - 1
    try:
        fds, keys = _walk(head_dir + "/run", owned_from=owned_from, unsafe=_UNSAFE_PATH, missing=_MISSING)
    except _Stop as stop:
        raise RunRefused((stop.kind, stop.code)) from None
    view = RunView(head_dir, fds, keys)
    try:
        return view.refresh()
    except BaseException:
        view.close()
        raise
