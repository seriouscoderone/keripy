# -*- encoding: utf-8 -*-
"""
keri.cli.services.locking module

Cooperative advisory leases over the actual KERI store set (ADR-005 §3,
ADR-008 Decision A). A lease is a set of fcntl.flock locks on stable 0600
lockfiles inside a 0700 lock directory kept outside the stores. Lockfiles
are never unlinked or replaced; the same descriptor is held for the life
of the lease. Claims are acquired in canonical identity order so every
process orders the same way; exclusive (WRITE) uses LOCK_EX, shared (READ)
uses LOCK_SH, always LOCK_NB with a bounded retry until the lock deadline.

This is local coordination with no protocol meaning: it protects only
against programs that also take the lease.
"""
import errno
import fcntl
import hashlib
import json
import os
import stat
import time

from .types import AccessMode, ResourceClaim

_DOMAIN = b"kli-lock-v1\x00"
_DIR_MODE = 0o700
_FILE_MODE = 0o600
_RETRY = 0.05


class LeaseBusy(Exception):
    """Another holder prevented acquisition before the lock deadline."""


class LeaseCancelled(Exception):
    """The caller's cancellation observation was marked while waiting."""


class LeaseUnsafe(Exception):
    """The lock directory or a lockfile failed its ownership/type/mode
    checks, or the kernel refused the lock for a non-contention reason."""


def lock_identity(**fields):
    """sha256 hex of the canonical identity bytes for a resource. Fields are
    public path/name components only; order of keyword arguments is
    irrelevant because the encoding sorts keys."""
    for key, value in fields.items():
        if not isinstance(value, str):
            raise TypeError(f"{key} must be a string")
    canonical = json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(_DOMAIN + canonical).hexdigest()


def lock_root(head, alt):
    """Lock directory beside the stores of one head: <head>/keri/locks for
    the primary head, <head>/.keri/locks for the fallback head."""
    return os.path.join(head, ".keri" if alt else "keri", "locks")


def _check_dir(path):
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != _DIR_MODE:
        raise LeaseUnsafe("lock directory failed safety checks")


def _ensure_root(root):
    try:
        os.makedirs(root, mode=_DIR_MODE, exist_ok=False)
    except FileExistsError:
        pass
    except OSError:
        raise LeaseUnsafe("lock directory could not be created") from None
    try:
        _check_dir(root)
    except OSError:
        raise LeaseUnsafe("lock directory could not be inspected") from None


def _open_lockfile(root, identity):
    path = os.path.join(root, identity + ".lock")
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        fd = os.open(path, flags, _FILE_MODE)
    except OSError:
        raise LeaseUnsafe("lockfile could not be opened") from None
    try:
        st = os.fstat(fd)
        lst = os.lstat(path)
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid()
                or stat.S_IMODE(st.st_mode) != _FILE_MODE
                or (st.st_dev, st.st_ino) != (lst.st_dev, lst.st_ino)):
            raise LeaseUnsafe("lockfile failed safety checks")
    except OSError:
        os.close(fd)
        raise LeaseUnsafe("lockfile could not be inspected") from None
    except LeaseUnsafe:
        os.close(fd)
        raise
    return fd


class Lease:
    """Ordered multi-claim lease. Use as a context manager or call
    acquire()/release() explicitly. release() is idempotent."""

    def __init__(self, root, claims):
        if not isinstance(root, str) or not root:
            raise ValueError("root must be a nonempty path")
        merged = {}
        for claim in claims:
            if not isinstance(claim, ResourceClaim):
                raise TypeError("claims must be ResourceClaim instances")
            prior = merged.get(claim.identity)
            if prior is None or (prior.mode is AccessMode.READ and claim.mode is AccessMode.WRITE):
                merged[claim.identity] = claim
        self.root = root
        self.claims = tuple(merged[k] for k in sorted(merged, key=lambda k: k.encode("ascii")))
        self._fds = []          # (identity, fd) in acquisition order

    @property
    def held(self):
        return tuple(identity for identity, _ in self._fds)

    def acquire(self, *, deadline, once=False, cancel=None, now=time.monotonic, sleep=time.sleep):
        """Acquire every claim in order. deadline is an absolute monotonic
        time; once=True makes exactly one non-blocking attempt per claim.
        cancel is an optional Cancellation observation polled between
        attempts (LeaseCancelled). On any failure every lock already taken
        is released."""
        if self._fds:
            raise RuntimeError("lease already acquired")
        _ensure_root(self.root)
        try:
            for claim in self.claims:
                op = fcntl.LOCK_EX if claim.mode is AccessMode.WRITE else fcntl.LOCK_SH
                fd = _open_lockfile(self.root, claim.identity)
                try:
                    self._flock_until(fd, op | fcntl.LOCK_NB, deadline=deadline, once=once, cancel=cancel,
                                      now=now, sleep=sleep)
                except BaseException:
                    os.close(fd)
                    raise
                self._fds.append((claim.identity, fd))
        except BaseException:
            self.release()
            raise

    @staticmethod
    def _flock_until(fd, op, *, deadline, once, cancel, now, sleep):
        while True:
            if cancel is not None and cancel.requested:
                raise LeaseCancelled("cancelled while waiting for the lease")
            try:
                fcntl.flock(fd, op)
                return
            except OSError as ex:
                if ex.errno not in (errno.EWOULDBLOCK, errno.EAGAIN, errno.EACCES):
                    raise LeaseUnsafe("lock operation failed") from None
            if once:
                raise LeaseBusy("lease held elsewhere")
            remaining = deadline - now()
            if remaining <= 0:
                raise LeaseBusy("lease held elsewhere")
            sleep(min(_RETRY, remaining))

    def release(self):
        """Unlock and close every held descriptor in reverse order. The
        lockfiles stay in place for the next holder."""
        while self._fds:
            _, fd = self._fds.pop()
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(fd)
            except OSError:
                pass

    def __enter__(self):
        """Entering an unacquired lease makes one non-blocking attempt;
        callers wanting a bounded wait call acquire() first."""
        if not self._fds:
            self.acquire(deadline=time.monotonic(), once=True)
        return self

    def __exit__(self, *exc):
        self.release()
        return False
