# -*- encoding: utf-8 -*-
"""
tests.cli.common.test_locking module

W-6 (P2): cooperative writer/reader leases (ADR-005 §3, ADR-008 Decision A).
"""
import os
import signal
import stat
import subprocess
import sys
import time

import pytest

from keri.cli.services import locking
from keri.cli.services.types import AccessMode, ResourceClaim


def claim(identity, mode=AccessMode.WRITE, kind="ks", path="/scratch/x"):
    return ResourceClaim(kind=kind, path=path, mode=mode, identity=identity)


@pytest.fixture
def root(tmp_path):
    return str(tmp_path / "locks")


# ---------------------------------------------------------------------------
# identity and root
# ---------------------------------------------------------------------------

def test_lock_identity_is_canonical_and_order_independent():
    a = locking.lock_identity(kind="keystore", root="/r", base="b", name="n")
    b = locking.lock_identity(name="n", base="b", root="/r", kind="keystore")
    assert a == b and len(a) == 64 and all(c in "0123456789abcdef" for c in a)
    assert locking.lock_identity(kind="keystore", root="/r", base="", name="n") != a
    assert locking.lock_identity(kind="db", path="/r/keri/db/n") != a


def test_lock_root_selection():
    assert locking.lock_root("/usr/local/var", alt=False) == "/usr/local/var/keri/locks"
    assert locking.lock_root("/Users/me", alt=True) == "/Users/me/.keri/locks"


# ---------------------------------------------------------------------------
# acquisition
# ---------------------------------------------------------------------------

def test_lease_creates_protected_root_and_private_lockfile(root):
    with locking.Lease(root, (claim("a" * 64),)) as lease:
        assert lease.held == ("a" * 64,)
        st = os.lstat(root)
        assert stat.S_ISDIR(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o700
        fst = os.lstat(os.path.join(root, "a" * 64 + ".lock"))
        assert stat.S_ISREG(fst.st_mode) and stat.S_IMODE(fst.st_mode) == 0o600
    assert os.path.exists(os.path.join(root, "a" * 64 + ".lock"))  # never unlinked


def test_lease_acquires_in_identity_order_regardless_of_input(root):
    claims = (claim("c" * 64), claim("a" * 64), claim("b" * 64))
    with locking.Lease(root, claims) as lease:
        assert lease.held == ("a" * 64, "b" * 64, "c" * 64)
    with locking.Lease(root, tuple(reversed(claims))) as lease:
        assert lease.held == ("a" * 64, "b" * 64, "c" * 64)


def test_same_identity_exclusive_contends_in_process(root):
    sleeps = []
    first = locking.Lease(root, (claim("a" * 64),))
    first.acquire(deadline=time.monotonic() + 5)
    try:
        second = locking.Lease(root, (claim("a" * 64),))
        start = time.monotonic()
        with pytest.raises(locking.LeaseBusy):
            second.acquire(deadline=time.monotonic() + 0.3, sleep=lambda s: (sleeps.append(s), time.sleep(s)))
        assert time.monotonic() - start < 2.0
        assert sleeps and all(s <= 0.05 for s in sleeps)
        assert second.held == ()
    finally:
        first.release()
    with locking.Lease(root, (claim("a" * 64),)) as lease:
        assert lease.held == ("a" * 64,)


def test_shared_readers_coexist_but_exclude_writer(root):
    r1 = locking.Lease(root, (claim("a" * 64, AccessMode.READ),))
    r2 = locking.Lease(root, (claim("a" * 64, AccessMode.READ),))
    r1.acquire(deadline=time.monotonic() + 5)
    r2.acquire(deadline=time.monotonic() + 5)
    try:
        with pytest.raises(locking.LeaseBusy):
            locking.Lease(root, (claim("a" * 64),)).acquire(deadline=time.monotonic() + 0.2)
    finally:
        r1.release()
        r2.release()


def test_once_makes_exactly_one_attempt(root):
    first = locking.Lease(root, (claim("a" * 64),))
    first.acquire(deadline=time.monotonic() + 5)
    try:
        sleeps = []
        with pytest.raises(locking.LeaseBusy):
            locking.Lease(root, (claim("a" * 64),)).acquire(
                deadline=time.monotonic() + 5, once=True, sleep=sleeps.append)
        assert sleeps == []
    finally:
        first.release()


def test_partial_acquisition_releases_everything_on_failure(root):
    blocker = locking.Lease(root, (claim("b" * 64),))
    blocker.acquire(deadline=time.monotonic() + 5)
    try:
        lease = locking.Lease(root, (claim("a" * 64), claim("b" * 64)))
        with pytest.raises(locking.LeaseBusy):
            lease.acquire(deadline=time.monotonic() + 0.2)
        assert lease.held == ()
        # "a" must be free again
        with locking.Lease(root, (claim("a" * 64),)):
            pass
    finally:
        blocker.release()


def test_injected_failure_after_first_claim_releases_first(root, monkeypatch):
    import fcntl
    real_flock = fcntl.flock
    calls = []

    def flaky(fd, op):
        calls.append(op)
        if len(calls) == 2:
            raise OSError(5, "injected")
        return real_flock(fd, op)
    monkeypatch.setattr(locking.fcntl, "flock", flaky)
    lease = locking.Lease(root, (claim("a" * 64), claim("b" * 64)))
    with pytest.raises(locking.LeaseUnsafe):
        lease.acquire(deadline=time.monotonic() + 1)
    assert lease.held == ()
    monkeypatch.setattr(locking.fcntl, "flock", real_flock)
    with locking.Lease(root, (claim("a" * 64),)):
        pass


def test_symlinked_or_loose_lockfile_is_unsafe(root, tmp_path):
    os.makedirs(root, mode=0o700)
    target = tmp_path / "elsewhere"
    target.write_text("")
    os.symlink(target, os.path.join(root, "a" * 64 + ".lock"))
    with pytest.raises(locking.LeaseUnsafe):
        locking.Lease(root, (claim("a" * 64),)).acquire(deadline=time.monotonic() + 1)
    loose = os.path.join(root, "b" * 64 + ".lock")
    with open(loose, "w"):
        pass
    os.chmod(loose, 0o644)
    with pytest.raises(locking.LeaseUnsafe):
        locking.Lease(root, (claim("b" * 64),)).acquire(deadline=time.monotonic() + 1)
    assert os.path.exists(loose)   # not repaired or unlinked


def test_loose_root_directory_is_unsafe(tmp_path):
    root = tmp_path / "locks"
    root.mkdir(mode=0o755)
    os.chmod(root, 0o755)
    with pytest.raises(locking.LeaseUnsafe):
        locking.Lease(str(root), (claim("a" * 64),)).acquire(deadline=time.monotonic() + 1)


def test_release_is_idempotent_and_context_manager_releases_on_error(root):
    lease = locking.Lease(root, (claim("a" * 64),))
    with pytest.raises(RuntimeError):
        with lease:
            raise RuntimeError("boom")
    assert lease.held == ()
    lease.release()
    lease.release()


# ---------------------------------------------------------------------------
# independent processes
# ---------------------------------------------------------------------------

HOLDER = r"""
import sys, time, os
from keri.cli.services import locking
from keri.cli.services.types import AccessMode, ResourceClaim
root, ident = sys.argv[1], sys.argv[2]
lease = locking.Lease(root, (ResourceClaim(kind="ks", path="/scratch/x", mode=AccessMode.WRITE, identity=ident),))
lease.acquire(deadline=time.monotonic() + 10)
sys.stdout.write("held\n"); sys.stdout.flush()
time.sleep(60)
"""


def _spawn_holder(root, ident):
    proc = subprocess.Popen([sys.executable, "-c", HOLDER, root, ident],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert proc.stdout.readline().strip() == "held"
    return proc


def test_contention_across_processes_and_reuse_after_holder_death(root):
    ident = "d" * 64
    proc = _spawn_holder(root, ident)
    try:
        start = time.monotonic()
        with pytest.raises(locking.LeaseBusy):
            locking.Lease(root, (claim(ident),)).acquire(deadline=time.monotonic() + 0.5)
        assert 0.4 < time.monotonic() - start < 3.0
        path = os.path.join(root, ident + ".lock")
        inode = os.lstat(path).st_ino
    finally:
        proc.send_signal(signal.SIGKILL)
        proc.wait(timeout=10)
    with locking.Lease(root, (claim(ident),)) as lease:
        assert lease.held == (ident,)
    assert os.lstat(path).st_ino == inode   # same inode: the lockfile was reused, never replaced


def test_disjoint_identities_do_not_contend_across_processes(root):
    proc = _spawn_holder(root, "e" * 64)
    try:
        with locking.Lease(root, (claim("f" * 64),)) as lease:
            assert lease.held == ("f" * 64,)
    finally:
        proc.send_signal(signal.SIGKILL)
        proc.wait(timeout=10)


# ---------------------------------------------------------------------------
# Adapter section (Task 8): keri.cli.common.locking.acquire_lease
# ---------------------------------------------------------------------------

from keri.cli.common import errors
from keri.cli.common import locking as clocking
from keri.cli.common import runtime as cruntime
from keri.cli.services.types import Cancellation


def profile(root, identity="c" * 64):
    return cruntime.DispatchProfile(path=("x",), mode="write",
                                    claims=(claim(identity, path=os.path.join(root, "x")),), lock_root=root)


def test_acquire_lease_returns_held_lease(root):
    flags = cruntime.parse_runtime_flags(["x"], {})
    lease = clocking.acquire_lease(profile(root), budget=cruntime.start_budget(flags), lock_timeout=None)
    try:
        assert lease.held
    finally:
        lease.release()


def test_acquire_lease_contention_is_keystore_busy_within_lock_deadline(root):
    ident = "d" * 64
    holder = locking.Lease(root, (claim(ident, path=os.path.join(root, "x")),))
    holder.acquire(deadline=time.monotonic() + 5)
    try:
        flags = cruntime.parse_runtime_flags(["x", "--lock-timeout", "0.3"], {})
        start = time.monotonic()
        with pytest.raises(errors.KliError) as info:
            clocking.acquire_lease(profile(root, ident), budget=cruntime.start_budget(flags),
                                   lock_timeout=flags.lock_timeout)
        assert time.monotonic() - start < 2.0
    finally:
        holder.release()
    assert info.value.code == "KEYSTORE_BUSY" and info.value.exit_code == 6 and info.value.retryable


def test_acquire_lease_zero_lock_timeout_is_one_attempt(root, monkeypatch):
    ident = "e" * 64
    holder = locking.Lease(root, (claim(ident, path=os.path.join(root, "x")),))
    holder.acquire(deadline=time.monotonic() + 5)
    sleeps = []
    monkeypatch.setattr(locking.time, "sleep", lambda s: sleeps.append(s))
    try:
        with pytest.raises(errors.KliError) as info:
            clocking.acquire_lease(profile(root, ident), budget=cruntime.start_budget(
                cruntime.parse_runtime_flags(["x"], {})), lock_timeout=0)
    finally:
        holder.release()
    assert info.value.code == "KEYSTORE_BUSY" and sleeps == []


def test_acquire_lease_unsafe_root_is_auth_error(root, tmp_path):
    bad = str(tmp_path / "file")
    with open(bad, "w") as f:
        f.write("x")
    with pytest.raises(errors.KliError) as info:
        clocking.acquire_lease(profile(bad), budget=cruntime.start_budget(cruntime.parse_runtime_flags(["x"], {})),
                               lock_timeout=None)
    assert info.value.code == "LOCK_UNSAFE" and info.value.exit_code == 4


def test_acquire_lease_cancelled_wait_is_interrupted(root):
    ident = "f" * 64
    holder = locking.Lease(root, (claim(ident, path=os.path.join(root, "x")),))
    holder.acquire(deadline=time.monotonic() + 5)
    budget = cruntime.start_budget(cruntime.parse_runtime_flags(["x"], {}))
    import threading
    threading.Timer(0.2, budget.cancel.mark).start()
    try:
        with pytest.raises(errors.KliError) as info:
            clocking.acquire_lease(profile(root, ident), budget=budget, lock_timeout=None)
    finally:
        holder.release()
    assert info.value.code == "INTERRUPTED" and info.value.exit_code == 130
