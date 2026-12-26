# -*- encoding: utf-8 -*-
"""
tests.cli.services.test_node_admission module

ADR-011 Step (b2) Part 2 (P6-ADR011-step-b2.md, e09c8ea3): node_admission's
preflight, recheck and open_one over disposable, already provisioned graphs.

Every graph lives in a fresh 0700 sandbox below a canonical private parent
whose ancestors are root/euid-owned without group or other write. The LMDBer
and Configer primary, alternate and temporary roots, and with them the
installation lock root, are redirected into the sandbox before anything is
built. The harness plays the coordinator: it holds the fixture node flock and
a real installation Lease, in that order, before any real open; it records
register() closers and runs them in reverse; refuse() raises a local Stop.
Legacy constructors and repair paths are poisoned, an audit-hook spy records
every path the code under test touches, and sandbox trees are compared by
inode, mode, size, mtime and content.
"""
import contextlib
import fcntl
import gc
import hashlib
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace

import lmdb
import pytest
from hio.base import filing

from keri import kering
from keri.acdc.regbasing import RegBaser
from keri.app import habbing
from keri.app.configing import Configer
from keri.app.keeping import Keeper
from keri.app.notifying import Noter
from keri.app.storing import Mailboxer
from keri.cli.common.runtime import installation_lock_root
from keri.cli.services import node_admission as na
from keri.cli.services.locking import Lease, lock_identity
from keri.cli.services.node_planning import NodeAddress, NodePlan, plan as make_plan
from keri.cli.services.types import AccessMode, ResourceClaim
from keri.db.basing import Baser
from keri.db.dbing import LMDBer
from keri.recording import HabitatRecord
from keri.vdr import eventing as vdr_eventing
from keri.vdr.eventing import Reger

KINDS = ("ks", "db", "cf", "reg", "mbx")
STORE_KINDS = ("ks", "db", "reg", "mbx")
CLASSES = {"ks": Keeper, "db": Baser, "reg": Reger, "mbx": Mailboxer}
STATE = ("invalid_state", "INVALID_STATE", False)
MISSING = ("missing_resource", "KEYSTORE_NOT_FOUND", False)
UNSAFE = ("authentication", "INVALID_PERMISSIONS", False)


class Stop(Exception):
    """The harness's private stop: what the coordinator's refuse raises."""


# ---------------------------------------------------------------- audit spy

_SPY = {"on": False, "events": []}
_MUTATING = {"os.mkdir", "os.rename", "os.remove", "os.rmdir", "os.chmod", "os.chown", "os.truncate",
             "os.utime", "os.link", "os.symlink", "shutil.rmtree", "shutil.copyfile", "shutil.move",
             "os.chflags", "os.lchmod", "os.lchown"}
_WATCHED = _MUTATING | {"open", "os.listdir", "os.scandir"}


def _audit(event, args):
    if _SPY["on"] and event in _WATCHED:
        _SPY["events"].append((event, args))


sys.addaudithook(_audit)


@contextlib.contextmanager
def spying():
    _SPY["events"] = []
    _SPY["on"] = True
    try:
        yield _SPY["events"]
    finally:
        _SPY["on"] = False


@contextlib.contextmanager
def unspied():
    was, _SPY["on"] = _SPY["on"], False
    try:
        yield
    finally:
        _SPY["on"] = was


def writes(events):
    """Mutating events and opens with any write or create intent."""
    bad = []
    for event, args in events:
        if event in _MUTATING:
            bad.append(event)
        elif event == "open":
            mode, flags = args[1], args[2]
            if isinstance(mode, str) and any(c in mode for c in "wax+"):
                bad.append(event)
            elif isinstance(flags, int) and flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC
                                                     | os.O_APPEND):
                bad.append(event)
    return bad


def touched(events):
    """Every path argument (absolute or dir_fd-relative) the events named."""
    out = set()
    for event, args in events:
        first = args[0] if args else None
        if isinstance(first, (str, bytes)):
            out.add(os.fsdecode(first))
    return out


# ---------------------------------------------------------------- sandbox


def _private_parent():
    candidates = []
    if sys.platform == "darwin":
        out = subprocess.run(["/usr/bin/getconf", "DARWIN_USER_TEMP_DIR"], capture_output=True, text=True)
        candidates.append(out.stdout.strip())
    candidates.append(os.environ.get("XDG_RUNTIME_DIR", ""))
    for candidate in filter(None, candidates):
        real = os.path.realpath(candidate)
        current, ok = "/", True
        for part in [""] + real.strip("/").split("/"):
            current = os.path.join(current, part) if part else "/"
            st = os.lstat(current)
            ok = ok and stat.S_ISDIR(st.st_mode) and st.st_uid in (0, os.geteuid()) \
                and not st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
        if ok:
            return real
    pytest.fail("no canonical private parent outside world-writable temp ancestors is available")


@pytest.fixture
def sandbox(monkeypatch):
    path = tempfile.mkdtemp(prefix="kli-w78-", dir=_private_parent())
    os.chmod(path, 0o700)
    roots = SimpleNamespace(root=path)
    for key in ("primary", "alt", "temp"):
        setattr(roots, key, os.path.join(path, key))
        os.mkdir(getattr(roots, key), 0o700)
    for klas in (LMDBer, Configer):
        monkeypatch.setattr(klas, "HeadDirPath", roots.primary)
        monkeypatch.setattr(klas, "AltHeadDirPath", roots.alt)
    monkeypatch.setattr(LMDBer, "TempHeadDir", roots.temp)
    assert installation_lock_root(Keeper).startswith(path + "/")
    try:
        yield roots
    finally:
        _remove_sandbox(path)


def _remove_sandbox(path):
    """Restore owner access that a test took away, then remove the whole
    sandbox; a sandbox that cannot be removed fails the test."""
    os.chmod(path, 0o700)
    for dirpath, dirnames, _ in os.walk(path, followlinks=False):
        for nm in dirnames:
            full = os.path.join(dirpath, nm)
            if not os.path.islink(full):
                os.chmod(full, 0o700)
    shutil.rmtree(path)
    assert not os.path.lexists(path)


def build(sandbox, label="R", *, name="east.1", base="b", alias="east", prep=None):
    """A complete disposable graph made with W-49 exact fresh only."""
    head = os.path.join(sandbox.root, label)
    os.mkdir(head, 0o700)
    os.mkdir(os.path.join(head, "run"), 0o700)
    plan = make_plan(NodeAddress(head_dir=head, name=name, base=base, alias=alias, http_port=5631, tcp_port=5632))
    leaves = {"ks": name, "db": name, "reg": alias, "mbx": alias}
    for kind in STORE_KINDS:
        store = CLASSES[kind](name=leaves[kind], base=base, headDirPath=head, temp=False, reopen=False)
        store.reopen(exact="fresh")
        if prep is not None:
            prep(kind, store)
        assert store.close() is True
    cf = dict(plan.targets)["cf"]
    os.makedirs(os.path.dirname(cf), mode=0o700, exist_ok=True)
    fd = os.open(cf, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.write(fd, b'{"dt": "2026-12-23T00:00:00+00:00"}\n')
    os.close(fd)
    return plan


def folds(directory):
    """True when this directory's filesystem resolves names case-insensitively."""
    probe = os.path.join(directory, "Fold-Probe")
    fd = os.open(probe, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    try:
        return os.path.exists(os.path.join(directory, "fold-probe"))
    finally:
        os.remove(probe)


def target(plan, kind):
    return dict(plan.targets)[kind]


def tree(root):
    """(relative path, kind, mode, inode, [size, mtime_ns, sha256]) for every
    entry; lock.mdb content and directory mtimes may legitimately change."""
    out = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for nm in sorted(dirnames + filenames):
            full = os.path.join(dirpath, nm)
            st = os.lstat(full)
            rel = os.path.relpath(full, root)
            if stat.S_ISREG(st.st_mode) and nm != "lock.mdb":
                with open(full, "rb") as f:
                    digest = hashlib.sha256(f.read()).hexdigest()
                out.append((rel, "f", st.st_mode, st.st_ino, st.st_nlink, st.st_size, st.st_mtime_ns, digest))
            else:
                out.append((rel, "lock" if nm == "lock.mdb" else "other", st.st_mode, st.st_ino))
    return sorted(out)


def poison(mp, calls):
    """Legacy, default-root, repair and business paths raise if reached."""
    def poisoned(label):
        def raiser(*pa, **kwa):
            calls.append(label)
            raise AssertionError(f"poisoned: {label}")
        return raiser
    for attr in ("reopen", "remake", "exists", "_clearPath"):
        mp.setattr(filing.Filer, attr, poisoned(f"Filer.{attr}"))
    for klas, label in ((Noter, "Noter"), (RegBaser, "RegBaser"), (Configer, "Configer"),
                        (habbing.Habery, "Habery"), (vdr_eventing.Tever, "Tever"),
                        (vdr_eventing.Tevery, "Tevery")):
        mp.setattr(klas, "__init__", poisoned(label))
    mp.setattr(Baser, "migrate", poisoned("Baser.migrate"))
    mp.setattr(LMDBer, "setVer", poisoned("LMDBer.setVer"))
    mp.setattr(LMDBer, "_exactStamp", poisoned("LMDBer._exactStamp"))


@contextlib.contextmanager
def hold(plan):
    """The fixture node flock, then the real installation Lease, in that order."""
    fd = os.open(plan.node_lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    lease = Lease(installation_lock_root(Keeper), plan.claims)
    lease.acquire(deadline=time.monotonic() + 5)
    try:
        assert lease.held == tuple(c.identity for c in plan.claims)
        yield lease
    finally:
        assert lease.release() == ()
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def drive(plan, *, inject=None):
    """Coordinator stand-in: preflight, then recheck/open_one/recheck per kind
    in targets order, a final recheck, and every registered closer in reverse."""
    inject = inject or {}
    rec = SimpleNamespace(closers=[], refusal=None, error=None, close_errors=[], events=[], opened=[])

    def register(close):
        rec.closers.append(close)

    def refuse(kind, code, *, cleanup_failed=False):
        raise Stop(kind, code, cleanup_failed)

    def step(label):
        if label in inject:
            with unspied():
                inject[label]()

    with spying() as events:
        try:
            insp = na.preflight(plan, register=register, refuse=refuse)
            step("after:preflight")
            for kind, _ in plan.targets:
                step(f"before:{kind}")
                insp.recheck()
                step(f"between:{kind}")
                insp.open_one(kind)
                rec.opened.append(kind)
                step(f"after:{kind}")
                insp.recheck()
            insp.recheck()
        except Stop as stop:
            rec.refusal = stop.args
            assert stop.__context__ is None and stop.__cause__ is None
        except Exception as ex:                      # noqa: BLE001 - examined by the test
            rec.error = ex
        finally:
            for close in reversed(rec.closers):
                try:
                    close()
                except Exception as ex:              # noqa: BLE001 - cleanup evidence
                    rec.close_errors.append(ex)
        rec.events = list(events)
    return rec


def admit(plan, monkeypatch, **kwa):
    """Poisoned, locked drive with a tree comparison of the whole sandbox."""
    calls = []
    root = os.path.dirname(plan.address.head_dir)
    with monkeypatch.context() as mp:
        poison(mp, calls)
        with hold(plan):
            before = tree(root)
            rec = drive(plan, **kwa)
            after = tree(root)
    rec.poisoned, rec.before, rec.after = calls, before, after
    return rec


def fd_count():
    gc.collect()                                  # no stray finalizer may close a descriptor mid-count
    return len(os.listdir("/dev/fd"))


def set_version(path, value):
    env = lmdb.open(path, create=False, max_dbs=1)
    with env.begin(write=True) as txn:
        if value is None:
            txn.delete(b"__version__")
        else:
            txn.put(b"__version__", value)
    env.close()


def drop_named(path, name):
    env = lmdb.open(path, create=False, max_dbs=128)
    db = env.open_db(name, create=False)
    with env.begin(write=True) as txn:
        txn.drop(db, delete=True)
    env.close()


def data_bytes(plan, kind):
    with open(os.path.join(target(plan, kind), "data.mdb"), "rb") as f:
        return f.read()


def assert_clean_success(plan, rec):
    assert rec.refusal is None and rec.error is None and rec.close_errors == [], (rec.refusal, rec.error)
    assert rec.opened == list(KINDS) and len(rec.closers) == 5
    assert rec.poisoned == [] and writes(rec.events) == []
    assert rec.after == rec.before


# ---------------------------------------------------------------- T2: complete graphs


@pytest.mark.parametrize("base", ["", "b"])
@pytest.mark.parametrize("name,alias", [("east.1", "east"), ("n", "a.b-c_d")])
def test_t2_two_graphs_with_identical_labels_and_distinct_roots_are_admitted(sandbox, monkeypatch, base, name,
                                                                               alias):
    plans = [build(sandbox, label, name=name, base=base, alias=alias) for label in ("R1", "R2")]
    for plan in plans:
        head = plan.address.head_dir
        expected = {
            "ks": Keeper.exactPath(head, base, name), "db": Baser.exactPath(head, base, name),
            "cf": os.path.join(head, "keri", "cf", base, name + ".json"),
            "reg": Reger.exactPath(head, base, alias), "mbx": Mailboxer.exactPath(head, base, alias),
        }
        assert dict(plan.targets) == expected and expected["cf"].endswith("/" + name + ".json")
        assert {c.path for c in plan.claims} == set(expected.values())
        assert all(c.identity == lock_identity(path=c.path) for c in plan.claims)
        rec = admit(plan, monkeypatch)
        assert_clean_success(plan, rec)
        names = touched(rec.events)
        assert not names & {"not", "acdc"}, names               # no Noter or RegBaser access
        assert not os.path.exists(os.path.join(head, "keri", "not"))
        assert not os.path.exists(os.path.join(head, "keri", "acdc"))
    assert os.listdir(sandbox.alt) == [] and os.listdir(sandbox.temp) == []
    assert os.listdir(sandbox.primary) == ["keri"] and os.listdir(os.path.join(sandbox.primary, "keri")) == ["locks"]


def test_t2_success_touches_only_the_planned_components(sandbox, monkeypatch):
    plan = build(sandbox)
    rec = admit(plan, monkeypatch)
    assert_clean_success(plan, rec)
    head = plan.address.head_dir
    allowed = {"/", "run", "data.mdb", "lock.mdb"} | set(head.strip("/").split("/"))
    for _, path in plan.targets:
        allowed |= set(path[len(head) + 1:].split("/"))
    names = touched(rec.events)
    absolute = {n for n in names if n.startswith("/")}
    assert names - absolute <= allowed, (names - absolute) - allowed
    absolute -= {"/", head}                                           # head: the library's own exact walk
    prefixes = tuple({sys.prefix, sys.base_prefix, os.path.dirname(os.path.dirname(na.__file__))})
    assert all(n.startswith(prefixes) for n in absolute), absolute   # module loading only
    assert any(e == "open" for e, _ in rec.events)                   # positive control: the spy sees opens


def test_t2_spy_positive_control_records_a_write(sandbox):
    with spying() as events:
        os.mkdir(os.path.join(sandbox.root, "probe"))
    assert writes(events) == ["os.mkdir"]


def test_t2_probes_open_each_store_once_readonly_existing_with_borrowed_baser(sandbox, monkeypatch):
    plan = build(sandbox)
    calls, made = [], []
    orig_reopen, orig_init = LMDBer.reopen, LMDBer.__init__

    def reopen_spy(self, readonly=False, *, exact=None, **kwa):
        calls.append((type(self).__name__, readonly, exact, dict(kwa)))
        return orig_reopen(self, readonly, exact=exact, **kwa)

    def init_spy(self, *pa, **kwa):
        made.append((type(self).__name__, pa, dict(kwa)))
        orig_init(self, *pa, **kwa)

    monkeypatch.setattr(LMDBer, "reopen", reopen_spy)
    monkeypatch.setattr(LMDBer, "__init__", init_spy)
    regers = []
    orig_reger = Reger.reopen
    monkeypatch.setattr(Reger, "reopen", lambda self, **kwa: (regers.append(self), orig_reger(self, **kwa))[1])
    rec = admit(plan, monkeypatch)
    assert_clean_success(plan, rec)
    assert calls == [(n, True, "existing", {}) for n in ("Keeper", "Baser", "Reger", "Mailboxer")]
    head, a = plan.address.head_dir, plan.address
    for (cls, pa, kwa), (leaf, extra) in zip(made, [(a.name, {}), (a.name, {}), (a.alias, {"db"}), (a.alias, {})]):
        assert pa == () and "exact" not in kwa
        assert {k: kwa[k] for k in ("name", "base", "headDirPath", "temp", "reopen")} == \
            dict(name=leaf, base=a.base, headDirPath=head, temp=False, reopen=False)
        rest = set(kwa) - {"name", "base", "headDirPath", "temp", "reopen"}
        if cls == "Keeper":                                   # Keeper.__init__ forwards its own default Perm
            assert kwa.pop("perm") == Keeper.Perm
            rest.discard("perm")
        assert rest == set(extra)
    reger = regers[0]
    assert isinstance(reger._tevers.db, Baser) and reger._tevers.db.path == target(plan, "db")
    assert reger.path == target(plan, "reg")                  # db= gives KEL context, not the path


def test_t2_inspection_is_per_call_and_not_reusable(sandbox, monkeypatch):
    plan = build(sandbox)
    closers = []

    def refuse(kind, code, *, cleanup_failed=False):
        raise Stop(kind, code, cleanup_failed)

    with monkeypatch.context() as mp:
        poison(mp, [])
        with hold(plan):
            insp = na.preflight(plan, register=closers.append, refuse=refuse)
            other = na.preflight(plan, register=closers.append, refuse=refuse)
            assert insp is not other and closers == []           # metadata only: nothing to close
            assert "/" not in repr(insp) and plan.address.head_dir not in repr(insp)
            with pytest.raises(Exception, match="order"):
                insp.open_one("db")                                # out of order ends it
            with pytest.raises(Exception, match="finished"):
                insp.open_one("ks")
            for kind in KINDS:
                other.open_one(kind)
            with pytest.raises(Exception, match="finished"):
                other.open_one("ks")
            assert other._baser is None                           # the borrowed Baser is released
            for close in reversed(closers):
                assert close() is None
            for close in closers:
                assert close() is None                             # a second close is a no-op


# ---------------------------------------------------------------- T2: absent members


def _members(plan):
    head = plan.address.head_dir
    out = {"R": head, "run": head + "/run", "keri": head + "/keri", "cf": target(plan, "cf")}
    for kind in STORE_KINDS:
        out[kind] = target(plan, kind)
        out[kind + "/data.mdb"] = target(plan, kind) + "/data.mdb"
    return out


@pytest.mark.parametrize("member", ["R", "run", "keri", "ks", "db", "cf", "reg", "mbx", "ks/data.mdb",
                                    "db/data.mdb", "reg/data.mdb", "mbx/data.mdb"])
def test_t2_each_absent_member_is_refused_without_fallback_or_creation(sandbox, monkeypatch, member):
    plan = build(sandbox)
    path = _members(plan)[member]
    calls = []
    with monkeypatch.context() as mp:
        poison(mp, calls)
        with hold(plan):
            os.rename(path, os.path.join(sandbox.root, "aside"))
            before = tree(sandbox.root)
            rec = drive(plan)
            after = tree(sandbox.root)
    assert rec.refusal == MISSING and rec.closers == [] and rec.error is None
    assert not os.path.lexists(path) and before == after and calls == [] and writes(rec.events) == []


def test_t2_a_case_alias_is_absent_even_on_a_folding_filesystem(sandbox, monkeypatch):
    plan = build(sandbox)
    ks = target(plan, "ks")
    os.rename(ks, os.path.join(os.path.dirname(ks), "EAST.1"))
    rec = admit(plan, monkeypatch)
    assert rec.refusal == MISSING and rec.closers == []
    assert os.path.basename(ks) not in os.listdir(os.path.dirname(ks))


# ---------------------------------------------------------------- T2: unsafe shapes


def _link_leaf(plan, sandbox):
    leaf = target(plan, "ks")
    moved = os.path.join(sandbox.root, "moved")
    os.rename(leaf, moved)
    os.symlink(moved, leaf)


def _link_ancestor(plan, sandbox):
    keri = plan.address.head_dir + "/keri"
    moved = os.path.join(sandbox.root, "moved")
    os.rename(keri, moved)
    os.symlink(moved, keri)


def _hard_data(plan, sandbox):
    os.link(target(plan, "db") + "/data.mdb", os.path.join(sandbox.root, "extra"))


def _hard_lock(plan, sandbox):
    os.link(target(plan, "reg") + "/lock.mdb", os.path.join(sandbox.root, "extra"))


def _hard_cf(plan, sandbox):
    os.link(target(plan, "cf"), os.path.join(sandbox.root, "extra"))


def _link_cf(plan, sandbox):
    cf = target(plan, "cf")
    os.rename(cf, os.path.join(sandbox.root, "moved.json"))
    os.symlink(os.path.join(sandbox.root, "moved.json"), cf)


def _fifo_cf(plan, sandbox):
    os.remove(target(plan, "cf"))
    os.mkfifo(target(plan, "cf"), 0o600)


def _dir_cf(plan, sandbox):
    os.remove(target(plan, "cf"))
    os.mkdir(target(plan, "cf"), 0o700)


def _file_leaf(plan, sandbox):
    leaf = target(plan, "mbx")
    shutil.rmtree(leaf)
    with open(leaf, "wb") as f:
        f.write(b"x")


def _empty_data(plan, sandbox):
    os.truncate(target(plan, "ks") + "/data.mdb", 0)


def _mode(path_of, mode):
    def change(plan, sandbox):
        os.chmod(path_of(plan), mode)
    return change


def _unsafe_ancestor(plan, sandbox):
    os.chmod(sandbox.root, 0o770)


UNSAFE_CASES = {
    "symlink-leaf": _link_leaf, "symlink-ancestor": _link_ancestor, "hard-link-data": _hard_data,
    "hard-link-lock": _hard_lock, "hard-link-cf": _hard_cf, "symlink-cf": _link_cf, "fifo-cf": _fifo_cf,
    "directory-cf": _dir_cf, "file-leaf": _file_leaf, "empty-data": _empty_data,
    "R-0750": _mode(lambda p: p.address.head_dir, 0o750),
    "run-0755": _mode(lambda p: p.address.head_dir + "/run", 0o755),
    "R-0500": _mode(lambda p: p.address.head_dir, 0o500),
    "leaf-group-write": _mode(lambda p: target(p, "reg"), 0o1720),
    "intermediate-other-write": _mode(lambda p: p.address.head_dir + "/keri/db", 0o702),
    "cf-group-write": _mode(lambda p: target(p, "cf"), 0o620),
    "data-other-write": _mode(lambda p: target(p, "mbx") + "/data.mdb", 0o602),
    "unsafe-ancestor": _unsafe_ancestor,
}


@pytest.mark.parametrize("case", list(UNSAFE_CASES))
def test_t2_unsafe_shapes_are_refused_at_preflight(sandbox, monkeypatch, case):
    plan = build(sandbox)
    calls = []
    with monkeypatch.context() as mp:
        poison(mp, calls)
        with hold(plan):
            UNSAFE_CASES[case](plan, sandbox)
            result = {}
            worker = threading.Thread(target=lambda: result.update(rec=drive(plan)), daemon=True)
            worker.start()
            worker.join(30)
            assert not worker.is_alive(), "preflight blocked"         # a FIFO is never opened
            rec = result["rec"]
            os.chmod(sandbox.root, 0o700)
    assert rec.refusal == UNSAFE and rec.closers == [] and rec.error is None, (rec.refusal, rec.error)
    assert calls == [] and writes(rec.events) == []


def test_t2_aliased_targets_are_refused(sandbox, monkeypatch):
    """A target whose canonical form differs from its planned path (an alias
    the no-follow walk could not see) is refused, not normalized."""
    plan = build(sandbox)
    rec_ok = admit(plan, monkeypatch)
    assert rec_ok.refusal is None
    monkeypatch.setattr(na, "canonical_path", lambda p: p + "x" if p.endswith("/east") else p)
    rec = admit(plan, monkeypatch)
    assert rec.refusal == UNSAFE and rec.closers == []


def test_t2_distinctness_requires_five_physical_targets():
    ident = lambda dev, ino: (dev, ino, 0o40700, 0)                       # noqa: E731
    snap = {"/a": ident(1, 1), "/b": ident(1, 2), "/c": ident(1, 2)}
    assert na._distinct(snap) is False                                   # one inode under two paths
    snap = {"/a": ident(1, 1), "/b": ident(1, 2), "/l": None}
    assert na._distinct(snap) is True


# ---------------------------------------------------------------- T2: store refusals and the migration case


def test_t2_migration_case_refuses_invalid_state_after_finally_close(sandbox, monkeypatch):
    """tests/db/test_exact_stores.py:222-236 through the admission seam
    (W-69/Q1 #3562): stored 1.0.0 with no recorded migration completion."""
    plan = build(sandbox)
    set_version(target(plan, "db"), b"1.0.0")
    data = data_bytes(plan, "db")
    seen = {"calls": []}
    orig = Baser.reopen

    def spy(self, **kwa):
        seen["calls"].append(dict(kwa))
        seen["store"] = self
        try:
            return orig(self, **kwa)
        except kering.DatabaseError:
            seen["at_raise"] = (self.opened, self.env is not None, self.version)
            raise

    monkeypatch.setattr(Baser, "reopen", spy)
    rec = admit(plan, monkeypatch)
    assert seen["at_raise"] == (True, True, "1.0.0")              # base exact open succeeded; reload refused
    assert rec.refusal == STATE and rec.error is None and rec.close_errors == []
    assert rec.opened == ["ks"] and len(rec.closers) == 2           # ks and the failed db, both closed
    store = seen["store"]
    assert store.env is None and store.opened is False
    assert seen["calls"] == [{"exact": "existing", "readonly": True}]      # no writable retry
    assert data_bytes(plan, "db") == data and rec.poisoned == [] and writes(rec.events) == []


def test_t2_orphan_habs_record_is_refused_invalid_state_without_repair(sandbox, monkeypatch):
    def orphan(kind, store):
        if kind == "db":
            store.habs.put(keys="orphan", val=HabitatRecord(hid="E" + "A" * 43, name="orphan"))
    plan = build(sandbox, prep=orphan)
    data = data_bytes(plan, "db")
    rec = admit(plan, monkeypatch)
    assert rec.refusal == STATE and rec.opened == ["ks"] and rec.close_errors == []
    assert data_bytes(plan, "db") == data and rec.after == rec.before


def test_t2_missing_named_database_is_refused_invalid_state(sandbox, monkeypatch):
    plan = build(sandbox)
    drop_named(target(plan, "mbx"), b"msgs.")
    data = data_bytes(plan, "mbx")
    rec = admit(plan, monkeypatch)
    assert rec.refusal == STATE and rec.opened == ["ks", "db", "cf", "reg"] and len(rec.closers) == 5
    assert rec.close_errors == [] and data_bytes(plan, "mbx") == data and rec.after == rec.before
    env = lmdb.open(target(plan, "mbx"), create=False, max_dbs=128, readonly=True)
    with pytest.raises(lmdb.Error):
        env.open_db(b"msgs.", create=False)                        # not recreated
    env.close()


@pytest.mark.parametrize("kind", STORE_KINDS)
@pytest.mark.parametrize("version", [b"99.0.0", None, b"not-a-version"])
def test_t2_ahead_missing_or_malformed_versions_are_refused(sandbox, monkeypatch, kind, version):
    plan = build(sandbox)
    set_version(target(plan, kind), version)
    data = data_bytes(plan, kind)
    rec = admit(plan, monkeypatch)
    assert rec.refusal == STATE and rec.opened == list(KINDS[:KINDS.index(kind)])
    assert rec.close_errors == [] and data_bytes(plan, kind) == data and rec.after == rec.before


def test_t2_a_behind_version_alone_is_not_a_refusal(sandbox, monkeypatch):
    plan = build(sandbox)
    set_version(target(plan, "ks"), b"1.0.0")                       # Keeper has no migration gate
    rec = admit(plan, monkeypatch)
    assert_clean_success(plan, rec)


def test_t2_unrelated_same_name_versions_do_not_interfere(sandbox, monkeypatch):
    good = build(sandbox, "R1")
    bad = build(sandbox, "R2")
    set_version(target(bad, "db"), b"99.0.0")
    assert_clean_success(good, admit(good, monkeypatch))
    assert admit(bad, monkeypatch).refusal == STATE
    assert_clean_success(good, admit(good, monkeypatch))


# ---------------------------------------------------------------- T2: changes after preflight


def _replace_dir(path):
    def change():
        aside = path + ".aside"
        shutil.copytree(path, aside, symlinks=True)
        shutil.rmtree(path)
        os.rename(aside, path)
    return change


def _replace_file(path):
    def change():
        shutil.copy2(path, path + ".new")
        os.rename(path + ".new", path)
    return change


def _chmod(path, mode):
    return lambda: os.chmod(path, mode)


def _changes(plan):
    head = plan.address.head_dir
    return {
        "ancestor-replaced": ("after:preflight", _replace_dir(head + "/keri/reg")),
        "leaf-replaced-before-open": ("between:db", _replace_dir(target(plan, "db"))),
        "data-replaced": ("after:preflight", _replace_file(target(plan, "mbx") + "/data.mdb")),
        "data-replaced-after-open": ("after:ks", _replace_file(target(plan, "ks") + "/data.mdb")),
        "lock-replaced": ("after:preflight", _replace_file(target(plan, "reg") + "/lock.mdb")),
        "lock-replaced-after-open": ("after:db", _replace_file(target(plan, "db") + "/lock.mdb")),
        "cf-replaced": ("between:cf", _replace_file(target(plan, "cf"))),
        "cf-replaced-after-open": ("after:cf", _replace_file(target(plan, "cf"))),
        "run-replaced": ("after:reg", _replace_dir(head + "/run")),
        "permission-drift": ("after:preflight", _chmod(head + "/keri", 0o750)),
        "leaf-permission-drift": ("between:mbx", _chmod(target(plan, "mbx"), 0o1500)),
    }


CHANGE_NAMES = ["ancestor-replaced", "leaf-replaced-before-open", "data-replaced", "data-replaced-after-open",
                "lock-replaced", "lock-replaced-after-open", "cf-replaced", "cf-replaced-after-open",
                "run-replaced", "permission-drift", "leaf-permission-drift"]


@pytest.mark.parametrize("change", CHANGE_NAMES)
def test_t2_observed_change_after_preflight_is_invalid_state(sandbox, monkeypatch, change):
    plan = build(sandbox)
    when, fn = _changes(plan)[change]
    calls = []
    with monkeypatch.context() as mp:
        poison(mp, calls)
        with hold(plan):
            rec = drive(plan, inject={when: fn})
    assert rec.refusal == STATE and rec.error is None and rec.close_errors == [], (rec.refusal, rec.error)
    assert calls == [] and writes(rec.events) == []


def test_t2_cf_swapped_between_its_check_and_its_open_is_invalid_state(sandbox, monkeypatch):
    """The entry is replaced after open_one's lstat and before its open: only
    the descriptor's fstat can see it. The descriptor is still registered."""
    plan = build(sandbox)
    cf = target(plan, "cf")
    real_open = os.open
    swapped = []

    def racing_open(path, flags, *pa, **kwa):
        if (path == os.path.basename(cf) and "dir_fd" in kwa and flags & os.O_NONBLOCK and not swapped):
            with unspied():
                shutil.copy2(cf, cf + ".new")
                os.rename(cf + ".new", cf)
            swapped.append(True)
        return real_open(path, flags, *pa, **kwa)

    with hold(plan):
        with monkeypatch.context() as mp:
            mp.setattr(na.os, "open", racing_open)
            before = fd_count()
            rec = drive(plan)
            assert fd_count() == before
    assert swapped and rec.refusal == STATE and rec.opened == ["ks", "db"] and len(rec.closers) == 3


def test_t2_symlink_swapped_in_after_preflight_is_invalid_state(sandbox, monkeypatch):
    plan = build(sandbox)
    leaf = target(plan, "reg")

    def swap():
        os.rename(leaf, leaf + ".real")
        os.symlink(leaf + ".real", leaf)

    with hold(plan):
        rec = drive(plan, inject={"between:reg": swap})
    assert rec.refusal == STATE and rec.opened == ["ks", "db", "cf"]


# ---------------------------------------------------------------- T2: lock.mdb


def test_t2_absent_lock_may_appear_only_across_its_own_open_and_is_pinned(sandbox, monkeypatch):
    plan = build(sandbox)
    for kind in STORE_KINDS:
        os.remove(target(plan, kind) + "/lock.mdb")
    seen = {}

    def observe(kind):
        def look():
            seen[kind] = {k: os.path.exists(target(plan, k) + "/lock.mdb") for k in STORE_KINDS}
        return look

    with monkeypatch.context() as mp:
        poison(mp, [])
        with hold(plan):
            rec = drive(plan, inject={f"after:{k}": observe(k) for k in STORE_KINDS})
    assert rec.refusal is None and rec.error is None and rec.close_errors == []
    assert seen["ks"] == {"ks": True, "db": False, "reg": False, "mbx": False}   # disclosed native effect
    assert all(os.path.exists(target(plan, k) + "/lock.mdb") for k in STORE_KINDS)


@pytest.mark.parametrize("when,opened", [("after:db", ["ks", "db"]), ("after:cf", ["ks", "db", "cf"])])
def test_t2_lock_appearing_at_an_unopened_store_is_invalid_state(sandbox, monkeypatch, when, opened):
    plan = build(sandbox)
    for kind in STORE_KINDS:
        os.remove(target(plan, kind) + "/lock.mdb")

    def appear():
        fd = os.open(target(plan, "mbx") + "/lock.mdb", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)

    with hold(plan):
        rec = drive(plan, inject={when: appear})
    assert rec.refusal == STATE and rec.opened == opened


def test_folding_probe_reports_this_filesystem(sandbox):
    print("case-folding sandbox filesystem:", folds(sandbox.root))      # recorded in the gate log with -rA


def test_t2_a_folding_alias_of_lock_is_never_absent(sandbox, monkeypatch):
    """architect #3839: on a case-folding filesystem LOCK.MDB answers for
    lock.mdb, so the native open could use it; the initial walk refuses it as
    a permission failure. On a case-sensitive filesystem it is an unrelated
    file and lock.mdb is plainly absent."""
    plan = build(sandbox)
    leaf = target(plan, "reg")
    folding = folds(sandbox.root)
    os.rename(leaf + "/lock.mdb", leaf + "/LOCK.MDB")
    rec = admit(plan, monkeypatch)
    if folding:
        assert rec.refusal == UNSAFE and rec.closers == []
    else:
        assert rec.refusal is None and rec.error is None


def test_t2_a_lock_alias_appearing_after_preflight_is_invalid_state(sandbox, monkeypatch):
    plan = build(sandbox)
    leaf = target(plan, "mbx")
    os.remove(leaf + "/lock.mdb")
    folding = folds(sandbox.root)

    def alias():
        fd = os.open(leaf + "/LOCK.MDB", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)

    with hold(plan):
        rec = drive(plan, inject={"after:preflight": alias})
    if folding:
        assert rec.refusal == STATE
    else:
        assert rec.refusal is None and rec.error is None


def test_t2_pre_existing_lock_keeps_its_inode(sandbox, monkeypatch):
    plan = build(sandbox)
    inodes = {k: os.lstat(target(plan, k) + "/lock.mdb").st_ino for k in STORE_KINDS}
    rec = admit(plan, monkeypatch)
    assert_clean_success(plan, rec)
    assert {k: os.lstat(target(plan, k) + "/lock.mdb").st_ino for k in STORE_KINDS} == inodes


# ---------------------------------------------------------------- faults under harness claims


def test_fault_constructor_propagates_and_keeps_earlier_closers(sandbox, monkeypatch):
    plan = build(sandbox)

    def boom(self, *pa, **kwa):
        raise RuntimeError("constructor fault")

    with monkeypatch.context() as mp:
        mp.setattr(Reger, "__init__", boom)
        with hold(plan):
            rec = drive(plan)
    assert isinstance(rec.error, RuntimeError) and rec.refusal is None
    assert rec.opened == ["ks", "db", "cf"] and len(rec.closers) == 3 and rec.close_errors == []


def test_fault_subclass_open_after_base_success_is_owned_by_the_registered_closer(sandbox, monkeypatch):
    plan = build(sandbox)
    seen = {}
    orig = Mailboxer.reopen

    def after_base(self, **kwa):
        seen["store"] = self
        LMDBer.reopen(self, **kwa)                    # base exact success publishes env
        raise RuntimeError("subclass fault")

    monkeypatch.setattr(Mailboxer, "reopen", after_base)
    with hold(plan):
        rec = drive(plan)
    assert isinstance(rec.error, RuntimeError) and len(rec.closers) == 5 and rec.close_errors == []
    assert seen["store"].env is None and seen["store"].opened is False
    assert orig is not after_base


@pytest.mark.parametrize("exc", ["lmdb.ReadonlyError", "lmdb.NotFoundError", "kering.DatabaseError"])
def test_fault_named_setup_errors_before_base_publication_propagate(sandbox, monkeypatch, exc):
    plan = build(sandbox)
    klass = {"lmdb.ReadonlyError": lmdb.ReadonlyError, "lmdb.NotFoundError": lmdb.NotFoundError,
             "kering.DatabaseError": kering.DatabaseError}[exc]

    def early(self, **kwa):
        raise klass("before base")

    monkeypatch.setattr(Keeper, "reopen", early)
    with hold(plan):
        rec = drive(plan)
    assert isinstance(rec.error, klass) and rec.refusal is None and len(rec.closers) == 1


def test_fault_database_error_outside_the_baser_gate_propagates(sandbox, monkeypatch):
    plan = build(sandbox)
    orig = Mailboxer.reopen

    def late(self, **kwa):
        orig(self, **kwa)
        raise kering.DatabaseError("not a migration gate")

    monkeypatch.setattr(Mailboxer, "reopen", late)
    with hold(plan):
        rec = drive(plan)
    assert isinstance(rec.error, kering.DatabaseError) and rec.refusal is None and rec.close_errors == []


@pytest.mark.parametrize("cls,refusal", [
    (kering.ExactTargetChangedError, STATE), (kering.ExactTargetVersionError, STATE),
    (kering.ExactTargetMissingError, MISSING), (kering.ExactTargetUnsafeError, UNSAFE),
])
@pytest.mark.parametrize("cleanup_failed", [False, True])
def test_fault_exact_errors_map_by_type_and_pass_cleanup_failed(sandbox, monkeypatch, cls, refusal,
                                                                 cleanup_failed):
    plan = build(sandbox)

    def fail(self, **kwa):
        ex = cls()
        ex.cleanupFailed = cleanup_failed
        raise ex

    monkeypatch.setattr(Reger, "reopen", fail)
    with hold(plan):
        rec = drive(plan)
    assert rec.refusal == refusal[:2] + (cleanup_failed,) and rec.opened == ["ks", "db", "cf"]


def test_fault_missing_after_an_observed_change_is_invalid_state(sandbox, monkeypatch):
    plan = build(sandbox)
    leaf = target(plan, "reg")
    rec = None
    with hold(plan):
        rec = drive(plan, inject={"between:reg": lambda: os.rename(leaf, os.path.join(sandbox.root, "gone"))})
    assert rec.refusal == STATE                                      # change checked before missing


def test_fault_register_failure_closes_the_cf_descriptor_and_propagates(sandbox, monkeypatch):
    plan = build(sandbox)
    closers = []

    def register(close):
        if len(closers) == 2:
            raise RuntimeError("register fault")
        closers.append(close)

    def refuse(kind, code, *, cleanup_failed=False):
        raise Stop(kind, code)

    with hold(plan):
        before = fd_count()
        insp = na.preflight(plan, register=register, refuse=refuse)
        insp.open_one("ks")
        insp.open_one("db")
        with pytest.raises(RuntimeError, match="register fault"):
            insp.open_one("cf")
        for close in reversed(closers):
            close()
        assert fd_count() == before


def test_fault_unverified_close_raises_from_the_closer(sandbox, monkeypatch):
    plan = build(sandbox)
    real_close = Mailboxer.close

    def unverified(self, clear=False):
        real_close(self, clear)                   # really closes, then cannot prove it
        return False

    monkeypatch.setattr(Mailboxer, "close", unverified)
    with hold(plan):
        rec = drive(plan)
    assert rec.refusal is None and rec.error is None
    assert len(rec.close_errors) == 1 and isinstance(rec.close_errors[0], na._StoreCloseUnverified)
    monkeypatch.undo()


def test_callbacks_refuse_that_returns_is_a_contract_failure(sandbox):
    plan = build(sandbox)
    os.chmod(plan.address.head_dir, 0o750)
    with pytest.raises(na._CallbackContract):
        na.preflight(plan, register=lambda c: None, refuse=lambda *a, **k: None)


def test_descriptors_are_closed_on_every_outcome(sandbox, monkeypatch):
    plan = build(sandbox)
    for case in (None, "ks/data.mdb", "migration", "unsafe"):
        if case == "migration":
            set_version(target(plan, "db"), b"1.0.0")
        elif case == "unsafe":
            os.chmod(plan.address.head_dir + "/keri", 0o750)
        with hold(plan):
            before = fd_count()
            if case == "ks/data.mdb":
                os.rename(target(plan, "ks") + "/data.mdb", os.path.join(sandbox.root, "d"))
            rec = drive(plan)
            assert fd_count() == before, case
            if case == "ks/data.mdb":
                os.rename(os.path.join(sandbox.root, "d"), target(plan, "ks") + "/data.mdb")
        assert rec.close_errors == []


def test_no_output_logging_or_exception_text(sandbox, monkeypatch, capfd):
    plan = build(sandbox)
    set_version(target(plan, "db"), b"1.0.0")
    with hold(plan):
        rec = drive(plan)
    assert rec.refusal == STATE
    out, err = capfd.readouterr()
    assert out == "" and err == ""
    assert plan.address.head_dir not in repr(rec.refusal)


# ---------------------------------------------------------------- lexical plan checks (before any I/O)


def _plan_with(plan, **changes):
    fields = dict(address=plan.address, targets=plan.targets, run_dir=plan.run_dir, node_lock=plan.node_lock,
                  claims=plan.claims, role=plan.role)
    fields.update(changes)
    return NodePlan(**fields)


def _tampered(plan):
    head = plan.address.head_dir
    t = list(plan.targets)
    swapped = tuple(t[1:2] + t[0:1] + t[2:])
    other = tuple((k, p + "x" if k == "reg" else p) for k, p in t)
    cf_other = tuple((k, p.replace(".json", ".hjson") if k == "cf" else p) for k, p in t)
    claims = list(plan.claims)
    reordered = tuple(reversed(claims))
    read = tuple(ResourceClaim(kind=c.kind, path=c.path, mode=AccessMode.READ, identity=c.identity) for c in claims)
    wrong = (ResourceClaim(kind=claims[0].kind, path=claims[0].path, mode=AccessMode.WRITE,
                           identity="ab" * 32),) + tuple(claims[1:])
    return {
        "kinds-reordered": _plan_with(plan, targets=swapped),
        "target-differs": _plan_with(plan, targets=other),
        "cf-suffix-differs": _plan_with(plan, targets=cf_other),
        "four-targets": _plan_with(plan, targets=tuple(t[:4])),
        "claims-reordered": _plan_with(plan, claims=reordered),
        "claims-read": _plan_with(plan, claims=read),
        "claim-identity": _plan_with(plan, claims=wrong),
        "four-claims": _plan_with(plan, claims=tuple(claims[:4])),
        "run-differs": _plan_with(plan, run_dir=head + "/other"),
        "node-lock-differs": _plan_with(plan, node_lock=head + "/run/other.lock"),
    }


@pytest.mark.parametrize("case", ["kinds-reordered", "target-differs", "cf-suffix-differs", "four-targets",
                                  "claims-reordered", "claims-read", "claim-identity", "four-claims",
                                  "run-differs", "node-lock-differs"])
def test_lexical_plan_differences_fail_before_any_io(sandbox, case):
    plan = _tampered(build(sandbox))[case]
    called = []
    with spying() as events:
        with pytest.raises(ValueError) as info:
            na.preflight(plan, register=called.append, refuse=lambda *a, **k: called.append(a))
    assert events == [] and called == []
    assert plan.address.head_dir not in str(info.value)


def test_wrong_types_fail_before_any_io(sandbox):
    plan = build(sandbox)
    with spying() as events:
        for bad in (None, object(), plan.address):
            with pytest.raises(TypeError):
                na.preflight(bad, register=lambda c: None, refuse=lambda *a, **k: None)
        for register, refuse in ((None, lambda *a: None), (lambda c: None, "x")):
            with pytest.raises(TypeError):
                na.preflight(plan, register=register, refuse=refuse)
    assert events == []


# ---------------------------------------------------------------- module boundary


def test_module_imports_no_peer_common_commands_or_presentation():
    source = open(na.__file__, encoding="utf-8").read()
    for banned in ("common", "commands", "presentation", "node_coordination", "habbing", "notifying",
                   "regbasing", "Habery", "Tevery", "Noter", "RegBaser"):
        assert banned not in source.split('"""', 2)[2], banned
    code = ("import sys\n"
            "import keri.cli.services.node_admission\n"
            "bad = [m for m in sys.modules if m.startswith(('keri.cli.common', 'keri.cli.commands',"
            " 'keri.cli.presentation', 'keri.cli.services.node_coordination'))]\n"
            "print(bad)\n")
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=120, env=env,
                       stdin=subprocess.DEVNULL)
    assert r.returncode == 0 and r.stdout.strip() == "[]", r.stderr[-400:]


def test_module_holds_no_cross_invocation_state():
    names = {k for k, v in vars(na).items() if not k.startswith("__") and not callable(v)
             and not isinstance(v, type(os))}
    assert names == {"KINDS", "_STORES", "_INVALID_INPUT", "_MISSING", "_UNSAFE", "_STATE", "_DIR_FLAGS",
                     "_CF_FLAGS", "_GO_WRITE", "_PRIVATE_DIR", "_DATA", "_LOCK",
                     "_FOREIGN", "_REPLAY", "_CLIENT",              # W-127, W-135: fixed reservation names
                     "_BULK_ROLES"}                                  # W-138: the two bulk role tokens
    assert all(isinstance(vars(na)[n], (tuple, int, str, dict)) for n in names)


# ---------------------------------------------------------------- W-105 (P7-M1 S.3): policy-selected targets

MBX_KINDS = ("ks", "db", "cf", "mbx")


def build_mailbox(sandbox, label="R", *, name="post", base="east", alias="box"):
    """A mailbox graph: ks, db, cf and mbx only. No reg directory exists."""
    head = os.path.join(sandbox.root, label)
    os.mkdir(head, 0o700)
    os.mkdir(os.path.join(head, "run"), 0o700)
    plan = make_plan(NodeAddress(head_dir=head, name=name, base=base, alias=alias, http_port=5631, tcp_port=None),
                     role="mailbox")
    leaves = {"ks": name, "db": name, "mbx": alias}
    for kind in ("ks", "db", "mbx"):
        store = CLASSES[kind](name=leaves[kind], base=base, headDirPath=head, temp=False, reopen=False)
        store.reopen(exact="fresh")
        assert store.close() is True
    cf = dict(plan.targets)["cf"]
    os.makedirs(os.path.dirname(cf), mode=0o700, exist_ok=True)
    fd = os.open(cf, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.write(fd, b"{}\n")
    os.close(fd)
    return plan


def no_reger(mp, calls):
    def raiser(*pa, **kwa):
        calls.append("Reger")
        raise AssertionError("poisoned: Reger")
    mp.setattr(Reger, "__init__", raiser)


def test_m1_a_mailbox_graph_is_admitted_over_its_four_targets_only(sandbox, monkeypatch):
    plan = build_mailbox(sandbox)
    calls = []
    monkeypatch.setattr(Reger, "__init__", lambda *pa, **kw: (calls.append("Reger"), 1 / 0))
    rec = admit(plan, monkeypatch)
    assert rec.refusal is None and rec.error is None and rec.close_errors == [], (rec.refusal, rec.error)
    assert rec.opened == list(MBX_KINDS) and len(rec.closers) == 4
    assert rec.poisoned == [] and calls == [] and writes(rec.events) == [] and rec.after == rec.before
    head = plan.address.head_dir
    assert "reg" not in touched(rec.events)
    assert not any(n.startswith(head + "/keri/reg") for n in touched(rec.events))
    assert not os.path.exists(os.path.join(head, "keri", "reg"))


def test_m1_an_unsafe_or_odd_reg_entry_is_never_examined_for_a_mailbox(sandbox, monkeypatch):
    plan = build_mailbox(sandbox)
    head = plan.address.head_dir
    os.mkdir(os.path.join(head, "keri", "reg"), 0o777)
    os.chmod(os.path.join(head, "keri", "reg"), 0o777)              # would refuse if it were walked
    os.symlink("/", os.path.join(head, "keri", "reg", "east"))
    rec = admit(plan, monkeypatch)
    assert rec.refusal is None and rec.error is None, (rec.refusal, rec.error)
    assert rec.opened == list(MBX_KINDS)


def test_m1_a_witness_plan_still_needs_its_reg(sandbox, monkeypatch):
    plan = build_mailbox(sandbox)
    witness = make_plan(NodeAddress(head_dir=plan.address.head_dir, name="post", base="east", alias="box",
                                    http_port=5631, tcp_port=None))
    rec = admit(witness, monkeypatch)
    assert rec.refusal == MISSING and rec.opened == [] and rec.closers == []      # refused by the preflight walk


def test_m1_a_mailbox_probe_failure_cleans_up_only_what_it_opened(sandbox, monkeypatch):
    plan = build_mailbox(sandbox)
    set_version(target(plan, "mbx"), b"99.0.0")
    rec = admit(plan, monkeypatch)
    assert rec.refusal == STATE and rec.opened == ["ks", "db", "cf"] and len(rec.closers) == 4
    assert rec.close_errors == []


def _mailbox_forgeries(plan, witness):
    t, c = list(plan.targets), list(plan.claims)
    reg = dict(witness.targets)["reg"]
    with_reg = tuple(("reg", reg) if k == "cf" else (k, p) for k, p in t)
    reg_claim = next(x for x in witness.claims if x.kind == "reg")
    claims_reg = tuple(sorted([x for x in c if x.kind != "cf"] + [reg_claim], key=lambda x: x.identity.encode()))
    return {
        "mailbox-with-five-targets": _plan_with(plan, targets=witness.targets, claims=witness.claims),
        "mailbox-reg-for-cf": _plan_with(plan, targets=with_reg, claims=claims_reg),
        "mailbox-three-targets": _plan_with(plan, targets=tuple(t[:3]),
                                            claims=tuple(x for x in c if x.kind != "mbx")),
        "witness-with-four-targets": _plan_with(witness, targets=plan.targets, claims=plan.claims),
        "unknown-role": _plan_with(plan, role="backer"),
        "witness-role-on-mailbox-plan": _plan_with(plan, role="witness"),
        "mailbox-role-with-tcp": _plan_with(plan, address=witness.address.__class__(
            head_dir=plan.address.head_dir, name="post", base="east", alias="box", http_port=5631, tcp_port=5632)),
        "mailbox-claims-reordered": _plan_with(plan, claims=tuple(reversed(c))),
    }


@pytest.mark.parametrize("case", ["mailbox-with-five-targets", "mailbox-reg-for-cf", "mailbox-three-targets",
                                  "witness-with-four-targets", "unknown-role", "witness-role-on-mailbox-plan",
                                  "mailbox-role-with-tcp", "mailbox-claims-reordered"])
def test_m1_forged_role_plans_fail_before_any_io(sandbox, case):
    plan = build_mailbox(sandbox)
    witness = make_plan(NodeAddress(head_dir=plan.address.head_dir, name="post", base="east", alias="box",
                                    http_port=5631, tcp_port=None))
    forged = _mailbox_forgeries(plan, witness)[case]
    called = []
    with spying() as events:
        with pytest.raises((ValueError, TypeError)) as info:
            na.preflight(forged, register=called.append, refuse=lambda *a, **k: called.append(a))
    assert events == [] and called == []
    assert plan.address.head_dir not in str(info.value)


def test_m1_the_continuous_steps_use_only_selected_stores(sandbox, monkeypatch):
    plan = build_mailbox(sandbox)
    closers = []

    def refuse(kind, code, *, cleanup_failed=False):
        raise Stop(kind, code, cleanup_failed)

    calls = []
    with monkeypatch.context() as mp:
        no_reger(mp, calls)
        with hold(plan):
            insp = na.preflight(plan, register=closers.append, refuse=refuse)
            for kind in MBX_KINDS:
                insp.recheck()
                insp.open_one(kind)
            insp.config_view()
            insp.close_probes()
            stores = insp.open_writable()
            try:
                assert set(stores) == {"ks", "db", "mbx"}
                assert all(stores[k].readonly is False and stores[k].opened for k in stores)
                insp.recheck()
            finally:
                for close in reversed(closers):
                    close()
    assert calls == [] and len(closers) == 4 + 3



# ---------------------------------------------------------------- W-118 (P7-W1 N.2-3): the watcher's three stores

W_KINDS = ("ks", "db", "cf")


def build_watcher(sandbox, label="R", *, name="watch", base="east", alias="eye"):
    """A watcher graph: ks, db and cf only. No reg or mbx directory exists."""
    head = os.path.join(sandbox.root, label)
    os.mkdir(head, 0o700)
    os.mkdir(os.path.join(head, "run"), 0o700)
    plan = make_plan(NodeAddress(head_dir=head, name=name, base=base, alias=alias, http_port=5631, tcp_port=None),
                     role="watcher")
    for kind in ("ks", "db"):
        store = CLASSES[kind](name=name, base=base, headDirPath=head, temp=False, reopen=False)
        store.reopen(exact="fresh")
        assert store.close() is True
    cf = dict(plan.targets)["cf"]
    os.makedirs(os.path.dirname(cf), mode=0o700, exist_ok=True)
    fd = os.open(cf, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.write(fd, b"{}\n")
    os.close(fd)
    return plan


def add_named(path, name, rows=()):
    """Create the named database name (even empty) with rows, outside the code under test."""
    env = lmdb.open(path, create=False, max_dbs=128)
    db = env.open_db(name, create=True)
    with env.begin(write=True) as txn:
        for k, v in rows:
            txn.put(k, v, db=db)
    env.close()


def no_store(mp, calls, *klases):
    for klas in klases:
        def raiser(*pa, _label=klas.__name__, **kwa):
            calls.append(_label)
            raise AssertionError(f"poisoned: {_label}")
        mp.setattr(klas, "__init__", raiser)


def test_n3_a_watcher_graph_is_admitted_over_its_three_targets_only(sandbox, monkeypatch):
    plan = build_watcher(sandbox)
    calls = []
    monkeypatch.setattr(Reger, "__init__", lambda *pa, **kw: (calls.append("Reger"), 1 / 0))
    monkeypatch.setattr(Mailboxer, "__init__", lambda *pa, **kw: (calls.append("Mailboxer"), 1 / 0))
    rec = admit(plan, monkeypatch)
    assert rec.refusal is None and rec.error is None and rec.close_errors == [], (rec.refusal, rec.error)
    assert rec.opened == list(W_KINDS) and len(rec.closers) == 3
    assert rec.poisoned == [] and calls == [] and writes(rec.events) == [] and rec.after == rec.before
    head = plan.address.head_dir
    for kind in ("reg", "mbx", "acdc", "not"):
        assert not any(n == head + "/keri/" + kind or n.startswith(head + "/keri/" + kind + "/")
                       for n in touched(rec.events)), kind
        assert not os.path.exists(os.path.join(head, "keri", kind))


@pytest.mark.parametrize("kind", ["reg", "mbx"])
def test_n3_an_unsafe_or_odd_reg_or_mbx_entry_is_never_examined_for_a_watcher(sandbox, monkeypatch, kind):
    plan = build_watcher(sandbox)
    head = plan.address.head_dir
    os.mkdir(os.path.join(head, "keri", kind), 0o777)
    os.chmod(os.path.join(head, "keri", kind), 0o777)              # would refuse if it were walked
    os.symlink("/", os.path.join(head, "keri", kind, "east"))
    rec = admit(plan, monkeypatch)
    assert rec.refusal is None and rec.error is None, (rec.refusal, rec.error)
    assert rec.opened == list(W_KINDS)


def test_n3_mailbox_and_witness_plans_of_a_watcher_root_still_need_their_stores(sandbox, monkeypatch):
    plan = build_watcher(sandbox)
    a = plan.address
    for role in ("mailbox", "witness"):
        other = make_plan(NodeAddress(head_dir=a.head_dir, name=a.name, base=a.base, alias=a.alias,
                                      http_port=5631, tcp_port=None), role=role)
        rec = admit(other, monkeypatch)
        assert rec.refusal == MISSING and rec.opened == [] and rec.closers == [], role


def test_n3_a_watcher_probe_failure_cleans_up_only_what_it_opened(sandbox, monkeypatch):
    plan = build_watcher(sandbox)
    set_version(target(plan, "db"), b"99.0.0")
    rec = admit(plan, monkeypatch)
    assert rec.refusal == STATE and rec.opened == ["ks"] and len(rec.closers) == 2    # db registered, refused
    assert rec.close_errors == []


def _watcher_forgeries(plan, witness, mailbox):
    t, c = list(plan.targets), list(plan.claims)
    return {
        "watcher-with-five-targets": _plan_with(plan, targets=witness.targets, claims=witness.claims),
        "watcher-with-mailbox-targets": _plan_with(plan, targets=mailbox.targets, claims=mailbox.claims),
        "watcher-two-targets": _plan_with(plan, targets=tuple(t[:2]), claims=tuple(x for x in c if x.kind != "cf")),
        "mailbox-with-three-targets": _plan_with(mailbox, targets=plan.targets, claims=plan.claims),
        "witness-role-on-watcher-plan": _plan_with(plan, role="witness"),
        "mailbox-role-on-watcher-plan": _plan_with(plan, role="mailbox"),
        "watcher-role-with-tcp": _plan_with(plan, address=plan.address.__class__(
            head_dir=plan.address.head_dir, name="watch", base="east", alias="eye", http_port=5631, tcp_port=5632)),
        "watcher-claims-reordered": _plan_with(plan, claims=tuple(reversed(c))),
    }


@pytest.mark.parametrize("case", ["watcher-with-five-targets", "watcher-with-mailbox-targets", "watcher-two-targets",
                                  "mailbox-with-three-targets", "witness-role-on-watcher-plan",
                                  "mailbox-role-on-watcher-plan", "watcher-role-with-tcp",
                                  "watcher-claims-reordered"])
def test_n3_forged_watcher_plans_fail_before_any_io(sandbox, case):
    plan = build_watcher(sandbox)
    a = plan.address
    witness, mailbox = (make_plan(NodeAddress(head_dir=a.head_dir, name="watch", base="east", alias="eye",
                                              http_port=5631, tcp_port=None), role=r) for r in ("witness", "mailbox"))
    forged = _watcher_forgeries(plan, witness, mailbox)[case]
    called = []
    with spying() as events:
        with pytest.raises((ValueError, TypeError)) as info:
            na.preflight(forged, register=called.append, refuse=lambda *a, **k: called.append(a))
    assert events == [] and called == []
    assert plan.address.head_dir not in str(info.value)


def _continuous(plan, monkeypatch, *, kinds, steps):
    """Admit every kind of plan, then run steps(insp) under the locks; closers in reverse."""
    closers = []

    def refuse(kind, code, *, cleanup_failed=False):
        raise Stop(kind, code, cleanup_failed)

    with hold(plan):
        insp = na.preflight(plan, register=closers.append, refuse=refuse)
        try:
            for kind in kinds:
                insp.recheck()
                insp.open_one(kind)
            return steps(insp)
        finally:
            for close in reversed(closers):
                close()


def test_n3_the_continuous_steps_use_only_the_watcher_stores(sandbox, monkeypatch):
    plan = build_watcher(sandbox)
    calls = []

    def steps(insp):
        insp.config_view()
        insp.close_probes()
        stores = insp.open_writable()
        assert set(stores) == {"ks", "db"}
        assert all(stores[k].readonly is False and stores[k].opened for k in stores)
        insp.recheck()

    with monkeypatch.context() as mp:
        no_store(mp, calls, Reger, Mailboxer)
        _continuous(plan, monkeypatch, kinds=W_KINDS, steps=steps)
    assert calls == []


def _binding_refused(plan, monkeypatch, role, kinds, aid="BAID"):
    """check_binding(role) under both locks with every store readonly: the
    Stop it raises (or None), the audit events, and whether any writable
    store was opened."""
    seen = {}

    def steps(insp):
        with spying() as events:
            try:
                insp.check_binding(role, aid)
            except Stop as stop:
                seen["stop"] = stop.args
        seen["events"] = list(events)
        seen["writable"] = insp._writable

    _continuous(plan, monkeypatch, kinds=kinds, steps=steps)
    return seen.get("stop"), seen["events"], seen["writable"]


@pytest.mark.parametrize("rows", [(), ((b"binding", b"not json"),)], ids=["empty", "corrupt"])
def test_n3_a_witness_store_carrying_any_w1_reservation_is_refused_readonly(sandbox, monkeypatch, rows):
    plan = build(sandbox)
    stop, events, writable = _binding_refused(plan, monkeypatch, "witness", KINDS)
    assert stop is None and writable is False                            # control: no reservation passes
    add_named(target(plan, "db"), b"w1.", rows)
    stop, events, writable = _binding_refused(plan, monkeypatch, "witness", KINDS)
    assert stop == STATE and writable is False and writes(events) == []


def test_n3_a_mailbox_store_carrying_a_w1_reservation_is_refused_readonly(sandbox, monkeypatch):
    plan = build_mailbox(sandbox)
    add_named(target(plan, "db"), b"w1.")
    stop, events, writable = _binding_refused(plan, monkeypatch, "mailbox", MBX_KINDS)
    assert stop == STATE and writable is False and writes(events) == []


@pytest.mark.parametrize("case", ["no-w1", "empty-w1", "w1-and-m1policy"])
def test_n3_a_watcher_store_without_an_intact_sole_w1_reservation_is_refused_readonly(sandbox, monkeypatch, case):
    plan = build_watcher(sandbox)
    if case != "no-w1":
        add_named(target(plan, "db"), b"w1.")
    if case == "w1-and-m1policy":
        add_named(target(plan, "db"), b"m1policy.")
    calls = []
    with monkeypatch.context() as mp:
        no_store(mp, calls, Reger, Mailboxer)
        stop, events, writable = _binding_refused(plan, monkeypatch, "watcher", W_KINDS)
    assert stop == STATE and writable is False and writes(events) == [] and calls == []
    head = plan.address.head_dir
    assert not any(n.startswith(head + "/keri/mbx") or n.startswith(head + "/keri/reg") for n in touched(events))


def test_n4_only_the_watcher_view_carries_the_admitted_configuration_path(sandbox, monkeypatch):
    """W-118 N.4: the watcher library compares hby.cf.path with the binding's
    own CF file, so the watcher's snapshot view carries exactly the admitted
    CF target; it is still the same empty, read-once snapshot contract, and
    the witness and mailbox views stay path-less."""
    plan = build_watcher(sandbox)

    def steps(insp):
        view = insp.config_view()
        assert isinstance(view, na._ConfigView)
        assert view.path == target(plan, "cf")
        assert view.opened is True and view.temp is False and view.get() == {}
        with pytest.raises(AttributeError):
            view.path = "/elsewhere"
        insp.close_probes()
        return view
    view = _continuous(plan, monkeypatch, kinds=W_KINDS, steps=steps)
    assert view.close() is True and view.opened is False
    with pytest.raises(RuntimeError):
        view.get()
    with pytest.raises(ValueError):
        view.close(clear=True)

    mplan = build_mailbox(sandbox, label="M")

    def plain(insp):
        view = insp.config_view()
        insp.close_probes()
        return view
    view = _continuous(mplan, monkeypatch, kinds=MBX_KINDS, steps=plain)
    with pytest.raises(AttributeError):
        view.path


# ---------------------------------------------------------------------------
# W-127 · P8-P §B: foreign service and client reservations, and mailbox
# replay state without a mailbox reservation, refuse readonly
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("table", [b"bulkpolicy.", b"w1client."])
@pytest.mark.parametrize("rows", [(), ((b"k", b"v"),)], ids=["empty", "rows"])
def test_p8_a_witness_store_carrying_a_foreign_reservation_is_refused_readonly(sandbox, monkeypatch, table, rows):
    plan = build(sandbox)
    add_named(target(plan, "db"), table, rows)
    stop, events, writable = _binding_refused(plan, monkeypatch, "witness", KINDS)
    assert stop == STATE and writable is False and writes(events) == []


def test_p8_a_witness_mailboxer_with_replay_state_but_no_mailbox_reservation_is_refused(sandbox, monkeypatch):
    plan = build(sandbox)
    stop, _events, _writable = _binding_refused(plan, monkeypatch, "witness", KINDS)
    assert stop is None                                                  # control
    add_named(target(plan, "mbx"), b"m1seen.")
    stop, events, writable = _binding_refused(plan, monkeypatch, "witness", KINDS)
    assert stop == STATE and writable is False and writes(events) == []


@pytest.mark.parametrize("table", [b"bulkpolicy.", b"w1client."])
def test_p8_a_mailbox_store_carrying_a_foreign_reservation_is_refused_before_the_policy_read(
        sandbox, monkeypatch, table):
    from keri.app import mailboxing
    plan = build_mailbox(sandbox)
    add_named(target(plan, "db"), table)
    reads = []
    monkeypatch.setattr(mailboxing, "checkMailboxProvisioned", lambda **kw: reads.append(1))
    stop, events, writable = _binding_refused(plan, monkeypatch, "mailbox", MBX_KINDS)
    assert stop == STATE and writable is False and reads == []


@pytest.mark.parametrize("table", [b"bulkpolicy.", b"w1client."])
def test_p8_a_watcher_store_carrying_a_foreign_reservation_is_refused_before_the_policy_read(
        sandbox, monkeypatch, table):
    from keri.app import watchserving
    plan = build_watcher(sandbox)
    add_named(target(plan, "db"), table)
    reads = []
    monkeypatch.setattr(watchserving, "checkWatcherProvisioned", lambda **kw: reads.append(1))
    stop, events, writable = _binding_refused(plan, monkeypatch, "watcher", W_KINDS)
    assert stop == STATE and writable is False and reads == []


# ---------------------------------------------------------------------------
# W-132 · P8-CHO §B: no other role admits the bulk Baser markers, and the bulk
# custody inspection leaves the exact RegBaser to keri.acdc.bulkpolicy
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("table", [b"bulkpolicy.", b"bulkbind.", b"bulkseen."])
@pytest.mark.parametrize("rows", [(), ((b"binding", b"{"),)], ids=["empty", "malformed"])
def test_b1_a_witness_store_carrying_any_bulk_marker_is_refused_readonly(sandbox, monkeypatch, table, rows):
    plan = build(sandbox)
    add_named(target(plan, "db"), table, rows)
    stop, events, writable = _binding_refused(plan, monkeypatch, "witness", KINDS)
    assert stop == STATE and writable is False and writes(events) == []


@pytest.mark.parametrize("table", [b"bulkbind.", b"bulkseen."])
def test_b1_mailbox_and_watcher_stores_carrying_a_bulk_marker_are_refused(sandbox, monkeypatch, table):
    plan = build_mailbox(sandbox)
    add_named(target(plan, "db"), table)
    assert _binding_refused(plan, monkeypatch, "mailbox", MBX_KINDS)[0] == STATE
    plan = build_watcher(sandbox, label="W")
    add_named(target(plan, "db"), table)
    assert _binding_refused(plan, monkeypatch, "watcher", W_KINDS)[0] == STATE


def _bulk_custody(sandbox, monkeypatch, role):
    """custody_preflight over a ks/db/cf root for a bulk role: (opened kinds, stop, regbaser opens)."""
    from keri.acdc.regbasing import RegBaser
    from keri.cli.services.node_planning import custody_targets
    plan = build(sandbox)
    head = plan.address.head_dir
    targets, claims = custody_targets(head_dir=head, name="east.1", base="b", alias="east", role=role)
    closers, opened, regbasers = [], [], []

    def refuse(kind, code, *, cleanup_failed=False):
        raise Stop(kind, code, cleanup_failed)

    real = RegBaser.__init__

    def spy(self, *pa, **kwa):
        regbasers.append(1)
        return real(self, *pa, **kwa)

    monkeypatch.setattr(RegBaser, "__init__", spy)
    try:
        insp = na.custody_preflight(head=head, name="east.1", base="b", alias="east", role=role,
                                    targets=targets, register=closers.append, refuse=refuse)
        for kind, _ in targets:
            if kind == "acdc":
                continue
            insp.open_one(kind)
            opened.append(kind)
        stop = None
    except Stop as ex:
        stop = ex.args
    finally:
        for close in reversed(closers):
            close()
    return opened, stop, regbasers


@pytest.mark.parametrize("role", ["registrar", "observer"])
def test_b1_bulk_custody_admits_ks_db_cf_and_never_opens_the_registry(sandbox, monkeypatch, role):
    opened, stop, regbasers = _bulk_custody(sandbox, monkeypatch, role)
    assert stop is None and opened == ["ks", "db", "cf"] and regbasers == []


def test_b1_bulk_custody_targets_must_be_the_recomputed_exact_paths(sandbox):
    from keri.cli.services.node_planning import custody_targets
    plan = build(sandbox)
    head = plan.address.head_dir
    targets, _ = custody_targets(head_dir=head, name="east.1", base="b", alias="east", role="registrar")
    moved = tuple((k, p + "x" if k == "acdc" else p) for k, p in targets)
    with pytest.raises(ValueError):
        na.custody_preflight(head=head, name="east.1", base="b", alias="east", role="registrar", targets=moved,
                             register=lambda c: None, refuse=lambda *a, **k: None)
