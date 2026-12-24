# -*- encoding: utf-8 -*-
"""
tests.db.test_exact_open module

W-49, ADR-012 Set S (L-7/L-9): exact LMDB targets at the LMDBer level.

T1 ABI and defaults, T2 existing targets, T3 races and fresh provisioning,
T4 store custody. Subclass coverage lives in test_exact_stores.py.

Every real store lives under a per-test scratch root. The class head, alternate
and temporary roots and HOME are redirected there before any store is built,
so no default or home store is ever touched.
"""
import contextlib
import gc
import inspect
import os
import pickle
import stat
import subprocess
import sys
import textwrap
from types import SimpleNamespace

import lmdb
import pytest
from hio.base import filing

import keri
from keri import __version__, kering
from keri.db import dbing
from keri.db.dbing import LMDBer

INVALID = "invalid exact target"
ERRORS = {
    "ExactTargetError": "exact target failure",
    "ExactTargetMissingError": "exact target missing",
    "ExactTargetExistsError": "exact target exists",
    "ExactTargetUnsafeError": "exact target unsafe",
    "ExactTargetChangedError": "exact target changed",
    "ExactTargetVersionError": "exact target version invalid",
}


# ---------------------------------------------------------------- fixtures


@pytest.fixture
def scratch(tmp_path, monkeypatch):
    """Redirect HOME and every LMDBer default root beneath tmp_path."""
    roots = {}
    for key in ("home", "primary", "temp", "R", "R2"):
        roots[key] = tmp_path / key
        roots[key].mkdir(mode=0o700)
    monkeypatch.setenv("HOME", str(roots["home"]))
    monkeypatch.setattr(LMDBer, "HeadDirPath", str(roots["primary"]))
    monkeypatch.setattr(LMDBer, "AltHeadDirPath", str(roots["home"]))
    monkeypatch.setattr(LMDBer, "TempHeadDir", str(roots["temp"]))
    return SimpleNamespace(root=tmp_path, **{k: str(v) for k, v in roots.items()})


def poison(mp):
    """Poison every legacy path an exact open must never take."""
    def poisoned(*pa, **kwa):
        raise AssertionError("legacy path reached")
    for attr in ("reopen", "remake", "exists", "_clearPath"):
        mp.setattr(filing.Filer, attr, poisoned)
    mp.setattr(dbing.os, "chmod", poisoned)
    mp.setattr(dbing.shutil, "rmtree", poisoned)


@pytest.fixture
def nolegacy(monkeypatch):
    poison(monkeypatch)


def tree(path):
    """Sorted (relpath, kind, size, ino) of everything at and below path."""
    out = []
    if not os.path.lexists(path):
        return out
    for dirpath, dirnames, filenames in os.walk(path, followlinks=False):
        for nm in sorted(dirnames + filenames):
            full = os.path.join(dirpath, nm)
            st = os.lstat(full)
            kind = "l" if stat.S_ISLNK(st.st_mode) else "d" if stat.S_ISDIR(st.st_mode) else "f"
            out.append((os.path.relpath(full, path), kind, st.st_size if kind == "f" else 0, st.st_ino))
    return sorted(out)


def fresh(head, name="n", base="b", cls=LMDBer, **kwa):
    """Provision an exact store and close it; return its path."""
    db = cls(name=name, base=base, headDirPath=head, reopen=False, **kwa)
    assert db.reopen(exact="fresh") is True
    path = db.path
    assert db.close() is True
    return path


def closed(head, name="n", base="b", cls=LMDBer, **kwa):
    return cls(name=name, base=base, headDirPath=head, reopen=False, **kwa)


def setver(path, raw):
    env = lmdb.open(path, create=False)
    try:
        with env.begin(write=True) as txn:
            if raw is None:
                txn.delete(b"__version__")
            else:
                txn.put(b"__version__", raw)
    finally:
        env.close()


class EnvProxy:
    """Wrap a live lmdb Environment so a test can fault close()."""

    def __init__(self, env, fail=None):
        self.real = env
        self.fail = fail
        self.closes = 0

    def close(self):
        self.closes += 1
        if self.fail is not None:
            raise self.fail
        self.real.close()

    def __getattr__(self, name):
        return getattr(self.real, name)


def proxied_open(monkeypatch, fail):
    real = lmdb.open
    made = []

    def opener(*pa, **kwa):
        env = EnvProxy(real(*pa, **kwa), fail)
        made.append(env)
        return env
    monkeypatch.setattr(dbing.lmdb, "open", opener)
    return made


def fds():
    return len(os.listdir("/dev/fd"))


@contextlib.contextmanager
def no_cyclic_gc():
    """Hold automatic cyclic garbage collection off across one descriptor
    measurement, from just before its baseline to after its strict checks.

    An earlier test can leave an unreachable reference cycle that still owns
    descriptors (W-93: test_escrowing.py's test_broker_nontrans and
    test_broker_trans never close their Regery(temp=True), so each LMDB
    environment keeps its five descriptors (lock.mdb, two POSIX semaphores
    on macOS, two on data.mdb) open until a cyclic pass reclaims it). An
    automatic pass between the two fds() samples then closes them and the
    count drops by five per environment. So collect once before the
    baseline, keep automatic collection off until the checks are done, and
    restore the previous state afterwards, even when a check fails.

    fds() itself never collects. A descriptor that the code under test
    releases only through the collector therefore stays open inside the
    measurement and fails the strict check, as does a retained one.
    """
    enabled = gc.isenabled()
    gc.collect()
    gc.disable()
    try:
        yield
    finally:
        if enabled:
            gc.enable()


class Unreachable:
    """A reference cycle owning one open descriptor: once dropped, only the
    cyclic collector can close it."""

    def __init__(self, path):
        self.fd = os.open(path, os.O_WRONLY | os.O_CREAT, 0o600)
        self.cycle = self

    def __del__(self):
        os.close(self.fd)


# ---------------------------------------------------------------- T1 ABI and defaults


def test_t1_signatures_are_pinned():
    assert str(inspect.signature(LMDBer.__init__)) == "(self, readonly=False, **kwa)"
    assert str(inspect.signature(LMDBer.reopen)) == "(self, readonly=False, *, exact=None, **kwa)"
    assert str(inspect.signature(LMDBer.close)) == "(self, clear=False)"
    assert isinstance(inspect.getattr_static(LMDBer, "exactPath"), classmethod)
    assert str(inspect.signature(LMDBer.exactPath)) == "(headDirPath, base, name)"


def test_t1_error_classes_have_fixed_literal_messages():
    base = kering.ExactTargetError
    assert issubclass(base, kering.KeriError) and not issubclass(base, kering.DatabaseError)
    for cname, message in ERRORS.items():
        klas = getattr(kering, cname)
        if klas is not base:
            assert klas.__bases__ == (base,)
        err = klas()
        assert str(err) == message and err.args == (message,)
        assert err.created is False and err.cleanupFailed is False
        err.created = True
        back = pickle.loads(pickle.dumps(err))
        assert type(back) is klas and str(back) == message
        assert back.created is True and back.cleanupFailed is False


@pytest.mark.parametrize("value", [None, "existing", "fresh", 0, ""])
@pytest.mark.parametrize("reopen", [True, False])
def test_t1_constructor_rejects_exact_before_effects(scratch, value, reopen):
    before = tree(scratch.root)
    with pytest.raises(TypeError) as ex:
        LMDBer(name="c", headDirPath=scratch.R, reopen=reopen, exact=value)
    assert str(ex.value) == "exact is reopen-only"
    assert tree(scratch.root) == before


def test_t1_legacy_unselected_reopen_is_unchanged(scratch, monkeypatch):
    calls = []
    real_exists, real_reopen = filing.Filer.exists, filing.Filer.reopen

    def exists(self, *pa, **kwa):
        calls.append("exists")
        return real_exists(self, *pa, **kwa)

    def reopen(self, *pa, **kwa):
        calls.append(("reopen", tuple(sorted(kwa))))
        return real_reopen(self, *pa, **kwa)
    monkeypatch.setattr(filing.Filer, "exists", exists)
    monkeypatch.setattr(filing.Filer, "reopen", reopen)

    db = LMDBer(name="lg", headDirPath=scratch.R, reopen=True)
    assert calls == ["exists", ("reopen", ("clean", "clear", "reuse"))]
    assert db.path == os.path.join(scratch.R, "keri", "db", "lg")
    assert db.opened and db.version == __version__ and db.readonly is False
    calls.clear()
    assert db.reopen(readonly=True) is True and db.readonly is True
    assert calls == ["exists", ("reopen", ())]
    assert db.reopen() is True and db.readonly is False      # legacy quirk preserved
    assert db.close(clear=True) is True and not os.path.exists(db.path)


def test_t1_legacy_positional_temp_and_fallback_are_unchanged(scratch):
    ro = LMDBer(True, name="p", headDirPath=scratch.R, reopen=False)
    assert ro.readonly is True and ro.path is None
    tmp = LMDBer(name="t", temp=True, reopen=True)
    assert tmp.path.startswith(scratch.temp) and tmp.version == __version__
    tmp.close(clear=True)
    assert not os.path.exists(tmp.path)
    dflt = LMDBer(name="d", reopen=True)                     # class head, redirected under scratch
    assert dflt.path == os.path.join(scratch.primary, "keri", "db", "d")
    dflt.close(clear=True)


def test_t1_new_and_legacy_instances_stay_unselected(scratch, monkeypatch):
    calls = []
    real = filing.Filer.reopen
    monkeypatch.setattr(filing.Filer, "reopen", lambda self, *pa, **kwa: calls.append(1) or real(self, *pa, **kwa))
    db = LMDBer(name="lg", headDirPath=scratch.R, reopen=True)
    assert db.exact is None and calls == [1]
    assert db.reopen(exact=None) is True and calls == [1, 1] and db.exact is None
    db.close()
    assert LMDBer(True, name="p", reopen=False).exact is None


def test_t1_exact_path_is_pure_and_literal(scratch, monkeypatch):
    probes = []

    def recorder(name):
        return lambda *pa, **kwa: probes.append(name)

    class Sub(LMDBer):
        TailDirPath = "keri/ks"
    head = "/nonexistent/w49/head"
    with monkeypatch.context() as m:
        for attr in ("stat", "lstat", "open", "listdir", "access", "mkdir"):
            m.setattr(dbing.os, attr, recorder(attr))
        for attr in ("exists", "expanduser", "realpath", "abspath"):
            m.setattr(dbing.os.path, attr, recorder(attr))
        got = (LMDBer.exactPath(head, "b", "n"), LMDBer.exactPath(head, "", "n"), Sub.exactPath(head, "", "n"))
    assert probes == []
    assert got == (os.path.join(head, "keri", "db", "b", "n"), os.path.join(head, "keri", "db", "n"),
                   "/nonexistent/w49/head/keri/ks/n")


@pytest.mark.parametrize("head", ["rel/head", "/", "//x", "/a/../b", "/a/./b", "/a/", "/a//b", "~/x",
                                  "/a/~b", "/a/b\x00"])
def test_t1_exact_path_rejects_bad_heads(head):
    with pytest.raises(ValueError) as ex:
        LMDBer.exactPath(head, "b", "n")
    assert str(ex.value) == INVALID


@pytest.mark.parametrize("base,name", [("b", ""), ("b", "."), ("b", ".."), ("b", "a/b"), ("b", "a\\b"),
                                       ("b", "a\x00"), (".", "n"), ("..", "n"), ("a/b", "n"), ("x\\y", "n")])
def test_t1_exact_path_rejects_bad_components(base, name):
    with pytest.raises(ValueError) as ex:
        LMDBer.exactPath("/abs/head", base, name)
    assert str(ex.value) == INVALID


class HostileStr(str):
    def __eq__(self, other):
        raise AssertionError("eq")

    __hash__ = str.__hash__

    def __repr__(self):
        raise AssertionError("repr")


class Hostile:
    def __bool__(self):
        raise AssertionError("bool")

    def __eq__(self, other):
        raise AssertionError("eq")

    __hash__ = object.__hash__

    def __repr__(self):
        raise AssertionError("repr")

    __str__ = __repr__


@pytest.mark.parametrize("args", [(b"/abs", "b", "n"), (None, "b", "n"), (HostileStr("/abs"), "b", "n"),
                                  ("/abs", None, "n"), ("/abs", "b", 0), ("/abs", "b", Hostile()),
                                  ("/abs", HostileStr("b"), "n")])
def test_t1_exact_path_rejects_wrong_types(args):
    with pytest.raises(TypeError) as ex:
        LMDBer.exactPath(*args)
    assert str(ex.value) == INVALID


def test_t1_exact_path_rejects_bad_class_tail():
    for tail in ("keri/../db", "keri//db", "/keri/db", "keri/db/", b"keri/db"):
        klas = type("Bad", (LMDBer,), {"TailDirPath": tail})
        with pytest.raises((ValueError, TypeError)) as ex:
            klas.exactPath("/abs", "b", "n")
        assert str(ex.value) == INVALID


@pytest.mark.parametrize("kwa,err", [
    (dict(exact=0), TypeError), (dict(exact=False), TypeError), (dict(exact=b"existing"), TypeError),
    (dict(exact=HostileStr("existing")), TypeError), (dict(exact=Hostile()), TypeError),
    (dict(exact="Existing"), ValueError), (dict(exact=""), ValueError),
    (dict(exact="existing", readonly=0), TypeError), (dict(exact="existing", readonly=None), TypeError),
    (dict(exact="existing", readonly=Hostile()), TypeError), (dict(exact="fresh", readonly=True), ValueError),
    (dict(exact="existing", temp=True), ValueError), (dict(exact="existing", temp=0), TypeError),
    (dict(exact="existing", clean=True), ValueError), (dict(exact="existing", clean=None), TypeError),
    (dict(exact="existing", clear=True), ValueError), (dict(exact="existing", clear=Hostile()), TypeError),
    (dict(exact="existing", filed=True), ValueError), (dict(exact="existing", extensioned=True), ValueError),
    (dict(exact="existing", reuse=1), TypeError),
    (dict(exact="existing", headDirPath="/elsewhere"), ValueError),
    (dict(exact="existing", headDirPath=b"/x"), TypeError),
    (dict(exact="existing", perm=0o700), ValueError), (dict(exact="existing", perm=True), TypeError),
    (dict(exact="existing", mode="r"), TypeError), (dict(exact="existing", fext=".x"), TypeError),
    (dict(exact="existing", db=object()), TypeError), (dict(exact="fresh", name="other"), TypeError),
])
def test_t1_reopen_validates_before_effects(scratch, nolegacy, kwa, err):
    db = closed(scratch.R)
    before = tree(scratch.root)
    with pytest.raises(err) as ex:
        db.reopen(**kwa)
    assert str(ex.value) == INVALID
    assert tree(scratch.root) == before
    assert db.exact is None and db.env is None and db.path is None and db.opened is False


@pytest.mark.parametrize("ctor,err", [
    (dict(headDirPath=Hostile()), TypeError),
    (dict(perm=0o755), ValueError), (dict(perm=0o1777), ValueError), (dict(perm=True), TypeError),
    (dict(perm="0o700"), TypeError), (dict(temp=True), ValueError), (dict(name=""), ValueError),
    (dict(name="a/b"), ValueError), (dict(base=".."), ValueError), (dict(headDirPath="rel"), ValueError),
])
def test_t1_reopen_checks_effective_instance_settings(scratch, nolegacy, ctor, err):
    kwa = dict(name="n", base="b", headDirPath=scratch.R, reopen=False)
    kwa.update(ctor)
    db = LMDBer(**kwa)
    before = tree(scratch.root)
    with pytest.raises(err) as ex:
        db.reopen(exact="fresh")
    assert str(ex.value) == INVALID
    assert tree(scratch.root) == before and db.exact is None


def test_t1_repeated_identical_head_perm_and_ignored_reuse_are_accepted(scratch, nolegacy):
    db = closed(scratch.R, perm=0o700)
    assert db.reopen(exact="fresh", readonly=False, headDirPath=scratch.R, perm=0o700, reuse=True,
                     temp=False, clean=False, clear=False, filed=False, extensioned=False) is True
    assert db.exact == "existing"
    assert stat.S_IMODE(os.stat(db.path).st_mode) == 0o700
    db.close()


def test_t1_first_selection_requires_a_closed_unused_instance(scratch):
    live = LMDBer(name="u", headDirPath=scratch.R, reopen=True)     # legacy, opened
    with pytest.raises(ValueError) as ex:
        live.reopen(exact="existing")
    assert str(ex.value) == INVALID and live.exact is None and live.opened
    live.close()
    with pytest.raises(ValueError):                                 # closed but already used
        live.reopen(exact="existing")
    assert live.exact is None


# ---------------------------------------------------------------- T2 existing targets


def test_t2_fresh_then_existing_round_trip(scratch, nolegacy, monkeypatch):
    path = fresh(scratch.R)
    assert path == LMDBer.exactPath(scratch.R, "b", "n")
    stamps = []
    monkeypatch.setattr(LMDBer, "setVer", lambda self, val: stamps.append(val))
    monkeypatch.setattr(dbing.os, "fchmod", lambda *pa: stamps.append("fchmod"))

    rw = closed(scratch.R)
    assert rw.reopen(exact="existing", readonly=False) is True
    assert (rw.exact, rw.readonly, rw.opened, rw.path) == ("existing", False, True, path)
    assert rw.env.path() == path and rw.version == __version__
    assert rw.reopen() is True and rw.readonly is False and rw.opened     # sticky selection, bare reopen
    assert rw.close() is True and rw.close() is True
    assert (rw.env, rw.opened, rw._version) == (None, False, None)

    ro = closed(scratch.R)
    assert ro.reopen(readonly=True, exact="existing") is True and ro.readonly is True
    with pytest.raises(lmdb.ReadonlyError):
        with ro.env.begin(write=True) as txn:
            txn.put(b"k", b"v")
    ro.close()
    assert stamps == []


def test_t2_two_heads_equal_names_and_decoys_are_independent(scratch, monkeypatch):
    dp = LMDBer(name="n", base="b", reopen=True)
    alt = LMDBer(name="n", base="b", headDirPath=scratch.home + "/.keri-alt", reopen=True)
    for decoy in (dp, alt):
        decoy.setVer("9.9.9")
        decoy.close()
    decoys = tree(scratch.primary) + tree(scratch.home)
    poison(monkeypatch)
    p1 = fresh(scratch.R)
    db = closed(scratch.R)
    assert db.reopen(exact="existing") is True and db.version == __version__ and db.path == p1
    db.close()
    other = closed(scratch.R2)
    with pytest.raises(kering.ExactTargetMissingError):
        other.reopen(exact="existing")
    assert tree(scratch.R2) == [] and tree(scratch.primary) + tree(scratch.home) == decoys
    assert fresh(scratch.R2) == LMDBer.exactPath(scratch.R2, "b", "n")
    assert tree(scratch.primary) + tree(scratch.home) == decoys


def test_t2_empty_base_omits_its_component(scratch, nolegacy):
    path = fresh(scratch.R, base="")
    assert path == os.path.join(scratch.R, "keri", "db", "n")
    db = closed(scratch.R, base="")
    assert db.reopen(exact="existing") is True
    db.close()


def _fault(scratch, case):
    """Apply a named fault to a provisioned store; return the expected error class."""
    path = fresh(scratch.R)
    data, lock = os.path.join(path, "data.mdb"), os.path.join(path, "lock.mdb")
    keri_dir = os.path.join(scratch.R, "keri")
    base_dir = os.path.dirname(path)
    E = kering
    if case == "head-missing":
        os.rename(scratch.R, scratch.R + ".gone")
        return E.ExactTargetMissingError
    if case == "tail-missing":
        os.rename(keri_dir, keri_dir + ".gone")
        return E.ExactTargetMissingError
    if case == "leaf-missing":
        os.rename(path, path + ".gone")
        return E.ExactTargetMissingError
    if case == "leaf-empty":
        os.remove(data), os.remove(lock)
        return E.ExactTargetMissingError
    if case == "data-missing":
        os.remove(data)
        return E.ExactTargetMissingError
    if case == "data-empty":
        open(data, "wb").close()
        return E.ExactTargetUnsafeError
    if case == "data-symlink":
        os.rename(data, data + ".real"), os.symlink(data + ".real", data)
        return E.ExactTargetUnsafeError
    if case == "data-hardlink":
        os.link(data, os.path.join(scratch.R, "extra-link"))
        return E.ExactTargetUnsafeError
    if case == "data-dir":
        os.remove(data), os.mkdir(data, 0o700)
        return E.ExactTargetUnsafeError
    if case == "data-group-writable":
        os.chmod(data, 0o620)
        return E.ExactTargetUnsafeError
    if case == "lock-symlink":
        os.rename(lock, lock + ".real"), os.symlink(lock + ".real", lock)
        return E.ExactTargetUnsafeError
    if case == "lock-hardlink":
        os.link(lock, os.path.join(scratch.R, "lock-link"))
        return E.ExactTargetUnsafeError
    if case == "leaf-symlink":
        os.rename(path, path + ".real"), os.symlink(path + ".real", path)
        return E.ExactTargetUnsafeError
    if case == "base-symlink":
        os.rename(base_dir, base_dir + ".real"), os.symlink(base_dir + ".real", base_dir)
        return E.ExactTargetUnsafeError
    if case == "tail-file":
        os.rename(keri_dir, keri_dir + ".real"), open(keri_dir, "wb").close()
        return E.ExactTargetUnsafeError
    if case == "head-symlink":
        os.rename(scratch.R, scratch.R + ".real"), os.symlink(scratch.R + ".real", scratch.R)
        return E.ExactTargetUnsafeError
    if case == "leaf-group-writable":
        os.chmod(path, 0o1770)
        return E.ExactTargetUnsafeError
    if case == "base-other-writable":
        os.chmod(base_dir, 0o702)
        return E.ExactTargetUnsafeError
    raise AssertionError(case)


FAULTS = ["head-missing", "tail-missing", "leaf-missing", "leaf-empty", "data-missing", "data-empty",
          "data-symlink", "data-hardlink", "data-dir", "data-group-writable", "lock-symlink",
          "lock-hardlink", "leaf-symlink", "base-symlink", "tail-file", "head-symlink",
          "leaf-group-writable", "base-other-writable"]


@pytest.mark.parametrize("readonly", [True, False])
@pytest.mark.parametrize("case", FAULTS)
def test_t2_existing_refuses_faults_at_admission_without_effects(scratch, monkeypatch, case, readonly):
    expected = _fault(scratch, case)
    poison(monkeypatch)
    opens = []
    monkeypatch.setattr(dbing.lmdb, "open", lambda *pa, **kwa: opens.append(1))
    monkeypatch.setattr(dbing.os, "fchmod", lambda *pa: opens.append("fchmod"))
    with no_cyclic_gc():
        before, start = tree(scratch.root), fds()
        db = closed(scratch.R)
        with pytest.raises(expected) as ex:
            db.reopen(exact="existing", readonly=readonly)
        assert type(ex.value) is expected and str(ex.value) == ERRORS[expected.__name__]
        assert ex.value.created is False and ex.value.cleanupFailed is False
        assert opens == [] and tree(scratch.root) == before and fds() == start
    assert (db.exact, db.env, db.opened, db.path) == ("existing", None, False, None)


def test_t2_foreign_owner_is_unsafe(scratch, nolegacy, monkeypatch):
    fresh(scratch.R)
    other = os.geteuid() + 1
    monkeypatch.setattr(dbing.os, "geteuid", lambda: other)
    with pytest.raises(kering.ExactTargetUnsafeError):
        closed(scratch.R).reopen(exact="existing")


def test_t2_foreign_owned_directory_is_unsafe(scratch, nolegacy, monkeypatch):
    path = fresh(scratch.R)
    target = os.stat(os.path.dirname(path)).st_ino            # the base component only
    real = os.fstat

    def fstat(fd):
        st = real(fd)
        if st.st_ino != target:
            return st
        return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, st.st_uid + 1, st.st_gid,
                               st.st_size, st.st_atime, st.st_mtime, st.st_ctime))
    monkeypatch.setattr(dbing.os, "fstat", fstat)
    with pytest.raises(kering.ExactTargetUnsafeError):
        closed(scratch.R).reopen(exact="existing")


def test_t2_absent_lock_is_allowed_and_may_appear(scratch, nolegacy):
    path = fresh(scratch.R)
    os.remove(os.path.join(path, "lock.mdb"))
    db = closed(scratch.R)
    assert db.reopen(exact="existing", readonly=True) is True
    assert os.path.exists(os.path.join(path, "lock.mdb"))         # LMDB reader coordination
    db.close()


@pytest.mark.parametrize("raw,ok", [
    (None, False), (b"\xff\xfe", False), (b"not-semver", False), (b"", False),
    (b"99.0.0", False), (b"2.99.0", False), (b"2.1.99", False),
    (b"1.0.0", True), (b"2.0.9", True), (b"2.1.0", True), (b"2.1.0-dev9", True), (b"2.1.0-rc.1", True),
])
@pytest.mark.parametrize("readonly", [True, False])
def test_t2_existing_version_rules(scratch, nolegacy, monkeypatch, raw, ok, readonly):
    path = fresh(scratch.R)
    setver(path, raw)
    stamps = []
    monkeypatch.setattr(LMDBer, "setVer", lambda self, val: stamps.append(val))
    data = os.path.join(path, "data.mdb")
    ident, content = os.stat(data).st_ino, open(data, "rb").read()
    db = closed(scratch.R)
    if ok:
        assert db.reopen(exact="existing", readonly=readonly) is True
        assert db.version == raw.decode() and db._version == raw.decode()
        db.close()
    else:
        with pytest.raises(kering.ExactTargetVersionError) as ex:
            db.reopen(exact="existing", readonly=readonly)
        assert str(ex.value) == "exact target version invalid" and ex.value.created is False
        assert db.env is None and db.opened is False and db.path is None
        if raw == b"\xff\xfe":
            assert isinstance(ex.value.__cause__, UnicodeDecodeError)
    assert stamps == []
    assert os.stat(data).st_ino == ident and open(data, "rb").read() == content


def test_t2_stale_version_cache_is_reset_each_attempt(scratch, nolegacy):
    path = fresh(scratch.R)
    db = closed(scratch.R)
    assert db.reopen(exact="existing") is True
    db._version = "0.0.1-stale"
    db.close()
    setver(path, b"2.0.0")
    db._version = "0.0.1-stale"
    assert db.reopen() is True and db.version == "2.0.0"
    db.close()
    os.rename(os.path.join(path, "data.mdb"), os.path.join(scratch.R, "aside"))
    db._version = "0.0.1-stale"
    with pytest.raises(kering.ExactTargetMissingError):
        db.reopen()
    assert db._version is None                                  # reset before the failed attempt


# ---------------------------------------------------------------- T3 races and fresh


def test_t3_fresh_creates_private_dirs_and_stamps_once(scratch, nolegacy, monkeypatch):
    real = LMDBer.setVer
    stamps = []

    def spy(self, val):
        stamps.append(val)
        return real(self, val)
    monkeypatch.setattr(LMDBer, "setVer", spy)
    db = closed(scratch.R)
    assert db.reopen(exact="fresh") is True
    assert stamps == [__version__] and db.exact == "existing" and db.version == __version__
    assert stat.S_IMODE(os.stat(db.path).st_mode) == LMDBer.Perm
    for part in ("keri", "keri/db", "keri/db/b"):
        mode = stat.S_IMODE(os.stat(os.path.join(scratch.R, part)).st_mode)
        assert mode & 0o077 == 0 and mode & 0o700 == 0o700
    assert db.reopen() is True and stamps == [__version__]       # now existing: no second stamp
    db.close()


def test_t3_fresh_shares_existing_intermediates(scratch, nolegacy):
    fresh(scratch.R, name="one")
    fresh(scratch.R, name="two")
    assert sorted(os.listdir(os.path.join(scratch.R, "keri", "db", "b"))) == ["one", "two"]


@pytest.mark.parametrize("case", ["empty-leaf", "leaf-symlink", "stamped-leaf"])
def test_t3_fresh_refuses_any_existing_leaf(scratch, nolegacy, case):
    path = LMDBer.exactPath(scratch.R, "b", "n")
    os.makedirs(os.path.dirname(path), mode=0o700)
    if case == "empty-leaf":
        os.mkdir(path, 0o700)
    elif case == "leaf-symlink":
        os.symlink(scratch.R2, path)
    else:
        os.rmdir(os.path.dirname(path))
        fresh(scratch.R)
    before = tree(scratch.root)
    db = closed(scratch.R)
    with pytest.raises(kering.ExactTargetExistsError) as ex:
        db.reopen(exact="fresh")
    assert ex.value.created is False and tree(scratch.root) == before
    assert db.exact == "fresh"


def test_t3_fresh_refuses_unsafe_intermediates(scratch, nolegacy):
    os.mkdir(os.path.join(scratch.R, "keri"), 0o700)
    os.symlink(scratch.R2, os.path.join(scratch.R, "keri", "db"))
    with pytest.raises(kering.ExactTargetUnsafeError) as ex:
        closed(scratch.R).reopen(exact="fresh")
    assert ex.value.created is False and tree(scratch.R2) == []


def test_t3_fresh_requires_an_existing_head(scratch, nolegacy):
    db = LMDBer(name="n", base="b", headDirPath=os.path.join(scratch.R, "nohead"), reopen=False)
    with pytest.raises(kering.ExactTargetMissingError):
        db.reopen(exact="fresh")
    assert tree(scratch.R) == []


def _assert_failed_fresh_left_in_place(scratch, db):
    path = LMDBer.exactPath(scratch.R, "b", "n")
    assert os.path.isdir(path)
    assert db.exact == "fresh" and db.env is None and db.opened is False and db.path is None
    left = tree(scratch.root)
    with pytest.raises(kering.ExactTargetExistsError):
        db.reopen(exact="fresh")                                 # sticky: retry refuses the survivor
    assert db.exact == "fresh" and tree(scratch.root) == left


def test_t3_fresh_failure_after_mkdir_keeps_leaf(scratch, nolegacy, monkeypatch):
    def boom(fd, mode):
        raise PermissionError("fchmod")
    db = closed(scratch.R)
    with monkeypatch.context() as m:
        m.setattr(dbing.os, "fchmod", boom)
        with pytest.raises(kering.ExactTargetUnsafeError) as ex:
            db.reopen(exact="fresh")
    assert ex.value.created is True and isinstance(ex.value.__cause__, PermissionError)
    _assert_failed_fresh_left_in_place(scratch, db)


def test_t3_fresh_intermediate_mkdir_failure_is_unsafe_and_not_created(scratch, nolegacy, monkeypatch):
    real = dbing.os.mkdir
    calls = []

    def mkdir(part, mode=0o777, *, dir_fd=None):
        calls.append((part, mode))
        if part == "db":
            raise PermissionError("mkdir")
        return real(part, mode, dir_fd=dir_fd)
    db = closed(scratch.R)
    with monkeypatch.context() as m:
        m.setattr(dbing.os, "mkdir", mkdir)
        with pytest.raises(kering.ExactTargetUnsafeError) as ex:
            db.reopen(exact="fresh")
    assert ex.value.created is False and isinstance(ex.value.__cause__, PermissionError)
    assert calls == [("keri", 0o700), ("db", 0o700)]
    assert tree(scratch.R) == [("keri", "d", 0, os.stat(os.path.join(scratch.R, "keri")).st_ino)]
    assert db.exact == "fresh" and db.env is None


def test_t3_fresh_native_open_failure_propagates_unchanged(scratch, nolegacy, monkeypatch):
    err = lmdb.Error("native")

    def opener(*pa, **kwa):
        raise err
    db = closed(scratch.R)
    with monkeypatch.context() as m:
        m.setattr(dbing.lmdb, "open", opener)
        with pytest.raises(lmdb.Error) as ex:
            db.reopen(exact="fresh")
    assert ex.value is err
    _assert_failed_fresh_left_in_place(scratch, db)


@pytest.mark.parametrize("step", ["read", "write", "readback"])
def test_t3_fresh_version_step_failures(scratch, nolegacy, monkeypatch, step):
    db = closed(scratch.R)
    with monkeypatch.context() as m:
        _fresh_version_fault(m, db, step)
    _assert_failed_fresh_left_in_place(scratch, db)
    assert os.path.exists(os.path.join(LMDBer.exactPath(scratch.R, "b", "n"), "data.mdb"))


def _fresh_version_fault(monkeypatch, db, step):
    made = proxied_open(monkeypatch, None)
    real_get, real_set = LMDBer.getVer, LMDBer.setVer
    seen = []

    def getVer(self):
        seen.append("get")
        if step == "read":
            raise lmdb.Error("read")
        if step == "readback" and "set" in seen:
            return "0.0.0"
        return real_get(self)

    def setVer(self, val):
        seen.append("set")
        if step == "write":
            raise lmdb.Error("write")
        return real_set(self, val)
    monkeypatch.setattr(LMDBer, "getVer", getVer)
    monkeypatch.setattr(LMDBer, "setVer", setVer)
    if step == "readback":
        with pytest.raises(kering.ExactTargetVersionError) as ex:
            db.reopen(exact="fresh")
        assert ex.value.created is True and ex.value.cleanupFailed is False
    else:
        with pytest.raises(lmdb.Error) as ex:
            db.reopen(exact="fresh")
        assert str(ex.value) == step
    assert made[0].closes == 1


def test_t3_fresh_refuses_unexpected_contents(scratch, nolegacy, monkeypatch):
    real = dbing.os.fchmod

    def plant(fd, mode):
        real(fd, mode)
        with open(os.open("data.mdb", os.O_WRONLY | os.O_CREAT, 0o600, dir_fd=fd), "wb") as f:
            f.write(b"planted")
    db = closed(scratch.R)
    with monkeypatch.context() as m:
        m.setattr(dbing.os, "fchmod", plant)
        with pytest.raises(kering.ExactTargetChangedError) as ex:
            db.reopen(exact="fresh")
    assert ex.value.created is True
    path = LMDBer.exactPath(scratch.R, "b", "n")
    assert open(os.path.join(path, "data.mdb"), "rb").read() == b"planted"


def test_t3_cancellation_after_native_open_closes_and_propagates(scratch, nolegacy, monkeypatch):
    made = proxied_open(monkeypatch, None)
    monkeypatch.setattr(LMDBer, "getVer", lambda self: (_ for _ in ()).throw(KeyboardInterrupt()))
    with no_cyclic_gc():
        start = fds()
        db = closed(scratch.R)
        with pytest.raises(KeyboardInterrupt):
            db.reopen(exact="fresh")
        assert made[0].closes == 1 and db.env is None and fds() == start


def _race_script():
    return textwrap.dedent("""
        import os, sys, time
        head, ready, go, out, dbpath = sys.argv[1:6]
        from keri.db import dbing
        from keri import kering
        open(ready, "w").close()
        while not os.path.exists(go):
            time.sleep(0.001)
        db = dbing.LMDBer(name="n", base="b", headDirPath=head, reopen=False)
        try:
            res = "won" if db.reopen(exact="fresh") is True else "odd"
            db.close()
        except kering.ExactTargetExistsError:
            res = "lost"
        with open(out, "w") as f:
            f.write(res)
    """)


def race(scratch, script, n=2):
    env = dict(os.environ)
    env["HOME"] = scratch.home
    env["PYTHONPATH"] = os.path.dirname(os.path.dirname(keri.__file__))
    env["DYLD_FALLBACK_LIBRARY_PATH"] = ":".join(
        [env.get("DYLD_FALLBACK_LIBRARY_PATH", ""), os.path.expanduser("~/lib"),
         "/opt/homebrew/lib", "/usr/local/lib", "/usr/lib"]).strip(":")
    go = os.path.join(scratch.root, "go")
    procs, outs, readies = [], [], []
    for i in range(n):
        ready, out = os.path.join(scratch.root, f"ready{i}"), os.path.join(scratch.root, f"out{i}")
        readies.append(ready), outs.append(out)
        procs.append(subprocess.Popen([sys.executable, "-c", script, scratch.R, ready, go, out, ""],
                                      env=env, cwd=scratch.root, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE))
    import time
    deadline = time.monotonic() + 60
    while not all(os.path.exists(r) for r in readies):
        assert time.monotonic() < deadline and all(p.poll() is None for p in procs)
        time.sleep(0.005)
    open(go, "w").close()
    for p in procs:
        _, err = p.communicate(timeout=60)
        assert p.returncode == 0, err.decode(errors="replace")[-2000:]
    return sorted(open(o).read() for o in outs)


def test_t3_barrier_race_has_exactly_one_fresh_winner(scratch):
    dp = LMDBer(name="n", base="b", reopen=True)               # decoy at the redirected class head
    dp.close()
    decoy = tree(scratch.primary)
    assert race(scratch, _race_script()) == ["lost", "won"]
    db = closed(scratch.R)
    assert db.reopen(exact="existing", readonly=True) is True and db.version == __version__
    db.close()
    assert tree(scratch.primary) == decoy and tree(scratch.home) == []


# ---------------------------------------------------------------- T3/H1 checkpoint detection


def _between(monkeypatch, before=None, after=None):
    """Run hooks immediately before and after the native open."""
    real = lmdb.open

    def opener(path, *pa, **kwa):
        if before:
            before(path)
        env = real(path, *pa, **kwa)
        if after:
            after(path)
        return env
    monkeypatch.setattr(dbing.lmdb, "open", opener)


def test_t3_h1_writable_data_removed_before_open_is_detected_and_left(scratch, nolegacy, monkeypatch):
    path = fresh(scratch.R)
    data = os.path.join(path, "data.mdb")
    old = os.stat(data).st_ino
    aside = os.path.join(scratch.R, "aside")
    _between(monkeypatch, before=lambda p: (os.link(data, aside), os.remove(data)))
    db = closed(scratch.R)
    with pytest.raises(kering.ExactTargetChangedError) as ex:
        db.reopen(exact="existing", readonly=False)
    assert ex.value.created is False and db.env is None and db.opened is False
    assert os.path.exists(data) and os.stat(data).st_ino != old      # native file left, reported, not deleted
    assert sorted(os.listdir(path)) == ["data.mdb", "lock.mdb"]      # native files actually left


def test_t3_h1_readonly_data_removed_before_open_fails_natively(scratch, nolegacy, monkeypatch):
    path = fresh(scratch.R)
    data = os.path.join(path, "data.mdb")
    _between(monkeypatch, before=lambda p: os.remove(data))
    with pytest.raises(lmdb.Error) as ex:
        closed(scratch.R).reopen(exact="existing", readonly=True)
    assert not isinstance(ex.value, kering.ExactTargetError) and not os.path.exists(data)


@pytest.mark.parametrize("readonly", [True, False])
def test_t3_h1_leaf_removed_before_open_is_not_recreated(scratch, nolegacy, monkeypatch, readonly):
    path = fresh(scratch.R)
    _between(monkeypatch, before=lambda p: os.rename(path, path + ".gone"))
    with pytest.raises(lmdb.Error):
        closed(scratch.R).reopen(exact="existing", readonly=readonly)
    assert not os.path.exists(path)


@pytest.mark.parametrize("readonly", [True, False])
def test_t3_h1_replacement_before_open_is_detected(scratch, nolegacy, monkeypatch, readonly):
    path = fresh(scratch.R)
    data = os.path.join(path, "data.mdb")

    def swap(p):
        with open(data, "rb") as f, open(os.open(data + ".new", os.O_WRONLY | os.O_CREAT, 0o600), "wb") as g:
            g.write(f.read())
        os.replace(data + ".new", data)
    _between(monkeypatch, before=swap)
    with pytest.raises(kering.ExactTargetChangedError):
        closed(scratch.R).reopen(exact="existing", readonly=readonly)


@pytest.mark.parametrize("what", ["data", "leaf", "lock"])
def test_t3_h1_changes_after_open_are_detected(scratch, nolegacy, monkeypatch, what):
    path = fresh(scratch.R)
    target = {"data": os.path.join(path, "data.mdb"), "lock": os.path.join(path, "lock.mdb"),
              "leaf": path}[what]
    _between(monkeypatch, after=lambda p: os.rename(target, target + ".moved"))
    db = closed(scratch.R)
    with pytest.raises(kering.ExactTargetChangedError):
        db.reopen(exact="existing")
    assert db.env is None and db.opened is False


@pytest.mark.parametrize("readonly", [True, False])
def test_t3_h1_directory_swap_keeping_data_identity_is_detected(scratch, nolegacy, monkeypatch, readonly):
    path = fresh(scratch.R)
    data = os.path.join(path, "data.mdb")
    ident = os.stat(data).st_ino

    def swap(p):
        os.mkdir(path + ".new", 0o700)
        for fname in ("data.mdb", "lock.mdb"):
            os.rename(os.path.join(path, fname), os.path.join(path + ".new", fname))   # same inodes
        os.rename(path, path + ".old")
        os.rename(path + ".new", path)
    _between(monkeypatch, before=swap)
    db = closed(scratch.R)
    with pytest.raises(kering.ExactTargetChangedError):
        db.reopen(exact="existing", readonly=readonly)
    assert os.stat(data).st_ino == ident and db.env is None


def test_t3_environment_path_mismatch_is_detected(scratch, nolegacy, monkeypatch):
    fresh(scratch.R)
    made = proxied_open(monkeypatch, None)
    monkeypatch.setattr(EnvProxy, "path", lambda self: self.real.path() + "-elsewhere", raising=False)
    db = closed(scratch.R)
    with pytest.raises(kering.ExactTargetChangedError):
        db.reopen(exact="existing")
    assert made[0].closes == 1 and db.env is None


def test_t3_aba_restored_replacement_is_a_documented_limit(scratch, nolegacy, monkeypatch):
    path = fresh(scratch.R)
    data = os.path.join(path, "data.mdb")

    def aba(p):
        os.rename(data, data + ".aside")
        open(data, "wb").close()
        os.replace(data + ".aside", data)          # restored before the open: not detectable
    _between(monkeypatch, before=aba)
    db = closed(scratch.R)
    assert db.reopen(exact="existing") is True     # detection only, never atomic prevention
    db.close()


# ---------------------------------------------------------------- T4 custody


def test_t4_selected_close_rejects_clear_before_effects(scratch, nolegacy):
    db = closed(scratch.R)
    db.reopen(exact="fresh")
    env = db.env
    for bad, err in ((True, ValueError), (1, TypeError), (Hostile(), TypeError)):
        with pytest.raises(err) as ex:
            db.close(clear=bad)
        assert str(ex.value) == INVALID and db.env is env and db.opened
    assert db.close(clear=False) is True and os.path.isdir(db.path)


def test_t4_close_failure_keeps_handle_and_prohibits_reopen(scratch, nolegacy, monkeypatch):
    fresh(scratch.R)
    boom = OSError("close")
    made = proxied_open(monkeypatch, boom)
    db = closed(scratch.R)
    assert db.reopen(exact="existing") is True
    with pytest.raises(OSError) as ex:
        db.close()
    assert ex.value is boom and db.env is made[0] and db.opened is False
    with pytest.raises(ValueError) as ex2:
        db.reopen()
    assert str(ex2.value) == INVALID
    made[0].fail = None
    assert db.close() is True and db.env is None and made[0].closes == 2
    with pytest.raises(ValueError):
        db.reopen(exact="existing")


def test_t4_failed_cleanup_after_base_failure_is_chained_and_reported(scratch, nolegacy, monkeypatch):
    path = fresh(scratch.R)
    setver(path, b"99.0.0")
    boom = OSError("close")
    made = proxied_open(monkeypatch, boom)
    db = closed(scratch.R)
    with pytest.raises(kering.ExactTargetVersionError) as ex:
        db.reopen(exact="existing")
    err = ex.value
    assert err.cleanupFailed is True and err.created is False
    chain, seen = err, []
    while chain is not None and len(seen) < 10:
        seen.append(chain)
        chain = chain.__context__
    assert boom in seen
    assert db.env is made[0] and db.opened is False
    with pytest.raises(ValueError):
        db.reopen()
    made[0].fail = None
    assert db.close() is True


def test_t4_reopen_of_a_live_selected_env_closes_it_first(scratch, nolegacy, monkeypatch):
    fresh(scratch.R)
    made = proxied_open(monkeypatch, None)
    db = closed(scratch.R)
    db.reopen(exact="existing")
    assert db.reopen(readonly=True) is True and made[0].closes == 1 and db.env is made[1]
    db.close()


def test_t4_retarget_and_mode_switch_are_refused(scratch, nolegacy):
    fresh(scratch.R)
    db = closed(scratch.R)
    db.reopen(exact="existing")
    env = db.env
    with pytest.raises(ValueError):
        db.reopen(exact="fresh")
    db.name = "other"
    with pytest.raises(ValueError):
        db.reopen()
    db.name = "n"
    db.headDirPath = scratch.R2
    with pytest.raises(ValueError):
        db.reopen()
    db.headDirPath = scratch.R
    db.perm = 0o700
    with pytest.raises(ValueError):
        db.reopen()
    db.perm = LMDBer.Perm
    assert db.env is env and db.opened
    assert db.reopen() is True
    db.close()


def test_t4_validation_failures_release_descriptors(scratch, nolegacy):
    fresh(scratch.R)
    with no_cyclic_gc():
        start = fds()
        for _ in range(50):
            with pytest.raises(kering.ExactTargetMissingError):
                LMDBer(name="missing", base="b", headDirPath=scratch.R, reopen=False).reopen(exact="existing")
            with pytest.raises(kering.ExactTargetExistsError):
                closed(scratch.R).reopen(exact="fresh")
        assert fds() == start


def test_t4_native_cancellation_during_open_propagates_and_releases(scratch, nolegacy, monkeypatch):
    fresh(scratch.R)

    def opener(*pa, **kwa):
        raise KeyboardInterrupt
    monkeypatch.setattr(dbing.lmdb, "open", opener)
    with no_cyclic_gc():
        start = fds()
        db = closed(scratch.R)
        with pytest.raises(KeyboardInterrupt):
            db.reopen(exact="existing")
        assert fds() == start and db.env is None and db.exact == "existing"


# ---------------------------------------------------------------- the descriptor measurement itself (W-93)


def test_measurement_settles_earlier_garbage_before_its_baseline(tmp_path):
    """The W-93 flake in miniature: an earlier test's unreachable cycle owns
    a descriptor; a cyclic pass between two samples drops the count. Inside
    no_cyclic_gc() it was collected before the baseline, so no later pass
    can change the count."""
    enabled = gc.isenabled()
    gc.collect()
    gc.disable()
    try:
        empty = fds()
        Unreachable(tmp_path / "earlier")
        assert fds() == empty + 1                 # still open: nothing reclaimed it yet
        gc.collect()
        assert fds() == empty                     # a pass between samples drops the count
        Unreachable(tmp_path / "earlier-again")
        assert fds() == empty + 1
        with no_cyclic_gc():
            start = fds()
            assert start == empty                 # collected before the baseline
            gc.collect()
            assert fds() == start
    finally:
        if enabled:
            gc.enable()


def test_measurement_fails_on_a_retained_descriptor(tmp_path):
    with no_cyclic_gc():
        start = fds()
        held = os.open(tmp_path / "held", os.O_WRONLY | os.O_CREAT, 0o600)
        try:
            assert fds() == start + 1            # the strict fds() == start check would fail
        finally:
            os.close(held)
        assert fds() == start


def test_measurement_fails_on_cleanup_left_to_the_collector(tmp_path):
    with no_cyclic_gc():
        start = fds()
        Unreachable(tmp_path / "cycle")
        for _ in range(100_000):                 # enough allocation to trigger automatic passes
            [[]]
        assert fds() == start + 1                # automatic passes are off: still open, check fails
    gc.collect()                                 # release it so nothing carries into the next test
    assert fds() == start


@pytest.mark.parametrize("enabled", [True, False])
def test_measurement_restores_the_collector_state_after_a_failed_check(enabled):
    prior = gc.isenabled()
    gc.enable() if enabled else gc.disable()
    try:
        with pytest.raises(AssertionError):
            with no_cyclic_gc():
                assert not gc.isenabled()
                assert fds() == -1
        assert gc.isenabled() is enabled
    finally:
        gc.enable() if prior else gc.disable()
