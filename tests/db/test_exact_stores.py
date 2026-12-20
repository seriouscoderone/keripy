# -*- encoding: utf-8 -*-
"""
tests.db.test_exact_stores module

W-49, ADR-012 Set S (L-7/L-9): exact LMDB targets through every persistent
LMDBer subclass: Keeper, Baser, Reger, Noter, Mailboxer and RegBaser.

T1 constructor guard, T2 existing targets and Baser refusals, T3 fresh,
barrier race and H1 checkpoint detection, T4 custody, T9 import with the CLI
poisoned. Every store lives under a per-test scratch root, with HOME and the
class head, alternate and temporary roots redirected there first.
"""
import os
import stat
import subprocess
import sys
import textwrap
import time
from types import SimpleNamespace

import lmdb
import pytest
from hio.base import filing

import keri
from keri import __version__, kering
from keri.acdc.regbasing import RegBaser
from keri.app.keeping import Keeper
from keri.app.notifying import Noter
from keri.app.storing import Mailboxer
from keri.db import dbing
from keri.db.basing import Baser
from keri.db.dbing import LMDBer
from keri.recording import HabitatRecord
from keri.vdr.eventing import Reger

INVALID = "invalid exact target"

# class, named handle created by its reopen, value its reopen returns ("opened" or "env")
STORES = [
    (Keeper, "gbls", "opened"),
    (Baser, "habs", "env"),
    (Reger, "tvts", "env"),
    (Noter, "notes", "env"),
    (Mailboxer, "tpcs", "env"),
    (RegBaser, "evts", "opened"),
]
IDS = [klas.__name__ for klas, _, _ in STORES]


@pytest.fixture
def scratch(tmp_path, monkeypatch):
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
    def poisoned(*pa, **kwa):
        raise AssertionError("legacy path reached")
    for attr in ("reopen", "remake", "exists", "_clearPath"):
        mp.setattr(filing.Filer, attr, poisoned)
    mp.setattr(dbing.os, "chmod", poisoned)
    mp.setattr(dbing.shutil, "rmtree", poisoned)


def tree(path):
    out = []
    for dirpath, dirnames, filenames in os.walk(path, followlinks=False):
        for nm in sorted(dirnames + filenames):
            full = os.path.join(dirpath, nm)
            st = os.lstat(full)
            kind = "d" if stat.S_ISDIR(st.st_mode) else "f"
            out.append((os.path.relpath(full, path), kind, st.st_size if kind == "f" else 0, st.st_ino))
    return sorted(out)


def closed(klas, head, name="n", base="b"):
    return klas(name=name, base=base, headDirPath=head, reopen=False)


def expected_return(db, kind):
    return True if kind == "opened" else db.env


def fresh(klas, head, name="n", base="b"):
    db = closed(klas, head, name, base)
    db.reopen(exact="fresh")
    path = db.path
    assert db.close() is True
    return path


def named(path):
    """Names in the main database of the environment at path (named stores live there)."""
    env = lmdb.open(path, create=False, readonly=True, max_dbs=1)
    try:
        with env.begin() as txn:
            return sorted(k for k, _ in txn.cursor())
    finally:
        env.close()


def decoys(klas):
    """Same-name stores at an alternate-style head and at the redirected class head.

    Built in that order: legacy exists() consults only the class heads, so a
    same-name legacy store built after the class-head one is never stamped (F-33)."""
    made = []
    for kwa in ({"headDirPath": os.path.join(os.environ["HOME"], ".keri-alt")}, {}):
        db = klas(name="n", base="b", reopen=True, **kwa)
        db.close()
        made.append(db.path)
    return made


class EnvProxy:
    def __init__(self, env, fail=None):
        self.real, self.fail, self.closes = env, fail, 0

    def close(self):
        self.closes += 1
        if self.fail is not None:
            raise self.fail
        self.real.close()

    def __getattr__(self, name):
        return getattr(self.real, name)


# ---------------------------------------------------------------- T1


@pytest.mark.parametrize("klas", [s[0] for s in STORES], ids=IDS)
@pytest.mark.parametrize("value", [None, "existing", "fresh"])
@pytest.mark.parametrize("reopen", [True, False])
def test_t1_every_store_constructor_rejects_exact(scratch, klas, value, reopen):
    before = tree(scratch.root)
    with pytest.raises(TypeError) as ex:
        klas(name="n", base="b", headDirPath=scratch.R, reopen=reopen, exact=value)
    assert str(ex.value) == "exact is reopen-only"
    assert tree(scratch.root) == before


@pytest.mark.parametrize("klas", [s[0] for s in STORES], ids=IDS)
def test_t1_exact_path_uses_each_class_tail(klas):
    assert klas.exactPath("/h", "b", "n") == os.path.join("/h", klas.TailDirPath, "b", "n")


# ---------------------------------------------------------------- T2


@pytest.mark.parametrize("base", ["", "b"])
@pytest.mark.parametrize("klas,handle,kind", STORES, ids=IDS)
def test_t2_fresh_existing_round_trip(scratch, monkeypatch, klas, handle, kind, base):
    made = decoys(klas)
    before = tree(scratch.primary) + tree(scratch.home)
    poison(monkeypatch)

    db = closed(klas, scratch.R, base=base)
    ret = db.reopen(exact="fresh")
    assert ret is expected_return(db, kind) and db.opened
    assert db.path == klas.exactPath(scratch.R, base, "n") and db.path not in made
    assert getattr(db, handle) is not None and db.exact == "existing" and db.version == __version__
    assert db.close() is True

    for readonly in (False, True):
        db = closed(klas, scratch.R, base=base)
        ret = db.reopen(exact="existing", readonly=readonly)
        assert ret is expected_return(db, kind) and db.readonly is readonly
        assert getattr(db, handle) is not None and db.version == __version__
        assert db.reopen(readonly=readonly) is expected_return(db, kind)      # bare reopen keeps selection
        assert db.close() is True and db.env is None
    assert tree(scratch.primary) + tree(scratch.home) == before


@pytest.mark.parametrize("klas,handle,kind", STORES, ids=IDS)
def test_t2_two_heads_equal_names(scratch, monkeypatch, klas, handle, kind):
    poison(monkeypatch)
    p1 = fresh(klas, scratch.R)
    with pytest.raises(kering.ExactTargetMissingError):
        closed(klas, scratch.R2).reopen(exact="existing")
    assert tree(scratch.R2) == []
    p2 = fresh(klas, scratch.R2)
    assert p1 != p2 and os.path.relpath(p1, scratch.R) == os.path.relpath(p2, scratch.R2)
    db = closed(klas, scratch.R2)
    db.reopen(exact="existing")
    assert db.path == p2
    db.close()


def test_t2_named_store_creation_is_a_subclass_effect_not_a_base_effect(scratch, monkeypatch):
    poison(monkeypatch)
    raw = type("RawKs", (LMDBer,), {"TailDirPath": Keeper.TailDirPath})
    path = fresh(raw, scratch.R)
    assert path == Keeper.exactPath(scratch.R, "b", "n")
    assert named(path) == [b"__version__"]

    base = closed(raw, scratch.R)
    base.reopen(exact="existing")                          # base writable open creates nothing named
    base.close()
    assert named(path) == [b"__version__"]

    ro = closed(Keeper, scratch.R)
    with pytest.raises(lmdb.ReadonlyError):               # readonly cannot create a missing named store
        ro.reopen(exact="existing", readonly=True)
    assert ro.opened is True and ro.env is not None        # base returned: the caller owns cleanup
    assert ro.close() is True and named(path) == [b"__version__"]

    rw = closed(Keeper, scratch.R)
    assert rw.reopen(exact="existing") is True             # writable subclass reopen creates them
    rw.close()
    assert b"gbls." in named(path) and len(named(path)) > 2


def test_t2_baser_behind_version_is_refused_by_its_own_migration_gate(scratch, monkeypatch):
    poison(monkeypatch)
    path = fresh(Baser, scratch.R)
    env = lmdb.open(path, create=False, max_dbs=1)
    with env.begin(write=True) as txn:
        txn.put(b"__version__", b"1.0.0")
    env.close()
    data = os.path.join(path, "data.mdb")
    content = open(data, "rb").read()
    db = closed(Baser, scratch.R)
    with pytest.raises(kering.DatabaseError):
        db.reopen(exact="existing", readonly=True)
    assert db.version == "1.0.0" and db.opened                # LMDBer accepted behind; Baser refused
    assert db.close() is True
    assert open(data, "rb").read() == content


def test_t2_baser_orphan_is_refused_by_a_readonly_probe(scratch, monkeypatch):
    poison(monkeypatch)
    db = closed(Baser, scratch.R)
    db.reopen(exact="fresh")
    db.habs.put(keys="orphan", val=HabitatRecord(hid="E" + "A" * 43, name="orphan"))
    db.close()
    data = os.path.join(db.path, "data.mdb")
    content = open(data, "rb").read()
    probe = closed(Baser, scratch.R)
    with pytest.raises(lmdb.ReadonlyError):
        probe.reopen(exact="existing", readonly=True)
    assert probe.close() is True and open(data, "rb").read() == content
    assert probe.exact == "existing"


# ---------------------------------------------------------------- T3


RACE = textwrap.dedent("""
    import importlib, os, sys, time
    modname, clsname, head, ready, go, out = sys.argv[1:7]
    klas = getattr(importlib.import_module(modname), clsname)
    from keri import kering
    open(ready, "w").close()
    while not os.path.exists(go):
        time.sleep(0.001)
    db = klas(name="n", base="b", headDirPath=head, reopen=False)
    try:
        db.reopen(exact="fresh")
        res = "won" if db.opened and db.exact == "existing" else "odd"
        db.close()
    except kering.ExactTargetExistsError:
        res = "lost"
    with open(out, "w") as f:
        f.write(res)
""")


def child_env(scratch):
    env = dict(os.environ)
    env["HOME"] = scratch.home
    env["PYTHONPATH"] = os.path.dirname(os.path.dirname(keri.__file__))
    env["DYLD_FALLBACK_LIBRARY_PATH"] = ":".join(
        [env.get("DYLD_FALLBACK_LIBRARY_PATH", ""), os.path.expanduser("~/lib"),
         "/opt/homebrew/lib", "/usr/local/lib", "/usr/lib"]).strip(":")
    return env


@pytest.mark.parametrize("klas,handle,kind", STORES, ids=IDS)
def test_t3_barrier_race_has_exactly_one_winner(scratch, klas, handle, kind):
    made = decoys(klas)
    before = tree(scratch.primary) + tree(scratch.home)
    go = os.path.join(scratch.root, "go")
    procs, outs, readies = [], [], []
    for i in range(2):
        ready, out = os.path.join(scratch.root, f"ready{i}"), os.path.join(scratch.root, f"out{i}")
        readies.append(ready), outs.append(out)
        procs.append(subprocess.Popen(
            [sys.executable, "-c", RACE, klas.__module__, klas.__name__, scratch.R, ready, go, out],
            env=child_env(scratch), cwd=scratch.root, stdout=subprocess.PIPE, stderr=subprocess.PIPE))
    deadline = time.monotonic() + 90
    while not all(os.path.exists(r) for r in readies):
        assert time.monotonic() < deadline and all(p.poll() is None for p in procs)
        time.sleep(0.005)
    open(go, "w").close()
    for p in procs:
        _, err = p.communicate(timeout=90)
        assert p.returncode == 0, err.decode(errors="replace")[-2000:]
    assert sorted(open(o).read() for o in outs) == ["lost", "won"]
    db = closed(klas, scratch.R)
    db.reopen(exact="existing", readonly=True)
    assert db.version == __version__ and getattr(db, handle) is not None
    db.close()
    assert tree(scratch.primary) + tree(scratch.home) == before and all(os.path.isdir(m) for m in made)


@pytest.mark.parametrize("klas,handle,kind", STORES, ids=IDS)
def test_t3_h1_writable_replacement_is_refused_before_named_stores(scratch, monkeypatch, klas, handle, kind):
    poison(monkeypatch)
    path = fresh(klas, scratch.R)
    data = os.path.join(path, "data.mdb")
    old = os.stat(data).st_ino
    aside = os.path.join(scratch.R, "aside")
    real = lmdb.open

    def opener(p, *pa, **kwa):
        os.link(data, aside)
        os.remove(data)                       # a nonparticipant removes data between checkpoints
        return real(p, *pa, **kwa)
    monkeypatch.setattr(dbing.lmdb, "open", opener)
    db = closed(klas, scratch.R)
    with pytest.raises(kering.ExactTargetChangedError) as ex:
        db.reopen(exact="existing", readonly=False)
    assert ex.value.created is False and db.env is None and db.opened is False
    assert getattr(db, handle, None) is None                  # subclass never reached its named stores
    assert os.path.exists(data) and os.stat(data).st_ino != old   # native file left in place


@pytest.mark.parametrize("klas,handle,kind", STORES, ids=IDS)
def test_t3_fresh_refuses_an_existing_leaf(scratch, monkeypatch, klas, handle, kind):
    poison(monkeypatch)
    fresh(klas, scratch.R)
    before = tree(scratch.root)
    db = closed(klas, scratch.R)
    with pytest.raises(kering.ExactTargetExistsError):
        db.reopen(exact="fresh")
    assert tree(scratch.root) == before and getattr(db, handle, None) is None


def test_t3_fresh_subclass_step_failure_after_base_success(scratch, monkeypatch):
    from keri.app import keeping
    poison(monkeypatch)
    boom = RuntimeError("named store step")
    db = closed(Keeper, scratch.R)
    with monkeypatch.context() as m:
        m.setattr(keeping, "Suber", lambda *pa, **kwa: (_ for _ in ()).throw(boom))
        with pytest.raises(RuntimeError) as ex:
            db.reopen(exact="fresh")
    assert ex.value is boom
    assert db.exact == "existing" and db.opened and db.version == __version__   # transition not undone
    assert db.close() is True
    assert db.reopen() is True and db.gbls is not None                         # retry is an existing open
    db.close()
    with pytest.raises(kering.ExactTargetExistsError):
        closed(Keeper, scratch.R).reopen(exact="fresh")


# ---------------------------------------------------------------- T4


@pytest.mark.parametrize("klas,handle,kind", STORES, ids=IDS)
def test_t4_close_fault_keeps_handle_and_prohibits_reopen(scratch, monkeypatch, klas, handle, kind):
    poison(monkeypatch)
    fresh(klas, scratch.R)
    boom = OSError("close")
    made = []
    real = lmdb.open

    def opener(*pa, **kwa):
        made.append(EnvProxy(real(*pa, **kwa), boom))
        return made[-1]
    monkeypatch.setattr(dbing.lmdb, "open", opener)
    db = closed(klas, scratch.R)
    db.reopen(exact="existing")
    with pytest.raises(ValueError):
        db.close(clear=True)
    with pytest.raises(OSError) as ex:
        db.close()
    assert ex.value is boom and db.env is made[0] and db.opened is False
    with pytest.raises(ValueError) as ex2:
        db.reopen()
    assert str(ex2.value) == INVALID
    made[0].fail = None
    assert db.close() is True and db.env is None


def test_t4_registered_closer_owns_cleanup_after_base_success(scratch, monkeypatch):
    poison(monkeypatch)
    path = fresh(Baser, scratch.R)
    env = lmdb.open(path, create=False, max_dbs=1)
    with env.begin(write=True) as txn:
        txn.put(b"__version__", b"1.0.0")
    env.close()
    closers = []
    db = closed(Baser, scratch.R)
    closers.append(db.close)                               # registered before the subclass reopen
    start = len(os.listdir("/dev/fd"))
    with pytest.raises(kering.DatabaseError):
        db.reopen(exact="existing", readonly=True)
    assert db.env is not None                              # no implicit cleanup or retry
    for closer in reversed(closers):
        assert closer() is True
    assert db.env is None and len(os.listdir("/dev/fd")) <= start


def test_t4_subclass_reopen_passes_selection_through_bare_doer_reopen(scratch, monkeypatch):
    from keri.db.basing import BaserDoer
    poison(monkeypatch)
    fresh(Baser, scratch.R)
    db = closed(Baser, scratch.R)
    db.reopen(exact="existing")
    db.close()
    doer = BaserDoer(baser=db)
    doer.enter()                                           # bare reopen(): latched selection, never legacy
    assert db.opened and db.exact == "existing" and db.path == Baser.exactPath(scratch.R, "b", "n")
    doer.exit()
    assert db.env is None


# ---------------------------------------------------------------- T9


POISONED = textwrap.dedent("""
    import importlib.abc, os, sys
    class Block(importlib.abc.MetaPathFinder):
        def find_spec(self, name, path=None, target=None):
            if name == "keri.cli" or name.startswith("keri.cli."):
                raise ImportError("keri.cli is poisoned")
            return None
    sys.meta_path.insert(0, Block())
    import keri
    assert os.path.realpath(keri.__file__) == os.path.realpath(sys.argv[2]), keri.__file__
    from keri import kering
    from keri.db.dbing import LMDBer
    from keri.app.keeping import Keeper
    from keri.db.basing import Baser
    from keri.vdr.eventing import Reger
    from keri.app.notifying import Noter
    from keri.app.storing import Mailboxer
    from keri.acdc.regbasing import RegBaser
    head = sys.argv[1]
    for klas in (LMDBer, Keeper, Baser, Reger, Noter, Mailboxer, RegBaser):
        nm = klas.__name__
        db = klas(name=nm, base="b", headDirPath=head, reopen=False)
        db.reopen(exact="fresh")
        assert db.exact == "existing" and db.path == klas.exactPath(head, "b", nm)
        db.close()
        db = klas(name=nm, base="b", headDirPath=head, reopen=False)
        db.reopen(exact="existing", readonly=True)
        assert db.exact == "existing" and db.readonly is True
        db.close()
        guarded = False
        try:
            klas(name="n", headDirPath=head, reopen=False, exact=None)
        except TypeError as ex:
            guarded = str(ex) == "exact is reopen-only"
        assert guarded, klas.__name__
    assert not [m for m in sys.modules if m == "keri.cli" or m.startswith("keri.cli.")]
    print("POISONED-OK", len([m for m in sys.modules if m.startswith("keri.")]))
""")


def test_t9_library_imports_and_opens_with_cli_poisoned(scratch):
    proc = subprocess.run([sys.executable, "-c", POISONED, scratch.R, keri.__file__], env=child_env(scratch),
                          cwd=scratch.root, capture_output=True, timeout=120)
    assert proc.returncode == 0, proc.stderr.decode(errors="replace")[-3000:]
    assert proc.stdout.decode().startswith("POISONED-OK")
    assert tree(scratch.home) == [] and tree(scratch.primary) == []
