# -*- encoding: utf-8 -*-
"""
tests.cli.commands.test_escrow_list module

W-14 (packet W-12/P1-escrow-base-close @ 8b297b35): `kli escrow list` must
open the registry of the selected keystore (base + name) and close the
Reger it owns, while the borrowed Baser stays with existingHby.

Every persistent store is forced under the test's scratch directory for
both the primary and the alternate root; a guard rejects any other path.
"""
import json
import os
from contextlib import contextmanager

import lmdb
import pytest
from hio.base import filing

from keri.app import configing, habbing, keeping
from keri.cli.commands.escrow import list as list_mod
from keri.cli.common import existing
from keri.core import Diger, Number, Salter
from keri.db import basing
from keri.vdr import eventing as veventing

NAME = "w14esc"
BASE = "teamb"
SELECTOR = "tel-partial-witness-escrow"
STORE_CLASSES = (keeping.Keeper, basing.Baser, veventing.Reger, configing.Configer)


class Roots:
    def __init__(self, scratch, primary, alt):
        self.scratch = str(scratch)
        self.primary = str(primary)
        self.alt = str(alt)
        self.opened = []  # every path any Filer opened during the test

    def assert_all_under_scratch(self):
        assert self.opened, "no store was opened"
        for path in self.opened:
            assert os.path.realpath(path).startswith(os.path.realpath(self.scratch) + os.sep), path

    def reg_dir(self, root, base):
        tail = "keri/reg" if root == self.primary else ".keri/reg"
        return os.path.join(root, tail, *((base,) if base else ()), NAME)


@pytest.fixture
def roots(tmp_path, monkeypatch):
    """Primary and alternate roots for every reached store class, under scratch."""
    for key in ("KLI_KEYSTORE_NAME", "KLI_KEYSTORE_BASE", "KLI_KEYSTORE_PASSCODE"):
        monkeypatch.delenv(key, raising=False)
    r = Roots(tmp_path, tmp_path / "primary", tmp_path / "alt")
    for klas in STORE_CLASSES:
        monkeypatch.setattr(klas, "HeadDirPath", r.primary)
        monkeypatch.setattr(klas, "AltHeadDirPath", r.alt)
    original = filing.Filer.reopen

    def recording_reopen(self, *args, **kwargs):
        result = original(self, *args, **kwargs)
        r.opened.append(self.path)
        return result

    monkeypatch.setattr(filing.Filer, "reopen", recording_reopen)
    yield r
    r.assert_all_under_scratch()


def make_store(base, sn):
    """Persistent keystore + registry with one real tel-partial-witness row; handles closed."""
    hby = habbing.Habery(name=NAME, base=base, temp=False, salt=Salter(raw=b"0123456789abcdef").qb64)
    try:
        hab = hby.makeHab(name="a")
        reger = veventing.Reger(name=NAME, base=base, db=hby.db, temp=False)
        try:
            reger.tpwe.add(keys=(hab.pre, Number(num=sn).qb64),
                           val=(hab.kever.prefixer, Number(num=sn), Diger(ser=f"{base}:{sn}".encode())))
        finally:
            reger.close()
        return hab.pre
    finally:
        hby.close()


class Capture:
    """Records the real command-owned Reger, its LMDB env and lifecycle observations."""

    def __init__(self):
        self.regers = []
        self.kwargs = []
        self.envs = []
        self.baser_usable_during_close = []
        self.baser_usable_after_close = []
        self.baser_env_after_exit = []
        self.break_iter = False
        self.hby = None  # the Habery existingHby yielded (owner of the borrowed Baser)


@pytest.fixture
def capture(monkeypatch):
    cap = Capture()

    class CapturingReger(veventing.Reger):
        def __init__(self, *args, **kwargs):
            self._constructed = False  # hio Filer.reopen calls close() once during construction
            super().__init__(*args, **kwargs)
            self._constructed = True
            cap.regers.append(self)
            cap.kwargs.append(dict(kwargs))
            cap.envs.append(self.env)
            if cap.break_iter:
                def broken(*a, **k):
                    raise RuntimeError("injected registry iterator failure")
                    yield  # pragma: no cover
                self.tpwe.getTopItemIter = broken

        def close(self, clear=False):
            if self._constructed:
                # criterion 5: the borrowed Baser must still be usable while the Reger closes
                db = cap.hby.db
                cap.baser_usable_during_close.append(db.env is not None and db.ooes.cnt() >= 0)
            return super().close(clear=clear)

    real_existing = existing.existingHby

    @contextmanager
    def observing_existing_hby(**kwargs):
        with real_existing(**kwargs) as hby:
            cap.hby = hby
            try:
                yield hby
            finally:
                # after the command's Reger cleanup, before existingHby closes the Habery
                closed = all(r.env is None for r in cap.regers)
                cap.baser_usable_after_close.append(closed and hby.db.env is not None and hby.db.ooes.cnt() >= 0)
        cap.baser_env_after_exit.append(hby.db.env)

    monkeypatch.setattr(list_mod, "Reger", CapturingReger)
    monkeypatch.setattr(list_mod, "existingHby", observing_existing_hby)
    return cap


def run(capsys, *argv):
    """Drive the real command generator to exhaustion; return parsed stdout JSON."""
    args = list_mod.parser.parse_args(["--name", NAME, *argv])
    for _ in list_mod.escrows(None, args=args):
        pass
    out, _ = capsys.readouterr()
    return json.loads(out)


def rows(payload):
    return [(row["sn"]) for row in payload[SELECTOR]]


def assert_env_closed(env):
    with pytest.raises(lmdb.Error):
        env.begin()


# criterion 1
def test_based_and_unbased_registries_are_isolated(roots, capture, capsys):
    make_store(BASE, sn=1)
    make_store("", sn=7)

    assert rows(run(capsys, "--base", BASE, "--escrow", SELECTOR)) == [1]
    assert rows(run(capsys, "--escrow", SELECTOR)) == [7]

    assert capture.kwargs[0]["base"] == BASE and capture.kwargs[1]["base"] == ""
    assert capture.regers[0].path == roots.reg_dir(roots.primary, BASE)
    assert capture.regers[1].path == roots.reg_dir(roots.primary, "")


# criterion 2
def test_based_invocation_does_not_create_unbased_registry(roots, capture, capsys):
    make_store(BASE, sn=3)

    assert rows(run(capsys, "--base", BASE, "--escrow", SELECTOR)) == [3]

    assert capture.regers[0].path == roots.reg_dir(roots.primary, BASE)
    assert not os.path.exists(roots.reg_dir(roots.primary, ""))
    assert not os.path.exists(roots.reg_dir(roots.alt, ""))


# criterion 3
def test_owned_reger_is_closed_after_success_and_store_reopens(roots, capture, capsys):
    make_store(BASE, sn=2)

    run(capsys, "--base", BASE, "--escrow", SELECTOR)

    (reger,), (env,) = capture.regers, capture.envs
    assert reger.env is None and reger.opened is False
    assert_env_closed(env)
    again = veventing.Reger(name=NAME, base=BASE, temp=False, reopen=True)
    try:
        assert [v[1].sn for _, v in again.tpwe.getTopItemIter()] == [2]
    finally:
        again.close()


# criterion 4: KEL read failure, injected at the loadEvent call that a real
# out-of-order escrow row drives (the existing body re-raises ValueError)
def test_kel_read_failure_unwinds_owned_reger(roots, capture, capsys, monkeypatch):
    pre = make_store(BASE, sn=2)
    db = basing.Baser(name=NAME, base=BASE, temp=False, reopen=True)
    try:
        db.ooes.add(keys=pre, on=0, val=Diger(ser=b"missing-event").qb64b)
    finally:
        db.close()
    calls = []

    def failing_load_event(db, preb, dig):
        calls.append((preb, dig))
        raise ValueError("injected KEL read failure")
    monkeypatch.setattr(list_mod, "loadEvent", failing_load_event)

    with pytest.raises(ValueError, match="injected KEL read failure"):
        run(capsys, "--base", BASE, "--escrow", "out-of-order-events")
    assert len(calls) == 1

    (reger,), (env,) = capture.regers, capture.envs
    assert reger.env is None
    assert_env_closed(env)
    assert capture.baser_usable_during_close == [True]


# criterion 4: registry iterator failure
def test_registry_iterator_failure_unwinds_owned_reger(roots, capture, capsys):
    make_store(BASE, sn=2)
    capture.break_iter = True

    with pytest.raises(RuntimeError, match="injected registry iterator failure"):
        run(capsys, "--base", BASE, "--escrow", SELECTOR)

    assert capture.regers[0].env is None
    assert_env_closed(capture.envs[0])


# criterion 4: rendering failure
def test_rendering_failure_unwinds_owned_reger(roots, capture, capsys, monkeypatch):
    make_store(BASE, sn=2)

    def broken_print(*args, **kwargs):
        raise OSError("injected rendering failure")
    monkeypatch.setattr(list_mod, "print", broken_print, raising=False)

    with pytest.raises(OSError, match="injected rendering failure"):
        run(capsys, "--base", BASE, "--escrow", SELECTOR)

    assert capture.regers[0].env is None
    assert_env_closed(capture.envs[0])


# criterion 5
def test_borrowed_baser_outlives_reger_cleanup_until_existing_hby_exits(roots, capture, capsys):
    make_store(BASE, sn=2)

    run(capsys, "--base", BASE, "--escrow", SELECTOR)

    assert capture.baser_usable_during_close == [True]
    assert capture.baser_usable_after_close == [True]
    assert capture.baser_env_after_exit == [None]  # existingHby performed its own Habery cleanup


# criterion 6: forced fallback to the alternate root inside scratch
def test_fallback_root_selection_stays_inside_scratch(roots, capture, capsys):
    with open(roots.primary, "w", encoding="utf-8") as f:  # unusable primary: a regular file
        f.write("not a directory\n")
    make_store(BASE, sn=5)

    assert rows(run(capsys, "--base", BASE, "--escrow", SELECTOR)) == [5]

    assert capture.regers[0].path == roots.reg_dir(roots.alt, BASE)
    assert not os.path.exists(roots.reg_dir(roots.alt, ""))
    assert all(p.startswith(roots.alt + os.sep) for p in roots.opened)
