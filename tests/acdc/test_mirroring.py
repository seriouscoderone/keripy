# -*- encoding: utf-8 -*-
"""tests.acdc.test_mirroring module

W-113 (P7 O2 wave 2O): isolated observer mirror over the W-111 publication.

A module-scoped world uses the real issuer path once: issuer I (two keys,
witnessless), master M, children A and B, U1=(A0,B0) and U2=(A1) with real
signatures, pins 1 and 2, then a rotation of I after pin 2 without any
republication, and a second issuer J with its own master for cross-issuer
controls. Publication pages come from a provisioned service P through
keri.acdc.bulkreading. Each test provisions its own mirror root for O: a
Baser holding I's KEL and a RegBaser with the fixed tables and an empty
bulkmirror. table. Every store root is redirected into the test's tmp_path.
"""

import contextlib
import gc
import json
import os
import socket
import subprocess
import sys
import threading
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from keri import Vrsn_2_0
from keri.acdc import Regery, Registrar, acdcmap
from keri.acdc import bulkreading as br
from keri.acdc import mirroring as mr
from keri.acdc.regbasing import RegBaser
from keri.app import openHby
from keri.app.configing import Configer
from keri.core import Noncer
from keri.core.signing import Tiers
from keri.db.dbing import LMDBer

from tests.acdc.test_bulkreading import (CAPTURED, anchor, balance, dumpRows, isolated,  # noqa: F401
                                         provisioned, redirect, serve)

LIBRARY = Path(mr.__file__)
MIRROR = "mirror"
CAPTURE = datetime.fromisoformat(CAPTURED)


# ---------------------------------------------------------------- the issuer world

@pytest.fixture(scope="module")
def world(tmp_path_factory):
    base = tmp_path_factory.mktemp("w113-world")
    with pytest.MonkeyPatch.context() as mp:
        redirect(mp, base)
        with (openHby(name="issuer", version=Vrsn_2_0) as ih, openHby(name="observer", version=Vrsn_2_0) as oh,
              openHby(name="other", version=Vrsn_2_0) as jh):
            issuer = ih.makeHab(name="issuer", icount=2, isith="2", ncount=2, nsith="2")
            observer = oh.makeHab(name="observer")
            rgy = Regery(hby=ih, name=ih.name, temp=True)
            try:
                reg = Registrar(rgy)
                master = reg.makeRegistry("master", issuer.pre)
                rip = rgy.store.event(master.regk)
                anchor(issuer, master, rip)
                A = reg.makeRegistry("A", issuer.pre)
                B = reg.makeRegistry("B", issuer.pre)
                a0, b0 = rgy.store.event(A.regk), rgy.store.event(B.regk)
                u1 = reg.stageBulk(master, [a0, b0], tuid=Noncer(raw=b"w113-tree-uuid-1"))
                kelPre = (issuer.kever.sn, issuer.kever.serder.said)  # before U1's anchor
                issuer.interact(data=[u1.seal])
                reg.finalizeBulk(u1)
                pub1 = reg.publishedBatches(master)[0]
                kel1 = (issuer.kever.sn, issuer.kever.serder.said)
                replayK1 = bytes(issuer.replay())                # the KEL ending at pin 1's position
                acdc = acdcmap(israid=issuer.pre, regid=a0.said, attribute=dict(d="", role="a"),
                               iseaid=observer.pre)
                _, a1 = reg.issue(A, acdc)
                u2 = reg.stageBulk(master, [a1])
                issuer.interact(data=[u2.seal])
                master.processEscrows()
                rows1 = dumpRows(rgy.store.baser)
                replay1 = bytes(issuer.replay())
                reg.finalizeBulk(u2)
                pub2 = reg.publishedBatches(master)[1]
                kel2 = (issuer.kever.sn, issuer.kever.serder.said)
                rows2 = dumpRows(rgy.store.baser)
                replay2 = bytes(issuer.replay())
                issuer.rotate()                              # I rotates; nothing is republished
                kelRot = (issuer.kever.sn, issuer.kever.serder.said)
                replayRot = bytes(issuer.replay())
            finally:
                rgy.close()

            other = jh.makeHab(name="other")
            jrgy = Regery(hby=jh, name=jh.name, temp=True)
            try:
                jreg = Registrar(jrgy)
                jmaster = jreg.makeRegistry("jmaster", other.pre)
                anchor(other, jmaster, jrgy.store.event(jmaster.regk))
                D = jreg.makeRegistry("D", other.pre)
                uj = jreg.stageBulk(jmaster, [jrgy.store.event(D.regk)], tuid=Noncer(raw=b"w113-tree-uuid-j"))
                other.interact(data=[uj.seal])
                jreg.finalizeBulk(uj)
                pubJ = jreg.publishedBatches(jmaster)[0]
            finally:
                jrgy.close()
            obsReplay = bytes(observer.replay())
            ipre, opre = issuer.pre, observer.pre

    def pin(batch, update, kel):
        return br.Checkpoint(issuer=ipre, masterRipSaid=batch.rip.said, tuid=update.tuid,
                             lastMasterSn=update.event.sn, lastUpdateSaid=update.event.said,
                             mainRoot=update.mainRoot, kelSn=kel[0], kelSaid=kel[1], capturedUtc=CAPTURED)

    return SimpleNamespace(issuer=ipre, observer=opre, pub1=pub1, pub2=pub2, pubJ=pubJ, rows1=rows1,
                           rows2=rows2, replay1=replay1, replay2=replay2, replayRot=replayRot, replayK1=replayK1,
                           obsReplay=obsReplay, pin1=pin(pub1, u1, kel1), pin2=pin(pub2, u2, kel2),
                           kel1=kel1, kel2=kel2, kelRot=kelRot, kelPre=kelPre, A=a0.said, B=b0.said,
                           a0=a0.said, b0=b0.said, a1=a1.said)


@pytest.fixture(scope="module")
def pages(world, tmp_path_factory):
    """Real publication pages from P: pin 1 (U1, end) and pin 2 (U1, U2, end)."""
    base = tmp_path_factory.mktemp("w113-pages")
    with pytest.MonkeyPatch.context() as mp:
        redirect(mp, base)
        one = serve(provisioned(base, world, stage=1), world.pin1, world=world)
        two = serve(provisioned(base, world, stage=2), world.pin2, world=world)
    assert [p.batch is None for p in one] == [False, True]
    assert [p.batch is None for p in two] == [False, False, True]
    return SimpleNamespace(one=one, two=two)


# ---------------------------------------------------------------- provisioning O

def obsHabery(root):
    cf = Configer(name=MIRROR, headDirPath=str(root), temp=False, reopen=True)
    return openHby(name=MIRROR, temp=False, headDirPath=str(root), cf=cf, version=Vrsn_2_0, tier=Tiers.low)


def mirrorRoot(tmp_path, world, *, replay=None, tables=(), rows=None, label="O"):
    """Provision O's root offline (fixture only): Baser with I's KEL, RegBaser
    with exactly the fixed tables, an empty bulkmirror. and any extras."""
    root = tmp_path / label
    root.mkdir(parents=True)
    root = Path(os.path.realpath(root))
    with obsHabery(root) as oh:
        oh.makeHab(name=MIRROR)
        oh.psr.parse(ims=bytearray(world.replay2 if replay is None else replay))
    rb = RegBaser(name=MIRROR, headDirPath=str(root), reopen=False)
    LMDBer.reopen(rb, exact="fresh")
    try:
        with rb.env.begin(write=True) as txn:
            names = [n for n in br.STORE_TABLES + (br.MIRROR_TABLE,) if n not in dict(tables)]
            for name in names:
                rb.env.open_db(name.encode(), txn=txn)
            for name, dupsort in tables:
                rb.env.open_db(name.encode(), txn=txn, dupsort=dupsort)
            for key, value in (rows or {}).items():
                txn.put(key, value, db=rb.env.open_db(br.MIRROR_TABLE.encode(), txn=txn))
    finally:
        rb.close()
    return root


@contextlib.contextmanager
def mirrored(root):
    with obsHabery(root) as oh:
        store = mr._MirrorStore(name=MIRROR, headDirPath=str(root)).openExisting()
        try:
            yield oh.db, store
        finally:
            store.close()


def ingest(root, pin, cursor, page, budget=None):
    with mirrored(root) as (db, store):
        return mr.ingestPage(baser=store, db=db, checkpoint=pin, cursor=cursor, page=page, budget=budget)


def reason(call):
    with pytest.raises(mr.MirrorError) as caught:
        call()
    assert str(caught.value) == caught.value.reason
    return caught.value.reason


def refusal(root, pin, cursor, page, budget=None):
    return reason(lambda: ingest(root, pin, cursor, page, budget))


def observation(world, kel=None, at=0):
    sn, said = world.kel2 if kel is None else kel
    return mr.KelObservation(issuer=world.issuer, sn=sn, said=said,
                             observedUtc=(CAPTURE + timedelta(seconds=at)).isoformat(timespec="microseconds"))


def view(root, pin, obs):
    with mirrored(root) as (db, store):
        return mr.openView(baser=store, db=db, checkpoint=pin, observation=obs)


def ask(v, registry, sn, after=10):
    return mr.lookup(view=v, registry=registry, sn=sn, now=CAPTURE + timedelta(seconds=after))


def mirrorRows(root):
    rb = RegBaser(name=MIRROR, headDirPath=str(root), reopen=False)
    LMDBer.reopen(rb, readonly=True, exact="existing")
    try:
        with rb.env.begin() as txn:
            return dict((bytes(k), bytes(v)) for k, v in
                        txn.cursor(db=rb.env.open_db(br.MIRROR_TABLE.encode(), txn=txn, create=False)))
    finally:
        rb.close()


def loadAll(root, world, pages):
    """Ingest pin 1 then pin 2 completely; return each outcome."""
    out = [ingest(root, world.pin1, p.priorCursor, p) for p in pages.one]
    out += [ingest(root, world.pin2, p.priorCursor, p) for p in pages.two]
    return out


# ---------------------------------------------------------------- Gate O

def test_ingest_u1_then_u2_and_rebuild_both_roots(tmp_path, world, pages):
    root = mirrorRoot(tmp_path, world)
    start = br.startCursor(world.pin1)
    first = ingest(root, world.pin1, start, pages.one[0])
    assert first == mr.Ingested(cursor=br.Cursor(world.pin1.masterRipSaid, world.pin1.tuid, 1,
                                                 world.pub1.event.said), changed=True, complete=True)
    assert ingest(root, world.pin1, first.cursor, pages.one[1]) == mr.Ingested(first.cursor, False, True)
    v1 = view(root, world.pin1, None)
    assert v1.complete == world.pin1 and v1.verifiedThrough == (1, world.pub1.event.said)
    assert dict(v1.index) == {(world.A, 0): world.a0, (world.B, 0): world.b0}

    # Pin 2: the U1 page at (0,M) is exact redelivery, U2 extends, the end page changes nothing
    two = [ingest(root, world.pin2, p.priorCursor, p) for p in pages.two]
    assert [(o.changed, o.complete) for o in two] == [(False, False), (True, True), (False, True)]
    v2 = view(root, world.pin2, observation(world))
    assert v2.complete == world.pin2 and v2.complete.mainRoot == world.pin2.mainRoot
    assert v2.verifiedThrough == (2, world.pub2.event.said) and v2.fault is None and v2.kel == "current"
    assert dict(v2.index) == {(world.A, 0): world.a0, (world.B, 0): world.b0, (world.A, 1): world.a1}
    assert ask(v2, world.A, 1) == mr.LookupResult("observed", world.pin2, (2, world.pub2.event.said),
                                                  world.kel2, 10, 0, world.a1)
    assert ask(v2, world.A, 2).status == "absentAtCheckpoint" and ask(v2, world.A, 2).eventSaid is None
    rows = mirrorRows(root)
    assert sorted(rows) == [br.recordKey(1), br.recordKey(2), mr.COMPLETE_KEY, mr.TIP_KEY]
    assert rows[br.recordKey(1)] == br.encodeRecord(world.pub1) and rows[mr.COMPLETE_KEY] == br.encodeCheckpoint(world.pin2)

    # Exact replay of U2 (and of U1) leaves every row unchanged
    again = [ingest(root, world.pin2, p.priorCursor, p) for p in pages.two]
    assert all(o.changed is False for o in again) and mirrorRows(root) == rows
    # A fresh reopen rebuilds the same view
    assert view(root, world.pin2, observation(world)) == v2


def test_no_partial_extension_is_visible(tmp_path, world, pages):
    """While pin 2 is only partly ingested the view keeps pin 1 and its index."""
    root = mirrorRoot(tmp_path, world)
    for p in pages.one:
        ingest(root, world.pin1, p.priorCursor, p)
    rows = mirrorRows(root)
    v = view(root, world.pin2, observation(world))
    assert v.complete == world.pin1 and (world.A, 1) not in v.index
    assert ask(v, world.A, 0).status == "stale" and ask(v, world.A, 0).lagBatches == 1
    assert mirrorRows(root) == rows


KILLER = r'''
import os, sys
from pathlib import Path
from keri.acdc import bulkreading as br, mirroring as mr
from keri.app import openHby
from keri.app.configing import Configer
from keri.core.signing import Tiers
from keri import Vrsn_2_0
root, mode, raw, index, cursor, done, tip = sys.argv[1:]
pin = br.decodeCheckpoint(raw.encode())
page = br.Page(checkpoint=pin, priorCursor=br.Cursor(*__import__("json").loads(cursor)),
               batch=br.decodeRecord(Path(index).read_bytes()), nextCursor=br.Cursor(*__import__("json").loads(tip)),
               done=done == "1")
real_stage, real_commit = mr._stage, mr._commit
if mode == "before":
    def stage(*a, **k):
        real_stage(*a, **k)
        os._exit(9)                               # every put done, the transaction never commits
    mr._stage = stage
else:
    def commit(*a, **k):
        real_commit(*a, **k)
        os._exit(9)                               # committed, then killed before returning
    mr._commit = commit
cf = Configer(name="mirror", headDirPath=root, temp=False, reopen=True)
with openHby(name="mirror", temp=False, headDirPath=root, cf=cf, version=Vrsn_2_0, tier=Tiers.low) as oh:
    store = mr._MirrorStore(name="mirror", headDirPath=root).openExisting()
    mr.ingestPage(baser=store, db=oh.db, checkpoint=pin, cursor=page.priorCursor, page=page, budget=None)
sys.exit(3)                                        # the kill never happened
'''


def kill(tmp_path, root, pin, page, mode):
    script = tmp_path / "killer.py"
    script.write_text(KILLER)
    record = tmp_path / f"record-{page.nextCursor.afterMasterSn}"
    record.write_bytes(br.encodeRecord(page.batch))
    env = dict(os.environ, PYTHONPATH=str(LIBRARY.parents[2]), HOME=str(tmp_path / "home"),
               TMPDIR=str(tmp_path / "tmp"))
    (tmp_path / "home").mkdir(exist_ok=True)
    (tmp_path / "tmp").mkdir(exist_ok=True)
    done = subprocess.run([sys.executable, "-P", "-s", str(script), str(root), mode,
                           br.encodeCheckpoint(pin).decode(), str(record),
                           json.dumps([getattr(page.priorCursor, f) for f in mr.CURSOR_FIELDS]),
                           "1" if page.done else "0",
                           json.dumps([getattr(page.nextCursor, f) for f in mr.CURSOR_FIELDS])],
                          capture_output=True, env=env, cwd=tmp_path, timeout=120)
    assert done.returncode == 9, done.stderr[-2000:]


def test_kill_before_and_after_each_commit(tmp_path, world, pages):
    root = mirrorRoot(tmp_path, world)
    steps = [(world.pin1, pages.one[0]), (world.pin2, pages.two[1])]
    for pin, page in steps:
        before = mirrorRows(root)
        prior = view(root, pin, observation(world))
        kill(tmp_path, root, pin, page, "before")
        assert mirrorRows(root) == before                       # nothing of the page survived
        assert view(root, pin, observation(world)) == prior
        kill(tmp_path, root, pin, page, "after")
        rows = mirrorRows(root)
        assert rows[mr.TIP_KEY] == mr._encodeCursor(page.nextCursor)
        assert rows[br.recordKey(page.nextCursor.afterMasterSn)] == br.encodeRecord(page.batch)
        assert rows[mr.COMPLETE_KEY] == br.encodeCheckpoint(pin)  # the final page of each pin
        # Delivering the same page again after the crash is an exact no-op
        assert ingest(root, pin, page.priorCursor, page).changed is False
        assert mirrorRows(root) == rows
    v = view(root, world.pin2, observation(world))
    assert v.complete == world.pin2 and dict(v.index)[(world.A, 1)] == world.a1


# ---------------------------------------------------------------- Gate O-

def tamperedPage(page, batch):
    return replace(page, batch=batch)


def legacy(ilk, world):
    raw = json.dumps(dict(v="KERI10JSON0000ff_", t=ilk, d="E" + "A" * 43, i=world.issuer, s="0"),
                     separators=(",", ":")).encode()
    return SimpleNamespace(raw=raw)


def test_rejections_before_visibility_keep_the_preceding_view(tmp_path, world, pages):
    u1, u2 = pages.two[0], pages.two[1]
    p1 = world.pub1
    stream = bytearray(p1.stream)
    stream[-10] = ord("A") if stream[-10] != ord("A") else ord("B")      # inside the last signature
    start = br.startCursor(world.pin2)
    cases = [
        ("wrong signature", start, tamperedPage(u1, replace(p1, stream=bytes(stream))), "batch-invalid"),
        ("reordered leaves", start, tamperedPage(u1, replace(p1, children=p1.children[::-1])), "batch-invalid"),
        ("duplicate child", start, tamperedPage(u1, replace(p1, children=(p1.children[0],) * 2)), "batch-invalid"),
        ("cross-issuer batch", start, tamperedPage(u1, world.pubJ), "record-mismatch"),
        ("omitted prior", u2.priorCursor, u2, "gap"),
        ("wrong next cursor", start, replace(u1, nextCursor=br.Cursor(world.pin2.masterRipSaid, world.pin2.tuid, 1,
                                                                       world.pub2.event.said)), "page-invalid"),
        ("done claimed early", start, replace(u1, done=True), "page-invalid"),
        ("page for another pin", start, replace(u1, checkpoint=world.pin1), "page-invalid"),
        ("prior cursor mismatch", start, replace(u1, priorCursor=u2.priorCursor), "page-invalid"),
        ("not a page", start, "page", "page-invalid"),
        ("end page early", start, pages.two[2], "page-invalid"),
        ("end page below the pin", start, replace(pages.two[2], priorCursor=start, nextCursor=start), "page-invalid"),
    ]
    for ilk in sorted(mr.LEGACY_ILKS):
        cases.append((f"legacy {ilk}", start, tamperedPage(u1, replace(p1, children=(legacy(ilk, world),))),
                      "unsupported"))
    root = mirrorRoot(tmp_path, world)
    for label, cursor, page, code in cases:
        assert refusal(root, world.pin2, cursor, page) == code, label
        assert mirrorRows(root) == {}, label
        v = view(root, world.pin2, observation(world))
        assert v.complete is None and ask(v, world.A, 0).status == "unknown", label
    # After pin 1 is complete, an O- refusal on the extension preserves pin 1 and its stale answers
    for p in pages.one:
        ingest(root, world.pin1, p.priorCursor, p)
    rows = mirrorRows(root)
    a1 = world.pub2
    worse = [
        ("same ordinal different bytes", start, tamperedPage(u1, replace(p1, children=p1.children[::-1])), "conflict"),
        ("reordered extension", u2.priorCursor, tamperedPage(u2, replace(a1, stream=bytes(stream))), "batch-invalid"),
        ("wrong root", u2.priorCursor, replace(u2, checkpoint=replace(world.pin2, mainRoot=world.pin1.mainRoot)),
         "checkpoint-mismatch"),
        ("forged tuid", u2.priorCursor, replace(u2, checkpoint=replace(world.pin2, tuid=Noncer(raw=b"w113-forged-tuid").qb64)),
         "cursor-invalid"),
    ]
    for label, cursor, page, code in worse:
        pin = page.checkpoint if isinstance(page, br.Page) else world.pin2
        assert refusal(root, pin, cursor, page) == code, label
        assert mirrorRows(root) == rows, label
        v = view(root, world.pin2, observation(world))
        assert v.complete == world.pin1 and ask(v, world.A, 1).status == "stale", label


def test_missing_signer_history_refuses_without_network(tmp_path, world, pages, monkeypatch):
    def trap(*args, **kwa):
        raise AssertionError("network")

    for name in ("socket", "create_connection", "getaddrinfo"):
        monkeypatch.setattr(socket, name, trap)
    bare = mirrorRoot(tmp_path, world, replay=b"", label="bare")
    assert refusal(bare, world.pin1, br.startCursor(world.pin1), pages.one[0]) == "kel-missing"
    calls = []
    with mirrored(bare) as (db, store):
        assert reason(lambda: mr.syncRound(baser=store, db=db, checkpoint=world.pin1, fetch=calls.append,
                                           budget=None)) == "kel-missing"
        assert reason(lambda: mr.syncRound(baser=object(), db=db, checkpoint=world.pin1, fetch=calls.append,
                                           budget=None)) == "store-invalid"
        assert reason(lambda: mr.syncRound(baser=store, db=object(), checkpoint=world.pin1, fetch=calls.append,
                                           budget=None)) == "store-invalid"
    assert calls == []
    short = mirrorRoot(tmp_path, world, replay=world.replayK1, label="short")
    assert refusal(short, world.pin2, br.startCursor(world.pin2), pages.two[0]) == "kel-mismatch"
    assert view(short, world.pin2, observation(world)).complete is None


@pytest.mark.parametrize("table", ["dels", "ldes"])
def test_kel_duplicity_refuses_and_conflicts(tmp_path, world, pages, table):
    root = mirrorRoot(tmp_path, world)
    for p in pages.one:
        ingest(root, world.pin1, p.priorCursor, p)
    assert view(root, world.pin1, observation(world)).fault is None
    with obsHabery(root) as oh:                                   # control: record a (likely) duplicitous event
        getattr(oh.db, table).add(keys=world.issuer, on=1, val=world.pub1.event.said.encode())
    assert refusal(root, world.pin2, pages.two[1].priorCursor, pages.two[1]) == "kel-duplicity"
    v = view(root, world.pin1, observation(world))
    assert v.fault == "conflict" and ask(v, world.A, 0).status == "conflict"


def test_conflicting_or_extra_stored_rows_fail_closed(tmp_path, world, pages):
    good = mr._encodeCursor(pages.one[0].nextCursor)
    cases = [
        ({br.recordKey(1): br.encodeRecord(world.pub1)}, "conflict"),                            # row without tip
        ({mr.TIP_KEY: good}, "conflict"),                                                        # tip without row
        ({br.recordKey(1): br.encodeRecord(world.pub1), mr.TIP_KEY: good, b"x": b"1"}, "conflict"),  # unknown key
        ({br.recordKey(1): br.encodeRecord(world.pub2), mr.TIP_KEY: good}, "record-mismatch"),   # wrong bytes
        ({br.recordKey(1): br.encodeRecord(world.pub1), mr.TIP_KEY: b"[1]"}, "tip-invalid"),     # malformed tip
        ({br.recordKey(1): br.encodeRecord(world.pub1), mr.TIP_KEY: good,
          mr.COMPLETE_KEY: br.encodeCheckpoint(world.pin2)}, "conflict"),                        # complete past tip
        ({br.recordKey(1): br.encodeRecord(world.pub1),
          mr.TIP_KEY: mr._encodeCursor(replace(pages.one[0].nextCursor, afterSaid=world.pub2.event.said))},
         "conflict"),                                                                            # tip names another said
        ({br.recordKey(1): br.encodeRecord(world.pub1), mr.TIP_KEY: good,
          mr.COMPLETE_KEY: br.encodeCheckpoint(replace(world.pin1, mainRoot=world.pin2.mainRoot))},
         "conflict"),                                                                            # complete not reproduced
        ({br.recordKey(1): br.encodeRecord(world.pub1), mr.TIP_KEY: good,
          mr.COMPLETE_KEY: br.encodeCheckpoint(replace(world.pin1, lastUpdateSaid=world.pub2.event.said))},
         "conflict"),                                                                            # complete names another said
    ]
    for index, (rows, code) in enumerate(cases):
        root = mirrorRoot(tmp_path, world, rows=rows, label=f"bad{index}")
        assert refusal(root, world.pin1, pages.one[1].priorCursor, pages.one[1]) == code, index
        # A round proves the whole store before its first request: zero reader calls
        calls = []
        with mirrored(root) as (db, store):
            assert reason(lambda: mr.syncRound(baser=store, db=db, checkpoint=world.pin1,
                                               fetch=calls.append, budget=None)) == code, index
        assert calls == [], index
        v = view(root, world.pin1, observation(world, world.kel2))
        assert ask(v, world.A, 0).status == "conflict", index
        assert mirrorRows(root) == rows


def test_pins_never_roll_back_or_substitute(tmp_path, world, pages):
    root = mirrorRoot(tmp_path, world)
    loadAll(root, world, pages)
    assert refusal(root, world.pin1, pages.one[1].priorCursor, pages.one[1]) == "checkpoint-rollback"
    other = replace(world.pin2, capturedUtc="2026-12-20T00:00:01.000000+00:00")
    assert refusal(root, other, pages.two[2].priorCursor, replace(pages.two[2], checkpoint=other)) \
        == "checkpoint-substituted"
    future = replace(world.pin2, capturedUtc="2099-01-01T00:00:00.000000+00:00")
    assert refusal(root, future, pages.two[2].priorCursor, replace(pages.two[2], checkpoint=future)) \
        == "checkpoint-invalid"


def test_disk_full_aborts_the_page_and_keeps_the_view(tmp_path, world, pages, monkeypatch):
    root = mirrorRoot(tmp_path, world)
    for p in pages.one:
        ingest(root, world.pin1, p.priorCursor, p)
    rows = mirrorRows(root)
    with mirrored(root) as (db, store):
        info, stat = store.env.info(), store.env.stat()
    used = (info["last_pgno"] + 1) * stat["psize"]
    monkeypatch.setattr(mr._MirrorStore, "MapSize", used + stat["psize"])      # one spare page
    u2 = pages.two[1]
    assert refusal(root, world.pin2, u2.priorCursor, u2) == "storage-full"
    assert mirrorRows(root) == rows
    v = view(root, world.pin2, observation(world))
    assert v.complete == world.pin1 and ask(v, world.A, 1).status == "stale"
    monkeypatch.undo()
    assert ingest(root, world.pin2, u2.priorCursor, u2).complete is True          # usable afterwards


# ---------------------------------------------------------------- Privacy

class Recorder:
    """Every outbound primitive a lookup could reach, counted."""

    def __init__(self, monkeypatch):
        self.calls = []
        for target, names in ((socket, ("socket", "create_connection", "getaddrinfo", "gethostbyname")),
                              (subprocess, ("Popen", "run")), (os, ("open", "mkdir", "makedirs")),
                              (threading.Thread, ("start",))):
            for name in names:
                monkeypatch.setattr(target, name, self.trap(f"{target.__name__}.{name}"))
        self.audit = []
        self.on = False

    def trap(self, label):
        def call(*args, **kwa):
            self.calls.append(label)
            raise AssertionError(label)
        return call


AUDIT = {"on": False, "events": []}


def _hook(event, args):
    if AUDIT["on"] and not event.startswith(("object.", "sys._getframe", "builtins.id", "time.")):
        AUDIT["events"].append(event)


sys.addaudithook(_hook)


@contextlib.contextmanager
def watched(monkeypatch):
    recorder = Recorder(monkeypatch)
    AUDIT["events"].clear()
    AUDIT["on"] = True
    try:
        yield recorder
    finally:
        AUDIT["on"] = False
        monkeypatch.undo()


def test_lookups_cause_no_outbound_work_in_any_state(tmp_path, world, pages, monkeypatch):
    root = mirrorRoot(tmp_path, world)
    loadAll(root, world, pages)
    conflicting = replace(observation(world), said=world.pin2.mainRoot)
    views = [
        view(root, world.pin2, observation(world)),                 # current: hits and misses
        view(root, world.pin2, None),                               # unavailable KEL evidence
        view(root, world.pin2, conflicting),                        # conflict
        view(root, world.pin2, observation(world, (world.kel2[0] + 5, world.kel2[1]))),  # unverifiable
        view(mirrorRoot(tmp_path, world, label="empty"), world.pin2, observation(world)),  # zero cache
    ]
    queries = [(world.A, 0), (world.A, 1), (world.B, 0), (world.B, 7), (world.pin2.mainRoot, 0)]
    with watched(monkeypatch) as recorder:
        answers = [ask(v, r, s, after) for v in views for r, s in queries for after in (10, 301)]
    assert recorder.calls == [] and AUDIT["events"] == []
    statuses = {a.status for a in answers}
    assert statuses == {"observed", "absentAtCheckpoint", "stale", "unknown", "conflict"}
    for a in answers:
        assert (a.eventSaid is not None) == (a.status == "observed")


def test_capture_and_kel_age_boundaries(tmp_path, world, pages):
    root = mirrorRoot(tmp_path, world)
    loadAll(root, world, pages)
    v = view(root, world.pin2, observation(world, at=0))
    assert ask(v, world.A, 1, after=120).status == "observed"
    assert ask(v, world.A, 1, after=121).status == "stale"                  # KEL age 121
    late = view(root, world.pin2, observation(world, at=200))
    assert ask(late, world.A, 1, after=300).status == "observed"
    assert ask(late, world.A, 1, after=300).ageSeconds == 300
    assert ask(late, world.A, 1, after=301).status == "stale"               # capture age 301
    assert ask(late, world.A, 1, after=199).status == "unknown"             # observation in the future
    for bad in (None, datetime(2026, 12, 20), "2026-12-20T00:00:10+00:00", CAPTURE - timedelta(seconds=1)):
        assert mr.lookup(view=v, registry=world.A, sn=1, now=bad).status == "unknown"
    assert ask(v, world.A, 1, after=10.999).ageSeconds == 10                 # whole elapsed seconds


def test_rotation_without_republication_turns_results_stale(tmp_path, world, pages):
    root = mirrorRoot(tmp_path, world)
    loadAll(root, world, pages)
    current = view(root, world.pin2, observation(world))
    assert ask(current, world.A, 1).status == "observed"
    # A rotation reported but not yet verified here: withheld as unknown
    reported = view(root, world.pin2, observation(world, world.kelRot))
    assert reported.kel == "unverified" and ask(reported, world.A, 1).status == "unknown"
    # Once the advanced KEL is verified locally, the pinned results are stale
    rotated = mirrorRoot(tmp_path, world, replay=world.replayRot, label="rotated")
    loadAll(rotated, world, pages)
    for obs in (observation(world, world.kelRot), observation(world)):
        v = view(rotated, world.pin2, obs)
        assert v.kel == "newer" and ask(v, world.A, 1).status == "stale"


def test_scheduled_rounds_do_not_depend_on_lookups(tmp_path, world, pages, monkeypatch):
    """Two mirrors sync under the same schedule while answering different
    lookup traces; the reader sees identical requests at identical times."""
    byCursor = {p.priorCursor: p for p in pages.two}

    def run(label, trace):
        root = mirrorRoot(tmp_path, world, label=label)
        clock = SimpleNamespace(t=0.0)
        seen = []

        def fetch(cursor):
            seen.append((clock.t, cursor))
            clock.t += 1.0
            return byCursor[cursor]

        budget = br.Budget(monotonic=lambda: clock.t)
        for round_ in range(2):
            with mirrored(root) as (db, store):
                mr.syncRound(baser=store, db=db, checkpoint=world.pin2, fetch=fetch, budget=budget)
                v = mr.openView(baser=store, db=db, checkpoint=world.pin2, observation=observation(world))
            for registry, sn in trace:
                ask(v, registry, sn)
        return seen, mirrorRows(root)

    one = run("t1", [(world.A, 0)] * 5)
    two = run("t2", [(world.B, 9), (world.A, 1), (world.pin2.mainRoot, 3)])
    assert one == two
    assert [c.afterMasterSn for _, c in one[0]] == [0, 1]                 # second round requests nothing

    # P offline: the round refuses, lookups keep answering from the last view
    root = mirrorRoot(tmp_path, world, label="offline")

    def offline(cursor):
        raise ConnectionError("P offline")

    with mirrored(root) as (db, store):
        with pytest.raises(ConnectionError):
            mr.syncRound(baser=store, db=db, checkpoint=world.pin2, fetch=offline, budget=None)
        v = mr.openView(baser=store, db=db, checkpoint=world.pin2, observation=observation(world))
    assert ask(v, world.A, 0).status == "unknown"


def test_views_hold_no_live_objects():
    for field in mr.MirrorView.__dataclass_fields__:
        assert field in ("trusted", "complete", "verifiedThrough", "index", "fault", "kel", "kelThrough",
                         "observedAt")
    import ast
    tree = ast.parse(LIBRARY.read_text())
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)} | {
        n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    forbidden = {"socket", "http", "falcon", "keeping", "habbing", "signing", "Keeper", "Manager", "Signer",
                 "Regery", "RegistryStore", "Registrar", "acceptBatch", "Suber", "print", "input", "sign",
                 "pin", "rem", "delete", "drop", "hab", "hby", "cli"}
    assert names & forbidden == set()
    modules = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            modules.add("." * node.level + (node.module or ""))
        elif isinstance(node, ast.Import):
            modules.update(a.name for a in node.names)
    assert modules == {"json", "math", "threading", "dataclasses", "datetime", "types", "lmdb", "..db.basing",
                       "..db.dbing", "..kering", ".", ".regbasing"}


# ---------------------------------------------------------------- the exact store

@pytest.mark.parametrize("tables, code", [
    ((("bulkpub.", False),), "store-role"),
    ((("extra.", False),), "store-handles"),
    ((("bulkmirror.", True),), "store-handles"),
    ((("heds.", True),), "store-handles"),
])
def test_store_requires_exactly_the_mirror_tables(tmp_path, world, tables, code):
    root = mirrorRoot(tmp_path, world, tables=tables)
    with balance():
        store = mr._MirrorStore(name=MIRROR, headDirPath=str(root))
        assert reason(store.openExisting) == code
        assert not store.opened and store.env is None


def test_store_refuses_missing_target_and_survives_failed_close(tmp_path, world, monkeypatch):
    empty = tmp_path / "nothing"
    empty.mkdir()
    before = sorted(p.as_posix() for p in tmp_path.rglob("*"))
    with balance():
        store = mr._MirrorStore(name=MIRROR, headDirPath=str(empty))
        assert reason(store.openExisting) == "store-invalid"
    assert sorted(p.as_posix() for p in tmp_path.rglob("*")) == before
    root = mirrorRoot(tmp_path, world, tables=(("bulkpub.", False),))

    def failing(self, clear=False):
        raise RuntimeError("close failed")

    monkeypatch.setattr(LMDBer, "close", failing)
    with balance():
        store = mr._MirrorStore(name=MIRROR, headDirPath=str(root))
        with pytest.raises(mr.MirrorError) as held:
            store.openExisting()
        assert held.value.reason == "store-role" and store.env is None
        del store
    monkeypatch.undo()
    store = mr._MirrorStore(name=MIRROR, headDirPath=str(root))
    assert reason(store.reopen) == "store-invalid"


def test_full_ingest_and_view_balance_resources(tmp_path, world, pages):
    root = mirrorRoot(tmp_path, world)
    loadAll(root, world, pages)                                  # warm imports
    fresh = mirrorRoot(tmp_path, world, label="fresh")
    with balance():
        loadAll(fresh, world, pages)
        v = view(fresh, world.pin2, observation(world))
        assert v.complete == world.pin2
        del v


# ---------------------------------------------------------------- bounds

def test_ingest_caps_at_limit_and_limit_minus_one(tmp_path, world, pages):
    measures = dict(updates=2, leaves=3, registries=2, children=2, signatures=2,
                    event_bytes=max(len(s.raw) for b in (world.pub1, world.pub2)
                                    for s in (b.rip, b.event, *b.children)),
                    stream_bytes=max(len(world.pub1.stream), len(world.pub2.stream)),
                    page_bytes=max(len(br.encodeRecord(world.pub1)), len(br.encodeRecord(world.pub2))))
    with mirrored(mirrorRoot(tmp_path, world, label="measure")) as (db, store):
        kever = db.kevers[world.issuer]
        measures["kel_events"] = kever.sn + 1
        measures["kel_event_bytes"] = max(len(db.evts.get(keys=(world.issuer, db.kels.getLast(
            keys=world.issuer, on=sn))).raw) for sn in range(kever.sn + 1))
        assert kever.wits == []      # witnessless: Budget refuses a zero cap, so witnesses is not exercised
    for cap, limit in measures.items():
        root = mirrorRoot(tmp_path, world, label=f"ok-{cap}")
        for p in pages.two:
            ingest(root, world.pin2, p.priorCursor, p, budget=br.Budget(**{cap: limit}))
        assert view(root, world.pin2, observation(world)).complete == world.pin2, cap
        root = mirrorRoot(tmp_path, world, label=f"over-{cap}")
        refused = None
        for p in pages.two:
            try:
                ingest(root, world.pin2, p.priorCursor, p, budget=br.Budget(**{cap: limit - 1}))
            except mr.MirrorError as ex:
                refused = ex.reason
                break
        assert refused == "over-budget", cap
        assert view(root, world.pin2, observation(world)).complete is None, cap


def test_table_memory_and_read_caps_on_rebuild(tmp_path, world, pages):
    root = mirrorRoot(tmp_path, world)
    loadAll(root, world, pages)
    rows = mirrorRows(root)
    table = sum(len(k) + len(v) for k, v in rows.items())
    memory = sum(len(v) for k, v in rows.items() if k.startswith(b"b:"))
    end = pages.two[2]
    for cap, limit in (("table_bytes", table), ("memory_bytes", memory)):
        assert ingest(root, world.pin2, end.priorCursor, end, budget=br.Budget(**{cap: limit})).complete
        assert refusal(root, world.pin2, end.priorCursor, end, budget=br.Budget(**{cap: limit - 1})) == "over-budget"
        with mirrored(root) as (db, store):
            v = mr.openView(baser=store, db=db, checkpoint=world.pin2, observation=observation(world),
                            budget=br.Budget(**{cap: limit - 1}))
        assert v.fault == "unknown" and ask(v, world.A, 0).status == "unknown"

    def stepping(step):
        state = SimpleNamespace(now=0.0)

        def monotonic():
            state.now += step
            return state.now
        return monotonic

    # Four rows, two clock ticks per row: the last read check is 8 steps in
    assert ingest(root, world.pin2, end.priorCursor, end,
                  budget=br.Budget(monotonic=stepping(0.0625), read_seconds=0.5)).complete
    assert refusal(root, world.pin2, end.priorCursor, end,
                   budget=br.Budget(monotonic=stepping(0.0625), read_seconds=0.49)) == "over-budget"


def test_deadline_cancellation_and_one_ingest_at_a_time(tmp_path, world, pages):
    root = mirrorRoot(tmp_path, world)
    u1 = pages.one[0]

    def clock(after):
        ticks = iter([0.0])
        return lambda: next(ticks, after)

    assert refusal(root, world.pin1, u1.priorCursor, u1,
                   budget=br.Budget(monotonic=clock(5.001))) == "over-budget"
    assert refusal(root, world.pin1, u1.priorCursor, u1, budget=br.Budget(cancelled=lambda: True)) == "cancelled"
    count = []
    assert refusal(root, world.pin1, u1.priorCursor, u1,
                   budget=br.Budget(cancelled=lambda: count.append(1) or len(count) > 2)) == "cancelled"
    assert mirrorRows(root) == {}
    assert ingest(root, world.pin1, u1.priorCursor, u1, budget=br.Budget(monotonic=clock(5.0))).changed

    # A nested ingestion into the same store while one is running is refused as busy
    root = mirrorRoot(tmp_path, world, label="busy")
    with mirrored(root) as (db, store):
        seen = []

        def monotonic():
            if not seen:
                seen.append("nested")
                try:
                    mr.ingestPage(baser=store, db=db, checkpoint=world.pin1, cursor=u1.priorCursor, page=u1,
                                  budget=None)
                except mr.MirrorError as ex:
                    seen[0] = ex.reason
            return 0.0

        calls = []

        def outer():
            calls.append(1)
            return monotonic() if len(calls) == 2 else 0.0

        assert mr.ingestPage(baser=store, db=db, checkpoint=world.pin1, cursor=u1.priorCursor, page=u1,
                             budget=br.Budget(monotonic=outer)).changed
        assert seen == ["busy"] and store._busy is False


def test_argument_types_are_closed(tmp_path, world, pages):
    root = mirrorRoot(tmp_path, world)
    u1 = pages.one[0]
    with mirrored(root) as (db, store):
        for kwa, code in [
            (dict(baser=object()), "store-invalid"), (dict(db=object()), "store-invalid"),
            (dict(checkpoint=tuple(world.pin1.__dict__.values())), "checkpoint-invalid"),
            (dict(cursor=("x",)), "cursor-invalid"),
            (dict(cursor=replace(u1.priorCursor, afterMasterSn=True)), "cursor-invalid"),
            (dict(budget=br.Budget(updates=129)), "over-budget"),
            (dict(checkpoint=replace(world.pin1, lastMasterSn=129)), "over-budget"),
        ]:
            args = dict(baser=store, db=db, checkpoint=world.pin1, cursor=u1.priorCursor, page=u1, budget=None)
            args.update(kwa)
            assert reason(lambda: mr.ingestPage(**args)) == code, kwa
        for kwa in (dict(view=object()), dict(registry="x"), dict(sn=-1), dict(sn=True)):
            args = dict(view=mr.openView(baser=store, db=db, checkpoint=world.pin1, observation=None),
                        registry=world.A, sn=0, now=CAPTURE)
            args.update(kwa)
            assert reason(lambda: mr.lookup(**args)) == "view-invalid"
        bad = replace(observation(world), issuer=world.observer)
        assert reason(lambda: mr.openView(baser=store, db=db, checkpoint=world.pin1, observation=bad)) == "view-invalid"
        assert reason(lambda: mr.syncRound(baser=store, db=db, checkpoint=world.pin1, fetch=None,
                                           budget=None)) == "page-invalid"
    assert gc.isenabled()


# ---------------------------------------------------------------- frontier, races and pins

def test_frontier_and_extra_records_are_refused(tmp_path, world, pages):
    # A tip at the pin's height without complete: a terminal page for a forged frontier
    good = mr._encodeCursor(pages.one[0].nextCursor)
    for label, forged in (("root", replace(world.pin1, mainRoot=world.pin2.mainRoot)),
                          ("said", replace(world.pin1, lastUpdateSaid=world.pub2.event.said))):
        root = mirrorRoot(tmp_path, world, rows={br.recordKey(1): br.encodeRecord(world.pub1), mr.TIP_KEY: good},
                          label=f"frontier-{label}")
        end = replace(pages.one[1], checkpoint=forged)
        assert refusal(root, forged, end.priorCursor, end) == "checkpoint-mismatch", label
        assert mr.COMPLETE_KEY not in mirrorRows(root), label
        assert ingest(root, world.pin1, pages.one[1].priorCursor, pages.one[1]).complete   # the genuine pin
    # A batch past the pinned height is extra, even when it replays and is signed
    root = mirrorRoot(tmp_path, world, label="extra")
    for p in pages.one:
        ingest(root, world.pin1, p.priorCursor, p)
    rows = mirrorRows(root)
    # Exact redelivery still checks the page's own claims
    u1 = replace(pages.two[0], checkpoint=world.pin1)
    assert ingest(root, world.pin1, u1.priorCursor, replace(u1, done=True)).changed is False   # pin 1: final
    for label, page in (("done", replace(pages.two[0], done=True)),
                        ("next", replace(pages.two[0], nextCursor=pages.two[1].nextCursor))):
        assert refusal(root, world.pin2, page.priorCursor, page) == "page-invalid", label
    assert refusal(root, world.pin1, u1.priorCursor, u1) == "page-invalid"                      # done=False
    assert mirrorRows(root) == rows
    extra = br.Page(checkpoint=world.pin1, priorCursor=pages.one[1].priorCursor, batch=world.pub2,
                    nextCursor=pages.two[1].nextCursor, done=False)
    assert refusal(root, world.pin1, extra.priorCursor, extra) == "record-extra"
    assert mirrorRows(root) == rows


def test_anchor_beyond_the_pinned_kel_is_refused(tmp_path, world, pages):
    early = replace(world.pin1, kelSn=world.kelPre[0], kelSaid=world.kelPre[1])
    root = mirrorRoot(tmp_path, world)
    page = replace(pages.one[0], checkpoint=early)
    assert refusal(root, early, page.priorCursor, page) == "anchor-beyond-kel"
    assert mirrorRows(root) == {}


def test_partial_extension_rows_stay_out_of_the_view(tmp_path, world, pages):
    rows = {br.recordKey(1): br.encodeRecord(world.pub1), br.recordKey(2): br.encodeRecord(world.pub2),
            mr.TIP_KEY: mr._encodeCursor(pages.two[1].nextCursor), mr.COMPLETE_KEY: br.encodeCheckpoint(world.pin1)}
    root = mirrorRoot(tmp_path, world, rows=rows)
    v = view(root, world.pin2, observation(world))
    assert v.fault is None and v.complete == world.pin1 and v.verifiedThrough == (1, world.pub1.event.said)
    assert dict(v.index) == {(world.A, 0): world.a0, (world.B, 0): world.b0}
    assert ask(v, world.A, 1) == mr.LookupResult("stale", world.pin1, (1, world.pub1.event.said), world.kel2,
                                                 10, 1, None)
    # The terminal page finishes pin 2 from the stored tip
    assert ingest(root, world.pin2, pages.two[2].priorCursor, pages.two[2]) == mr.Ingested(
        pages.two[2].priorCursor, True, True)


def test_trusted_pin_behind_or_beside_the_mirror_conflicts(tmp_path, world, pages):
    root = mirrorRoot(tmp_path, world)
    loadAll(root, world, pages)
    beside = replace(world.pin2, capturedUtc="2026-12-20T00:00:01.000000+00:00")
    for pin in (world.pin1, beside):
        v = view(root, pin, observation(world))
        assert v.fault == "conflict" and ask(v, world.A, 0).status == "conflict"
    assert view(root, world.pin2, observation(world)).fault is None
    missing = view(root, world.pin2, None)
    assert missing.kel is None and ask(missing, world.A, 1).status == "unknown"


def race(monkeypatch, action, when=2):
    """Run ``action`` inside the ``when``-th anchor check: 1 is the first
    verification (before the KEL recheck), 2 the last check before commit."""
    real, calls = mr._anchors, []

    def anchors(batch, db, checkpoint):
        calls.append(1)
        if len(calls) == when:
            action(db)
        return real(batch, db, checkpoint)

    monkeypatch.setattr(mr, "_anchors", anchors)
    return calls


def poke(root, key, value):
    def write(db):
        store = STORES[root]
        with store.env.begin(write=True) as txn:
            txn.put(key, value, db=store.handles[br.MIRROR_TABLE])
    return write


STORES = {}


def ingestKeeping(root, pin, page):
    with mirrored(root) as (db, store):
        STORES[root] = store
        try:
            return mr.ingestPage(baser=store, db=db, checkpoint=pin, cursor=page.priorCursor, page=page,
                                 budget=None)
        finally:
            STORES.pop(root)


def test_store_changes_under_the_commit_are_refused(tmp_path, world, pages, monkeypatch):
    u2 = pages.two[1]
    moved = mr._encodeCursor(replace(u2.nextCursor, afterSaid=world.pub1.event.said))
    for label, key, value, code in (("tip moved", mr.TIP_KEY, moved, "conflict"),
                                    ("row taken", br.recordKey(2), b"[]", "conflict"),
                                    ("same row", br.recordKey(2), br.encodeRecord(world.pub2), None)):
        root = mirrorRoot(tmp_path, world, label=label.replace(" ", "-"))
        for p in pages.one:
            ingest(root, world.pin1, p.priorCursor, p)
        before = mirrorRows(root)
        calls = race(monkeypatch, poke(root, key, value))
        if code is None:
            assert ingestKeeping(root, world.pin2, u2).complete, label
            assert mirrorRows(root)[mr.COMPLETE_KEY] == br.encodeCheckpoint(world.pin2), label
        else:
            with pytest.raises(mr.MirrorError) as caught:
                ingestKeeping(root, world.pin2, u2)
            assert caught.value.reason == code, label
            assert mirrorRows(root) == {**before, key: value}, label        # only the intruder's write
        assert len(calls) == 2, label
        monkeypatch.undo()


def test_kel_is_rechecked_just_before_publication(tmp_path, world, pages, monkeypatch):
    root = mirrorRoot(tmp_path, world)
    for p in pages.one:
        ingest(root, world.pin1, p.priorCursor, p)
    before = mirrorRows(root)

    def duplicity(db):
        db.dels.add(keys=world.issuer, on=1, val=world.pub1.event.said.encode())

    calls = race(monkeypatch, duplicity, when=1)
    assert refusal(root, world.pin2, pages.two[1].priorCursor, pages.two[1]) == "kel-duplicity"
    assert len(calls) == 1 and mirrorRows(root) == before


def test_rounds_resume_from_the_committed_tip(tmp_path, world, pages):
    root = mirrorRoot(tmp_path, world)
    for p in pages.one:
        ingest(root, world.pin1, p.priorCursor, p)
    byCursor = {p.priorCursor: p for p in pages.two}
    seen = []

    def fetch(cursor):
        seen.append(cursor)
        return byCursor[cursor]

    with mirrored(root) as (db, store):
        out = mr.syncRound(baser=store, db=db, checkpoint=world.pin2, fetch=fetch, budget=None)
    assert out.complete and seen == [pages.two[1].priorCursor]          # U2 is final: no terminal fetch


def test_refusals_with_held_tracebacks_and_failed_close_release_everything(tmp_path, world, pages, monkeypatch):
    """Collector off, every refusal's traceback held: descriptors and threads
    balance; a close that raises still releases the environment, and an exact
    store never clears its directory."""
    root = mirrorRoot(tmp_path, world)
    for p in pages.one:
        ingest(root, world.pin1, p.priorCursor, p)                      # warm imports
    u2 = pages.two[1]
    bad = [replace(u2, batch=replace(world.pub2, children=world.pub2.children * 2)),   # batch-invalid
           pages.two[2],                                                               # page-invalid
           replace(pages.one[0], checkpoint=world.pin2,
                   batch=replace(world.pub1, children=world.pub1.children[::-1]))]     # conflict
    held = []
    with balance():
        for page in bad:
            try:
                ingest(root, world.pin2, page.priorCursor, page)
            except mr.MirrorError as ex:
                held.append(ex)
        assert [ex.reason for ex in held] == ["batch-invalid", "page-invalid", "conflict"]
        assert all(ex.__traceback__ is not None for ex in held)
    del held

    def failing(self, clear=False):
        raise RuntimeError("close failed")

    with balance():
        store = mr._MirrorStore(name=MIRROR, headDirPath=str(root)).openExisting()
        path = store.path
        monkeypatch.setattr(LMDBer, "close", failing)
        with pytest.raises(RuntimeError) as caught:
            store.close()
        monkeypatch.undo()
        assert caught.tb is not None and store.env is None and not store.opened and not store.handles
        del store
    with balance():
        store = mr._MirrorStore(name=MIRROR, headDirPath=str(root)).openExisting()
        store.close(clear=True)
        assert Path(path).is_dir() and not store.opened
        del store
    assert ingest(root, world.pin2, u2.priorCursor, u2).complete               # the mirror is intact


# ---------------------------------------------------------------- W-138 (P8-CHO §O): O's startup hooks

def test_o1_validate_prefix_proves_the_committed_prefix_without_a_reader(tmp_path, world, pages):
    """The same pre-fetch proof syncRound runs, exposed for O's startup: an
    empty mirror and a complete one pass with their (tip, complete); a corrupt
    store or a missing issuer KEL refuses; nothing writes."""
    empty = mirrorRoot(tmp_path, world, label="empty")
    with mirrored(empty) as (db, store):
        assert mr.validatePrefix(baser=store, db=db, checkpoint=world.pin1) == (None, None)
    full = mirrorRoot(tmp_path, world, label="full")
    loadAll(full, world, pages)
    before = mirrorRows(full)
    with mirrored(full) as (db, store):
        tip, complete = mr.validatePrefix(baser=store, db=db, checkpoint=world.pin2, budget=None)
    assert complete == world.pin2 and tip == pages.two[-1].nextCursor
    assert mirrorRows(full) == before
    bad = mirrorRoot(tmp_path, world, rows={mr.TIP_KEY: mr._encodeCursor(pages.one[0].nextCursor)}, label="bad")
    with mirrored(bad) as (db, store):
        assert reason(lambda: mr.validatePrefix(baser=store, db=db, checkpoint=world.pin1)) == "conflict"
    bare = mirrorRoot(tmp_path, world, replay=world.obsReplay, label="bare")   # no issuer KEL at all
    with mirrored(bare) as (db, store):
        assert reason(lambda: mr.validatePrefix(baser=store, db=db, checkpoint=world.pin1)) == "kel-missing"
    with mirrored(empty) as (db, store):
        for bad_args in (dict(baser=object(), db=db, checkpoint=world.pin1),
                         dict(baser=store, db=object(), checkpoint=world.pin1),
                         dict(baser=store, db=db, checkpoint="pin")):
            with pytest.raises(mr.MirrorError):
                mr.validatePrefix(**bad_args)


def test_o1_a_readonly_mirror_open_reads_and_refuses_every_write(tmp_path, world, pages):
    root = mirrorRoot(tmp_path, world, label="ro")
    loadAll(root, world, pages)
    before = mirrorRows(root)
    with obsHabery(root) as oh:
        store = mr._MirrorStore(name=MIRROR, headDirPath=str(root)).openExisting(readonly=True)
        try:
            assert store.readonly and set(store.handles) == set(br.STORE_TABLES) | {br.MIRROR_TABLE}
            assert mr.validatePrefix(baser=store, db=oh.db, checkpoint=world.pin2)[1] == world.pin2
            assert mr.openView(baser=store, db=oh.db, checkpoint=world.pin2,
                               observation=observation(world)).complete == world.pin2
            assert reason(lambda: mr.ingestPage(baser=store, db=oh.db, checkpoint=world.pin2,
                                                cursor=pages.two[0].priorCursor, page=pages.two[0],
                                                budget=None)) == "store-invalid"
        finally:
            store.close()
    assert mirrorRows(root) == before
    with pytest.raises(mr.MirrorError):
        mr._MirrorStore(name=MIRROR, headDirPath=str(root)).openExisting(readonly="yes")
