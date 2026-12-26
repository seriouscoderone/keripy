# -*- encoding: utf-8 -*-
"""tests.acdc.test_bulkpolicy module

W-132 (P8-CHO section B, library part of gate B1): the hosted bulk service
state a registrar P or an observer O holds offline.

A module-scoped world finalizes two genuine multi-child updates through
keri.acdc.bulkcapture into two export directories (D1 at height 1, D2 at
height 2) and keeps the issuer and peer KEL bytes. Each test builds its own
service root R: a Habery with one nontransferable service identity and the
verified issuer and peer KELs, then provisions through keri.acdc.bulkpolicy
and reads back through keri.acdc.bulkreading or keri.acdc.mirroring.
"""

import contextlib
import json
import os
import struct
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import lmdb
import pytest

from keri import Vrsn_2_0
from keri.acdc import bulkcapture as bc
from keri.acdc import bulkpolicy as bp
from keri.acdc import bulkreading as br
from keri.acdc import mirroring as mr
from keri.app import openHby
from keri.app.configing import Configer
from keri.core import Diger, Noncer
from keri.core.signing import Tiers

from tests.acdc import test_bulkcapture as tc

CAPTURED = "2026-12-20T00:00:00.000000+00:00"
NOW = 1798000000_000000                        # 2026-12-23T...Z in UTC microseconds
EPOCH = "0123456789abcdef0123456789abcdef"
END = Diger(ser=b"w132 end reply").qb64
LOC = Diger(ser=b"w132 loc reply").qb64
NAME = "svc"


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    tc.redirect(monkeypatch, tmp_path)
    return tmp_path


def copyExport(src, dst):
    dst.mkdir(mode=0o700)
    os.chmod(dst, 0o700)
    for name in sorted(os.listdir(src)):
        target = dst / name
        target.write_bytes((src / name).read_bytes())
        os.chmod(target, 0o600)


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    base = tmp_path_factory.mktemp("w132-world")
    with pytest.MonkeyPatch.context() as mp:
        tc.redirect(mp, base)
        d1, fd1 = tc.exportDir(base, "d1")
        try:
            with tc.issuerWorld(base / "issuer") as w:
                u1 = tc.build(w)
                _, _, m1 = bc.finalizeCaptured(registrar=w.reg, batch=u1, directory=fd1)
                kel1 = (w.hab.kever.sn, w.hab.kever.serder.said)
                replay1 = bytes(w.hab.replay())
                d2 = base / "d2"
                copyExport(d1, d2)
                fd2 = os.open(d2, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    u2 = tc.stage2(w)
                    _, _, m2 = bc.finalizeCaptured(registrar=w.reg, batch=u2, directory=fd2)
                finally:
                    os.close(fd2)
                kel2 = (w.hab.kever.sn, w.hab.kever.serder.said)
                replay2 = bytes(w.hab.replay())
                published = w.reg.publishedBatches(w.master)
                issuer = w.hab.pre
        finally:
            os.close(fd1)
        with (openHby(name="peer", version=Vrsn_2_0) as oh, openHby(name="other", version=Vrsn_2_0) as xh):
            peer = oh.makeHab(name="peer", transferable=False)
            other = xh.makeHab(name="other", transferable=False)
            peerReplay, otherReplay = bytes(peer.replay()), bytes(other.replay())
            ppre, xpre = peer.pre, other.pre

    def pin(batch, update, kel):
        return br.Checkpoint(issuer=issuer, masterRipSaid=batch.rip.said, tuid=update.tuid,
                             lastMasterSn=update.event.sn, lastUpdateSaid=update.event.said,
                             mainRoot=update.mainRoot, kelSn=kel[0], kelSaid=kel[1], capturedUtc=CAPTURED)

    return SimpleNamespace(issuer=issuer, peer=ppre, other=xpre, d1=d1, d2=d2, m1=m1, m2=m2,
                           pin1=pin(published[0], u1, kel1), pin2=pin(published[1], u2, kel2),
                           replay1=replay1, replay2=replay2, peerReplay=peerReplay, otherReplay=otherReplay,
                           published=published)


# ---------------------------------------------------------------- one service root

def habery(root):
    cf = Configer(name=NAME, headDirPath=str(root), temp=False, reopen=True)
    return openHby(name=NAME, temp=False, headDirPath=str(root), cf=cf, version=Vrsn_2_0, tier=Tiers.low)


@contextlib.contextmanager
def held(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        yield fd
    finally:
        os.close(fd)


def serviceRoot(tmp_path, world, replay, peers=("peer",), label="R"):
    """R with one nontransferable identity and the verified issuer and peer KELs."""
    root = tmp_path / label
    root.mkdir()
    root = Path(os.path.realpath(root))
    with habery(root) as hby:
        hab = hby.makeHab(name=NAME, transferable=False)
        hby.psr.parse(ims=bytearray(replay))
        for name in peers:
            hby.psr.parse(ims=bytearray(getattr(world, name + "Replay")))
        aid = hab.pre
    (root / "keri" / "cf" / f"{NAME}.json").write_bytes(b"{}")
    st = os.stat(root)
    return SimpleNamespace(root=root, aid=aid, service=bp.Service(
        root=str(root), root_dev=st.st_dev, root_ino=st.st_ino, name=NAME, base="", alias=NAME, aid=aid))


def publish(svc, world, pin, directory, manifest, *, peers=None, revise=False, epoch=EPOCH, now=NOW):
    """P provision (or revise): import the capture, then the Baser commit."""
    peers = peers if peers is not None else [world.peer]
    with held(directory) as fd, habery(svc.root) as hby:
        height = bp.importCapture(headDirPath=str(svc.root), name=NAME, base="", db=hby.db, directory=fd,
                                  manifest=manifest, checkpoint=pin)
        policy = bp.policyBytes(svc.service, role="publication", epoch=epoch, issuer=world.issuer,
                                master=pin.masterRipSaid, peers=peers, checkpoint=pin)
        binding = bp.bindingBytes(aid=svc.aid, epoch=epoch, http=5701,
                                  peers=[dict(aid=p, http=5702, end=END, loc=LOC)
                                         for p in sorted(peers)],
                                  readers=[], observation=None, capture=manifest)
        bp.writeService(hby.db, role="publication", policy=policy, binding=binding, now=now, revise=revise)
    return height


@contextlib.contextmanager
def opened(svc):
    with habery(svc.root) as hby:
        store = br._PublicationStore(name=NAME, headDirPath=str(svc.root)).openExisting()
        try:
            yield hby.db, store
        finally:
            store.close()


def tables(path):
    env = lmdb.open(str(path), readonly=True, max_dbs=200, lock=False)
    try:
        with env.begin() as txn:
            return sorted(bytes(k).decode() for k, _ in txn.cursor() if bytes(k) != b"__version__")
    finally:
        env.close()


def regPath(svc):
    return svc.root / "keri" / "acdc" / "reg" / NAME


def reason(call, klas=bp.BulkPolicyError):
    with pytest.raises(klas) as info:
        call()
    return info.value.reason


# ---------------------------------------------------------------- P: import and read-only serve

def test_b1_p_provision_imports_the_capture_and_serves_it_read_only(tmp_path, world):
    svc = serviceRoot(tmp_path, world, world.replay2)
    assert publish(svc, world, world.pin2, world.d2, world.m2) == 2
    assert tables(regPath(svc)) == sorted(br.STORE_TABLES + (br.PUBLICATION_TABLE,))
    before = {p.name: p.read_bytes() for p in regPath(svc).iterdir() if p.name == "data.mdb"}
    with opened(svc) as (db, store):
        pub = br.openPublication(baser=store, db=db, checkpoint=world.pin2)
        auth = br.FixtureAuthority(pub)
        cursor, served = br.startCursor(world.pin2), []
        while True:
            grant = auth.grant(observer=world.peer, request=world.pin2.lastUpdateSaid, cursor=cursor,
                               expires=4102444800.0)
            page = br.page(publication=pub, grant=grant, cursor=cursor, budget=None)
            if page.batch is None:
                break
            served.append(page.batch)
            cursor = page.nextCursor
    assert [br.encodeRecord(b) for b in served] == [br.encodeRecord(b) for b in world.published]
    assert {p.name: p.read_bytes() for p in regPath(svc).iterdir() if p.name == "data.mdb"} == before


def test_b1_p_service_tables_are_three_single_commit_closed_rows(tmp_path, world):
    svc = serviceRoot(tmp_path, world, world.replay2)
    publish(svc, world, world.pin2, world.d2, world.m2)
    with habery(svc.root) as hby:
        state = bp.readService(hby.db, role="publication")
        assert state.floor == NOW and state.rows == ()
        assert state.policy["role"] == "publication" and state.policy["peers"] == [world.peer]
        assert state.binding == dict(v=1, aid=svc.aid, epoch=EPOCH, http=5701,
                                     peers=[dict(aid=world.peer, http=5702, end=END,
                                                 loc=LOC)],
                                     readers=[], observation=None, capture=world.m2)
        with hby.db.env.begin() as txn:
            for name, keys in ((bp.POLICY_TABLE, [b"binding"]), (bp.BIND_TABLE, [b"binding"]),
                               (bp.SEEN_TABLE, [b"floor"])):
                handle = hby.db.env.open_db(name, txn=txn, create=False)
                assert not any(handle.flags(txn).values())
                assert [bytes(k) for k, _ in txn.cursor(db=handle)] == keys
            floor = txn.get(b"floor", db=hby.db.env.open_db(bp.SEEN_TABLE, txn=txn, create=False))
        assert floor == struct.pack(">Q", NOW) == bp.encodeFloor(NOW)


def test_b1_p_revise_to_a_higher_pin_appends_and_keeps_prior_bytes(tmp_path, world):
    svc = serviceRoot(tmp_path, world, world.replay2)
    publish(svc, world, world.pin1, world.d1, world.m1)
    with opened(svc) as (db, store):
        br.openPublication(baser=store, db=db, checkpoint=world.pin1)
        with store.env.begin() as txn:
            first = bytes(txn.get(br.recordKey(1), db=store.handles[br.PUBLICATION_TABLE]))
    publish(svc, world, world.pin2, world.d2, world.m2, revise=True, epoch="f" * 32, now=NOW + 5)
    with opened(svc) as (db, store):
        pub = br.openPublication(baser=store, db=db, checkpoint=world.pin2)
        assert pub.checkpoint == world.pin2
        with store.env.begin() as txn:
            assert bytes(txn.get(br.recordKey(1), db=store.handles[br.PUBLICATION_TABLE])) == first
    with habery(svc.root) as hby:
        state = bp.readService(hby.db, role="publication")
        assert state.floor == NOW + 5 and state.policy["epoch"] == "f" * 32


def test_b1_p_rollback_and_same_height_substitution_refuse(tmp_path, world):
    svc = serviceRoot(tmp_path, world, world.replay2)
    publish(svc, world, world.pin2, world.d2, world.m2)
    with held(world.d1) as fd, habery(svc.root) as hby:
        assert reason(lambda: bp.importCapture(headDirPath=str(svc.root), name=NAME, base="", db=hby.db,
                                               directory=fd, manifest=world.m1,
                                               checkpoint=world.pin1)) == "checkpoint-rollback"
    forged = replace(world.pin2, capturedUtc="2026-12-21T00:00:00.000000+00:00")
    with held(world.d2) as fd, habery(svc.root) as hby:
        assert reason(lambda: bp.importCapture(headDirPath=str(svc.root), name=NAME, base="", db=hby.db,
                                               directory=fd, manifest=world.m2,
                                               checkpoint=forged)) == "checkpoint-substituted"


@pytest.mark.parametrize("change,expected", [
    ("digest", "capture-mismatch"),
    ("height", "checkpoint-mismatch"),
    ("root", "checkpoint-mismatch"),
    ("kel", "kel-mismatch"),
    ("tuid", "checkpoint-mismatch"),
])
def test_b1_p_import_checks_the_pin_against_the_capture(tmp_path, world, change, expected):
    svc = serviceRoot(tmp_path, world, world.replay2)
    pin, directory, manifest = world.pin2, world.d2, world.m2
    if change == "digest":
        manifest = world.m1
    elif change == "height":
        directory, manifest = world.d1, world.m1
    elif change == "root":
        pin = replace(pin, mainRoot=world.pin1.mainRoot)
    elif change == "kel":
        pin = replace(pin, kelSaid=world.pin1.lastUpdateSaid)
    else:
        pin = replace(pin, tuid=Noncer(raw=b"w132-other-tree1").qb64)
    with held(directory) as fd, habery(svc.root) as hby:
        got = reason(lambda: bp.importCapture(headDirPath=str(svc.root), name=NAME, base="", db=hby.db,
                                              directory=fd, manifest=manifest, checkpoint=pin))
    assert got == expected
    assert not regPath(svc).exists()                      # nothing created before every check passed


def test_b1_p_refuses_an_issuer_kel_short_of_the_pin(tmp_path, world):
    svc = serviceRoot(tmp_path, world, world.replay1)    # the KEL lacks the U2 anchor
    with held(world.d2) as fd, habery(svc.root) as hby:
        assert reason(lambda: bp.importCapture(headDirPath=str(svc.root), name=NAME, base="", db=hby.db,
                                               directory=fd, manifest=world.m2,
                                               checkpoint=world.pin2)) in ("kel-missing", "batch-invalid",
                                                                           "kel-mismatch")
    assert not regPath(svc).exists()


@pytest.mark.parametrize("rogue", ["table", "dupsort", "mirror"])
def test_b1_p_revise_refuses_a_foreign_store(tmp_path, world, rogue):
    svc = serviceRoot(tmp_path, world, world.replay2)
    publish(svc, world, world.pin1, world.d1, world.m1)
    env = lmdb.open(str(regPath(svc)), max_dbs=200)
    try:
        with env.begin(write=True) as txn:
            if rogue == "table":
                env.open_db(b"rogue.", txn=txn)
            elif rogue == "dupsort":
                txn.drop(env.open_db(b"maes.", txn=txn), delete=True)
                env.open_db(b"maes.", txn=txn, dupsort=True)
            else:
                env.open_db(br.MIRROR_TABLE.encode(), txn=txn)
    finally:
        env.close()
    with held(world.d2) as fd, habery(svc.root) as hby:
        assert reason(lambda: bp.importCapture(headDirPath=str(svc.root), name=NAME, base="", db=hby.db,
                                               directory=fd, manifest=world.m2,
                                               checkpoint=world.pin2)) == "store-invalid"


def test_b1_crash_between_environments_leaves_p_unservable_and_unrepeatable(tmp_path, world):
    svc = serviceRoot(tmp_path, world, world.replay2)
    with held(world.d2) as fd, habery(svc.root) as hby:
        bp.importCapture(headDirPath=str(svc.root), name=NAME, base="", db=hby.db, directory=fd,
                         manifest=world.m2, checkpoint=world.pin2)
    # the Baser commit never happened: no grant, so nothing serves
    with opened(svc) as (db, store):
        assert reason(lambda: br.openPublication(baser=store, db=db, checkpoint=world.pin2),
                      br.BulkReadError) == "policy-absent"
    with habery(svc.root) as hby:
        assert reason(lambda: bp.readService(hby.db, role="publication")) == "service-absent"


# ---------------------------------------------------------------- service tables

def test_b1_write_service_is_fresh_only_and_revise_needs_the_old_state(tmp_path, world):
    svc = serviceRoot(tmp_path, world, world.replay2)
    publish(svc, world, world.pin2, world.d2, world.m2)
    policy = bp.policyBytes(svc.service, role="publication", epoch=EPOCH, issuer=world.issuer,
                            master=world.pin2.masterRipSaid, peers=[world.peer], checkpoint=world.pin2)
    binding = bp.bindingBytes(aid=svc.aid, epoch=EPOCH, http=5701,
                              peers=[dict(aid=world.peer, http=5702, end=END, loc=LOC)], readers=[],
                              observation=None, capture=world.m2)
    with habery(svc.root) as hby:
        assert reason(lambda: bp.writeService(hby.db, role="publication", policy=policy, binding=binding,
                                              now=NOW)) == "service-present"
        # a floor never regresses on revise
        bp.writeService(hby.db, role="publication", policy=policy, binding=binding, now=NOW - 1, revise=True)
        assert bp.readService(hby.db, role="publication").floor == NOW


def test_b1_split_or_extra_service_state_refuses(tmp_path, world):
    svc = serviceRoot(tmp_path, world, world.replay2)
    publish(svc, world, world.pin2, world.d2, world.m2)
    with habery(svc.root) as hby:
        with hby.db.env.begin(write=True) as txn:
            txn.put(b"extra", b"x", db=hby.db.env.open_db(bp.BIND_TABLE, txn=txn, create=False))
        assert reason(lambda: bp.readService(hby.db, role="publication")) == "service-invalid"
        with hby.db.env.begin(write=True) as txn:
            txn.drop(hby.db.env.open_db(bp.BIND_TABLE, txn=txn, create=False), delete=True)
        assert reason(lambda: bp.readService(hby.db, role="publication")) == "service-invalid"


def test_b1_seen_rows_are_bounded_and_exact(tmp_path, world):
    assert bp.seenKey(EPOCH, world.peer, world.pin2.lastUpdateSaid) == (
        b"r:" + EPOCH.encode() + b":" + world.peer.encode() + b":" + world.pin2.lastUpdateSaid.encode())
    assert bp.decodeFloor(bp.encodeFloor(0)) == 0
    for bad in (b"", b"\x00" * 7, b"\x00" * 9):
        assert reason(lambda: bp.decodeFloor(bad)) == "service-invalid"
    for bad in (-1, 1 << 64, True, 1.0):
        assert reason(lambda: bp.encodeFloor(bad)) == "service-invalid"


@pytest.mark.parametrize("field,value", [
    ("peers", []), ("peers", ["x"]), ("epoch", "0" * 31), ("role", "witness"), ("aid", "Bxx"),
])
def test_b1_policy_bytes_are_closed(tmp_path, world, field, value):
    svc = serviceRoot(tmp_path, world, world.replay2)
    kwa = dict(role="publication", epoch=EPOCH, issuer=world.issuer, master=world.pin2.masterRipSaid,
               peers=[world.peer], checkpoint=world.pin2)
    service = svc.service
    if field == "aid":
        service = replace(service, aid=value)
    else:
        kwa[field] = value
    assert reason(lambda: bp.policyBytes(service, **kwa)) == "service-invalid"


def test_b1_policy_refuses_self_grants_and_issuer_peers(tmp_path, world):
    svc = serviceRoot(tmp_path, world, world.replay2)
    for peers in ([svc.aid], [world.issuer], [world.peer, world.peer]):
        assert reason(lambda: bp.policyBytes(svc.service, role="publication", epoch=EPOCH, issuer=world.issuer,
                                             master=world.pin2.masterRipSaid, peers=peers,
                                             checkpoint=world.pin2)) == "service-invalid"


# ---------------------------------------------------------------- O: empty mirror until sync

def observe(svc, world, pin, *, revise=False, now=NOW, observation=None):
    with habery(svc.root) as hby:
        if not revise:
            bp.createMirror(headDirPath=str(svc.root), name=NAME, base="")
        policy = bp.policyBytes(svc.service, role="observer", epoch=EPOCH, issuer=world.issuer,
                                master=pin.masterRipSaid, peers=[world.peer], checkpoint=pin)
        binding = bp.bindingBytes(aid=svc.aid, epoch=EPOCH, http=5702,
                                  peers=[dict(aid=world.peer, http=5701, end=END, loc=LOC)],
                                  readers=[world.other],
                                  observation=observation or [world.issuer, pin.kelSn, pin.kelSaid, CAPTURED],
                                  capture=None)
        bp.writeService(hby.db, role="observer", policy=policy, binding=binding, now=now, revise=revise)


def test_b1_o_provision_creates_an_empty_mirror_until_sync(tmp_path, world):
    svc = serviceRoot(tmp_path, world, world.replay2, peers=("peer", "other"), label="O")
    observe(svc, world, world.pin2)
    assert tables(regPath(svc)) == sorted(br.STORE_TABLES + (br.MIRROR_TABLE,))
    with habery(svc.root) as hby:
        store = mr._MirrorStore(name=NAME, headDirPath=str(svc.root)).openExisting()
        try:
            policy = bp.readObserverPolicy(hby.db, store, world.pin2)
            assert policy["peers"] == (world.peer,) and policy["epoch"] == EPOCH
            rebuilt, tip, complete = mr._rebuild(store, hby.db, world.pin2, br._budget(None),
                                                 mr._Meter(br._budget(None), 120.0))
            assert tip is None and complete is None and rebuilt.rows == {}
            view = mr.openView(baser=store, db=hby.db, checkpoint=world.pin2, observation=None)
            assert view.complete is None and view.fault == "unknown"
            for name in br.STORE_TABLES + (br.MIRROR_TABLE,):
                with store.env.begin() as txn:
                    assert txn.cursor(db=store.handles[name]).first() is False
        finally:
            store.close()
        state = bp.readService(hby.db, role="observer")
        assert state.binding["readers"] == [world.other] and state.binding["capture"] is None


def test_b1_roles_never_admit_each_others_policy(tmp_path, world):
    o = serviceRoot(tmp_path, world, world.replay2, peers=("peer", "other"), label="O")
    observe(o, world, world.pin2)
    with habery(o.root) as hby:
        assert reason(lambda: bp.readService(hby.db, role="publication")) == "service-invalid"
        rb = br._PublicationStore(name=NAME, headDirPath=str(o.root))
        assert reason(lambda: rb.openExisting(), br.BulkReadError) == "store-role"
    p = serviceRoot(tmp_path, world, world.replay2, label="P")
    publish(p, world, world.pin2, world.d2, world.m2)
    with habery(p.root) as hby:
        assert reason(lambda: bp.readService(hby.db, role="observer")) == "service-invalid"
        store = br._PublicationStore(name=NAME, headDirPath=str(p.root)).openExisting()
        try:
            assert reason(lambda: bp.readObserverPolicy(hby.db, store, world.pin2)) == "service-invalid"
        finally:
            store.close()


def test_b1_o_observation_is_independent_and_never_from_the_future(tmp_path, world):
    for n, observation in enumerate((
            [world.issuer, world.pin2.kelSn, world.pin2.kelSaid, "2999-01-01T00:00:00.000000+00:00"],
            [world.peer, world.pin2.kelSn, world.pin2.kelSaid, CAPTURED],
            [world.issuer, world.pin2.kelSn, world.pin1.kelSaid, CAPTURED],
            [world.issuer, world.pin2.kelSn + 9, world.pin2.kelSaid, CAPTURED])):
        svc = serviceRoot(tmp_path, world, world.replay2, peers=("peer", "other"), label=f"O{n}")
        assert reason(lambda: observe(svc, world, world.pin2, observation=observation)) == "service-invalid"
        with habery(svc.root) as hby:
            assert reason(lambda: bp.readService(hby.db, role="observer")) == "service-absent"


def test_b1_library_imports_stay_independent_of_cli():
    import subprocess
    import sys
    code = ("import sys; import keri.acdc.bulkpolicy, keri.acdc.bulkcapture; "
            "print(sorted(m for m in sys.modules if m.startswith('keri.cli')))")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr[-2000:]
    assert out.stdout.strip() == "[]"
