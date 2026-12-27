# -*- encoding: utf-8 -*-
"""
tests.app.test_watch_service module

W-107 (P7-W1-watcher.md, Sections S and E): the standalone watcher's service
boundary, its private policy in the opt-in Baser table ``w1.``, and direct
signed enrollment and removal (``/watcher/W/add`` and ``/watcher/W/cut``).

Real persistent scratch stores; every remote party is a real KERI identifier
and every enrollment is a real signed V2 JSON reply. Loopback only.
"""
import base64
import datetime
import json
import os
import socket
import subprocess
import sys
import time

import lmdb
import pytest
from hio.base import doing

from keri.app import habbing, indirecting, watching, watchserving
from keri.app.configing import Configer
from keri.app.forwarding import StreamPoster
from keri.core import Kevery, Parser, Salter, SerderKERI, eventing, routing
from keri.kering import Kinds, Roles, Version, Vrsn_1_0
from keri.app.watchserving import (WatcherPolicyError, WatchService, EvidenceDoer, ReplyDoer, Reply,
                                   decodeBinding, readWatcherPolicy, provisionWatcher, assertNotWatcher,
                                   checkWatcherProvisioned)

EPOCH = "0123456789abcdef0123456789abcdef"
CESR = "application/cesr"
SEC = 1_000_000


def freePort():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _stamp(us):
    return datetime.datetime.fromtimestamp(us / 1e6, tz=datetime.timezone.utc).isoformat(timespec="microseconds")


def _ingest(db, msgs, local=False):
    rvy = routing.Revery(db=db)
    kvy = Kevery(db=db, lax=False, local=local, rvy=rvy)
    kvy.registerReplyRoutes(router=rvy.rtr)
    Parser(framed=True, kvy=kvy, rvy=rvy).parse(ims=bytearray(msgs))


def _dom(msg):
    return Parser(version=Version).parseOneBare(ims=bytearray(msg), framed=True, processive=False)


class World:
    """W local and nontransferable in a fresh persistent root R. C (the sole
    controller), X (an outsider), witnesses B1 and B2 and two transferable
    subjects O and O2 witnessed by both at threshold two, each a real remote
    identifier ingested by normal KERI processing. C grants W the watcher role;
    W has its controller end and exact loopback HTTP location."""

    def __init__(self, tmp, port=None):
        self.tmp = str(tmp)
        self.root = os.path.join(self.tmp, "R")
        os.mkdir(self.root, 0o700)
        self.port = port or freePort()
        self.ports = dict(B1=freePort(), B2=freePort())
        self.salt = Salter(raw=b"w107-w-salt-0001").qb64
        self.open()
        self.hab = self.hby.makeHab(name="eye", transferable=False)
        self.W = self.hab.pre
        self.remotes = {}
        for n, tag in enumerate(("C", "X", "B1", "B2")):
            rhby = habbing.Habery(name=f"r{tag}", temp=True, salt=Salter(raw=b"w107-remotes-%03d" % n).qb64)
            self.remotes[tag] = (rhby, rhby.makeHab(name=tag, transferable=False))
        self.C, self.X, self.B1, self.B2 = (self.remotes[t][1].pre for t in ("C", "X", "B1", "B2"))
        for n, tag in enumerate(("O", "O2")):
            rhby = habbing.Habery(name=f"r{tag}", temp=True, salt=Salter(raw=b"w107-subject-%03d" % n).qb64)
            self.remotes[tag] = (rhby, rhby.makeHab(name=tag, isith="1", icount=1, wits=[self.B1, self.B2], toad=2))
        self.O, self.O2 = self.remotes["O"][1].pre, self.remotes["O2"][1].pre
        for tag in ("C", "B1", "B2"):
            _ingest(self.hby.db, self.remotes[tag][1].msgOwnInception(framed=True))
        for tag in ("B1", "B2"):
            _ingest(self.hby.db, self.remotes[tag][1].makeLocScheme(url=f"http://127.0.0.1:{self.ports[tag]}/"))
        for tag in ("O", "O2"):
            _ingest(self.hby.db, self.witnessed(tag))
        self.grant()
        _ingest(self.hby.db, self.hab.makeEndRole(eid=self.W, role=Roles.controller), local=True)
        _ingest(self.hby.db, self.hab.makeLocScheme(url=f"http://127.0.0.1:{self.port}/"), local=True)

    def open(self):
        self.hby = habbing.Habery(name="watch", base="east", temp=False, headDirPath=self.root,
                                  cf=Configer(name="watch", base="east", temp=False, reopen=True,
                                              headDirPath=self.root),
                                  salt=self.salt)
        if getattr(self, "W", None) is not None:
            self.hab = self.hby.habByName("eye")

    def reopen(self):
        self.hby.close()
        self.open()

    def rhab(self, tag):
        return self.remotes[tag][1]

    def witnessed(self, tag):
        """tag's inception with its controller signature and both witness signatures."""
        o = self.rhab(tag)
        icp = bytes(o.msgOwnInception(framed=True))
        wigers = []
        for b in ("B1", "B2"):
            witness = self.rhab(b)
            witness.psr.parse(ims=bytearray(icp))
            wigers.extend(_dom(witness.witness(o.kever.serder)).wigers)
        return eventing.messagize(o.kever.serder, sigers=_dom(icp).sigers, wigers=wigers)

    def grant(self, allow=True):
        _ingest(self.hby.db, self.rhab("C").makeEndRole(eid=self.W, role=Roles.watcher, allow=allow))

    def grantSaid(self):
        return self.hby.db.eans.get(keys=(self.C, Roles.watcher, self.W)).qb64

    def label(self, oid, wit="B1"):
        return f"http://127.0.0.1:{self.ports[wit]}/oobi/{oid}/witness/{getattr(self, wit)}"

    def subject(self, tag):
        oid = getattr(self, tag)
        return dict(oid=oid, inception_said=self.rhab(tag).kever.serder.said, oobi=self.label(oid),
                    witnesses=[dict(aid=self.B1, port=self.ports["B1"]), dict(aid=self.B2, port=self.ports["B2"])])

    def binding(self, **kw):
        st = os.stat(self.root, follow_symlinks=False)
        subjects = sorted((self.subject("O"), self.subject("O2")), key=lambda s: s["oid"])
        doc = dict(v=1, role="watcher", root=self.root, root_dev=st.st_dev, root_ino=st.st_ino, name="watch",
                   base="east", alias="eye", aid=self.W, http_port=self.port, controller=self.C,
                   grant_said=self.grantSaid(), epoch=EPOCH, subjects=subjects)
        doc.update(kw)
        return doc

    def provision(self, **kw):
        return provisionWatcher(db=self.hby.db, binding=self.binding(**kw))

    def history(self, tag="C"):
        return b"".join(bytes(m) for m in self.remotes[tag][0].db.clonePreIter(pre=getattr(self, tag)))

    def add(self, *, tag="C", oid=None, oobi=None, cid=None, route=None, stamp=None, data=None):
        oid = oid or self.O
        data = data if data is not None else dict(cid=cid or self.C, oid=oid, oobi=oobi or self.label(oid))
        return bytes(self.rhab(tag).reply(route=route or f"/watcher/{self.W}/add", data=data, stamp=stamp))

    def cut(self, *, tag="C", oid=None, cid=None, route=None, stamp=None, data=None):
        data = data if data is not None else dict(cid=cid or self.C, oid=oid or self.O)
        return bytes(self.rhab(tag).reply(route=route or f"/watcher/{self.W}/cut", data=data, stamp=stamp))

    def rows(self):
        out = {}
        with self.hby.db.env.begin() as txn:
            wdb = self.hby.db.env.open_db(b"w1.", txn=txn, create=False)
            for k, v in txn.cursor(db=wdb):
                out[bytes(k)] = bytes(v)
        return out

    def watchKey(self, oid=None):
        return f"watch:{self.C}:{self.W}:{oid or self.O}".encode()

    def close(self):
        self.hby.close()
        for rhby, _ in self.remotes.values():
            rhby.close(clear=True)


@pytest.fixture
def world(tmp_path):
    w = World(tmp_path)
    yield w
    w.close()


def _named(env):
    with env.begin() as txn:
        return sum(1 for _ in txn.cursor())


# --- E.1: the binding and its decoder ------------------------------------------------------

def _raw(doc):
    return json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()


def _good():
    wit = [dict(aid="B" + "1" * 43, port=6001), dict(aid="B" + "2" * 43, port=6002)]
    return dict(v=1, role="watcher", root="/R", root_dev=1, root_ino=2, name="watch", base="east", alias="eye",
                aid="B" + "w" * 43, http_port=5632, controller="B" + "c" * 43, grant_said="E" + "g" * 43,
                epoch=EPOCH, subjects=[dict(oid="E" + "o" * 43, inception_said="E" + "i" * 43,
                                            oobi="http://127.0.0.1:6001/oobi/" + "E" + "o" * 43 + "/witness/" +
                                                 "B" + "1" * 43, witnesses=wit)])


def test_e1_binding_decodes_to_immutable_values():
    b = decodeBinding(_raw(_good()))
    assert (b.v, b.role, b.aid, b.http_port, b.epoch) == (1, "watcher", "B" + "w" * 43, 5632, EPOCH)
    assert b.subjects[0].witnesses[1].port == 6002
    with pytest.raises(Exception):
        b.aid = "x"
    assert b.subject("E" + "o" * 43).oid == "E" + "o" * 43 and b.subject("E" + "x" * 43) is None


def _sub(doc, **kw):
    doc["subjects"][0].update(kw)
    return doc


def _subjects(n):
    doc = _good()
    s = doc["subjects"][0]
    doc["subjects"] = [dict(s, oid="E" + format(k, "043d"), oobi=s["oobi"].replace("E" + "o" * 43, "E" + format(k, "043d")))
                       for k in range(n)]
    return doc


BAD = {
    "extra key": lambda d: dict(d, extra=1),
    "missing key": lambda d: {k: v for k, v in d.items() if k != "epoch"},
    "v two": lambda d: dict(d, v=2),
    "v bool": lambda d: dict(d, v=True),
    "role mailbox": lambda d: dict(d, role="mailbox"),
    "port bool": lambda d: dict(d, http_port=True),
    "port zero": lambda d: dict(d, http_port=0),
    "port high": lambda d: dict(d, http_port=65536),
    "inode negative": lambda d: dict(d, root_ino=-1),
    "epoch upper": lambda d: dict(d, epoch=EPOCH.upper()),
    "epoch short": lambda d: dict(d, epoch=EPOCH[:-1]),
    "aid shape": lambda d: dict(d, aid="Bshort"),
    "controller is W": lambda d: dict(d, controller=d["aid"]),
    "no subjects": lambda d: dict(d, subjects=[]),
    "nine subjects": lambda d: _subjects(9),
    "unsorted subjects": lambda d: dict(_subjects(2), subjects=list(reversed(_subjects(2)["subjects"]))),
    "duplicate subject": lambda d: dict(d, subjects=d["subjects"] * 2),
    "subject extra": lambda d: _sub(d, extra=1),
    "no witnesses": lambda d: _sub(d, witnesses=[]),
    "five witnesses": lambda d: _sub(d, witnesses=[dict(aid="B" + str(k) * 43, port=6001 + k) for k in range(1, 6)]),
    "duplicate witness": lambda d: _sub(d, witnesses=[d["subjects"][0]["witnesses"][0]] * 2),
    "duplicate port": lambda d: _sub(d, witnesses=[dict(w, port=6001) for w in d["subjects"][0]["witnesses"]]),
    "witness on http port": lambda d: _sub(d, witnesses=[dict(w, port=5632 if w["port"] == 6002 else w["port"])
                                                         for w in d["subjects"][0]["witnesses"]]),
    "witness is W": lambda d: _sub(d, witnesses=[dict(aid=d["aid"], port=6001)],
                                   oobi="http://127.0.0.1:6001/oobi/" + "E" + "o" * 43 + "/witness/" + d["aid"]),
    "witness extra": lambda d: _sub(d, witnesses=[dict(w, extra=1) for w in d["subjects"][0]["witnesses"]]),
    "oobi unlisted witness": lambda d: _sub(d, oobi=d["subjects"][0]["oobi"].replace("B" + "1" * 43, "B" + "3" * 43)),
    "oobi wrong port": lambda d: _sub(d, oobi=d["subjects"][0]["oobi"].replace("6001", "6002")),
    "oobi other host": lambda d: _sub(d, oobi=d["subjects"][0]["oobi"].replace("127.0.0.1", "localhost")),
    "oobi query": lambda d: _sub(d, oobi=d["subjects"][0]["oobi"] + "?x=1"),
    "subject is C": lambda d: _sub(d, oid=d["controller"]),
}


@pytest.mark.parametrize("name", sorted(BAD))
def test_e1_binding_decoder_is_closed_and_strict(name):
    with pytest.raises(WatcherPolicyError):
        decodeBinding(_raw(BAD[name](_good())))


@pytest.mark.parametrize("raw", [
    b"\xef\xbb\xbf" + _raw(_good()),
    _raw(_good()) + b" ",
    _raw(_good()).replace(b'"v":1', b'"v":1.0'),
    _raw(_good()).replace(b'"v":1', b'"v":1,"v":1'),
    _raw(_good()).replace(b'"root_dev":1', b'"root_dev":NaN'),
    b"[]",
    b"\xff",
    _raw(dict(_good(), alias="a" * 17000)),
])
def test_e1_binding_bytes_are_strict_json(raw):
    with pytest.raises(WatcherPolicyError):
        decodeBinding(raw)


# --- E.2: the w1. reservation and offline provisioning --------------------------------------

def test_e2_absent_policy_is_none_and_creates_nothing(world):
    before = _named(world.hby.db.env)
    assert readWatcherPolicy(world.hby.db) is None
    assertNotWatcher(world.hby.db)
    assert _named(world.hby.db.env) == before


def test_e2_provisioning_writes_the_binding_and_clock_floor_in_one_reservation(world):
    before = _named(world.hby.db.env)
    b = world.provision()
    assert _named(world.hby.db.env) == before + 1
    rows = world.rows()
    assert set(rows) == {b"binding", b"clock"}
    assert decodeBinding(rows[b"binding"]) == b == readWatcherPolicy(world.hby.db)
    assert rows[b"binding"] == json.dumps(world.binding(), sort_keys=True, separators=(",", ":")).encode()
    clock = json.loads(rows[b"clock"])
    assert set(clock) == {"dt"} and abs(datetime.datetime.fromisoformat(clock["dt"]).timestamp() - time.time()) < 60
    assert checkWatcherProvisioned(db=world.hby.db) == b
    with pytest.raises(WatcherPolicyError):
        assertNotWatcher(world.hby.db)
    with pytest.raises(WatcherPolicyError):
        world.provision()                                          # never twice


@pytest.mark.parametrize("raw", [b"", b"{}", b"not json"])
def test_e2_a_present_reservation_even_corrupt_fails_closed(world, raw):
    with world.hby.db.env.begin(write=True) as txn:
        wdb = world.hby.db.env.open_db(b"w1.", txn=txn, create=True)
        txn.put(b"binding", raw, db=wdb)
    with pytest.raises(WatcherPolicyError):
        readWatcherPolicy(world.hby.db)
    with pytest.raises(WatcherPolicyError):
        assertNotWatcher(world.hby.db)
    with pytest.raises(WatcherPolicyError):
        world.provision()


def test_e2_an_empty_reservation_fails_closed(world):
    with world.hby.db.env.begin(write=True) as txn:
        world.hby.db.env.open_db(b"w1.", txn=txn, create=True)
    with pytest.raises(WatcherPolicyError):
        readWatcherPolicy(world.hby.db)


def test_e2_a_mailbox_reservation_excludes_the_watcher(world):
    with world.hby.db.env.begin(write=True) as txn:
        world.hby.db.env.open_db(b"m1policy.", txn=txn, create=True)
    with pytest.raises(WatcherPolicyError):
        world.provision()
    assert readWatcherPolicy(world.hby.db) is None
    with world.hby.db.env.begin(write=True) as txn:          # both present: never a watcher
        wdb = world.hby.db.env.open_db(b"w1.", txn=txn, create=True)
        txn.put(b"binding", _raw(world.binding()), db=wdb)
    with pytest.raises(WatcherPolicyError):
        readWatcherPolicy(world.hby.db)


def test_e2_provisioning_checks_named_database_capacity(world):
    env = world.hby.db.env
    with env.begin(write=True) as txn:
        n = 0
        while _named(env) + n < watchserving.MaxNamedDBs:
            env.open_db(b"w107pad%03d." % n, txn=txn, create=True)
            n += 1
    with pytest.raises(WatcherPolicyError):
        world.provision()
    assert readWatcherPolicy(world.hby.db) is None


def _cutLoc(w, tag):
    hab = w.rhab(tag) if tag != "W" else w.hab
    return hab


STORE_FAULTS = {
    "root inode": lambda w: dict(root_ino=w.binding()["root_ino"] + 1),
    "root path": lambda w: dict(root=w.root + "/"),
    "name": lambda w: dict(name="other"),
    "base": lambda w: dict(base=""),
    "alias": lambda w: dict(alias="other"),
    "aid": lambda w: dict(aid=w.C),
    "http port": lambda w: dict(http_port=w.port + 1 if w.port < 65535 else w.port - 1),
    "controller": lambda w: dict(controller=w.X),
    "grant said": lambda w: dict(grant_said=w.rhab("O").kever.serder.said),
    "inception said": lambda w: dict(subjects=[dict(s, inception_said=w.rhab("C").kever.serder.said)
                                               for s in w.binding()["subjects"]]),
    "witness order": lambda w: dict(subjects=[dict(s, witnesses=list(reversed(s["witnesses"])),
                                                   oobi=s["oobi"]) for s in w.binding()["subjects"]]),
    "witness port": lambda w: dict(subjects=[dict(s, witnesses=[dict(x, port=freePort()) for x in s["witnesses"]],
                                                  oobi="") for s in w.binding()["subjects"]]),
    "unknown subject": lambda w: dict(subjects=[dict(w.subject("O"), oid=w.X)]),
}


@pytest.mark.parametrize("fault", sorted(STORE_FAULTS))
def test_e2_provisioning_refuses_a_binding_that_does_not_match_the_stores(world, fault):
    kw = STORE_FAULTS[fault](world)
    if fault == "witness port":                       # keep the label consistent with the moved port
        for s in kw["subjects"]:
            s["oobi"] = f"http://127.0.0.1:{s['witnesses'][0]['port']}/oobi/{s['oid']}/witness/{s['witnesses'][0]['aid']}"
    if fault == "witness order":
        for s in kw["subjects"]:
            s["oobi"] = f"http://127.0.0.1:{s['witnesses'][0]['port']}/oobi/{s['oid']}/witness/{s['witnesses'][0]['aid']}"
    with pytest.raises(WatcherPolicyError):
        world.provision(**kw)
    assert readWatcherPolicy(world.hby.db) is None


def test_e2_provisioning_refuses_a_cut_or_absent_grant(world):
    world.grant(allow=False)
    with pytest.raises(WatcherPolicyError):
        provisionWatcher(db=world.hby.db, binding=dict(world.binding(), grant_said=world.grantSaid()))
    assert readWatcherPolicy(world.hby.db) is None


def _tamperGrant(w, **fields):
    from keri.recording import EndpointRecord
    keys = (w.C, Roles.watcher, w.W)
    rec = w.hby.db.ends.get(keys=keys)
    w.hby.db.ends.pin(keys=keys, val=EndpointRecord(**dict(rec.__dict__, **fields)))


def _forgeGrant(w):
    said = w.grantSaid()
    w.hby.db.scgs.rem(keys=(said,))
    w.hby.db.scgs.put(keys=(said,), vals=[(w.rhab("C").kever.verfers[0],
                                            w.rhab("C").sign(ser=b"not the grant", indexed=False)[0])])


GRANT_TAMPERS = {
    "allowed false": lambda w: _tamperGrant(w, allowed=False),
    "enabled false": lambda w: _tamperGrant(w, enabled=False),
    "ean repinned": lambda w: w.hby.db.eans.pin(keys=(w.C, Roles.watcher, w.W),
                                                val=__import__("keri.core", fromlist=["Diger"]).Diger(ser=b"other reply")),
    "signature removed": lambda w: w.hby.db.scgs.rem(keys=(w.grantSaid(),)),
    "signature forged": _forgeGrant,
}


@pytest.mark.parametrize("tamper", sorted(GRANT_TAMPERS))
def test_e2_each_grant_evidence_check_refuses_on_its_own(world, tamper):
    binding = world.binding()                     # computed from intact evidence first
    GRANT_TAMPERS[tamper](world)
    with pytest.raises(WatcherPolicyError):
        provisionWatcher(db=world.hby.db, binding=binding)
    assert readWatcherPolicy(world.hby.db) is None


def _thinWigs(w, keep):
    """Rewrites the accepted witness signatures of O's inception."""
    said = w.rhab("O").kever.serder.said
    wigs = w.hby.db.wigs.get(keys=(w.O, said))
    w.hby.db.wigs.rem(keys=(w.O, said))
    kept = keep(wigs)
    if kept:
        w.hby.db.wigs.put(keys=(w.O, said), vals=kept)


def _forgedWig(wigs):
    from keri.core import Siger
    forged = Siger(raw=wigs[1].raw[::-1], index=wigs[1].index, code=wigs[1].code)
    return [wigs[0], forged]


WITNESS_TAMPERS = {
    "one of two witness signatures": lambda w: _thinWigs(w, lambda wigs: wigs[:1]),
    "no witness signatures": lambda w: _thinWigs(w, lambda wigs: []),
    "a forged witness signature": lambda w: _thinWigs(w, _forgedWig),
    "a witness location moved": lambda w: _ingest(w.hby.db, w.rhab("B2").makeLocScheme(
        url=f"http://127.0.0.1:{freePort()}/")),
}


@pytest.mark.parametrize("tamper", sorted(WITNESS_TAMPERS))
def test_e2_each_witness_evidence_check_refuses_on_its_own(world, tamper):
    binding = world.binding()
    WITNESS_TAMPERS[tamper](world)
    with pytest.raises(WatcherPolicyError):
        provisionWatcher(db=world.hby.db, binding=binding)
    assert readWatcherPolicy(world.hby.db) is None


def test_e2_provisioning_refuses_a_tcp_location_or_a_second_local_identifier(world):
    binding = world.binding()
    _ingest(world.hby.db, world.hab.makeLocScheme(url="tcp://127.0.0.1:5631/", scheme="tcp"), local=True)
    with pytest.raises(WatcherPolicyError):
        provisionWatcher(db=world.hby.db, binding=binding)


def test_e2_provisioning_refuses_a_second_local_identifier(world):
    binding = world.binding()
    world.hby.makeHab(name="second", transferable=False)
    with pytest.raises(WatcherPolicyError):
        provisionWatcher(db=world.hby.db, binding=binding)


def test_e2_provisioning_refuses_a_subject_without_witness_evidence(tmp_path):
    w = World(tmp_path)
    try:
        # O3 names the same witnesses but only its controller signature reaches W
        rhby = habbing.Habery(name="rO3", temp=True, salt=Salter(raw=b"w107-subject-009").qb64)
        o3 = rhby.makeHab(name="O3", isith="1", icount=1, wits=[w.B1, w.B2], toad=2)
        w.remotes["O3"] = (rhby, o3)
        w.O3 = o3.pre
        _ingest(w.hby.db, o3.msgOwnInception(framed=True))
        assert o3.pre not in w.hby.db.kevers                 # escrowed, never accepted
        with pytest.raises(WatcherPolicyError):
            w.provision(subjects=sorted([w.subject("O"), w.subject("O3")], key=lambda s: s["oid"]))
    finally:
        w.close()


# --- E.3: the service plane -------------------------------------------------------------------

class Clock:
    def __init__(self):
        self.utc = time.time_ns() // 1000
        self.mono = 1000.0

    def now(self):
        return self.utc

    def monotonic(self):
        return self.mono

    def advance(self, seconds):
        self.utc += int(seconds * 1e6)
        self.mono += seconds


class Served:
    def __init__(self, world, provision=True):
        self.world = world
        if provision:
            world.provision()
        self.clock = Clock()
        self.codes = []
        self.start()

    def start(self):
        self.svc = WatchService(hby=self.world.hby, hab=self.world.hab, diagnostic=self.codes.append,
                                clock=self.clock.now, monotonic=self.clock.monotonic)

    def restart(self):
        self.world.reopen()
        self.start()

    def stamp(self, offset=0.0):
        return _stamp(self.clock.utc + int(offset * SEC))

    def put(self, body, *, dest=None, ctype=CESR, extra=(), drop=(), length=None, path="/", query=""):
        headers = [("Host", "127.0.0.1"), ("Content-Type", ctype),
                   ("Content-Length", str(len(body)) if length is None else length),
                   ("CESR-DESTINATION", self.world.W if dest is None else dest)]
        headers = [h for h in headers if h[0] not in drop] + list(extra)
        self.svc.beginTick()
        return self.svc.handle(method="PUT", path=path, query=query, headers=headers, body=body)

    def get(self, path, method="GET", query=""):
        self.svc.beginTick()
        return self.svc.handle(method=method, path=path, query=query, headers=[("Host", "127.0.0.1")], body=b"")

    def add(self, offset=0.0, history=False, **kw):
        msg = self.world.add(stamp=self.stamp(offset), **kw)
        return self.put((self.world.history() if history else b"") + msg), msg

    def cut(self, offset=0.0, **kw):
        msg = self.world.cut(stamp=self.stamp(offset), **kw)
        return self.put(msg), msg


@pytest.fixture
def served(world):
    return Served(world)


def _is(reply, status):
    assert isinstance(reply, Reply)
    assert reply.status == status, reply.status
    if status != 200:
        assert reply.body == b""
    assert ("Cache-Control", "no-store") in reply.headers


def _row(world, oid=None):
    raw = world.rows().get(world.watchKey(oid))
    return None if raw is None else json.loads(raw)


def _frame(row):
    pad = "=" * (-len(row["frame"]) % 4)
    return base64.urlsafe_b64decode(row["frame"] + pad)


def test_e3_service_requires_a_completely_provisioned_bound_identifier(world):
    with pytest.raises(WatcherPolicyError):
        WatchService(hby=world.hby, hab=world.hab, diagnostic=lambda c: None)
    world.provision()
    with pytest.raises(WatcherPolicyError):
        WatchService(hby=world.hby, hab=world.rhab("C"), diagnostic=lambda c: None)
    with pytest.raises(TypeError):
        WatchService(hby=world.hby, hab=world.hab, diagnostic=None)


def test_e3_a_signed_add_with_history_commits_exactly_one_enabled_row_then_204(served):
    w = served.world
    reply, msg = served.add(history=True)
    _is(reply, 204)
    row = _row(w)
    assert set(row) == {"dt", "enabled", "frame", "said"} and row["enabled"] is True
    rpy = SerderKERI(raw=msg)
    assert _frame(row) == msg and row["said"] == rpy.said and row["dt"] == rpy.ked["dt"]
    assert "=" not in row["frame"]
    assert w.rows()[w.watchKey()] == json.dumps(row, sort_keys=True, separators=(",", ":")).encode()
    assert set(w.rows()) == {b"binding", b"clock", w.watchKey()}
    assert served.codes == []


def test_e3_an_add_without_history_is_accepted(served):
    _is(served.add()[0], 204)
    assert _row(served.world)["enabled"] is True


def test_e3_repeated_signed_bytes_are_409_and_persist_across_restart(served):
    w = served.world
    reply, msg = served.add(history=True)
    _is(reply, 204)
    before = w.rows()
    _is(served.put(w.history() + msg), 409)
    _is(served.put(msg), 409)
    served.restart()
    _is(served.put(msg), 409)
    assert w.rows()[w.watchKey()] == before[w.watchKey()]


def test_e3_cut_is_a_tombstone_and_order_is_strict_per_tuple(served):
    w = served.world
    _is(served.add()[0], 204)
    served.clock.advance(1)
    _, old = served.add(offset=-0.5)                      # older than the accepted add: 409
    assert _row(w)["enabled"] is True
    served.clock.advance(1)
    reply, cut = served.cut()
    _is(reply, 204)
    row = _row(w)
    assert row["enabled"] is False and _frame(row) == cut
    _is(served.put(old), 409)                              # an older add replayed after the cut
    served.clock.advance(1)
    _is(served.cut()[0], 204)                              # a fresh cut disables even a disabled row
    assert _row(w)["enabled"] is False
    served.clock.advance(1)
    _is(served.add()[0], 204)                              # a fresh add re-enables
    assert _row(w)["enabled"] is True


def test_e3_equal_signed_time_with_other_content_is_409(served):
    stamp = served.stamp()
    _is(served.put(served.world.add(stamp=stamp)), 204)
    _is(served.put(served.world.cut(stamp=stamp)), 409)
    assert _row(served.world)["enabled"] is True


def test_e3_a_cut_without_a_prior_row_is_409_and_writes_nothing(served):
    _is(served.cut()[0], 409)
    assert _row(served.world) is None


def test_e3_tuples_are_independent(served):
    w = served.world
    _is(served.add()[0], 204)
    _is(served.add(oid=w.O2)[0], 204)
    served.clock.advance(1)
    _is(served.cut()[0], 204)
    assert _row(w)["enabled"] is False and _row(w, w.O2)["enabled"] is True


AUTH = {
    "outsider signs as itself": lambda w, s: w.add(tag="X", stamp=s, cid=w.X),
    "outsider claims C": lambda w, s: w.add(tag="X", stamp=s),
    "other watcher": lambda w, s: w.add(stamp=s, route=f"/watcher/{w.X}/add"),
    "unenrolled subject": lambda w, s: w.add(stamp=s, oid=w.X, oobi=w.label(w.X)),
    "swapped oobi": lambda w, s: w.add(stamp=s, oobi=w.label(w.O, wit="B2")),
    "other subject's oobi": lambda w, s: w.add(stamp=s, oobi=w.label(w.O2)),
    "cid is not the signer": lambda w, s: w.add(stamp=s, cid=w.X),
    "list route": lambda w, s: w.add(stamp=s, route=f"/watcher/{w.W}/list"),
    "legacy route": lambda w, s: w.add(stamp=s, route="/end/role/add"),
}


@pytest.mark.parametrize("name", sorted(AUTH))
def test_e3_unauthorized_updates_are_403_and_write_nothing(served, name):
    w = served.world
    _is(served.put(AUTH[name](w, served.stamp())), 403)
    assert set(w.rows()) == {b"binding", b"clock"}


def _attach(msg):
    s = SerderKERI(raw=msg)
    return msg[:s.size], msg[s.size:]


def test_e3_a_c_key_signature_over_other_bytes_is_403(served):
    w = served.world
    body, _ = _attach(w.add(stamp=served.stamp()))
    _, atc = _attach(w.add(stamp=served.stamp(0.1)))
    _is(served.put(body + atc), 403)


def test_e3_signed_time_outside_thirty_seconds_is_403_and_the_edges_pass(served):
    w = served.world
    for off in (-31, 31):
        _is(served.put(w.add(stamp=served.stamp(off))), 403)
    _is(served.put(w.add(stamp=served.stamp(-30))), 204)
    _is(served.put(w.add(oid=w.O2, stamp=served.stamp(30))), 204)


MALFORMED = {
    "extra attribute": lambda w, s: w.add(stamp=s, data=dict(cid=w.C, oid=w.O, oobi=w.label(w.O), x=1)),
    "missing oobi": lambda w, s: w.add(stamp=s, data=dict(cid=w.C, oid=w.O)),
    "cut with oobi": lambda w, s: w.cut(stamp=s, data=dict(cid=w.C, oid=w.O, oobi=w.label(w.O))),
    "attribute list": lambda w, s: w.add(stamp=s, data=[dict(cid=w.C)]),
    "appended frame": lambda w, s: w.add(stamp=s) + w.add(stamp=s),
    "trailing bytes": lambda w, s: w.add(stamp=s) + b"x",
    "truncated": lambda w, s: w.add(stamp=s)[:-4],
    "history only": lambda w, s: w.history(),
    "history twice": lambda w, s: w.history() + w.history() + w.add(stamp=s),
    "no signature": lambda w, s: _attach(w.add(stamp=s))[0],
    "two signatures": lambda w, s: w.add(stamp=s) + _attach(w.add(stamp=s))[1],
    "v1 reply": lambda w, s: bytes(w.rhab("C").reply(route=f"/watcher/{w.W}/add", stamp=s, pvrsn=Vrsn_1_0,
                                                    data=dict(cid=w.C, oid=w.O, oobi=w.label(w.O)))),
    "bad dt": lambda w, s: w.add(stamp="not-a-time"),
    "empty": lambda w, s: b"",
}


@pytest.mark.parametrize("name", sorted(MALFORMED))
def test_e3_malformed_framing_is_400_and_writes_nothing(served, name):
    w = served.world
    _is(served.put(MALFORMED[name](w, served.stamp())), 400)
    assert set(w.rows()) == {b"binding", b"clock"}


def test_e3_noncanonical_json_is_400(served):
    w = served.world
    body, atc = _attach(w.add(stamp=served.stamp()))
    spaced = body.replace(b'","', b'", "', 1)
    _is(served.put(spaced + atc), 400)


@pytest.mark.parametrize("name, kw, status", [
    ("media", dict(ctype="application/json"), 415),
    ("wrong destination", dict(dest="B" + "x" * 43), 403),
    ("no destination", dict(drop=("CESR-DESTINATION",)), 400),
    ("two destinations", dict(extra=(("CESR-DESTINATION", "x"),)), 400),
    ("attachment header", dict(extra=(("CESR-ATTACHMENT", "-AAA"),)), 400),
    ("credentials", dict(extra=(("Authorization", "Basic eDp4"),)), 400),
    ("cookie", dict(extra=(("Cookie", "a=b"),)), 400),
    ("transfer coding", dict(extra=(("Transfer-Encoding", "chunked"),)), 400),
    ("length mismatch", dict(length="1"), 400),
    ("length sign", dict(length="+1"), 400),
    ("query string", dict(query="a=b"), 400),
])
def test_e3_transport_headers_are_strict(served, name, kw, status):
    w = served.world
    _is(served.put(w.add(stamp=served.stamp()), **kw), status)
    assert set(w.rows()) == {b"binding", b"clock"}


def test_e3_oversize_body_is_413(served):
    _is(served.put(b"x" * 32769), 413)


def test_e3_deep_json_is_400(served):
    w = served.world
    deep = {}
    for _ in range(12):
        deep = {"d": deep}
    _is(served.put(w.add(stamp=served.stamp(), data=dict(cid=w.C, oid=w.O, oobi=w.label(w.O), x=deep))), 400)


HISTORY = {
    "subject inception naming W as witness": lambda w: bytes(w.witnessed("O")),
    "outsider inception": lambda w: bytes(w.rhab("X").msgOwnInception(framed=True)),
}


@pytest.mark.parametrize("name", sorted(HISTORY))
def test_e3_only_c_inception_is_inert_history(served, name):
    w = served.world
    before = dict(w.hby.db.kevers)
    _is(served.put(HISTORY[name](w) + w.add(stamp=served.stamp())), 403)
    assert set(w.rows()) == {b"binding", b"clock"}
    assert w.X not in w.hby.db.kevers and set(w.hby.db.kevers) == set(before)


def test_e3_any_other_message_before_the_update_is_403(served):
    w = served.world
    qry = bytes(w.rhab("C").query(pre=w.C, src=w.W, route="ksn", query=dict(i=w.O, src=w.W), kind=Kinds.json))
    _is(served.put(qry + w.add(stamp=served.stamp())), 403)
    _is(served.put(qry), 403)
    assert set(w.rows()) == {b"binding", b"clock"}


def test_e3_ordering_and_signer_parity_with_the_non_lax_library(served):
    """Revery.acceptReply (core/routing.py) on an isolated non-lax Baser and the
    service accept and refuse the same sequence of signed updates."""
    from keri.core import Saider
    w = served.world
    t = served.stamp
    seq = [w.add(stamp=t(0)),                       # first
           w.cut(stamp=t(0)),                       # equal time, other content
           w.add(stamp=t(-1)),                      # older
           w.add(tag="X", stamp=t(1), cid=w.X),     # another signer
           w.cut(stamp=t(1)),                       # later
           w.add(stamp=t(2))]                       # later again
    statuses = [served.put(m).status for m in seq]
    rhby = habbing.Habery(name="parity", temp=True, salt=Salter(raw=b"w107-parity-0001").qb64)
    try:
        rvy = routing.Revery(db=rhby.db, lax=False)
        accepted, current = [], None
        for m in seq:
            serder = SerderKERI(raw=m)
            saider = Saider(qb64=serder.said)
            try:
                ok = rvy.acceptReply(serder=serder, saider=saider, route=serder.ked["r"], aid=w.C,
                                     osaider=current, cigars=_dom(m).cigars)
            except Exception:
                ok = False
            if ok:
                current = saider
            accepted.append(bool(ok))
    finally:
        rhby.close(clear=True)
    assert accepted == [True, False, False, False, True, True]
    assert [s == 204 for s in statuses] == accepted
    assert statuses == [204, 409, 409, 403, 204, 204]


def test_e3_c_inception_with_a_foreign_signature_is_403(served):
    w = served.world
    cbody, _ = _attach(w.history())
    _, xatc = _attach(bytes(w.rhab("X").msgOwnInception(framed=True)))
    _is(served.put(cbody + xatc + w.add(stamp=served.stamp())), 403)


def test_e3_c_inception_extra_attachment_groups_are_400(served):
    w = served.world
    body, atc = _attach(w.history())
    rct = _attach(bytes(w.rhab("B1").witness(w.rhab("O").kever.serder)))[1]
    _is(served.put(body + atc + rct + w.add(stamp=served.stamp())), 400)


def test_e3_a_cut_grant_refuses_updates(served):
    w = served.world
    _is(served.add()[0], 204)
    w.grant(allow=False)
    served.clock.advance(1)
    _is(served.cut()[0], 403)
    assert _row(w)["enabled"] is True


def test_e3_the_grant_is_rechecked_immediately_before_commit(served, monkeypatch):
    w = served.world
    real = watchserving.WatchService._commit

    def cutFirst(self, *pa, **kw):
        w.grant(allow=False)
        return real(self, *pa, **kw)

    monkeypatch.setattr(watchserving.WatchService, "_commit", cutFirst)
    _is(served.add()[0], 403)
    assert _row(w) is None


def test_e3_clock_rollback_below_the_floor_faults_and_persists(served):
    w = served.world
    _is(served.add()[0], 204)
    served.clock.advance(-3600)
    reply, _ = served.add(oid=w.O2)
    _is(reply, 503)
    assert served.codes == ["watcher.policy.fault"]
    served.clock.advance(3600)
    _is(served.add(oid=w.O2, offset=1)[0], 503)              # latched
    with pytest.raises(WatcherPolicyError):
        served.svc.check()
    served.clock.advance(-3600)
    with pytest.raises(WatcherPolicyError):
        served.restart()                                      # refuses to start below the floor


def test_e3_a_clock_failure_is_503(served):
    served.svc.clock = lambda: (_ for _ in ()).throw(OSError("clock"))
    _is(served.add()[0], 503)


def test_e3_requests_beyond_two_per_tick_are_429(served):
    w = served.world
    served.svc.beginTick()
    stamps = [served.stamp(k * 0.01) for k in range(3)]
    headers = lambda b: [("Content-Type", CESR), ("Content-Length", str(len(b))), ("CESR-DESTINATION", w.W)]
    out = []
    for oid, st in ((w.O, stamps[0]), (w.O2, stamps[1]), (w.O, stamps[2])):
        body = w.add(oid=oid, stamp=st)
        out.append(served.svc.handle(method="PUT", path="/", query="", headers=headers(body), body=body).status)
    assert out == [204, 204, 429]


def test_e3_quota_and_reserve_are_enforced(served, monkeypatch):
    w = served.world
    _is(served.add()[0], 204)
    used = served.svc.usage
    monkeypatch.setattr(watchserving, "Quota", used + watchserving.Reserve // 2)   # usage is inside the reserve
    served.clock.advance(1)
    _is(served.add(oid=w.O2)[0], 507)                         # an add may not enter the reserve
    _is(served.cut()[0], 204)                                 # a cut may
    assert _row(w, w.O2) is None
    monkeypatch.setattr(watchserving, "Quota", 10)
    served.clock.advance(1)
    _is(served.cut()[0], 507)                                 # beyond the quota itself


def test_e3_row_count_is_bounded(served, monkeypatch):
    monkeypatch.setattr(watchserving, "MaxRows", 2)          # binding and clock already present
    _is(served.add()[0], 507)


def test_e3_map_full_is_507_and_writes_nothing(served):
    w = served.world
    env = w.hby.db.env
    env.set_mapsize((env.info()["last_pgno"] + 16) * env.stat()["psize"])
    pad = env.open_db(b"w107fill.", create=True)
    pin = env.begin()                                       # a reader pins every page freed from here on
    try:
        n = 0
        with pytest.raises(lmdb.MapFullError):              # fill every remaining page
            while n < 100000:
                with env.begin(write=True) as txn:
                    txn.put(b"%08d" % n, b"x" * 512, db=pad)
                n += 1
        _is(served.add()[0], 507)
    finally:
        pin.abort()
    assert _row(w) is None and served.codes == []


def test_e3_a_tampered_stored_frame_refuses_startup(served):
    w = served.world
    _is(served.add()[0], 204)
    row = _row(w)
    other = w.add(stamp=served.stamp(0.5), oid=w.O)
    row["frame"] = base64.urlsafe_b64encode(_attach(_frame(row))[0] + _attach(other)[1]).rstrip(b"=").decode()
    with w.hby.db.env.begin(write=True) as txn:
        wdb = w.hby.db.env.open_db(b"w1.", txn=txn, create=False)
        txn.put(w.watchKey(), json.dumps(row, sort_keys=True, separators=(",", ":")).encode(), db=wdb)
    with pytest.raises(WatcherPolicyError):
        served.start()


@pytest.mark.parametrize("key, value", [
    (b"watch:x", b"{}"),
    (b"event:E:00:E", b"{}"),
    (b"unknown", b"{}"),
    (b"clock", b'{"dt":"x"}'),
    (b"clock", b'{"dt":"2026-01-01T00:00:00.000000+00:00","x":1}'),
])
def test_e3_unrecognized_or_malformed_rows_refuse_startup(served, key, value):
    w = served.world
    with w.hby.db.env.begin(write=True) as txn:
        wdb = w.hby.db.env.open_db(b"w1.", txn=txn, create=False)
        txn.put(key, value, db=wdb)
    with pytest.raises(WatcherPolicyError):
        served.start()


def test_e3_a_stored_row_that_no_longer_verifies_faults_on_replacement(served):
    w = served.world
    _is(served.add()[0], 204)
    row = _row(w)
    other = w.add(stamp=served.stamp(0.5))
    row["frame"] = base64.urlsafe_b64encode(_attach(_frame(row))[0] + _attach(other)[1]).rstrip(b"=").decode()
    with w.hby.db.env.begin(write=True) as txn:
        wdb = w.hby.db.env.open_db(b"w1.", txn=txn, create=False)
        txn.put(w.watchKey(), json.dumps(row, sort_keys=True, separators=(",", ":")).encode(), db=wdb)
    served.clock.advance(1)
    _is(served.cut()[0], 503)
    assert served.codes == ["watcher.policy.fault"]


def test_e3_process_control_is_never_contained(served, monkeypatch):
    def boom(*pa, **kw):
        raise KeyboardInterrupt
    monkeypatch.setattr(watchserving.WatchService, "_update", boom)
    with pytest.raises(KeyboardInterrupt):
        served.add()


@pytest.mark.parametrize("method, path, status", [
    ("GET", "/", 405), ("HEAD", "/", 405), ("OPTIONS", "/", 405), ("DELETE", "/", 405),
    ("HEAD", None, 405), ("PUT", None, 405), ("OPTIONS", None, 405),
    ("GET", "/receipts", 404), ("GET", "/query", 404), ("GET", "/ext/oobi", 404),
    ("GET", "/watchers", 404), ("GET", "/watcher/W/list", 404), ("GET", "/oobi", 404),
    ("PUT", "/watcher", 404), ("POST", "/receipts", 404), ("GET", "/oobi/X/controller", 404),
    ("GET", "/oobi/W/witness", 404), ("GET", "/mbx", 404),
])
def test_e3_routes_are_closed(served, method, path, status):
    w = served.world
    if path is None:
        path = f"/oobi/{w.W}/controller"
    path = path.replace("/W/", f"/{w.W}/").replace("/X/", f"/{w.X}/")
    _is(served.get(path, method=method), status)


def test_e3_controller_oobi_serves_w_discovery_material_only(served):
    w = served.world
    reply = served.get(f"/oobi/{w.W}/controller")
    assert reply.status == 200 and ("Content-Type", CESR) in reply.headers
    assert ("Cache-Control", "no-store") in reply.headers
    msgs = Parser(version=Version).parse(ims=bytearray(reply.body), framed=True, processive=False)
    assert {m.serder.pre for m in msgs if m.serder.ilk == "icp"} == {w.W}
    assert all(m.serder.ked.get("i", w.W) == w.W for m in msgs)
    _is(served.get(f"/oobi/{w.W}/controller", query="x=1"), 400)


def test_e3_a_malformed_state_request_is_400(served):
    reply = served.svc.handle(method="POST", path="/", query="", headers=[("Content-Type", CESR),
                              ("Content-Length", "2"), ("CESR-DESTINATION", served.world.W)], body=b"{}")
    _is(reply, 400)


def test_e3_hooks_report_the_active_add_said(served):
    w = served.world
    assert served.svc.active(w.O) is None
    _, msg = served.add()
    assert served.svc.active(w.O) == SerderKERI(raw=msg).said
    served.clock.advance(1)
    served.cut()
    assert served.svc.active(w.O) is None
    served.restart()
    assert served.svc.active(w.O) is None


def test_e3_evidence_and_reply_doers_end_the_graph_after_a_fault(served):
    ev, rd = EvidenceDoer(service=served.svc), ReplyDoer(service=served.svc)
    assert ev.recur(0.0) is False and rd.recur(0.0) is False
    served.svc._faulted()
    for doer in (ev, rd):
        with pytest.raises(WatcherPolicyError):
            doer.recur(0.0)


def test_e3_a_changed_binding_faults_the_service(served):
    w = served.world
    with w.hby.db.env.begin(write=True) as txn:
        wdb = w.hby.db.env.open_db(b"w1.", txn=txn, create=False)
        txn.put(b"binding", _raw(w.binding(epoch="f" * 32)), db=wdb)
    with pytest.raises(WatcherPolicyError):
        served.svc.check()
    _is(served.add()[0], 503)


# --- S: setupWatcher and the bounded transport ------------------------------------------------

W1 = indirecting._W1Limits


def _head(lines, line=b"PUT / HTTP/1.1"):
    return line + b"\r\n" + b"".join(h + b"\r\n" for h in lines) + b"\r\n"


GOOD = [b"Host: 127.0.0.1", b"Content-Type: application/cesr", b"Content-Length: 4", b"CESR-DESTINATION: BXX"]


@pytest.mark.parametrize("buf, verdict", [
    (_head(GOOD) + b"abcd", ("ready", len(_head(GOOD)) + 4)),
    (b"PUT /" + b"a" * 1020 + b" HTTP/1.1\r\n", ("refuse", 414)),
    (_head([b"X-%d: y" % n for n in range(24)], line=b"GET / HTTP/1.1"),
     ("ready", len(_head([b"X-%d: y" % n for n in range(24)], line=b"GET / HTTP/1.1")))),
    (_head([b"X-%d: y" % n for n in range(25)], line=b"GET / HTTP/1.1"), ("refuse", 431)),
    (_head([b"X-Big: " + b"y" * 8183], line=b"GET / HTTP/1.1"),
     ("ready", len(_head([b"X-Big: " + b"y" * 8183], line=b"GET / HTTP/1.1")))),      # 8192 header bytes
    (_head([b"X-Big: " + b"y" * 8184], line=b"GET / HTTP/1.1"), ("refuse", 431)),     # 8193
    (b"GET / HTTP/1.1\r\nX-Big: " + b"y" * 8200, ("refuse", 431)),                   # incomplete, already over
    (_head([b"Content-Length: 32768"]), ("more",)),
    (_head([b"Content-Length: 32769"]), ("refuse", 413)),
    (_head([b"Content-Length: 4", b"CESR-ATTACHMENT: " + b"A" * 4097]), ("refuse", 413)),
    (_head(GOOD + [b"Content-Length: 4"]), ("refuse", 400)),
    (_head(GOOD + [b"Transfer-Encoding: chunked"]), ("refuse", 400)),
])
def test_s_watcher_gate_limits(buf, verdict):
    assert indirecting._m1Gate(bytes(buf), W1) == verdict


def test_s_the_m1_limits_are_unchanged():
    assert indirecting._m1Gate(_head([b"X-%d: y" % n for n in range(25)], line=b"GET / HTTP/1.1")) == \
        ("ready", len(_head([b"X-%d: y" % n for n in range(25)], line=b"GET / HTTP/1.1")))
    assert indirecting._m1Gate(_head([b"Content-Length: 16385"])) == ("refuse", 413)
    s = indirecting._M1Servant
    assert (s.Clients, s.AcceptsPerTick, s.ReleasesPerTick, s.ReadPerTick, s.WritePerTick, s.ReceiveMax,
            s.InputTime, s.OutputTime, s.QueueMax) == (32, 4, 4, 8192, 8192, 49152, 5.0, 5.0, 16384)
    assert (W1.clients, W1.accepts, W1.releases, W1.read, W1.write, W1.output, W1.queue, W1.body, W1.attach,
            W1.headers, W1.line) == (16, 2, 2, 4096, 4096, 2.0, 32768, 32768, 4096, 24, 1024)


def test_s_setup_watcher_validates_before_allocating(world):
    kw = dict(hby=world.hby, hab=world.hab, httpHost="127.0.0.1", httpPort=world.port,
              owner=lambda r: None, diagnostic=lambda c: None)
    with pytest.raises(WatcherPolicyError):
        watching.setupWatcher(**kw)                               # not provisioned
    world.provision()
    other = freePort()
    for bad, exc in [(dict(httpHost="0.0.0.0"), ValueError), (dict(httpHost="localhost"), ValueError),
                     (dict(httpPort=True), TypeError), (dict(httpPort=0), ValueError),
                     (dict(httpPort=65536), ValueError), (dict(httpPort=str(world.port)), TypeError),
                     (dict(httpPort=other), ValueError), (dict(owner=None), TypeError),
                     (dict(diagnostic=None), TypeError), (dict(hab=world.rhab("C")), WatcherPolicyError),
                     (dict(hby=None), ValueError)]:
        with pytest.raises(exc):
            watching.setupWatcher(**dict(kw, **bad))
    owned = []
    doers = watching.setupWatcher(**dict(kw, owner=owned.append))
    assert [type(d) for d in doers] == [indirecting._ContainedServerDoer, EvidenceDoer, ReplyDoer]
    assert [type(o).__name__ for o in owned] == ["_M1Servant", "Server"]
    assert owned[0].limits is W1 and owned[0].oneShot is True
    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", world.port), timeout=0.2).close()    # nothing bound yet
    for o in reversed(owned):
        o.close()


def test_s_setup_watcher_requires_an_empty_configuration(world):
    world.provision()
    world.hby.cf.put(dict(dt="2026-01-01T00:00:00+00:00"))
    with pytest.raises(WatcherPolicyError):
        watching.setupWatcher(hby=world.hby, hab=world.hab, httpHost="127.0.0.1", httpPort=world.port,
                              owner=lambda r: None, diagnostic=lambda c: None)


def test_s_an_owner_registration_failure_closes_the_unregistered_resource(world):
    world.provision()
    seen = []

    def owner(resource):
        seen.append(resource)
        if len(seen) == 2:
            raise RuntimeError("owner")

    with pytest.raises(RuntimeError):
        watching.setupWatcher(hby=world.hby, hab=world.hab, httpHost="127.0.0.1", httpPort=world.port,
                              owner=owner, diagnostic=lambda c: None)
    seen[0].close()
    assert seen[1].servant is seen[0]


class Wire:
    """setupWatcher on 127.0.0.1 driven by one Doist, with HaberyDoer prepended
    as the driver does; raw socket clients and real library senders."""

    def __init__(self, world, provision=True):
        self.world = world
        if provision:
            world.provision()
        self.start()

    def start(self):
        self.owned, self.codes, self.seen = [], [], []
        w = self.world
        self.doers = watching.setupWatcher(hby=w.hby, hab=w.hab, httpHost="127.0.0.1", httpPort=w.port,
                                           owner=self.owned.append, diagnostic=self.codes.append)
        self.servant = self.owned[0]
        svc = self.doers[1].service
        real = svc.handle

        def record(**kw):
            self.seen.append(kw)
            return real(**kw)

        svc.handle = record
        self.service = svc
        self.doist = doing.Doist(tock=0.03125, limit=60.0,
                                 doers=[habbing.HaberyDoer(habery=w.hby)] + list(self.doers))
        self.doist.enter()

    def stop(self):
        self.doist.exit()
        for o in reversed(self.owned):
            o.close()

    def restart(self):
        self.stop()
        self.world.reopen()
        self.start()

    def tick(self, n=1):
        for _ in range(n):
            self.doist.recur()
            time.sleep(0.002)

    def connect(self):
        c = socket.create_connection(("127.0.0.1", self.world.port))
        c.setblocking(False)
        self.tick(2)
        return c

    def read(self, c, ticks=60, until=b"<EOF>"):
        out = bytearray()
        for _ in range(ticks):
            self.tick()
            try:
                data = c.recv(65536)
                if not data:
                    out.extend(b"<EOF>")
                    break
                out.extend(data)
            except BlockingIOError:
                pass
            except ConnectionResetError:
                out.extend(b"<EOF>")
                break
            if until is not None and until in out:
                break
        return bytes(out)

    def exchange(self, raw):
        c = self.connect()
        try:
            c.sendall(raw)
            return self.read(c)
        finally:
            c.close()


@pytest.fixture
def wire(world):
    wr = Wire(world)
    yield wr
    wr.stop()


def rawPut(world, body, extra=b"", path=b"/", method=b"PUT"):
    return (method + b" " + path + b" HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/cesr\r\n"
            b"Content-Length: " + str(len(body)).encode() + b"\r\nCESR-DESTINATION: " + world.W.encode() +
            b"\r\n" + extra + b"\r\n" + body)


def _status(resp):
    return int(resp.split(b" ", 2)[1]) if resp.startswith(b"HTTP/1.1 ") else None


class Poison:
    """Every excluded opener, receipt signer and TEL or mailbox engine raises
    and records, so a single call anywhere fails the test."""

    def __init__(self, monkeypatch):
        from keri.app import storing, oobiing
        from keri.vdr import credentialing, eventing as veventing
        self.calls = []
        for owner, name in [(habbing.Hab, "receipt"), (habbing.Hab, "witness"), (storing.Mailboxer, "__init__"),
                            (veventing.Reger, "__init__"), (veventing.Tevery, "__init__"),
                            (credentialing.Regery, "__init__"),
                            (oobiing.Oobiery, "__init__"), (indirecting.ReceiptEnd, "__init__"),
                            (indirecting.WitnessStart, "__init__"), (indirecting.QueryEnd, "__init__"),
                            (indirecting.HttpEnd, "__init__"), (indirecting.MailboxDirector, "__init__")]:
            monkeypatch.setattr(owner, name, self.trap(f"{owner.__name__}.{name}"))

    def trap(self, label):
        def fn(*pa, **kw):
            self.calls.append(label)
            raise AssertionError(f"excluded path used: {label}")
        return fn


def test_f1_a_library_stream_poster_enrolls_over_the_wire_and_replay_is_409_after_restart(world, monkeypatch):
    poison = Poison(monkeypatch)
    w = world
    wr = Wire(w)
    try:
        chby, c = w.remotes["C"]
        _ingest(chby.db, bytes(w.hab.replyToOobi(aid=w.W, role=Roles.controller, eids=[])))
        assert c.endsFor(w.W)[Roles.controller][w.W]["http"] == f"http://127.0.0.1:{w.port}/"
        # C's own local end role alone grants nothing remotely
        c.psr.parseOne(ims=bytearray(c.reply(route="/end/role/add", data=dict(cid=c.pre, role=Roles.watcher, eid=w.W))))
        wr.tick(4)
        assert set(w.rows()) == {b"binding", b"clock"}

        poster = StreamPoster(hby=chby, hab=c, recp=w.W, topic="reply")
        for msg in chby.db.clonePreIter(pre=c.pre):
            s = SerderKERI(raw=bytes(msg))
            poster.send(serder=s, attachment=bytes(msg)[s.size:])
        rpy = w.add()
        r = SerderKERI(raw=rpy)
        poster.send(serder=r, attachment=rpy[r.size:])
        messengers = poster.deliver()
        assert len(messengers) == 1
        wr.doist.extend(messengers)
        deadline = time.monotonic() + 10
        while messengers[0].rep is None and time.monotonic() < deadline:
            wr.tick()
        assert messengers[0].rep is not None and messengers[0].rep.status == 204

        (req,) = wr.seen
        heads = [(k.lower(), v) for k, v in req["headers"]]
        assert req["method"] == "PUT" and req["path"] == "/" and req["query"] == ""
        assert [v for k, v in heads if k == "content-type"] == ["application/cesr"]
        assert [v for k, v in heads if k == "content-length"] == [str(len(req["body"]))]
        assert [v for k, v in heads if k == "cesr-destination"] == [w.W]
        assert not [k for k, v in heads if k == "cesr-attachment"]
        assert req["body"] == w.history() + rpy

        row = _row(w)
        assert row["enabled"] is True and _frame(row) == rpy
        assert [k for k in w.rows() if k.startswith(b"watch:")] == [w.watchKey()]

        assert _status(wr.exchange(rawPut(w, rpy))) == 409
        wr.restart()
        assert _status(wr.exchange(rawPut(w, w.history() + rpy))) == 409
        assert _row(w) == row
        assert poison.calls == [] and wr.codes == []
    finally:
        wr.stop()


def test_f1_a_dropped_put_produces_no_remote_grant(wire):
    w = wire.world
    body = w.add()
    c = wire.connect()
    c.sendall(rawPut(w, body)[:-10])
    wire.tick(10)
    c.close()
    wire.tick(10)
    assert set(w.rows()) == {b"binding", b"clock"}
    assert wire.seen == []


def test_f2_refusals_over_the_wire(wire):
    w = wire.world
    assert _status(wire.exchange(rawPut(w, w.add(tag="X")))) == 403
    assert _status(wire.exchange(rawPut(w, w.add() + w.add()))) == 400
    assert _status(wire.exchange(rawPut(w, w.add(oid=w.X, oobi=w.label(w.X))))) == 403
    assert _status(wire.exchange(b"GET /watcher/" + w.W.encode() + b"/list HTTP/1.1\r\nHost: x\r\n\r\n")) == 404
    assert _status(wire.exchange(rawPut(w, w.add()))) == 204
    old = w.add(stamp=_stamp(time.time_ns() // 1000 - 2 * SEC))
    time.sleep(0.01)
    assert _status(wire.exchange(rawPut(w, w.cut()))) == 204
    assert _status(wire.exchange(rawPut(w, old))) == 409
    assert set(w.rows()) == {b"binding", b"clock", w.watchKey()}
    assert w.hby.db.roobi.get(keys=(w.label(w.O),)) is None and w.hby.db.oobis.get(keys=(w.label(w.O),)) is None


def test_f8_receipts_tel_and_mailbox_are_never_reached(world, monkeypatch):
    w = world
    icp = bytes(w.witnessed("O"))                    # a subject event naming W's peers as witnesses
    poison = Poison(monkeypatch)
    wr = Wire(w)
    try:
        assert _status(wr.exchange(rawPut(w, icp))) == 403
        s = SerderKERI(raw=icp)
        post = (b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/cesr\r\nContent-Length: " +
                str(s.size).encode() + b"\r\nCESR-ATTACHMENT: " + icp[s.size:] + b"\r\nCESR-DESTINATION: " +
                w.W.encode() + b"\r\n\r\n" + icp[:s.size])
        assert _status(wr.exchange(post)) in (400, 503)
        for path in (b"/receipts", b"/query?typ=kel&pre=" + w.O.encode(), b"/ext/oobi", b"/mbx",
                     b"/oobi/" + w.O.encode() + b"/witness/" + w.W.encode()):
            assert _status(wr.exchange(b"GET " + path + b" HTTP/1.1\r\nHost: x\r\n\r\n")) in (400, 404)
        assert poison.calls == [] and wr.codes == []
        assert sorted(os.listdir(os.path.join(w.root, "keri"))) == ["cf", "db", "ks"]
        assert not any(name for name in os.listdir(w.root) if name not in ("keri",))
    finally:
        wr.stop()


def test_s_one_request_per_connection(wire):
    w = wire.world
    c = wire.connect()
    try:
        oobi = b"GET /oobi/" + w.W.encode() + b"/controller HTTP/1.1\r\nHost: x\r\n\r\n"
        c.sendall(oobi + oobi)
        resp = wire.read(c)
        assert resp.count(b"HTTP/1.1 200") == 1 and resp.endswith(b"<EOF>")
    finally:
        c.close()


@pytest.mark.parametrize("req, status", [
    (b"PUT /" + b"a" * 1100 + b" HTTP/1.1\r\n\r\n", 414),
    (_head([b"X-%d: y" % n for n in range(25)], line=b"GET / HTTP/1.1"), 431),
    (_head([b"Content-Length: 32769"]), 413),
    (_head([b"Content-Length: 1", b"Content-Length: 1"]) + b"x", 400),
])
def test_s_refusals_before_the_parser_close_the_connection(wire, req, status):
    resp = wire.exchange(req)
    assert _status(resp) == status and resp.endswith(b"<EOF>")
    assert wire.seen == []


def test_s_slow_input_times_out_408(wire):
    mono = [1000.0]
    wire.servant.monotonic = lambda: mono[0]
    c = wire.connect()
    try:
        c.sendall(b"PUT / HTTP/1.1\r\nHost: x\r\n")
        wire.tick(3)
        mono[0] += 5.1
        resp = wire.read(c)
        assert _status(resp) == 408 and resp.endswith(b"<EOF>")
    finally:
        c.close()


def test_s_accepts_and_clients_are_bounded(wire):
    clients = [socket.create_connection(("127.0.0.1", wire.world.port)) for _ in range(20)]
    try:
        wire.tick(1)
        assert len(wire.servant.ixes) + len(wire.servant.axes) <= 2
        wire.tick(20)
        assert len(wire.servant.ixes) + len(wire.servant.axes) <= 16
    finally:
        for c in clients:
            c.close()


def test_s_reads_are_bounded_per_client_per_tick(wire, monkeypatch):
    sizes = []
    real = wire.servant.serviceReceivesAllIx

    def spy():
        for ix in wire.servant.ixes.values():
            sizes.append(ix.bs)
        return real()

    monkeypatch.setattr(wire.servant, "serviceReceivesAllIx", spy)
    w = wire.world
    resp = wire.exchange(rawPut(w, w.history() + w.add() + b" " * 0))
    assert _status(resp) == 204
    assert sizes and max(sizes) <= 4096


def test_s_poisoned_cli_imports_leave_the_library_importable():
    loader = (
        "import sys, importlib.abc\n"
        "class Block(importlib.abc.MetaPathFinder):\n"
        "    def find_spec(self, name, path, target=None):\n"
        "        if name == 'keri.cli' or name.startswith('keri.cli.'):\n"
        "            raise ImportError('poisoned ' + name)\n"
        "sys.meta_path.insert(0, Block())\n"
        "import keri.app.watchserving, keri.app.watching\n"
        "assert callable(keri.app.watching.setupWatcher)\n"
        "assert not [m for m in sys.modules if m.startswith('keri.cli')]\n"
        "print('ok')\n")
    out = subprocess.run([sys.executable, "-I", "-c", loader], capture_output=True, text=True,
                         env=dict(os.environ), timeout=120)
    assert out.returncode == 0 and out.stdout.strip() == "ok", out.stderr[-2000:]


def test_s_watchserving_imports_no_cli_tel_receipt_or_mailbox_engine():
    import ast
    tree = ast.parse(open(watchserving.__file__, encoding="utf-8").read())
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            names.add(("." * node.level) + (node.module or ""))
            names.update(f"{'.' * node.level}{node.module}.{a.name}" for a in node.names)
        elif isinstance(node, ast.Import):
            names.update(a.name for a in node.names)
    banned = ("cli", "vdr", "storing", "oobiing", "Mailboxer", "Oobiery", "Tevery", "Reger", "ReceiptEnd",
              "WitnessStart", "QueryEnd", "MailboxDirector", "HttpEnd", "Respondant", "Directant", "setupWitness",
              "setupMailbox")
    assert not [n for n in names for b in banned if b in n.split(".")], names


def test_s_the_mailbox_marker_name_matches_the_mailbox_library():
    from keri.app import mailboxing
    assert watchserving._M1PolicyDb == mailboxing.PolicyDb


# --- P8-W v2: the explicit rotation opt-in (W-142) -----------------------------------------------

def _stageV2(world, provision=True):
    from keri.app import watchrotation
    if provision:
        world.provision()
    prior = watchserving.readWatcherPolicy(world.hby.db)
    return watchrotation.prepareRotation(db=world.hby.db, priorBinding=prior, budget=1000,
                                         subjects={s.oid: [] for s in prior.subjects})


def test_r_a_v2_store_needs_the_opt_in_and_a_v1_store_is_unchanged_by_it(world):
    world.provision()
    v1 = WatchService(hby=world.hby, hab=world.hab, diagnostic=lambda c: None, rotation=True)
    assert v1.binding.v == 1 and v1.evidence.v2 is False and v1.rotation is True
    v1.evidence.close()
    _stageV2(world, provision=False)
    with pytest.raises(WatcherPolicyError, match="unsupported binding version"):
        WatchService(hby=world.hby, hab=world.hab, diagnostic=lambda c: None)
    for bad in (1, "yes", None):
        with pytest.raises(TypeError):
            WatchService(hby=world.hby, hab=world.hab, diagnostic=lambda c: None, rotation=bad)
    v2 = WatchService(hby=world.hby, hab=world.hab, diagnostic=lambda c: None, rotation=True)
    assert v2.binding.v == 2 and v2.evidence.v2 is True
    assert [s.extra for s in v2.binding.subjects] == [(), ()]
    v2.evidence.close()


def test_r_setup_watcher_threads_the_opt_in_and_defaults_it_off(world):
    _stageV2(world)
    kw = dict(hby=world.hby, hab=world.hab, httpHost="127.0.0.1", httpPort=world.port,
              owner=lambda r: None, diagnostic=lambda c: None)
    with pytest.raises(WatcherPolicyError, match="unsupported binding version"):
        watching.setupWatcher(**kw)
    owned = []
    doers = watching.setupWatcher(**dict(kw, owner=owned.append, rotation=True))
    evidence = [d for d in doers if isinstance(d, EvidenceDoer)][0]
    assert evidence.service.rotation is True and evidence.service.evidence.v2 is True
    for o in reversed(owned):
        o.close()
    evidence.service.evidence.close()


def test_r_held_is_503_and_a_conflict_is_still_409(world, monkeypatch):
    from tests.app.test_watch_round import ksnQuery, post
    _stageV2(world)

    class V2Served(Served):
        def start(self):
            self.svc = WatchService(hby=self.world.hby, hab=self.world.hab, diagnostic=self.codes.append,
                                    clock=self.clock.now, monotonic=self.clock.monotonic, rotation=True)
    served = V2Served(world, provision=False)
    assert served.add()[0].status == 204
    eng = served.svc.evidence
    eng.subjects[world.O].status = "held"
    _is(post(served, ksnQuery(served, oid=world.O, offset=1.0)), 503)
    monkeypatch.setattr(type(eng), "conflict", lambda self, oid: object())
    _is(post(served, ksnQuery(served, oid=world.O, offset=2.0)), 409)
    eng.close()
