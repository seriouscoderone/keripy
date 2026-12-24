# -*- encoding: utf-8 -*-
"""
tests.app.test_mailbox_delivery module

W-98 (W-97 work packet P7-M1-mailbox.md section P): shared Poller V2 JSON
mailbox query compatibility (H-22/F-64).

Mailbox topics are slash-prefixed ("/receipt", ...). A V2 mbx query that
names no kind serializes CESR-native, and the HTTP mailbox intake only
decodes a JSON body, so the witness answers 400 and the Poller receives
nothing. For an mbx query whose kind is None and whose effective protocol
version is V2, the Poller now asks for Kinds.json once, before either Hab
branch. Explicit kind, version and gvrsn, GroupHab signer selection and
MailboxDirector propagation are unchanged, and a failed serialization is
never retried as another kind or version.
"""
import json
import os
import subprocess
import sys
import textwrap
import time
from collections import deque
from types import SimpleNamespace

import pytest
from hio.base import doing

from keri.kering import Schemes, Kinds, Ilks, Vrsn_1_0, Vrsn_2_0, KindError, VersionError
from keri.core import Salter, SerderKERI
from keri.app import openHby, setupWitness, Mailboxer, Receiptor
from keri.app import indirecting, storing
from keri.app.habbing import GroupHab
from keri.app.indirecting import Poller, MailboxDirector

TOPICS = ["/receipt", "/replay", "/multisig"]


# ---------------------------------------------------------------------------
# Query construction: a real Hab signs; only the HTTP client is replaced so the
# outgoing request bytes can be captured. The Poller generator is driven by hand.
# ---------------------------------------------------------------------------

class QuerySpy:
    """Records the keyword arguments Poller passes besides pre/src/route/query,
    then delegates to the real Hab.query."""

    def __init__(self, hab):
        self.real = hab.query
        self.calls = []

    def __call__(self, pre, src, route=None, query=None, **kwa):
        self.calls.append(dict(kwa))
        return self.real(pre=pre, src=src, route=route, query=query, **kwa)


@pytest.fixture
def w98habs():
    with openHby(name="w98", salt=Salter(raw=b'w98-0123456789ab').qb64) as hby:
        hab = hby.makeHab(name="cal")
        wit = hby.makeHab(name="wit", transferable=False)
        yield hby, hab, wit


def _capture(monkeypatch):
    sent = []
    client = SimpleNamespace(requests=[], events=deque())
    monkeypatch.setattr(indirecting, "httpClient", lambda hab, wit: (client, object()))
    monkeypatch.setattr(indirecting, "createCESRRequest",
                        lambda msg, client, dest=None: sent.append((bytes(msg), dest)))
    return sent


def _drive(poller):
    poller.extend = lambda doers: None          # no hio scheduling in a hand-driven generator
    poller.remove = lambda doers: None
    dog = poller.eventDo(tymth=None, tock=0.0)
    next(dog)                                   # start
    next(dog)                                   # build, sign and send the query, then wait for events
    return dog


def _sentQuery(sent, wit):
    assert len(sent) == 1
    raw, dest = sent[0]
    assert dest == wit.pre
    serder = SerderKERI(raw=raw)
    assert serder.ilk == Ilks.qry
    assert serder.ked["r"] == "mbx"
    assert serder.ked["q"]["topics"] == {topic: 0 for topic in TOPICS}
    return serder


def test_w98_default_v2_poller_sends_a_json_v2_mbx_query(monkeypatch, w98habs):
    hby, hab, wit = w98habs
    sent = _capture(monkeypatch)
    spy = hab.query = QuerySpy(hab)
    _drive(Poller(hab=hab, witness=wit.pre, topics=TOPICS))
    assert spy.calls == [dict(kind=Kinds.json)]          # kind only: version and gvrsn stay unset
    serder = _sentQuery(sent, wit)
    assert serder.kind == Kinds.json
    assert serder.pvrsn == Vrsn_2_0 and serder.gvrsn == Vrsn_2_0
    assert serder.ked["i"] == hab.pre and serder.ked["q"]["i"] == hab.pre
    assert serder.ked["q"]["src"] == wit.pre


def test_w98_explicit_v2_version_without_kind_sends_json(monkeypatch, w98habs):
    hby, hab, wit = w98habs
    sent = _capture(monkeypatch)
    spy = hab.query = QuerySpy(hab)
    _drive(Poller(hab=hab, witness=wit.pre, topics=TOPICS, version=Vrsn_2_0))
    assert spy.calls == [dict(version=Vrsn_2_0, gvrsn=Vrsn_2_0, kind=Kinds.json)]
    serder = _sentQuery(sent, wit)
    assert serder.kind == Kinds.json and serder.pvrsn == Vrsn_2_0


def test_w98_explicit_gvrsn_is_passed_through_with_the_json_default(monkeypatch, w98habs):
    hby, hab, wit = w98habs
    sent = _capture(monkeypatch)
    spy = hab.query = QuerySpy(hab)
    _drive(Poller(hab=hab, witness=wit.pre, topics=TOPICS, gvrsn=Vrsn_2_0))
    assert spy.calls == [dict(gvrsn=Vrsn_2_0, kind=Kinds.json)]
    serder = _sentQuery(sent, wit)
    assert serder.kind == Kinds.json and serder.gvrsn == Vrsn_2_0


@pytest.mark.parametrize("kind", [Kinds.json, Kinds.cesr])
def test_w98_explicit_kind_is_sent_unchanged(monkeypatch, w98habs, kind):
    hby, hab, wit = w98habs
    sent = _capture(monkeypatch)
    spy = hab.query = QuerySpy(hab)
    _drive(Poller(hab=hab, witness=wit.pre, topics=TOPICS, kind=kind))
    assert spy.calls == [dict(kind=kind)]
    serder = _sentQuery(sent, wit)
    assert serder.kind == kind and serder.pvrsn == Vrsn_2_0


def test_w98_explicit_v1_json_is_unchanged(monkeypatch, w98habs):
    hby, hab, wit = w98habs
    sent = _capture(monkeypatch)
    spy = hab.query = QuerySpy(hab)
    _drive(Poller(hab=hab, witness=wit.pre, topics=TOPICS, version=Vrsn_1_0, kind=Kinds.json))
    assert spy.calls == [dict(version=Vrsn_1_0, gvrsn=Vrsn_1_0, kind=Kinds.json)]
    serder = _sentQuery(sent, wit)
    assert serder.kind == Kinds.json and serder.pvrsn == Vrsn_1_0


def test_w98_v1_without_kind_gets_no_default_and_still_fails_once(monkeypatch, w98habs):
    """V1 is not V2: no kind is chosen for it, and the existing KindError
    (CESR is not a V1 kind) propagates after one attempt, nothing sent."""
    hby, hab, wit = w98habs
    sent = _capture(monkeypatch)
    spy = hab.query = QuerySpy(hab)
    with pytest.raises(KindError):
        _drive(Poller(hab=hab, witness=wit.pre, topics=TOPICS, version=Vrsn_1_0))
    assert spy.calls == [dict(version=Vrsn_1_0, gvrsn=Vrsn_1_0)]
    assert sent == []


def test_w98_a_failed_json_serialization_is_not_retried_as_another_kind_or_version(monkeypatch, w98habs):
    """V2 protocol with a V1 genus cannot serialize; the error propagates from the
    single JSON attempt with no fallback to CESR or V1, and nothing is sent."""
    hby, hab, wit = w98habs
    sent = _capture(monkeypatch)
    spy = hab.query = QuerySpy(hab)
    with pytest.raises(VersionError):
        _drive(Poller(hab=hab, witness=wit.pre, topics=TOPICS, version=Vrsn_2_0, gvrsn=Vrsn_1_0))
    assert spy.calls == [dict(version=Vrsn_2_0, gvrsn=Vrsn_1_0, kind=Kinds.json)]
    assert sent == []


def _groupHab(hby, mhab):
    """A GroupHab shell: Poller only reads pre, db and mhab from it. The group's
    own query must never be used; the member hab signs."""
    other = hby.makeHab(name="grp")
    ghab = object.__new__(GroupHab)
    ghab.pre, ghab.db, ghab.mhab = other.pre, hby.db, mhab

    def refuse(**kwa):
        raise AssertionError("GroupHab.query must not sign the mbx query")
    ghab.query = refuse
    return ghab


@pytest.mark.parametrize("kind", [None, Kinds.cesr])
def test_w98_group_hab_queries_through_its_member_hab(monkeypatch, w98habs, kind):
    hby, hab, wit = w98habs
    ghab = _groupHab(hby, hab)
    sent = _capture(monkeypatch)
    spy = hab.query = QuerySpy(hab)
    pkwa = {} if kind is None else dict(kind=kind)
    _drive(Poller(hab=ghab, witness=wit.pre, topics=TOPICS, **pkwa))
    expect = Kinds.json if kind is None else kind
    assert spy.calls == [dict(kind=expect)]
    serder = _sentQuery(sent, wit)
    assert serder.kind == expect
    assert serder.ked["i"] == hab.pre and serder.ked["q"]["i"] == ghab.pre


@pytest.mark.parametrize("dkwa, expect", [
    (dict(), dict(kind=Kinds.json)),
    (dict(version=Vrsn_2_0), dict(version=Vrsn_2_0, gvrsn=Vrsn_2_0, kind=Kinds.json)),
    (dict(kind=Kinds.cesr), dict(kind=Kinds.cesr)),
    (dict(version=Vrsn_1_0, kind=Kinds.json), dict(version=Vrsn_1_0, gvrsn=Vrsn_1_0, kind=Kinds.json)),
])
def test_w98_mailbox_director_propagates_unchanged_to_its_pollers(monkeypatch, w98habs, dkwa, expect):
    hby, hab, wit = w98habs
    sent = _capture(monkeypatch)
    spy = hab.query = QuerySpy(hab)
    director = MailboxDirector(hby=hby, topics=TOPICS, **dkwa)
    director.addPoller(hab, witness=wit.pre)
    (poller,) = director.pollers
    assert (poller.version, poller.kind) == (dkwa.get("version"), dkwa.get("kind"))
    _drive(poller)
    assert spy.calls == [expect]
    assert _sentQuery(sent, wit).kind == expect["kind"]


# ---------------------------------------------------------------------------
# Round trip against a real witness on loopback: setupWitness serves HTTP on
# 127.0.0.1, Receiptor gives the witness the controller's KEL, the witness
# mailbox holds one stored message, and an unmodified Poller polls for it.
# ---------------------------------------------------------------------------

def _loopback(seeder, witnessPorter, monkeypatch, pkwa, *, until):
    clients = []
    realClient = indirecting.httpClient

    def keep(hab, wit):
        client, clientDoer = realClient(hab, wit)
        clients.append(client)
        return client, clientDoer
    monkeypatch.setattr(indirecting, "httpClient", keep)

    with openHby(name="wan", salt=Salter(raw=b'wann-the-witness').qb64) as witHby, \
            openHby(name="cal", salt=Salter(raw=b'0123456789abcdef').qb64) as calHby:
        ports, urls = witnessPorter("wan")
        mbx = Mailboxer(name="wan", temp=True)
        try:
            witDoers = setupWitness(alias="wan", hby=witHby, mbx=mbx, tcpPort=None,
                                    httpPort=ports["wan"]["http"], httpHost="127.0.0.1")
            witHab = witHby.habByName("wan")
            seeder.seedWitEnds(calHby.db, witHabs=[witHab], protocols=[Schemes.http], witnessUrls=urls)
            calHab = calHby.makeHab(name="cal", wits=[witHab.pre], toad=1)

            receiptor = Receiptor(hby=calHby)
            doist = doing.Doist(tock=0.03125, limit=20.0, doers=witDoers + [receiptor])
            doist.enter()
            try:
                receiptor.msgs.append(dict(pre=calHab.pre))
                deadline = time.monotonic() + 8.0
                while not receiptor.cues and time.monotonic() < deadline:
                    doist.recur()
                    time.sleep(doist.tock)
                assert calHab.pre in witHby.db.kevers        # the witness knows the controller

                mbx.storeMsg(topic=f"{calHab.pre}/receipt", msg=b'{"w98":"delivered"}')
                poller = Poller(hab=calHab, witness=witHab.pre, topics=TOPICS, **pkwa)
                doist.extend([poller])
                deadline = time.monotonic() + 8.0
                while not until(poller, clients) and time.monotonic() < deadline:
                    doist.recur()
                    time.sleep(doist.tock)
                tops = calHab.db.tops.get((calHab.pre, witHab.pre))
                return list(poller.msgs), (None if tops is None else dict(tops.topics)), clients
            finally:
                doist.exit()
        finally:
            mbx.close(clear=True)


@pytest.mark.parametrize("pkwa", [dict(), dict(version=Vrsn_2_0), dict(kind=Kinds.json)],
                         ids=["default", "version-v2", "explicit-json"])
def test_w98_poller_receives_a_stored_message_from_a_loopback_witness(seeder, witnessPorter, monkeypatch, pkwa):
    def delivered(poller, clients):           # the message, then the pinned topic index
        return bool(poller.msgs) and poller.hab.db.tops.get((poller.pre, poller.witness)) is not None
    msgs, tops, _ = _loopback(seeder, witnessPorter, monkeypatch, pkwa, until=delivered)
    assert msgs == [b'{"w98":"delivered"}']
    assert tops == {"/receipt": 0}


def test_w98_explicit_cesr_is_still_refused_by_a_loopback_witness(seeder, witnessPorter, monkeypatch):
    """Negative control: an explicit CESR-native query is sent as asked, the
    witness's HTTP intake refuses it with 400, and nothing is delivered."""
    def refused(poller, clients):
        return any(r.get("status") == 400 for c in clients for r in c.responses)
    msgs, tops, clients = _loopback(seeder, witnessPorter, monkeypatch, dict(kind=Kinds.cesr), until=refused)
    assert refused(None, clients)
    assert msgs == [] and tops is None


# ---------------------------------------------------------------------------
# The library path needs no CLI module: a fresh process with every keri.cli
# import refused builds and signs the default V2 query as JSON.
# ---------------------------------------------------------------------------

def test_w98_default_query_builds_with_keri_cli_poisoned(tmp_path):
    code = textwrap.dedent("""
        import importlib.abc, json, sys
        from collections import deque
        from types import SimpleNamespace
        class Block(importlib.abc.MetaPathFinder):
            def find_spec(self, name, path=None, target=None):
                if name == "keri.cli" or name.startswith("keri.cli."):
                    raise ImportError("keri.cli is poisoned in this process")
                return None
        sys.meta_path.insert(0, Block())
        from keri.core import SerderKERI
        from keri.app import openHby, indirecting
        sent = []
        client = SimpleNamespace(requests=[], events=deque())
        indirecting.httpClient = lambda hab, wit: (client, object())
        indirecting.createCESRRequest = lambda msg, client, dest=None: sent.append(bytes(msg))
        with openHby(name="w98cold") as hby:
            hab = hby.makeHab(name="cal")
            wit = hby.makeHab(name="wit", transferable=False)
            poller = indirecting.Poller(hab=hab, witness=wit.pre, topics=["/receipt"])
            poller.extend = poller.remove = lambda doers: None
            dog = poller.eventDo(tymth=None, tock=0.0)
            next(dog); next(dog)
            serder = SerderKERI(raw=sent[0])
            out = dict(kind=serder.kind, pvrsn=list(serder.pvrsn), topics=serder.ked["q"]["topics"])
        assert not [m for m in sys.modules if m == "keri.cli" or m.startswith("keri.cli.")]
        import keri
        out["keri"] = keri.__file__
        print(json.dumps(out))
    """)
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "PYTHONHOME")}
    fallback = [x for x in (env.get("DYLD_FALLBACK_LIBRARY_PATH", ""), "/opt/homebrew/lib",
                            "/usr/local/lib", "/usr/lib") if x]
    import keri
    underTest = os.path.dirname(os.path.dirname(os.path.abspath(keri.__file__)))
    env.update(HOME=str(tmp_path), TMPDIR=str(tmp_path), PYTHONDONTWRITEBYTECODE="1",
               DYLD_FALLBACK_LIBRARY_PATH=":".join(fallback), PYTHONPATH=underTest)
    r = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, cwd=str(tmp_path),
                       env=env, timeout=120, stdin=subprocess.DEVNULL)
    assert r.returncode == 0, r.stderr[-800:]
    import json
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert out["keri"] == os.path.join(underTest, "keri", "__init__.py")
    assert out == dict(kind=Kinds.json, pvrsn=[2, 0], topics={"/receipt": 0}, keri=out["keri"])


# =============================================================================
# W-102 S5: the M1 standalone mailbox, F0-F5 end to end over loopback.
# Real setupMailbox on 127.0.0.1, real Oobiery, Poster and Poller clients in
# independent stores. Library level only: the CLI node lifecycle is Wave 2.
# =============================================================================

import contextlib
import gc
import secrets
import socket

from keri.app import Poster, habbing as _habbing
from keri.app.habbing import Habery
from keri.app.configing import Configer
from keri.app.forwarding import introduce
from keri.app.indirecting import setupMailbox
from keri.app.mailboxing import (provisionMailbox, publishMailboxDeny, readMailboxPolicy,
                                 MailboxPolicyError)
from keri.app.oobiing import Oobiery
from keri.core import Diger, Kevery, Parser, Revery, Router, exchange
from keri.kering import Roles, Version
from keri.peer.exchanging import serializeParsedSubstream
from keri.recording import OobiRecord
from keri.help import helping

M1_TOCK = 0.01


def _ownCf(name, base, head):
    """Habery's default Configer ignores headDirPath and writes $HOME/.keri/cf;
    every persistent store here keeps its config under its own head."""
    return Configer(name=name, base=base, temp=False, reopen=True, headDirPath=head)


def _freePort():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _m1Ingest(db, msgs, local=False):
    rvy = Revery(db=db, rtr=Router())
    kvy = Kevery(db=db, lax=False, local=local, rvy=rvy)
    kvy.registerReplyRoutes(router=rvy.rtr)
    Parser(framed=True, kvy=kvy, rvy=rvy, version=Version).parse(ims=bytearray(msgs))


def _child(hab, n):
    """A distinct signed V2 JSON child, as in W-99."""
    serder = exchange(sender=hab.pre, route="/receipt", attributes=dict(n=n), version=Vrsn_2_0,
                      kind=Kinds.json)
    msg = hab.endorse(serder, last=False, framed=False, gvrsn=Vrsn_2_0)
    return serder, bytes(msg)


def _stored(msg):
    parsed = Parser(version=Version).parse(ims=bytearray(msg), framed=True, processive=False)
    return bytes(serializeParsedSubstream(parsed[0]))


class Poisoned(AssertionError):
    pass


@pytest.fixture
def poisoned(monkeypatch):
    """M never receipts, never builds TEL state and never touches the CLI."""
    import keri.vdr.eventing as veventing
    import keri.vdr.credentialing as vcredentialing

    def refuse(*pa, **kw):
        raise Poisoned("forbidden on the mailbox path")

    monkeypatch.setattr(_habbing.Hab, "receipt", refuse)
    for klas in (veventing.Tevery, veventing.Reger, vcredentialing.Regery):
        monkeypatch.setattr(klas, "__init__", refuse)


class M1Net:
    """F0. R is a fresh private root holding only M; A, B and S are fresh V2
    nontransferable AIDs in independent stores; H is an allocated loopback
    port. Each recipient grants M; both permit S and /receipt, A alone
    /replay. M holds S's exact JSON V2 inception and both pinned grants."""

    def __init__(self, tmp):
        self.tmp = tmp
        self.root = str(tmp / "R")
        os.mkdir(self.root, 0o700)
        self.port = _freePort()
        self.url = f"http://127.0.0.1:{self.port}/"
        self.mhby = Habery(name="post", base="east", temp=False, headDirPath=self.root,
                           cf=_ownCf("post", "east", self.root), salt=Salter().qb64, version=Vrsn_2_0)
        self.m = self.mhby.makeHab(name="box", transferable=False)
        self.M = self.m.pre
        self.mbx = Mailboxer(name="box", base="east", headDirPath=self.root, temp=False)
        self.stores = {}
        for tag, name in (("A", "alice"), ("B", "bob"), ("S", "sam")):
            hby = Habery(name=name, base="", temp=False, headDirPath=str(tmp / name),
                         cf=_ownCf(name, "", str(tmp / name)), salt=Salter().qb64, version=Vrsn_2_0)
            self.stores[tag] = (hby, hby.makeHab(name=name, transferable=False))
        self.A, self.B, self.S = (self.hab(t).pre for t in "ABS")
        mdb = self.mhby.db
        intro = bytes(introduce(self.hab("S"), self.M, gvrsn=Vrsn_2_0))
        _m1Ingest(mdb, intro)
        icp = SerderKERI(raw=intro)
        assert icp.kind == Kinds.json and icp.pvrsn == Vrsn_2_0
        assert bytes(mdb.evts.get(keys=(self.S, icp.said)).raw) == icp.raw     # exact introduction preloaded
        for t in "AB":
            _m1Ingest(mdb, self.hab(t).msgOwnInception(framed=True))
            grant = self.hab(t).makeEndRole(eid=self.M, role=Roles.mailbox)
            _m1Ingest(mdb, grant)
            hby = self.hby("S")                                  # S learns each recipient's mailbox
            _m1Ingest(hby.db, self.hab(t).msgOwnInception(framed=True))
            _m1Ingest(hby.db, grant)
        _m1Ingest(mdb, self.m.makeEndRole(eid=self.M, role=Roles.controller), local=True)
        _m1Ingest(mdb, self.m.makeLocScheme(url=self.url), local=True)
        st = os.stat(self.root)
        self.epoch = secrets.token_hex(16)
        self.binding = dict(v=1, role="mailbox", root=self.root, name="post", base="east", alias="box",
                            aid=self.M, root_dev=st.st_dev, root_ino=st.st_ino, epoch=self.epoch)
        self.grants = sorted([
            dict(recipient=self.A, end_said=self.endSaid(self.A), senders=[self.S],
                 topics=["/receipt", "/replay"]),
            dict(recipient=self.B, end_said=self.endSaid(self.B), senders=[self.S], topics=["/receipt"]),
        ], key=lambda g: g["recipient"])
        provisionMailbox(db=mdb, mbx=self.mbx, binding=self.binding, grants=self.grants)
        self.doist = None
        self.log = []
        self.requests = []
        self.owned, self.codes = [], []

    def hby(self, tag):
        return self.stores[tag][0]

    def hab(self, tag):
        return self.stores[tag][1]

    def endSaid(self, rec):
        return self.mhby.db.eans.get(keys=(rec, Roles.mailbox, self.M)).qb64

    def start(self):
        self.owned, self.codes = [], []
        self.doers = setupMailbox(hby=self.mhby, hab=self.m, mbx=self.mbx, httpHost="127.0.0.1",
                                  httpPort=self.port, owner=self.owned.append, diagnostic=self.codes.append)
        self.service = self.doers[1].service
        real = self.service.handle

        def spy(**kw):
            entry = dict(kw, status=None)
            self.requests.append(entry)
            reply = real(**kw)
            entry["status"] = reply.status
            kind = None
            if kw.get("body"):
                with contextlib.suppress(Exception):
                    ked = SerderKERI(raw=bytes(kw["body"])).ked
                    kind = (ked["t"], ked.get("r"), ked["i"])
            self.log.append((kw["method"], kw["path"], kind, reply.status))
            return reply

        self.service.handle = spy
        self.doist = doing.Doist(tock=M1_TOCK, real=True, limit=120.0, doers=list(self.doers))
        self.doist.enter()
        return self

    def stop(self):
        if self.doist is not None:
            with contextlib.suppress(Exception):
                self.doist.exit()
            self.doist = None
        for resource in reversed(self.owned):
            with contextlib.suppress(Exception):
                resource.close()

    def run(self, until, extra=(), limit=20.0):
        extra = list(extra)
        if extra:
            self.doist.extend(extra)
        deadline = time.monotonic() + limit
        try:
            while not until():
                assert time.monotonic() < deadline, "driven run timed out"
                self.doist.recur()
                time.sleep(M1_TOCK)
        finally:
            if extra:
                self.doist.remove(extra)

    def resolve(self, tag):
        """F1: the client resolves M's controller OOBI over HTTP."""
        hby = self.hby(tag)
        url = f"{self.url}oobi/{self.M}/controller"
        hby.db.oobis.pin(keys=(url,), val=OobiRecord(date=helping.nowIso8601()))
        oobiery = Oobiery(hby=hby)
        self.run(lambda: hby.db.roobi.get(keys=(url,)) is not None, extra=oobiery.doers)
        assert hby.db.roobi.get(keys=(url,)).state == "resolved"
        assert self.M in hby.kevers

    def send(self, sends):
        """Real Poster /fwd frames from S."""
        poster = Poster(hby=self.hby("S"))
        for recp, topic, (serder, msg) in sends:
            poster.send(src=self.S, dest=recp, topic=topic, serder=serder, attachment=msg[serder.size:])
        self.run(lambda: len(poster.cues) == len(sends), extra=[poster])

    def statuses(self, ilk=None, route=None):
        return [s for m, p, k, s in self.log if k is not None and (ilk is None or k[0] == ilk)
                and (route is None or k[1] == route)]

    def close(self):
        self.stop()
        self.mbx.close()
        self.mhby.close()
        for hby, _ in self.stores.values():
            hby.close()


@pytest.fixture
def m1(tmp_path, poisoned):
    net = M1Net(tmp_path)
    net.start()
    yield net
    net.close()


def _nothingReceipted(net):
    """M holds no receipt, witness signature or receipt/witness escrow, and
    only the KELs it was provisioned with."""
    db = net.mhby.db
    for sub in (db.rcts, db.wigs, db.vrcs, db.ures, db.vres, db.uwes, db.pses, db.ooes):
        assert list(sub.getTopItemIter()) == []
    names = {net.M: "M", net.A: "A", net.B: "B", net.S: "S", net.mhby.signator.pre: "signator"}
    assert sorted(names.get(k, k) for k in db.kevers) == ["A", "B", "M", "S", "signator"]


def test_m1_f1_poster_forwards_are_stored_in_order_after_oobi(m1):
    for tag in "SAB":
        m1.resolve(tag)
    x, y, z, u = (_child(m1.hab("S"), n) for n in (1, 2, 3, 4))
    m1.send([(m1.A, "receipt", x), (m1.A, "receipt", y), (m1.B, "receipt", z), (m1.A, "replay", u)])
    assert m1.statuses("exn", "/fwd") == [204] * 4
    assert m1.statuses("icp") == [204] * 8                          # two inert intro copies per forward
    stored = {(f"{m1.A}/receipt", 0): x, (f"{m1.A}/receipt", 1): y, (f"{m1.B}/receipt", 0): z,
              (f"{m1.A}/replay", 0): u}
    for (topic, on), (serder, msg) in stored.items():
        got = m1.mbx.readDelivery(topic=topic, on=on)
        assert got == _stored(msg)
        nest = Parser(version=Version).parseOneBare(ims=bytearray(got), framed=True, processive=False)
        assert nest.serder.raw == serder.raw
        (cigar,) = nest.cigars
        assert cigar.verfer.qb64 == m1.S and cigar.verfer.verify(cigar.raw, serder.raw)
    for topic, nxt in ((f"{m1.A}/receipt", 2), (f"{m1.B}/receipt", 1), (f"{m1.A}/replay", 1)):
        assert m1.mbx.readDelivery(topic=topic, on=nxt) is None
    assert m1.service.counts.ordinals == {f"{m1.A}/receipt": 2, f"{m1.B}/receipt": 1, f"{m1.A}/replay": 1}
    _nothingReceipted(m1)
    assert m1.codes == []


def _tops(net, tag):
    rec = net.hby(tag).db.tops.get((net.hab(tag).pre, net.M))
    return None if rec is None else dict(rec.topics)


def _events(poller):
    return [bytes(m) for m in poller.msgs]


def test_m1_f2_poller_reads_resume_from_the_persisted_offset(m1):
    for tag in "SAB":
        m1.resolve(tag)
    x, y, z, u = (_child(m1.hab("S"), n) for n in (1, 2, 3, 4))
    m1.send([(m1.A, "receipt", x)])
    first = Poller(hab=m1.hab("A"), witness=m1.M, topics=["/receipt"])
    m1.run(lambda: _tops(m1, "A") == {"/receipt": 0}, extra=[first])
    assert _events(first) == [_stored(x[1])]
    assert m1.statuses("qry", "mbx") == [200]
    m1.send([(m1.A, "receipt", y), (m1.B, "receipt", z), (m1.A, "replay", u)])
    again = Poller(hab=m1.hab("A"), witness=m1.M, topics=["/receipt", "/replay"])
    bob = Poller(hab=m1.hab("B"), witness=m1.M, topics=["/receipt"])
    m1.run(lambda: _tops(m1, "A") == {"/receipt": 1, "/replay": 0} and _tops(m1, "B") == {"/receipt": 0},
           extra=[again, bob])
    assert sorted(_events(again)) == sorted([_stored(y[1]), _stored(u[1])])
    assert _events(bob) == [_stored(z[1])]
    for _ in range(30):                                       # nothing further is disclosed
        m1.doist.recur()
    assert _tops(m1, "A") == {"/receipt": 1, "/replay": 0} and len(_events(again)) == 2
    _nothingReceipted(m1)


def test_m1_f3_revocation_closes_streams_and_persists_across_restart(m1):
    for tag in "SAB":
        m1.resolve(tag)
    a = Poller(hab=m1.hab("A"), witness=m1.M, topics=["/receipt"])
    b = Poller(hab=m1.hab("B"), witness=m1.M, topics=["/receipt"])
    m1.doist.extend([a, b])
    m1.run(lambda: len(m1.service.streams) == 2)
    publishMailboxDeny(root=m1.root, epoch=m1.epoch, revoked=[m1.A])
    m1.run(lambda: [s.recipient for s in m1.service.streams] == [m1.B])
    m1.send([(m1.A, "receipt", _child(m1.hab("S"), 5)), (m1.B, "receipt", _child(m1.hab("S"), 6))])
    assert m1.statuses("exn", "/fwd") == [403, 204]
    m1.run(lambda: _tops(m1, "B") == {"/receipt": 0})
    assert _events(a) == [] and m1.mbx.readDelivery(topic=f"{m1.A}/receipt", on=0) is None
    m1.doist.remove([a, b])
    m1.stop()
    m1.log.clear()
    m1.start()                                                 # restart: the denial persists
    late = Poller(hab=m1.hab("A"), witness=m1.M, topics=["/receipt"])
    m1.run(lambda: m1.statuses("qry", "mbx") == [403], extra=[late])
    assert _events(late) == []
    # a stale control fails closed: the graph ends and a restart is refused
    path = os.path.join(m1.root, "mailbox-deny.json")
    fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.write(fd, json.dumps(dict(v=1, epoch="0" * 32, revoked=[m1.A])).encode())
    os.close(fd)
    os.replace(path + ".tmp", path)
    with pytest.raises(MailboxPolicyError):
        m1.run(lambda: False, limit=5.0)
    assert "mailbox.policy.fault" in m1.codes
    m1.stop()
    with pytest.raises(MailboxPolicyError):
        m1.start()
    with open(path, "wb") as f:                                # malformed refuses too
        f.write(b"{")
    os.chmod(path, 0o600)
    with pytest.raises(MailboxPolicyError):
        m1.start()


# --- F4: every refusal over the wire, from real captured frames --------------------------

def _raw(kw, *, headers=None, body=None, drop=(), extra=()):
    headers = [h for h in (kw["headers"] if headers is None else headers) if h[0].lower() not in drop]
    headers = headers + list(extra)
    body = kw["body"] if body is None else body
    head = b"POST / HTTP/1.1\r\n" + b"".join(f"{k}: {v}\r\n".encode() for k, v in headers) + b"\r\n"
    return head + bytes(body)


def _exchange(net, raw, until=b"\r\n\r\n", ticks=400):
    c = socket.create_connection(("127.0.0.1", net.port))
    c.setblocking(False)
    try:
        c.sendall(raw)
        out = bytearray()
        for _ in range(ticks):
            net.doist.recur()
            time.sleep(0.002)
            with contextlib.suppress(BlockingIOError):
                data = c.recv(65536)
                if not data:
                    break
                out.extend(data)
            if until in out:
                break
        return bytes(out)
    finally:
        c.close()


def _code(resp):
    return int(resp.split(b" ", 2)[1]) if resp.startswith(b"HTTP/1.1 ") else None


def _headerPairs(world, msg, dest=None):
    serder = SerderKERI(raw=bytes(msg))
    atc = bytes(msg)[serder.size:]
    return [("Content-Type", "application/cesr"), ("Content-Length", str(serder.size)),
            ("CESR-ATTACHMENT", atc.decode()), ("CESR-DESTINATION", dest or world.M)], serder.raw


def _fwd(net, recp, topic, child, *, evt=None, nests=None, sender="S"):
    hab = net.hab(sender)
    cs = SerderKERI(raw=child[1])
    if nests is None:
        nests = [serializeParsedSubstream(Parser(version=Version).parse(ims=bytearray(child[1]), framed=True,
                                                                         processive=False)[0])]
    serder = exchange(sender=hab.pre, route="/fwd", modifiers=dict(pre=recp, topic=topic),
                      attributes=dict(evt=evt or Diger(ser=cs.raw).qb64), version=Version, gvrsn=Version,
                      kind=Kinds.json)
    return hab.endorse(serder=serder, last=False, framed=False, gvrsn=Version, nests=nests)


def test_m1_f4_refusals_are_exact_and_leave_no_durable_trace(m1):
    for tag in "SAB":
        m1.resolve(tag)
    x = _child(m1.hab("S"), 1)
    m1.send([(m1.A, "receipt", x)])
    (real,) = [r for r in m1.requests if r["status"] == 204 and b'"/fwd"' in bytes(r["body"])]
    refusals = []

    def expect(raw, status, label):
        got = _code(_exchange(m1, raw))
        refusals.append((label, got))
        assert got == status, label

    expect(_raw(real), 409, "replayed frame")
    expect(_raw(real, extra=[("Content-Type", "application/cesr")]), 400, "duplicate header")
    expect(_raw(real, drop=("cesr-destination",), extra=[("CESR-DESTINATION", m1.A)]), 403, "endpoint")
    other = _fwd(m1, m1.A, "receipt", _child(m1.hab("S"), 2))
    hp, body = _headerPairs(m1, other)
    expect(_raw(real, drop=("cesr-attachment",), extra=[hp[2]]), 403, "signer evidence")
    for label, msg, status in [
        ("recipient", _fwd(m1, m1.S, "receipt", _child(m1.hab("S"), 3)), 403),
        ("topic", _fwd(m1, m1.B, "replay", _child(m1.hab("S"), 4)), 403),
        ("signed child", _fwd(m1, m1.A, "receipt", _child(m1.hab("S"), 5),
                              evt=Diger(ser=SerderKERI(raw=_child(m1.hab("S"), 6)[1]).raw).qb64), 400),
        ("extra nests", _fwd(m1, m1.A, "receipt", _child(m1.hab("S"), 7), nests=[
            serializeParsedSubstream(Parser(version=Version).parse(ims=bytearray(_child(m1.hab("S"), n)[1]),
                                                                   framed=True, processive=False)[0])
            for n in (7, 8)]), 400),
        ("enrollment", m1.hab("A").makeEndRole(eid=m1.M, role=Roles.mailbox), 403),
    ]:
        hp, body = _headerPairs(m1, msg)
        expect(_raw(dict(headers=hp, body=body)), status, label)
    # pending authentication: an unknown signer and an unsolicited KEL listing M as witness
    xhby = Habery(name="xavier", base="", temp=False, headDirPath=str(m1.tmp / "xavier"),
                  cf=_ownCf("xavier", "", str(m1.tmp / "xavier")), salt=Salter().qb64, version=Vrsn_2_0)
    try:
        xs = xhby.makeHab(name="xs", transferable=False)
        hp, body = _headerPairs(m1, _fwd(m1, m1.A, "receipt", _child(xs, 9), sender="S"))
        xw = xhby.makeHab(name="xw", isith="1", icount=1, wits=[m1.M], toad=1)
        for label, msg in [("unknown signer", xs.query(pre=xs.pre, src=m1.M, route="mbx",
                                                         query=dict(pre=xs.pre, topics={"/receipt": 0}),
                                                         kind=Kinds.json)),
                           ("witness enrollment", xw.makeOwnInception(framed=True)
                            if hasattr(xw, "makeOwnInception") else xw.msgOwnInception(framed=True))]:
            hp, body = _headerPairs(m1, msg)
            expect(_raw(dict(headers=hp, body=body)), 403, label)
        assert xs.pre not in m1.mhby.db.kevers and xw.pre not in m1.mhby.db.kevers
    finally:
        xhby.close()
    for label, query, status in [("index past tail", {"/receipt": 2}, 409), ("index negative", {"/receipt": -1}, 400)]:
        msg = m1.hab("A").query(pre=m1.A, src=m1.M, route="mbx", query=dict(pre=m1.A, topics=query),
                                kind=Kinds.json)
        hp, body = _headerPairs(m1, msg)
        expect(_raw(dict(headers=hp, body=body)), status, label)
    for path in (b"/receipts", b"/query", b"/ext/oobi"):
        expect(b"GET " + path + b" HTTP/1.1\r\nHost: x\r\n\r\n", 404, path.decode())
    # a signed cut of A's grant refuses A from then on
    _m1Ingest(m1.mhby.db, m1.hab("A").makeEndRole(eid=m1.M, role=Roles.mailbox, allow=False))
    expect(_raw(dict(zip(("headers", "body"), _headerPairs(m1, _fwd(m1, m1.A, "receipt", _child(m1.hab("S"), 10)))))),
           403, "grant cut")
    assert [o for o in range(3) if m1.mbx.readDelivery(topic=f"{m1.A}/receipt", on=o) is not None] == [0]
    assert m1.mbx.readDelivery(topic=f"{m1.B}/replay", on=0) is None
    assert m1.mbx.readDelivery(topic=f"{m1.S}/receipt", on=0) is None
    _nothingReceipted(m1)
    assert m1.codes == []


# --- F5: limits, disconnects, failures and the R9 boundary ------------------------------------

@pytest.mark.parametrize("raw, status", [
    (b"GET /" + b"a" * (1024 - len(b"GET / HTTP/1.1")) + b" HTTP/1.1\r\nHost: x\r\n\r\n", 404),
    (b"GET /" + b"a" * (1025 - len(b"GET / HTTP/1.1")) + b" HTTP/1.1\r\nHost: x\r\n\r\n", 414),
    (b"GET /x HTTP/1.1\r\n" + b"".join(b"X-%d: y\r\n" % n for n in range(32)) + b"\r\n", 404),
    (b"GET /x HTTP/1.1\r\n" + b"".join(b"X-%d: y\r\n" % n for n in range(33)) + b"\r\n", 431),
    (b"POST / HTTP/1.1\r\nContent-Type: application/cesr\r\nContent-Length: 16384\r\nCESR-ATTACHMENT: -A\r\n"
     b"CESR-DESTINATION: x\r\n\r\n" + b"{" * 16384, 400),
    (b"POST / HTTP/1.1\r\nContent-Type: application/cesr\r\nContent-Length: 16385\r\n\r\n", 413),
    (b"POST / HTTP/1.1\r\nContent-Type: application/cesr\r\nContent-Length: 2\r\nCESR-ATTACHMENT: "
     + b"A" * 24576 + b"\r\nCESR-DESTINATION: x\r\n\r\n{}", 400),
    (b"POST / HTTP/1.1\r\nContent-Type: application/cesr\r\nContent-Length: 2\r\nCESR-ATTACHMENT: "
     + b"A" * 24577 + b"\r\nCESR-DESTINATION: x\r\n\r\n{}", 413),
])
def test_m1_f5_each_limit_at_the_limit_and_one_past(m1, raw, status):
    raw = raw.replace(b"CESR-DESTINATION: x", b"CESR-DESTINATION: " + m1.M.encode())
    assert _code(_exchange(m1, raw)) == status
    assert m1.service.counts.total == 0


def _sse(net, tag):
    msg = net.hab(tag).query(pre=net.hab(tag).pre, src=net.M, route="mbx",
                             query=dict(pre=net.hab(tag).pre, topics={"/receipt": 0}), kind=Kinds.json)
    hp, body = _headerPairs(net, msg)
    c = socket.create_connection(("127.0.0.1", net.port))
    c.setblocking(False)
    c.sendall(_raw(dict(headers=hp, body=body)))
    out = bytearray()
    for _ in range(200):
        net.doist.recur()
        time.sleep(0.002)
        with contextlib.suppress(BlockingIOError):
            out.extend(c.recv(65536))
        if b"\r\n\r\n" in out:
            break
    return c, bytes(out)


def test_m1_f5_stream_caps_and_a_disconnect_during_a_yield(m1):
    s1, r1 = _sse(m1, "A")
    s2, r2 = _sse(m1, "A")
    s3, r3 = _sse(m1, "A")
    assert [_code(r) for r in (r1, r2, r3)] == [200, 200, 429]
    s1.close()                                       # client gone while its stream yields
    s2.close()
    s3.close()
    for stream in list(m1.service.streams):
        stream.start -= 25.1                         # lifetime passes; maintenance reaps
    m1.run(lambda: not m1.service.streams, limit=5.0)
    b, rb = _sse(m1, "B")                            # an unrelated valid peer is served
    assert _code(rb) == 200
    b.close()
    assert m1.codes == []


def test_m1_f5_stuck_output_is_cut_and_the_stream_released(m1):
    for n in range(14):
        m1.service.mbx.appendDelivery(topic=f"{m1.A}/receipt", msg=b"y" * 1400, sender=m1.S,
                                      said="E" + "%043d" % n, expiry=m1.service._now() + 30_000_000,
                                      now=m1.service._now(), counts=m1.service.counts)
    c, resp = _sse(m1, "A")
    assert _code(resp) == 200
    servant = m1.owned[0]
    for ix in servant.ixes.values():
        ix.send = lambda data: 0                     # the peer stopped reading
    start = time.monotonic()
    m1.run(lambda: not m1.service.streams, limit=5.0)
    assert time.monotonic() - start < 2.0            # the 16384 byte queue cap, not the 5 s output deadline
    m1.run(lambda: not servant.ixes, limit=5.0)
    c.close()


def test_m1_f5_blocked_output_is_cut_after_five_seconds(m1):
    c, resp = _sse(m1, "A")
    servant = m1.owned[0]
    m1.service.mbx.appendDelivery(topic=f"{m1.A}/receipt", msg=b"y" * 100, sender=m1.S, said="E" + "0" * 43,
                                  expiry=m1.service._now() + 30_000_000, now=m1.service._now(),
                                  counts=m1.service.counts)
    for ix in servant.ixes.values():
        ix.send = lambda data: 0
    m1.run(lambda: any(ix.txbs for ix in servant.ixes.values()), limit=5.0)
    clock = servant.monotonic
    servant.monotonic = lambda: clock() + 5.01
    m1.run(lambda: not servant.ixes and not m1.service.streams, limit=5.0)
    c.close()


def test_m1_f5_owner_failure_closes_the_unregistered_object(tmp_path):
    net = M1Net(tmp_path)
    try:
        calls = []

        def owner(resource):
            calls.append(resource)
            if len(calls) == 2:
                raise RuntimeError("w102 owner refused")

        with pytest.raises(RuntimeError, match="w102 owner refused"):
            setupMailbox(hby=net.mhby, hab=net.m, mbx=net.mbx, httpHost="127.0.0.1", httpPort=net.port,
                         owner=owner, diagnostic=lambda c: None)
        servant, server = calls
        assert servant.ss is None                     # never bound
        servant.close()                               # the owner still closes what it took
        _probeFree(net.port)
    finally:
        net.close()


def test_m1_f5_full_stores_map_to_507_and_503(m1, monkeypatch):
    for tag in "SAB":
        m1.resolve(tag)
    for exc, status in [(storing.DeliveryFull, 507), (storing.DeliveryReplayFull, 503)]:
        def full(**kw):
            raise exc("full")
        monkeypatch.setattr(m1.mbx, "appendDelivery", full)
        m1.log.clear()
        m1.send([(m1.A, "receipt", _child(m1.hab("S"), status))])
        assert m1.statuses("exn", "/fwd") == [status]
    assert m1.service.counts.total == 0 and m1.service.fault is None


def test_m1_f5_a_crash_on_either_side_of_commit_never_splits_visibility(m1, monkeypatch):
    for tag in "SAB":
        m1.resolve(tag)
    crashes = []

    def crash():
        if not crashes:
            crashes.append(1)
            raise RuntimeError("w102 crash before commit")

    monkeypatch.setattr(storing, "_deliveryCommitHook", crash)
    m1.send([(m1.A, "receipt", _child(m1.hab("S"), 1))])
    (fwd,) = [r for r in m1.requests if b'"/fwd"' in bytes(r["body"])]
    assert m1.statuses("exn", "/fwd") == []                  # the unit failed inside the handler
    assert m1.codes == ["mailbox.http.unhandled"]
    assert m1.mbx.readDelivery(topic=f"{m1.A}/receipt", on=0) is None and m1.service.counts.live == 0
    resp = _exchange(m1, _raw(fwd))                          # retry after the crash
    assert _code(resp) == 204
    # crash after commit: the client never saw the answer and retries
    c = socket.create_connection(("127.0.0.1", m1.port))
    second = _fwd(m1, m1.A, "receipt", _child(m1.hab("S"), 2))
    hp, body = _headerPairs(m1, second)
    c.sendall(_raw(dict(headers=hp, body=body)))
    m1.run(lambda: m1.service.counts.total == 2, limit=5.0)
    c.close()
    assert _code(_exchange(m1, _raw(dict(headers=hp, body=body)))) == 409
    assert [o for o in range(3) if m1.mbx.readDelivery(topic=f"{m1.A}/receipt", on=o)] == [0, 1]


def _fds():
    return len(os.listdir("/dev/fd"))


def _probeFree(port):
    """Bind and listen where a live listener would refuse (BSD SO_REUSEADDR)."""
    probe = socket.socket()
    try:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        probe.bind(("127.0.0.1", port))
        probe.listen(1)
    finally:
        probe.close()


def _drainedToEof(sock):
    try:
        while True:
            if not sock.recv(65536):
                return True
    except ConnectionResetError:
        return True
    except (TimeoutError, socket.timeout):
        return False


def test_m1_f5_a_held_traceback_with_gc_disabled_leaks_nothing(tmp_path, poisoned):
    net = M1Net(tmp_path)
    try:
        Salter()
        gc.collect()
        before = _fds()
        net.start()
        peer, resp = _sse(net, "B")
        assert _code(resp) == 200
        os.remove(os.path.join(net.root, "mailbox-deny.json"))
        enabled = gc.isenabled()
        gc.disable()                                      # refcount only, no cycle collection
        try:
            held = tb = None
            try:
                net.run(lambda: False, limit=5.0)
            except MailboxPolicyError as ex:
                held, tb = ex, ex.__traceback__           # the owner keeps its primary failure
            assert held is not None and tb is not None
            net.stop()                                    # owner closes what it registered, in reverse
            _probeFree(net.port)                          # the listener is released now
            peer.setblocking(True)
            peer.settimeout(2.0)
            assert _drainedToEof(peer)
            peer.close()
            assert not net.service.streams
            assert _fds() == before
        finally:
            if enabled:
                gc.enable()
    finally:
        net.close()


def test_m1_mailbox_modules_run_with_cli_and_tel_poisoned(tmp_path):
    code = textwrap.dedent("""
        import importlib.abc, json, os, secrets, sys
        class Block(importlib.abc.MetaPathFinder):
            def find_spec(self, name, path=None, target=None):
                if name == "keri.cli" or name.startswith("keri.cli."):
                    raise ImportError("keri.cli is poisoned in this process")
                return None
        sys.meta_path.insert(0, Block())
        from keri.app import indirecting, mailboxing, storing, habbing
        from keri.vdr import eventing as veventing, credentialing as vcredentialing
        def refuse(*pa, **kw):
            raise AssertionError("forbidden on the mailbox path")
        for klas in (veventing.Tevery, veventing.Reger, vcredentialing.Regery):
            klas.__init__ = refuse
        habbing.Hab.receipt = refuse
        from keri.app.habbing import Habery
        from keri.core import Salter, Kevery, Parser, Revery, Router
        from keri.kering import Roles, Vrsn_2_0
        root = os.path.join(os.getcwd(), "R"); os.mkdir(root, 0o700)
        def ingest(db, msgs, local=False):
            rvy = Revery(db=db, rtr=Router()); kvy = Kevery(db=db, lax=False, local=local, rvy=rvy)
            kvy.registerReplyRoutes(router=rvy.rtr); Parser(framed=True, kvy=kvy, rvy=rvy).parse(ims=bytearray(msgs))
        from keri.app.configing import Configer
        cf = Configer(name="post", base="east", temp=False, reopen=True, headDirPath=root)
        hby = Habery(name="post", base="east", temp=False, headDirPath=root, cf=cf, salt=Salter().qb64,
                     version=Vrsn_2_0)
        m = hby.makeHab(name="box", transferable=False)
        mbx = storing.Mailboxer(name="box", base="east", headDirPath=root, temp=False)
        rh = Habery(name="r", temp=True, salt=Salter().qb64, version=Vrsn_2_0)
        a = rh.makeHab(name="a", transferable=False); s = rh.makeHab(name="s", transferable=False)
        for h in (a, s): ingest(hby.db, h.msgOwnInception(framed=True))
        ingest(hby.db, a.makeEndRole(eid=m.pre, role=Roles.mailbox))
        ingest(hby.db, m.makeEndRole(eid=m.pre, role=Roles.controller), local=True)
        ingest(hby.db, m.makeLocScheme(url="http://127.0.0.1:5631/"), local=True)
        st = os.stat(root)
        binding = dict(v=1, role="mailbox", root=root, name="post", base="east", alias="box", aid=m.pre,
                       root_dev=st.st_dev, root_ino=st.st_ino, epoch=secrets.token_hex(16))
        said = hby.db.eans.get(keys=(a.pre, Roles.mailbox, m.pre)).qb64
        mailboxing.provisionMailbox(db=hby.db, mbx=mbx, binding=binding,
                                    grants=[dict(recipient=a.pre, end_said=said, senders=[s.pre], topics=["/receipt"])])
        owned = []
        doers = indirecting.setupMailbox(hby=hby, hab=m, mbx=mbx, httpHost="127.0.0.1", httpPort=5631,
                                         owner=owned.append, diagnostic=lambda c: None)
        reply = doers[1].service.handle(method="GET", path=f"/oobi/{m.pre}/controller", headers=[], body=b"")
        for r in reversed(owned):
            r.close()
        mbx.close(); hby.close(); rh.close(clear=True)
        bad = sorted(n for n in sys.modules if n.split(".")[:2] == ["keri", "cli"])
        print(json.dumps(dict(status=reply.status, bad=bad, doers=[type(d).__name__ for d in doers])))
    """)
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "PYTHONHOME")}
    fallback = [x for x in (env.get("DYLD_FALLBACK_LIBRARY_PATH", ""), "/opt/homebrew/lib",
                            "/usr/local/lib", "/usr/lib") if x]
    import keri
    underTest = os.path.dirname(os.path.dirname(os.path.abspath(keri.__file__)))
    env.update(HOME=str(tmp_path), TMPDIR=str(tmp_path), PYTHONDONTWRITEBYTECODE="1",
               DYLD_FALLBACK_LIBRARY_PATH=":".join(fallback), PYTHONPATH=underTest)
    r = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, cwd=str(tmp_path),
                       env=env, timeout=120, stdin=subprocess.DEVNULL)
    assert r.returncode == 0, r.stderr[-1200:]
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert out == dict(status=200, bad=[], doers=["_ContainedServerDoer", "MailboxMaintenanceDoer"])
