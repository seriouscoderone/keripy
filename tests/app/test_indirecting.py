# -*- encoding: utf-8 -*-
"""
tests.app.indirecting module

"""
import json
import platform
import time

import falcon
from falcon import testing
import hio
import pytest

from hio.core import http
from hio.base import doing
from hio.help import decking

from keri.kering import Schemes, Vrsn_1_0, Vrsn_2_0, Kinds, Ilks, Roles
from keri.core import SerderKERI, Salter, Kevery, Parser
from keri.db import basing
from keri.app import (MailboxIterable, QryRpyMailboxIterable,
                      QueryEnd, Mailboxer, Receiptor,
                      setupWitness, createHttpServer, openHab, openHby,
                      ReceiptEnd, CESR_CONTENT_TYPE, CESR_DESTINATION_HEADER)
from keri.app.httping import CESR_ATTACHMENT_HEADER



def test_mailbox_iter():
    pre = "EA3mbE6upuYnFlx68GmLYCQd7cCcwG_AtHM6dW_GT068"
    mbx = Mailboxer(temp=True)
    mb = MailboxIterable(mbx=mbx, pre=pre, topics={"/receipt": 0, "/challenge": 1, "/multisig": 0},
                                     retry=1000)

    mbi = iter(mb)

    assert mb.start != 0
    assert mb.end == mb.start

    val = next(mbi)
    assert val == b'retry: 1000\n\n'

    val = next(mbi)
    assert val == b''

    # Store a message for the iter
    msg = dict(i=pre, t="rct")
    mbx.storeMsg(topic=f"{pre}/receipt", msg=json.dumps(msg).encode("utf-8"))
    val = next(mbi)
    assert val == (b'id: 0\nevent: /receipt\nretry: 1000\ndata: {"i": "EA3mbE6upuYnFlx68'
                   b'GmLYCQd7cCcwG_AtHM6dW_GT068", "t": "rct"}\n\n')

    # Store messages for the iter, each next returns all available messages
    mbx.storeMsg(topic=f"{pre}/receipt", msg=json.dumps(msg).encode("utf-8"))
    mbx.storeMsg(topic=f"{pre}/multisig", msg=json.dumps(msg).encode("utf-8"))
    val = next(mbi)
    assert val == (b'id: 1\nevent: /receipt\nretry: 1000\ndata: {"i": "EA3mbE6upuYnFlx68'
                   b'GmLYCQd7cCcwG_AtHM6dW_GT068", "t": "rct"}\n\nid: 0\nevent: /multisi'
                   b'g\nretry: 1000\ndata: {"i": "EA3mbE6upuYnFlx68GmLYCQd7cCcwG_AtHM6d'
                   b'W_GT068", "t": "rct"}\n\n')

    # First stored challenge message will not be found because topics indicates already seen
    mbx.storeMsg(topic=f"{pre}/challenge", msg=json.dumps(msg).encode("utf-8"))
    val = next(mbi)
    assert val == b''

    # Second one will be found
    mbx.storeMsg(topic=f"{pre}/challenge", msg=json.dumps(msg).encode("utf-8"))
    val = next(mbi)
    assert val == (b'id: 1\nevent: /challenge\nretry: 1000\ndata: {"i": "EA3mbE6upuYnFlx'
                   b'68GmLYCQd7cCcwG_AtHM6dW_GT068", "t": "rct"}\n\n')

    # Store a message that does not match any topics
    mbx.storeMsg(topic=f"{pre}/replay", msg=json.dumps(msg).encode("utf-8"))
    val = next(mbi)
    assert val == b''

    mb.TimeoutMBX = 0  # Force the iter to timeout

    with pytest.raises(StopIteration):
        next(mbi)


def test_mailbox_multiple_iter():
    pre = "EA3mbE6upuYnFlx68GmLYCQd7cCcwG_AtHM6dW_GT068"
    msg = dict(words=["abc", "def"])
    mbx = Mailboxer(temp=True)
    mbx.storeMsg(topic=f"{pre}/challenge", msg=json.dumps(msg).encode("utf-8"))

    mb = MailboxIterable(mbx=mbx, pre=pre, topics={"/receipt": 0, "/challenge": 0, "/multisig": 0},
                                     retry=1000)
    mbi = iter(mb)

    assert mb.start != 0
    assert mb.end == mb.start

    # First stored challenge message will not be found because topics indicates already seen
    val = next(mbi)
    assert val == b'retry: 1000\n\n'

    # Second one will be found
    mbx.storeMsg(topic=f"{pre}/challenge", msg=json.dumps(msg).encode("utf-8"))
    val = next(mbi)
    assert val == (b'id: 0\nevent: /challenge\nretry: 1000\ndata: {"words": ["abc", "def'
                   b'"]}\n\nid: 1\nevent: /challenge\nretry: 1000\ndata: {"words": ["a'
                   b'bc", "def"]}\n\n')

    mb.TimeoutMBX = 0  # Force the iter to timeout

    with pytest.raises(StopIteration):
        next(mbi)


def test_qrymailbox_iter():
    with openHab(name="test", transferable=True, temp=True, salt=b'0123456789abcdef', version=Vrsn_1_0, kind=Kinds.json) as (hby, hab):
        assert hab.pre == 'EIaGMMWJFPmtXznY1IIiKDIrg-vIyge6mBl2QV8dDjI3'
        icp = hab.msgOwnInception(framed=True, gvrsn=Vrsn_1_0)
        icpSrdr = SerderKERI(raw=icp)
        qry = hab.query(pre=hab.pre, src=hab.pre, route="/mbx", version=Vrsn_1_0, kind=Kinds.json)
        srdr = SerderKERI(raw=qry)

        cues = decking.Deck()
        mbx = Mailboxer(temp=True)
        mb = QryRpyMailboxIterable(mbx=mbx, cues=cues, said=srdr.said, retry=1000)

        mbi = iter(mb)
        assert mb.iter is None

        #  No cued query response, empty iter
        val = next(mbi)
        assert val == b''
        assert mb.iter is None

        # A cue with the wrong said still returns nothing and recues the cue
        cues.append(dict(kin="stream", serder=icpSrdr))
        val = next(mbi)
        assert val == b''
        assert len(cues) == 1
        assert mb.iter is None
        cues.popleft()

        cues.append(dict(kin="stream", pre=hab.pre, serder=srdr,
                         topics={"/receipt": 0, "/challenge": 1, "/multisig": 0}))
        val = next(mbi)
        assert val == b''
        assert len(cues) == 0
        assert mb.iter is not None

        # And now it behaves just like a standard MailboxIterable
        val = next(mbi)
        assert val == b'retry: 1000\n\n'

        # Store a message for the iter
        msg = dict(i=hab.pre, t="rct")
        mbx.storeMsg(topic=f"{hab.pre}/receipt", msg=json.dumps(msg).encode("utf-8"))
        val = next(mbi)
        assert val == (b'id: 0\nevent: /receipt\nretry: 1000\ndata: '
                       b'{"i": "EIaGMMWJFPmtXznY1IIiKDIrg-vIyge6mBl2QV8dDjI3", '
                       b'"t": "rct"}\n\n')

        mb.iter.TimeoutMBX = 0  # Force the iter to timeout
        with pytest.raises(StopIteration):
            next(mbi)


def test_qrymailbox_iter_v2():
    topics = {"/receipt": 0, "/challenge": 1, "/multisig": 0}

    with openHab(name="test", transferable=True, temp=True, salt=b'0123456789abcdef') as (hby, hab):
        assert hab.pre == 'EChqfw9-5A5qMrZ8_YgOAJm8iKMbTAUvfDVVI6KNGL3M'
        icp = hab.msgOwnInception(framed=True)
        icpSrdr = SerderKERI(raw=icp)
        qry = hab.query(pre=hab.pre, src=hab.pre, route="mbx", query={"topics": topics},
                        kind=Kinds.json)
        srdr = SerderKERI(raw=qry)
        assert srdr.pvrsn == Vrsn_2_0
        assert srdr.gvrsn == Vrsn_2_0
        assert srdr.kind == Kinds.json
        assert srdr.ked["t"] == Ilks.qry
        assert srdr.ked["i"] == hab.pre
        assert srdr.ked["r"] == "mbx"
        assert srdr.ked["q"]["i"] == hab.pre
        assert srdr.ked["q"]["src"] == hab.pre
        assert srdr.ked["q"]["topics"] == topics
        
        cf = {
            "kram": {
                "enabled": True,
                "denials": [],
                "caches": {
                    "~": [1000, 5000, 60000, 300000, 5000, 60000, 300000]
                }
            }
        }

        hby.cf.put(cf)
        kvy = Kevery(db=hby.db, cf=hby.cf, enableKram=True, lax=False, local=False)
        assert kvy.kramer.enabled is True
        Parser().parse(ims=bytearray(qry), kvy=kvy)
        cache = hby.db.kramMSGC.get(keys=(hab.pre, srdr.said))
        assert cache is not None
        assert cache.mdt == srdr.stamp
        assert cache.d == 1000

        cues = decking.Deck()
        mbx = Mailboxer(temp=True)
        mb = QryRpyMailboxIterable(mbx=mbx, cues=cues, said=srdr.said, retry=1000)

        mbi = iter(mb)
        assert mb.iter is None

        #  No cued query response, empty iter
        val = next(mbi)
        assert val == b''
        assert mb.iter is None

        # A cue with the wrong said still returns nothing and recues the cue
        cues.append(dict(kin="stream", serder=icpSrdr))
        val = next(mbi)
        assert val == b''
        assert len(cues) == 1
        assert mb.iter is None
        cues.popleft()

        cues.append(dict(kin="stream", pre=hab.pre, serder=srdr, topics=topics))
        val = next(mbi)
        assert val == b''
        assert len(cues) == 0
        assert mb.iter is not None

        # And now it behaves just like a standard MailboxIterable
        val = next(mbi)
        assert val == b'retry: 1000\n\n'

        # Store a message for the iter
        msg = dict(i=hab.pre, t="rct")
        mbx.storeMsg(topic=f"{hab.pre}/receipt", msg=json.dumps(msg).encode("utf-8"))
        val = next(mbi)
        assert val == (b'id: 0\nevent: /receipt\nretry: 1000\ndata: '
                       b'{"i": "EChqfw9-5A5qMrZ8_YgOAJm8iKMbTAUvfDVVI6KNGL3M", '
                       b'"t": "rct"}\n\n')

        mb.iter.TimeoutMBX = 0  # Force the iter to timeout
        with pytest.raises(StopIteration):
            next(mbi)


def test_wit_query_ends(seeder, witnessPorter):
    with openHby(name="wes", salt=Salter(raw=b'wess-the-witness').qb64) as wesHby, \
            openHby(name="pal", salt=Salter(raw=b'0123456789abcdef').qb64) as palHby:
        witnessPorts, witnessUrls = witnessPorter("wes")
        wesDoers = setupWitness(alias="wes", hby=wesHby,
                                tcpPort=witnessPorts["wes"]["tcp"],
                                httpPort=witnessPorts["wes"]["http"])
        # Pull the reger out of the Doers so the reger is reused and does not trigger an LMDB error on reuse
        wesReger = next(doer.baser for doer in wesDoers if isinstance(doer, basing.BaserDoer))
        witDoer = Receiptor(hby=palHby)

        wesHab = wesHby.habByName(name="wes")
        seeder.seedWitEnds(palHby.db, witHabs=[wesHab],
                           protocols=[Schemes.http], witnessUrls=witnessUrls)

        app = falcon.App()
        query_endpoint = QueryEnd(wesHab, reger=wesReger)
        app.add_route("/query", query_endpoint)

        wesClient = testing.TestClient(app)

        opts = dict(
            wesHab=wesHab,
            palHby=palHby,
            witDoer=witDoer,
            wesClient=wesClient
        )
        testDo = QueryTestDoer(**opts)
        doers = wesDoers + [witDoer, testDo]

        limit = 1.0
        tock = 0.03125
        doist = doing.Doist(tock=tock, limit=limit, doers=doers)
        doist.enter()

        while not testDo.done:
            doist.recur()
            time.sleep(doist.tock)

        assert doist.limit == limit

        doist.exit()


class QueryTestDoer(doing.Doer):
    def __init__(self, **opts):
        self.options = opts
        super(QueryTestDoer, self).__init__(**opts)

    def recur(self, tyme=0.0, deeds=None, **kwa):
        wesHab = self.options["wesHab"]
        palHby = self.options["palHby"]
        witDoer = self.options["witDoer"]
        wesClient = self.options["wesClient"]

        palHab = palHby.makeHab(name="pal", wits=[wesHab.pre], transferable=True)

        assert palHab.pre == "ECF_sIdpuhOhnEw9zV6cq6ZWLKGJbjH052_xiJT7Uh6z"

        witDoer.msgs.append(dict(pre=palHab.pre))
        while not witDoer.cues:
            yield self.tock

        msg = next(wesHab.db.clonePreIter(pre=palHab.pre, version=palHab.kever.serder.pvrsn))


        # Test valid KEL query with 'pre'
        res = wesClient.simulate_get("/query", params={"typ": "kel", "pre": palHab.pre})
        assert res.status_code == 200
        assert res.headers['Content-Type'] == "application/cesr"
        assert bytearray(res.content) == bytearray(msg)

        # Test KEL query without 'pre'
        res = wesClient.simulate_get("/query", params={"typ": "kel"})
        assert res.status_code == 400
        assert res.headers['Content-Type'] == "application/json"
        assert "'pre' query param is required" in res.text

        # Test KEL query with 'sn' parameter
        res = wesClient.simulate_get("/query", params={"typ": "kel", "pre": palHab.pre, "sn": 0})
        assert res.status_code == 200
        assert res.headers['Content-Type'] == "application/cesr"

        # Test KEL query with non-existant 'sn' parameter
        res = wesClient.simulate_get("/query", params={"typ": "kel", "pre": palHab.pre, "sn": 5})
        assert res.status_code == 400
        assert res.headers['Content-Type'] == "application/json"
        assert "non-existant event at seq-num 5" in res.text

        # Test valid TEL query with 'reg'
        res = wesClient.simulate_get("/query", params={"typ": "tel", "reg": "mock_reg"})
        assert res.status_code == 200
        assert res.headers['Content-Type'] == "application/cesr"

        # Test valid TEL query with 'vcid'
        res = wesClient.simulate_get("/query", params={"typ": "tel", "vcid": "mock_vcid"})
        assert res.status_code == 200
        assert res.headers['Content-Type'] == "application/cesr"

        # Test TEL query missing both 'reg' and 'vcid'
        res = wesClient.simulate_get("/query", params={"typ": "tel"})
        assert res.status_code == 400
        assert res.headers['Content-Type'] == "application/json"
        assert "Either 'reg' or 'vcid' query param is required for TEL query" in res.text

        # Test invalid 'typ' parameter
        res = wesClient.simulate_get("/query", params={"typ": "invalid"})
        assert res.status_code == 400
        assert res.headers['Content-Type'] == "application/json"
        assert "unkown query type" in res.text

        return True


class MockServerTls:
    def __init__(self,  certify, keypath, certpath, cafilepath, port):
        pass


class MockHttpServer:
    def __init__(self, host, port, app, servant=None):
        self.servant = servant


def test_createHttpServer(monkeypatch):
    host = "0.0.0.0"
    if platform.system() == "Windows":
        host = "127.0.0.1"
    port = 5632
    app = falcon.App()
    server = createHttpServer(host, port, app)
    assert isinstance(server, http.Server)

    monkeypatch.setattr(hio.core.tcp, 'ServerTls', MockServerTls)
    monkeypatch.setattr(hio.core.http, 'Server', MockHttpServer)

    server = createHttpServer(host, port, app, keypath='keypath', certpath='certpath', cafilepath='cafilepath')

    assert isinstance(server, MockHttpServer)
    assert isinstance(server.servant, MockServerTls)


def test_receipt_end_returns_bytes_for_v1_receipt():
    with openHby(name="receipt-wit", version=Vrsn_1_0) as witHby, \
            openHby(name="receipt-cam", version=Vrsn_1_0) as camHby:
        wit = witHby.makeHab(name="wit", transferable=False, version=Vrsn_1_0, kind=Kinds.json)
        cam = camHby.makeHab(name="cam", transferable=True, wits=[wit.pre],
                             toad=1, icount=1, ncount=1,
                             isith="1", nsith="1", version=Vrsn_1_0, kind=Kinds.json)

        serder, _, _ = cam.getOwnEvent(sn=0)
        msg = cam.msgOwnEvent(sn=0, framed=True, gvrsn=serder.pvrsn)

        ims = bytearray(msg)
        serder = SerderKERI(raw=ims)
        del ims[:serder.size]

        app = falcon.App()
        app.add_route("/receipts", ReceiptEnd(hab=wit))
        client = testing.TestClient(app)

        res = client.simulate_post("/receipts",
                                   body=serder.raw,
                                   headers={
                                       "Content-Type": CESR_CONTENT_TYPE,
                                       CESR_ATTACHMENT_HEADER: bytes(ims).decode("utf-8"),
                                       CESR_DESTINATION_HEADER: wit.pre,
                                   })

        assert res.status_code == 200
        assert isinstance(res.content, bytes)
        rserder = SerderKERI(raw=res.content)
        assert rserder.pvrsn == Vrsn_1_0
        assert rserder.ked["t"] == Ilks.rct


def test_mailbox_query_honors_explicit_v1_kwargs():
    with openHby(name="mailbox-query", version=Vrsn_1_0) as hby:
        hab = hby.makeHab(name="cam", version=Vrsn_1_0, kind=Kinds.json)

        msg = hab.query(pre=hab.pre,
                        src=hab.pre,
                        route="mbx",
                        query=dict(topics={"/receipt": 0}),
                        version=Vrsn_1_0, kind=Kinds.json)

        serder = SerderKERI(raw=msg)
        assert serder.pvrsn == Vrsn_1_0
        assert serder.kind == Kinds.json
        assert serder.ked["q"]["topics"] == {"/receipt": 0}


def test_follow_on_events_honor_explicit_v1_kwargs():
    with openHby(name="v1-follow-ons", version=Vrsn_1_0) as hby:
        hab = hby.makeHab(name="cam", version=Vrsn_1_0, kind=Kinds.json)

        rot = hab.rotate(framed=True, version=Vrsn_1_0, kind=Kinds.json, gvrsn=Vrsn_1_0)
        rserder = SerderKERI(raw=rot)
        assert rserder.pvrsn == Vrsn_1_0
        assert rserder.kind == Kinds.json

        ixn = hab.interact(framed=True, version=Vrsn_1_0, kind=Kinds.json, gvrsn=Vrsn_1_0)
        iserder = SerderKERI(raw=ixn)
        assert iserder.pvrsn == Vrsn_1_0
        assert iserder.kind == Kinds.json


def test_end_role_reply_defaults_to_v2_attachments_for_v1_hab():
    """Omitted gvrsn keeps default (``Version``) attachment framing on a v1 reply body."""
    with openHby(name="v1-end-role", version=Vrsn_1_0) as hby:
        hab = hby.makeHab(name="cam", version=Vrsn_1_0, kind=Kinds.json)

        msg = hab.makeEndRole(eid=hab.pre, role=Roles.mailbox)
        serder = SerderKERI(raw=msg)
        assert serder.pvrsn == Vrsn_1_0
        assert serder.kind == Kinds.json
        atc = bytes(msg[serder.size:])
        assert atc.startswith(b"-C")  # default AttachmentGroup framing
        assert not atc.startswith(b"-V")  # not v1 attachment group

        # Local v1-only parser needs explicit v1 attachments.
        msg_v1 = hab.makeEndRole(eid=hab.pre, role=Roles.mailbox, gvrsn=Vrsn_1_0)
        hab.psr.parse(ims=bytearray(msg_v1))
        loaded = hab.loadEndRole(cid=hab.pre, eid=hab.pre, role=Roles.mailbox,
                                 gvrsn=Vrsn_1_0)
        assert loaded



def test_query_end_reuses_injected_reger():
    """QueryEnd must use an injected reger instead of opening a second one,
    preventing LMDB double-open on the same TEL store.  See #1367.
    """
    from keri.app.indirecting import QueryEnd
    from unittest.mock import MagicMock

    mock_hab = MagicMock()
    mock_reger = MagicMock()

    qe = QueryEnd(hab=mock_hab, reger=mock_reger)
    assert qe.reger is mock_reger



# ---------------------------------------------------------------------------
# W-38 / ADR-010: MailboxDirector and Poller optional diagnostic sinks
# (B2, L2, L3) and owned-Poller propagation at all three creation sites.
# Fake hab/client; the Poller generator is driven by hand; no network.
# ---------------------------------------------------------------------------

import builtins
import sys
import traceback
from collections import deque
from types import SimpleNamespace

from keri.app import indirecting
from keri.app.indirecting import MailboxDirector, Poller
from keri.kering import MissingEntryError

W38_SENTINEL = "ZZ-w38-sentinel"
W38_TYPE_ERROR = "diagnostic must be callable or None"


@pytest.fixture
def w38_scratch(tmp_path, monkeypatch):
    from keri.app import configing, keeping, notifying, storing
    from keri.vdr import eventing as veventing
    for klas in (keeping.Keeper, basing.Baser, veventing.Reger, configing.Configer, notifying.Noter,
                 storing.Mailboxer):
        monkeypatch.setattr(klas, "TempHeadDir", str(tmp_path / "temp"), raising=False)
        monkeypatch.setattr(klas, "HeadDirPath", str(tmp_path / "primary"))
        monkeypatch.setattr(klas, "AltHeadDirPath", str(tmp_path / "alt"))
    (tmp_path / "temp").mkdir()
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    return tmp_path


class W38Sink:
    def __init__(self, raises=None):
        self.calls, self.raises = [], raises

    def __call__(self, *args, **kwa):
        self.calls.append((args, kwa))
        if self.raises is not None:
            raise self.raises

    @property
    def codes(self):
        return [a[0] for a, _ in self.calls]


class W38Poison:
    def __eq__(self, other):
        return False

    __hash__ = object.__hash__

    def __bool__(self):
        return True

    def __str__(self):
        raise AssertionError("selected branch formatted a private value")

    __repr__ = __format__ = __str__


class W38PoisonMissing(MissingEntryError):
    def __str__(self):
        raise AssertionError("selected branch formatted the exception")

    __repr__ = __str__


class W38Tops:
    def __init__(self):
        self.pins = []

    def get(self, keys):
        return None

    def pin(self, keys, val):
        self.pins.append((keys, dict(val.topics)))


def _w38_hab():
    hab = SimpleNamespace(pre="EW38pre", db=SimpleNamespace(tops=W38Tops()))
    hab.query = lambda **kwa: b"{}"
    return hab


def _w38_poller(hab, sink, mode="default"):
    poller = (Poller(hab=hab, witness="BW38wit", topics=["/receipt"]) if mode == "default"
              else Poller(hab=hab, witness="BW38wit", topics=["/receipt"], diagnostic=sink))
    poller.extend = lambda doers: None          # no hio scheduling in a hand-driven generator
    poller.remove = lambda doers: None
    return poller


def _w38_drive(dog, steps):
    for _ in range(steps):
        next(dog)


def _w38_b2(monkeypatch, sink, mode, poison=False):
    raised = []

    def fake(hab, wit):
        exc = W38PoisonMissing() if poison else MissingEntryError(W38_SENTINEL)
        raised.append(exc)
        raise exc
    monkeypatch.setattr(indirecting, "httpClient", fake)
    hab = _w38_hab()
    poller = _w38_poller(hab, sink, mode)
    dog = poller.eventDo(tymth=None, tock=0.0)
    _w38_drive(dog, 3)                      # start + two failed client attempts
    return poller, hab, raised


def _w38_events(monkeypatch, sink, mode, poison=False):
    """L2 (missing a field), L3 (empty id), then one good event."""
    private = W38Poison() if poison else W38_SENTINEL
    client = SimpleNamespace(requests=[], events=deque([dict(id="1", data=private),
                                                         dict(id="", data=private, name="/receipt"),
                                                         dict(id="7", data="ok", name="/receipt")]))
    monkeypatch.setattr(indirecting, "httpClient", lambda hab, wit: (client, object()))
    monkeypatch.setattr(indirecting, "createCESRRequest", lambda msg, client, dest=None: None)
    hab = _w38_hab()
    poller = _w38_poller(hab, sink, mode)
    dog = poller.eventDo(tymth=None, tock=0.0)
    _w38_drive(dog, 4)
    return poller, hab


def _w38_poison_presentation(monkeypatch):
    def poisoned(*a, **k):
        raise AssertionError("selected branch reached legacy presentation")
    monkeypatch.setattr(builtins, "print", poisoned)
    monkeypatch.setattr(indirecting, "traceback", SimpleNamespace(print_exception=poisoned,
                                                                  format_exception=poisoned))
    for name in ("error", "info", "warning", "debug", "exception"):
        monkeypatch.setattr(indirecting.logger, name, poisoned)


def test_w38_poller_b2_default_prints_the_traceback_to_stderr_exactly(monkeypatch, capsys):
    poller, hab, raised = _w38_b2(monkeypatch, None, "default")
    out, err = capsys.readouterr()
    assert len(raised) == 2 and out == ""
    assert err == "".join("".join(traceback.format_exception(e)) for e in raised)
    assert list(poller.msgs) == [] and hab.db.tops.pins == []


@pytest.mark.parametrize("mode", ["recording", "noop", "raising-runtime", "raising-value"])
def test_w38_poller_b2_selected_emits_only_the_code_and_retries(monkeypatch, capsys, mode):
    sink = {"recording": W38Sink(), "noop": (lambda code: None), "raising-runtime": W38Sink(RuntimeError("x")),
            "raising-value": W38Sink(ValueError("x"))}[mode]
    _w38_poison_presentation(monkeypatch)
    poller, hab, raised = _w38_b2(monkeypatch, sink, mode, poison=True)
    assert capsys.readouterr() == ("", "")
    assert len(raised) == 2 and list(poller.msgs) == [] and hab.db.tops.pins == []    # same as default
    if mode != "noop":
        assert sink.calls == [(("poller.client.missing_entry",), {})] * 2


def test_w38_poller_l2_l3_default_log_exactly_and_skip_malformed(monkeypatch, capsys):
    logged = []
    monkeypatch.setattr(indirecting.logger, "error", lambda *a, **k: logged.append((a, k)))
    poller, hab = _w38_events(monkeypatch, None, "default")
    assert logged == [((f"bad mailbox event: {dict(id='1', data=W38_SENTINEL)}",), {}),
                      ((f"bad mailbox event: {dict(id='', data=W38_SENTINEL, name='/receipt')}",), {})]
    assert list(poller.msgs) == [b"ok"] and capsys.readouterr() == ("", "")
    assert hab.db.tops.pins == [(("EW38pre", "BW38wit"), {"/receipt": 7})]


@pytest.mark.parametrize("mode", ["recording", "noop", "raising-runtime", "raising-value"])
def test_w38_poller_l2_l3_selected_emit_codes_and_skip_identically(monkeypatch, capsys, mode):
    sink = {"recording": W38Sink(), "noop": (lambda code: None), "raising-runtime": W38Sink(RuntimeError("x")),
            "raising-value": W38Sink(ValueError("x"))}[mode]
    _w38_poison_presentation(monkeypatch)
    poller, hab = _w38_events(monkeypatch, sink, mode, poison=True)
    assert capsys.readouterr() == ("", "")
    assert list(poller.msgs) == [b"ok"]
    assert hab.db.tops.pins == [(("EW38pre", "BW38wit"), {"/receipt": 7})]     # same as default
    if mode != "noop":
        assert sink.calls == [(("poller.event.malformed",), {}), (("poller.event.malformed",), {})]


@pytest.mark.parametrize("exc", [KeyboardInterrupt, SystemExit, GeneratorExit])
def test_w38_poller_process_control_from_the_sink_stays_visible(monkeypatch, exc):
    with pytest.raises(exc):
        _w38_b2(monkeypatch, W38Sink(exc()), "recording")
    with pytest.raises(exc):
        _w38_events(monkeypatch, W38Sink(exc()), "recording")


class W38PoisonArg:
    def __getattr__(self, name):
        raise AssertionError("constructor touched an argument before validating the sink")


@pytest.mark.parametrize("bad", [0, "x", object()])
def test_w38_poller_and_director_validate_the_sink_first(monkeypatch, bad):
    supers = []
    monkeypatch.setattr(doing.DoDoer, "__init__", lambda self, *a, **k: supers.append(k))
    monkeypatch.setattr(indirecting, "routing", W38PoisonArg())
    for build in (lambda: Poller(W38PoisonArg(), "BW", ["/r"], diagnostic=bad),
                  lambda: MailboxDirector(W38PoisonArg(), ["/r"], diagnostic=bad)):
        with pytest.raises(TypeError) as ex:
            build()
        assert str(ex.value) == W38_TYPE_ERROR
    assert supers == []


def test_w38_the_keyword_is_consumed_before_kwa_reaches_hio(w38_scratch, monkeypatch):
    seen = []
    original = doing.DoDoer.__init__

    def spy(self, *a, **k):
        seen.append((type(self).__name__, sorted(k)))
        return original(self, *a, **k)
    monkeypatch.setattr(doing.DoDoer, "__init__", spy)
    sink = W38Sink()
    poller = Poller(hab=_w38_hab(), witness="BW", topics=["/r"], diagnostic=sink, tock=0.5)
    assert poller.diagnostic is sink and poller.tock == 0.5
    assert Poller(hab=_w38_hab(), witness="BW", topics=["/r"]).diagnostic is None
    with openHby(name="w38-md", salt=Salter(raw=b'w38-mbox-0123456').qb64) as hby:
        md = MailboxDirector(hby=hby, topics=["/r"], diagnostic=sink, tock=0.25)
        assert md.diagnostic is sink and md.tock == 0.25
        assert MailboxDirector(hby=hby, topics=["/r"]).diagnostic is None
    assert all("diagnostic" not in keys for _, keys in seen)
    assert ("Poller", ["doers", "tock"]) in seen and ("MailboxDirector", ["doers", "tock"]) in seen


def test_w38_director_propagates_to_every_owned_poller_and_only_when_selected(w38_scratch, monkeypatch):
    made = []

    class SpyPoller(doing.DoDoer):
        def __init__(self, **kwa):
            made.append(kwa)
            super().__init__(doers=[])
    monkeypatch.setattr(indirecting, "Poller", SpyPoller)
    ends = [(("EW38pre", Roles.mailbox, "EMbx"), SimpleNamespace(allowed=True))]
    hab = SimpleNamespace(pre="EW38pre", kever=SimpleNamespace(wits=["BWit"]),
                          db=SimpleNamespace(ends=SimpleNamespace(getTopItemIter=lambda keys: iter(ends))))
    sink = W38Sink()
    with openHby(name="w38-prop", salt=Salter(raw=b'w38-mbox-0123456').qb64) as hby:
        for diagnostic in (sink, None):
            made.clear()
            md = (MailboxDirector(hby=hby, topics=["/r"], diagnostic=sink) if diagnostic is sink
                  else MailboxDirector(hby=hby, topics=["/r"]))
            md.addPollers(hab)                  # mailbox-end site and witness site
            md.addPoller(hab, "BOther")         # addPoller site
            assert [k["witness"] for k in made] == ["EMbx", "BWit", "BOther"]
            if diagnostic is sink:
                assert all(k.get("diagnostic") is sink for k in made)
            else:
                assert all("diagnostic" not in k for k in made)


def test_w38_director_pollers_are_isolated(monkeypatch, capsys):
    a, b = W38Sink(), W38Sink()

    def fake(hab, wit):
        raise MissingEntryError("x")
    monkeypatch.setattr(indirecting, "httpClient", fake)
    pa, pb, pd = (_w38_poller(_w38_hab(), a, "recording"), _w38_poller(_w38_hab(), b, "recording"),
                  _w38_poller(_w38_hab(), None, "default"))
    _w38_drive(pa.eventDo(tymth=None, tock=0.0), 2)
    _w38_drive(pd.eventDo(tymth=None, tock=0.0), 2)
    _w38_drive(pb.eventDo(tymth=None, tock=0.0), 3)
    assert a.codes == ["poller.client.missing_entry"] and b.codes == ["poller.client.missing_entry"] * 2
    assert capsys.readouterr().err.count("MissingEntryError: x") == 1


# ---------------------------------------------------------------------------
# W-50 (ADR-012 Set W, L-5/L-6/L-8 and LC-DIAG): setupWitness keyword-only
# controls, owner mode, the private socket-tracking server and witness-graph
# diagnostics. Every case runs under w38_scratch (redirected store roots and
# HOME) with disposable loopback ports and synthetic sentinels only.
# ---------------------------------------------------------------------------

import contextlib
import errno
import inspect
import os
import socket

from hio.core.tcp import serving as hserving
from hio.help import ogler as w50ogler

from keri.app import storing as w50storing
from keri.app import oobiing as w50oobiing
from keri.app import forwarding as w50forwarding
from keri.app import directing as w50directing
from keri.app.httping import Clienter as W50Clienter
from keri import vdr as w50vdr
from keri.vdr import eventing as w50ev

W50_INVALID = "invalid witness configuration"
W50_TYPE_ERROR = "diagnostic must be callable or None"
W50_SENTINEL = "ZZ-w50-indirect-sentinel"


class W50Sink(W38Sink):
    pass


class W50Falsey(W38Sink):
    def __bool__(self):
        return False


class W50Hostile:
    """Neither formatted, truth-tested, compared nor called by validation."""

    def __repr__(self):
        raise AssertionError("formatted a rejected object")

    __str__ = __format__ = __repr__

    def __bool__(self):
        raise AssertionError("truth-tested a rejected object")

    def __eq__(self, other):
        raise AssertionError("compared a rejected object")

    __hash__ = object.__hash__


@pytest.fixture
def w50(w38_scratch, unused_tcp_port_factory):
    with contextlib.ExitStack() as stack:
        yield SimpleNamespace(port=unused_tcp_port_factory, stack=stack, tmp=w38_scratch)


def _w50_hby(w50, name="w50", alias="wit", make=True):
    hby = w50.stack.enter_context(openHby(name=name, temp=True, salt=Salter(raw=b"w50-habery-salt0").qb64))
    hab = hby.makeHab(name=alias, transferable=False) if make else None
    return hby, hab


def _w50_stores(w50, hby, alias="wit"):
    reger = w50vdr.Reger(name=alias, db=hby.db, temp=True)
    w50.stack.callback(reger.close, clear=True)
    mbx = w50storing.Mailboxer(name=alias, temp=True)
    w50.stack.callback(mbx.close, clear=True)
    return reger, mbx


def _w50_record(monkeypatch, klas, log, tag=None):
    init = klas.__init__

    def spy(self, *pa, **kwa):
        log.append((tag or type(self).__name__, pa, dict(kwa), self))
        return init(self, *pa, **kwa)
    monkeypatch.setattr(klas, "__init__", spy)


def _w50_close_graph(doers, owned=()):
    """Test cleanup: owned resources in reverse, then eager servers and default stores."""
    for resource in reversed(list(owned)):
        with contextlib.suppress(Exception):
            resource.closeClients() if isinstance(resource, W50Clienter) else resource.close()
    for doer in doers:
        if isinstance(doer, (http.ServerDoer, hserving.ServerDoer)):
            with contextlib.suppress(Exception):
                doer.server.close()
        if isinstance(doer, basing.BaserDoer):
            doer.baser.close(clear=True)
        if isinstance(doer, w50storing.Respondant) and doer.mbx.opened and doer.mbx.temp:
            doer.mbx.close(clear=True)


def _w50_owner(log=None):
    owned = []

    def owner(resource):
        owned.append(resource)
        if log is not None:
            log.append(("own", type(resource).__name__, resource))
    return owner, owned


def _w50_owner_graph(w50, monkeypatch=None, *, sink=None, tcp=True, **extra):
    hby, hab = _w50_hby(w50)
    reger, mbx = _w50_stores(w50, hby)
    owner, owned = _w50_owner()
    httpPort, tcpPort = w50.port(), (w50.port() if tcp else None)
    kw = dict(reger=reger, httpHost="127.0.0.1", tcpHost="127.0.0.1", owner=owner)
    if sink is not None:
        kw["diagnostic"] = sink
    kw.update(extra)
    doers = indirecting.setupWitness(hby=hby, alias="wit", mbx=mbx, tcpPort=tcpPort, httpPort=httpPort, **kw)
    w50.stack.callback(_w50_close_graph, doers, owned)
    return SimpleNamespace(hby=hby, hab=hab, reger=reger, mbx=mbx, owned=owned, doers=doers,
                           httpPort=httpPort, tcpPort=tcpPort)


def _w50_poison(monkeypatch):
    """Poison print and stream writes; return the record of attempts, kept even
    when a surrounding handler swallows the raise."""
    attempts = []

    def poisoned(*a, **k):
        attempts.append(a)
        raise AssertionError("selected branch reached legacy presentation")
    monkeypatch.setattr(builtins, "print", poisoned)
    monkeypatch.setattr(indirecting, "traceback", SimpleNamespace(print_exception=poisoned,
                                                                  format_exception=poisoned))
    return attempts


W50_SIGNATURES = {
    "setupWitness": "(hby, alias='witness', mbx=None, aids=None, tcpPort=5631, httpPort=5632, keypath=None, "
                    "certpath=None, cafilepath=None, *, reger=None, httpHost=None, tcpHost=None, owner=None, "
                    "diagnostic=None, **kwa)",
    "WitnessStart": "(hab, parser, kvy, tvy, rvy, exc, cues=None, replies=None, responses=None, queries=None, "
                    "*, diagnostic=None, **opts)",
    "createHttpServer": "(host, port, app, keypath=None, certpath=None, cafilepath=None)",
}


# ---- T1: ABI and defaults -------------------------------------------------

def test_w50_t1_public_signatures_are_exactly_the_adr012_abi():
    for name, expected in W50_SIGNATURES.items():
        assert str(inspect.signature(getattr(indirecting, name))) == expected, name


def _w50_default_spies(monkeypatch):
    log = []
    for klas in (W50Clienter, w50oobiing.Oobiery, w50forwarding.ForwardHandler, indirecting.WitnessStart,
                 w50directing.Directant, w50ev.Tevery, w50ev.Reger, w50storing.Mailboxer, hserving.Server,
                 http.Server):
        _w50_record(monkeypatch, klas, log, klas.__name__ if klas is not http.Server else "HttpServer")
    made = []
    real = indirecting.createHttpServer

    def spy(*pa, **kwa):
        made.append((pa, kwa))
        return real(*pa, **kwa)
    monkeypatch.setattr(indirecting, "createHttpServer", spy)
    return log, made


@pytest.mark.parametrize("explicitNones", [False, True])
def test_w50_t1_default_graph_is_unchanged(w50, monkeypatch, explicitNones):
    hby, hab = _w50_hby(w50, make=False)
    log, made = _w50_default_spies(monkeypatch)
    httpPort, tcpPort = w50.port(), w50.port()
    calls = []
    makeHab = hby.makeHab

    def makeSpy(**kwa):
        calls.append(dict(kwa))
        return makeHab(**kwa)
    monkeypatch.setattr(hby, "makeHab", makeSpy)
    extra = dict(reger=None, httpHost=None, tcpHost=None, owner=None, diagnostic=None) if explicitNones else {}
    doers = indirecting.setupWitness(hby, "wit", None, None, tcpPort, httpPort, None, None, None,
                                     version=hby.version, **extra)
    w50.stack.callback(_w50_close_graph, doers)
    assert calls == [dict(name="wit", transferable=False, version=hby.version)]     # missing alias created
    hab = hby.habByName("wit")
    assert [type(d).__name__ for d in doers] == ["Directant", "ServerDoer", "BaserDoer", "ServerDoer",
                                                 "Respondant", "WitnessStart", "ReceiptEnd", "Clienter",
                                                 "method"]
    assert isinstance(doers[1], hserving.ServerDoer) and isinstance(doers[3], http.ServerDoer)
    for tag, pa, kwa, _ in log:
        assert "diagnostic" not in kwa, tag                                        # call shape kept
    byTag = {}
    for tag, pa, kwa, obj in log:
        byTag.setdefault(tag, []).append((pa, kwa, obj))
    assert [(pa, kwa) for pa, kwa, _ in byTag["Clienter"]] == [((), {})]
    assert [kwa for _, kwa, _ in byTag["Reger"]] == [dict(name=hab.name, db=hab.db, temp=hby.temp)]
    assert [kwa for _, kwa, _ in byTag["Mailboxer"]] == [dict(name="wit", base=hby.base, temp=hby.temp)]
    assert made == [(("0.0.0.0", httpPort, made[0][0][2], None, None, None), {})]
    tcpServers = [(pa, kwa, o) for pa, kwa, o in byTag["Server"] if type(o) is hserving.Server
                  and kwa.get("port") == tcpPort]
    assert [kwa for _, kwa, _ in tcpServers] == [dict(host="", port=tcpPort)]
    assert type(doers[1].server) is hserving.Server and type(doers[3].server.servant) is hserving.Server
    assert doers[1].server.opened and doers[3].server.servant.opened             # eager binds kept
    assert doers[2].baser is doers[0].verifier.reger is doers[5].tvy.reger
    app = doers[3].server.app
    assert app._error_handlers[Exception] == app._python_error_handler            # Falcon default kept


def test_w50_t1_windows_default_host(w50, monkeypatch):
    hby, hab = _w50_hby(w50)
    log, made = _w50_default_spies(monkeypatch)
    monkeypatch.setattr(indirecting.platform, "system", lambda: "Windows")
    httpPort = w50.port()
    doers = indirecting.setupWitness(hby=hby, alias="wit", tcpPort=None, httpPort=httpPort)
    w50.stack.callback(_w50_close_graph, doers)
    assert made[0][0][:2] == ("127.0.0.1", httpPort)
    assert [type(d).__name__ for d in doers][:2] == ["BaserDoer", "ServerDoer"]


def test_w50_t1_tls_paths_still_reach_create_http_server(w50, monkeypatch):
    hby, hab = _w50_hby(w50)
    seen = []

    class Fake:
        app = None

        def reopen(self):
            return True

        def close(self):
            pass

    def fake(*pa, **kwa):
        seen.append(pa)
        return Fake()
    monkeypatch.setattr(indirecting, "createHttpServer", fake)
    doers = indirecting.setupWitness(hby=hby, alias="wit", tcpPort=None, httpPort=5632,
                                     keypath="k.pem", certpath="c.pem", cafilepath="ca.pem")
    w50.stack.callback(_w50_close_graph, doers)
    assert seen[0][0] == "0.0.0.0" and seen[0][1] == 5632 and seen[0][3:] == ("k.pem", "c.pem", "ca.pem")


@pytest.mark.parametrize("which", ["http", "tcp"])
def test_w50_t1_eager_bind_failure_is_unchanged(w50, which):
    hby, hab = _w50_hby(w50)
    httpPort, tcpPort = w50.port(), w50.port()
    blocker = socket.socket()
    w50.stack.callback(blocker.close)
    blocker.bind(("0.0.0.0", httpPort if which == "http" else tcpPort))
    blocker.listen()
    with pytest.raises(RuntimeError) as ex:
        indirecting.setupWitness(hby=hby, alias="wit", tcpPort=tcpPort, httpPort=httpPort)
    port = httpPort if which == "http" else tcpPort
    assert str(ex.value) == f"cannot create {which} server on port {port}"


def test_w50_t1_default_witness_start_prints_exactly(monkeypatch, capsys):
    hab = SimpleNamespace(inited=True, name="w50wit", pre="Bw50pre")
    start = indirecting.WitnessStart(hab=hab, parser=None, kvy=None, tvy=None, rvy=None, exc=None)
    assert start.diagnostic is None
    gen = start.start(tymth=None)
    next(gen)
    with pytest.raises(StopIteration):
        gen.send(None)
    assert capsys.readouterr().out == "Witness w50wit : Bw50pre\n"


class W50Effects:
    """Constructors and lookups that must not run before validation finishes."""

    def __init__(self, monkeypatch):
        self.hits = []

        def boom(name):
            def hit(*pa, **kwa):
                self.hits.append(name)
                raise AssertionError(f"effect before validation: {name}")
            return hit
        for klas in (W50Clienter, w50oobiing.Oobiery, w50forwarding.ForwardHandler, w50storing.Mailboxer,
                     w50ev.Reger, w50ev.Tevery, hserving.Server, http.Server, indirecting.WitnessStart):
            monkeypatch.setattr(klas, "__init__", boom(klas.__name__))
        monkeypatch.setattr(indirecting, "createHttpServer", boom("createHttpServer"))
        monkeypatch.setattr(indirecting.falcon, "App", boom("App"))


class W50Untouchable:
    def __getattr__(self, name):
        raise AssertionError(f"touched hby.{name} before validation")


W50_NONOWNER_REFUSALS = [
    (dict(diagnostic=0), TypeError, W50_TYPE_ERROR),
    (dict(diagnostic=""), TypeError, W50_TYPE_ERROR),
    (dict(diagnostic="print"), TypeError, W50_TYPE_ERROR),
    (dict(diagnostic=W50Hostile()), TypeError, W50_TYPE_ERROR),
    (dict(diagnostic=0, owner=3, httpHost=4), TypeError, W50_TYPE_ERROR),            # diagnostic first
    (dict(owner=3), TypeError, W50_INVALID),
    (dict(owner="owner"), TypeError, W50_INVALID),
    (dict(owner=W50Hostile()), TypeError, W50_INVALID),
    (dict(httpHost=1), TypeError, W50_INVALID),
    (dict(httpHost=b"127.0.0.1"), TypeError, W50_INVALID),
    (dict(httpHost=W50Hostile()), TypeError, W50_INVALID),
    (dict(tcpHost=1), TypeError, W50_INVALID),
    (dict(httpHost=""), ValueError, W50_INVALID),
    (dict(httpHost="127.0.0.1 "), ValueError, W50_INVALID),
    (dict(httpHost="a\tb"), ValueError, W50_INVALID),
    (dict(httpHost="127.0.0.1\x00"), ValueError, W50_INVALID),
    (dict(tcpHost=""), ValueError, W50_INVALID),
    (dict(tcpHost="\n"), ValueError, W50_INVALID),
    (dict(httpHost=1, keypath="k"), TypeError, W50_INVALID),                         # host type before TLS
    (dict(httpHost="127.0.0.1", keypath="k"), ValueError, W50_INVALID),
    (dict(httpHost="127.0.0.1", certpath="c"), ValueError, W50_INVALID),
    (dict(httpHost="127.0.0.1", cafilepath="ca", keypath="k", certpath="c"), ValueError, W50_INVALID),
    (dict(reger=object()), TypeError, W50_INVALID),
    (dict(reger=W50Hostile()), TypeError, W50_INVALID),
    (dict(reger=W50Hostile(), httpHost="127.0.0.1", keypath="k"), ValueError, W50_INVALID),   # TLS before stores
]


@pytest.mark.parametrize("kwa,etype,text", W50_NONOWNER_REFUSALS)
def test_w50_t1_refusals_precede_every_effect(monkeypatch, kwa, etype, text):
    effects = W50Effects(monkeypatch)
    with pytest.raises(etype) as ex:
        indirecting.setupWitness(W50Untouchable(), alias="wit", **kwa)
    assert type(ex.value) is etype and str(ex.value) == text and effects.hits == []


def test_w50_t1_closed_injected_reger_is_refused_before_effects(w50, monkeypatch):
    hby, hab = _w50_hby(w50)
    reger = w50vdr.Reger(name="closed", db=hby.db, temp=True)
    reger.close(clear=True)
    W50Effects(monkeypatch)
    with pytest.raises(ValueError) as ex:
        indirecting.setupWitness(W50Untouchable(), alias="wit", reger=reger)
    assert str(ex.value) == W50_INVALID


def _w50_owner_refusals(w50):
    hby, hab = _w50_hby(w50)
    reger, mbx = _w50_stores(w50, hby)
    closedMbx = w50storing.Mailboxer(name="closedmbx", temp=True)
    closedMbx.close(clear=True)
    owner = lambda resource: None
    base = dict(hby=hby, alias="wit", reger=reger, mbx=mbx, owner=owner, httpPort=5632, tcpPort=5631)
    cases = [
        (dict(reger=None), ValueError),
        (dict(mbx=None), ValueError),
        (dict(mbx=object()), TypeError),
        (dict(mbx=W50Hostile()), TypeError),
        (dict(mbx=closedMbx), ValueError),
        (dict(keypath="k"), ValueError),
        (dict(cafilepath="ca"), ValueError),
        (dict(hby=W50Hostile()), TypeError),
        (dict(httpPort=None), ValueError),
        (dict(httpPort=True), TypeError),
        (dict(httpPort="5632"), TypeError),
        (dict(httpPort=5632.0), TypeError),
        (dict(httpPort=0), ValueError),
        (dict(httpPort=65536), ValueError),
        (dict(tcpPort=False), TypeError),
        (dict(tcpPort=-1), ValueError),
        (dict(tcpPort=5632), ValueError),                                       # not distinct
    ]
    return hby, base, cases


def test_w50_t1_owner_prerequisites_are_refused_before_lookup_or_effects(w50, monkeypatch):
    hby, base, cases = _w50_owner_refusals(w50)
    lookups = []
    monkeypatch.setattr(hby, "habByName", lambda *a, **k: lookups.append("habByName"))
    monkeypatch.setattr(hby, "makeHab", lambda *a, **k: lookups.append("makeHab"))
    effects = W50Effects(monkeypatch)
    for change, etype in cases:
        kwa = dict(base, **change)
        with pytest.raises(etype) as ex:
            indirecting.setupWitness(**kwa)
        assert type(ex.value) is etype and str(ex.value) == W50_INVALID, change
    assert lookups == [] and effects.hits == []


@pytest.mark.parametrize("state", ["uninited", "ks", "db"])
def test_w50_t1_owner_mode_requires_an_initialized_open_habery(w50, monkeypatch, state):
    hby, base, _ = _w50_owner_refusals(w50)
    if state == "uninited":
        monkeypatch.setattr(hby, "inited", False)
    else:
        store = getattr(hby, state)
        monkeypatch.setattr(store, "opened", False)
    W50Effects(monkeypatch)
    with pytest.raises(ValueError) as ex:
        indirecting.setupWitness(**base)
    assert str(ex.value) == W50_INVALID


def test_w50_t1_owner_mode_missing_alias_never_creates_one(w50, monkeypatch):
    hby, base, _ = _w50_owner_refusals(w50)
    made = []
    monkeypatch.setattr(hby, "makeHab", lambda *a, **k: made.append(k))
    effects = W50Effects(monkeypatch)
    with pytest.raises(ValueError) as ex:
        indirecting.setupWitness(**dict(base, alias="absent"))
    assert str(ex.value) == "witness alias not found" and made == [] and effects.hits == []


def test_w50_t1_new_keywords_never_reach_kwa(w50, monkeypatch):
    hby, hab = _w50_hby(w50, make=False)
    calls = []
    monkeypatch.setattr(hby, "makeHab", lambda **kwa: calls.append(kwa) or (_ for _ in ()).throw(
        RuntimeError("w50-stop")))
    with pytest.raises(RuntimeError):
        indirecting.setupWitness(hby=hby, alias="wit", httpHost="127.0.0.1", tcpHost="127.0.0.1",
                                 diagnostic=W50Sink(), algo="w50-legacy")
    assert calls == [dict(name="wit", transferable=False, algo="w50-legacy")]


# ---- T5: composition --------------------------------------------------------

def _w50_route(app, path):
    return app._router.find(path)[0]


def test_w50_t5_injected_reger_is_borrowed_by_identity_everywhere(w50, monkeypatch):
    hby, hab = _w50_hby(w50)
    reger, mbx = _w50_stores(w50, hby)
    log = []
    _w50_record(monkeypatch, w50ev.Reger, log)
    httpPort, tcpPort = w50.port(), w50.port()
    doers = indirecting.setupWitness(hby=hby, alias="wit", mbx=mbx, tcpPort=tcpPort, httpPort=httpPort,
                                     reger=reger)
    w50.stack.callback(_w50_close_graph, doers)
    assert log == []                                                   # no Reger constructed
    assert not [d for d in doers if isinstance(d, basing.BaserDoer)]   # no regDoer
    assert [type(d).__name__ for d in doers] == ["Directant", "ServerDoer", "ServerDoer", "Respondant",
                                                 "WitnessStart", "ReceiptEnd", "Clienter", "method"]
    directant, witStart, httpDoer = doers[0], doers[4], doers[2]
    assert directant.verifier.reger is reger and witStart.tvy.reger is reger
    assert _w50_route(httpDoer.server.app, "/query").reger is reger
    assert doers[1].server.opened and httpDoer.server.servant.opened   # injection alone keeps eager binds
    doist = doing.Doist(tock=0.03125, real=True, limit=0.25, doers=doers)
    doist.do()
    assert reger.opened and reger.env is not None and mbx.opened      # borrowed stores never closed


def test_w50_t5_owner_mode_registers_in_construction_order_without_binding(w50, monkeypatch):
    hby, hab = _w50_hby(w50)
    reger, mbx = _w50_stores(w50, hby)
    log = []
    for klas in (W50Clienter, w50oobiing.Oobiery, hserving.Server, http.Server, w50directing.Directant,
                 w50ev.Reger, w50storing.Mailboxer):
        _w50_record(monkeypatch, klas, log, "HttpServer" if klas is http.Server else None)
    made, binds = [], []
    monkeypatch.setattr(hby, "makeHab", lambda *a, **k: made.append(k))
    reopen = hserving.Server.reopen
    monkeypatch.setattr(hserving.Server, "reopen", lambda self, **kwa: binds.append(self) or reopen(self))
    owner, owned = _w50_owner(log)
    httpPort, tcpPort = w50.port(), w50.port()
    doers = indirecting.setupWitness(hby=hby, alias="wit", mbx=mbx, tcpPort=tcpPort, httpPort=httpPort,
                                     reger=reger, httpHost="127.0.0.1", tcpHost="127.0.0.1", owner=owner)
    w50.stack.callback(_w50_close_graph, doers, owned)
    tags = [(e[0], e[1]) if e[0] == "own" else (e[0],) for e in log]
    clienter, servant, wrapper, tcp = owned
    assert [type(o) for o in owned] == [W50Clienter, indirecting._TrackingServer, http.Server,
                                        indirecting._TrackingServer]
    assert tags == [("Clienter",), ("own", "Clienter"), ("Oobiery",), ("_TrackingServer",),
                    ("own", "_TrackingServer"), ("HttpServer",), ("own", "Server"),
                    ("_TrackingServer",), ("own", "_TrackingServer"), ("Directant",)]
    assert wrapper.servant is servant and doers[0].server is tcp and doers[2].server is wrapper
    assert doers[6] is clienter and made == [] and binds == []
    assert servant.ss is None and tcp.ss is None and not servant.opened and not tcp.opened
    assert [type(d).__name__ for d in doers] == ["Directant", "ServerDoer", "ServerDoer", "Respondant",
                                                 "WitnessStart", "ReceiptEnd", "Clienter", "method"]


def test_w50_t5_owner_servant_matches_the_default_servant(w50):
    g = _w50_owner_graph(w50)
    servant = g.owned[1]
    reference = http.Server(host="127.0.0.1", port=g.httpPort, app=falcon.App()).servant
    for attr in ("ha", "eha", "bs", "bl", "tymeout", "wl", "opened", "ss"):
        assert getattr(servant, attr) == getattr(reference, attr), attr
    assert g.owned[2].scheme == "http" and not g.owned[2].secured
    assert g.owned[3].ha == ("127.0.0.1", g.tcpPort)


def test_w50_t5_entry_binds_each_listener_once_on_distinct_loopback_ports(w50, monkeypatch):
    g = _w50_owner_graph(w50)
    binds = []
    reopen = hserving.Server.reopen
    monkeypatch.setattr(hserving.Server, "reopen", lambda self, **kwa: binds.append(self) or reopen(self))
    doist = doing.Doist(tock=0.03125, real=True, limit=1.0, doers=g.doers)
    doist.enter()
    try:
        servant, tcp = g.owned[1], g.owned[3]
        assert binds == [tcp, servant] or binds == [servant, tcp]
        assert servant.opened and tcp.opened
        assert servant.ss.getsockname() == ("127.0.0.1", g.httpPort)
        assert tcp.ss.getsockname() == ("127.0.0.1", g.tcpPort) and g.httpPort != g.tcpPort
        for port in (g.httpPort, g.tcpPort):
            socket.create_connection(("127.0.0.1", port), timeout=2).close()
    finally:
        doist.exit()


def test_w50_t5_false_second_bind_is_never_ready(w50):
    g = _w50_owner_graph(w50)
    blocker = socket.socket()
    w50.stack.callback(blocker.close)
    blocker.bind(("127.0.0.1", g.httpPort))
    blocker.listen()
    doist = doing.Doist(tock=0.03125, real=True, limit=1.0, doers=g.doers)
    doist.enter()                                  # HIO discards the false reopen result
    try:
        assert not g.owned[1].opened and g.owned[1].ss is None      # caller must check: never ready
    finally:
        doist.exit()


def test_w50_t5_raising_bind_surfaces_from_entry(w50, monkeypatch):
    g = _w50_owner_graph(w50)

    def boom(self, **kwa):
        raise OSError(errno.EADDRINUSE, "w50")
    monkeypatch.setattr(indirecting._TrackingServer, "reopen", boom)
    doist = doing.Doist(tock=0.03125, real=True, limit=1.0, doers=g.doers)
    with pytest.raises(OSError):
        doist.enter()
    doist.exit()
    assert not g.owned[1].opened and not g.owned[3].opened


def test_w50_t5_owner_mode_tcp_disabled_and_platform_hosts(w50, monkeypatch):
    g = _w50_owner_graph(w50, tcp=False, httpHost=None, tcpHost="127.0.0.1")
    assert [type(o) for o in g.owned] == [W50Clienter, indirecting._TrackingServer, http.Server]
    assert g.owned[1].ha == ("0.0.0.0", g.httpPort)
    assert [type(d).__name__ for d in g.doers][:2] == ["ServerDoer", "Respondant"]
    monkeypatch.setattr(indirecting.platform, "system", lambda: "Windows")
    w = _w50_owner_graph(w50, tcpHost=None, httpHost=None)
    assert w.owned[1].ha == ("127.0.0.1", w.httpPort) and w.owned[3].ha == ("", w.tcpPort)


def test_w50_t5_run_and_stop_never_close_borrowed_stores(w50):
    g = _w50_owner_graph(w50)
    assert g.doers[4].tvy.reger is g.reger and g.doers[3].mbx is g.mbx
    assert not [d for d in g.doers if isinstance(d, basing.BaserDoer)]
    doist = doing.Doist(tock=0.03125, real=True, limit=0.5, doers=g.doers)
    doist.do()
    assert g.reger.opened and g.mbx.opened and g.hby.db.opened and g.hby.ks.opened
    assert g.reger.env is not None and g.mbx.env is not None


# ---- T6: partial graph and custody ------------------------------------------

@pytest.mark.parametrize("index", [0, 1, 2, 3])
@pytest.mark.parametrize("exc", [RuntimeError("w50-own"), KeyboardInterrupt()])
def test_w50_t6_failed_registration_closes_only_that_resource(w50, monkeypatch, index, exc):
    hby, hab = _w50_hby(w50)
    reger, mbx = _w50_stores(w50, hby)
    closes, built = [], []
    monkeypatch.setattr(W50Clienter, "closeClients", lambda self: closes.append(("closeClients", self)))
    close = indirecting._TrackingServer.close
    monkeypatch.setattr(indirecting._TrackingServer, "close", lambda self: closes.append(("close", self)) or
                        close(self))
    hclose = http.Server.close
    monkeypatch.setattr(http.Server, "close", lambda self: closes.append(("close", self)) or hclose(self))
    _w50_record(monkeypatch, hserving.Server, built)
    _w50_record(monkeypatch, http.Server, built, "HttpServer")
    _w50_record(monkeypatch, w50directing.Directant, built)
    owned = []

    def owner(resource):
        owned.append(resource)
        if len(owned) == index + 1:
            raise exc
    w50.stack.callback(_w50_close_graph, [], owned)
    with pytest.raises(type(exc)) as ex:
        indirecting.setupWitness(hby=hby, alias="wit", mbx=mbx, tcpPort=w50.port(), httpPort=w50.port(),
                                 reger=reger, httpHost="127.0.0.1", tcpHost="127.0.0.1", owner=owner)
    assert ex.value is exc and len(owned) == index + 1
    failed = owned[index]
    assert closes[0] == ("closeClients" if index == 0 else "close", failed)
    if index == 2:                                  # HIO's wrapper close also closes its servant
        assert [c[1] for c in closes] == [failed, owned[1]]
    else:
        assert len(closes) == 1                     # earlier registrations stay with the caller
    assert len([b for b in built if b[0] in ("_TrackingServer", "HttpServer")]) == index   # nothing later
    assert not [b for b in built if b[0] == "Directant"]


def test_w50_t6_cleanup_failure_is_kept_as_context_of_the_registration_failure(w50, monkeypatch):
    hby, hab = _w50_hby(w50)
    reger, mbx = _w50_stores(w50, hby)
    cleanup = OSError("w50-cleanup")

    def failing(self):
        raise cleanup
    monkeypatch.setattr(indirecting._TrackingServer, "close", failing)
    primary = RuntimeError("w50-register")
    owned = []

    def owner(resource):
        owned.append(resource)
        if len(owned) == 2:
            raise primary
    with pytest.raises(RuntimeError) as ex:
        indirecting.setupWitness(hby=hby, alias="wit", mbx=mbx, tcpPort=None, httpPort=w50.port(),
                                 reger=reger, httpHost="127.0.0.1", owner=owner)
    assert ex.value is primary
    chain, seen = [], ex.value.__context__
    while seen is not None and len(chain) < 10:
        chain.append(seen)
        seen = seen.__context__
    assert cleanup in chain


def test_w50_t6_wrapper_construction_failure_leaves_the_servant_with_the_caller(w50, monkeypatch):
    hby, hab = _w50_hby(w50)
    reger, mbx = _w50_stores(w50, hby)
    boom = RuntimeError("w50-wrapper")

    def failing(self, *pa, **kwa):
        raise boom
    monkeypatch.setattr(http.Server, "__init__", failing)
    owner, owned = _w50_owner()
    w50.stack.callback(_w50_close_graph, [], owned)
    with pytest.raises(RuntimeError) as ex:
        indirecting.setupWitness(hby=hby, alias="wit", mbx=mbx, tcpPort=w50.port(), httpPort=w50.port(),
                                 reger=reger, httpHost="127.0.0.1", tcpHost="127.0.0.1", owner=owner)
    assert ex.value is boom
    assert [type(o) for o in owned] == [W50Clienter, indirecting._TrackingServer]


def _w50_listen(w50):
    port = w50.port()
    server = indirecting._TrackingServer(host="127.0.0.1", port=port)
    assert server.reopen()
    w50.stack.callback(server.close)
    return server, port


def _w50_dial(w50, port, count=1):
    socks = []
    for _ in range(count):
        s = socket.create_connection(("127.0.0.1", port), timeout=2)
        w50.stack.callback(s.close)
        socks.append(s)
    return socks


def _w50_settle(fn, until, tries=200):
    for _ in range(tries):
        fn()
        if until():
            return True
        time.sleep(0.005)
    return False


def test_w50_t6_queued_accepted_sockets_close_with_the_server(w50):
    server, port = _w50_listen(w50)
    _w50_dial(w50, port, 2)
    assert _w50_settle(server.serviceAccepts, lambda: len(server.axes) == 2)
    queued = [cs for cs, _ in server.axes]
    listener = server.ss
    server.close()
    assert all(cs.fileno() == -1 for cs in queued) and listener.fileno() == -1
    assert not server.axes and server.ss is None and not server.opened
    server.close()                                                  # repeated close is safe


def test_w50_t6_failed_tracking_closes_the_accepted_socket_locally(w50, monkeypatch):
    server, port = _w50_listen(w50)
    _w50_dial(w50, port)
    accepted = []
    real = hserving.Acceptor.accept

    def spy(self):
        cs, ca = real(self)
        if cs is not None:
            accepted.append(cs)
        return cs, ca
    monkeypatch.setattr(hserving.Acceptor, "accept", spy)

    class Refuse(dict):
        def __setitem__(self, key, value):
            raise MemoryError("w50-track")
    server._tracked = Refuse()
    with pytest.raises(MemoryError):
        _w50_settle(server.serviceAccepts, lambda: bool(accepted))
    assert accepted and accepted[0].fileno() == -1 and not server.axes


def test_w50_t6_popped_socket_with_a_malformed_address_is_still_closed(w50, monkeypatch):
    server, port = _w50_listen(w50)
    _w50_dial(w50, port)
    assert _w50_settle(server.serviceAccepts, lambda: len(server.axes) == 1)
    cs = server.axes[0][0]
    good = server.eha
    server.eha = (good[0], good[1] + 1)                      # HIO raises after popping the socket
    with pytest.raises(ValueError):
        server.serviceAxes()
    assert not server.axes and not server.ixes and cs.fileno() != -1   # custody retained, not leaked
    server.eha = good
    server.serviceAxes()                                     # next successful service prunes it
    assert cs.fileno() == -1


def test_w50_t6_remoter_construction_failure_socket_is_closed_by_close(w50, monkeypatch):
    server, port = _w50_listen(w50)
    _w50_dial(w50, port)
    assert _w50_settle(server.serviceAccepts, lambda: len(server.axes) == 1)
    cs = server.axes[0][0]

    def boom(**kwa):
        raise RuntimeError("w50-remoter")
    monkeypatch.setattr(hserving, "Remoter", boom)
    with pytest.raises(RuntimeError):
        server.serviceAxes()
    assert cs.fileno() != -1
    server.close()
    assert cs.fileno() == -1


def test_w50_t6_replaced_connection_socket_is_closed_not_only_shut_down(w50):
    server, port = _w50_listen(w50)
    _w50_dial(w50, port)
    assert _w50_settle(server.serviceAxes, lambda: len(server.ixes) == 1)
    (ca1, old), = server.ixes.items()
    oldcs = old.cs
    _w50_dial(w50, port)
    assert _w50_settle(server.serviceAccepts, lambda: len(server.axes) == 1)
    ca2 = server.axes[0][1]
    server.ixes[ca2] = server.ixes.pop(ca1)                  # make the next remoter replace it
    server.serviceAxes()
    assert server.ixes[ca2] is not old and oldcs.fileno() == -1


def test_w50_t6_parent_close_failure_still_closes_every_socket(w50, monkeypatch):
    server, port = _w50_listen(w50)
    _w50_dial(w50, port, 2)
    assert _w50_settle(server.serviceAxes, lambda: len(server.ixes) == 2)
    _w50_dial(w50, port)
    assert _w50_settle(server.serviceAccepts, lambda: len(server.axes) == 1)
    socks = [ix.cs for ix in server.ixes.values()] + [cs for cs, _ in server.axes]
    listener = server.ss
    boom = OSError("w50-parent")

    def failing(self):
        raise boom
    with monkeypatch.context() as m:
        m.setattr(hserving.Server, "close", failing)
        with pytest.raises(OSError) as ex:
            server.close()
    assert ex.value is boom
    assert socks and all(s.fileno() == -1 for s in socks) and listener.fileno() == -1


def test_w50_t6_sibling_close_failure_keeps_the_failed_handle_and_reports_it(w50):
    server, port = _w50_listen(w50)
    _w50_dial(w50, port)
    assert _w50_settle(server.serviceAccepts, lambda: len(server.axes) == 1)
    real = server.axes[0][0]
    boom = OSError("w50-sibling")

    class Stuck:
        attempts = 0

        def fileno(self):
            return 4242

        def close(self):
            Stuck.attempts += 1
            raise boom

        def shutdown(self, how):
            pass
    stuck = Stuck()
    server.axes.append((stuck, ("127.0.0.1", 1)))
    with pytest.raises(OSError) as ex:
        server.close()
    assert ex.value is boom and real.fileno() == -1 and Stuck.attempts == 1
    assert [cs for cs, _ in server.axes] == [stuck]                   # failed handle retained
    with pytest.raises(OSError):
        server.close()
    assert Stuck.attempts == 2
    server.axes.clear()
    server.close()


def test_w50_t6_tracking_is_by_identity_so_a_reused_fd_is_never_closed(w50):
    server, port = _w50_listen(w50)
    _w50_dial(w50, port)
    assert _w50_settle(server.serviceAxes, lambda: len(server.ixes) == 1)
    (ca, rm), = server.ixes.items()
    fd = rm.cs.fileno()
    server.removeIx(ca)                                       # closes the remoter socket, frees its fd
    other = socket.socket()
    w50.stack.callback(other.close)
    if other.fileno() != fd:                                  # force the same number when the OS did not
        os.dup2(other.fileno(), fd)
        other.close()
        other = socket.socket(fileno=fd)
        w50.stack.callback(other.close)
    server.serviceAxes()
    assert other.fileno() == fd                               # untracked newcomer left alone


def _w50_fds():
    return len(os.listdir("/dev/fd"))


def test_w50_t6_descriptors_return_to_baseline_under_churn(w50):
    server, port = _w50_listen(w50)
    base = _w50_fds()
    for _ in range(25):
        peer, = _w50_dial(w50, port)
        _w50_settle(server.serviceAxes, lambda: len(server.ixes) == 1)
        for ca in list(server.ixes):
            server.removeIx(ca)
        peer.close()
        server.serviceAxes()
    _w50_dial(w50, port, 3)
    _w50_settle(server.serviceAccepts, lambda: len(server.axes) == 3)
    server.close()
    assert _w50_fds() <= base + 3                             # only the three still-open client ends


def test_w50_t6_residual_hio_exit_chain_stops_at_a_failing_sibling(w50):
    """R-Q2-2 residual: a raising exit stops HIO's chain; owner closes still run."""
    g = _w50_owner_graph(w50)

    class Raiser(doing.Doer):
        def exit(self):
            raise RuntimeError("w50-exit")
    doist = doing.Doist(tock=0.03125, real=True, limit=1.0, doers=g.doers + [Raiser()])
    doist.enter()
    assert g.owned[1].opened and g.owned[3].opened
    with pytest.raises(RuntimeError):
        doist.exit()                                # last entered exits first and stops the chain
    assert g.owned[1].opened and g.owned[3].opened  # residual: siblings never exited
    for resource in reversed(g.owned):
        resource.closeClients() if isinstance(resource, W50Clienter) else resource.close()
    assert not g.owned[1].opened and not g.owned[3].opened and g.owned[1].ss is None


# ---- T7: propagation -----------------------------------------------------------

def test_w50_t7_selected_sink_reaches_every_named_consumer_and_only_when_selected(w50, monkeypatch):
    log = []
    for klas in (W50Clienter, w50oobiing.Oobiery, w50forwarding.ForwardHandler, indirecting.WitnessStart,
                 w50directing.Directant, w50ev.Tevery):
        _w50_record(monkeypatch, klas, log)
    sink = W50Sink()
    g = _w50_owner_graph(w50, sink=sink)
    byTag = {}
    for tag, pa, kwa, obj in log:
        byTag.setdefault(tag, []).append((kwa, obj))
    for tag in ("Clienter", "Oobiery", "ForwardHandler", "WitnessStart", "Directant"):
        assert [kwa.get("diagnostic") for kwa, _ in byTag[tag]] == [sink], tag
        assert byTag[tag][0][1].diagnostic is sink, tag
    httpTevery, verifierTevery = g.doers[4].tvy, g.doers[0].verifier.tvy
    assert {id(o): kwa.get("diagnostic") for kwa, o in byTag["Tevery"]} == {id(httpTevery): sink,
                                                                           id(verifierTevery): None}
    assert "diagnostic" not in [kwa for kwa, o in byTag["Tevery"] if o is verifierTevery][0]
    assert verifierTevery.diagnostic is None             # Verifier-owned, outside Set W: never configured
    clienter = g.owned[0]
    assert byTag["Oobiery"][0][1].clienter is clienter and clienter.diagnostic is sink
    assert g.doers[4].tvy.diagnostic is sink and g.doers[0].diagnostic is sink
    exc = g.doers[4].exc
    assert [h.diagnostic for h in exc.routes.values() if isinstance(h, w50forwarding.ForwardHandler)] == [sink]
    assert g.doers[0].exchanger is None                                  # TCP Exchanger stays absent
    assert sink.calls == []


def test_w50_t7_selected_graph_run_is_quiet_and_counts_naturally(w50, monkeypatch, capsys):
    sink = W50Sink()
    g = _w50_owner_graph(w50, sink=sink)
    _w38_poison_presentation(monkeypatch)
    attempts = _w50_poison(monkeypatch)
    doist = doing.Doist(tock=0.03125, real=True, limit=3.0, doers=g.doers)
    doist.enter()
    clients = []
    try:
        for _ in range(8):
            doist.recur()
        assert sink.codes == ["witness.start.initialized"]
        directant = g.doers[0]
        for _ in range(2):                                       # two TCP connections after start
            clients.append(socket.create_connection(("127.0.0.1", g.tcpPort), timeout=2))
        for _ in range(200):
            doist.recur()
            if len(directant.rants) == 2:
                break
        rants = list(directant.rants.values())
        assert len(rants) == 2
        for rant in rants:
            assert rant.diagnostic is sink and rant.tevery.diagnostic is sink and rant.exchanger is None
            assert rant.tevery.reger is g.reger
    finally:
        for c in clients:
            c.close()
        doist.exit()
    assert sink.codes == ["witness.start.initialized"] and capsys.readouterr() == ("", "") and attempts == []


def test_w50_t7_default_graph_stores_no_sink(w50):
    hby, hab = _w50_hby(w50)
    reger, mbx = _w50_stores(w50, hby)
    owner, owned = _w50_owner()
    doers = indirecting.setupWitness(hby=hby, alias="wit", mbx=mbx, tcpPort=w50.port(), httpPort=w50.port(),
                                     reger=reger, httpHost="127.0.0.1", tcpHost="127.0.0.1", owner=owner)
    w50.stack.callback(_w50_close_graph, doers, owned)
    assert owned[0].diagnostic is None and doers[0].diagnostic is None and doers[4].diagnostic is None
    assert doers[4].tvy.diagnostic is None


@pytest.mark.parametrize("exc", [KeyboardInterrupt(), SystemExit(3), GeneratorExit()])
def test_w50_t7_witness_start_process_control_stays_visible(exc):
    hab = SimpleNamespace(inited=True, name="w50wit", pre="Bw50pre")
    start = indirecting.WitnessStart(hab=hab, parser=None, kvy=None, tvy=None, rvy=None, exc=None,
                                     diagnostic=W50Sink(raises=exc))
    gen = start.start(tymth=None)
    next(gen)
    with pytest.raises(type(exc)):
        gen.send(None)


@pytest.mark.parametrize("mode", ["recording", "falsey", "noop", "raising"])
def test_w50_t7_witness_start_selected_emits_once_after_the_wait(monkeypatch, capsys, mode):
    sink = {"recording": W50Sink(), "falsey": W50Falsey(), "noop": (lambda code: None),
            "raising": W50Sink(raises=RuntimeError(W50_SENTINEL))}[mode]
    hab = SimpleNamespace(inited=False, name=W50_SENTINEL, pre=W50_SENTINEL)
    start = indirecting.WitnessStart(hab=hab, parser=None, kvy=None, tvy=None, rvy=None, exc=None,
                                     diagnostic=sink)
    attempts = _w50_poison(monkeypatch)
    gen = start.start(tymth=None)
    next(gen)
    gen.send(None)
    gen.send(None)
    if mode != "noop":
        assert sink.calls == []                                   # still waiting, no readiness claim
    hab.inited = True
    with pytest.raises(StopIteration):
        gen.send(None)
    if mode != "noop":
        assert sink.calls == [(("witness.start.initialized",), {})]
    assert capsys.readouterr() == ("", "") and attempts == []


@pytest.mark.parametrize("bad", [0, "", "print", W50Hostile()])
def test_w50_t7_witness_start_validates_the_sink_first(monkeypatch, bad):
    monkeypatch.setattr(doing.DoDoer, "__init__", lambda *a, **k: (_ for _ in ()).throw(AssertionError("hio")))
    monkeypatch.setattr(indirecting.decking, "Deck", lambda *a, **k: (_ for _ in ()).throw(AssertionError("deck")))
    with pytest.raises(TypeError) as ex:
        indirecting.WitnessStart(hab=None, parser=None, kvy=None, tvy=None, rvy=None, exc=None, diagnostic=bad)
    assert str(ex.value) == W50_TYPE_ERROR


@pytest.mark.parametrize("selected", [False, True])
def test_w50_t7_parser_and_receipt_outcomes_are_the_same_in_both_modes(w50, monkeypatch, capsys, selected):
    sink = W50Sink() if selected else None
    g = _w50_owner_graph(w50, sink=sink, tcp=False)
    witStart, receiptEnd = g.doers[2], g.doers[3]
    assert isinstance(witStart, indirecting.WitnessStart)
    with openHab(name="w50ctl", salt=b"w50-control-salt", temp=True) as (chby, chab):
        kel = chab.replay()
        pre = chab.pre
    attempts = _w50_poison(monkeypatch) if selected else []   # loggers are a separate residual (T8)
    doist = doing.Doist(tock=0.03125, real=True, limit=2.0, doers=g.doers)
    doist.enter()
    try:
        witStart.parser.ims.extend(kel)
        for _ in range(40):
            doist.recur()
            if pre in g.hby.kevers:
                break
    finally:
        doist.exit()
    out = capsys.readouterr()
    assert pre in g.hby.kevers and g.hby.kevers[pre].sn == 0 and not witStart.parser.ims
    cues = list(receiptEnd.outbound)
    assert [(c["kin"], c["serder"].pre, c["serder"].sn) for c in cues] == [("receipt", pre, 0)]
    if selected:
        assert out == ("", "") and sink.codes == ["witness.start.initialized"] and attempts == []
    else:
        assert out.out == f"Witness wit : {g.hab.pre}\n"


# ---- T8: WSGI boundary ----------------------------------------------------------

class W50Boom:
    def on_get(self, req, resp):
        raise RuntimeError(W50_SENTINEL)


class W50NotFound:
    def on_get(self, req, resp):
        raise falcon.HTTPNotFound(title="w50 not found")


class W50Status:
    def on_get(self, req, resp):
        raise falcon.HTTPStatus(falcon.HTTP_204)


def _w50_app(w50, sink):
    g = _w50_owner_graph(w50, sink=sink)
    app = g.owned[2].app
    app.add_route("/w50boom", W50Boom())
    app.add_route("/w50missing", W50NotFound())
    app.add_route("/w50status", W50Status())
    return testing.TestClient(app)


def test_w50_t8_selected_generic_exception_yields_one_code_and_a_sanitized_500(w50, monkeypatch):
    sink = W50Sink()
    client = _w50_app(w50, sink)
    monkeypatch.setattr(falcon.Request, "log_error", lambda *a, **k: (_ for _ in ()).throw(
        AssertionError("log_error")))
    resp = client.simulate_get(f"/w50boom?q={W50_SENTINEL}")
    assert resp.status_code == 500 and W50_SENTINEL not in resp.text
    assert sink.calls == [(("witness.http.unhandled",), {})]
    assert client.simulate_get("/w50missing").status_code == 404
    assert client.simulate_get("/w50status").status_code == 204
    assert len(sink.calls) == 1                                    # HTTPError/HTTPStatus keep normal routing


def test_w50_t8_raising_sink_still_yields_the_sanitized_500(w50):
    sink = W50Sink(raises=RuntimeError("w50-sink"))
    client = _w50_app(w50, sink)
    resp = client.simulate_get("/w50boom")
    assert resp.status_code == 500 and W50_SENTINEL not in resp.text and len(sink.calls) == 1


def test_w50_t8_default_app_keeps_falcon_logging(w50, monkeypatch):
    client = _w50_app(w50, None)
    logged = []
    monkeypatch.setattr(falcon.Request, "log_error", lambda self, message: logged.append(message))
    resp = client.simulate_get("/w50boom")
    assert resp.status_code == 500 and len(logged) == 1 and W50_SENTINEL in logged[0]


def test_w50_t8_residual_hio_writes_malformed_requests_to_stderr(w50, capsys):
    """Residual (ADR-012 Still blocked): HIO serviceReqs writes peer-triggered
    errors to process stderr even with a selected sink."""
    sink = W50Sink()
    g = _w50_owner_graph(w50, sink=sink, tcp=False)
    doist = doing.Doist(tock=0.03125, real=True, limit=3.0, doers=g.doers)
    doist.enter()
    peer = socket.create_connection(("127.0.0.1", g.httpPort), timeout=2)
    try:
        peer.sendall(b"GET /x HTTP/1.1\r\nHost: a\r\nContent-Length: zz-w50\r\n\r\n")
        for _ in range(40):
            doist.recur()
            time.sleep(0.005)
    finally:
        peer.close()
        doist.exit()
    out, err = capsys.readouterr()
    assert "content-length" in err and sink.codes == ["witness.start.initialized"]


def test_w50_t8_residual_wsgi_errors_and_module_loggers_are_process_wide(w50):
    g = _w50_owner_graph(w50, sink=W50Sink(), tcp=False)
    import sys as w50sys
    wrapper = g.owned[2]

    class Req:
        body, method, path, query, version, length = b"", "GET", "/", "", (1, 1), None
        headers = {}
        remoter = SimpleNamespace(ca=("127.0.0.1", 1))
    environ = wrapper.buildEnviron(Req())
    assert environ["wsgi.errors"] is w50sys.stderr                  # residual: HIO-owned global stream
    assert indirecting.logger is w50ogler.getLogger()                  # residual: shared module logger


# ---- T9: integration ------------------------------------------------------------

def test_w50_t9_library_modules_import_cold_with_keri_cli_poisoned(tmp_path):
    import json as w50json
    import subprocess
    import textwrap
    code = textwrap.dedent(f"""
        import importlib.abc, inspect, json, sys
        class Block(importlib.abc.MetaPathFinder):
            def find_spec(self, name, path=None, target=None):
                if name == "keri.cli" or name.startswith("keri.cli."):
                    raise ImportError("keri.cli is poisoned in this process")
                return None
        sys.meta_path.insert(0, Block())
        from keri.app import indirecting, directing, forwarding, httping
        from keri.vdr import eventing
        sigs = {{n: str(inspect.signature(getattr(indirecting, n))) for n in {sorted(W50_SIGNATURES)!r}}}
        codes = []
        class Hab:
            inited, name, pre = True, "w", "B"
        start = indirecting.WitnessStart(hab=Hab(), parser=None, kvy=None, tvy=None, rvy=None, exc=None,
                                         diagnostic=codes.append)
        gen = start.start(tymth=None); next(gen)
        try:
            gen.send(None)
        except StopIteration:
            pass
        assert hasattr(httping.Clienter, "closeClients") and issubclass(indirecting._TrackingServer,
                                                                        indirecting.serving.Server)
        assert not [m for m in sys.modules if m == "keri.cli" or m.startswith("keri.cli.")]
        import keri
        print(json.dumps(dict(sigs=sigs, codes=codes, keri=keri.__file__)))
    """)
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "PYTHONHOME")}
    real_home = os.path.expanduser("~")
    fallback = [x for x in (env.get("DYLD_FALLBACK_LIBRARY_PATH", ""), real_home + "/lib", "/opt/homebrew/lib",
                            "/usr/local/lib", "/usr/lib") if x]
    import keri
    under_test = os.path.dirname(os.path.dirname(os.path.abspath(keri.__file__)))
    env.update(HOME=str(tmp_path), PYTHONDONTWRITEBYTECODE="1", DYLD_FALLBACK_LIBRARY_PATH=":".join(fallback),
               PYTHONPATH=under_test)
    r = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, cwd=str(tmp_path),
                       env=env, timeout=120, stdin=subprocess.DEVNULL)
    assert r.returncode == 0, r.stderr[-800:]
    data = w50json.loads(r.stdout.strip().splitlines()[-1])
    assert data["keri"] == os.path.join(under_test, "keri", "__init__.py")
    assert data["codes"] == ["witness.start.initialized"] and data["sigs"] == W50_SIGNATURES


def test_w50_t9_set_w_library_modules_have_no_keri_cli_imports():
    import ast
    import keri
    root = os.path.dirname(os.path.abspath(keri.__file__))
    for rel in ("app/indirecting.py", "app/directing.py", "app/forwarding.py", "app/httping.py",
                "vdr/eventing.py"):
        tree = ast.parse(open(os.path.join(root, rel)).read())
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                mod = ("." * node.level) + (node.module or "")
                assert "cli" not in mod.split("."), (rel, mod)
            elif isinstance(node, ast.Import):
                assert not [a for a in node.names if a.name.startswith("keri.cli")], rel


if __name__ == "__main__":
    test_mailbox_iter()
    test_qrymailbox_iter()
    test_wit_query_ends()
