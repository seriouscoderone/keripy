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

if __name__ == "__main__":
    test_mailbox_iter()
    test_qrymailbox_iter()
    test_wit_query_ends()
