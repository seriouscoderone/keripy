# -*- encoding: utf-8 -*-
"""
tests.peer.httping module

"""

import falcon
import pytest
from falcon.testing import helpers

from keri.app import (openHab, parseCesrHttpRequest,
                      createCESRRequest, streamCESRRequests,
                      CESR_CONTENT_TYPE)
from keri.kering import Ilks, Vrsn_1_0, Vrsn_2_0, Kinds
from keri.core import Kevery, Parser, SerderKERI
from keri.vdr import Regery, Tevery, Verifier



def test_parse_cesr_request():
    req = helpers.create_req()
    with pytest.raises(falcon.HTTPError):
        parseCesrHttpRequest(req=req)

    req = helpers.create_req(headers=dict(
        Content_Type=CESR_CONTENT_TYPE,
    ))
    with pytest.raises(falcon.HTTPError):
        parseCesrHttpRequest(req=req)

    req = helpers.create_req(headers=dict(
        Content_Type=CESR_CONTENT_TYPE,
        CESR_DATE_HEADER="2021-06-27T21:26:21.233257+00:00",
    ))
    with pytest.raises(falcon.HTTPError):
        parseCesrHttpRequest(req=req)

    req = helpers.create_req(
        headers=dict(
            Content_Type=CESR_CONTENT_TYPE,
            CESR_DATE="2021-06-27T21:26:21.233257+00:00",
        ),
        body='{}',
    )
    with pytest.raises(falcon.HTTPError):
        parseCesrHttpRequest(req=req)

    req = helpers.create_req(
        path="/credential/issue",
        headers=dict(
            Content_Type=CESR_CONTENT_TYPE,
            CESR_DATE="2021-06-27T21:26:21.233257+00:00",
            CESR_ATTACHMENT="-H000000000"
        ),
        body='{"i": 1234}',
    )

    cr = parseCesrHttpRequest(req=req)
    assert cr.payload == dict(i=1234)
    assert cr.attachments == "-H000000000"


class MockRequester:
    path = '/'


class MockClient:

    def __init__(self):
        self.args = []
        self.requester = MockRequester()

    def request(self, **kwargs):
        self.args.append(kwargs)


def test_create_cesr_request(mockHelpingNowUTC):
    with openHab(name="test", transferable=True, temp=True, salt=b'0123456789abcdef', version=Vrsn_1_0, kind=Kinds.json) as (hby, hab):
        wit = "BGKVzj4ve0VSd8z_AmvhLg4lqcC_9WYX90k03q-R_Ydo"
        regery = Regery(hby=hby, name="test", temp=True)
        issuer = regery.makeRegistry(prefix=hab.pre, name="test", version=Vrsn_1_0, kind=Kinds.json)

        verfer = Verifier(hby=hby)
        msg = verfer.query(hab.pre, issuer.regk,
                           "EA8Ih8hxLi3mmkyItXK1u55cnHl4WgNZ_RE-gKXqgcX4",
                           route="tels", version=Vrsn_1_0, kind=Kinds.json)
        client = MockClient()

        createCESRRequest(msg, client, dest=wit, path="/qry/tels")

        args = client.args.pop()
        assert args["method"] == "POST"
        assert args["path"] == "/qry/tels"
        serder = SerderKERI(raw=args['body'])
        assert serder.ked["t"] == Ilks.qry
        assert serder.ked["r"] == "tels"

        headers = args["headers"]
        assert headers["Content-Type"] == "application/cesr"
        assert headers["Content-Length"] == 254
        assert len(headers["CESR-ATTACHMENT"]) == 144

        msg = hab.query(pre=hab.pre, src=wit, route="mbx", query=dict(s=0),
                        version=Vrsn_1_0, kind=Kinds.json, gvrsn=Vrsn_1_0)
        client = MockClient()

        createCESRRequest(msg, client, dest=wit, path="/qry/mbx")

        args = client.args.pop()
        assert args["method"] == "POST"
        assert args["path"] == "/qry/mbx"
        assert args["body"] == (b'{"v":"KERI10JSON000104_","t":"qry","d":"EPFXeGxCj6VtDCBxgV7HUGF0UxdP9fSZhQw3'
                                b'tWH2TFsY","dt":"2021-01-01T00:00:00.000000+00:00","r":"mbx","rr":"","q":{"s"'
                                b':0,"i":"EIaGMMWJFPmtXznY1IIiKDIrg-vIyge6mBl2QV8dDjI3","src":"BGKVzj4ve0VSd8z'
                                b'_AmvhLg4lqcC_9WYX90k03q-R_Ydo"}}')

        headers = args["headers"]
        assert headers["Content-Type"] == "application/cesr"
        assert headers["Content-Length"] == 260
        assert headers["CESR-ATTACHMENT"] == bytearray(
            b'-VAj-HABEIaGMMWJFPmtXznY1IIiKDIrg-vIyge6mBl2QV8dDjI3-AABAAB6P97k'
            b'Z3al3V3z3VstRtHRPeOrotuqZZUgBl2yHzgpGyOjAXYGinVqWLAMhdmQ089FTSAz'
            b'qSTBmJzI8RvIezsJ')


def test_create_cesr_request_v2(mockHelpingNowUTC):
    with openHab(name="test", transferable=True, temp=True, salt=b'0123456789abcdef') as (hby, hab):
        wit = "BGKVzj4ve0VSd8z_AmvhLg4lqcC_9WYX90k03q-R_Ydo"
        regery = Regery(hby=hby, name="test", temp=True)
        issuer = regery.makeRegistry(prefix=hab.pre, name="test", version=Vrsn_1_0, kind=Kinds.json)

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
        tvy = Tevery(db=hby.db, reger=regery.reger, local=False)
        assert kvy.kramer.enabled is True

        verfer = Verifier(hby=hby, reger=regery.reger)
        msg = verfer.query(hab.pre, issuer.regk,
                           "EA8Ih8hxLi3mmkyItXK1u55cnHl4WgNZ_RE-gKXqgcX4",
                           route="tels", kind=Kinds.json)
        client = MockClient()

        createCESRRequest(msg, client, dest=wit, path="/qry/tels")

        args = client.args.pop()
        assert args["method"] == "POST"
        assert args["path"] == "/qry/tels"
        serder = SerderKERI(raw=args['body'])
        assert serder.pvrsn == Vrsn_2_0
        assert serder.gvrsn == Vrsn_2_0
        assert serder.kind == Kinds.json
        assert serder.ked["t"] == Ilks.qry
        assert serder.ked["i"] == hab.pre
        assert serder.ked["r"] == "tels"
        assert serder.ked["q"]["i"] == "EA8Ih8hxLi3mmkyItXK1u55cnHl4WgNZ_RE-gKXqgcX4"
        assert serder.ked["q"]["ri"] == issuer.regk
        assert serder.ked["q"]["src"] == hab.pre

        headers = args["headers"]
        assert headers["Content-Type"] == "application/cesr"
        assert headers["Content-Length"] == len(args["body"])
        assert len(headers["CESR-ATTACHMENT"]) > 0

        ims = bytearray(args["body"])
        ims.extend(headers["CESR-ATTACHMENT"])
        Parser().parse(ims=ims, kvy=kvy, tvy=tvy)
        cache = hby.db.kramMSGC.get(keys=(hab.pre, serder.said))
        assert cache is not None
        assert cache.mdt == serder.stamp
        assert cache.d == 1000

        topics = {"/receipt": 0}
        msg = hab.query(pre=hab.pre, src=wit, route="mbx", query={"topics": topics},
                        kind=Kinds.json)
        client = MockClient()

        createCESRRequest(msg, client, dest=wit, path="/qry/mbx")

        args = client.args.pop()
        assert args["method"] == "POST"
        assert args["path"] == "/qry/mbx"
        serder = SerderKERI(raw=args["body"])
        assert serder.pvrsn == Vrsn_2_0
        assert serder.gvrsn == Vrsn_2_0
        assert serder.kind == Kinds.json
        assert serder.ked["t"] == Ilks.qry
        assert serder.ked["i"] == hab.pre
        assert serder.ked["r"] == "mbx"
        assert serder.ked["q"]["i"] == hab.pre
        assert serder.ked["q"]["src"] == wit
        assert serder.ked["q"]["topics"] == topics

        headers = args["headers"]
        assert headers["Content-Type"] == "application/cesr"
        assert headers["Content-Length"] == 331
        assert len(headers["CESR-ATTACHMENT"]) == 144

        ims = bytearray(args["body"])
        ims.extend(headers["CESR-ATTACHMENT"])
        Parser().parse(ims=ims, kvy=kvy)
        cache = hby.db.kramMSGC.get(keys=(hab.pre, serder.said))
        assert cache is not None
        assert cache.mdt == serder.stamp
        assert cache.d == 1000


def test_stream_cesr_request(mockHelpingNowUTC):
    with openHab(name="test", transferable=True, temp=True, salt=b'0123456789abcdef', version=Vrsn_1_0, kind=Kinds.json) as (hby, hab):
        wit = "BGKVzj4ve0VSd8z_AmvhLg4lqcC_9WYX90k03q-R_Ydo"
        regery = Regery(hby=hby, name="test", temp=True)
        issuer = regery.makeRegistry(prefix=hab.pre, name="test", version=Vrsn_1_0, kind=Kinds.json)

        verfer = Verifier(hby=hby)
        msg = verfer.query(hab.pre, issuer.regk,
                           "EA8Ih8hxLi3mmkyItXK1u55cnHl4WgNZ_RE-gKXqgcX4",
                           route="tels", version=Vrsn_1_0, kind=Kinds.json)
        client = MockClient()

        streamCESRRequests(client, msg, dest=wit, path="/qry/tels")

        args = client.args.pop()
        assert args["method"] == "POST"
        assert args["path"] == "/qry/tels"
        serder = SerderKERI(raw=args['body'])
        assert serder.ked["t"] == Ilks.qry
        assert serder.ked["r"] == "tels"

        headers = args["headers"]
        assert headers["Content-Type"] == "application/cesr"
        assert headers["Content-Length"] == 254
        assert len(headers["CESR-ATTACHMENT"]) == 144

        msg = hab.query(pre=hab.pre, src=wit, route="mbx", query=dict(s=0),
                        version=Vrsn_1_0, kind=Kinds.json, gvrsn=Vrsn_1_0)
        client = MockClient()

        streamCESRRequests(client, msg, dest=wit, path="/qry/mbx")

        args = client.args.pop()
        assert args["method"] == "POST"
        assert args["path"] == "/qry/mbx"
        assert args["body"] == (b'{"v":"KERI10JSON000104_","t":"qry","d":"EPFXeGxCj6VtDCBxgV7HUGF0UxdP9fSZhQw3'
                                b'tWH2TFsY","dt":"2021-01-01T00:00:00.000000+00:00","r":"mbx","rr":"","q":{"s"'
                                b':0,"i":"EIaGMMWJFPmtXznY1IIiKDIrg-vIyge6mBl2QV8dDjI3","src":"BGKVzj4ve0VSd8z'
                                b'_AmvhLg4lqcC_9WYX90k03q-R_Ydo"}}')

        headers = args["headers"]
        assert headers["Content-Type"] == "application/cesr"
        assert headers["Content-Length"] == 260
        assert headers["CESR-ATTACHMENT"] == (b'-VAj-HABEIaGMMWJFPmtXznY1IIiKDIrg-vIyge6mBl2QV8dDjI3-AABAAB6P97k'
                                              b'Z3al3V3z3VstRtHRPeOrotuqZZUgBl2yHzgpGyOjAXYGinVqWLAMhdmQ089FTSAz'
                                              b'qSTBmJzI8RvIezsJ')

        msgs = hab.query(pre=hab.pre, src=wit, route="logs", query=dict(s=0),
                         version=Vrsn_1_0, kind=Kinds.json, gvrsn=Vrsn_1_0)
        msgs.extend(hab.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_1_0))

        client = MockClient()
        streamCESRRequests(client, msgs, dest=wit)
        assert len(client.args) == 2
        args = client.args.pop()
        assert args["method"] == "POST"
        assert args["path"] == "/"

        assert args["body"] == (b'{"v":"KERI10JSON00012b_","t":"icp","d":"EIaGMMWJFPmtXznY1IIiKDIrg-vIyge6mBl2'
                                b'QV8dDjI3","i":"EIaGMMWJFPmtXznY1IIiKDIrg-vIyge6mBl2QV8dDjI3","s":"0","kt":"1'
                                b'","k":["DGmIfLmgErg4zFHfPwaDckLNxsLqc5iS_P0QbLjbWR0I"],"nt":"1","n":["EJhRr1'
                                b'0e5p7LVB6JwLDIcgqsISktnfe5m60O_I2zZO6N"],"bt":"0","b":[],"c":[],"a":[]}')
        headers = args["headers"]
        assert headers['Content-Length'] == 299
        assert headers['Content-Type'] == 'application/cesr'
        assert headers['CESR-ATTACHMENT'] == (b'-AABAACihaKoLnoXxRoxGbFfOy67YSh6UxtgjT2oxupnLDz2FlhevGJKTMObbdex'
                                              b'9f0Hqob6uTavSJvsXf5RzitskkkC')

        args = client.args.pop()
        assert args["method"] == "POST"
        assert args["path"] == "/"

        assert args["body"] == (b'{"v":"KERI10JSON000105_","t":"qry","d":"EHtaQHsKzezkQUEYjMjEv6nIf4AhhR9Zy6Av'
                                b'cfyGCXkI","dt":"2021-01-01T00:00:00.000000+00:00","r":"logs","rr":"","q":{"s'
                                b'":0,"i":"EIaGMMWJFPmtXznY1IIiKDIrg-vIyge6mBl2QV8dDjI3","src":"BGKVzj4ve0VSd8'
                                b'z_AmvhLg4lqcC_9WYX90k03q-R_Ydo"}}')
        headers = args["headers"]
        assert headers['Content-Length'] == 261
        assert headers['Content-Type'] == 'application/cesr'
        assert headers['CESR-ATTACHMENT'] == (b'-VAj-HABEIaGMMWJFPmtXznY1IIiKDIrg-vIyge6mBl2QV8dDjI3-AABAAA9IV9O'
                                              b'7nlInObE0V8E6xphJcv9u_53mP7YFOzESF3RsZOyN_LguuC-ZBBxY_-yjlh-YKeX'
                                              b'jIu5ZwJILbL2bcID')


def test_stream_cesr_request_v2(mockHelpingNowUTC):
    with openHab(name="test", transferable=True, temp=True, salt=b'0123456789abcdef') as (hby, hab):
        wit = "BGKVzj4ve0VSd8z_AmvhLg4lqcC_9WYX90k03q-R_Ydo"
        regery = Regery(hby=hby, name="test", temp=True)
        issuer = regery.makeRegistry(prefix=hab.pre, name="test", version=Vrsn_1_0, kind=Kinds.json)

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
        tvy = Tevery(db=hby.db, reger=regery.reger, local=False)
        assert kvy.kramer.enabled is True

        verfer = Verifier(hby=hby, reger=regery.reger)
        msg = verfer.query(hab.pre, issuer.regk,
                           "EA8Ih8hxLi3mmkyItXK1u55cnHl4WgNZ_RE-gKXqgcX4",
                           route="tels", kind=Kinds.json)
        client = MockClient()

        streamCESRRequests(client, msg, dest=wit, path="/qry/tels")

        args = client.args.pop()
        assert args["method"] == "POST"
        assert args["path"] == "/qry/tels"
        serder = SerderKERI(raw=args['body'])
        assert serder.pvrsn == Vrsn_2_0
        assert serder.gvrsn == Vrsn_2_0
        assert serder.kind == Kinds.json
        assert serder.ked["t"] == Ilks.qry
        assert serder.ked["i"] == hab.pre
        assert serder.ked["r"] == "tels"
        assert serder.ked["q"]["i"] == "EA8Ih8hxLi3mmkyItXK1u55cnHl4WgNZ_RE-gKXqgcX4"
        assert serder.ked["q"]["ri"] == issuer.regk
        assert serder.ked["q"]["src"] == hab.pre

        headers = args["headers"]
        assert headers["Content-Type"] == "application/cesr"
        assert headers["Content-Length"] == 360
        assert len(headers["CESR-ATTACHMENT"]) == 144

        ims = bytearray(args["body"])
        ims.extend(headers["CESR-ATTACHMENT"])
        Parser().parse(ims=ims, kvy=kvy, tvy=tvy)
        cache = hby.db.kramMSGC.get(keys=(hab.pre, serder.said))
        assert cache is not None
        assert cache.mdt == serder.stamp
        assert cache.d == 1000

        topics = {"/receipt": 0}
        msg = hab.query(pre=hab.pre, src=wit, route="mbx", query={"topics": topics},
                        kind=Kinds.json)
        client = MockClient()

        streamCESRRequests(client, msg, dest=wit, path="/qry/mbx")

        args = client.args.pop()
        assert args["method"] == "POST"
        assert args["path"] == "/qry/mbx"
        serder = SerderKERI(raw=args["body"])
        assert serder.pvrsn == Vrsn_2_0
        assert serder.gvrsn == Vrsn_2_0
        assert serder.kind == Kinds.json
        assert serder.ked["t"] == Ilks.qry
        assert serder.ked["i"] == hab.pre
        assert serder.ked["r"] == "mbx"
        assert serder.ked["q"]["i"] == hab.pre
        assert serder.ked["q"]["src"] == wit
        assert serder.ked["q"]["topics"] == topics

        headers = args["headers"]
        assert headers["Content-Type"] == "application/cesr"
        assert headers["Content-Length"] == 331
        assert len(headers["CESR-ATTACHMENT"]) == 144
        assert headers["CESR-ATTACHMENT"] == (b'-CAj-YAiEChqfw9-5A5qMrZ8_YgOAJm8iKMbTAUvfDVVI6KNGL3M-'
                                              b'KAWAAA6IQQzemdSFuRZ3AU0jbL9qn9D__V6ygWoVIvrZEzujBmQwng-'
                                              b'_xDuIwxX599cuwuliEl4CfYzuynwVYdVqz0K')

        ims = bytearray(args["body"])
        ims.extend(headers["CESR-ATTACHMENT"])
        Parser().parse(ims=ims, kvy=kvy)
        cache = hby.db.kramMSGC.get(keys=(hab.pre, serder.said))
        assert cache is not None
        assert cache.mdt == serder.stamp
        assert cache.d == 1000

        msgs = hab.query(pre=hab.pre, src=wit, route="logs", query=dict(s=0),
                         kind=Kinds.json)
        msgs.extend(hab.msgOwnEvent(sn=0, framed=True))

        client = MockClient()
        streamCESRRequests(client, msgs, dest=wit)
        assert len(client.args) == 2
        args = client.args.pop()
        assert args["method"] == "POST"
        assert args["path"] == "/"

        serder = SerderKERI(raw=args["body"])
        assert serder.pvrsn == Vrsn_2_0
        assert serder.gvrsn == Vrsn_2_0
        assert serder.kind == Kinds.json
        assert serder.ked["t"] == Ilks.icp
        assert serder.ked["i"] == hab.pre

        headers = args["headers"]
        assert headers['Content-Type'] == 'application/cesr'
        assert headers['Content-Length'] == 301
        assert len(headers['CESR-ATTACHMENT']) == 92

        args = client.args.pop()
        assert args["method"] == "POST"
        assert args["path"] == "/"

        serder = SerderKERI(raw=args["body"])
        assert serder.pvrsn == Vrsn_2_0
        assert serder.gvrsn == Vrsn_2_0
        assert serder.kind == Kinds.json
        assert serder.ked["t"] == Ilks.qry
        assert serder.ked["i"] == hab.pre
        assert serder.ked["r"] == "logs"
        assert serder.ked["q"]["s"] == 0
        assert serder.ked["q"]["i"] == hab.pre
        assert serder.ked["q"]["src"] == wit

        headers = args["headers"]
        assert headers['Content-Type'] == 'application/cesr'
        assert headers['Content-Length'] == len(args["body"])
        assert len(headers['CESR-ATTACHMENT']) == 144
        assert headers['CESR-ATTACHMENT'] == (b'-CAj-YAiEChqfw9-5A5qMrZ8_YgOAJm8iKMbTAUvfDVVI6KNGL3M-'
                                              b'KAWAACFNqIda6R-Q-cZa_bWrLwt7busxW5fKnqyTP_ToGnI7Chsjv'
                                              b'2TyFy-T52aVmemAXjZsxWrOrZtE8WcvU0b57EE')

        ims = bytearray(args["body"])
        ims.extend(headers["CESR-ATTACHMENT"])
        Parser().parse(ims=ims, kvy=kvy)
        cache = hby.db.kramMSGC.get(keys=(hab.pre, serder.said))
        assert cache is not None
        assert cache.mdt == serder.stamp
        assert cache.d == 1000



# ---------------------------------------------------------------------------
# W-38 / ADR-010: optional instance diagnostic sink, Clienter (B8) and the
# shared constructor ABI. No network: the hio client factory is faked.
# ---------------------------------------------------------------------------

import builtins
import inspect
import os
import subprocess
import sys
import textwrap

from hio.base import doing as hio_doing

from keri.app import httping

ADR010_TYPE_ERROR = "diagnostic must be callable or None"
SENTINEL = "ZZ-w38-sentinel"


class Sink:
    """Recording sink: every call's exact positional/keyword arguments."""

    def __init__(self, raises=None):
        self.calls = []
        self.raises = raises

    def __call__(self, *args, **kwa):
        self.calls.append((args, kwa))
        if self.raises is not None:
            raise self.raises

    @property
    def codes(self):
        return [args[0] for args, kwa in self.calls]


class Falsey:
    """A selected sink that is falsey: still selected (only None means legacy)."""

    def __init__(self):
        self.calls = []

    def __bool__(self):
        return False

    def __call__(self, *args, **kwa):
        self.calls.append((args, kwa))


class PoisonError(Exception):
    """An exception whose text must never be built on a selected branch."""

    def __str__(self):
        raise AssertionError("selected branch formatted the exception")

    __repr__ = __str__


def _poison_print(monkeypatch):
    def poisoned(*args, **kwa):
        raise AssertionError("selected branch printed")
    monkeypatch.setattr(builtins, "print", poisoned)


def _failing_client_factory(monkeypatch, exc):
    def factory(**kwa):
        raise exc
    monkeypatch.setattr(httping.http.clienting, "Client", factory)


def test_w38_clienter_b8_default_prints_exactly_and_returns_none(monkeypatch, capsys):
    _failing_client_factory(monkeypatch, RuntimeError(SENTINEL))
    clienter = httping.Clienter()
    assert clienter.request("GET", "http://127.0.0.1:5631/oobi") is None
    out, err = capsys.readouterr()
    assert out == f"error establishing client connection={SENTINEL}\n" and err == ""
    assert clienter.diagnostic is None and httping.Clienter(diagnostic=None).diagnostic is None


@pytest.mark.parametrize("mode", ["recording", "noop", "falsey"])
def test_w38_clienter_b8_selected_emits_only_the_code(monkeypatch, capsys, mode):
    sink = {"recording": Sink(), "noop": (lambda code: None), "falsey": Falsey()}[mode]
    _failing_client_factory(monkeypatch, PoisonError())
    clienter = httping.Clienter(diagnostic=sink)
    _poison_print(monkeypatch)
    assert clienter.request("GET", f"http://user:{SENTINEL}@127.0.0.1:5631/oobi?q={SENTINEL}") is None
    assert capsys.readouterr() == ("", "")
    if mode != "noop":
        assert sink.calls == [(("clienter.connect.failed",), {})]


@pytest.mark.parametrize("exc", [RuntimeError(SENTINEL), ValueError(SENTINEL)])
def test_w38_clienter_b8_ordinary_sink_failure_is_discarded_without_fallback(monkeypatch, capsys, exc):
    sink = Sink(raises=exc)
    _failing_client_factory(monkeypatch, PoisonError())
    clienter = httping.Clienter(diagnostic=sink)
    _poison_print(monkeypatch)
    assert clienter.request("GET", "http://127.0.0.1:5631/oobi") is None
    assert sink.codes == ["clienter.connect.failed"] and capsys.readouterr() == ("", "")


@pytest.mark.parametrize("exc", [KeyboardInterrupt(), SystemExit(3), GeneratorExit()])
def test_w38_clienter_b8_process_control_from_the_sink_stays_visible(monkeypatch, exc):
    _failing_client_factory(monkeypatch, RuntimeError("x"))
    clienter = httping.Clienter(diagnostic=Sink(raises=exc))
    with pytest.raises(type(exc)):
        clienter.request("GET", "http://127.0.0.1:5631/oobi")


def test_w38_clienter_default_presentation_failure_still_propagates(monkeypatch):
    _failing_client_factory(monkeypatch, RuntimeError("x"))

    def broken(*args, **kwa):
        raise BrokenPipeError()
    monkeypatch.setattr(builtins, "print", broken)
    with pytest.raises(BrokenPipeError):
        httping.Clienter().request("GET", "http://127.0.0.1:5631/oobi")


@pytest.mark.parametrize("bad", [3, "print", object(), b"x"])
def test_w38_clienter_rejects_a_noncallable_before_any_hio_setup(monkeypatch, bad):
    calls = []
    monkeypatch.setattr(hio_doing.DoDoer, "__init__", lambda self, *a, **k: calls.append("super"))
    monkeypatch.setattr(httping.doing, "doify", lambda *a, **k: calls.append("doify"))
    with pytest.raises(TypeError) as ex:
        httping.Clienter(diagnostic=bad)
    assert str(ex.value) == ADR010_TYPE_ERROR and calls == []
    with pytest.raises(TypeError):
        httping.Clienter(print)                     # keyword-only


def test_w38_clienter_instances_are_isolated(monkeypatch, capsys):
    _failing_client_factory(monkeypatch, RuntimeError(SENTINEL))
    a, b = Sink(), Sink()
    ca, cb, cd = httping.Clienter(diagnostic=a), httping.Clienter(diagnostic=b), httping.Clienter()
    ca.request("GET", "http://127.0.0.1:1/a")
    ca.request("GET", "http://127.0.0.1:1/a")
    cd.request("GET", "http://127.0.0.1:1/d")
    cb.request("GET", "http://127.0.0.1:1/b")
    assert a.codes == ["clienter.connect.failed"] * 2 and b.codes == ["clienter.connect.failed"]
    assert capsys.readouterr().out == f"error establishing client connection={SENTINEL}\n"


ADR010_SIGNATURES = {
    ("agenting", "Receiptor"): "(hby, msgs=None, gets=None, cues=None, *, diagnostic=None)",
    ("httping", "Clienter"): "(*, diagnostic=None)",
    ("oobiing", "Oobiery"): "(hby, rvy=None, clienter=None, cues=None, version=None, *, diagnostic=None)",
    ("oobiing", "Authenticator"): "(hby, clienter=None, *, diagnostic=None)",
    ("indirecting", "MailboxDirector"): "(hby, topics, ims=None, verifier=None, kvy=None, exc=None, rep=None, "
                                        "cues=None, rvy=None, tvy=None, witnesses=True, version=None, gvrsn=None, "
                                        "kind=None, *, diagnostic=None, **kwa)",
    ("indirecting", "Poller"): "(hab, witness, topics, msgs=None, retry=1000, version=None, gvrsn=None, "
                               "kind=None, *, diagnostic=None, **kwa)",
}


def test_w38_public_constructor_signatures_are_exactly_the_adr010_abi():
    import importlib
    for (module, name), expected in ADR010_SIGNATURES.items():
        klas = getattr(importlib.import_module(f"keri.app.{module}"), name)
        assert str(inspect.signature(klas)) == expected, (module, name)


def test_w38_library_surface_imports_cold_with_keri_cli_poisoned(tmp_path):
    """T8: a clean process with every keri.cli import refused imports the four
    modules, reports the same signatures and selects a sink without any CLI
    module, environment or stream inspection."""
    code = textwrap.dedent(f"""
        import importlib.abc, inspect, json, sys
        class Block(importlib.abc.MetaPathFinder):
            def find_spec(self, name, path=None, target=None):
                if name == "keri.cli" or name.startswith("keri.cli."):
                    raise ImportError("keri.cli is poisoned in this process")
                return None
        sys.meta_path.insert(0, Block())
        from keri.app import agenting, httping, indirecting, oobiing
        mods = dict(agenting=agenting, httping=httping, indirecting=indirecting, oobiing=oobiing)
        sigs = {{f"{{m}}.{{n}}": str(inspect.signature(getattr(mods[m], n)))
                for m, n in {sorted(ADR010_SIGNATURES)!r}}}
        codes = []
        httping.http.clienting.Client = lambda **k: (_ for _ in ()).throw(RuntimeError("x"))
        assert httping.Clienter(diagnostic=codes.append).request("GET", "http://127.0.0.1:1/") is None
        assert not [m for m in sys.modules if m == "keri.cli" or m.startswith("keri.cli.")]
        import keri
        print(json.dumps(dict(sigs=sigs, codes=codes, keri=keri.__file__)))
    """)
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "PYTHONHOME")}
    real_home = os.path.expanduser("~")
    fallback = [x for x in (env.get("DYLD_FALLBACK_LIBRARY_PATH", ""), real_home + "/lib", "/opt/homebrew/lib",
                            "/usr/local/lib", "/usr/lib") if x]
    import keri
    under_test = os.path.dirname(os.path.dirname(os.path.abspath(keri.__file__)))     # same keri as this process
    env.update(HOME=str(tmp_path), PYTHONDONTWRITEBYTECODE="1", DYLD_FALLBACK_LIBRARY_PATH=":".join(fallback),
               PYTHONPATH=under_test)
    r = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, cwd=str(tmp_path),
                       env=env, timeout=120, stdin=subprocess.DEVNULL)
    assert r.returncode == 0, r.stderr[-800:]
    import json
    data = json.loads(r.stdout.strip().splitlines()[-1])
    assert data["keri"] == os.path.join(under_test, "keri", "__init__.py")
    assert data["codes"] == ["clienter.connect.failed"]
    assert data["sigs"] == {f"{m}.{n}": sig for (m, n), sig in ADR010_SIGNATURES.items()}



# ---------------------------------------------------------------------------
# W-50 (ADR-012 L-6): Clienter.closeClients(), an explicit terminal operation.
# Distinct published clients close in reverse acquisition order; successes are
# removed, failures stay; the first failure is raised after every attempt.
# Nothing calls it automatically and it never reschedules doers.
# ---------------------------------------------------------------------------


class W50Client:
    def __init__(self, log, name, raises=None):
        self.log, self.name, self.raises = log, name, raises

    def close(self):
        self.log.append(self.name)
        if self.raises is not None:
            raise self.raises


def _w50_clienter(*specs):
    log, clienter = [], httping.Clienter()
    made = {}
    for name, raises in specs:
        client = made.get(name) or W50Client(log, name, raises)
        made[name] = client
        clienter.clients.append((client, object(), None))
    return clienter, log, made


def test_w50_close_clients_signature_and_constructor_abi_are_unchanged():
    assert str(inspect.signature(httping.Clienter.closeClients)) == "(self)"
    assert str(inspect.signature(httping.Clienter)) == "(*, diagnostic=None)"


def test_w50_close_clients_closes_distinct_clients_in_reverse_order_and_removes_them():
    clienter, log, made = _w50_clienter(("a", None), ("b", None), ("a", None), ("c", None))
    listed = clienter.clients
    assert clienter.closeClients() is None
    assert log == ["c", "a", "b"] and clienter.clients == [] and clienter.clients is listed
    assert clienter.closeClients() is None and log == ["c", "a", "b"]       # repeat is a no-op


def test_w50_close_clients_retains_failures_and_raises_the_first_after_all_attempts():
    first, second = OSError("w50-first"), RuntimeError("w50-second")
    clienter, log, made = _w50_clienter(("a", None), ("b", second), ("c", None), ("d", first))
    with pytest.raises(OSError) as ex:
        clienter.closeClients()
    assert ex.value is first and log == ["d", "c", "b", "a"]
    assert [c.name for c, _, _ in clienter.clients] == ["b", "d"]           # failed entries kept, in order
    chain, seen = [], ex.value.__context__
    while seen is not None:
        chain.append(seen)
        seen = seen.__context__
    assert second in chain                                                  # later failure kept, unformatted


@pytest.mark.parametrize("exc", [KeyboardInterrupt(), SystemExit(3)])
def test_w50_close_clients_never_swallows_process_control(exc):
    clienter, log, made = _w50_clienter(("a", None), ("b", exc), ("c", None))
    with pytest.raises(type(exc)) as ex:
        clienter.closeClients()
    assert ex.value is exc and log == ["c", "b", "a"]
    assert [c.name for c, _, _ in clienter.clients] == ["b"]


def test_w50_close_clients_is_never_called_automatically_and_never_reschedules(monkeypatch):
    calls = []
    monkeypatch.setattr(httping.Clienter, "closeClients", lambda self: calls.append("close"))
    clienter = httping.Clienter()
    doist = hio_doing.Doist(tock=0.03125, limit=0.1, doers=[clienter])
    doist.do()
    assert calls == []
    monkeypatch.undo()
    clienter, log, made = _w50_clienter(("a", None))
    removed = []
    monkeypatch.setattr(hio_doing.DoDoer, "remove", lambda self, doers: removed.append(doers))
    monkeypatch.setattr(hio_doing.DoDoer, "extend", lambda self, doers: removed.append(doers))
    before = list(clienter.doers)
    clienter.closeClients()
    assert removed == [] and clienter.doers == before and log == ["a"]


def _w50_wound():
    """A Clienter wound to a Tymist, as when it runs under a Doist."""
    from hio.base import tyming
    clienter = httping.Clienter()
    clienter.wind(tyming.Tymist(tock=0.03125).tymen())
    return clienter


def test_w50_close_clients_closes_real_published_hio_clients(unused_tcp_port):
    clienter = _w50_wound()
    clients = [clienter.request("GET", f"http://127.0.0.1:{unused_tcp_port}/w50") for _ in range(2)]
    for client in clients:                  # the ClientDoer entered and opened each connector
        assert client.connector.cs is not None
    assert clienter.closeClients() is None
    assert all(client.connector.cs is None for client in clients) and clienter.clients == []


def test_w50_residual_unpublished_client_is_outside_close_clients(monkeypatch):
    """L-6 residual (ADR-012 L-6 item 5): a client built before extend/publish
    fails is never reachable through closeClients; earlier published ones are."""
    clienter = _w50_wound()
    published = clienter.request("GET", "http://127.0.0.1:1/first")
    built = []
    real = httping.http.clienting.Client

    def tracking(**kwa):
        built.append(real(**kwa))
        return built[-1]
    monkeypatch.setattr(httping.http.clienting, "Client", tracking)

    def failing(self, doers):
        raise RuntimeError("w50-extend")
    monkeypatch.setattr(httping.Clienter, "extend", failing)
    with pytest.raises(RuntimeError):
        clienter.request("GET", "http://127.0.0.1:1/second")
    assert len(built) == 1 and built[0] is not published
    assert [c for c, _, _ in clienter.clients] == [published]
    monkeypatch.undo()
    closed = []
    published.close = lambda: closed.append("published")
    built[0].close = lambda: closed.append("unpublished")
    clienter.closeClients()
    assert closed == ["published"]                                       # residual: never reached


if __name__ == '__main__':
    test_parse_cesr_request()
