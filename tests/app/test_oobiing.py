# -*- encoding: utf-8 -*-
"""
tests.app.test_multisig module

"""

import falcon
from falcon import testing
from hio.base import doing
from hio.core import http

from keri.kering import Vrsn_1_0, Vrsn_2_0, Roles, Schemes, Version, Kinds
from keri.app import (Notifier, Oobiery, Authenticator,
                      Result, openHab, openHby,
                      oobiRequestExn)
from keri.app.oobiing import (loadHandlers as loadOobiingHandlers,
                              loadEnds as loadOobiingEnds)

from keri.core import (SerderKERI, Kevery, Parser,
                       Salter, Router, Revery)

from keri.end.ending import loadEnds as loadEndingEnds
from keri.help import helping
from keri.peer import Exchanger
from keri.recording import OobiRecord

V2 = Vrsn_2_0



def test_oobi_share_v1(mockHelpingNowUTC):
    oobi = "http://127.0.0.1:5642/oobi/Egw3N07Ajdkjvv4LB2Mhx2qxl6TOCFdWNJU6cYR_ImFg/witness" \
           "/BGKVzj4ve0VSd8z_AmvhLg4lqcC_9WYX90k03q-R_Ydo?name=Phil"
    with openHab(name="test", temp=True, salt=b'0123456789abcdef', version=Vrsn_1_0, kind=Kinds.json) as (hby, hab):
        exc = Exchanger(hby=hby, handlers=[])
        notifier = Notifier(hby=hby)

        loadOobiingHandlers(hby=hby, exc=exc, notifier=notifier)

        assert "/oobis" in exc.routes
        handler = exc.routes["/oobis"]

        exn, _ = oobiRequestExn(hab, hab.pre, oobi, version=Vrsn_1_0, gvrsn=Vrsn_1_0)

        handler.handle(serder=exn)

        obr = hby.db.oobis.get(keys=(oobi,))
        assert obr is not None

        assert len(notifier.signaler.signals) == 1
        signal = notifier.signaler.signals.popleft()
        assert signal.pad['r'] == '/notification'
        rid = signal.attrs['note']['i']

        note, _ = notifier.noter.get(rid)
        assert note.attrs == {'oobi': 'http://127.0.0.1:5642/oobi/Egw3N07Ajdkjvv4LB2Mhx2qxl6TOCFdWNJU6cYR_ImFg/witness/'
                                      'BGKVzj4ve0VSd8z_AmvhLg4lqcC_9WYX90k03q-R_Ydo?name=Phil',
                              'oobialias': 'Phil',
                              'r': '/oobi',
                              'src': 'EIaGMMWJFPmtXznY1IIiKDIrg-vIyge6mBl2QV8dDjI3'}

        exn, atc = oobiRequestExn(hab=hab, dest="EO2kxXW0jifQmuPevqg6Zpi3vE-WYoj65i_XhpruWtOg",
                                          oobi="http://127.0.0.1/oobi",
                                          version=Vrsn_1_0,
                                          gvrsn=Vrsn_1_0)
        assert exn.ked == {'a': {'dest': 'EO2kxXW0jifQmuPevqg6Zpi3vE-WYoj65i_XhpruWtOg',
                                 'oobi': 'http://127.0.0.1/oobi'},
                           'd': 'EII7EvdWFqv0jkjRv10t01zAUcRYbjVhZ_yo3VPZEbpS',
                           'dt': '2021-01-01T00:00:00.000000+00:00',
                           'e': {},
                           'i': 'EIaGMMWJFPmtXznY1IIiKDIrg-vIyge6mBl2QV8dDjI3',
                           'p': '',
                           'q': {},
                           'r': '/oobis',
                           'rp': '',
                           't': 'exn',
                           'v': 'KERI10JSON000136_'}
        assert atc == (b'-FABEIaGMMWJFPmtXznY1IIiKDIrg-vIyge6mBl2QV8dDjI30AAAAAAAAAAA'
                       b'AAAAAAAAAAAAEIaGMMWJFPmtXznY1IIiKDIrg-vIyge6mBl2QV8dDjI3-AAB'
                       b'AABdw3eSw_7BW2o3z1ufxxs1CPgX1TgtJzn-MxvMjLYTidUd8KSxNKbPU9M3'
                       b'A4orYJDMGMIzhabHJmKA4ZIGbcgK')

def test_oobi_share_v2(mockHelpingNowUTC):
    oobi = "http://127.0.0.1:5642/oobi/Egw3N07Ajdkjvv4LB2Mhx2qxl6TOCFdWNJU6cYR_ImFg/witness" \
           "/BGKVzj4ve0VSd8z_AmvhLg4lqcC_9WYX90k03q-R_Ydo?name=Phil"

    with openHab(name="test", temp=True, salt=b'0123456789abcdef', version=Vrsn_1_0, kind=Kinds.json) as (hby, hab):
        exc = Exchanger(hby=hby, handlers=[])
        notifier = Notifier(hby=hby)

        loadOobiingHandlers(hby=hby, exc=exc, notifier=notifier)

        assert "/oobis" in exc.routes
        handler = exc.routes["/oobis"]

        exn, _ = oobiRequestExn(hab, hab.pre, oobi, version=V2, gvrsn=V2)

        handler.handle(serder=exn)

        obr = hby.db.oobis.get(keys=(oobi,))
        assert obr is not None

        assert len(notifier.signaler.signals) == 1
        signal = notifier.signaler.signals.popleft()
        assert signal.pad['r'] == '/notification'
        rid = signal.attrs['note']['i']

        note, _ = notifier.noter.get(rid)
        assert note.attrs == {'oobi': 'http://127.0.0.1:5642/oobi/Egw3N07Ajdkjvv4LB2Mhx2qxl6TOCFdWNJU6cYR_ImFg/witness/'
                                      'BGKVzj4ve0VSd8z_AmvhLg4lqcC_9WYX90k03q-R_Ydo?name=Phil',
                              'oobialias': 'Phil',
                              'r': '/oobi',
                              'src': 'EIaGMMWJFPmtXznY1IIiKDIrg-vIyge6mBl2QV8dDjI3'}

        exn, atc = oobiRequestExn(hab=hab, dest="EO2kxXW0jifQmuPevqg6Zpi3vE-WYoj65i_XhpruWtOg",
                                          oobi="http://127.0.0.1/oobi",
                                          version=V2,
                                          gvrsn=V2)
        assert exn.ked == \
        {
            'v': 'KERICAACAACESRAAEA.',
            't': 'exn',
            'd': 'EJBJ3kmqXkcjr5BC_gKjXKG1GBhdutwa2RZLK_YX1z7p',
            'i': 'EIaGMMWJFPmtXznY1IIiKDIrg-vIyge6mBl2QV8dDjI3',
            'ri': '',
            'x': '',
            'p': '',
            'dt': '2021-01-01T00:00:00.000000+00:00',
            'r': '/oobis',
            'q': {},
            'a': {'dest': 'EO2kxXW0jifQmuPevqg6Zpi3vE-WYoj65i_XhpruWtOg',
                  'oobi': 'http://127.0.0.1/oobi'}
        }
        assert atc == (b'-XAuEIaGMMWJFPmtXznY1IIiKDIrg-vIyge6mBl2QV8dDjI3MAAAEIaGMMWJFPmt'
          b'XznY1IIiKDIrg-vIyge6mBl2QV8dDjI3-KAWAADFS4WFNRm4dR4xm-dpmAn617mwHEbyof199'
          b'bPsKX1uF_zANa_6QBnjDl6L6k_VcMBPzNGDIGBU6N8xLbkYZNsH')


def test_oobiery(unused_tcp_port_factory):
    with openHby(name="oobi", version=Vrsn_1_0) as hby:
        locPort = unused_tcp_port_factory()
        oobiPort = unused_tcp_port_factory()
        hab = hby.makeHab(name="oobi", version=Vrsn_1_0, kind=Kinds.json)
        msgs = bytearray()
        msgs.extend(hab.makeEndRole(eid=hab.pre,
                                    role=Roles.controller,
                                    stamp=helping.nowIso8601(), version=Vrsn_1_0,
                                    kind=Kinds.json, gvrsn=Vrsn_1_0))

        msgs.extend(hab.makeLocScheme(url=f'http://127.0.0.1:{locPort}',
                                      scheme=Schemes.http,
                                      stamp=helping.nowIso8601(), version=Vrsn_1_0,
                                      kind=Kinds.json, gvrsn=Vrsn_1_0))
        hab.psr.parse(ims=msgs)

        oobiery = Oobiery(hby=hby)

        # Insert some that will fail
        url = f'http://127.0.0.1:{oobiPort}/oobi/EADqo6tHmYTuQ3Lope4mZF_4hBoGJl93cBHRekr_iD_A/witness' \
              f'/BAyRFMideczFZoapylLIyCjSdhtqVb31wZkRKvPfNqkw?name=jim'
        obr = OobiRecord(date=helping.nowIso8601())
        hby.db.oobis.pin(keys=(url,), val=obr)
        url = f'http://127.0.0.1:{oobiPort}/oobi/EBRzmSCFmG2a5U2OqZF-yUobeSYkW-a3FsN82eZXMxY0'
        obr = OobiRecord(date=helping.nowIso8601())
        hby.db.oobis.pin(keys=(url,), val=obr)
        url = f'http://127.0.0.1:{oobiPort}/oobi?name=Blind'
        obr = OobiRecord(date=helping.nowIso8601())
        hby.db.oobis.pin(keys=(url,), val=obr)

        # Configure the MOOBI rpy URL and the controller URL
        curl = f'http://127.0.0.1:{oobiPort}/oobi/{hab.pre}/controller'
        murl = f'http://127.0.0.1:{oobiPort}/.well-known/keri/oobi/{hab.pre}?name=Root'
        obr = OobiRecord(date=helping.nowIso8601())
        hby.db.oobis.pin(keys=(murl,), val=obr)

        app = falcon.App()  # falcon.App instances are callable WSGI apps
        loadEndingEnds(app, hby=hby)
        moobi = MOOBIEnd(hab=hab, url=curl)
        app.add_route(f"/.well-known/keri/oobi/{hab.pre}", moobi)

        server = http.Server(port=oobiPort, app=app)
        httpServerDoer = http.ServerDoer(server=server)

        limit = 2.0
        tock = 0.03125
        doers = oobiery.doers + [httpServerDoer]
        doist = doing.Doist(limit=limit, tock=tock)
        doist.do(doers=doers)

        assert doist.limit == limit

        obr = hby.db.roobi.get(keys=(curl,))
        assert obr is not None
        assert obr.state == Result.resolved
        obr = hby.db.roobi.get(keys=(murl,))
        assert obr is not None
        assert obr.state == Result.resolved

        doist.exit()

    """Done Test"""


def test_oobiery_parser_version_uses_explicit_or_habery_default():
    with openHby(name="oobi-default") as hby:
        oobiery = Oobiery(hby=hby)
        assert oobiery.version == Version
        assert oobiery.parser.version == Version

    with openHby(name="oobi-hby-v1", version=Vrsn_1_0) as hby:
        oobiery = Oobiery(hby=hby)
        assert oobiery.version == Vrsn_1_0
        assert oobiery.parser.version == Vrsn_1_0

    with openHby(name="oobi-v1") as hby:
        oobiery = Oobiery(hby=hby, version=Vrsn_1_0)
        assert oobiery.version == Vrsn_1_0
        assert oobiery.parser.version == Vrsn_1_0


def test_loaded_v1_endpoint_replies_use_stored_reply_framing():
    with openHby(name="oobi-src", version=Vrsn_1_0) as src, \
            openHby(name="oobi-dst", version=Vrsn_1_0) as dst, \
            openHby(name="oobi-dst-v2", version=Vrsn_2_0) as dst2:
        hab = src.makeHab(name="wit", isith="1", icount=1,
                          transferable=False, version=Vrsn_1_0, kind=Kinds.json)
        msgs = bytearray()
        msgs.extend(hab.makeEndRole(eid=hab.pre,
                                    role=Roles.controller,
                                    stamp=helping.nowIso8601(),
                                    version=Vrsn_1_0, kind=Kinds.json, gvrsn=Vrsn_1_0))
        msgs.extend(hab.makeLocScheme(url="http://127.0.0.1:5555",
                                      scheme=Schemes.http,
                                      stamp=helping.nowIso8601(),
                                      version=Vrsn_1_0, kind=Kinds.json, gvrsn=Vrsn_1_0))
        hab.psr.parse(ims=msgs)

        oobi = bytearray()
        oobi.extend(hab.replay(version=Vrsn_1_0))
        oobi.extend(hab.loadEndRole(cid=hab.pre,
                                    eid=hab.pre,
                                    role=Roles.controller,
                                    gvrsn=Vrsn_1_0))
        oobi.extend(hab.loadLocScheme(eid=hab.pre,
                                      scheme=Schemes.http,
                                      gvrsn=Vrsn_1_0))

        dst.psr.parse(ims=oobi)

        locer = dst.db.locs.get(keys=(hab.pre, Schemes.http))
        assert locer is not None
        assert locer.url == "http://127.0.0.1:5555"

        oobi = hab.replyToOobi(aid=hab.pre,
                               role=Roles.controller,
                               eids=[hab.pre],
                               pvrsn=Vrsn_2_0,
                               kind=Kinds.json,
                               gvrsn=Vrsn_2_0)
        dst2.psr.parse(ims=oobi)

        assert not oobi
        locer = dst2.db.locs.get(keys=(hab.pre, Schemes.http))
        assert locer is not None
        assert locer.url == "http://127.0.0.1:5555"


def test_v2_reply_to_oobi_replay_without_explicit_gvrsn():
    """replyToOobi with omitted gvrsn keeps library default (``Version``) attachments."""
    v2kwa = dict(kind=Kinds.cesr)
    with openHby(name="oobi-src-v2-replay") as src, \
            openHby(name="oobi-dst-v2-replay") as dst:
        hab = src.makeHab(name="wit", isith="1", icount=1,
                          transferable=False, kind=Kinds.cesr)
        msgs = bytearray()
        msgs.extend(hab.makeEndRole(eid=hab.pre,
                                    role=Roles.controller,
                                    stamp=helping.nowIso8601(),
                                    **v2kwa))
        msgs.extend(hab.makeLocScheme(url="http://127.0.0.1:5555",
                                      scheme=Schemes.http,
                                      stamp=helping.nowIso8601(),
                                      **v2kwa))
        hab.psr.parse(ims=msgs)

        oobi = hab.replyToOobi(aid=hab.pre,
                               role=Roles.controller,
                               eids=[hab.pre])
        assert oobi

        rtr = Router()
        rvy = Revery(db=dst.db, rtr=rtr)
        kvy = Kevery(db=dst.db, lax=False, local=False, rvy=rvy)
        kvy.registerReplyRoutes(router=rtr)
        Parser(kvy=kvy, rvy=rvy).parse(ims=bytearray(oobi))

        assert hab.pre in kvy.kevers
        ender = dst.db.ends.get(keys=(hab.pre, Roles.controller, hab.pre))
        assert ender is not None
        assert ender.allowed is True
        locer = dst.db.locs.get(keys=(hab.pre, Schemes.http))
        assert locer is not None
        assert locer.url == "http://127.0.0.1:5555"


def test_v1_kel_replay_defaults_to_v2_attachments():
    """v1 key-event bodies keep pvrsn; omitted gvrsn uses ``Version`` attachment framing."""
    with openHby(name="v1-kel-v2-atc", version=Vrsn_1_0) as hby:
        hab = hby.makeHab(name="probe", version=Vrsn_1_0, kind=Kinds.json)
        msg = hab.replay()
        serder = SerderKERI(raw=msg)
        assert serder.pvrsn == Vrsn_1_0
        assert serder.ked["v"].startswith("KERI10")

        atc = bytes(msg[serder.size:])
        assert atc.startswith(b"-CAi-KAW")  # Version AttachmentGroup + ControllerIdxSigs
        assert not atc.startswith(b"-VAi-AAB")  # not Vrsn_1_0 AttachmentGroup + ControllerIdxSigs

        oobi = hab.replyToOobi(aid=hab.pre, role=Roles.controller, eids=[hab.pre])
        assert oobi
        oserder = SerderKERI(raw=oobi)
        assert oserder.pvrsn == Vrsn_1_0
        oatc = bytes(oobi[oserder.size:])
        assert oatc.startswith(b"-CAi-KAW")

        rtr = Router()
        rvy = Revery(db=hby.db, rtr=rtr)
        kvy = Kevery(db=hby.db, lax=False, local=False, rvy=rvy)
        kvy.registerReplyRoutes(router=rtr)
        # Version parser accepts v1 bodies with Version-framed attachments
        Parser(version=Vrsn_2_0, kvy=kvy, rvy=rvy).parse(ims=bytearray(msg))


def test_loaded_v2_oobi_endpoint_replies_bypass_kram(mockHelpingNowUTC):
    config = {
        "kram": {
            "enabled": True,
            "caches": {
                "~": [1000, 5000, 60000, 300000, 5000, 60000, 300000],
            },
        }
    }

    with openHby(name="oobi-src-v2") as src, \
            openHby(name="oobi-dst-v2") as dst:
        hab = src.makeHab(name="wit", isith="1", icount=1,
                          transferable=False, kind=Kinds.cesr)
        msgs = bytearray()
        msgs.extend(hab.makeEndRole(eid=hab.pre,
                                    role=Roles.controller,
                                    stamp=helping.nowIso8601(),
                                    kind=Kinds.cesr))
        msgs.extend(hab.makeLocScheme(url="http://127.0.0.1:5555",
                                      scheme=Schemes.http,
                                      stamp=helping.nowIso8601(),
                                      kind=Kinds.cesr))
        hab.psr.parse(ims=msgs)

        dst.cf.put(config)
        rtr = Router()
        rvy = Revery(db=dst.db, rtr=rtr)
        kvy = Kevery(db=dst.db, cf=dst.cf, enableKram=True,
                     lax=False, local=False, rvy=rvy)
        kvy.registerReplyRoutes(router=rtr)
        prs = Parser(framed=True, kvy=kvy, rvy=rvy)

        # Assert Kramer is enabled
        assert kvy.kramer is not None
        assert kvy.kramer.enabled is True

        # Create record calls and seen lists to track functions
        calls = []
        seen = []

        # Retrieve kramit and processReply functions to wrap and track calls
        original_kramit = kvy.kramer.kramit
        original_processReply = rvy.processReply

        def kramit(msg, kwa=None):
            calls.append((msg.ilk, msg.route))
            return original_kramit(msg, kwa)

        def processReply(serder, *args, **kwa):
            seen.append((serder.route, serder.pvrsn))
            return original_processReply(serder, *args, **kwa)

        kvy.kramer.kramit = kramit
        rvy.processReply = processReply

        oobi = bytearray()
        oobi.extend(hab.loadEndRole(cid=hab.pre,
                                    eid=hab.pre,
                                    role=Roles.controller))
        oobi.extend(hab.loadLocScheme(eid=hab.pre,
                                      scheme=Schemes.http))

        prs.parse(ims=oobi)

        ender = dst.db.ends.get(keys=(hab.pre, Roles.controller, hab.pre))
        assert ender is not None
        assert ender.allowed is True

        locer = dst.db.locs.get(keys=(hab.pre, Schemes.http))
        assert locer is not None
        assert locer.url == "http://127.0.0.1:5555"


        # Assert seen and calls lists
        assert seen == [
            ("/end/role/add", Vrsn_2_0),
            ("/loc/scheme", Vrsn_2_0),
        ]
        assert calls == []
        assert list(dst.db.kramMSGC.getTopItemIter()) == []


def test_v2_oobi_get_controller_stream_bypasses_kram(mockHelpingNowUTC):
    config = {
        "kram": {
            "enabled": True,
            "caches": {
                "~": [1000, 5000, 60000, 300000, 5000, 60000, 300000],
            },
        }
    }

    with openHby(name="oobi-src-v2-http") as src, \
            openHby(name="oobi-dst-v2-http") as dst:
        hab = src.makeHab(name="oobi", isith="1", icount=1,
                          transferable=False, kind=Kinds.cesr)
        msgs = bytearray()
        msgs.extend(hab.makeEndRole(eid=hab.pre,
                                    role=Roles.controller,
                                    stamp=helping.nowIso8601(),
                                    kind=Kinds.cesr))
        msgs.extend(hab.makeLocScheme(url="http://127.0.0.1:5555",
                                      scheme=Schemes.http,
                                      stamp=helping.nowIso8601(),
                                      kind=Kinds.cesr))
        hab.psr.parse(ims=msgs)

        app = falcon.App()
        loadEndingEnds(app, hby=src, default=hab.pre)
        client = testing.TestClient(app)
        rep = client.simulate_get(f"/oobi/{hab.pre}/controller")

        assert rep.status == falcon.HTTP_OK
        assert rep.content

        dst.cf.put(config)
        rtr = Router()
        rvy = Revery(db=dst.db, rtr=rtr)
        kvy = Kevery(db=dst.db, cf=dst.cf, enableKram=True,
                     lax=False, local=False, rvy=rvy)
        kvy.registerReplyRoutes(router=rtr)
        prs = Parser(framed=True, kvy=kvy, rvy=rvy)

        calls = []
        seen = []
        original_kramit = kvy.kramer.kramit
        original_processReply = rvy.processReply

        def kramit(msg, kwa=None):
            calls.append((msg.ilk, msg.route))
            return original_kramit(msg, kwa)

        def processReply(serder, *args, **kwa):
            seen.append((serder.route, serder.pvrsn))
            return original_processReply(serder, *args, **kwa)

        kvy.kramer.kramit = kramit
        rvy.processReply = processReply

        prs.parse(ims=bytearray(rep.content))

        ender = dst.db.ends.get(keys=(hab.pre, Roles.controller, hab.pre))
        assert ender is not None
        assert ender.allowed is True

        locer = dst.db.locs.get(keys=(hab.pre, Schemes.http))
        assert locer is not None
        assert locer.url == "http://127.0.0.1:5555"

        assert seen == [
            ("/loc/scheme", Vrsn_2_0),
            ("/end/role/add", Vrsn_2_0),
        ]
        assert calls == []
        assert list(dst.db.kramMSGC.getTopItemIter()) == []


def test_introduce(mockHelpingNowUTC):
    raw = b'\x05\xaa\x8f-S\x9a\xe9\xfaU\x9c\x02\x9c\x9b\x08Hu'
    salt = Salter(raw=raw).qb64
    assert salt == '0AAFqo8tU5rp-lWcApybCEh1'
    # makHab uses stem=name to make different names have differnt AID pre
    with (openHby(name="wat", base="test", salt=salt, version=Vrsn_1_0) as watHby,
          openHby(name="wit", base="test", salt=salt, version=Vrsn_1_0) as witHby):
        # setup Wes's habitat nontrans
        watHab = watHby.makeHab(name='wes', isith="1", icount=1, transferable=False, version=Vrsn_1_0, kind=Kinds.json)
        assert not watHab.kever.prefixer.transferable
        assert watHab.pre == "BBVDlgWic_rAf-m_v7vz_VvIYAUPErvZgLTfXGNrFRom"
        watKvy = Kevery(db=watHab.db, lax=False, local=False)
        watPsr = Parser(kvy=watKvy, version=Vrsn_1_0)

        # setup Wok's habitat nontrans
        witHab = witHby.makeHab(name='wok', isith="1", icount=1, transferable=False, version=Vrsn_1_0, kind=Kinds.json)
        assert not witHab.kever.prefixer.transferable
        assert witHab.pre == "BKVb58uITf48YoMPz8SBOTVwLgTO9BY4oEXRPoYIOErX"
        witKvy = Kevery(db=witHab.db, lax=False, local=False)

        rtr = Router()
        rvy = Revery(db=witHby.db, rtr=rtr)
        Oobiery(hby=witHby, rvy=rvy)
        witPsr = Parser(kvy=witKvy, rvy=rvy, version=Vrsn_1_0)
        assert witHby.db.oobis.cnt() == 0

        oobi = f"https://localhost:8989/oobi/{watHab.pre}/controller"
        data = dict(
            cid=watHab.pre,
            oobi=oobi
        )

        msg = watHab.reply(route="/introduce", data=data, gvrsn=Vrsn_1_0, version=Vrsn_1_0, kind=Kinds.json)
        assert msg == (b'{"v":"KERI10JSON000127_","t":"rpy","d":"EPEU3V7e2d2mhMWVFDS-oC9z'
                       b'Q8DX8t6ELkhINIaYGFNZ","dt":"2021-01-01T00:00:00.000000+00:00","r'
                       b'":"/introduce","a":{"cid":"BBVDlgWic_rAf-m_v7vz_VvIYAUPErvZgLTfX'
                       b'GNrFRom","oobi":"https://localhost:8989/oobi/BBVDlgWic_rAf-m_v7v'
                       b'z_VvIYAUPErvZgLTfXGNrFRom/controller"}}-VAi-CABBBVDlgWic_rAf-m_v'
                       b'7vz_VvIYAUPErvZgLTfXGNrFRom0BBqF8yHDeXpzDUNIOsDBGezNBdgHafmOYbQ7'
                       b'qw0R5t89FbLA26RwaA3NF9-dU0JpbNuJs7jiEBYbSGeDkbBDDEM')

        witPsr.parseOne(ims=msg)
        assert witHby.db.oobis.cnt() == 1
        obr = witHby.db.oobis.get(keys=(oobi,))
        assert obr.cid == watHab.pre

        # Send one missing fields
        data = dict(cid=watHab.pre)
        msg = watHab.reply(route="/introduce", data=data, gvrsn=Vrsn_1_0, version=Vrsn_1_0, kind=Kinds.json)
        witPsr.parseOne(ims=msg)
        assert witHby.db.oobis.cnt() == 1  # Still one because of the missing 'oobi' field

        # Send one bad scheme
        data = dict(cid=watHab.pre, oobi="ftp://localhost")
        msg = watHab.reply(route="/introduce", data=data, gvrsn=Vrsn_1_0, version=Vrsn_1_0, kind=Kinds.json)
        witPsr.parseOne(ims=msg)
        assert witHby.db.oobis.cnt() == 1  # Still one because of the missing 'oobi' field





class MOOBIEnd:
    """ Test endpoint returning a static MOOBI """
    def __init__(self, hab, url):
        self.hab = hab
        self.url = url

    def on_get(self, req, rep):
        """ Return controller rpy message with embedded controller OOBI

        Args:
            req (Request): Falcon request object
            rep (Response): Falcon response object

        """
        a = {
            "urls": [
                self.url
            ],
            "aid": self.hab.pre
        }

        rpy = self.hab.reply(route="/oobi/controller", data=a, gvrsn=Vrsn_1_0, version=Vrsn_1_0, kind=Kinds.json)
        ser = SerderKERI(raw=rpy)
        rep.status = falcon.HTTP_200
        rep.content_type = "application/json"
        rep.data = ser.raw


def test_authenticator(mockHelpingNowUTC):
    with openHby(name="oobi") as hby:
        authn = Authenticator(hby=hby)

        url = 'http://127.0.0.1:5644/.well-known/keri/oobi/EN9CoGmdCd8fNaYK3FrYUJhmJHL7aZ3OhFZzEutJ5xZZ?name=Root'
        obr = OobiRecord(date=helping.nowIso8601())
        hby.db.woobi.pin(keys=(url,), val=obr)
        url = 'http://127.0.0.1:5644/oobi/EBRzmSCFmG2a5U2OqZF-yUobeSYkW-a3FsN82eZXMxY0'
        obr = OobiRecord(date=helping.nowIso8601())
        hby.db.woobi.pin(keys=(url,), val=obr)

        app = falcon.App()  # falcon.App instances are callable WSGI apps
        loadOobiingEnds(app, hby=hby)

        limit = 2.0
        tock = 0.03125
        doers = authn.doers
        doist = doing.Doist(limit=limit, tock=tock)
        doist.do(doers=doers)

        assert doist.limit == limit

        doist.exit()


# ---------------------------------------------------------------------------
# W-38 / ADR-010: Oobiery (B3-B6, L4, L5) and Authenticator (B7, L6) optional
# diagnostic sinks, owned-versus-injected Clienter, and root-logging hygiene.
# Fake clients/responses only; stores under scratch heads.
# ---------------------------------------------------------------------------

import builtins
import logging as w38_logging
from collections import deque
from types import SimpleNamespace

import pytest

from keri.app import httping, oobiing

W38_SENTINEL = "ZZ-w38-sentinel"
W38_TYPE_ERROR = "diagnostic must be callable or None"
W38_URL = f"http://127.0.0.1:5642/oobi?name={W38_SENTINEL}"


@pytest.fixture
def w38_scratch(tmp_path, monkeypatch):
    from keri.app import configing, keeping, notifying, storing
    from keri.db import basing
    from keri.vdr import eventing as veventing
    for klas in (keeping.Keeper, basing.Baser, veventing.Reger, configing.Configer, notifying.Noter,
                 storing.Mailboxer):
        monkeypatch.setattr(klas, "TempHeadDir", str(tmp_path / "temp"), raising=False)
        monkeypatch.setattr(klas, "HeadDirPath", str(tmp_path / "primary"))
        monkeypatch.setattr(klas, "AltHeadDirPath", str(tmp_path / "alt"))
    (tmp_path / "temp").mkdir()
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    return tmp_path


@pytest.fixture
def w38_root_logging():
    """Isolate the root logger. pytest adds its capture handlers to the root
    only for the call phase, so a test calls the returned ``strip`` first to
    start from a handler-free root; everything is restored afterwards."""
    root = w38_logging.getLogger()
    saved = (list(root.handlers), root.level, root.propagate, root.disabled)
    og = oobiing.logger
    og_saved = (list(og.handlers), og.level, og.propagate, og.disabled)

    def strip():
        for h in list(root.handlers):
            root.removeHandler(h)
        return root
    yield strip
    for h in list(root.handlers):
        root.removeHandler(h)
    for h in saved[0]:
        root.addHandler(h)
    root.setLevel(saved[1])
    root.propagate, root.disabled = saved[2], saved[3]
    for h in list(og.handlers):
        og.removeHandler(h)
    for h in og_saved[0]:
        og.addHandler(h)
    og.setLevel(og_saved[1])
    og.propagate, og.disabled = og_saved[2], og_saved[3]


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
    """A private value: compares unequal and refuses every text conversion."""

    def __eq__(self, other):
        return False

    __hash__ = object.__hash__

    def __str__(self):
        raise AssertionError("selected branch formatted a private value")

    __repr__ = __format__ = __str__


class W38PoisonStr(str):
    """A private header value: behaves as a string for the content-type checks
    the response passes through, but refuses to be formatted or printed."""

    def __format__(self, spec):
        raise AssertionError("selected branch formatted a private value")

    __str__ = __repr__ = lambda self: self.__format__("")


class W38PoisonValueError(ValueError):
    def __str__(self):
        raise AssertionError("selected branch formatted the exception")

    __repr__ = __str__


def _w38_sink(mode):
    return {"default": None, "recording": W38Sink(), "noop": (lambda code: None),
            "raising-runtime": W38Sink(RuntimeError(W38_SENTINEL)),
            "raising-value": W38Sink(W38PoisonValueError())}[mode]


SELECTED = ["recording", "noop", "raising-runtime", "raising-value"]


def _w38_poison_presentation(monkeypatch):
    def poisoned(*a, **k):
        raise AssertionError("selected branch reached legacy presentation")
    monkeypatch.setattr(builtins, "print", poisoned)
    for name in ("info", "error", "basicConfig"):
        monkeypatch.setattr(w38_logging, name, poisoned)
    for name in ("error", "info", "warning", "debug"):
        monkeypatch.setattr(oobiing.logger, name, poisoned)


def _w38_tables(hby):
    def rows(sub):
        return sorted((keys[0], getattr(val, "state", None)) for keys, val in sub.getTopItemIter())
    return {name: rows(getattr(hby.db, name)) for name in ("oobis", "coobi", "eoobi", "roobi", "woobi", "mfa",
                                                             "rmfa")} | {"wkas": sorted(k[0] for k, _ in
                                                                                       hby.db.wkas.getTopItemIter())}


def _w38_oobiery(hby, sink):
    return Oobiery(hby=hby) if sink is None else Oobiery(hby=hby, diagnostic=sink)


def _w38_authn(hby, sink):
    return Authenticator(hby=hby) if sink is None else Authenticator(hby=hby, diagnostic=sink)


def _w38_scenario(name, hby, sink, monkeypatch):
    """Drive one site deterministically; returns the oobiery/authenticator."""
    if name == "L5":
        obr = OobiRecord(date=helping.nowIso8601(), state=Result.resolved)
        hby.db.roobi.put(keys=(W38_URL,), val=obr)
        hby.db.eoobi.put(keys=(W38_URL,), val=OobiRecord(date=helping.nowIso8601()))
        hby.db.oobis.put(keys=(W38_URL,), val=OobiRecord(date=helping.nowIso8601()))
        ob = _w38_oobiery(hby, sink)
        ob.processOobis()
        return ob
    if name == "B3":
        bad = f"http://user:{W38_SENTINEL}@[::1/oobi"
        hby.db.oobis.put(keys=(bad,), val=OobiRecord(date=helping.nowIso8601()))
        ob = _w38_oobiery(hby, sink)
        if sink is not None:
            def raising(url, *a, **k):
                raise W38PoisonValueError()
            monkeypatch.setattr(oobiing, "parse", SimpleNamespace(urlparse=raising, parse_qs=oobiing.parse.parse_qs))
        ob.processOobis()
        return ob
    if name == "B8+B6":
        def factory(**kwa):
            raise RuntimeError(W38_SENTINEL)
        monkeypatch.setattr(httping.http.clienting, "Client", factory)
        hby.db.oobis.put(keys=(W38_URL,), val=OobiRecord(date=helping.nowIso8601()))
        ob = _w38_oobiery(hby, sink)
        ob.processOobis()
        return ob
    if name in ("B4", "B5", "L4"):
        status, ctype = {"B4": (404, "application/cesr"), "B5": (503, "application/cesr"),
                         "L4": (200, "text/plain")}[name]
        if sink is not None and name == "B5":
            status = W38Poison()             # never equal to 404/200: reaches B5, never formatted
        if sink is not None and name == "L4":
            ctype = W38PoisonStr("text/plain")   # matches no CESR type: reaches L4, never formatted
        hby.db.coobi.put(keys=(W38_URL,), val=OobiRecord(date=helping.nowIso8601()))
        ob = _w38_oobiery(hby, sink)
        ob.clients[W38_URL] = SimpleNamespace(responses=deque([dict(status=status, headers={"Content-Type": ctype},
                                                                    body=b"")]))
        ob.processClients()
        return ob
    if name == "B7":
        hby.db.mfa.put(keys=(W38_URL,), val=OobiRecord(date=helping.nowIso8601(), cid="EW38cid"))
        au = _w38_authn(hby, sink)
        au.clients[W38_URL] = SimpleNamespace(responses=deque([dict(status=200, headers={}, body=b"")]))
        au.processMultiFactorAuth()
        return au
    if name == "L6":
        bad = f"http://127.0.0.1:5642/not-well-known?q={W38_SENTINEL}"
        hby.db.woobi.put(keys=(bad,), val=OobiRecord(date=helping.nowIso8601()))
        au = _w38_authn(hby, sink)
        au.processWoobis()
        return au
    raise AssertionError(name)


W38_CODES = {
    "L5": ["oobiery.url.already_resolved"],
    "B3": ["oobiery.url.invalid"],
    "B8+B6": ["clienter.connect.failed", "oobiery.client.unavailable"],
    "B4": ["oobiery.response.not_found"],
    "B5": ["oobiery.response.bad_status"],
    "L4": ["oobiery.response.bad_content_type"],
    "B7": ["authenticator.mfa.succeeded"],
    "L6": ["authenticator.woobi.invalid"],
}


def _w38_default(name, w38_scratch, monkeypatch, capsys):
    logged = []
    monkeypatch.setattr(w38_logging, "info", lambda *a, **k: logged.append(("info", a, k)))
    monkeypatch.setattr(w38_logging, "error", lambda *a, **k: logged.append(("error", a, k)))
    monkeypatch.setattr(oobiing.logger, "error", lambda *a, **k: logged.append(("ogler.error", a, k)))
    with openHby(name=f"w38-{name.lower().replace('+', '')}", salt=Salter(raw=b'w38-oobi-0123456').qb64) as hby:
        ob = _w38_scenario(name, hby, None, monkeypatch)
        out, err = capsys.readouterr()
        return out, err, logged, _w38_tables(hby), list(getattr(ob, "cues", []))


def _w38_selected(name, mode, w38_scratch, monkeypatch, capsys):
    sink = _w38_sink(mode)
    with openHby(name=f"w38-{name.lower().replace('+', '')}", salt=Salter(raw=b'w38-oobi-0123456').qb64) as hby:
        _w38_poison_presentation(monkeypatch)
        ob = _w38_scenario(name, hby, sink, monkeypatch)
        monkeypatch.setattr(builtins, "print", print)
        out, err = capsys.readouterr()
        return sink, out, err, _w38_tables(hby), list(getattr(ob, "cues", []))


W38_DEFAULTS = {
    "L5": ("", [("info", (f"OOBI {W38_URL} already resolved, skipping",), {})]),
    "B3": ("error requesting invalid OOBI URL Invalid IPv6 URL http://user:" + W38_SENTINEL + "@[::1/oobi\n", []),
    "B8+B6": (f"error establishing client connection={W38_SENTINEL}\nerror getting client for {W38_URL}, "
              "aborting OOBI\n", []),
    "B4": (f"{W38_URL} not found\n", []),
    "B5": ("invalid status for oobi response: 503\n", []),
    "L4": ("", [("ogler.error", ("invalid content type for oobi response: text/plain",), {})]),
    "B7": (f"{W38_URL} succeeded\n", []),
    "L6": ("", [("error", (f"wurl http://127.0.0.1:5642/not-well-known?q={W38_SENTINEL} is not a valid well "
                           "known OOBI for multi-factor auth",), {})]),
}


@pytest.mark.parametrize("name", sorted(W38_CODES))
def test_w38_default_presentation_is_exactly_the_original(w38_scratch, monkeypatch, capsys, name):
    out, err, logged, tables, cues = _w38_default(name, w38_scratch, monkeypatch, capsys)
    assert (out, logged) == W38_DEFAULTS[name] and err == ""


@pytest.mark.parametrize("mode", SELECTED)
@pytest.mark.parametrize("name", sorted(W38_CODES))
def test_w38_selected_emits_only_codes_and_keeps_state(w38_scratch, monkeypatch, capsys, name, mode):
    _, _, _, default_tables, default_cues = _w38_default(name, w38_scratch, monkeypatch, capsys)
    sink, out, err, tables, cues = _w38_selected(name, mode, w38_scratch, monkeypatch, capsys)
    assert out == "" and err == ""
    assert tables == default_tables and cues == default_cues          # T4: same transitions
    if mode != "noop":
        assert sink.calls == [((code,), {}) for code in W38_CODES[name]]


@pytest.mark.parametrize("exc", [KeyboardInterrupt, SystemExit, GeneratorExit])
@pytest.mark.parametrize("name", ["B8+B6", "B4", "B7", "L5", "L6"])
def test_w38_process_control_from_the_sink_stays_visible(w38_scratch, monkeypatch, name, exc):
    with openHby(name="w38-pc", salt=Salter(raw=b'w38-oobi-0123456').qb64) as hby:
        with pytest.raises(exc):
            _w38_scenario(name, hby, W38Sink(exc()), monkeypatch)


def test_w38_a_value_error_from_the_sink_is_not_reclassified_as_an_invalid_url(w38_scratch, monkeypatch, capsys):
    sink, out, err, tables, _ = _w38_selected("B8+B6", "raising-value", w38_scratch, monkeypatch, capsys)
    assert sink.codes == ["clienter.connect.failed", "oobiery.client.unavailable"]      # no oobiery.url.invalid
    assert (out, err) == ("", "") and tables["oobis"] == [] and tables["coobi"] == []


@pytest.mark.parametrize("seed_root", [False, True])
def test_w38_selected_l5_l6_never_touch_root_logging(w38_scratch, w38_root_logging, monkeypatch, capsys,
                                                     seed_root):
    root = w38_root_logging()
    if seed_root:
        root.addHandler(w38_logging.NullHandler())
    before = (list(root.handlers), root.level)
    for name in ("L5", "L6"):
        with monkeypatch.context() as mp:
            sink, *_ = _w38_selected(name, "recording", w38_scratch, mp, capsys)
        assert sink.codes == W38_CODES[name]
    assert (list(root.handlers), root.level) == before


def test_w38_selected_ogler_sites_stay_silent_at_an_enabled_error_level(w38_scratch, w38_root_logging,
                                                                        monkeypatch, capsys):
    """T7: ogler L4 with a live ERROR-level capture handler; selected mode must
    emit nothing through it (filtering cannot hide a leak), default emits once."""
    w38_root_logging()
    og = oobiing.logger
    records = []

    class Capture(w38_logging.Handler):
        def emit(self, record):
            records.append(record.getMessage())
    handler = Capture(level=w38_logging.ERROR)
    og.addHandler(handler)
    og.setLevel(w38_logging.ERROR)
    og.disabled = False
    before = (list(og.handlers), og.level, og.propagate)
    for sink in (W38Sink(), None):
        with openHby(name="w38-ogl", salt=Salter(raw=b'w38-oobi-0123456').qb64) as hby:
            _w38_scenario("L4", hby, sink, monkeypatch)
    assert records == ["invalid content type for oobi response: text/plain"]     # only the default run
    assert (list(og.handlers), og.level, og.propagate) == before


def test_w38_old_positional_call_forms_still_work(w38_scratch):
    with openHby(name="w38-pos", salt=Salter(raw=b'w38-oobi-0123456').qb64) as hby:
        injected = httping.Clienter()
        ob = Oobiery(hby, None, injected, None, None)
        au = Authenticator(hby, injected)
        assert ob.clienter is injected and au.clienter is injected
        assert ob.diagnostic is None and au.diagnostic is None
        assert Oobiery(hby).clienter.diagnostic is None and Authenticator(hby).clienter.diagnostic is None
        falsey = W38Sink.__new__(type("FalseySink", (W38Sink,), {"__bool__": lambda self: False}))
        falsey.calls, falsey.raises = [], None
        ob = Oobiery(hby, diagnostic=falsey)
        assert ob.diagnostic is falsey and ob.clienter.diagnostic is falsey      # falsey sink stays selected


def test_w38_default_l5_l6_keep_the_stdlib_basicconfig_side_effect(w38_scratch, w38_root_logging, monkeypatch):
    root = w38_root_logging()
    assert root.handlers == []
    with openHby(name="w38-root", salt=Salter(raw=b'w38-oobi-0123456').qb64) as hby:
        _w38_scenario("L6", hby, None, monkeypatch)
    assert len(root.handlers) == 1          # the old module-level logging.error installed a handler


def test_w38_owned_children_inherit_and_injected_children_are_untouched(w38_scratch, monkeypatch):
    calls = []

    class SpyClienter(httping.Clienter):
        def __init__(self, *args, **kwa):
            calls.append((args, kwa))
            super().__init__(**kwa)
    monkeypatch.setattr(oobiing, "Clienter", SpyClienter)
    sink = W38Sink()

    class FalseyClienter(httping.Clienter):
        def __bool__(self):
            return False
    with openHby(name="w38-own", salt=Salter(raw=b'w38-oobi-0123456').qb64) as hby:
        Oobiery(hby=hby)
        Oobiery(hby=hby, diagnostic=sink)
        Authenticator(hby=hby)
        Authenticator(hby, None, diagnostic=sink)
        assert calls == [((), {}), ((), {"diagnostic": sink}), ((), {}), ((), {"diagnostic": sink})]
        injected = httping.Clienter()
        ob, au = Oobiery(hby=hby, clienter=injected, diagnostic=sink), Authenticator(hby, injected, diagnostic=sink)
        assert ob.clienter is injected and au.clienter is injected and injected.diagnostic is None
        falsey = FalseyClienter()
        calls.clear()
        ob, au = Oobiery(hby=hby, clienter=falsey, diagnostic=sink), Authenticator(hby, falsey, diagnostic=sink)
        assert ob.clienter is not falsey and ob.clienter.diagnostic is sink       # `clienter or Clienter()`
        assert au.clienter is falsey and falsey.diagnostic is None                # `is not None`
        assert calls == [((), {"diagnostic": sink})]


def test_w38_instances_are_isolated(w38_scratch, monkeypatch, capsys):
    def factory(**kwa):
        raise RuntimeError("x")
    monkeypatch.setattr(httping.http.clienting, "Client", factory)
    a, b = W38Sink(), W38Sink()
    with openHby(name="w38-iso", salt=Salter(raw=b'w38-oobi-0123456').qb64) as hby:
        oa, ob, od = Oobiery(hby=hby, diagnostic=a), Oobiery(hby=hby, diagnostic=b), Oobiery(hby=hby)
        oa.request("http://127.0.0.1:1/oobi", OobiRecord())
        od.request("http://127.0.0.1:1/oobi", OobiRecord())
        ob.request("http://127.0.0.1:1/oobi", OobiRecord())
    assert a.codes == b.codes == ["clienter.connect.failed", "oobiery.client.unavailable"]
    assert capsys.readouterr().out == ("error establishing client connection=x\nerror getting client for "
                                       "http://127.0.0.1:1/oobi, aborting OOBI\n")


class W38PoisonArg:
    def __getattr__(self, name):
        raise AssertionError("constructor touched an argument before validating the sink")

    def __bool__(self):
        raise AssertionError("constructor evaluated an argument before validating the sink")


@pytest.mark.parametrize("bad", [0, "x", object()])
def test_w38_constructors_validate_the_sink_first(monkeypatch, bad):
    calls = []
    monkeypatch.setattr(oobiing, "Clienter", lambda *a, **k: calls.append("clienter"))
    monkeypatch.setattr(oobiing, "Router", lambda *a, **k: calls.append("router"))
    monkeypatch.setattr(oobiing, "Organizer", lambda *a, **k: calls.append("organizer"))
    for build in (lambda: Oobiery(W38PoisonArg(), W38PoisonArg(), W38PoisonArg(), W38PoisonArg(), W38PoisonArg(),
                                  diagnostic=bad),
                  lambda: Authenticator(W38PoisonArg(), W38PoisonArg(), diagnostic=bad)):
        with pytest.raises(TypeError) as ex:
            build()
        assert str(ex.value) == W38_TYPE_ERROR
    assert calls == []
    with pytest.raises(TypeError):
        Oobiery(W38PoisonArg(), None, None, None, None, print)
    with pytest.raises(TypeError):
        Authenticator(W38PoisonArg(), None, print)
