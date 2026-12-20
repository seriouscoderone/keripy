# -*- encoding: utf-8 -*-
"""
tests.db.dbing module

"""

import logging
import os

from hio.base import doing
from hio.help import ogler
from hio.core.tcp import clienting, serving

from keri import Version, Kinds
from keri.core import Salter, Diger, MtrDex, incept
from keri.app import Director, Directant, Reactor, openHby, runController
from keri.demo import setupDemoController



def test_directing_defaults_use_hab_version_and_kind():
    with openHby(name="director-defaults", base="test") as hby:
        hab = hby.makeHab(name="director-defaults", kind=Kinds.cesr)
        client = clienting.Client(host='127.0.0.1', port=5631)

        director = Director(hab=hab, client=client)
        reactor = Reactor(hab=hab, client=client)

        assert director.version == Version
        assert director.kind == Kinds.cesr
        assert reactor.parser.version == Version


def test_directing_basic(unused_tcp_port_factory):
    """
    Test directing
    """
    ogler.resetLevel(level=logging.INFO)

    raw = b"raw salt to test"

    #  create bob signers and secrecies
    bobSigners = Salter(raw=raw).signers(count=8, path="bob", temp=True)
    bobSecrecies = [[signer.qb64] for signer in bobSigners]

    # bob inception transferable (nxt digest not empty)
    bobSerder = incept(keys=[bobSigners[0].verfer.qb64],
                                ndigs=[Diger(ser=bobSigners[1].verfer.qb64b).qb64],
                                code=MtrDex.Blake3_256, kind=Kinds.cesr)

    bob = bobSerder.ked["i"]
    assert bob == 'EOzUwijAAd525ZSKOID4E-wEtOeJdzxcjfDBfyd3JiB1'


    #  create eve signers and secrecies
    eveSigners = Salter(raw=raw).signers(count=8, path="eve", temp=True)
    eveSecrecies = [[signer.qb64] for signer in eveSigners]

    # eve inception transferable (nxt digest not empty)
    eveSerder = incept(keys=[eveSigners[0].verfer.qb64],
                                ndigs=[Diger(ser=eveSigners[1].verfer.qb64b).qb64],
                                code=MtrDex.Blake3_256, kind=Kinds.cesr)

    eve = eveSerder.ked["i"]
    assert eve == 'EBHhT6J7lAlaMPL4IseuNbvTuDktQ5epySJNwXL1Je61'


    with (openHby(name="eve", base="test") as eveHby,
          openHby(name="bob", base="test") as bobHby):

        limit = 1.0
        tock = 0.03125
        doist = doing.Doist(limit=limit, tock=tock)

        bobPort = unused_tcp_port_factory()
        evePort = unused_tcp_port_factory()

        # setup bob
        bobHab = bobHby.makeHab(name="Bob", secrecies=bobSecrecies, kind=Kinds.cesr)
        assert bobHab.iserder.said == bobSerder.said
        assert bobHab.pre == bob

        bobClient = clienting.Client(tymth=doist.tymen(), host='127.0.0.1', port=evePort)
        bobClientDoer = clienting.ClientDoer(tymth=doist.tymen(), client=bobClient)

        bobDirector = Director(hab=bobHab, client=bobClient)
        assert bobDirector.hab == bobHab
        assert bobDirector.client == bobClient
        assert id(bobDirector.hab.kvy.kevers) == id(bobHab.kevers)
        assert bobDirector.hab.kvy.db == bobHby.db

        bobReactor = Reactor(hab=bobHab, client=bobClient)
        assert bobReactor.hab == bobHab
        assert bobReactor.client == bobClient
        assert id(bobReactor.hab.kvy.kevers) == id(bobHab.kevers)
        assert bobReactor.hab.kvy.db == bobHby.db
        assert id(bobReactor.parser.ims) == id(bobReactor.client.rxbs)
        assert id(bobReactor.client.rxbs) == id(bobDirector.client.rxbs)

        bobServer = serving.Server(host="", port=bobPort)
        bobServerDoer = serving.ServerDoer(server=bobServer)

        bobDirectant = Directant(hab=bobHab, server=bobServer)
        assert bobDirectant.hab == bobHab
        assert bobDirectant.server == bobServer
        # Bob's Reactants created on demand

        # setup eve
        eveHab = eveHby.makeHab(name="Eve", secrecies=eveSecrecies, kind=Kinds.cesr)
        print(eveHab.iserder.pretty())
        print(eveSerder.pretty())
        assert eveHab.iserder.said == eveSerder.said
        assert eveHab.pre == eve

        eveClient = clienting.Client(tymth=doist.tymen(), host='127.0.0.1', port=bobPort)
        eveClientDoer = clienting.ClientDoer(tymth=doist.tymen(), client=eveClient)

        eveDirector = Director(hab=eveHab, client=eveClient)
        assert eveDirector.hab == eveHab
        assert eveDirector.client == eveClient
        assert id(eveDirector.hab.kvy.kevers) == id(eveHab.kevers)
        assert eveDirector.hab.kvy.db == eveHby.db

        eveReactor = Reactor(hab=eveHab, client=eveClient)
        assert eveReactor.hab == eveHab
        assert eveReactor.client == eveClient
        assert id(eveReactor.hab.kvy.kevers) == id(eveHab.kevers)
        assert eveReactor.hab.kvy.db == eveHby.db
        assert id(eveReactor.parser.ims) == id(eveReactor.client.rxbs)
        assert id(eveReactor.client.rxbs) == id(eveDirector.client.rxbs)

        eveServer = serving.Server(host="", port=evePort)
        eveServerDoer = serving.ServerDoer(server=eveServer)

        eveDirectant = Directant(hab=eveHab, server=eveServer)
        assert eveDirectant.hab == eveHab
        assert eveDirectant.server == eveServer
        # Eve's Reactants created on demand

        bobMsgTx = b"Hi Eve I am  Bob"
        bobDirector.client.tx(bobMsgTx)

        eveMsgTx = b"Hi Bob its me Eve"
        eveDirector.client.tx(eveMsgTx)

        doers = [bobClientDoer, bobDirector, bobReactor, bobServerDoer, bobDirectant,
                 eveClientDoer, eveDirector, eveReactor, eveServerDoer, eveDirectant]
        doist.do(doers=doers)
        assert doist.tyme == limit

        assert bobClient.opened is False
        assert bobServer.opened is False
        assert eveClient.opened is False
        assert eveServer.opened is False

        assert not bobClient.txbs
        ca, ix = list(eveServer.ixes.items())[0]
        eveMsgRx = bytes(ix.rxbs)  # ColdStart Error flushes buffer
        assert eveMsgRx == b''
        # assert eveMsgRx == bobMsgTx

        assert not eveClient.txbs
        ca, ix = list(bobServer.ixes.items())[0]
        bobMsgRx = bytes(ix.rxbs)  # ColdStart Error flushes buffer
        assert bobMsgRx == b''
        # assert bobMsgRx == eveMsgTx

    assert not os.path.exists(eveHby.db.path)
    assert not os.path.exists(bobHby.db.path)

    ogler.resetLevel(level=ogler.level)
    """End Test"""


def test_runcontroller_demo(unused_tcp_port_factory):
    """
    Test demo runController function
    """
    ogler.resetLevel(level=logging.DEBUG)

    name = "bob"  # must be one of 'bob', 'sam', 'eve'
    remote = unused_tcp_port_factory()
    local = unused_tcp_port_factory()
    expire = 1.0

    raw = b"raw salt to test"

    #  create secrecies
    secrecies = [[signer.qb64] for signer in
                 Salter(raw=raw).signers(count=8,
                                                path=name,
                                                temp=True)]

    doers = setupDemoController(secrecies=secrecies,
                                name=name,
                                remotePort=remote,
                                localPort=local,
                                kind=Kinds.cesr)

    runController(doers=doers, expire=expire)

    ogler.resetLevel(level=ogler.level)
    """End Test"""



# ---------------------------------------------------------------------------
# W-50 (ADR-012 Set W, LC-DIAG): Directant stores the sink and passes it to each
# future Reactant, which passes it to its own Tevery. None omits the keyword.
# The TCP Exchanger stays whatever the caller supplied (setupWitness: absent).
# ---------------------------------------------------------------------------

import inspect

import pytest

from keri.app import directing, openHab
from keri.vdr import Verifier, eventing as w50ev

W50_TYPE_ERROR = "diagnostic must be callable or None"


class W50Sink:
    def __init__(self):
        self.calls = []

    def __call__(self, *args, **kwa):
        self.calls.append((args, kwa))


class W50Hostile:
    def __repr__(self):
        raise AssertionError("formatted the rejected object")

    __str__ = __repr__

    def __bool__(self):
        raise AssertionError("tested the truth of the rejected object")


def test_w50_directing_signatures_are_exactly_the_adr012_abi():
    assert str(inspect.signature(directing.Directant)) == \
        "(hab, server, verifier=None, exchanger=None, doers=None, *, diagnostic=None, **kwa)"
    assert str(inspect.signature(directing.Reactant)) == \
        "(hab, remoter, verifier=None, exchanger=None, doers=None, *, diagnostic=None, **kwa)"


@pytest.mark.parametrize("bad", [0, "", b"", "print", W50Hostile()])
def test_w50_directant_and_reactant_validate_the_sink_first(monkeypatch, bad):
    def boom(*a, **k):
        raise AssertionError("effect before validation")
    monkeypatch.setattr(doing.DoDoer, "__init__", boom)
    monkeypatch.setattr(directing, "Revery", boom)
    monkeypatch.setattr(directing, "Kevery", boom)
    monkeypatch.setattr(directing, "Tevery", boom)
    for klas, second in ((directing.Directant, "server"), (directing.Reactant, "remoter")):
        with pytest.raises(TypeError) as ex:
            klas(hab=W50Hostile(), **{second: W50Hostile()}, diagnostic=bad)
        assert str(ex.value) == W50_TYPE_ERROR


def _w50_connect_two(port, directant, server):
    """Open two loopback connections after the Directant runs; return its Reactants."""
    clients = [clienting.Client(ha=("127.0.0.1", port)) for _ in range(2)]
    doist = doing.Doist(tock=0.03125, real=True, limit=5.0,
                        doers=[serving.ServerDoer(server=server), directant])
    doist.enter()
    try:
        for _ in range(4):                                  # the Directant is already running
            doist.recur()
        assert directant.rants == {}
        for client in clients:
            client.reopen()
        for _ in range(200):
            for client in clients:
                client.serviceConnect()
            doist.recur()
            if len(directant.rants) == 2:
                break
        return list(directant.rants.values())
    finally:
        for client in clients:
            client.close()
        doist.exit()


@pytest.mark.parametrize("selected", [True, False])
def test_w50_directant_passes_the_sink_to_each_future_reactant_and_tevery(monkeypatch, unused_tcp_port_factory,
                                                                          selected):
    seen = []
    init = directing.Reactant.__init__

    def spy(self, *pa, **kwa):
        seen.append(dict(kwa))
        return init(self, *pa, **kwa)
    monkeypatch.setattr(directing.Reactant, "__init__", spy)
    teverySeen = []
    tinit = w50ev.Tevery.__init__

    def tspy(self, *pa, **kwa):
        teverySeen.append(dict(kwa))
        return tinit(self, *pa, **kwa)
    monkeypatch.setattr(w50ev.Tevery, "__init__", tspy)

    sink = W50Sink() if selected else None
    port = unused_tcp_port_factory()
    with openHab(name="w50dir", temp=True, transferable=False) as (hby, hab):
        reger = w50ev.Reger(name="w50dir", temp=True)
        try:
            verifier = Verifier(hby=hby, reger=reger)
            server = serving.Server(host="127.0.0.1", port=port)
            kw = dict(diagnostic=sink) if selected else {}
            directant = directing.Directant(hab=hab, server=server, verifier=verifier, **kw)
            assert directant.diagnostic is sink
            teverySeen.clear()
            rants = _w50_connect_two(port, directant, server)
            assert len(rants) == 2 and rants[0] is not rants[1]
            for rant in rants:
                assert rant.diagnostic is sink and rant.tevery.diagnostic is sink
                assert rant.tevery.reger is reger and rant.exchanger is None
            if selected:
                assert [k.get("diagnostic") for k in seen] == [sink, sink]
                assert [k.get("diagnostic") for k in teverySeen] == [sink, sink]
            else:
                assert not [k for k in seen if "diagnostic" in k]
                assert not [k for k in teverySeen if "diagnostic" in k]
            assert sink is None or sink.calls == []
        finally:
            reger.close(clear=True)


def test_w50_reactant_without_verifier_has_no_tevery_and_keeps_its_sink():
    class Remoter:
        rxbs = bytearray()

        def wind(self, tymth):
            pass
    sink = W50Sink()
    with openHab(name="w50rct", temp=True, transferable=False) as (hby, hab):
        rant = directing.Reactant(hab=hab, remoter=Remoter(), diagnostic=sink)
        assert rant.tevery is None and rant.diagnostic is sink and rant.exchanger is None


if __name__ == "__main__":
    pass
    #test_runcontroller_demo_fix()
