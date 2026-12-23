# -*- encoding: utf-8 -*-
"""W-82 R6/F-75: the owned witness graph never reaches its Verifier's own processors.

ADR-011 Step (c) Wave A (P6-ADR011-step-c-and-daemon.md, R6). Test only, no
Verifier edit. ``setupWitness`` builds ``Verifier(hby, reger)`` whose ``setup``
makes a private ``Tevery`` with no diagnostic sink and a ``Parser`` over it
(vdr/verifying.py:144-145). The graph uses that Verifier only for ``.reger``:
the HTTP Tevery and every TCP Reactant's Tevery are separate instances that
carry the selected sink.

A class-level spy records every call into the Tevery, Parser and Verifier
processing methods by receiver identity. Real loopback HTTP and TCP traffic
then drives witness KEL processing, both receipt paths, TEL processing and
anchorless escrow recurrence on each transport. The positive control calls the
Verifier's own processors through the same spy and must be recorded. Any hit
on the Verifier, its ``tvy`` or its ``psr`` during traffic fails the test and
requires a fresh advisor consultation before anything changes."""

import contextlib
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace

import pytest
from hio.base import doing
from hio.core import http
from hio.core.tcp import serving as hserving

from keri.app import configing, habbing, indirecting, keeping, notifying, storing
from keri.app.httping import CESR_ATTACHMENT_HEADER, CESR_CONTENT_TYPE
from keri.core import Salter, parsing
from keri.core.coring import Diger, Seqner
from keri.db import basing, dbing
from keri.kering import TraitDex, Vrsn_1_0
from keri.vdr import eventing as veventing
from keri.vdr import verifying

SINK_CODES = ("witness.start.initialized",)
TOCK = 0.03125

# Every processing entry point of the three classes; receivers are told apart by identity.
SPIED = {
    veventing.Tevery: ("processEvent", "processQuery", "processReplyRegistryTxnState",
                       "processReplyCredentialTxnState", "processEscrows"),
    parsing.Parser: ("parse", "parseOne", "parseOneBare", "allParsator", "onceParsator", "parsator",
                     "groupParsator", "msgParsator", "msgProcess"),
    verifying.Verifier: ("processMessages", "processCredential", "processACDC", "processEscrows",
                         "saveCredential", "query"),
}


# ---- isolation -------------------------------------------------------------------------

def _private_parent():
    """A canonical private per-user parent whose ancestors are root/euid owned, no g/o write."""
    if sys.platform == "darwin":
        out = subprocess.run(["/usr/bin/getconf", "DARWIN_USER_TEMP_DIR"], capture_output=True,
                             text=True, check=True).stdout.strip()
        parent = os.path.realpath(out)
    else:
        parent = os.path.realpath(os.environ.get("XDG_RUNTIME_DIR", ""))
    assert parent and os.path.isabs(parent), "no private per-user parent: isolation cannot be shown"
    path = parent
    while True:
        st = os.lstat(path)
        assert stat.S_ISDIR(st.st_mode) and st.st_uid in (0, os.geteuid()), path
        if path != parent:
            assert not st.st_mode & 0o022, f"unsafe ancestor {path}"
        if path == "/":
            break
        path = os.path.dirname(path)
    assert os.lstat(parent).st_uid == os.geteuid() and not os.lstat(parent).st_mode & 0o077
    return parent


def _remove_sandbox(path):
    for root, dirs, _ in os.walk(path):
        for d in dirs:
            with contextlib.suppress(FileNotFoundError):
                os.chmod(os.path.join(root, d), 0o700, follow_symlinks=False)
    shutil.rmtree(path)
    assert not os.path.lexists(path)


STORE_CLASSES = (dbing.LMDBer, keeping.Keeper, basing.Baser, veventing.Reger, configing.Configer,
                 notifying.Noter, storing.Mailboxer)


@pytest.fixture
def box(monkeypatch):
    root = tempfile.mkdtemp(prefix="kli-w82-", dir=_private_parent())
    os.chmod(root, 0o700)
    for sub in ("primary", "alt", "temp", "home"):
        os.mkdir(os.path.join(root, sub), 0o700)
    for klas in STORE_CLASSES:
        monkeypatch.setattr(klas, "TempHeadDir", os.path.join(root, "temp"), raising=False)
        monkeypatch.setattr(klas, "HeadDirPath", os.path.join(root, "primary"), raising=False)
        monkeypatch.setattr(klas, "AltHeadDirPath", os.path.join(root, "alt"), raising=False)
    monkeypatch.setenv("HOME", os.path.join(root, "home"))
    try:
        with contextlib.ExitStack() as stack:
            yield SimpleNamespace(root=root, stack=stack)
    finally:
        _remove_sandbox(root)


def _inside(box, path):
    real = os.path.realpath(path)
    return real == box.root or real.startswith(box.root + os.sep)


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# ---- the owned witness graph -----------------------------------------------------------

class Sink:
    def __init__(self):
        self.codes = []

    def __call__(self, code):
        self.codes.append(code)


def _close_graph(doers, owned):
    for resource in reversed(owned):
        with contextlib.suppress(Exception):
            resource.closeClients() if hasattr(resource, "closeClients") else resource.close()
    for doer in doers:
        if isinstance(doer, (http.ServerDoer, hserving.ServerDoer)):
            with contextlib.suppress(Exception):
                doer.server.close()


def _graph(box, *, tcp=True):
    hby = box.stack.enter_context(habbing.openHby(name="w82wit", temp=True,
                                                  salt=Salter(raw=b"w82-witness-salt").qb64))
    hab = hby.makeHab(name="wit", transferable=False)
    reger = veventing.Reger(name="wit", db=hby.db, temp=True)
    box.stack.callback(reger.close, clear=True)
    mbx = storing.Mailboxer(name="wit", temp=True)
    box.stack.callback(mbx.close, clear=True)
    for path in (hby.db.path, hby.ks.path, reger.path, mbx.path):
        assert _inside(box, path), "store outside the sandbox"
    owned, sink = [], Sink()
    httpPort, tcpPort = _free_port(), (_free_port() if tcp else None)
    doers = indirecting.setupWitness(hby=hby, alias="wit", mbx=mbx, tcpPort=tcpPort, httpPort=httpPort,
                                     reger=reger, httpHost="127.0.0.1", tcpHost="127.0.0.1",
                                     owner=owned.append, diagnostic=sink)
    box.stack.callback(_close_graph, doers, owned)
    witStart = next(d for d in doers if isinstance(d, indirecting.WitnessStart))
    return SimpleNamespace(hby=hby, hab=hab, reger=reger, mbx=mbx, owned=owned, doers=doers, sink=sink,
                           httpPort=httpPort, tcpPort=tcpPort, witStart=witStart)


# ---- the spy -----------------------------------------------------------------------------

class Spy:
    """Class-level recorder of (class, method, receiver, receiver's sink at call time)."""

    def __init__(self, monkeypatch):
        self.calls, self.made = [], []
        for klas, names in SPIED.items():
            for name in names:
                monkeypatch.setattr(klas, name, self._wrap(klas, name, getattr(klas, name)))
        for klas in (veventing.Tevery, verifying.Verifier):
            monkeypatch.setattr(klas, "__init__", self._made(klas.__init__))

    def _wrap(self, klas, name, orig):
        calls = self.calls

        def spied(this, *pa, **kwa):
            calls.append((klas.__name__, name, this, getattr(this, "diagnostic", None)))
            return orig(this, *pa, **kwa)
        spied.__name__ = name
        return spied

    def _made(self, init):
        made = self.made

        def spied(this, *pa, **kwa):
            init(this, *pa, **kwa)
            made.append(this)
        return spied

    def on(self, receiver, klas=None, name=None):
        return [c for c in self.calls if c[2] is receiver
                and (klas is None or c[0] == klas) and (name is None or c[1] == name)]

    def internal(self, verifier):
        """Every recorded reach of the Verifier, its own Tevery or its own Parser."""
        own = (verifier, verifier.tvy, verifier.psr)
        return [(k, n) for k, n, this, _ in self.calls if any(this is o for o in own)]


# ---- controller traffic ------------------------------------------------------------------

class Controller:
    """A transferable controller witnessed by ``wit`` with two anchored NoBackers registries."""

    def __init__(self, box, wit):
        self.hby = box.stack.enter_context(habbing.openHby(name="w82ctl", temp=True,
                                                           salt=Salter(raw=b"w82-control-salt").qb64))
        self.hab = self.hby.makeHab(name="ctl", transferable=True, wits=[wit], toad=1)
        self.reger = veventing.Reger(name="ctl", db=self.hby.db, temp=True)
        box.stack.callback(self.reger.close, clear=True)
        self.tvy = veventing.Tevery(reger=self.reger, db=self.hby.db, local=False)
        self.icp = self.event(0)
        self.regs = {}
        for tag in ("http", "tcp"):
            vcp = veventing.incept(self.hab.pre, baks=[], toad=0, cnfg=[TraitDex.NoBackers], version=Vrsn_1_0,
                                   nonce=Salter(raw=(b"w82-reg-nonce-" + tag.encode()).ljust(16, b"0")).qb64)
            self.hab.interact(data=[dict(i=vcp.pre, s=vcp.snh, d=vcp.said)])
            kever = self.hab.kever
            self.tvy.processEvent(serder=vcp, seqner=Seqner(sn=kever.sn), saider=Diger(qb64=kever.serder.said))
            self.regs[tag] = SimpleNamespace(regk=vcp.pre, tel=bytes(self.reger.cloneTvtAt(vcp.pre)),
                                             ixn=self.event(kever.sn), sn=kever.sn)

    def event(self, sn):
        dig = self.hby.db.kels.getLast(keys=self.hab.pre, on=sn)
        return bytes(self.hby.db.cloneEvtMsg(pre=self.hab.pre, fn=sn, dig=dig))


def _http(port, method, path, body, headers=()):
    head = [f"{method} {path} HTTP/1.1", f"Host: 127.0.0.1:{port}", f"Content-Length: {len(body)}",
            "Connection: close", *headers]
    s = socket.create_connection(("127.0.0.1", port), timeout=2)
    s.sendall(("\r\n".join(head) + "\r\n\r\n").encode() + body)
    s.setblocking(False)
    return s


def _drain(sock, into):
    while True:
        try:
            data = sock.recv(65536)
        except BlockingIOError:
            return False
        if not data:
            return True
        into.extend(data)


def _pump(doist, until, limit=600):
    for _ in range(limit):
        doist.recur()
        if until():
            return True
    return False


def _escrowed(reger):
    """Registry prefixes currently held in the anchorless escrow."""
    found = set()
    for keys, _, _ in reger.taes.getAllItemIter():
        pre = keys[0] if isinstance(keys, tuple) else keys
        found.add(pre if isinstance(pre, str) else bytes(pre).decode())
    return found


def _split(msg):
    """(serder raw, attachment text) of one framed KEL event message."""
    from keri.core import SerderKERI
    serder = SerderKERI(raw=bytearray(msg))
    return serder.raw, bytes(msg[serder.size:]).decode()


# ---- tests -------------------------------------------------------------------------------

def test_r6_the_graph_builds_one_verifier_whose_own_tevery_has_no_sink(box, monkeypatch):
    spy = Spy(monkeypatch)
    g = _graph(box)
    verifiers = [o for o in spy.made if isinstance(o, verifying.Verifier)]
    assert len(verifiers) == 1
    verifier = verifiers[0]
    directant = next(d for d in g.doers if type(d).__name__ == "Directant")
    assert directant.verifier is verifier and verifier.reger is g.reger
    assert verifier.inited and type(verifier.tvy) is veventing.Tevery and verifier.tvy.diagnostic is None
    assert type(verifier.psr) is parsing.Parser and verifier.psr.tvy is verifier.tvy
    teverys = [o for o in spy.made if isinstance(o, veventing.Tevery)]
    assert [t is verifier.tvy for t in teverys].count(True) == 1
    active = [t for t in teverys if t is not verifier.tvy]
    assert active == [g.witStart.tvy] and g.witStart.tvy.diagnostic is g.sink
    assert g.witStart.tvy.reger is g.reger and g.witStart.parser.tvy is g.witStart.tvy
    assert spy.calls == [] and g.sink.codes == []


def test_r6_positive_spy_control_records_every_internal_processor(box, monkeypatch):
    spy = Spy(monkeypatch)
    g = _graph(box)
    verifier = next(o for o in spy.made if isinstance(o, verifying.Verifier))
    assert spy.internal(verifier) == []
    verifier.tvy.processEscrows()
    verifier.psr.parse(ims=bytearray())
    with pytest.raises(Exception):
        verifier.tvy.processEvent(serder=None)
    with pytest.raises(Exception):
        verifier.processCredential(creder=None, prefixer=None, seqner=None, saider=None)
    verifier.processEscrows()
    verifier.processMessages(creds=[])
    hits = spy.internal(verifier)
    assert ("Tevery", "processEscrows") in hits and ("Tevery", "processEvent") in hits
    assert ("Parser", "parse") in hits
    assert ("Verifier", "processCredential") in hits and ("Verifier", "processEscrows") in hits
    assert ("Verifier", "processMessages") in hits
    assert all(d is None for k, _, this, d in spy.calls if this is verifier.tvy)
    assert spy.on(g.witStart.tvy) == []       # the control touched only the Verifier's own objects


def test_r6_http_and_tcp_witness_traffic_never_reaches_the_verifier(box, monkeypatch, capsys):
    spy = Spy(monkeypatch)
    g = _graph(box)
    verifier = next(o for o in spy.made if isinstance(o, verifying.Verifier))
    ctl = Controller(box, g.hab.pre)
    regH, regT = ctl.regs["http"], ctl.regs["tcp"]
    doist = doing.Doist(tock=TOCK, real=True, limit=30.0, doers=g.doers)
    doist.enter()
    sockets = []
    try:
        assert _pump(doist, lambda: g.sink.codes == list(SINK_CODES))
        cesr = ("Content-Type: " + CESR_CONTENT_TYPE,)

        # HTTP: KEL inception, then the HTTP registry before its anchor (anchorless escrow)
        for body in (ctl.icp, regH.tel):
            reply = bytearray()
            s = _http(g.httpPort, "PUT", "/", body, cesr)
            sockets.append(s)
            assert _pump(doist, lambda: _drain(s, reply))
            assert reply.startswith(b"HTTP/1.1 204")
        assert _pump(doist, lambda: ctl.hab.pre in g.hby.kevers)
        httpTvy = g.witStart.tvy
        before = len(spy.on(httpTvy, "Tevery", "processEscrows"))
        for _ in range(12):
            doist.recur()
        recurrences = len(spy.on(httpTvy, "Tevery", "processEscrows")) - before
        assert recurrences >= 10 and regH.regk not in g.reger.tevers          # escrowed, recurring
        assert _escrowed(g.reger) == {regH.regk}
        assert spy.on(httpTvy, "Tevery", "processEvent")                     # the vcp reached it

        # HTTP receipt endpoint for the anchoring interaction, then the registry resolves
        raw, atc = _split(regH.ixn)
        reply = bytearray()
        s = _http(g.httpPort, "POST", "/receipts", raw, cesr + (f"{CESR_ATTACHMENT_HEADER}: {atc}",))
        sockets.append(s)
        assert _pump(doist, lambda: _drain(s, reply))
        assert reply.startswith(b"HTTP/1.1 200")                             # receipt body returned
        assert g.hby.kevers[ctl.hab.pre].sn == regH.sn
        assert _pump(doist, lambda: regH.regk in g.reger.tevers)
        assert _escrowed(g.reger) == set()

        # TCP: the second registry first (escrowed by the Reactant's Tevery), then its anchor
        directant = next(d for d in g.doers if type(d).__name__ == "Directant")
        tcp = socket.create_connection(("127.0.0.1", g.tcpPort), timeout=2)
        sockets.append(tcp)
        tcp.sendall(regT.tel)
        assert _pump(doist, lambda: len(directant.rants) == 1)
        rant = next(iter(directant.rants.values()))
        assert _pump(doist, lambda: bool(spy.on(rant.tevery, "Tevery", "processEvent")))
        before = len(spy.on(rant.tevery, "Tevery", "processEscrows"))
        for _ in range(12):
            doist.recur()
        assert len(spy.on(rant.tevery, "Tevery", "processEscrows")) - before >= 10
        assert regT.regk not in g.reger.tevers and _escrowed(g.reger) == {regT.regk}
        tcp.sendall(regT.ixn)
        tcp.setblocking(False)
        receipts = bytearray()
        assert _pump(doist, lambda: regT.regk in g.reger.tevers and (_drain(tcp, receipts) or bool(receipts)))
        assert b'"t":"rct"' in receipts                                      # TCP receipt came back
        assert g.hby.kevers[ctl.hab.pre].sn == regT.sn and _escrowed(g.reger) == set()
        for _ in range(8):
            doist.recur()
    finally:
        for s in sockets:
            s.close()
        doist.exit()

    # every Tevery that processed anything carries the sink; the Verifier's own objects were never reached
    assert spy.internal(verifier) == [], "Verifier reached: escalate for a fresh advisor consultation"
    tvys = {id(this): (this, d) for k, n, this, d in spy.calls if k == "Tevery" and this is not ctl.tvy}
    assert {id(httpTvy), id(rant.tevery)} <= set(tvys)
    assert all(d is g.sink and this is not verifier.tvy for this, d in tvys.values())
    assert rant.tevery.reger is g.reger and rant.tevery is not verifier.tvy
    witnessSide = [t for t in spy.made if isinstance(t, veventing.Tevery) and t.reger is g.reger]
    assert len(witnessSide) == 3 and {id(t) for t in witnessSide} == {id(verifier.tvy), id(httpTvy), id(rant.tevery)}
    assert [t for t in spy.made if isinstance(t, veventing.Tevery) and t.reger is not g.reger] == [ctl.tvy]
    assert all(t.diagnostic is g.sink for t in witnessSide if t is not verifier.tvy)
    assert g.sink.codes == list(SINK_CODES) and capsys.readouterr() == ("", "")

    # tail control: the same spy still sees the Verifier's own processors after the run
    verifier.tvy.processEscrows()
    verifier.psr.parse(ims=bytearray())
    tail = spy.internal(verifier)
    assert tail[:2] == [("Tevery", "processEscrows"), ("Parser", "parse")]
    assert set(tail[2:]) <= {("Parser", n) for n in SPIED[parsing.Parser]}  # parse's own inner calls


def test_r6_http_only_graph_has_an_unreachable_verifier_too(box, monkeypatch):
    spy = Spy(monkeypatch)
    g = _graph(box, tcp=False)
    verifier = next(o for o in spy.made if isinstance(o, verifying.Verifier))
    assert not any(getattr(d, "verifier", None) is verifier for d in g.doers)
    ctl = Controller(box, g.hab.pre)
    doist = doing.Doist(tock=TOCK, real=True, limit=20.0, doers=g.doers)
    doist.enter()
    try:
        for body in (ctl.icp, ctl.regs["http"].tel, ctl.regs["http"].ixn):
            reply = bytearray()
            s = _http(g.httpPort, "PUT", "/", body, ("Content-Type: " + CESR_CONTENT_TYPE,))
            try:
                assert _pump(doist, lambda: _drain(s, reply))
            finally:
                s.close()
        assert _pump(doist, lambda: ctl.regs["http"].regk in g.reger.tevers)
    finally:
        doist.exit()
    assert spy.internal(verifier) == []
    assert spy.on(g.witStart.tvy, "Tevery", "processEvent") and g.witStart.tvy.diagnostic is g.sink


def test_r6_wiring_control_a_reactant_bound_to_the_verifier_tevery_is_caught(box, monkeypatch):
    """Negative control on the traffic test itself: rewire one live Reactant's parser to the
    Verifier's own Tevery (the regression R6 guards against) and the same traffic is recorded
    as an internal reach."""
    from keri.app import directing
    spy = Spy(monkeypatch)
    init = directing.Reactant.__init__

    def regressed(self, *pa, **kwa):                         # the regression shape, before msgDo starts
        init(self, *pa, **kwa)
        self.parser.tvy = self.verifier.tvy
    monkeypatch.setattr(directing.Reactant, "__init__", regressed)
    g = _graph(box)
    verifier = next(o for o in spy.made if isinstance(o, verifying.Verifier))
    ctl = Controller(box, g.hab.pre)
    directant = next(d for d in g.doers if type(d).__name__ == "Directant")
    doist = doing.Doist(tock=TOCK, real=True, limit=20.0, doers=g.doers)
    doist.enter()
    tcp = socket.create_connection(("127.0.0.1", g.tcpPort), timeout=2)
    try:
        reply = bytearray()
        s = _http(g.httpPort, "PUT", "/", ctl.icp, ("Content-Type: " + CESR_CONTENT_TYPE,))
        try:
            assert _pump(doist, lambda: _drain(s, reply))
        finally:
            s.close()
        assert _pump(doist, lambda: len(directant.rants) == 1 and ctl.hab.pre in g.hby.kevers)
        assert next(iter(directant.rants.values())).parser.tvy is verifier.tvy
        assert spy.internal(verifier) == []
        tcp.sendall(ctl.regs["tcp"].tel)
        assert _pump(doist, lambda: bool(spy.internal(verifier)))
    finally:
        tcp.close()
        doist.exit()
    assert ("Tevery", "processEvent") in spy.internal(verifier)
