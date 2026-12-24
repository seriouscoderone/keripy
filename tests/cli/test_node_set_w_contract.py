# -*- encoding: utf-8 -*-
"""
tests.cli.test_node_set_w_contract module

W-83 · ADR-011 Wave A Join (P6-ADR011-step-c-and-daemon.md at 22ba121a): the
approved W-81 (R3(b), R4/F-76 containment in app/indirecting.py) and W-82 (R6
Verifier boundary, R7/R8 dynamic owners, test only) exercised together on the
merged tree through the selected setupWitness factory, its legacy controls and
the independent owner callbacks.

One selected graph (owner and diagnostic, HTTP and TCP) runs under one real
hio Doist against real loopback peers while:

- a poisoned chunked request is contained (R3(b)) and healthy peers continue;
- a genuine mailbox query, cued by the graph's own Kevery and WitnessStart,
  opens a stream whose mailbox read fails and ends once (R4);
- controller KEL and TEL traffic over HTTP and TCP, with receipts, never
  reaches the Verifier's own Tevery, Parser or processors (R6), under a
  positive spy control;
- the owned Clienter requests a loopback peer and the Respondant's Poster
  sends directly (R7/R8), with every socket the code creates tracked by
  identity.

Then scheduling stops without a doer exit, and only the owner's registered
closers run, in reverse. They close every listener, accepted and Clienter
socket they own. Poster messenger sockets are dynamic deeds outside the owner
callbacks (W-82 R8, F1/F2): they stay open until the Doist exit closes them.
That is recorded here, not fixed, and no R9 closure is claimed.

HOME and TMPDIR must be a scratch folder outside the real home before
anything is imported. Every store class's primary, alternate and temp roots
point into a 0700 sandbox under a parent with a safe ancestor chain. A guard on
lmdb.open denies any environment outside it before the open, and every Filer
path is recorded and checked, with positive controls. Both are restored by
monkeypatch: nothing process-wide outlives a test.
"""
import contextlib
import os
import pwd
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
from types import SimpleNamespace

REAL_HOME = os.path.realpath(pwd.getpwuid(os.geteuid()).pw_dir)


def _under(path, top):
    path = os.path.realpath(path)
    return path == top or path.startswith(top + os.sep)


for _var in ("HOME", "TMPDIR"):
    if not os.environ.get(_var) or _under(os.environ[_var], REAL_HOME):
        raise RuntimeError(f"{_var} must be a scratch folder outside the real home")

import lmdb  # noqa: E402
import pytest  # noqa: E402
from hio.base import doing  # noqa: E402
from hio.base import filing  # noqa: E402
from hio.core import http  # noqa: E402
from hio.core.tcp import serving as tserving  # noqa: E402

from keri.app import agenting, configing, habbing, indirecting, keeping, notifying, storing  # noqa: E402
from keri.app.httping import CESR_ATTACHMENT_HEADER, CESR_CONTENT_TYPE  # noqa: E402
from keri.core import Salter, SerderKERI, parsing  # noqa: E402
from keri.core.coring import Diger, Seqner  # noqa: E402
from keri.db import basing, dbing  # noqa: E402
from keri.kering import Kinds, TraitDex, Vrsn_1_0  # noqa: E402
from keri.vdr import eventing as veventing  # noqa: E402
from keri.vdr import verifying  # noqa: E402

TOCK = 0.03125
LIMIT = 600
INIT = "witness.start.initialized"
HTTP_CODE = "witness.http.connection_contained"
MBX_CODE = "witness.mailbox.stream_failed"
SENTINEL = "ZZ-SENTINEL-W83"
POISON = (b"POST /x HTTP/1.1\r\nHost: w\r\nTransfer-Encoding: chunked\r\n\r\n"
          + SENTINEL.encode() + b"\r\n")
STORE_CLASSES = (filing.Filer, dbing.LMDBer, keeping.Keeper, basing.Baser, veventing.Reger,
                 configing.Configer, notifying.Noter, storing.Mailboxer)
SPIED = {
    veventing.Tevery: ("processEvent", "processQuery", "processReplyRegistryTxnState",
                       "processReplyCredentialTxnState", "processEscrows"),
    parsing.Parser: ("parse", "parseOne", "parseOneBare", "allParsator", "onceParsator", "parsator",
                     "groupParsator", "msgParsator", "msgProcess"),
    verifying.Verifier: ("processMessages", "processCredential", "processACDC", "processEscrows",
                         "saveCredential", "query"),
}


# ---------------------------------------------------------------------------
# Isolation
# ---------------------------------------------------------------------------

def _private_parent():
    if sys.platform == "darwin":
        out = subprocess.run(["/usr/bin/getconf", "DARWIN_USER_TEMP_DIR"], capture_output=True, text=True,
                             check=True, stdin=subprocess.DEVNULL).stdout.strip()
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
    assert not _under(parent, REAL_HOME)
    return parent


@pytest.fixture
def box(monkeypatch):
    root = os.path.realpath(tempfile.mkdtemp(prefix="w83-", dir=_private_parent()))
    os.chmod(root, 0o700)
    for sub in ("primary", "alt", "temp", "home"):
        os.mkdir(os.path.join(root, sub), 0o700)
    for klas in STORE_CLASSES:
        monkeypatch.setattr(klas, "TempHeadDir", os.path.join(root, "temp"), raising=False)
        monkeypatch.setattr(klas, "HeadDirPath", os.path.join(root, "primary"), raising=False)
        monkeypatch.setattr(klas, "AltHeadDirPath", os.path.join(root, "alt"), raising=False)
    monkeypatch.setenv("HOME", os.path.join(root, "home"))
    envs, filers, denied = [], [], []
    lopen, remake = lmdb.open, filing.Filer.remake

    def guarded(path, *pa, **kwa):
        if not _under(path, root):
            denied.append(path)
            raise PermissionError("lmdb environment outside the sandbox")
        envs.append(os.path.realpath(path))
        return lopen(path, *pa, **kwa)

    def recorded(this, *pa, **kwa):
        made = remake(this, *pa, **kwa)
        filers.append(os.path.realpath(made[0]))
        return made
    monkeypatch.setattr(lmdb, "open", guarded)
    monkeypatch.setattr(filing.Filer, "remake", recorded)
    try:
        with contextlib.ExitStack() as stack:
            yield SimpleNamespace(root=root, stack=stack, envs=envs, filers=filers, denied=denied)
    finally:
        for dirpath, dirnames, _ in os.walk(root):
            for d in dirnames:
                with contextlib.suppress(FileNotFoundError):
                    os.chmod(os.path.join(dirpath, d), 0o700, follow_symlinks=False)
        shutil.rmtree(root)
        assert not os.path.lexists(root)


def outside_stores(box):
    """Every store path seen outside the sandbox: denied LMDB opens and Filer paths."""
    return box.denied + [p for p in box.envs + box.filers if not _under(p, box.root)]


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# ---------------------------------------------------------------------------
# Tracking: sockets by identity, Verifier reach by receiver identity
# ---------------------------------------------------------------------------

class Tracker:
    def __init__(self, monkeypatch):
        self.made, self.mine = [], []
        init, made = socket.socket.__init__, self.made

        def traced(this, *pa, **kwa):
            init(this, *pa, **kwa)
            made.append(this)
        monkeypatch.setattr(socket.socket, "__init__", traced)

    def own(self, sock):
        self.mine.append(sock)
        return sock

    def theirs(self):
        return [s for s in self.made if not any(s is m for m in self.mine)]

    def opened(self):
        return [s for s in self.theirs() if s.fileno() != -1]


class Spy:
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
            calls.append((klas.__name__, name, this))
            return orig(this, *pa, **kwa)
        return spied

    def _made(self, init):
        made = self.made

        def spied(this, *pa, **kwa):
            init(this, *pa, **kwa)
            made.append(this)
        return spied

    def internal(self, verifier):
        own = (verifier, verifier.tvy, verifier.psr)
        return [(k, n) for k, n, this in self.calls if any(this is o for o in own)]


class Sink:
    def __init__(self):
        self.codes = []

    def __call__(self, code):
        self.codes.append(code)


class Peer:
    """A loopback listener that answers each HTTP request with 204, or stays silent."""

    Reply = b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"

    def __init__(self, tracker, respond=True):
        self.respond = respond
        self.lst = tracker.own(socket.socket())
        self.lst.bind(("127.0.0.1", 0))
        self.lst.listen(8)
        self.lst.setblocking(False)
        self.port = self.lst.getsockname()[1]
        self.tracker, self.conns = tracker, []

    def url(self):
        return f"http://127.0.0.1:{self.port}"

    def service(self):
        while True:
            try:
                c, _ = self.lst.accept()
            except BlockingIOError:
                break
            self.tracker.own(c).setblocking(False)
            self.conns.append(SimpleNamespace(sock=c, buf=bytearray(), eof=False, answered=0))
        for conn in self.conns:
            while not conn.eof:
                try:
                    data = conn.sock.recv(65536)
                except BlockingIOError:
                    break
                except ConnectionResetError:
                    data = b""
                if not data:
                    conn.eof = True
                    break
                conn.buf.extend(data)
            if self.respond and not conn.eof and conn.buf.count(b"\r\n\r\n") > conn.answered:
                conn.sock.sendall(self.Reply)
                conn.answered += 1

    def close(self):
        for c in self.conns:
            c.sock.close()
        self.lst.close()


# ---------------------------------------------------------------------------
# The graph, controller traffic and pumping
# ---------------------------------------------------------------------------

def close_graph(doers, owned):
    for resource in reversed(owned):
        with contextlib.suppress(Exception):
            resource.closeClients() if hasattr(resource, "closeClients") else resource.close()
    for doer in doers:
        if isinstance(doer, (http.ServerDoer, tserving.ServerDoer)):
            with contextlib.suppress(Exception):
                doer.server.close()


def build(box, *, owner=True, sink=True, tcp=True):
    hby = box.stack.enter_context(habbing.openHby(name="w83wit", temp=True,
                                                  salt=Salter(raw=b"w83-witness-salt").qb64))
    hab = hby.makeHab(name="wit", transferable=False)
    reger = veventing.Reger(name="wit", db=hby.db, temp=True)
    box.stack.callback(reger.close, clear=True)
    mbx = storing.Mailboxer(name="wit", temp=True)
    box.stack.callback(mbx.close, clear=True)
    for path in (hby.db.path, hby.ks.path, reger.path, mbx.path):
        assert _under(path, box.root), "store outside the sandbox"
    owned, log = [], []
    kw = dict(reger=reger, httpHost="127.0.0.1", tcpHost="127.0.0.1")
    if owner:
        kw["owner"] = lambda resource: (owned.append(resource), log.append(type(resource).__name__))
    diag = Sink()
    if sink:
        kw["diagnostic"] = diag
    httpPort, tcpPort = free_port(), (free_port() if tcp else None)
    doers = indirecting.setupWitness(hby=hby, alias="wit", mbx=mbx, tcpPort=tcpPort, httpPort=httpPort, **kw)
    box.stack.callback(close_graph, doers, owned)
    http_doer = next(d for d in doers if isinstance(d, http.ServerDoer))
    return SimpleNamespace(hby=hby, hab=hab, reger=reger, mbx=mbx, owned=owned, log=log, doers=doers,
                           sink=diag, httpPort=httpPort, tcpPort=tcpPort, http=http_doer,
                           server=http_doer.server, end=http_doer.server.app._router.find("/")[0],
                           witStart=next(d for d in doers if isinstance(d, indirecting.WitnessStart)),
                           rep=next(d for d in doers if isinstance(d, storing.Respondant)))


class Controller:
    """A transferable controller witnessed by the graph, with one anchored NoBackers registry."""

    def __init__(self, box, wit):
        self.hby = box.stack.enter_context(habbing.openHby(name="w83ctl", temp=True,
                                                           salt=Salter(raw=b"w83-control-salt").qb64))
        self.hab = self.hby.makeHab(name="ctl", transferable=True, wits=[wit], toad=1)
        self.reger = veventing.Reger(name="ctl", db=self.hby.db, temp=True)
        box.stack.callback(self.reger.close, clear=True)
        self.tvy = veventing.Tevery(reger=self.reger, db=self.hby.db, local=False)
        self.icp = self.event(0)
        vcp = veventing.incept(self.hab.pre, baks=[], toad=0, cnfg=[TraitDex.NoBackers], version=Vrsn_1_0,
                               nonce=Salter(raw=b"w83-reg-nonce-00").qb64)
        self.hab.interact(data=[dict(i=vcp.pre, s=vcp.snh, d=vcp.said)])
        kever = self.hab.kever
        self.tvy.processEvent(serder=vcp, seqner=Seqner(sn=kever.sn), saider=Diger(qb64=kever.serder.said))
        self.reg = SimpleNamespace(regk=vcp.pre, tel=bytes(self.reger.cloneTvtAt(vcp.pre)),
                                   ixn=self.event(kever.sn), sn=kever.sn)

    def event(self, sn):
        dig = self.hby.db.kels.getLast(keys=self.hab.pre, on=sn)
        return bytes(self.hby.db.cloneEvtMsg(pre=self.hab.pre, fn=sn, dig=dig))

    def mbx_query(self, wit):
        msg = self.hab.query(pre=self.hab.pre, src=wit, route="mbx", query={"topics": {"/receipt": 0}},
                             version=Vrsn_1_0, kind=Kinds.json)
        serder = SerderKERI(raw=bytes(msg))
        return bytes(serder.raw), bytes(msg[serder.size:]).decode()


def http_conn(tracker, port, raw):
    s = tracker.own(socket.create_connection(("127.0.0.1", port), timeout=2))
    s.sendall(raw)
    s.setblocking(False)
    return s


def http_request(tracker, port, method, path, body=b"", headers=()):
    head = [f"{method} {path} HTTP/1.1", f"Host: 127.0.0.1:{port}", f"Content-Length: {len(body)}",
            "Connection: close", *headers]
    return http_conn(tracker, port, ("\r\n".join(head) + "\r\n\r\n").encode() + body)


def drain(sock, into):
    while True:
        try:
            data = sock.recv(65536)
        except BlockingIOError:
            return False
        except ConnectionResetError:
            return True
        if not data:
            return True
        into.extend(data)


def pump(doist, until, peers=(), gen=None, limit=LIMIT):
    for _ in range(limit):
        doist.recur()
        for p in peers:
            p.service()
        if gen is not None:
            with contextlib.suppress(StopIteration):
                gen.send(None)
        if until():
            return True
        time.sleep(0.001)
    return False


def ca_of(server, sock):
    mine = sock.getsockname()
    return next((ca for ca in server.servant.ixes if tuple(ca) == tuple(mine)), None)


# ---------------------------------------------------------------------------
# The Join
# ---------------------------------------------------------------------------

def test_join_selected_graph_runs_r3_r4_r6_r7_r8_together_and_owner_closers_stand_alone(box, monkeypatch,
                                                                                        capsys):
    tracker = Tracker(monkeypatch)
    spy = Spy(monkeypatch)
    g = build(box)
    verifier = next(o for o in spy.made if isinstance(o, verifying.Verifier))
    assert type(g.http) is not http.ServerDoer and type(g.end) is not indirecting.HttpEnd   # selected
    assert g.log == ["Clienter", "_TrackingServer", "Server", "_TrackingServer"]           # owner callbacks
    clienter, servant, wrapper, tcpServer = g.owned
    assert wrapper is g.server and servant is g.server.servant
    assert tracker.opened() == []                                       # nothing binds before return
    ctl = Controller(box, g.hab.pre)
    cesr = ("Content-Type: " + CESR_CONTENT_TYPE,)
    peerOk, peerSilent = Peer(tracker), Peer(tracker, respond=False)
    doist = doing.Doist(tock=TOCK, real=True, limit=60.0, doers=g.doers)
    doist.enter()
    exited = False
    try:
        assert pump(doist, lambda: g.sink.codes == [INIT])

        # KEL over HTTP: the controller becomes known to the witness
        reply = bytearray()
        s = http_request(tracker, g.httpPort, "PUT", "/", ctl.icp, cesr)
        assert pump(doist, lambda: drain(s, reply)) and reply.startswith(b"HTTP/1.1 204")
        assert pump(doist, lambda: ctl.hab.pre in g.hby.kevers)

        # R3(b): one poisoned chunked request is contained in its own tick; healthy peers continue
        keep = http_conn(tracker, g.httpPort, b"")
        assert pump(doist, lambda: ca_of(g.server, keep) is not None)
        bad = http_conn(tracker, g.httpPort, POISON)
        assert pump(doist, lambda: HTTP_CODE in g.sink.codes)          # the Doist never raised
        assert all(tuple(ca) != tuple(bad.getsockname()) for ca in g.server.servant.ixes)
        eof = bytearray()
        assert pump(doist, lambda: drain(bad, eof))
        keep.sendall(b"GET /w83-absent HTTP/1.1\r\nHost: w\r\n\r\n")
        got = bytearray()
        assert pump(doist, lambda: (drain(keep, got) or True) and b"\r\n\r\n" in got)
        assert got.startswith(b"HTTP/1.1 404") and g.sink.codes.count(HTTP_CODE) == 1

        # R4: a genuine mailbox query, cued by the graph's own Kevery and WitnessStart, whose read fails
        reads = []

        def failing(*pa, **kwa):
            reads.append(1)
            raise RuntimeError(SENTINEL)
        monkeypatch.setattr(g.mbx, "cloneTopicIter", failing)
        raw, atc = ctl.mbx_query(g.hab.pre)
        stream = bytearray()
        s = http_request(tracker, g.httpPort, "POST", "/", raw, cesr + (f"{CESR_ATTACHMENT_HEADER}: {atc}",))
        assert pump(doist, lambda: drain(s, stream))                    # the response ends and the peer closes
        assert stream.startswith(b"HTTP/1.1 200") and b"retry: " in stream and stream.endswith(b"0\r\n\r\n")
        assert reads == [1] and g.sink.codes.count(MBX_CODE) == 1

        # R6: TEL over TCP, escrowed by the Reactant's Tevery, then anchored and receipted
        directant = next(d for d in g.doers if type(d).__name__ == "Directant")
        tcp = tracker.own(socket.create_connection(("127.0.0.1", g.tcpPort), timeout=2))
        tcp.sendall(ctl.reg.tel)
        assert pump(doist, lambda: len(directant.rants) == 1)
        rant = next(iter(directant.rants.values()))
        assert pump(doist, lambda: any(k == "Tevery" and n == "processEvent" and t is rant.tevery
                                       for k, n, t in spy.calls))
        tcp.sendall(ctl.reg.ixn)
        tcp.setblocking(False)
        receipts = bytearray()
        assert pump(doist, lambda: ctl.reg.regk in g.reger.tevers and (drain(tcp, receipts) or bool(receipts)))
        assert b'"t":"rct"' in receipts

        # R7: the owned Clienter requests a loopback peer and gets its reply
        before = tracker.theirs()
        client = clienter.request("GET", peerOk.url() + "/w83")
        clientSocks = [s for s in tracker.theirs() if not any(s is b for b in before)]
        assert len(clientSocks) == 1 and clientSocks[0] is client.connector.cs
        assert pump(doist, lambda: bool(client.responses), peers=[peerOk])
        assert len(peerOk.conns) == 1 and peerOk.conns[0].answered == 1
        assert client.responses[0]["status"] == 204
        # R8: the Respondant's Poster sends directly to a silent peer; its messenger holds a socket
        gen = g.rep.postman.sendDirect(g.hab, ends={ctl.hab.pre: {"http": peerSilent.url()}},
                                       serder=g.hab.kever.serder, atc=None)
        next(gen)
        messengers = [d for d in g.rep.postman.doers if isinstance(d, agenting.HTTPMessenger)]
        assert len(messengers) == 1
        assert pump(doist, lambda: bool(peerSilent.conns), peers=[peerOk, peerSilent], gen=gen)
        messengerSocks = [s for s in tracker.opened() if s is messengers[0].client.connector.cs]
        assert len(messengerSocks) == 1
        gen.close()

        # Owner closers alone, after scheduling stops and before any doer exit (no R9 claim)
        listeners = [servant.ss, tcpServer.ss]
        accepted = [s for s in tracker.opened() if s not in listeners and s not in messengerSocks]
        assert all(s.fileno() != -1 for s in listeners) and accepted
        for resource in reversed(g.owned):
            resource.closeClients() if resource is clienter else resource.close()
        assert all(s.fileno() == -1 for s in listeners)
        assert all(s.fileno() == -1 for s in accepted)                 # every accepted socket
        assert clientSocks[0].fileno() == -1                            # pruned by recur, or closed by closeClients
        assert [s for s in tracker.opened()] == messengerSocks          # only the Poster's dynamic deed
        doist.exit()
        exited = True
    finally:
        if not exited:
            doist.exit()
        peerOk.close()
        peerSilent.close()
    assert tracker.opened() == []                                       # the Doist exit closed the rest

    # one code per contained event, the start code, nothing else and no peer bytes anywhere
    assert sorted(g.sink.codes) == sorted([INIT, HTTP_CODE, MBX_CODE])
    out, err = capsys.readouterr()
    assert SENTINEL not in out + err
    # R6: the Verifier's own objects were never reached, under a positive tail control
    assert spy.internal(verifier) == [], "Verifier reached: escalate for a fresh advisor consultation"
    verifier.tvy.processEscrows()
    assert spy.internal(verifier)[:1] == [("Tevery", "processEscrows")]
    assert outside_stores(box) == []


def test_join_store_isolation_positive_controls(box):
    mbx = storing.Mailboxer(name="probe", temp=True)               # inside: seen by both spies
    try:
        assert _under(mbx.path, box.root)
        assert os.path.realpath(mbx.path) in box.envs and os.path.realpath(mbx.path) in box.filers
    finally:
        mbx.close(clear=True)
    assert outside_stores(box) == []
    outside = os.path.join(os.path.dirname(box.root), "w83-denied-probe")
    with pytest.raises(PermissionError):                            # outside: denied before the open
        lmdb.open(outside)
    assert not os.path.lexists(outside) and outside_stores(box) == [outside]


# ---------------------------------------------------------------------------
# Legacy controls on the merged tree
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("owner,sink", [(True, False), (False, True), (False, False)])
def test_legacy_combinations_keep_the_original_objects(box, owner, sink):
    g = build(box, owner=owner, sink=sink)
    assert type(g.http) is http.ServerDoer and type(g.end) is indirecting.HttpEnd
    assert g.log == (["Clienter", "_TrackingServer", "Server", "_TrackingServer"] if owner else [])
    assert g.sink.codes == []


def test_legacy_owner_only_graph_still_crashes_and_keeps_its_hot_stream(box, monkeypatch):
    tracker = Tracker(monkeypatch)
    g = build(box, sink=False)
    ctl = Controller(box, g.hab.pre)
    cesr = ("Content-Type: " + CESR_CONTENT_TYPE,)
    monkeypatch.setattr(indirecting.logger, "error", lambda *a, **k: None)          # HIO's per-tick log
    doist = doing.Doist(tock=TOCK, real=True, limit=60.0, doers=g.doers)
    doist.enter()
    try:
        assert pump(doist, lambda: g.witStart.hab.inited)
        reply = bytearray()
        s = http_request(tracker, g.httpPort, "PUT", "/", ctl.icp, cesr)
        assert pump(doist, lambda: drain(s, reply)) and reply.startswith(b"HTTP/1.1 204")
        assert pump(doist, lambda: ctl.hab.pre in g.hby.kevers)
        reads = []
        monkeypatch.setattr(g.mbx, "cloneTopicIter", lambda *a, **k: reads.append(1) or 1 / 0)
        raw, atc = ctl.mbx_query(g.hab.pre)
        s = http_request(tracker, g.httpPort, "POST", "/", raw, cesr + (f"{CESR_ATTACHMENT_HEADER}: {atc}",))
        assert pump(doist, lambda: len(reads) >= 3)                    # raises every tick, never ends
        assert any(not r.ended for r in g.server.reps.values())
        http_conn(tracker, g.httpPort, POISON)
        with pytest.raises(ValueError):                                 # R3 root cause unchanged
            pump(doist, lambda: False)
    finally:
        with contextlib.suppress(Exception):
            doist.exit()


# ---------------------------------------------------------------------------
# Boundaries
# ---------------------------------------------------------------------------

def test_the_library_never_imports_the_cli_and_hio_stays_pinned():
    code = textwrap.dedent("""
        import sys
        from keri.app import indirecting
        import hio
        assert hio.__version__ == "0.7.24", hio.__version__  # upstream 6cef2311 setup.py pin (W-95/Q1 B)
        assert not [m for m in sys.modules if m == "keri.cli" or m.startswith("keri.cli.")]
        assert issubclass(indirecting._ContainedServerDoer, indirecting.http.ServerDoer)
        print("ok")
    """)
    res = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, stdin=subprocess.DEVNULL,
                         cwd=os.environ["TMPDIR"])
    assert res.returncode == 0 and res.stdout.strip() == "ok", res.stderr
