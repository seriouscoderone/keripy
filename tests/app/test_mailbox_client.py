# -*- encoding: utf-8 -*-
"""
KERI
tests.app.test_mailbox_client module

W-99, P7-M1 Wave 1b: mailbox client contract tests.

These tests run the existing library clients, ``Poller`` and
``Poster.forward``, against a recording peer on a real loopback socket. The
peer captures every request byte for byte and answers from a script. These
tests start no mailbox service, do not modify ``src``, and import nothing from
``keri.cli``.

Every store lives under the test's own temporary root (``headDirPath``), so
no test touches ``/tmp``, ``/usr/local/var`` or ``~/.keri``.
"""
import ast
import contextlib
import datetime
import gc
import json
import os
import socket
import threading
import time
from dataclasses import dataclass
from pathlib import Path

import pytest

from hio.base import doing

from keri.app import Poster, indirecting
from keri.app.configing import Configer
from keri.app.forwarding import introduce
from keri.app.habbing import Habery
from keri.app.httping import CESR_ATTACHMENT_HEADER, CESR_DESTINATION_HEADER
from keri.app.indirecting import Poller
from keri.core import (Diger, Kevery, Parser, Revery, Router, Salter,
                       SerderKERI, exchange)
from keri.kering import Ilks, Kinds, Roles, Schemes, Version, Vrsn_2_0
from keri.peer.exchanging import serializeParsedSubstream

TOCK = 0.01
LIMIT = 15.0  # wall-clock seconds before a driven run counts as hung


# ---------------------------------------------------------------- loopback peer

@dataclass(frozen=True)
class Captured:
    """One request exactly as it arrived on the wire."""
    conn: int          # ordinal of the accepted connection
    method: str
    target: str
    version: str
    headers: tuple     # ((name, value), ...) in wire order, duplicates kept
    body: bytes
    raw: bytes         # request line + headers + body as received

    def values(self, name):
        """Return every value of header ``name``, matched case-insensitively."""
        return [v for k, v in self.headers if k.lower() == name.lower()]

    def one(self, name):
        """Return the single value of header ``name``; fail unless exactly one."""
        found = self.values(name)
        assert len(found) == 1, (name, found)
        return found[0]


@dataclass(frozen=True)
class Reply:
    """A scripted response: raw head, then body chunks, then close or keep."""
    head: bytes
    chunks: tuple = ()
    close: bool = False


def noContent():
    return Reply(head=b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")


def sse(*events, close=True):
    """Return an SSE reply in the P7-M1 Read layout: preamble, then events.

    Each event is (ordinal, topic, data). Fields go in the order id, event,
    retry, data, with one space after each colon, LF line ends, and one
    blank line after each event.
    """
    chunks = [b"retry: 5000\n\n"]
    for idx, topic, data in events:
        chunks.append(f"id: {idx}\nevent: {topic}\nretry: 5000\ndata: {data}\n\n"
                      .encode("utf-8"))
    return Reply(head=(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                       b"Cache-Control: no-store\r\n\r\n"),
                 chunks=tuple(chunks), close=close)


class RecordingPeer:
    """Threaded HTTP/1.1 peer bound to 127.0.0.1 on an ephemeral port.

    The peer reads each request (request line, headers, then exactly
    Content-Length body bytes), records it, and asks ``script`` for a Reply.
    It keeps connections alive between requests unless the client sent
    ``connection: close`` or the Reply closes. It shares no code with the
    hio HTTP stack under test.
    """

    def __init__(self, script):
        self.script = script
        self.requests = []
        self.errors = []
        self.accepted = 0
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._socks = []
        self._threads = []
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.sock.settimeout(TOCK)
        self.port = self.sock.getsockname()[1]
        self.url = f"http://127.0.0.1:{self.port}/"

    def __enter__(self):
        thread = threading.Thread(target=self._accept, daemon=True)
        self._threads.append(thread)
        thread.start()
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        self._stop.set()
        for thread in list(self._threads):
            thread.join(timeout=5)
        assert not any(t.is_alive() for t in self._threads), "peer thread hung"
        self.sock.close()
        for sock in self._socks:
            sock.close()

    def snapshot(self):
        with self._lock:
            return list(self.requests)

    def _accept(self):
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except (socket.timeout, TimeoutError):
                continue
            except OSError:
                return
            with self._lock:
                self.accepted += 1
                ordinal = self.accepted
                self._socks.append(conn)
            thread = threading.Thread(target=self._serve, args=(conn, ordinal),
                                      daemon=True)
            self._threads.append(thread)
            thread.start()

    def _recv(self, conn, buf):
        while not self._stop.is_set():
            try:
                data = conn.recv(65536)
            except (socket.timeout, TimeoutError):
                continue
            if not data:
                return False
            buf.extend(data)
            return True
        return False

    def _serve(self, conn, ordinal):
        conn.settimeout(TOCK)
        buf = bytearray()
        try:
            while not self._stop.is_set():
                while b"\r\n\r\n" not in buf:
                    if not self._recv(conn, buf):
                        return
                end = buf.index(b"\r\n\r\n")
                lines = bytes(buf[:end]).split(b"\r\n")
                method, target, version = lines[0].decode("ascii").split(" ")
                headers = []
                for line in lines[1:]:
                    name, sep, value = line.partition(b":")
                    assert sep, line
                    headers.append((name.decode("latin-1").strip(),
                                    value.decode("latin-1").strip()))
                lengths = [v for k, v in headers if k.lower() == "content-length"]
                size = int(lengths[0]) if lengths else 0
                while len(buf) < end + 4 + size:
                    if not self._recv(conn, buf):
                        return
                raw = bytes(buf[:end + 4 + size])
                body = raw[end + 4:]
                del buf[:end + 4 + size]
                req = Captured(conn=ordinal, method=method, target=target,
                               version=version, headers=tuple(headers),
                               body=body, raw=raw)
                with self._lock:
                    self.requests.append(req)
                reply = self.script(req)
                conn.sendall(reply.head)
                for chunk in reply.chunks:
                    conn.sendall(chunk)
                closing = [v.lower() for k, v in headers if k.lower() == "connection"]
                if reply.close or "close" in closing:
                    conn.shutdown(socket.SHUT_RDWR)
                    return
        except Exception as ex:  # surfaced by the test through .errors
            self.errors.append(ex)


# ---------------------------------------------------------------- balance

def fdCount():
    return len(os.listdir("/dev/fd"))


@contextlib.contextmanager
def balance():
    """Require every descriptor and thread opened inside to be released.

    Earlier garbage is collected first. The cyclic collector then stays off
    until the block ends, so anything left for the collector to clean up
    still counts as open (the W-93 lesson).
    """
    Salter()  # libsodium opens /dev/urandom on first use and keeps it open
    enabled = gc.isenabled()
    gc.collect()
    gc.disable()
    fds, threads = fdCount(), threading.active_count()
    try:
        yield
        assert threading.active_count() == threads, "thread left running"
        assert fdCount() == fds, "descriptor left open"
    finally:
        if enabled:
            gc.enable()


@pytest.fixture(autouse=True)
def balanced():
    """Every test, its peer and its stores release what they opened."""
    with balance():
        yield


@pytest.fixture
def transcript(tmp_path):
    """Collect captured public requests; written under tmp_path at teardown."""
    rows = []

    def add(label, reqs):
        for req in reqs:
            rows.append(dict(label=label, conn=req.conn, method=req.method,
                             target=req.target, version=req.version,
                             headers=[list(h) for h in req.headers],
                             body=req.body.decode("utf-8")))

    yield add
    (tmp_path / "w99-transcript.json").write_text(
        json.dumps(rows, indent=1) + "\n", encoding="utf-8")


# ---------------------------------------------------------------- stores

def openStores(root, name, salt):
    """Open a persistent V2 Habery whose ks, db and cf all live under root.

    ``salt`` is a fresh random qb64 salt held only in memory by the test.
    """
    cf = Configer(name=name, base="", temp=False, headDirPath=str(root),
                  reopen=True)
    return Habery(name=name, base="", temp=False, headDirPath=str(root),
                  cf=cf, salt=salt, version=Vrsn_2_0)


@pytest.fixture
def stores(tmp_path):
    """Yield an opener for persistent Haberies under tmp_path, closing all."""
    opened = []

    def opener(name):
        hby = openStores(tmp_path / name, name, Salter().qb64)
        opened.append(hby)
        return hby

    yield opener
    for hby in opened:
        hby.close()


def seedMailbox(db, mbxHab, url, cid=None):
    """Load M's controller end role and http location into db.

    When ``cid`` is a Hab, also load cid's authorization of M as its mailbox
    (both signed replies are verified by the Revery, as in conftest DbSeed).
    """
    rtr = Router()
    rvy = Revery(db=db, rtr=rtr)
    kvy = Kevery(db=db, lax=False, local=True, rvy=rvy)
    kvy.registerReplyRoutes(router=rtr)
    psr = Parser(framed=True, kvy=kvy, rvy=rvy, version=Version)
    msgs = bytearray()
    msgs.extend(mbxHab.makeEndRole(eid=mbxHab.pre, role=Roles.controller))
    msgs.extend(mbxHab.makeLocScheme(url=url, scheme=Schemes.http))
    if cid is not None:
        msgs.extend(cid.makeEndRole(eid=mbxHab.pre, role=Roles.mailbox))
    psr.parse(ims=msgs)


# ---------------------------------------------------------------- driving

def drive(doers, until, limit=LIMIT):
    """Run doers under a real-time Doist until ``until()`` or fail at limit."""
    doist = doing.Doist(tock=TOCK, real=True, limit=limit, doers=doers)
    doist.enter()
    deadline = time.monotonic() + limit
    try:
        while not until():
            assert time.monotonic() < deadline, "driven run timed out"
            doist.recur()
            time.sleep(TOCK)
    finally:
        doist.exit()


def topsOf(hab, witness):
    rec = hab.db.tops.get((hab.pre, witness))
    return None if rec is None else dict(rec.topics)


def frame(req):
    """Rebuild the CESR frame a request carried: body then attachment."""
    return bytearray(req.body + req.one(CESR_ATTACHMENT_HEADER).encode("utf-8"))


def parseOne(ims):
    parsed = Parser(version=Version).parse(ims=bytearray(ims), framed=True,
                                           processive=False)
    assert parsed is not None and len(parsed) == 1, parsed
    return parsed[0]


def assertCesrRequest(req, dest, port, close):
    """Assert the frozen request shape shared by Poller and HTTPMessenger.

    Header names are pinned as hio writes them on the wire; HTTP matching
    is case-insensitive, so a server must not depend on this spelling.
    """
    assert req.method == "POST" and req.target == "/" and req.version == "HTTP/1.1"
    names = ["Host", "Accept-Encoding", "Content-Type", "Content-Length"]
    names += ["Connection"] if close else []
    names += ["Cesr-Attachment", "Cesr-Destination"]
    assert [k for k, _ in req.headers] == names
    assert req.one("Host") == f"127.0.0.1:{port}"
    assert req.one("Accept-Encoding") == "identity"
    if close:
        assert req.one("Connection") == "close"
    assert req.one("Content-Type") == "application/cesr"
    assert int(req.one("Content-Length")) == len(req.body)
    assert req.one(CESR_DESTINATION_HEADER) == dest
    att = req.one(CESR_ATTACHMENT_HEADER)
    assert att and 0x7B not in att.encode("utf-8")  # never a split brace
    assert req.body[:1] == b"{"  # JSON body, one message


def assertSignedBy(parsed, hab):
    """Exactly one nontransferable signature by hab over the exact body."""
    assert not (parsed.sigers or parsed.tsgs or parsed.lsgs or parsed.wigers)
    assert len(parsed.cigars) == 1
    cigar = parsed.cigars[0]
    assert cigar.verfer.qb64 == hab.pre
    assert cigar.verfer.verify(cigar.raw, parsed.serder.raw)


# ---------------------------------------------------------------- Poller

def child(hab, n):
    """A distinct signed V2 JSON child message, SSE safe (no CR, LF, NUL)."""
    serder = exchange(sender=hab.pre, route="/receipt", attributes=dict(n=n),
                      version=Vrsn_2_0, kind=Kinds.json)
    msg = hab.endorse(serder, last=False, framed=False, gvrsn=Vrsn_2_0)
    text = bytes(msg).decode("utf-8")
    assert not set(text) & {"\r", "\n", "\x00"}
    return serder, msg, text


def queryOf(req, hab, mbx, topics, port):
    """Assert a captured mbx query; return the parsed message."""
    assertCesrRequest(req, mbx.pre, port, close=True)
    parsed = parseOne(frame(req))
    serder = parsed.serder
    assert serder.pvrsn == Vrsn_2_0 and serder.kind == Kinds.json
    ked = serder.ked
    assert ked["t"] == Ilks.qry and ked["r"] == "mbx" and ked["rr"] == ""
    assert ked["i"] == hab.pre
    assert ked["q"] == dict(pre=hab.pre, topics=topics, i=hab.pre, src=mbx.pre)
    dt = datetime.datetime.fromisoformat(ked["dt"])
    assert abs(datetime.datetime.now(datetime.UTC) - dt) < datetime.timedelta(seconds=30)
    assertSignedBy(parsed, hab)
    return parsed


class Clock:
    """Stand-in for indirecting.nowUTC that the test can move forward."""

    def __init__(self):
        self.offset = datetime.timedelta()

    def __call__(self):
        return datetime.datetime.now(datetime.UTC) + self.offset


def test_poller_query_wire_and_tops_persist_across_restart(stores, tmp_path, transcript):
    """F2 client half: wire shape, tops ordinal, restart from last + 1."""
    mbxHby = stores("post")
    sndHby = stores("sam")
    mbx = mbxHby.makeHab(name="box", transferable=False)
    snd = sndHby.makeHab(name="sam", transferable=False)
    _, _, X = child(snd, 1)
    _, _, Y = child(snd, 2)

    def script(req):
        topics = SerderKERI(raw=req.body).ked["q"]["topics"]
        if topics == {"/receipt": 0}:
            return sse((0, "/receipt", X))
        if topics == {"/receipt": 1}:
            return sse((1, "/receipt", Y))
        return Reply(head=b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n",
                     close=True)

    aliceRoot, aliceSalt = tmp_path / "alice", Salter().qb64
    with RecordingPeer(script) as peer:
        aHby = openStores(aliceRoot, "alice", aliceSalt)
        try:
            alice = aHby.makeHab(name="alice", transferable=False)
            pre = alice.pre
            seedMailbox(aHby.db, mbx, peer.url)
            assert topsOf(alice, mbx.pre) is None
            poller = Poller(hab=alice, witness=mbx.pre, topics=["/receipt"],
                            kind=Kinds.json)
            drive([poller], lambda: topsOf(alice, mbx.pre) == {"/receipt": 0})
            assert [bytes(m) for m in poller.msgs] == [X.encode("utf-8")]
        finally:
            aHby.close()

        # Restart: reopen the same durable stores in a new Habery.
        aHby = openStores(aliceRoot, "alice", aliceSalt)
        try:
            alice = aHby.habByName("alice")
            assert alice.pre == pre
            assert topsOf(alice, mbx.pre) == {"/receipt": 0}  # durable
            poller = Poller(hab=alice, witness=mbx.pre, topics=["/receipt"],
                            kind=Kinds.json)
            drive([poller], lambda: topsOf(alice, mbx.pre) == {"/receipt": 1})
            assert [bytes(m) for m in poller.msgs] == [Y.encode("utf-8")]
        finally:
            aHby.close()
        reqs = peer.snapshot()
        assert not peer.errors

    transcript("poller-restart", reqs)
    assert len(reqs) == 2 and [r.conn for r in reqs] == [1, 2]
    queryOf(reqs[0], alice, mbx, {"/receipt": 0}, peer.port)
    queryOf(reqs[1], alice, mbx, {"/receipt": 1}, peer.port)


def test_poller_reconnects_in_place_from_last_plus_one(stores, monkeypatch, transcript):
    """:1242-1245: after the 30 s window the same Poller resumes at last + 1."""
    mbxHby = stores("post")
    sndHby = stores("sam")
    aHby = stores("alice")
    mbx = mbxHby.makeHab(name="box", transferable=False)
    snd = sndHby.makeHab(name="sam", transferable=False)
    alice = aHby.makeHab(name="alice", transferable=False)
    _, _, X = child(snd, 1)
    _, _, Y = child(snd, 2)
    clock = Clock()
    monkeypatch.setattr(indirecting, "nowUTC", clock)
    served = {0: sse((0, "/receipt", X)), 1: sse((1, "/receipt", Y))}

    def script(req):
        return served[SerderKERI(raw=req.body).ked["q"]["topics"]["/receipt"]]

    with RecordingPeer(script) as peer:
        seedMailbox(aHby.db, mbx, peer.url)
        poller = Poller(hab=alice, witness=mbx.pre, topics=["/receipt"],
                        kind=Kinds.json, retry=10)

        def firstThenAge():
            if topsOf(alice, mbx.pre) == {"/receipt": 0} and not clock.offset:
                clock.offset = datetime.timedelta(seconds=31)  # close the window
            return topsOf(alice, mbx.pre) == {"/receipt": 1}

        drive([poller], firstThenAge)
        reqs = peer.snapshot()
        assert not peer.errors

    transcript("poller-reconnect", reqs)
    assert [bytes(m) for m in poller.msgs] == [X.encode(), Y.encode()]
    assert len(reqs) == 2 and [r.conn for r in reqs] == [1, 2]
    queryOf(reqs[0], alice, mbx, {"/receipt": 0}, peer.port)
    queryOf(reqs[1], alice, mbx, {"/receipt": 1}, peer.port)


def test_poller_multi_topic_and_independent_recipients(stores, transcript):
    """F2: A reads /receipt and /replay at their own ordinals; B is separate."""
    mbxHby = stores("post")
    sndHby = stores("sam")
    aHby = stores("alice")
    bHby = stores("bob")
    mbx = mbxHby.makeHab(name="box", transferable=False)
    snd = sndHby.makeHab(name="sam", transferable=False)
    alice = aHby.makeHab(name="alice", transferable=False)
    bob = bHby.makeHab(name="bob", transferable=False)
    _, _, X = child(snd, 1)
    _, _, Y = child(snd, 2)
    _, _, Z = child(snd, 3)
    _, _, U = child(snd, 4)

    def script(req):
        ked = SerderKERI(raw=req.body).ked
        if ked["i"] == alice.pre:
            assert ked["q"]["topics"] == {"/receipt": 2, "/replay": 0}
            return sse((2, "/receipt", Y), (0, "/replay", U))
        assert ked["q"]["topics"] == {"/receipt": 0}
        return sse((0, "/receipt", Z))

    with RecordingPeer(script) as peer:
        seedMailbox(aHby.db, mbx, peer.url)
        seedMailbox(bHby.db, mbx, peer.url)
        rec = alice.db.tops.get((alice.pre, mbx.pre)) or indirecting.TopicsRecord(topics=dict())
        rec.topics["/receipt"] = 1  # prior session read 0 and 1
        alice.db.tops.pin((alice.pre, mbx.pre), rec)
        pa = Poller(hab=alice, witness=mbx.pre, topics=["/receipt", "/replay"],
                    kind=Kinds.json)
        pb = Poller(hab=bob, witness=mbx.pre, topics=["/receipt"], kind=Kinds.json)
        drive([pa, pb], lambda: (topsOf(alice, mbx.pre) == {"/receipt": 2, "/replay": 0}
                                 and topsOf(bob, mbx.pre) == {"/receipt": 0}))
        reqs = peer.snapshot()
        assert not peer.errors

    transcript("poller-multi", reqs)
    assert [bytes(m) for m in pa.msgs] == [Y.encode(), U.encode()]
    assert [bytes(m) for m in pb.msgs] == [Z.encode()]
    byI = {SerderKERI(raw=r.body).ked["i"]: r for r in reqs}
    assert len(reqs) == 2 and set(byI) == {alice.pre, bob.pre}
    queryOf(byI[alice.pre], alice, mbx, {"/receipt": 2, "/replay": 0}, peer.port)
    queryOf(byI[bob.pre], bob, mbx, {"/receipt": 0}, peer.port)


# ---------------------------------------------------------------- Poster

def test_poster_forward_wire_capture_and_nested_split(stores, transcript):
    """F1 client half: real Poster /fwd frames S->A, S->B over HTTPMessenger."""
    mbxHby = stores("post")
    sHby = stores("sam")
    aHby = stores("alice")
    bHby = stores("bob")
    mbx = mbxHby.makeHab(name="box", transferable=False)
    snd = sHby.makeHab(name="sam", transferable=False)
    alice = aHby.makeHab(name="alice", transferable=False)
    bob = bHby.makeHab(name="bob", transferable=False)
    sends = [(alice, "receipt", child(snd, 1)), (alice, "receipt", child(snd, 2)),
             (bob, "receipt", child(snd, 3)), (alice, "replay", child(snd, 4))]

    with RecordingPeer(lambda req: noContent()) as peer:
        seedMailbox(sHby.db, mbx, peer.url, cid=alice)
        seedMailbox(sHby.db, mbx, peer.url, cid=bob)
        assert snd.endsFor(alice.pre) == {Roles.mailbox: {mbx.pre: {Schemes.http: peer.url}}}
        intro = bytes(introduce(snd, mbx.pre, gvrsn=Vrsn_2_0))
        poster = Poster(hby=sHby)
        for recp, topic, (serder, msg, _) in sends:
            poster.send(src=snd.pre, dest=recp.pre, topic=topic, serder=serder,
                        attachment=msg[serder.size:])
        drive([poster], lambda: len(poster.cues) == len(sends))
        reqs = peer.snapshot()
        assert not peer.errors

    transcript("poster-forward", reqs)
    assert [(c["dest"], c["topic"]) for c in poster.cues] == [
        (r.pre, t) for r, t, _ in sends]

    # introduce() re-sends S's inception before every /fwd because M never
    # receipts it, and sends it twice: once from clonePreIter and once from
    # the KEL replay inside replyEndRole. A mailbox must treat the repeats as
    # inert replays (P7-M1 Forward).
    introParsed = Parser(version=Version).parse(ims=bytearray(intro), framed=True,
                                                processive=False)
    assert [p.serder.ked["t"] for p in introParsed] == [Ilks.icp, Ilks.icp]
    assert introParsed[0].serder.raw == introParsed[1].serder.raw
    assert introParsed[0].serder.pre == snd.pre
    assert introParsed[0].serder.pvrsn == Vrsn_2_0
    assert introParsed[0].serder.kind == Kinds.json
    per = len(introParsed) + 1
    assert len(reqs) == per * len(sends)

    for i, (recp, topic, (serder, msg, _)) in enumerate(sends):
        group = reqs[i * per:(i + 1) * per]
        for req in group:
            assertCesrRequest(req, mbx.pre, peer.port, close=False)
        # The intro requests rebuild the exact introduce() bytes.
        assert b"".join(bytes(frame(r)) for r in group[:-1]) == intro
        fwd = group[-1]
        parsed = parseOne(frame(fwd))
        ked = parsed.serder.ked
        assert parsed.serder.pvrsn == Vrsn_2_0 and parsed.serder.kind == Kinds.json
        assert ked["t"] == Ilks.exn and ked["r"] == "/fwd" and ked["i"] == snd.pre
        assert ked["q"] == dict(pre=recp.pre, topic=topic)
        assert ked["a"] == dict(evt=Diger(ser=serder.raw).qb64)
        assertSignedBy(parsed, snd)
        assert len(parsed.nests) == 1
        nest = parsed.nests[0]
        assert nest.serder.raw == serder.raw  # child body survives the split
        # It survives because the nested JSON child travels base64-encoded in
        # a non-native body group, so the attachment holds no literal brace.
        assert serder.raw not in fwd.one(CESR_ATTACHMENT_HEADER).encode("utf-8")
        original = parseOne(msg)
        assert [c.qb64b for c in nest.cigars] == [c.qb64b for c in original.cigars]
        assert serializeParsedSubstream(nest) == serializeParsedSubstream(original)
        assertSignedBy(nest, snd)

    # One HTTPMessenger, so one kept-alive connection, per forward.
    assert [r.conn for r in reqs] == [n for n in range(1, len(sends) + 1)
                                      for _ in range(per)]
    assert peer.accepted == len(sends)


# ---------------------------------------------------------------- controls

class Unreachable:
    """Owns a descriptor that only the cyclic collector would close."""

    def __init__(self, path):
        self.fd = os.open(path, os.O_WRONLY | os.O_CREAT, 0o600)
        self.cycle = self

    def __del__(self):
        os.close(self.fd)


def test_balance_fails_on_a_retained_socket():
    with pytest.raises(AssertionError, match="descriptor left open"):
        with balance():
            held = socket.socket()
    held.close()  # now release it so the autouse check balances


def test_balance_fails_on_cleanup_left_to_the_collector(tmp_path):
    with pytest.raises(AssertionError, match="descriptor left open"):
        with balance():
            Unreachable(tmp_path / "held")
    gc.collect()  # now release it so the autouse check balances


def test_balance_fails_on_a_thread_left_running():
    stop = threading.Event()
    with pytest.raises(AssertionError, match="thread left running"):
        with balance():
            thread = threading.Thread(target=stop.wait, daemon=True)
            thread.start()
    stop.set()
    thread.join(timeout=5)


# ---------------------------------------------------------------- scope

def test_this_module_imports_no_cli():
    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            names.add(node.module or "")
    assert names and not any(n == "keri.cli" or n.startswith("keri.cli.") for n in names)
