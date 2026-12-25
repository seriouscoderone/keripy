"""W-108 (P7-W1 Wave 1b): watcher wire contract tests on a loopback recording peer.

These tests pin the two direct exchanges that P7-W1-watcher.md fixes for a
standalone watcher W, using the unmodified library on both ends of a real
loopback HTTP connection:

* E (enrollment): C's StreamPoster sends PUT / through HTTPStreamMessenger,
  with Content-Type application/cesr, one CESR-DESTINATION W, one
  Content-Length and the raw stream body. That body holds an optional exact
  C inception (with its original indexed signature and clone metadata)
  followed by exactly one C-signed V2 JSON rpy /watcher/W/add or
  /watcher/W/cut (packet lines 118-176).
* Q (observation): C's Hab.query(pre=O, src=W, route="ksn", query={},
  version=Vrsn_2_0, gvrsn=Vrsn_2_0, kind=Kinds.json) is sent by
  createCESRRequest as POST / with CESR-DESTINATION W, CESR-ATTACHMENT and
  the raw JSON body. The peer answers 200 application/cesr with one W-signed
  V2 JSON rpy /ksn/W built by W's Hab.reply (packet lines 258-349).

The peer is a raw-socket HTTP/1.1 recorder that shares no code with the hio
stack under test. Every capture is checked by an independent verifier that
reparses the exact bytes without reserialization, requires complete
consumption, and checks framing, version, SAID, canonical body, signer and
attributes. Negative controls show that each verifier rejects tampered
captures. The legacy obvs/wwas and knas/ksns read paths are demonstrated
separately on controlled fixture stores (packet lines 553-558).

Scope: this module is the dev-commands Wave 1 item (packet line 510). It
adds no src/ code, imports no keri.cli module, and does not activate W's
routes; those belong to dev-core's watchserving library, against which these
captures are to be rerun once that library is approved.
"""

import ast
import contextlib
import datetime
import gc
import json
import os
import socket
import subprocess
import sys
import textwrap
import threading
import time
from dataclasses import dataclass, replace
from pathlib import Path

import pytest

from hio.base import doing
from hio.core import http as hiohttp

from keri.app.configing import Configer
from keri.app.forwarding import StreamPoster
from keri.app.habbing import Habery
from keri.app.httping import (CESR_ATTACHMENT_HEADER, CESR_CONTENT_TYPE, CESR_DESTINATION_HEADER,
                              createCESRRequest)
from keri.core import Kevery, Parser, Revery, Router, Salter, SerderKERI
from keri.kering import Ilks, Kinds, Roles, Schemes, UntrustedKeyStateSource, Vrsn_2_0
from keri.recording import KeyStateRecord

TOCK = 0.01
LIMIT = 15.0                # wall-clock seconds before a driven run counts as hung
MAX_REPLY = 32 * 1024       # packet Q: a single bounded 32 KiB response body
SKEW = datetime.timedelta(seconds=30)
FRESH = datetime.timedelta(seconds=5)
KSR_KEYS = ["vn", "i", "s", "p", "d", "f", "dt", "et", "kt", "k", "nt", "n", "bt", "b", "c", "ee", "di"]
EE_KEYS = ["s", "d", "br", "ba"]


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


def cesrOk(body):
    """200 application/cesr with one exact Content-Length and no transfer coding."""
    body = bytes(body)
    return Reply(head=(b"HTTP/1.1 200 OK\r\nContent-Type: application/cesr\r\n"
                       b"Content-Length: " + str(len(body)).encode("ascii") + b"\r\n\r\n"),
                 chunks=(body,))


class RecordingPeer:
    """Threaded HTTP/1.1 peer bound to 127.0.0.1 on an ephemeral port.

    The peer reads each request (request line, headers, then exactly
    Content-Length body bytes), records it, asks ``script`` for a Reply and
    records the bytes it sent back. It keeps connections alive between
    requests unless the client sent ``connection: close`` or the Reply
    closes. It shares no code with the hio HTTP stack under test.
    """

    def __init__(self, script):
        self.script = script
        self.requests = []
        self.sent = []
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
            return list(self.requests), list(self.sent)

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
            thread = threading.Thread(target=self._serve, args=(conn, ordinal), daemon=True)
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
                    headers.append((name.decode("latin-1").strip(), value.decode("latin-1").strip()))
                lengths = [v for k, v in headers if k.lower() == "content-length"]
                size = int(lengths[0]) if lengths else 0
                while len(buf) < end + 4 + size:
                    if not self._recv(conn, buf):
                        return
                raw = bytes(buf[:end + 4 + size])
                body = raw[end + 4:]
                del buf[:end + 4 + size]
                req = Captured(conn=ordinal, method=method, target=target, version=version,
                               headers=tuple(headers), body=body, raw=raw)
                with self._lock:
                    self.requests.append(req)
                reply = self.script(req)
                data = reply.head + b"".join(reply.chunks)
                with self._lock:
                    self.sent.append(data)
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
    still counts as open.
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
    """Collect captured public exchanges; written under tmp_path at teardown.

    Only public material is recorded: request and response bytes carry
    public keys, signatures and digests. Salts live only in memory.
    """
    rows = []

    def add(label, reqs, sent=()):
        for i, req in enumerate(reqs):
            rows.append(dict(label=label, conn=req.conn, method=req.method, target=req.target,
                             version=req.version, headers=[list(h) for h in req.headers],
                             body=req.body.decode("utf-8"),
                             response=sent[i].decode("utf-8") if i < len(sent) else None))

    yield add
    (tmp_path / "w108-transcript.json").write_text(json.dumps(rows, indent=1) + "\n", encoding="utf-8")


# ---------------------------------------------------------------- stores

def openStore(root, name, salt):
    """Open a persistent V2 Habery whose ks, db and cf all live under root."""
    cf = Configer(name=name, base="", temp=False, headDirPath=str(root), reopen=True)
    return Habery(name=name, base="", temp=False, headDirPath=str(root), cf=cf, salt=salt,
                  version=Vrsn_2_0)


class Stores:
    """Persistent scratch Haberies under one root; each salt stays in memory."""

    def __init__(self, root):
        self.root = root
        self.salts = {}
        self.opened = []

    def open(self, name):
        salt = self.salts.setdefault(name, Salter().qb64)
        hby = openStore(self.root / name, name, salt)
        self.opened.append(hby)
        return hby

    def close(self, hby):
        self.opened.remove(hby)
        hby.close()

    def closeAll(self):
        while self.opened:
            self.close(self.opened[-1])


@pytest.fixture
def stores(tmp_path):
    keep = Stores(tmp_path)
    yield keep
    keep.closeAll()


def loadKel(src, dst, pre):
    """Replay pre's KEL from src's db into dst's db through a non-lax Kevery."""
    kvy = Kevery(db=dst.db, lax=False, local=False)
    psr = Parser(framed=True, kvy=kvy, version=Vrsn_2_0)
    for msg in src.db.clonePreIter(pre=pre, gvrsn=Vrsn_2_0):
        psr.parseOne(ims=bytearray(msg))
    assert dst.kevers[pre].sner.num == src.kevers[pre].sner.num


def seedController(db, watcher, url):
    """Load W's signed controller end role and http location into db."""
    rtr = Router()
    rvy = Revery(db=db, rtr=rtr)
    kvy = Kevery(db=db, lax=False, local=True, rvy=rvy)
    kvy.registerReplyRoutes(router=rtr)
    psr = Parser(framed=True, kvy=kvy, rvy=rvy, version=Vrsn_2_0)
    msgs = bytearray()
    msgs.extend(watcher.makeEndRole(eid=watcher.pre, role=Roles.controller))
    msgs.extend(watcher.makeLocScheme(url=url, scheme=Schemes.http))
    psr.parse(ims=msgs)


@dataclass
class World:
    """F0 subset: controller C, watcher W, watched O at D1, outsider X."""
    cHby: object
    wHby: object
    oHby: object
    xHby: object
    C: object
    W: object
    O: object
    X: object

    @property
    def label(self):
        """The exact pinned O OOBI label carried in a signed add."""
        return f"http://127.0.0.1:5642/oobi/{self.O.pre}/controller"


def makeWorld(stores):
    cHby, wHby, oHby, xHby = (stores.open(n) for n in ("ctl", "wat", "obs", "out"))
    C = cHby.makeHab(name="C", transferable=False)
    W = wHby.makeHab(name="W", transferable=False)
    O = oHby.makeHab(name="O")
    X = xHby.makeHab(name="X", transferable=False)
    O.interact()                        # D1 at sn 1
    loadKel(oHby, cHby, O.pre)          # C's own verified O baseline
    loadKel(oHby, wHby, O.pre)          # W's observation of O
    return World(cHby, wHby, oHby, xHby, C, W, O, X)


# ---------------------------------------------------------------- driving and parsing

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


def parseAll(raw):
    """Parse exact bytes as framed input without processing; all bytes must go."""
    ims = bytearray(raw)
    parsed = Parser(version=Vrsn_2_0).parse(ims=ims, framed=True, processive=False)
    assert len(ims) == 0, "trailing bytes not consumed"
    assert parsed, "no complete message"
    return parsed


def assertCanonical(serder):
    """V2 JSON, SAID verified on construction and a byte-exact round trip."""
    assert serder.pvrsn == Vrsn_2_0 and serder.kind == Kinds.json
    again = SerderKERI(raw=bytearray(serder.raw))     # verifies size, version and SAID
    assert again.raw == serder.raw and again.said == serder.said
    assert SerderKERI(sad=serder.sad, makify=True).raw == serder.raw


def assertSignedBy(parsed, hab):
    """Exactly one nontransferable signature by hab over the exact raw body."""
    assert not (parsed.sigers or parsed.tsgs or parsed.lsgs or parsed.wigers or parsed.frcs)
    assert len(parsed.cigars) == 1
    cigar = parsed.cigars[0]
    assert cigar.verfer.qb64 == hab.pre
    assert cigar.verfer.verify(cigar.raw, parsed.serder.raw)


def utc(dts):
    stamp = datetime.datetime.fromisoformat(dts)
    assert stamp.tzinfo is not None and stamp.utcoffset() == datetime.timedelta(0), dts
    return stamp


def now():
    return datetime.datetime.now(datetime.UTC)


# ---------------------------------------------------------------- E: the PUT stream

def watcherReply(world, action, signer=None, data=None, stamp=None):
    """The signed V2 JSON rpy /watcher/W/<action> exactly as Hab.reply builds it."""
    signer = signer if signer is not None else world.C
    if data is None:
        data = dict(cid=world.C.pre, oid=world.O.pre)
        if action == "add":
            data["oobi"] = world.label
    return bytes(signer.reply(route=f"/watcher/{world.W.pre}/{action}", data=data, stamp=stamp,
                              version=Vrsn_2_0, gvrsn=Vrsn_2_0, kind=Kinds.json))


def inceptionClone(world):
    """C's preprovisioned inception with original signature and clone metadata."""
    clones = [bytes(m) for m in world.cHby.db.clonePreIter(pre=world.C.pre, gvrsn=Vrsn_2_0)]
    assert len(clones) == 1
    return clones[0]


def putStream(hby, hab, recp, msgs):
    """Queue msgs on a StreamPoster to recp and drive its direct HTTP delivery."""
    poster = StreamPoster(hby=hby, hab=hab, recp=recp, topic="reply")
    for msg in msgs:
        serder = SerderKERI(raw=bytearray(msg))
        poster.send(serder=serder, attachment=bytearray(msg)[serder.size:])
    messengers = poster.deliver()
    assert [type(m).__name__ for m in messengers] == ["HTTPStreamMessenger"]
    drive(messengers, lambda: messengers[0].rep is not None)
    return messengers[0].rep


def verifyPut(req, world, port, action, inception=None):
    """Independently verify one captured PUT / against packet section E.

    Returns the verified reply serder. ``inception`` is the exact optional
    C inception clone expected first in the stream, or None.
    """
    assert req.method == "PUT" and req.target == "/" and req.version == "HTTP/1.1"
    # header names pinned as hio writes them on the wire (matching is case-insensitive)
    assert [k for k, _ in req.headers] == ["Host", "Accept-Encoding", "Content-Type", "Content-Length",
                                           "Cesr-Destination"]
    assert req.one("Host") == f"127.0.0.1:{port}"
    assert req.one("Content-Type") == CESR_CONTENT_TYPE
    assert int(req.one("Content-Length")) == len(req.body)
    assert req.one(CESR_DESTINATION_HEADER) == world.W.pre
    assert req.values(CESR_ATTACHMENT_HEADER) == []          # no separate attachment header
    assert not req.values("Transfer-Encoding") and not req.values("Authorization")
    parsed = parseAll(req.body)
    if inception is not None:
        assert len(parsed) == 2
        icp = parsed[0]
        assert req.body.startswith(inception)
        assert icp.serder.raw == SerderKERI(raw=bytearray(inception)).raw
        assert icp.serder.ilk == Ilks.icp and icp.serder.pre == world.C.pre
        assert icp.serder.pvrsn == Vrsn_2_0 and icp.serder.kind == Kinds.json
        assert len(icp.sigers) == 1 and not (icp.cigars or icp.tsgs or icp.lsgs or icp.wigers)
        siger = icp.sigers[0]
        assert siger.index == 0
        assert world.C.kever.verfers[0].verify(siger.raw, icp.serder.raw)   # original indexed signature
        assert len(icp.frcs) == 1                                           # inert clone metadata
        number, dater = icp.frcs[0]
        assert number.num == 0 and utc(dater.dts) <= now()
        rest = req.body[len(inception):]
    else:
        assert len(parsed) == 1
        rest = req.body
    rpy = parsed[-1]
    serder = rpy.serder
    assertCanonical(serder)
    assert serder.raw == rest[:serder.size]                  # the original bytes, never reserialized
    ked = serder.ked
    assert list(ked) == ["v", "t", "d", "i", "dt", "r", "a"]
    assert ked["t"] == Ilks.rpy and ked["i"] == world.C.pre
    assert ked["r"] == f"/watcher/{world.W.pre}/{action}"
    expected = dict(cid=world.C.pre, oid=world.O.pre)
    if action == "add":
        expected["oobi"] = world.label
    assert ked["a"] == expected and list(ked["a"]) == list(expected)
    assert abs(now() - utc(ked["dt"])) < SKEW
    assertSignedBy(rpy, world.C)
    return serder


@pytest.mark.parametrize("withInception", [True, False], ids=["with-inception", "reply-only"])
@pytest.mark.parametrize("action", ["add", "cut"])
def test_put_stream_wire_capture_and_independent_verification(stores, transcript, action, withInception):
    """E: a direct StreamPoster exchange, captured and verified byte for byte."""
    world = makeWorld(stores)
    with RecordingPeer(lambda req: noContent()) as peer:
        seedController(world.cHby.db, world.W, peer.url)
        assert world.C.endsFor(world.W.pre) == {Roles.controller: {world.W.pre: {Schemes.http: peer.url}}}
        inception = inceptionClone(world) if withInception else None
        reply = watcherReply(world, action)
        rep = putStream(world.cHby, world.C, world.W.pre, ([inception] if inception else []) + [reply])
        reqs, sent = peer.snapshot()
        assert not peer.errors
    transcript(f"put-{action}-{'icp' if withInception else 'rpy'}", reqs, sent)
    assert rep.status == 204
    assert len(reqs) == 1 and reqs[0].conn == 1
    assert reqs[0].body == (inception or b"") + reply       # one raw stream, nothing added
    serder = verifyPut(reqs[0], world, peer.port, action, inception)
    assert serder.raw == SerderKERI(raw=bytearray(reply)).raw


def test_put_exact_replay_after_restart_is_the_same_bytes_and_a_fresh_add_is_later(stores, transcript):
    """F1 wire half: restart C, resend the identical signed add, then a fresh one.

    The remote 409 for the replay is the route's (dev-core); here the wire
    must carry the same signed bytes unchanged, and C's store must keep W's
    controller location across the restart.
    """
    world = makeWorld(stores)
    first = watcherReply(world, "add")
    with RecordingPeer(lambda req: noContent()) as peer:
        seedController(world.cHby.db, world.W, peer.url)
        assert putStream(world.cHby, world.C, world.W.pre, [first]).status == 204
        stores.close(world.cHby)
        cHby = stores.open("ctl")                            # same durable root, new Habery
        C = cHby.habByName("C")
        assert C.pre == world.C.pre
        assert C.endsFor(world.W.pre) == {Roles.controller: {world.W.pre: {Schemes.http: peer.url}}}
        assert putStream(cHby, C, world.W.pre, [first]).status == 204          # exact replay
        world.cHby, world.C = cHby, C
        fresh = watcherReply(world, "add")
        assert putStream(cHby, C, world.W.pre, [fresh]).status == 204
        reqs, sent = peer.snapshot()
        assert not peer.errors
    transcript("put-replay-restart", reqs, sent)
    assert [r.body for r in reqs] == [first, first, fresh]
    one, two, three = (verifyPut(r, world, peer.port, "add") for r in reqs)
    assert one.said == two.said and one.raw == two.raw
    assert three.said != one.said and utc(three.ked["dt"]) > utc(one.ked["dt"])


def test_the_put_verifier_rejects_tampered_captures(stores):
    """Negative controls: the E verifier is not vacuous."""
    world = makeWorld(stores)
    inception = inceptionClone(world)
    with RecordingPeer(lambda req: noContent()) as peer:
        seedController(world.cHby.db, world.W, peer.url)
        reply = watcherReply(world, "add")
        putStream(world.cHby, world.C, world.W.pre, [inception, reply])
        (good,), _ = peer.snapshot()
    verifyPut(good, world, peer.port, "add", inception)

    def body(new):
        headers = tuple((k, str(len(new)) if k == "Content-Length" else v) for k, v in good.headers)
        return replace(good, body=new, headers=headers)

    forged = watcherReply(world, "add", signer=world.X,
                          data=dict(cid=world.C.pre, oid=world.O.pre, oobi=world.label))
    resigned = bytes(world.X.endorse(SerderKERI(raw=bytearray(reply)), gvrsn=Vrsn_2_0))  # C's body, X's Cigar
    swapped = watcherReply(world, "add", data=dict(cid=world.C.pre, oid=world.X.pre, oobi=world.label))
    extra = watcherReply(world, "add", data=dict(cid=world.C.pre, oid=world.O.pre, oobi=world.label, x=1))
    bad = {
        "X signs as C": body(inception + forged),
        "X signature on C's body": body(inception + resigned),
        "swapped watched": body(inception + swapped),
        "extra attribute": body(inception + extra),
        "appended frame": body(inception + reply + reply),
        "truncated body": body(inception + reply[:-4]),
        "flipped body byte": body(inception + reply.replace(world.O.pre.encode(), world.X.pre.encode())),
        "two content lengths": replace(good, headers=good.headers + (("Content-Length", str(len(good.body))),)),
        "attachment header": replace(good, headers=good.headers + ((CESR_ATTACHMENT_HEADER, "-CAA"),)),
        "other destination": replace(good, headers=tuple((k, world.X.pre if k == "Cesr-Destination" else v)
                                                         for k, v in good.headers)),
        "POST method": replace(good, method="POST"),
        "other route": replace(good, target="/watcher"),
    }
    for name, req in bad.items():
        with pytest.raises(AssertionError):
            verifyPut(req, world, peer.port, "add", inception)
            pytest.fail(name)                                # reached only if accepted


# ---------------------------------------------------------------- Q: the KSN POST exchange

def ksnScript(world, stamp=None, data=None):
    """Peer script answering POST / with W's signed /ksn/W reply about O."""
    def script(req):
        if req.method != "POST":
            return Reply(head=b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n", close=True)
        state = data if data is not None else world.wHby.kevers[world.O.pre].state()._asdict()
        return cesrOk(world.W.reply(route=f"/ksn/{world.W.pre}", data=state, stamp=stamp,
                                    version=Vrsn_2_0, gvrsn=Vrsn_2_0, kind=Kinds.json))
    return script


def postQuery(world, port):
    """C's signed ksn qry sent through createCESRRequest; returns (qry, response)."""
    msg = world.C.query(pre=world.O.pre, src=world.W.pre, route="ksn", query={}, version=Vrsn_2_0,
                        gvrsn=Vrsn_2_0, kind=Kinds.json)
    orig = bytes(msg)
    client = hiohttp.clienting.Client(scheme="http", hostname="127.0.0.1", port=port)
    clientDoer = hiohttp.clienting.ClientDoer(client=client)
    createCESRRequest(bytearray(msg), client, dest=world.W.pre)
    drive([clientDoer], lambda: client.responses)
    return orig, client.respond()


def verifyQuery(req, world, port, orig):
    """Independently verify one captured POST / ksn query (packet section Q)."""
    assert req.method == "POST" and req.target == "/" and req.version == "HTTP/1.1"
    assert [k for k, _ in req.headers] == ["Host", "Accept-Encoding", "Content-Type", "Content-Length",
                                           "Connection", "Cesr-Attachment", "Cesr-Destination"]
    assert req.one("Host") == f"127.0.0.1:{port}"
    assert req.one("Content-Type") == CESR_CONTENT_TYPE
    assert int(req.one("Content-Length")) == len(req.body)
    assert req.one(CESR_DESTINATION_HEADER) == world.W.pre
    attachment = req.one(CESR_ATTACHMENT_HEADER).encode("utf-8")
    frame = req.body + attachment                             # reconstructed, never reserialized
    assert frame == orig
    parsed = parseAll(frame)
    assert len(parsed) == 1, "exactly one qry"
    parsed = parsed[0]
    serder = parsed.serder
    assertCanonical(serder)
    assert serder.raw == req.body
    ked = serder.ked
    assert list(ked) == ["v", "t", "d", "i", "dt", "r", "rr", "q"]
    assert ked["t"] == Ilks.qry and ked["i"] == world.C.pre and ked["r"] == "ksn" and ked["rr"] == ""
    assert ked["q"] == {"i": world.O.pre, "src": world.W.pre} and list(ked["q"]) == ["i", "src"]
    assert abs(now() - utc(ked["dt"])) < SKEW
    assertSignedBy(parsed, world.C)
    return serder


def verifyKsnResponse(status, headers, body, world, qry, cdb):
    """Independently verify W's direct /ksn/W response to qry (packet section Q).

    ``headers`` is a sequence of (name, value) pairs; ``cdb`` is C's Baser,
    whose accepted O event at the reported sequence must carry a.d.
    """
    assert status == 200
    names = [k.lower() for k, _ in headers]
    assert names == ["content-type", "content-length"]        # no transfer coding, nothing else
    values = dict((k.lower(), v) for k, v in headers)
    assert values["content-type"] == CESR_CONTENT_TYPE
    assert int(values["content-length"]) == len(body) and 0 < len(body) <= MAX_REPLY
    parsed = parseAll(body)
    assert len(parsed) == 1, "one reply, no KEL, list or second reply"
    parsed = parsed[0]
    serder = parsed.serder
    assertCanonical(serder)
    assert serder.raw == body[:serder.size]
    ked = serder.ked
    assert list(ked) == ["v", "t", "d", "i", "dt", "r", "a"]
    assert ked["t"] == Ilks.rpy and ked["i"] == world.W.pre and ked["r"] == f"/ksn/{world.W.pre}"
    sent = utc(ked["dt"])
    assert utc(qry.ked["dt"]) <= sent and now() - sent <= FRESH          # fresh outer dt
    assertSignedBy(parsed, world.W)
    a = ked["a"]
    assert list(a) == KSR_KEYS and list(a["ee"]) == EE_KEYS
    ksr = KeyStateRecord._fromdict(d=a)
    assert ksr._asdict() == a                                 # exact KeyStateRecord round trip
    assert a["i"] == world.O.pre
    sn = int(a["s"], 16)
    assert a["s"] == f"{sn:x}" and a["f"] == f"{int(a['f'], 16):x}"      # hexadecimal, no padding
    assert a["ee"]["s"] == f"{int(a['ee']['s'], 16):x}"
    accepted = cdb.kels.getLast(keys=world.O.pre, on=sn)
    assert accepted is not None and a["d"] == accepted        # C's own verified event at that sn
    assert utc(a["dt"]) < sent                                # state time, never the signing time
    return serder, a


def test_ksn_query_post_wire_and_w_signed_reply_verification(stores, transcript):
    """Q: C's signed qry on the wire and W's single signed /ksn/W reply."""
    world = makeWorld(stores)
    kelBefore = list(world.cHby.db.kels.getItemIter(keys=world.O.pre))
    with RecordingPeer(ksnScript(world)) as peer:
        orig, rep = postQuery(world, peer.port)
        reqs, sent = peer.snapshot()
        assert not peer.errors
    transcript("ksn-post", reqs, sent)
    assert len(reqs) == 1
    qry = verifyQuery(reqs[0], world, peer.port, orig)
    body = bytes(rep.body)
    assert sent[0].endswith(body) and len(body) == int(dict(rep.headers)["Content-Length"])
    serder, a = verifyKsnResponse(rep.status, list(rep.headers.items()), body, world, qry, world.cHby.db)
    wState = world.wHby.kevers[world.O.pre].state()._asdict()
    assert a == wState                                        # W's KSR, original state dt preserved
    assert a["s"] == "1" and a["d"] == world.O.kever.serder.said
    # the direct client path writes nothing: C's KEL unchanged, no knas, ksns or kdts
    assert list(world.cHby.db.kels.getItemIter(keys=world.O.pre)) == kelBefore
    assert list(world.cHby.db.knas.getTopItemIter()) == []
    assert list(world.cHby.db.ksns.getTopItemIter()) == []
    assert list(world.cHby.db.kdts.getTopItemIter()) == []


def test_the_ksn_verifier_rejects_bad_replies(stores):
    """Negative controls: the Q reply verifier is not vacuous."""
    world = makeWorld(stores)
    with RecordingPeer(ksnScript(world)) as peer:
        orig, rep = postQuery(world, peer.port)
        (req,), _ = peer.snapshot()
    qry = verifyQuery(req, world, peer.port, orig)
    good = bytes(rep.body)
    headers = [("Content-Type", CESR_CONTENT_TYPE), ("Content-Length", str(len(good)))]
    verifyKsnResponse(200, headers, good, world, qry, world.cHby.db)

    state = world.wHby.kevers[world.O.pre].state()._asdict()

    def signed(signer=None, route=None, data=None, stamp=None):
        signer = signer if signer is not None else world.W
        return bytes(signer.reply(route=route or f"/ksn/{world.W.pre}", data=data if data is not None else state,
                                  stamp=stamp, version=Vrsn_2_0, gvrsn=Vrsn_2_0, kind=Kinds.json))

    old = (utc(qry.ked["dt"]) - datetime.timedelta(seconds=1)).isoformat()
    other = dict(state, d=world.O.kever.prefixer.qb64)        # wrong event digest
    bad = {
        "X signs": signed(signer=world.X),
        "X signature on W's body": bytes(world.X.endorse(SerderKERI(raw=bytearray(good)), gvrsn=Vrsn_2_0)),
        "other route suffix": signed(route=f"/ksn/{world.X.pre}"),
        "other subject": signed(data=dict(state, i=world.X.pre)),
        "unverified digest": signed(data=other),
        "extra KSR key": signed(data=dict(state, x="1")),
        "missing ee key": signed(data=dict(state, ee={k: v for k, v in state["ee"].items() if k != "ba"})),
        "padded sequence": signed(data=dict(state, s="01")),
        "older than the query": signed(stamp=old),
        "second reply": good + good,
        "truncated": good[:-8],
    }
    for name, body in bad.items():
        hdrs = [("Content-Type", CESR_CONTENT_TYPE), ("Content-Length", str(len(body)))]
        with pytest.raises(AssertionError):
            verifyKsnResponse(200, hdrs, body, world, qry, world.cHby.db)
            pytest.fail(name)
    for name, status, hdrs in (
            ("status 204", 204, headers),
            ("chunked", 200, headers + [("Transfer-Encoding", "chunked")]),
            ("other type", 200, [("Content-Type", "application/json"), headers[1]]),
            ("wrong length", 200, [headers[0], ("Content-Length", str(len(good) + 1))])):
        with pytest.raises(AssertionError):
            verifyKsnResponse(status, hdrs, good, world, qry, world.cHby.db)
            pytest.fail(name)


# ---------------------------------------------------------------- legacy read paths (controlled fixtures)

def replyParser(db, lax=False):
    """A local non-lax Kevery and Revery with the library's reply routes."""
    rtr = Router()
    rvy = Revery(db=db, rtr=rtr)
    kvy = Kevery(db=db, lax=lax, local=True, rvy=rvy)
    kvy.registerReplyRoutes(router=rtr)
    return rvy, Parser(framed=True, kvy=kvy, rvy=rvy, version=Vrsn_2_0)


def test_legacy_obvs_wwas_read_path_on_a_controlled_fixture(stores):
    """The legacy local path (eventing.processReplyAddWatched), kept separate.

    C parsing its own signed add or cut writes C's wwas and obvs and queues
    the OOBI. This is local bookkeeping only: it is neither delivery nor a
    remote grant, and the W1 route must not use it.
    """
    world = makeWorld(stores)
    keys = (world.C.pre, world.W.pre, world.O.pre)
    db = world.cHby.db
    assert db.wwas.get(keys=keys) is None and db.obvs.get(keys=keys) is None
    _, psr = replyParser(db)
    add = watcherReply(world, "add")
    psr.parseOne(ims=bytearray(add))
    assert db.wwas.get(keys=keys).qb64 == SerderKERI(raw=bytearray(add)).said
    assert db.obvs.get(keys=keys).enabled is True
    assert db.oobis.get(keys=(world.label,)) is not None      # the legacy OOBI queue side effect
    cut = watcherReply(world, "cut")
    psr.parseOne(ims=bytearray(cut))
    assert db.wwas.get(keys=keys).qb64 == SerderKERI(raw=bytearray(cut)).said
    assert db.obvs.get(keys=keys).enabled is False
    psr.parseOne(ims=bytearray(add))                          # an older add after the cut is not accepted
    assert db.wwas.get(keys=keys).qb64 == SerderKERI(raw=bytearray(cut)).said
    assert db.obvs.get(keys=keys).enabled is False
    # a reply X signed for C is refused
    xkeys = (world.X.pre, world.W.pre, world.O.pre)
    forged = watcherReply(world, "add", signer=world.X,
                          data=dict(cid=world.C.pre, oid=world.O.pre, oobi=world.label))
    psr.parseOne(ims=bytearray(forged))
    assert db.wwas.get(keys=keys).qb64 == SerderKERI(raw=bytearray(cut)).said
    assert db.wwas.get(keys=xkeys) is None


def test_legacy_knas_ksns_read_path_on_a_controlled_fixture(stores):
    """The legacy key state notice path (processReplyKeyStateNotice), kept separate.

    A validator store V parses one W-signed /ksn/W reply. Non-lax, W is an
    untrusted source until V lists W as a watcher; then knas[(O, W)] and
    ksns are keyed by the observed event digest, not by the reply SAID.
    """
    world = makeWorld(stores)
    vHby = stores.open("val")
    V = vHby.makeHab(name="V", transferable=False)
    loadKel(world.oHby, vHby, world.O.pre)
    state = world.wHby.kevers[world.O.pre].state()._asdict()
    rpy = bytes(world.W.reply(route=f"/ksn/{world.W.pre}", data=state, version=Vrsn_2_0,
                              gvrsn=Vrsn_2_0, kind=Kinds.json))
    (parsed,) = parseAll(rpy)
    rvy, _ = replyParser(vHby.db)

    # Rejected before acceptReply. The library means to raise
    # UntrustedKeyStateSource, but at this tree its message formats the
    # nonexistent ksr.pre (core/eventing.py:5540-5541, also upstream), so
    # an AttributeError naming 'pre' escapes instead. Either way nothing is
    # written. core/ is human-reserved; the defect is reported, not fixed.
    with pytest.raises((UntrustedKeyStateSource, AttributeError)) as refused:
        rvy.processReply(serder=parsed.serder, cigars=parsed.cigars)
    if refused.type is AttributeError:
        assert refused.value.name == "pre" and isinstance(refused.value.obj, KeyStateRecord)
    assert vHby.db.knas.get(keys=(world.O.pre, world.W.pre)) is None
    assert list(vHby.db.ksns.getTopItemIter()) == []

    habr = vHby.db.habs.get(keys=V.pre)                       # controlled fixture: V lists W
    habr.watchers = [world.W.pre]
    vHby.db.habs.pin(keys=V.pre, val=habr)
    rvy.processReply(serder=parsed.serder, cigars=parsed.cigars)
    nas = vHby.db.knas.get(keys=(world.O.pre, world.W.pre))
    assert nas.qb64 == state["d"] and nas.qb64 != parsed.serder.said   # event digest, not reply SAID
    assert vHby.db.ksns.get(keys=(state["d"],))._asdict() == state
    assert vHby.db.kdts.get(keys=(state["d"],)).dts == state["dt"]
    # the wire stores were never touched by this fixture
    assert list(world.cHby.db.knas.getTopItemIter()) == []


# ---------------------------------------------------------------- scope and controls

def test_this_module_imports_no_cli():
    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            names.add(node.module or "")
    assert names and not any(n == "keri.cli" or n.startswith("keri.cli.") for n in names)


_POISON = textwrap.dedent("""
    import importlib.abc, sys
    class Poison(importlib.abc.MetaPathFinder):
        def find_spec(self, name, path=None, target=None):
            if name == "keri.cli" or name.startswith("keri.cli."):
                raise ImportError("poisoned " + name)
            return None
    sys.meta_path.insert(0, Poison())
    import keri
    from keri.app import forwarding, agenting, habbing, httping, configing
    from keri.core import eventing, routing, parsing
    from keri import recording
    assert not [m for m in sys.modules if m == "keri.cli" or m.startswith("keri.cli.")]
    print("TREE " + keri.__file__)
""")


def test_the_library_paths_used_here_load_with_keri_cli_poisoned():
    """Packet: poison CLI imports under library work, in a fresh process.

    -P and an explicit PYTHONPATH (not -I) so the child imports this tree,
    not an editable install elsewhere.
    """
    import keri
    tree = os.path.dirname(os.path.dirname(keri.__file__))
    env = dict(os.environ, PYTHONPATH=tree)
    out = subprocess.run([sys.executable, "-P", "-s", "-c", _POISON], env=env, capture_output=True,
                         text=True, timeout=120)
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == "TREE " + keri.__file__


def test_balance_fails_on_a_retained_socket():
    with pytest.raises(AssertionError, match="descriptor left open"):
        with balance():
            held = socket.socket()
    held.close()  # now release it so the autouse check balances


def test_balance_fails_on_a_thread_left_running():
    stop = threading.Event()
    with pytest.raises(AssertionError, match="thread left running"):
        with balance():
            thread = threading.Thread(target=stop.wait, daemon=True)
            thread.start()
    stop.set()
    thread.join(timeout=5)
