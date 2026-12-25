# -*- encoding: utf-8 -*-
"""
tests.app.test_watch_evidence module

W-112 (P7-W1-watcher.md, Section V and the Limits table): the watcher's
bounded witness evidence acquisition, verification, durable conflict latch
and private remote acceptance.

Real persistent scratch stores and real signed V2 events. Each declared
witness port is served on loopback either by the real witness query endpoint
over an isolated witness history, or by a scripted raw TCP peer for wire
faults. Time for budgets is an injected monotonic clock; sockets are real.
"""
import base64
import errno
import gc
import json
import os
import socket
import subprocess
import sys
import types

import falcon
import lmdb
import pytest
from hio.base import doing
from hio.core import http

from keri.app import habbing, indirecting, watching, watchevidence, watchserving
from keri.core import Kevery, eventing
from keri.kering import Kinds, Roles
from keri.app.watchserving import WatcherPolicyError, WatchService
from keri.app.watchevidence import EvidenceEngine, Observation

from tests.app.test_watch_service import (World, Clock, Served, Poison, _ingest, _dom, _is, freePort)

TICK = 0.03125


def interact(**kw):
    """A V2 JSON interaction event, as the subjects' own Habs make them."""
    return eventing.interact(kind=Kinds.json, **kw)


# --- worlds, histories and peers ---------------------------------------------------------------

class EvWorld(World):
    """The W-107 world plus event factories for O and O2: D0 is the pinned
    inception; interactions are signed by the subject and by any chosen
    witnesses at their declared indices, without touching W."""

    def witnessed(self, tag):
        """The witnessed inception, built once (before any later event of tag)."""
        cache = self.__dict__.setdefault("_icps", {})
        if tag not in cache:
            cache[tag] = bytes(super().witnessed(tag))
        return cache[tag]

    def wits(self, tag):
        return self.rhab(tag).kever.wits

    def icp(self, tag="O"):
        return self.witnessed(tag)

    def said(self, tag="O", sn=0):
        return self.rhab(tag).kever.serder.said if sn == 0 else None

    def ixn(self, tag="O", *, sn, prior, data=None, wits=("B1", "B2"), ctrl=True, extra=None):
        """Returns (serder, message) of an interaction at sn after prior."""
        serder = interact(pre=getattr(self, tag), dig=prior, sn=sn,
                                   data=data if data is not None else [dict(n=sn)])
        return serder, self.sign(tag, serder, wits=wits, ctrl=ctrl, extra=extra)

    def sign(self, tag, serder, *, wits=("B1", "B2"), ctrl=True, extra=None, indices=None):
        o = self.rhab(tag)
        sigers = o.sign(ser=serder.raw, indexed=True) if ctrl else []
        wigers = []
        for n, b in enumerate(wits):
            idx = (indices[n] if indices is not None else self.wits(tag).index(getattr(self, b)))
            wigers.extend(self.rhab(b).sign(ser=serder.raw, indexed=True, indices=[idx]))
        if extra:
            wigers.extend(extra)
        return bytes(eventing.messagize(serder, sigers=sigers, wigers=wigers))

    def chain(self, tag="O", n=1, wits=("B1", "B2"), start=None):
        """n sequential interactions after start (default D0)."""
        prior = start or (0, self.rhab(tag).kever.serder.said)
        out = []
        sn, dig = prior
        for _ in range(n):
            sn += 1
            serder, msg = self.ixn(tag, sn=sn, prior=dig, wits=wits)
            out.append((serder, msg))
            dig = serder.said
        return out


class History:
    """An isolated witness history: a temp Habery whose Baser holds the
    accepted, witnessed events of the subjects, served by the real witness
    query endpoint."""

    def __init__(self, world, name, *msgs):
        self.hby = habbing.Habery(name=name, temp=True)
        for tag in ("O", "O2"):
            _ingest(self.hby.db, world.icp(tag))
        for msg in msgs:
            self.add(msg)

    def add(self, msg):
        _ingest(self.hby.db, msg)
        return self

    def endpoint(self):
        return indirecting.QueryEnd(hab=types.SimpleNamespace(db=self.hby.db, kevers=self.hby.db.kevers), reger=None)

    def close(self):
        self.hby.close(clear=True)


class RealPeer:
    """The real witness query endpoint for one history on a pinned port."""

    def __init__(self, port, history):
        app = falcon.App()
        app.add_route("/query", history.endpoint())
        self.server = http.Server(host="127.0.0.1", port=port, app=app)
        assert self.server.reopen(), f"cannot bind 127.0.0.1:{port}"   # hio returns False, not raises

    def tick(self):
        self.server.service()

    def close(self):
        self.server.close()


class ScriptedPeer:
    """A raw loopback TCP peer. For each accepted connection it reads one
    request head, records it, then plays script(head): a list of bytes to
    send (one item per tick), ("wait", n) ticks, "close" or "rst"."""

    def __init__(self, port, script):
        self.ls = socket.socket()
        self.ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.ls.bind(("127.0.0.1", port))
        self.ls.listen(8)
        self.ls.setblocking(False)
        self.script = script
        self.conns = []
        self.heads = []
        self.accepted = 0

    def tick(self):
        try:
            cs, _ = self.ls.accept()
            cs.setblocking(False)
            self.accepted += 1
            self.conns.append(dict(cs=cs, buf=b"", steps=None, wait=0))
        except BlockingIOError:
            pass
        for c in list(self.conns):
            cs = c["cs"]
            if c["steps"] is None:
                try:
                    data = cs.recv(65536)
                except BlockingIOError:
                    data = None
                except OSError:
                    data = b""
                if data:
                    c["buf"] += data
                if b"\r\n\r\n" in c["buf"]:
                    head = c["buf"].split(b"\r\n\r\n")[0]
                    self.heads.append(head)
                    c["steps"] = list(self.script(head))
                elif data == b"":
                    self._drop(c)
                continue
            if c["wait"]:
                c["wait"] -= 1
                continue
            if not c["steps"] or c.get("out"):
                continue
            step = c["steps"].pop(0)
            if isinstance(step, tuple) and step[0] == "wait":
                c["wait"] = step[1]
            elif step == "close":
                self._drop(c)
            elif step == "rst":
                cs.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\x00\x00\x00\x00\x00\x00\x00")
                self._drop(c)
            else:
                c["out"] = c.get("out", b"") + step
        for c in list(self.conns):
            if c.get("out"):
                try:
                    n = c["cs"].send(c["out"][:65536])
                    c["out"] = c["out"][n:]
                except BlockingIOError:
                    pass
                except OSError:
                    self._drop(c)

    def _drop(self, c):
        try:
            c["cs"].close()
        finally:
            if c in self.conns:
                self.conns.remove(c)

    def close(self):
        for c in list(self.conns):
            self._drop(c)
        self.ls.close()


def response(body, *, status=b"200 OK", ctype=b"application/cesr", length=None, extra=b""):
    head = b"HTTP/1.1 " + status + b"\r\n"
    if ctype is not None:
        head += b"Content-Type: " + ctype + b"\r\n"
    if length is not False:
        head += b"Content-Length: " + (str(len(body)).encode() if length is None else length) + b"\r\n"
    return head + extra + b"\r\n" + body


def clone(history, oid):
    return b"".join(bytes(m) for m in history.hby.db.clonePreIter(pre=oid))


class Rig(Served):
    """The provisioned service with injected time, its evidence engine and a
    peer per witness port. tick() services every peer, then one engine
    recurrence, then advances time by one Doist tick."""

    def __init__(self, world):
        self.peers = {}
        super().__init__(world)

    def start(self):
        super().start()
        self.eng = self.svc.evidence

    def restart(self):
        self.eng.close()
        super().restart()

    def serve(self, wit, make):
        """Closes wit's current peer, then binds make(port) on its pinned port."""
        old = self.peers.pop(wit, None)
        if old is not None:
            old.close()
        peer = self.peers[wit] = make(self.world.ports[wit])
        return peer

    def real(self, wit, history):
        return self.serve(wit, lambda port: RealPeer(port, history))

    def scripted(self, wit, script):
        return self.serve(wit, lambda port: ScriptedPeer(port, script))

    def tick(self, n=1):
        for _ in range(n):
            for p in list(self.peers.values()):
                p.tick()
            self.eng.recur()
            self.clock.advance(TICK)

    def until(self, pred, limit=6000):
        """Ticks until pred holds; a test fails if it never does."""
        for _ in range(limit):
            if pred():
                return True
            self.tick()
        assert pred(), f"condition not reached in {limit} ticks"
        return True

    def enroll(self, tag="O", offset=0.0):
        _is(self.add(offset=offset, oid=getattr(self.world, tag))[0], 204)

    def drop(self, tag="O", offset=0.0):
        _is(self.cut(offset=offset, oid=getattr(self.world, tag))[0], 204)

    def close(self):
        self.eng.close()
        for p in self.peers.values():
            p.close()


@pytest.fixture
def world(tmp_path):
    w = EvWorld(tmp_path)
    yield w
    w.close()


@pytest.fixture
def rig(world):
    r = Rig(world)
    yield r
    r.close()


@pytest.fixture
def histories(world):
    made = []

    def make(*msgs, name=None):
        h = History(world, name or f"h{len(made)}", *msgs)
        made.append(h)
        return h
    yield make
    for h in made:
        h.close()


def rows(world, prefix):
    return {k: json.loads(v) for k, v in world.rows().items() if k.startswith(prefix)}


def evkey(world, oid, sn, said):
    return f"event:{oid}:{sn}:{said}".encode()


def fresh(rig, tag="O"):
    return rig.eng.observation(getattr(rig.world, tag))


def kel(world, tag="O"):
    k = world.hby.db.kevers.get(getattr(world, tag))
    return None if k is None else (k.sn, k.serder.said)


# --- V.1 and V.4: a complete common round advances through the private remote Kevery ----------

def test_v_a_complete_common_round_accepts_the_next_event_and_is_fresh(rig, histories):
    w = rig.world
    (d1, m1), = w.chain("O", 1)
    h = histories(m1)
    rig.real("B1", h)
    rig.real("B2", h)
    assert fresh(rig) is None
    rig.enroll("O")
    assert rig.until(lambda: fresh(rig) is not None)
    obs = fresh(rig)
    assert isinstance(obs, Observation)
    assert (obs.sn, obs.said, obs.generation) == (1, d1.said, rig.svc.active(w.O))
    assert kel(w) == (1, d1.said)
    ev = rows(w, b"event:")
    assert list(ev) == [evkey(w, w.O, 1, d1.said)]
    row = ev[evkey(w, w.O, 1, d1.said)]
    assert sorted(row) == ["first_dt", "raw", "sigers", "sources", "wigers"]
    assert watchserving._unb64(row["raw"]) == d1.raw
    assert row["sources"] == sorted([w.B1, w.B2])
    assert len(row["sigers"]) == 1 and len(row["wigers"]) == 2
    assert not rows(w, b"pending:") and not rows(w, b"conflict:")
    # O2 is not enrolled: nothing fetched for it, no rows
    assert fresh(rig, "O2") is None and kel(w, "O2")[0] == 0


def test_v_freshness_expires_at_90s_and_renewal_is_queued_60s_after_completion(rig, histories):
    w = rig.world
    (d1, m1), = w.chain("O", 1)
    h = histories(m1)
    peers = [rig.real("B1", h), rig.real("B2", h)]
    rig.enroll("O")
    assert rig.until(lambda: fresh(rig) is not None)
    end = fresh(rig).end
    heads = []
    # no peer answers from now on: the renewal round 60 s after completion fails
    for wit in ("B1", "B2"):
        rig.scripted(wit, lambda head: heads.append(head) or ["rst"])
    rig.until(lambda: rig.clock.mono >= end + 59.0)
    assert fresh(rig) is not None and not heads
    rig.until(lambda: heads, limit=200)
    assert heads and rig.clock.mono >= end + 60.0
    # a failed round withholds immediately, well before 90 s
    rig.until(lambda: fresh(rig) is None, limit=400)
    assert rig.clock.mono < end + 90.0 and rig.eng.status(w.O) == "failed"
    assert rig.eng.cause(w.O) == "fetch:closed"


def test_v_a_failed_round_is_not_fresh_when_the_subject_is_queued_again(rig, histories, monkeypatch):
    monkeypatch.setattr(watchevidence, "Backoff", 5.0)      # requeue while the old round is under 90 s old
    w = rig.world
    h = histories(*[m for _, m in w.chain("O", 1)])
    rig.real("B1", h)
    rig.real("B2", h)
    rig.enroll("O")
    assert rig.until(lambda: fresh(rig) is not None)
    end = fresh(rig).end
    for wit in ("B1", "B2"):
        rig.scripted(wit, lambda head: [("wait", 10 ** 6)])
    rig.until(lambda: rig.eng.status(w.O) == "failed", limit=4000)
    rig.until(lambda: rig.eng.status(w.O) == "fetching", limit=400)
    assert rig.clock.mono < end + 90.0 and fresh(rig) is None


def test_v_freshness_is_never_older_than_90s(rig, histories, monkeypatch):
    monkeypatch.setattr(watchevidence, "Renew", 1000.0)
    w = rig.world
    h = histories(*[m for _, m in w.chain("O", 1)])
    rig.real("B1", h)
    rig.real("B2", h)
    rig.enroll("O")
    assert rig.until(lambda: fresh(rig) is not None)
    end = fresh(rig).end
    rig.until(lambda: rig.clock.mono > end + 89.9)
    assert fresh(rig) is not None
    rig.tick(4)
    assert fresh(rig) is None


def test_v_a_round_with_no_new_events_is_fresh_at_the_inception(rig, histories):
    w = rig.world
    h = histories()
    rig.real("B1", h)
    rig.real("B2", h)
    rig.enroll("O")
    assert rig.until(lambda: fresh(rig) is not None)
    assert (fresh(rig).sn, fresh(rig).said) == (0, w.rhab("O").kever.serder.said)
    assert not rows(w, b"event:")


def test_v_every_declared_witness_must_answer_in_the_round(rig, histories):
    w = rig.world
    h = histories(*[m for _, m in w.chain("O", 1)])
    rig.real("B1", h)                    # B2's port is not listening
    rig.enroll("O")
    rig.tick(600)
    assert fresh(rig) is None and kel(w)[0] == 0 and not rows(w, b"event:")
    assert rig.eng.status(w.O) == "failed"


def test_v_a_failed_round_backs_off_30s_with_one_attempt_per_witness(rig, histories):
    w = rig.world
    h = histories(*[m for _, m in w.chain("O", 1)])
    rig.real("B1", h)
    p2 = rig.scripted("B2", lambda head: ["rst"])
    rig.enroll("O")
    rig.until(lambda: p2.accepted == 1, limit=400)
    t0 = rig.clock.mono
    rig.until(lambda: rig.clock.mono >= t0 + 29.0)
    assert p2.accepted == 1                       # no retry inside the round or before back-off
    rig.until(lambda: p2.accepted == 2, limit=200)
    assert rig.clock.mono >= t0 + 29.9


def test_v_height_disagreement_invalidates_the_round_without_advancing(rig, histories):
    w = rig.world
    (d1, m1), (d2, m2) = w.chain("O", 2)
    rig.real("B1", histories(m1, m2))
    rig.real("B2", histories(m1))
    rig.enroll("O")
    rig.tick(600)
    assert fresh(rig) is None and kel(w)[0] == 0 and not rows(w, b"event:")
    assert not rows(w, b"conflict:")


def test_v_each_event_must_meet_the_witness_threshold_across_sources(rig, histories):
    w = rig.world
    d1 = interact(pre=w.O, dig=w.rhab("O").kever.serder.said, sn=1, data=[dict(n=1)])
    # both sources serve D1 but each carries only B1's signature: one distinct index < toad 2
    rig.scripted("B1", lambda head: [response(_stream(w, d1, ("B1",)))])
    rig.scripted("B2", lambda head: [response(_stream(w, d1, ("B1",)))])
    rig.enroll("O")
    rig.tick(600)
    assert fresh(rig) is None and kel(w)[0] == 0 and not rows(w, b"event:")


def test_v_witness_signatures_count_once_per_index_across_sources(rig, histories):
    w = rig.world
    d1 = interact(pre=w.O, dig=w.rhab("O").kever.serder.said, sn=1, data=[dict(n=1)])
    rig.scripted("B1", lambda head: [response(_stream(w, d1, ("B1",)))])
    rig.scripted("B2", lambda head: [response(_stream(w, d1, ("B2",)))])
    rig.enroll("O")
    assert rig.until(lambda: fresh(rig) is not None)
    assert kel(w) == (1, d1.said)
    row = rows(w, b"event:")[evkey(w, w.O, 1, d1.said)]
    assert len(row["wigers"]) == 2 and row["sources"] == sorted([w.B1, w.B2])


def _stream(w, d1, wits, *, tag="O", tail=b""):
    """D0 (pinned, both witnesses) then d1 signed by the subject and wits."""
    return w.icp(tag) + w.sign(tag, d1, wits=wits) + tail


# --- the bounded client and its wire contract --------------------------------------------------

def test_v_the_request_is_one_exact_get_to_the_pinned_port(rig, histories):
    w = rig.world
    h = histories()
    p1 = rig.scripted("B1", lambda head: [response(clone(h, w.O))])
    p2 = rig.scripted("B2", lambda head: [response(clone(h, w.O))])
    rig.enroll("O")
    assert rig.until(lambda: fresh(rig) is not None)
    for p, wit in ((p1, "B1"), (p2, "B2")):
        assert p.heads == [(f"GET /query?typ=kel&pre={w.O} HTTP/1.1\r\n"
                            f"Host: 127.0.0.1:{w.ports[wit]}\r\n"
                            f"Accept: application/cesr\r\n"
                            f"Connection: close").encode()]


BAD = {
    "redirect": lambda b: [b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:9/query\r\nContent-Length: 0\r\n\r\n"],
    "not found": lambda b: [response(b, status=b"404 Not Found")],
    "chunked": lambda b: [response(b, length=False, extra=b"Transfer-Encoding: chunked\r\n")],
    "two lengths": lambda b: [response(b, extra=b"Content-Length: %d\r\n" % len(b))],
    "no length": lambda b: [response(b, length=False), "close"],
    "bad length": lambda b: [response(b, length=b"+%d" % len(b))],
    "json media": lambda b: [response(b, ctype=b"application/json")],
    "no media": lambda b: [response(b, ctype=None)],
    "two media": lambda b: [response(b, extra=b"Content-Type: application/cesr\r\n")],
    "gzip": lambda b: [response(b, extra=b"Content-Encoding: gzip\r\n")],
    "folded header": lambda b: [response(b, extra=b"X-A: 1\r\n  2\r\n")],
    "bare lf": lambda b: [response(b).replace(b"\r\n\r\n", b"\n\n", 1)],
    "http 2": lambda b: [response(b).replace(b"HTTP/1.1", b"HTTP/2", 1)],
    "partial body": lambda b: [response(b)[:-10], "close"],
    "reset mid body": lambda b: [response(b)[:-10], "rst"],
    "extra bytes": lambda b: [response(b) + b"X"],
    "empty 200": lambda b: [response(b"")],
    "head overflow": lambda b: [response(b, extra=b"X-Pad: " + b"a" * 8200 + b"\r\n")],
    "body over limit": lambda b: [response(b, length=b"%d" % (512 * 1024 + 1))],
}


BAD_CAUSE = {
    "redirect": "fetch:status",
    "not found": "fetch:status",
    "chunked": "fetch:encoding",
    "two lengths": "fetch:duplicate",
    "no length": "fetch:length",
    "bad length": "fetch:length",
    "json media": "fetch:media",
    "no media": "fetch:media",
    "two media": "fetch:duplicate",
    "gzip": "fetch:encoding",
    "folded header": "fetch:field",
    "bare lf": "fetch:framing",
    "http 2": "fetch:status",
    "partial body": "fetch:closed",
    "reset mid body": "fetch:closed",
    "extra bytes": "fetch:extra bytes",
    "empty 200": "fetch:length",
    "head overflow": "fetch:head size",
    "body over limit": "fetch:length",
}


def test_v_every_wire_fault_names_its_cause():
    assert sorted(BAD_CAUSE) == sorted(BAD)


@pytest.mark.parametrize("fault", sorted(BAD))
def test_v_a_response_outside_the_wire_contract_fails_the_round(rig, histories, fault):
    w = rig.world
    h = histories(*[m for _, m in w.chain("O", 1)])
    body = clone(h, w.O)
    rig.real("B1", h)
    p2 = rig.scripted("B2", lambda head: BAD[fault](body))
    rig.enroll("O")
    assert rig.until(lambda: rig.eng.status(w.O) == "failed", limit=1000)
    assert rig.eng.cause(w.O) == BAD_CAUSE[fault]
    assert fresh(rig) is None and kel(w)[0] == 0 and not rows(w, b"event:")
    assert p2.accepted == 1


def test_v_the_body_limit_is_inclusive_and_checked_before_buffering(rig, histories):
    w = rig.world
    h = histories()
    body = clone(h, w.O)
    pad = b"-" * (512 * 1024 - len(body))
    sent = []

    def script(head):
        sent.append(0)
        yield response(body + pad, length=b"%d" % (512 * 1024))[:4096]
    rig.real("B1", h)
    rig.scripted("B2", script)
    rig.enroll("O")
    # exactly at the limit the head is accepted and the body awaited (then the deadline fails it)
    rig.until(lambda: sent, limit=400)
    rig.tick(20)
    assert rig.eng.status(w.O) == "fetching"
    rig.until(lambda: rig.eng.status(w.O) == "failed", limit=400)


def test_v_reads_are_bounded_per_tick_and_a_maximum_source_completes(rig, histories, monkeypatch):
    w = rig.world
    h = histories()
    body = clone(h, w.O)
    filler = b"-" * (512 * 1024 - len(body))     # the maximum source: accepted on the wire, refused by the parser
    rig.real("B1", h)
    rig.scripted("B2", lambda head: [response(body + filler)])
    seen = []
    real = watchevidence.WitnessClient.receive

    def receive(self):
        data = real(self)
        if data:
            seen.append(len(data))
        return data
    monkeypatch.setattr(watchevidence.WitnessClient, "receive", receive)
    rig.enroll("O")
    rig.until(lambda: rig.eng.status(w.O) == "failed", limit=4000)
    assert max(seen) <= 8192
    assert sum(seen) >= 512 * 1024             # every byte read, at most 8 KiB a tick
    assert fresh(rig) is None


def test_v_a_slow_peer_hits_the_8s_client_deadline(rig, histories):
    w = rig.world
    h = histories()
    body = response(clone(h, w.O))
    rig.real("B1", h)
    p2 = rig.scripted("B2", lambda head: [body[:100], ("wait", 1000), body[100:]])
    rig.enroll("O")
    rig.until(lambda: any(r.fetch is not None and r.fetch.witness.aid == w.B2 for r in rig.eng.active),
              limit=400)                        # B2's client was created in the last tick
    t0 = rig.clock.mono - TICK
    rig.until(lambda: rig.eng.status(w.O) == "failed", limit=1000)
    assert p2.heads and 8.0 <= rig.clock.mono - t0 <= 8.0 + 2 * TICK
    assert fresh(rig) is None


def test_v_a_refused_witness_fails_once_without_reconnecting(rig, histories, monkeypatch):
    w = rig.world
    h = histories()
    rig.real("B1", h)                              # nothing listens on B2's port
    opened = []
    real = watchevidence.WitnessClient.open

    def opening(self):
        opened.append(self.ha)
        return real(self)
    monkeypatch.setattr(watchevidence.WitnessClient, "open", opening)
    rig.enroll("O")
    rig.until(lambda: rig.eng.status(w.O) == "failed", limit=1000)
    assert opened.count(("127.0.0.1", w.ports["B2"])) == 1
    assert rig.eng.cause(w.O) == "fetch:connect"


def test_v_epipe_on_send_is_contained_and_closes_with_gc_disabled(rig, histories, monkeypatch):
    """H-26: hio's Client.send re-raises EPIPE. The watcher's client contains
    it as a failed source and closes its socket explicitly."""
    w = rig.world
    h = histories()
    rig.real("B1", h)
    rig.scripted("B2", lambda head: [])

    def broken(self, data):
        raise BrokenPipeError(errno.EPIPE, "Broken pipe")
    monkeypatch.setattr(watchevidence.WitnessClient, "_send", broken)
    fds = len(os.listdir("/dev/fd"))
    gc.disable()
    try:
        rig.enroll("O")
        rig.until(lambda: rig.eng.status(w.O) == "failed", limit=1000)
        assert rig.eng.status(w.O) == "failed"
        rig.peers["B2"].close()
        rig.peers.pop("B2")
        assert len(os.listdir("/dev/fd")) <= fds
    finally:
        gc.enable()


def test_v_a_reset_peer_is_contained_with_gc_disabled(rig, histories):
    w = rig.world
    h = histories()
    rig.real("B1", h)
    rig.scripted("B2", lambda head: ["rst"])
    gc.disable()
    try:
        rig.enroll("O")
        rig.until(lambda: rig.eng.status(w.O) == "failed", limit=1000)
        assert rig.eng.status(w.O) == "failed"
        assert rig.eng.clients() == 0
    finally:
        gc.enable()


def test_v_fetch_concurrency_is_one_per_subject_and_two_globally(rig, histories, monkeypatch):
    w = rig.world
    h = histories()
    peak = dict(per=0, total=0)
    real = watchevidence.EvidenceEngine.recur

    def recur(self):
        real(self)
        peak["total"] = max(peak["total"], self.clients())
        for oid in (w.O, w.O2):
            peak["per"] = max(peak["per"], self.clients(oid))
    monkeypatch.setattr(watchevidence.EvidenceEngine, "recur", recur)
    slow = lambda head: [("wait", 20), response(clone(h, w.O if w.O.encode() in head else w.O2))]
    rig.scripted("B1", slow)
    rig.scripted("B2", slow)
    rig.enroll("O")
    rig.clock.advance(1)
    rig.enroll("O2")
    assert rig.until(lambda: fresh(rig) is not None and fresh(rig, "O2") is not None)
    assert peak == dict(per=1, total=2)


def test_v_one_active_round_at_the_limit_holds_the_second_subject(rig, histories, monkeypatch):
    monkeypatch.setattr(watchevidence, "RoundsMax", 1)
    w = rig.world
    h = histories()
    slow = lambda head: [("wait", 20), response(clone(h, w.O if w.O.encode() in head else w.O2))]
    rig.scripted("B1", slow)
    rig.scripted("B2", slow)
    rig.enroll("O")
    rig.clock.advance(1)
    rig.enroll("O2")
    rig.tick(5)
    assert rig.eng.status(w.O) == "fetching" and rig.eng.status(w.O2) == "queued"
    assert rig.until(lambda: fresh(rig, "O2") is not None)


# --- V.1: event verification -------------------------------------------------------------------

def _bad_streams(w):
    o = w.rhab("O")
    d0 = o.kever.serder.said
    d1 = interact(pre=w.O, dig=d0, sn=1, data=[dict(n=1)])
    d2 = interact(pre=w.O, dig=d1.said, sn=2, data=[dict(n=2)])
    wrong = interact(pre=w.O, dig=d0[:-4] + "AAAA", sn=1, data=[dict(n=1)])
    good1 = w.sign("O", d1)
    b1 = w.rhab("B1")
    stranger = w.rhab("X")
    extra = stranger.sign(ser=d1.raw, indexed=True, indices=[1])
    return {
        "wrong witness index": w.icp() + w.sign("O", d1, wits=("B1", "B2"), indices=[1, 0]),
        "witness index out of range": w.icp() + w.sign("O", d1, wits=("B1", "B2"), indices=[0, 2]),
        "duplicate witness signatures": w.icp() + w.sign("O", d1, wits=("B1", "B1")),
        "five witness signatures": w.icp() + w.sign("O", d1, wits=("B1", "B2", "B1", "B2", "B1"),
                                                     indices=[0, 1, 0, 1, 0]),
        "witness not declared": w.icp() + w.sign("O", d1, wits=("B1",), extra=extra),
        "no controller signature": w.icp() + w.sign("O", d1, ctrl=False),
        "two controller signatures": w.icp() + bytes(eventing.messagize(
            d1, sigers=o.sign(ser=d1.raw, indexed=True) * 2,
            wigers=_dom(good1).wigers)),
        "forged controller signature": w.icp() + bytes(eventing.messagize(
            d1, sigers=stranger.sign(ser=d1.raw, indexed=True, indices=[0]), wigers=_dom(good1).wigers)),
        "missing sn": w.icp() + w.sign("O", d2),
        "invalid prior": w.icp() + w.sign("O", wrong),
        "missing inception": good1,
        "other subject": w.icp("O2") + good1,
        "unrelated event appended": w.icp() + good1 + w.icp("O2"),
        "truncated frame": w.icp() + good1[:-12],
        "extra attachment group": w.icp() + bytes(eventing.messagize(
            d1, sigers=o.sign(ser=d1.raw, indexed=True), wigers=_dom(good1).wigers,
            cigars=[b1.sign(ser=d1.raw, indexed=False)[0]])),
        "garbage": w.icp() + b"not cesr",
    }


STREAM_CAUSE = {
    "wrong witness index": "source:witness signature",
    "witness index out of range": "source:witness signature",
    "duplicate witness signatures": "source:witness signature",
    "five witness signatures": "source:attachment count",
    "witness not declared": "source:witness signature",
    "no controller signature": "source:attachment count",
    "two controller signatures": "source:attachment count",
    "forged controller signature": "source:controller signature",
    "missing sn": "source:unrelated event",
    "invalid prior": "source:invalid prior",
    "missing inception": "source:unrelated event",
    "other subject": "source:unrelated event",
    "unrelated event appended": "source:unrelated event",
    "truncated frame": "source:bad framing",
    "extra attachment group": "source:attachment class",
    "garbage": "source:bad framing",
}
BAD_STREAMS = tuple(STREAM_CAUSE)


def test_v_the_invalid_stream_table_is_complete(world):
    assert sorted(_bad_streams(world)) == sorted(BAD_STREAMS)


@pytest.mark.parametrize("fault", BAD_STREAMS)
def test_v_an_invalid_source_is_no_evidence_and_no_fork(rig, histories, fault):
    w = rig.world
    good = histories(*[m for _, m in w.chain("O", 1)])
    bad = _bad_streams(w)[fault]
    rig.real("B1", good)
    rig.scripted("B2", lambda head: [response(bad)])
    rig.enroll("O")
    assert rig.until(lambda: rig.eng.status(w.O) == "failed", limit=1000)
    assert rig.eng.cause(w.O) == STREAM_CAUSE[fault]
    assert fresh(rig) is None and kel(w)[0] == 0
    assert not rows(w, b"event:") and not rows(w, b"conflict:") and not rows(w, b"pending:")


def test_v_frame_and_history_limits_are_inclusive(rig, histories, monkeypatch):
    w = rig.world
    monkeypatch.setattr(watchevidence, "HistoryMax", 3)
    chain = w.chain("O", 2)                                  # D0, D1, D2: three events, at the limit
    h = histories(*[m for _, m in chain])
    rig.real("B1", h)
    rig.real("B2", h)
    rig.enroll("O")
    assert rig.until(lambda: fresh(rig) is not None)
    assert fresh(rig).sn == 2
    (d3, m3), = w.chain("O", 1, start=(2, chain[-1][0].said))   # a fourth: one over
    h.add(m3)
    rig.clock.advance(61)
    rig.until(lambda: rig.eng.status(w.O) == "failed", limit=2000)
    assert kel(w)[0] == 2 and fresh(rig) is None


def test_v_a_frame_over_8kib_is_refused_before_parsing(rig, histories, monkeypatch):
    w = rig.world
    limit = len(w.icp())                                   # the inception sits exactly at the limit
    monkeypatch.setattr(watchevidence, "FrameMax", limit)
    d1 = interact(pre=w.O, dig=w.rhab("O").kever.serder.said, sn=1, data=[dict(n="x" * 400)])
    msg = w.sign("O", d1)
    assert len(msg) > limit
    rig.scripted("B1", lambda head: [response(w.icp() + msg)])
    rig.scripted("B2", lambda head: [response(w.icp() + msg)])
    parsed = []
    real = watchevidence._parseFrame

    def spy(buf):
        parsed.append(len(buf))
        return real(buf)
    monkeypatch.setattr(watchevidence, "_parseFrame", spy)
    rig.enroll("O")
    rig.until(lambda: rig.eng.status(w.O) == "failed", limit=1000)
    assert max(parsed) <= limit and kel(w)[0] == 0


def test_v_rotation_pauses_the_subject_without_skipping(rig, histories):
    w = rig.world
    o = w.rhab("O")
    rot = _dom(bytes(o.rotate()))
    msg = w.sign("O", rot.serder)
    msg = bytes(eventing.messagize(rot.serder, sigers=rot.sigers, wigers=_dom(msg).wigers))
    (d2, m2), = [w.ixn("O", sn=2, prior=rot.serder.said)]
    h = histories(msg, m2)
    rig.real("B1", h)
    rig.real("B2", h)
    rig.enroll("O")
    rig.until(lambda: rig.eng.status(w.O) == "paused", limit=1000)
    assert rig.eng.status(w.O) == "paused"
    assert kel(w)[0] == 0 and fresh(rig) is None and not rows(w, b"event:")
    rig.clock.advance(120)
    rig.tick(50)
    assert rig.eng.status(w.O) == "paused" and kel(w)[0] == 0


# --- V.2 and V.3: durable conflict latch -------------------------------------------------------

def _fork(w):
    d0 = w.rhab("O").kever.serder.said
    d1, m1 = w.ixn("O", sn=1, prior=d0, data=[dict(branch="left")])
    d1x, m1x = w.ixn("O", sn=1, prior=d0, data=[dict(branch="right")])
    return (d1, m1), (d1x, m1x)


def test_v_two_signed_candidates_latch_a_durable_conflict_and_stop(rig, histories):
    w = rig.world
    (d1, m1), (d1x, m1x) = _fork(w)
    rig.real("B1", histories(m1))
    rig.real("B2", histories(m1x))
    rig.enroll("O")
    rig.until(lambda: rig.eng.status(w.O) == "conflict", limit=1000)
    conflicts = rows(w, b"conflict:")
    assert list(conflicts) == [f"conflict:{w.O}".encode()]
    c = conflicts[f"conflict:{w.O}".encode()]
    assert sorted(c) == ["dt", "left", "right", "sn"]
    assert c["sn"] == 1 and {c["left"], c["right"]} == {d1.said, d1x.said}
    ev = rows(w, b"event:")
    assert set(ev) == {evkey(w, w.O, 1, d1.said), evkey(w, w.O, 1, d1x.said)}
    assert ev[evkey(w, w.O, 1, d1.said)]["sources"] == [w.B1]
    assert ev[evkey(w, w.O, 1, d1x.said)]["sources"] == [w.B2]
    assert kel(w)[0] == 0 and fresh(rig) is None and rig.eng.conflicted(w.O)
    assert rig.eng.conflict(w.O).witnessed is True          # two independently threshold-witnessed branches
    # collection stopped: no further requests ever
    before = rig.eng.rounds
    rig.clock.advance(300)
    rig.tick(100)
    assert rig.eng.rounds == before and rig.eng.status(w.O) == "conflict"


def test_v_a_conflict_survives_restart_cut_and_re_add(rig, histories):
    w = rig.world
    (d1, m1), (d1x, m1x) = _fork(w)
    rig.real("B1", histories(m1))
    rig.real("B2", histories(m1x))
    rig.enroll("O")
    rig.until(lambda: rig.eng.status(w.O) == "conflict", limit=1000)
    snapshot = {k: v for k, v in w.rows().items() if not k.startswith((b"clock", b"watch:"))}
    before = rig.eng.conflict(w.O)
    rig.restart()
    assert rig.eng.status(w.O) == "conflict" and rig.eng.conflicted(w.O)
    assert rig.eng.conflict(w.O) == before == watchevidence.Conflict(1, d1.said, d1x.said, True)
    rig.clock.advance(1)
    rig.drop("O")
    rig.clock.advance(1)
    rig.enroll("O")
    rig.tick(200)
    assert rig.eng.status(w.O) == "conflict" and fresh(rig) is None
    assert {k: v for k, v in w.rows().items() if not k.startswith((b"clock", b"watch:"))} == snapshot
    assert kel(w)[0] == 0


def test_v_a_candidate_against_the_accepted_kel_is_a_conflict_and_the_kel_is_kept(rig, histories):
    w = rig.world
    (d1, m1), (d1x, m1x) = _fork(w)
    h1 = histories(m1)
    rig.real("B1", h1)
    rig.real("B2", h1)
    rig.enroll("O")
    assert rig.until(lambda: fresh(rig) is not None)
    assert kel(w) == (1, d1.said)
    rig.real("B2", histories(m1x))
    rig.clock.advance(61)
    rig.until(lambda: rig.eng.status(w.O) == "conflict", limit=2000)
    c = rows(w, b"conflict:")[f"conflict:{w.O}".encode()]
    assert (c["left"], c["right"]) == (d1.said, d1x.said)
    assert kel(w) == (1, d1.said) and fresh(rig) is None
    assert rig.eng.conflict(w.O) == watchevidence.Conflict(1, d1.said, d1x.said, True)
    with w.hby.db.env.begin() as txn:            # the conflicting candidate never reached the KEL escrows
        assert txn.stat(w.hby.db.ldes.sdb)["entries"] == 0


def test_v_an_invalid_signature_is_never_a_fork(rig, histories):
    w = rig.world
    (d1, m1), (d1x, m1x) = _fork(w)
    forged = bytes(eventing.messagize(d1x, sigers=w.rhab("X").sign(ser=d1x.raw, indexed=True, indices=[0]),
                                      wigers=_dom(m1x).wigers))
    rig.real("B1", histories(m1))
    rig.scripted("B2", lambda head: [response(w.icp() + forged)])
    rig.enroll("O")
    rig.until(lambda: rig.eng.status(w.O) == "failed", limit=1000)
    assert not rows(w, b"conflict:") and not rows(w, b"event:") and rig.eng.status(w.O) == "failed"


def test_v_the_first_divergent_pair_latches_even_if_the_rest_of_the_response_fails(rig, histories):
    w = rig.world
    (d1, m1), (d1x, m1x) = _fork(w)
    rig.real("B1", histories(m1))
    rig.scripted("B2", lambda head: [response(w.icp() + m1x + b"garbage after the fork")])
    rig.enroll("O")
    rig.until(lambda: rig.eng.status(w.O) == "conflict", limit=1000)
    assert {d1.said, d1x.said} == {rows(w, b"conflict:")[f"conflict:{w.O}".encode()][k] for k in ("left", "right")}


def test_v_a_below_threshold_candidate_still_latches(rig, histories):
    w = rig.world
    (d1, m1), (d1x, m1x) = _fork(w)
    thin = w.sign("O", d1x, wits=())
    rig.real("B1", histories(m1))
    rig.scripted("B2", lambda head: [response(w.icp() + thin)])
    rig.enroll("O")
    rig.until(lambda: rig.eng.status(w.O) == "conflict", limit=1000)
    ev = rows(w, b"event:")
    assert ev[evkey(w, w.O, 1, d1x.said)]["wigers"] == []
    c = rig.eng.conflict(w.O)
    assert c.witnessed is False and {c.left, c.right} == {d1.said, d1x.said}


def test_v_a_conflict_latch_may_use_the_reserve_but_ordinary_evidence_may_not(rig, histories, monkeypatch):
    w = rig.world
    (d1, m1), (d1x, m1x) = _fork(w)
    h = histories(m1)
    rig.real("B1", h)
    rig.real("B2", h)
    rig.enroll("O")
    monkeypatch.setattr(watchserving, "Quota", rig.svc.usage + watchserving.Reserve + 200)   # 200 bytes short
    rig.until(lambda: rig.eng.status(w.O) == "capacity", limit=1000)
    assert kel(w)[0] == 0 and not rows(w, b"event:") and not rows(w, b"pending:")
    rig.real("B2", histories(m1x))
    rig.clock.advance(31)
    rig.until(lambda: rig.eng.status(w.O) == "conflict", limit=2000)
    assert rows(w, b"conflict:")


def test_v_a_lost_conflict_latch_faults_the_service(rig, histories, monkeypatch):
    w = rig.world
    (d1, m1), (d1x, m1x) = _fork(w)
    rig.real("B1", histories(m1))
    rig.real("B2", histories(m1x))
    rig.enroll("O")
    monkeypatch.setattr(watchserving, "Quota", rig.svc.usage + 100)
    rig.until(lambda: rig.svc.fault is not None, limit=1000)
    assert rig.svc.fault is not None and "watcher.policy.fault" in rig.codes
    with pytest.raises(WatcherPolicyError):
        rig.svc.check()


def _fill(env):
    """Fills the map until even a one-byte write fails, while a reader holds
    freed pages. Returns the reader to abort."""
    pin = env.begin()
    filler = env.open_db(b"w112fill")
    n = 0
    for size in (4096, 512, 64, 1):
        try:
            while True:
                with env.begin(write=True) as txn:
                    txn.put(b"%08d" % n, b"x" * size, db=filler)
                n += 1
        except lmdb.MapFullError:
            pass
    return pin


def test_v_map_full_stops_ordinary_evidence_without_partial_rows(rig, histories):
    w = rig.world
    h = histories(*[m for _, m in w.chain("O", 1)])
    rig.real("B1", h)
    rig.real("B2", h)
    rig.enroll("O")
    pin = _fill(w.hby.db.env)
    try:
        rig.until(lambda: rig.eng.status(w.O) in ("capacity", "failed", "quarantined"), limit=1000)
        assert rig.eng.status(w.O) == "capacity"
        assert kel(w)[0] == 0 and not rows(w, b"event:") and not rows(w, b"pending:")
        assert rig.svc.fault is None
    finally:
        pin.abort()


def test_v_a_kel_write_failure_after_the_pending_commit_quarantines(rig, histories, monkeypatch):
    w = rig.world
    h = histories(*[m for _, m in w.chain("O", 1)])
    rig.real("B1", h)
    rig.real("B2", h)

    def full(self, *pa, **kw):
        raise lmdb.MapFullError("map full")
    monkeypatch.setattr(Kevery, "processEvent", full)
    rig.enroll("O")
    rig.until(lambda: rig.eng.status(w.O) == "quarantined", limit=1000)
    assert rig.eng.cause(w.O) == "quarantine:kevery"
    assert rows(w, b"pending:") and kel(w)[0] == 0 and fresh(rig) is None


def test_v_clock_rollback_during_evidence_faults_the_service(rig, histories):
    w = rig.world
    h = histories(*[m for _, m in w.chain("O", 1)])
    rig.real("B1", h)
    rig.real("B2", h)
    rig.enroll("O")
    rig.until(lambda: rig.eng.status(w.O) == "verifying", limit=1000)
    rig.clock.utc -= 3600 * 1_000_000
    rig.until(lambda: rig.svc.fault is not None, limit=1000)
    assert kel(w)[0] == 0 and not rows(w, b"pending:")


# --- V.4: pending marker, private remote Kevery and crash points -------------------------------

class Crash(BaseException):
    pass


def _crashAt(monkeypatch, owner, name):
    def boom(*pa, **kw):
        raise Crash(name)
    monkeypatch.setattr(owner, name, boom)


def test_v_a_crash_after_the_pending_commit_quarantines_on_restart(rig, histories, monkeypatch):
    w = rig.world
    (d1, m1), = w.chain("O", 1)
    h = histories(m1)
    rig.real("B1", h)
    rig.real("B2", h)
    rig.enroll("O")
    _crashAt(monkeypatch, Kevery, "processEvent")
    with pytest.raises(Crash):
        rig.tick(2000)
    assert rows(w, b"pending:") == {f"pending:{w.O}".encode(): dict(said=d1.said, sn=1)}
    assert evkey(w, w.O, 1, d1.said) in rows(w, b"event:") and kel(w)[0] == 0
    monkeypatch.undo()
    rig.restart()
    assert rig.eng.status(w.O) == "quarantined"
    rig.clock.advance(120)
    rig.tick(200)
    assert rig.eng.status(w.O) == "quarantined" and kel(w)[0] == 0 and fresh(rig) is None
    assert rig.eng.rounds == 0


def test_v_a_crash_after_acceptance_before_settling_quarantines_on_restart(rig, histories, monkeypatch):
    w = rig.world
    (d1, m1), = w.chain("O", 1)
    h = histories(m1)
    rig.real("B1", h)
    rig.real("B2", h)
    rig.enroll("O")
    _crashAt(monkeypatch, EvidenceEngine, "_settle")
    with pytest.raises(Crash):
        rig.tick(2000)
    assert kel(w) == (1, d1.said) and rows(w, b"pending:")
    monkeypatch.undo()
    rig.restart()
    assert rig.eng.status(w.O) == "quarantined"
    rig.tick(100)
    assert fresh(rig) is None and rows(w, b"pending:")


def test_v_a_crash_before_the_conflict_commit_leaves_nothing_and_is_found_again(rig, histories, monkeypatch):
    w = rig.world
    (d1, m1), (d1x, m1x) = _fork(w)
    rig.real("B1", histories(m1))
    rig.real("B2", histories(m1x))
    rig.enroll("O")
    _crashAt(monkeypatch, WatchService, "commitEvidence")
    with pytest.raises(Crash):
        rig.tick(2000)
    assert not rows(w, b"event:") and not rows(w, b"conflict:")
    monkeypatch.undo()
    rig.restart()
    rig.until(lambda: rig.eng.status(w.O) == "conflict", limit=2000)
    assert rows(w, b"conflict:")


def test_v_inconsistent_acceptance_quarantines_and_keeps_the_pending_marker(rig, histories, monkeypatch):
    w = rig.world
    h = histories(*[m for _, m in w.chain("O", 1)])
    rig.real("B1", h)
    rig.real("B2", h)
    monkeypatch.setattr(Kevery, "processEvent", lambda self, *pa, **kw: None)   # accepts nothing
    rig.enroll("O")
    rig.until(lambda: rig.eng.status(w.O) == "quarantined", limit=2000)
    assert rig.eng.cause(w.O) == "quarantine:acceptance"
    assert rows(w, b"pending:") and kel(w)[0] == 0 and fresh(rig) is None


@pytest.mark.parametrize("table", ["evts", "sigs", "wigs", "fons", "dtss"])
def test_v_each_acceptance_record_is_checked(rig, histories, monkeypatch, table):
    """processEvent runs for real, then one record it should have written is
    removed: the transition does not verify and the subject quarantines."""
    w = rig.world
    (d1, m1), = w.chain("O", 1)
    h = histories(m1)
    rig.real("B1", h)
    rig.real("B2", h)
    real = Kevery.processEvent

    def lossy(self, serder, *pa, **kw):
        real(self, serder, *pa, **kw)
        assert getattr(self.db, table).rem(keys=(serder.pre, serder.said))
    monkeypatch.setattr(Kevery, "processEvent", lossy)
    rig.enroll("O")
    rig.until(lambda: rig.eng.status(w.O) == "quarantined", limit=2000)
    assert rig.eng.cause(w.O) == "quarantine:acceptance"
    assert rows(w, b"pending:") and fresh(rig) is None


def test_v_a_witness_cue_aborts_and_receipt_cues_are_never_acted_on(rig, histories, monkeypatch):
    w = rig.world
    h = histories(*[m for _, m in w.chain("O", 1)])
    rig.real("B1", h)
    rig.real("B2", h)
    seen = []
    real = Kevery.processEvent

    def cueing(self, *pa, **kw):
        real(self, *pa, **kw)
        seen.append([c["kin"] for c in self.cues])
        self.cues.push(dict(kin="witness", serder=pa[0]))
    monkeypatch.setattr(Kevery, "processEvent", cueing)
    rig.enroll("O")
    rig.until(lambda: rig.eng.status(w.O) == "quarantined", limit=2000)
    assert seen == [["receipt"]] and rig.eng.cause(w.O) == "quarantine:witness cue"
    assert rows(w, b"pending:") and fresh(rig) is None


def test_v_the_private_kevery_is_remote_indirect_and_non_lax(rig, histories, monkeypatch):
    w = rig.world
    h = histories(*[m for _, m in w.chain("O", 1)])
    rig.real("B1", h)
    rig.real("B2", h)
    made = []
    real = Kevery.__init__

    def init(self, *pa, **kw):
        made.append(kw)
        real(self, *pa, **kw)
    monkeypatch.setattr(Kevery, "__init__", init)
    rig.enroll("O")
    assert rig.until(lambda: fresh(rig) is not None)
    assert made and all(k.get("lax") is False and k.get("local") is False and k.get("direct") is False
                        and k.get("db") is w.hby.db and not k.get("rvy") and not k.get("tvy") for k in made)
    for name in ("ooes", "pses", "pwes", "ldes", "uwes"):
        with w.hby.db.env.begin() as txn:
            assert txn.stat(getattr(w.hby.db, name).sdb)["entries"] == 0, name


# --- F3: cut cancels -------------------------------------------------------------------------

def test_f3_cut_during_fetch_cancels_and_discards_late_work(rig, histories):
    w = rig.world
    h = histories(*[m for _, m in w.chain("O", 1)])
    rig.real("B1", h)
    rig.scripted("B2", lambda head: [("wait", 40), response(clone(h, w.O))])
    rig.enroll("O")
    rig.until(lambda: rig.eng.clients(w.O) == 1 and rig.eng.status(w.O) == "fetching"
              and rig.peers["B2"].heads, limit=1000)
    rig.clock.advance(1)
    rig.drop("O")
    rig.tick(1)
    assert rig.eng.clients(w.O) == 0 and rig.eng.status(w.O) == "idle"
    rig.tick(200)
    assert kel(w)[0] == 0 and not rows(w, b"event:") and fresh(rig) is None


def test_f3_cut_after_validation_before_commit_writes_nothing(rig, histories, monkeypatch):
    w = rig.world
    (d1, m1), = w.chain("O", 1)
    h = histories(m1)
    rig.real("B1", h)
    rig.real("B2", h)
    real = EvidenceEngine._advance
    cut = []

    def advance(self, *pa, **kw):
        if not cut:
            cut.append(1)
            rig.clock.advance(1)
            rig.drop("O")
        return real(self, *pa, **kw)
    monkeypatch.setattr(EvidenceEngine, "_advance", advance)
    rig.enroll("O")
    rig.until(lambda: cut, limit=2000)
    rig.tick(50)
    assert kel(w)[0] == 0 and not rows(w, b"event:") and not rows(w, b"pending:") and fresh(rig) is None


def test_f3_an_independent_subject_continues_and_re_add_needs_a_new_round(rig, histories):
    w = rig.world
    (d1, m1), = w.chain("O", 1)
    (e1, n1), = w.chain("O2", 1)
    h = histories(m1, n1)
    rig.real("B1", h)
    rig.real("B2", h)
    rig.enroll("O")
    rig.clock.advance(1)
    rig.enroll("O2")
    assert rig.until(lambda: fresh(rig) is not None and fresh(rig, "O2") is not None)
    first = fresh(rig)
    rig.clock.advance(1)
    rig.drop("O")
    assert fresh(rig) is None and fresh(rig, "O2") is not None
    rig.clock.advance(1)
    rig.enroll("O")
    assert fresh(rig) is None                     # a fresh round under the new generation is required
    assert rig.until(lambda: fresh(rig) is not None)
    assert fresh(rig).generation != first.generation and fresh(rig).generation == rig.svc.active(w.O)


def test_f3_restart_invalidates_freshness(rig, histories):
    w = rig.world
    h = histories(*[m for _, m in w.chain("O", 1)])
    rig.real("B1", h)
    rig.real("B2", h)
    rig.enroll("O")
    assert rig.until(lambda: fresh(rig) is not None)
    rig.restart()
    assert fresh(rig) is None and kel(w)[0] == 1
    assert rig.until(lambda: fresh(rig) is not None)


# --- startup validation of retained evidence --------------------------------------------------

def _tamper(w, key, value):
    with w.hby.db.env.begin(write=True) as txn:
        wdb = w.hby.db.env.open_db(b"w1.", txn=txn, create=False)
        if value is None:
            txn.delete(key, db=wdb)
        else:
            txn.put(key, value, db=wdb)


def _loose(text):
    """Another base64url spelling of the same bytes: the unused low bits of the
    last character set."""
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    unused = {2: 15, 3: 3}[len(text) % 4]
    i = alphabet.index(text[-1])
    assert i & unused == 0
    loose = text[:-1] + alphabet[i | 1]
    pad = "=" * (-len(text) % 4)
    assert base64.urlsafe_b64decode(loose + pad) == base64.urlsafe_b64decode(text + pad)
    return loose


def test_v_retained_evidence_is_verified_at_startup(rig, histories):
    w = rig.world
    (d1, m1), (d1x, m1x) = _fork(w)
    rig.real("B1", histories(m1))
    rig.real("B2", histories(m1x))
    rig.enroll("O")
    rig.until(lambda: rig.eng.status(w.O) == "conflict", limit=1000)
    good = dict(w.rows())
    k1, k2 = evkey(w, w.O, 1, d1.said), evkey(w, w.O, 1, d1x.said)
    row = json.loads(good[k1])
    other = json.loads(good[k2])
    latch = json.loads(good[f"conflict:{w.O}".encode()])
    d1y, m1y = w.ixn("O", sn=1, prior=w.rhab("O").kever.serder.said, data=[dict(branch="third")])
    dom = _dom(m1y)
    third = dict(row, raw=watchserving._b64(d1y.raw), sigers=[s.qb64 for s in dom.sigers],
                 wigers=[s.qb64 for s in dom.wigers])
    bad = {
        "raw swapped": (k1, dict(row, raw=other["raw"])),
        "signature dropped": (k1, dict(row, sigers=[])),
        "witness forged": (k1, dict(row, wigers=other["wigers"])),
        "unknown source": (k1, dict(row, sources=[w.X])),
        "extra field": (k1, dict(row, note="x")),
        "raw spelled loosely": next((k, dict(r, raw=_loose(r["raw"]))) for k, r in ((k1, row), (k2, other))
                                    if len(r["raw"]) % 4),     # the forks differ by one byte: one has spare bits
        "first seen not a time": (k1, dict(row, first_dt="yesterday")),
        "first seen without a zone": (k1, dict(row, first_dt=row["first_dt"][:-6])),
        "first seen not canonical": (k1, dict(row, first_dt=row["first_dt"].replace("+00:00", "Z"))),
        "conflict time not a time": (f"conflict:{w.O}".encode(), dict(latch, dt="soon")),
        "conflict time without a zone": (f"conflict:{w.O}".encode(), dict(latch, dt=latch["dt"][:-6])),
        "conflict time not canonical": (f"conflict:{w.O}".encode(),
                                        dict(latch, dt=latch["dt"].replace("+00:00", "Z"))),
        "conflict at inception": (f"conflict:{w.O}".encode(), dict(latch, sn=0)),
        "conflict names one event twice": (f"conflict:{w.O}".encode(), dict(latch, right=latch["left"])),
        "conflict names a missing event": (f"conflict:{w.O}".encode(), dict(latch, right="E" + "A" * 43)),
        "third candidate": (evkey(w, w.O, 1, d1y.said), third),
        "unknown subject": (evkey(w, w.X, 1, d1.said), row),
        "unknown kind": (f"notes:{w.O}".encode(), dict(x=1)),
        "pending without event": (f"pending:{w.O2}".encode(), dict(said=d1.said, sn=1)),
    }
    refusal = {
        "raw swapped": "invalid event row", "signature dropped": "event row signatures invalid",
        "witness forged": "invalid signatures", "unknown source": "invalid event sources",
        "extra field": "unexpected fields", "raw spelled loosely": "invalid frame encoding",
        "first seen not a time": "invalid event row", "first seen without a zone": "invalid event row",
        "first seen not canonical": "invalid event row", "conflict time not a time": "invalid conflict",
        "conflict time without a zone": "invalid conflict", "conflict time not canonical": "invalid conflict",
        "conflict at inception": "invalid conflict", "conflict names one event twice": "invalid conflict",
        "conflict names a missing event": "conflict does not name its candidates",
        "third candidate": "third candidate", "unknown subject": "unrecognized row",
        "unknown kind": "unrecognized row", "pending without event": "pending marker without its event",
    }
    assert sorted(refusal) == sorted(bad)
    rig.eng.close()
    for name, (key, doc) in bad.items():
        _tamper(w, key, watchserving._canonical(doc))
        with pytest.raises(WatcherPolicyError, match=f"^{refusal[name]}$"):
            WatchService(hby=w.hby, hab=w.hab, diagnostic=rig.codes.append, clock=rig.clock.now,
                         monotonic=rig.clock.monotonic)
        _tamper(w, key, good.get(key))
    svc = WatchService(hby=w.hby, hab=w.hab, diagnostic=rig.codes.append, clock=rig.clock.now,
                       monotonic=rig.clock.monotonic)
    assert svc.evidence.status(w.O) == "conflict" and svc.evidence.cause(w.O) == "conflict"
    svc.evidence.close()


def test_v_an_event_row_the_kel_does_not_hold_quarantines_at_startup(rig, histories):
    w = rig.world
    (d1, m1), = w.chain("O", 1)
    h = histories(m1)
    rig.real("B1", h)
    rig.real("B2", h)
    rig.enroll("O")
    assert rig.until(lambda: fresh(rig) is not None)
    (d2, m2), = w.chain("O", 1, start=(1, d1.said))
    row = dict(json.loads(w.rows()[evkey(w, w.O, 1, d1.said)]))
    dom = _dom(m2)
    row.update(raw=watchserving._b64(d2.raw), sigers=[s.qb64 for s in dom.sigers],
               wigers=[s.qb64 for s in dom.wigers])
    _tamper(w, evkey(w, w.O, 2, d2.said), watchserving._canonical(row))
    rig.restart()
    assert rig.eng.status(w.O) == "quarantined"


# --- F8 and poisoned paths ---------------------------------------------------------------------

def test_f8_a_full_round_uses_no_receipt_tel_mailbox_or_cli_path(rig, histories, monkeypatch):
    w = rig.world
    (d1, m1), = w.chain("O", 1)
    h = histories(m1)
    rig.real("B1", h)
    rig.real("B2", h)
    poison = Poison(monkeypatch)
    rig.enroll("O")
    assert rig.until(lambda: fresh(rig) is not None)
    assert poison.calls == [] and kel(w) == (1, d1.said)
    keri = os.path.join(w.root, "keri")
    assert sorted(os.listdir(keri)) == ["cf", "db", "ks"]


def test_f8_watchevidence_imports_no_cli_tel_receipt_or_mailbox_engine():
    import ast
    tree = ast.parse(open(watchevidence.__file__, encoding="utf-8").read())
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            names.add(("." * node.level) + (node.module or ""))
            names.update(f"{'.' * node.level}{node.module}.{a.name}" for a in node.names)
        elif isinstance(node, ast.Import):
            names.update(a.name for a in node.names)
    banned = ("cli", "vdr", "storing", "oobiing", "Mailboxer", "Oobiery", "Tevery", "Reger", "ReceiptEnd",
              "WitnessStart", "QueryEnd", "MailboxDirector", "HttpEnd", "Respondant", "Directant", "setupWitness",
              "setupMailbox", "agenting", "Clienter", "httping", "Revery", "Router")
    assert not [n for n in names for b in banned if b in n.split(".")], names


def test_f8_poisoned_cli_imports_leave_the_evidence_library_importable():
    loader = (
        "import sys, importlib.abc\n"
        "class Block(importlib.abc.MetaPathFinder):\n"
        "    def find_spec(self, name, path, target=None):\n"
        "        if name == 'keri.cli' or name.startswith('keri.cli.'):\n"
        "            raise ImportError('poisoned ' + name)\n"
        "sys.meta_path.insert(0, Block())\n"
        "import keri.app.watchevidence, keri.app.watching\n"
        "assert not [m for m in sys.modules if m.startswith('keri.cli')]\n"
        "print('ok')\n")
    out = subprocess.run([sys.executable, "-I", "-c", loader], capture_output=True, text=True,
                         env=dict(os.environ), timeout=120)
    assert out.returncode == 0 and out.stdout.strip() == "ok", out.stderr[-2000:]


# --- the wired graph -----------------------------------------------------------------------------

def test_v_setup_watcher_wires_the_evidence_engine_and_runs_a_round_over_the_wire(world, histories):
    w = world
    w.provision()
    (d1, m1), = w.chain("O", 1)
    h = histories(m1)
    owned, codes = [], []
    doers = watching.setupWatcher(hby=w.hby, hab=w.hab, httpHost="127.0.0.1", httpPort=w.port,
                                  owner=owned.append, diagnostic=codes.append)
    ev = doers[1]
    assert isinstance(ev, watchserving.EvidenceDoer) and ev.tock == 0.0
    eng = ev.service.evidence
    assert [type(o).__name__ for o in owned] == ["_M1Servant", "Server"]    # nothing binds or connects here
    peers = [RealPeer(w.ports["B1"], h), RealPeer(w.ports["B2"], h)]

    class PeerDoer(doing.Doer):
        def recur(self, tyme):
            for p in peers:
                p.tick()
            return False
    doist = doing.Doist(tock=0.03125, real=True, limit=30.0,
                        doers=[habbing.HaberyDoer(habery=w.hby), PeerDoer(tock=0.0)] + list(doers))
    doist.enter()
    try:
        c = socket.create_connection(("127.0.0.1", w.port))
        rpy = w.add(stamp=None)
        req = (b"PUT / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/cesr\r\n"
               b"Content-Length: %d\r\nCESR-DESTINATION: %s\r\n\r\n" % (len(rpy), w.W.encode())) + rpy
        c.sendall(req)
        c.setblocking(False)
        got = b""
        for _ in range(4000):
            doist.recur()
            try:
                got += c.recv(4096)
            except BlockingIOError:
                pass
            if eng.observation(w.O) is not None:
                break
        assert got.startswith(b"HTTP/1.1 204")
        assert eng.observation(w.O).said == d1.said and kel(w) == (1, d1.said)
        c.close()
    finally:
        doist.exit()
        for o in reversed(owned):
            o.close()
        for p in peers:
            p.close()
    assert eng.clients() == 0


# --- limits at and over -------------------------------------------------------------------------

def _padded(w, n, size):
    """n interactions after D0, each frame padded to just under size bytes."""
    out, sn, dig = [], 0, w.rhab("O").kever.serder.said
    for _ in range(n):
        sn += 1
        pad = 0
        serder, msg = w.ixn("O", sn=sn, prior=dig, data=[dict(p="")])
        pad = size - len(msg) - 1
        serder, msg = w.ixn("O", sn=sn, prior=dig, data=[dict(p="x" * pad)])
        while len(msg) > size:
            pad -= len(msg) - size
            serder, msg = w.ixn("O", sn=sn, prior=dig, data=[dict(p="x" * pad)])
        out.append((serder, msg))
        dig = serder.said
    return out


def test_v_a_complete_maximum_size_round_is_accepted_within_its_budget(rig, histories):
    """64 events (inception plus 63 interactions of nearly 8 KiB each): the
    largest history in scope, read at 8 KiB a tick from both witnesses, one
    event of work a tick, inside one 60 s round."""
    w = rig.world
    chain = _padded(w, 63, watchevidence.FrameMax - 64)       # room for the served first-seen couple
    h = histories(*[m for _, m in chain])
    body = clone(h, w.O)
    assert watchevidence.SourceMax - 16384 < len(body) <= watchevidence.SourceMax
    frames = [bytes(m) for m in h.hby.db.clonePreIter(pre=w.O)]
    assert len(frames) == 64 and max(len(f) for f in frames) <= watchevidence.FrameMax
    rig.real("B1", h)
    rig.real("B2", h)
    rig.enroll("O")
    t0 = rig.clock.mono
    assert rig.until(lambda: fresh(rig) is not None, limit=3000)
    assert fresh(rig).sn == 63 and kel(w) == (63, chain[-1][0].said)
    assert rig.clock.mono - t0 < watchevidence.RoundTime
    assert len(rows(w, b"event:")) == 63 and not rows(w, b"pending:")


def test_v_the_round_deadline_fails_a_round_that_outlives_it(rig, histories, monkeypatch):
    monkeypatch.setattr(watchevidence, "RoundTime", 2.0)
    w = rig.world
    h = histories()
    rig.real("B1", h)
    rig.scripted("B2", lambda head: [("wait", 200), response(clone(h, w.O))])
    rig.enroll("O")
    t0 = rig.clock.mono
    rig.until(lambda: rig.eng.status(w.O) == "failed", limit=1000)
    assert rig.clock.mono - t0 <= 2.1 and rig.eng.clients() == 0


def test_v_queued_source_data_is_bounded_per_subject(rig, histories, monkeypatch):
    w = rig.world
    h = histories()
    body = clone(h, w.O)
    monkeypatch.setattr(watchevidence, "SubjectDataMax", 2 * len(body) - 1)    # the second source is one over
    rig.real("B1", h)
    rig.real("B2", h)
    rig.enroll("O")
    rig.until(lambda: rig.eng.status(w.O) == "failed", limit=1000)
    assert rig.eng.status(w.O) == "failed" and fresh(rig) is None
    monkeypatch.setattr(watchevidence, "SubjectDataMax", 2 * len(body))         # exactly at the limit
    rig.clock.advance(31)
    assert rig.until(lambda: fresh(rig) is not None, limit=1000)


def test_v_queued_source_data_is_bounded_globally(rig, histories, monkeypatch):
    w = rig.world
    h = histories()
    monkeypatch.setattr(watchevidence, "GlobalDataMax", len(clone(h, w.O)) - 1)
    rig.real("B1", h)
    rig.real("B2", h)
    rig.enroll("O")
    rig.until(lambda: rig.eng.status(w.O) == "failed", limit=1000)
    assert rig.eng.cause(w.O) == "fetch:capacity"
    assert rig.eng.data == 0                     # every reservation released with the round


def test_v_remote_first_seen_metadata_is_ignored(rig, histories):
    """Two isolated witness histories record the same events at different
    first-seen times and ordinals; only signatures count."""
    w = rig.world
    (d1, m1), = w.chain("O", 1)
    h1 = histories(m1)
    h2 = histories()
    _ingest(h2.hby.db, w.icp("O2"))               # a different first-seen ordinal for O's events
    h2.add(m1)
    assert clone(h1, w.O) != clone(h2, w.O)
    rig.real("B1", h1)
    rig.real("B2", h2)
    rig.enroll("O")
    assert rig.until(lambda: fresh(rig) is not None)
    assert kel(w) == (1, d1.said)


def test_v_a_history_behind_the_accepted_kel_is_lagging_and_not_fresh(rig, histories):
    w = rig.world
    chain = w.chain("O", 2)
    h = histories(*[m for _, m in chain])
    rig.real("B1", h)
    rig.real("B2", h)
    rig.enroll("O")
    assert rig.until(lambda: fresh(rig) is not None)
    assert kel(w) == (2, chain[-1][0].said)
    short = histories(chain[0][1])
    rig.real("B1", short)
    rig.real("B2", short)
    rig.clock.advance(61)
    rig.until(lambda: rig.eng.status(w.O) == "failed", limit=2000)
    assert rig.eng.cause(w.O) == "lagging" and fresh(rig) is None
    assert kel(w) == (2, chain[-1][0].said)


def test_v_a_candidate_against_a_kel_event_with_no_evidence_row_is_a_conflict(rig, histories):
    """The accepted KEL alone, with no retained row, still counts as the
    first candidate."""
    w = rig.world
    (d1, m1), (d1x, m1x) = _fork(w)
    _ingest(w.hby.db, m1)
    assert kel(w) == (1, d1.said) and not rows(w, b"event:")
    h = histories(m1x)
    rig.real("B1", h)
    rig.real("B2", h)
    rig.enroll("O")
    rig.until(lambda: rig.eng.status(w.O) == "conflict", limit=1000)
    assert rig.eng.conflict(w.O) == watchevidence.Conflict(1, d1.said, d1x.said, True)
    assert set(rows(w, b"event:")) == {evkey(w, w.O, 1, d1.said), evkey(w, w.O, 1, d1x.said)}
    assert kel(w) == (1, d1.said)


def test_v_the_evidence_doer_exit_closes_every_client(rig, histories):
    w = rig.world
    h = histories()
    rig.real("B1", h)
    rig.scripted("B2", lambda head: [("wait", 10 ** 6)])
    doer = watchserving.EvidenceDoer(service=rig.svc)
    rig.enroll("O")
    rig.until(lambda: rig.eng.clients(w.O) == 1 and rig.eng.status(w.O) == "fetching", limit=400)
    doer.exit()
    assert rig.eng.clients() == 0 and not rig.eng.active


def test_v_a_kel_whose_witnesses_changed_outside_this_scope_pauses(rig, histories):
    """O's accepted KEL reached a rotation that changes the witness threshold
    by another path: the first scope keeps only the inception's witness
    policy, so the subject pauses instead of judging height against it."""
    w = rig.world
    h = histories()                                  # the witnesses serve the inception only
    o = w.rhab("O")
    rot = _dom(bytes(o.rotate(toad=1)))
    _ingest(w.hby.db, w.sign("O", rot.serder, wits=("B1",)))
    assert w.hby.db.kevers[w.O].sn == 1 and w.hby.db.kevers[w.O].toader.num == 1
    rig.real("B1", h)
    rig.real("B2", h)
    rig.enroll("O")
    rig.until(lambda: rig.eng.status(w.O) == "paused", limit=2000)
    assert rig.eng.cause(w.O) == "paused:witnesses" and fresh(rig) is None


def test_v_re_enrollment_clears_the_last_cause(rig, histories):
    w = rig.world
    rig.real("B1", histories())                      # nothing listens on B2's port
    rig.enroll("O")
    rig.until(lambda: rig.eng.status(w.O) == "failed", limit=1000)
    assert rig.eng.cause(w.O) == "fetch:connect"
    rig.clock.advance(1)
    rig.drop("O")
    rig.tick()
    assert rig.eng.status(w.O) == "idle" and rig.eng.cause(w.O) is None
    rig.clock.advance(1)
    rig.enroll("O")
    rig.tick()
    assert rig.eng.status(w.O) == "fetching" and rig.eng.cause(w.O) is None


class _StubSocket:
    def __init__(self, pending=0, result=errno.EINPROGRESS, peer=True):
        self.pending, self.result, self.peer = pending, result, peer
        self.connects = 0

    def getsockopt(self, level, name):
        assert (level, name) == (socket.SOL_SOCKET, socket.SO_ERROR)
        return self.pending

    def connect_ex(self, ha):
        self.connects += 1
        return self.result

    def getpeername(self):
        if not self.peer:
            raise OSError(errno.ENOTCONN, "not connected")
        return ("127.0.0.1", 1)

    def getsockname(self):
        return ("127.0.0.1", 2)


@pytest.mark.parametrize("stub, accepted, failed, connects", [
    (dict(), False, False, 1),                                  # still connecting
    (dict(result=0), True, False, 1),                           # connected to a peer
    (dict(result=errno.EISCONN), True, False, 1),
    (dict(pending=errno.ECONNREFUSED), False, True, 0),         # refusal left on the socket
    (dict(result=errno.ECONNREFUSED), False, True, 1),          # refusal reported by connect
    (dict(result=0, peer=False), False, True, 1),               # "connected" with no peer
], ids=["in progress", "connected", "is connected", "pending refusal", "refused", "no peer"])
def test_v_the_witness_client_connect_step_never_reconnects(monkeypatch, stub, accepted, failed, connects):
    client = watchevidence.WitnessClient(port=1)
    opened = []
    monkeypatch.setattr(client, "open", lambda: opened.append(1), raising=False)
    monkeypatch.setattr(client, "reopen", lambda: opened.append(1), raising=False)
    client.cs = _StubSocket(**stub)
    assert client.accept() is accepted
    assert client.failed is failed and client.cs.connects == connects and not opened
