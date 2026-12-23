# -*- encoding: utf-8 -*-
"""
tests.app.test_node_http_owner module

W-81 · ADR-011 Wave A, dev-core scope (P6-ADR011-step-c-and-daemon.md at
22ba121a, "A · selected owner mode only"): opt-in R3(b) HTTP ServerDoer
containment and R4/F-76 mailbox stream containment in app/indirecting.py.

Selection is setupWitness's existing owner and diagnostic keywords together.
Every other combination is the legacy path, and its classes, callbacks and
exceptions stay the original ones; the legacy controls here reproduce the
residual defects (W-77 residual audit R3 and R4) unchanged.

Every test runs a real hio 0.7.21 Doist over the doer setupWitness returns,
against real loopback sockets. Stores are temp stores under the test's own
tmp_path, and HOME points there too.
"""
import contextlib
import socket
import time

import pytest
from hio.base import doing
from hio.core import http
from hio.core.http import httping as hhttping
from hio.core.http import serving as hserving

from keri.app import habbing, indirecting
from keri.app import httping as khttping
from keri.app.storing import Mailboxer
from keri.core import serdering
from keri.core.signing import Salter
from keri.kering import Kinds, Vrsn_1_0
from keri.vdr.eventing import Reger

HTTP_CODE = "witness.http.connection_contained"
MBX_CODE = "witness.mailbox.stream_failed"
SENTINEL = "ZZ-SENTINEL-W81"
POISON = (b"POST /x HTTP/1.1\r\nHost: w\r\nTransfer-Encoding: chunked\r\n\r\n"
          + SENTINEL.encode() + b"\r\n")
HEALTHY = b"GET /w81-absent HTTP/1.1\r\nHost: w\r\n\r\n"
TICKS = 50


# ---------------------------------------------------------------------------
# Scratch stores, the selected graph, a manual Doist and raw loopback peers
# ---------------------------------------------------------------------------

@pytest.fixture
def scratch(tmp_path, monkeypatch):
    from keri.app import configing, keeping, notifying
    from keri.db import basing
    for klas in (keeping.Keeper, basing.Baser, Reger, configing.Configer, notifying.Noter, Mailboxer):
        monkeypatch.setattr(klas, "TempHeadDir", str(tmp_path / "temp"), raising=False)
        monkeypatch.setattr(klas, "HeadDirPath", str(tmp_path / "primary"))
        monkeypatch.setattr(klas, "AltHeadDirPath", str(tmp_path / "alt"))
    (tmp_path / "temp").mkdir()
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    return tmp_path


class Sink:
    def __init__(self, raises=None):
        self.calls, self.raises = [], raises

    def __call__(self, *args, **kwa):
        self.calls.append((args, kwa))
        if self.raises is not None:
            raise self.raises


class Graph:
    """One witness graph from setupWitness, HTTP doer only, driven tick by tick."""

    def __init__(self, stack, port, *, owner=True, sink=None):
        self.stack, self.port = stack, port
        self.hby = stack.enter_context(habbing.openHby(name="w81", temp=True,
                                                       salt=Salter(raw=b"w81-habery-salt0").qb64))
        self.hab = self.hby.makeHab(name="wit", transferable=False)
        self.reger = Reger(name="wit", db=self.hby.db, temp=True)
        stack.callback(self.reger.close, clear=True)
        self.mbx = Mailboxer(name="wit", temp=True)
        stack.callback(self.mbx.close, clear=True)
        self.owned = []
        kw = dict(reger=self.reger, httpHost="127.0.0.1")
        if owner:
            kw["owner"] = self.owned.append
        if sink is not None:
            kw["diagnostic"] = sink
        self.doers = indirecting.setupWitness(hby=self.hby, alias="wit", mbx=self.mbx, tcpPort=None,
                                              httpPort=port, **kw)
        stack.callback(self.cleanup)
        self.http = [d for d in self.doers if isinstance(d, http.ServerDoer)][0]
        self.server = self.http.server
        self.end = self.server.app._router.find("/")[0]
        self.doist = None
        self.peers = []

    def cleanup(self):
        for peer in self.peers:
            with contextlib.suppress(OSError):
                peer.close()
        if self.doist is not None:
            with contextlib.suppress(Exception):
                self.doist.exit(deeds=self.deeds)
        for resource in reversed(self.owned):
            with contextlib.suppress(Exception):
                resource.closeClients() if hasattr(resource, "closeClients") else resource.close()
        with contextlib.suppress(Exception):
            self.server.close()

    def start(self):
        self.doist = doing.Doist(tock=0.03125, real=False)
        self.deeds = self.doist.enter(doers=[self.http])
        return self

    def tick(self, n=1):
        for _ in range(n):
            self.doist.recur(deeds=self.deeds)

    def connect(self):
        peer = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        peer.setblocking(False)
        self.peers.append(peer)
        self.tick_until(lambda: self.ca_of(peer) is not None)
        return peer

    def ca_of(self, peer):
        mine = peer.getsockname()
        for ca in self.server.servant.ixes:
            if tuple(ca) == tuple(mine):
                return ca
        return None

    def tick_until(self, cond, ticks=TICKS):
        for _ in range(ticks):
            if cond():
                return
            self.tick()
            time.sleep(0.002)
        assert cond(), "condition not reached"

    def present(self, ca):
        return ca in self.server.reqs or ca in self.server.reps or ca in self.server.servant.ixes


def read(peer):
    """All bytes available now, and whether the peer saw end of stream."""
    data = b""
    while True:
        try:
            chunk = peer.recv(65536)
        except BlockingIOError:
            return data, False
        except ConnectionResetError:
            return data, True
        if not chunk:
            return data, True
        data += chunk


def wait_reply(g, peer, marker=b"\r\n\r\n"):
    got = b""
    for _ in range(TICKS):
        g.tick()
        time.sleep(0.002)
        data, _ = read(peer)
        got += data
        if marker in got:
            return got
    raise AssertionError("no reply")


def wait_closed(g, peer):
    got = b""
    for _ in range(TICKS):
        data, eof = read(peer)
        got += data
        if eof:
            return got
        g.tick()
        time.sleep(0.002)
    raise AssertionError("peer not closed")


def containment_closes(monkeypatch, g):
    """closeConnection calls made before the doer's own exit closes the server."""
    closes, state = [], {"exiting": False}
    real_close, real_one = g.server.close, g.server.closeConnection

    def close():
        state["exiting"] = True
        return real_close()

    def one(ca):
        if not state["exiting"]:
            closes.append(ca)
        return real_one(ca)

    monkeypatch.setattr(g.server, "close", close)
    monkeypatch.setattr(g.server, "closeConnection", one)
    return closes


@pytest.fixture
def graphs(scratch, unused_tcp_port_factory):
    with contextlib.ExitStack() as stack:
        yield lambda **kw: Graph(stack, unused_tcp_port_factory(), **kw)


# ---------------------------------------------------------------------------
# Selection: only owner and diagnostic together; legacy objects otherwise
# ---------------------------------------------------------------------------

def test_selection_is_owner_and_diagnostic_together(graphs):
    sel = graphs(owner=True, sink=Sink())
    assert isinstance(sel.http, http.ServerDoer) and type(sel.http) is not http.ServerDoer
    assert isinstance(sel.end, indirecting.HttpEnd) and type(sel.end) is not indirecting.HttpEnd
    for kw in (dict(owner=True), dict(owner=False, sink=Sink()), dict(owner=False)):
        g = graphs(**kw)
        assert type(g.http) is http.ServerDoer, kw
        assert type(g.end) is indirecting.HttpEnd, kw


def test_selected_doer_keeps_the_legacy_lifecycle(graphs):
    g = graphs(owner=True, sink=Sink())
    assert g.http.server is g.server and type(g.server) is http.Server
    g.start()
    peer = g.connect()
    peer.sendall(HEALTHY)
    assert wait_reply(g, peer).startswith(b"HTTP/1.1 404")
    g.doist.exit(deeds=g.deeds)                                   # exit closes the server as before
    g.doist = None
    assert g.server.reqs == {} and g.server.reps == {} and g.server.servant.ixes == {}


# ---------------------------------------------------------------------------
# R3(b): attributable parser and responder failures close one connection
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("kw", [dict(owner=True), dict(owner=False, sink=Sink())])
def test_r3_legacy_paths_still_raise_out_of_the_doist(graphs, kw):
    g = graphs(**kw).start()
    peer = g.connect()
    peer.sendall(POISON)
    with pytest.raises(ValueError):
        for _ in range(TICKS):
            g.tick()
            time.sleep(0.002)
    g.doist = None                                                # the doer already exited


def test_r3_malformed_chunk_closes_that_connection_in_the_failing_tick(graphs, capsys):
    sink = Sink()
    g = graphs(owner=True, sink=sink).start()
    healthy = g.connect()
    poisoned = g.connect()
    bad = g.ca_of(poisoned)
    poisoned.sendall(POISON)
    for _ in range(TICKS):
        g.tick()                                                  # never raises
        if sink.calls:
            break
        time.sleep(0.002)
    assert sink.calls == [((HTTP_CODE,), {})]
    assert not g.present(bad)                                     # closed within the failing tick
    assert g.present(g.ca_of(healthy))
    wait_closed(g, poisoned)
    healthy.sendall(HEALTHY)
    assert wait_reply(g, healthy).startswith(b"HTTP/1.1 404")     # the healthy peer still succeeds
    fresh = g.connect()
    fresh.sendall(HEALTHY)
    assert wait_reply(g, fresh).startswith(b"HTTP/1.1 404")
    g.tick(10)
    assert sink.calls == [((HTTP_CODE,), {})]                     # quiet afterwards, no spin
    out, err = capsys.readouterr()
    assert SENTINEL not in out + err


def test_r3_each_failing_connection_is_closed_once_and_others_survive(graphs):
    sink = Sink()
    g = graphs(owner=True, sink=sink).start()
    keep = g.connect()
    keep.sendall(HEALTHY)
    assert wait_reply(g, keep).startswith(b"HTTP/1.1 404")       # a finished, persistent request
    kept = g.ca_of(keep)
    first, second = g.connect(), g.connect()
    first.sendall(POISON)
    second.sendall(POISON)
    g.tick_until(lambda: len(sink.calls) == 2)
    assert sink.calls == [((HTTP_CODE,), {})] * 2
    wait_closed(g, first)
    wait_closed(g, second)
    assert g.present(kept)                                        # a normally finished parser is not a failure
    keep.sendall(HEALTHY)
    assert wait_reply(g, keep).startswith(b"HTTP/1.1 404")
    g.tick(10)
    assert len(sink.calls) == 2


def test_r3_application_call_failure_is_a_responder_failure(graphs):
    """serving.py:445 calls the app outside the Responder's own try."""
    sink = Sink()
    g = graphs(owner=True, sink=sink).start()
    real, calls = g.server.app, []

    def app(environ, start_response):
        calls.append(1)
        if len(calls) == 1:
            raise ValueError(SENTINEL)
        return real(environ, start_response)

    g.server.app = app
    first = g.connect()
    bad = g.ca_of(first)
    first.sendall(HEALTHY)
    g.tick_until(lambda: sink.calls)
    assert sink.calls == [((HTTP_CODE,), {})] and not g.present(bad)
    wait_closed(g, first)
    second = g.connect()
    second.sendall(HEALTHY)
    assert wait_reply(g, second).startswith(b"HTTP/1.1 404")


def test_r3_a_raising_sink_is_discarded_after_the_close(graphs):
    sink = Sink(raises=RuntimeError(SENTINEL))
    g = graphs(owner=True, sink=sink).start()
    poisoned = g.connect()
    bad = g.ca_of(poisoned)
    poisoned.sendall(POISON)
    g.tick_until(lambda: sink.calls)
    assert len(sink.calls) == 1 and not g.present(bad)


def test_r3_a_sink_raising_process_control_stays_visible(graphs, monkeypatch):
    sink = Sink(raises=KeyboardInterrupt())
    g = graphs(owner=True, sink=sink).start()
    closes = containment_closes(monkeypatch, g)
    poisoned = g.connect()
    bad = g.ca_of(poisoned)
    poisoned.sendall(POISON)
    with pytest.raises(KeyboardInterrupt):
        g.tick_until(lambda: sink.calls)
    assert closes == [bad] and len(sink.calls) == 1              # closed before the sink ran
    g.doist = None


def test_r3_unattributable_service_errors_escape(graphs, monkeypatch):
    sink = Sink()
    g = graphs(owner=True, sink=sink).start()
    g.connect()
    closes = containment_closes(monkeypatch, g)

    def boom():
        raise RuntimeError("w81-connects")

    monkeypatch.setattr(g.server, "serviceConnects", boom)
    with pytest.raises(RuntimeError, match="w81-connects"):
        g.tick()
    assert sink.calls == [] and closes == []
    g.doist = None


def test_r3_a_failure_elsewhere_in_request_service_escapes(graphs, monkeypatch):
    sink = Sink()
    g = graphs(owner=True, sink=sink).start()
    peer = g.connect()
    closes = containment_closes(monkeypatch, g)

    def boom(requestant):
        raise ValueError("w81-environ")

    monkeypatch.setattr(g.server, "buildEnviron", boom)          # inside serviceReqs, outside the parser
    peer.sendall(HEALTHY)
    with pytest.raises(ValueError, match="w81-environ"):
        for _ in range(TICKS):
            g.tick()
            time.sleep(0.002)
    assert sink.calls == [] and closes == []
    g.doist = None


def test_r3_a_failed_close_escapes_without_a_diagnostic(graphs, monkeypatch):
    sink = Sink()
    g = graphs(owner=True, sink=sink).start()
    poisoned = g.connect()

    def broken(ca):
        raise OSError("w81-close")

    monkeypatch.setattr(g.server, "closeConnection", broken)
    poisoned.sendall(POISON)
    with pytest.raises(OSError, match="w81-close"):
        for _ in range(TICKS):
            g.tick()
            time.sleep(0.002)
    assert sink.calls == []
    monkeypatch.undo()
    g.doist = None


def test_r3_an_unverified_close_escapes_with_the_original_error(graphs, monkeypatch):
    sink = Sink()
    g = graphs(owner=True, sink=sink).start()
    poisoned = g.connect()
    monkeypatch.setattr(g.server, "closeConnection", lambda ca: None)
    poisoned.sendall(POISON)
    with pytest.raises(ValueError):
        for _ in range(TICKS):
            g.tick()
            time.sleep(0.002)
    assert sink.calls == []
    monkeypatch.undo()
    g.doist = None


def test_r3_process_control_from_the_parser_is_never_contained(graphs, monkeypatch):
    sink = Sink()
    g = graphs(owner=True, sink=sink).start()
    poisoned = g.connect()

    def interrupt(raw):
        raise KeyboardInterrupt()
        yield                                                     # pragma: no cover

    monkeypatch.setattr(hhttping, "parseChunk", interrupt)
    poisoned.sendall(POISON)
    with pytest.raises(KeyboardInterrupt):
        for _ in range(TICKS):
            g.tick()
            time.sleep(0.002)
    assert sink.calls == []
    g.doist = None


class LiveParser:
    """A parser that raises without becoming a finished generator."""

    def __next__(self):
        raise ValueError("w81-live-parser")

    def close(self):
        pass


def test_r3_attribution_needs_the_parser_state_not_only_the_frame(graphs, monkeypatch):
    """A ValueError raised through the real parse frame while the parser is
    not a failed generator is not attributable."""
    sink = Sink()
    g = graphs(owner=True, sink=sink).start()
    peer = g.connect()
    g.tick_until(lambda: g.ca_of(peer) in g.server.reqs)
    g.server.reqs[g.ca_of(peer)].parser = LiveParser()
    closes = containment_closes(monkeypatch, g)
    with pytest.raises(ValueError, match="w81-live-parser"):
        g.tick()
    assert sink.calls == [] and closes == []
    g.doist = None


# ---------------------------------------------------------------------------
# R4 / F-76: mailbox server-sent event streams
# ---------------------------------------------------------------------------

def mbx_request(g):
    msg = g.hab.query(pre=g.hab.pre, src=g.hab.pre, route="mbx", query={"topics": {"/receipt": 0}},
                      version=Vrsn_1_0, kind=Kinds.json)
    serder = serdering.SerderKERI(raw=bytes(msg))
    body = bytes(serder.raw)
    head = ("POST / HTTP/1.1\r\nHost: w\r\nConnection: close\r\n"
            "Content-Type: {}\r\n{}: {}\r\nContent-Length: {}\r\n\r\n"
            .format(khttping.CESR_CONTENT_TYPE, khttping.CESR_ATTACHMENT_HEADER,
                    bytes(msg[serder.size:]).decode(), len(body)))
    return serder, head.encode() + body


def open_stream(g, cue=None):
    """POST a qry r=mbx, cue the stream, return (peer, ca, responder)."""
    serder, raw = mbx_request(g)
    g.end.qrycues.append(cue(serder) if cue is not None else
                         dict(serder=serder, kin="stream", pre=g.hab.pre, topics={"/receipt": 0}))
    peer = g.connect()
    ca = g.ca_of(peer)
    peer.sendall(raw)
    g.tick_until(lambda: ca in g.server.reps and g.server.reps[ca].iterator is not None)
    return peer, ca, g.server.reps[ca]


class Raising:
    def __init__(self, exc):
        self.exc, self.calls = exc, 0

    def __call__(self, *pa, **kwa):
        self.calls += 1
        raise self.exc


def test_r4_inner_mailbox_failure_ends_the_responder_once(graphs, monkeypatch):
    sink = Sink()
    g = graphs(owner=True, sink=sink).start()
    boom = Raising(RuntimeError(SENTINEL))
    monkeypatch.setattr(g.mbx, "cloneTopicIter", boom)
    peer, ca, responder = open_stream(g)
    g.tick_until(lambda: boom.calls >= 1)
    g.tick()
    assert responder.ended is True
    assert boom.calls == 1 and sink.calls == [((MBX_CODE,), {})]     # no second next()
    got = wait_closed(g, peer)                                        # connection: close, then closed
    assert b"retry: " in got and got.endswith(b"0\r\n\r\n")           # chunked stream terminated
    g.tick(10)
    assert boom.calls == 1 and sink.calls == [((MBX_CODE,), {})]     # repeated ticks stay quiet
    for _ in range(3):                                                # the stream itself stays exhausted
        with pytest.raises(StopIteration):
            next(responder.iterator)
    assert boom.calls == 1 and sink.calls == [((MBX_CODE,), {})]


def test_r4_outer_iterator_failure_ends_the_responder_once(graphs):
    sink = Sink()
    g = graphs(owner=True, sink=sink).start()
    peer, ca, responder = open_stream(g, cue=lambda serder: dict(serder=serder, pre=g.hab.pre))   # no "kin"
    g.tick_until(lambda: responder.ended)
    assert sink.calls == [((MBX_CODE,), {})]
    wait_closed(g, peer)
    g.tick(10)
    assert sink.calls == [((MBX_CODE,), {})]


def test_r4_legacy_owner_stream_keeps_its_hot_loop(graphs, monkeypatch):
    g = graphs(owner=True).start()
    boom = Raising(RuntimeError(SENTINEL))
    monkeypatch.setattr(g.mbx, "cloneTopicIter", boom)
    monkeypatch.setattr(hserving.logger, "error", lambda *a, **k: None)   # HIO's own per-tick log
    peer, ca, responder = open_stream(g)
    g.tick_until(lambda: boom.calls >= 3)
    assert responder.ended is False and ca in g.server.reps


def test_r4_healthy_stream_stays_open_and_completes_normally(graphs, monkeypatch):
    sink = Sink()
    g = graphs(owner=True, sink=sink).start()
    peer, ca, responder = open_stream(g)
    g.tick(10)
    data, eof = read(peer)
    assert b"HTTP/1.1 200" in data and b"retry: " in data and not eof
    assert responder.ended is False and sink.calls == []
    monkeypatch.setattr(indirecting.MailboxIterable, "TimeoutMBX", -1)   # ordinary completion
    g.tick_until(lambda: responder.ended)
    wait_closed(g, peer)
    assert sink.calls == []


def test_r4_drain_closes_an_open_stream_without_waiting(graphs):
    sink = Sink()
    g = graphs(owner=True, sink=sink).start()
    peer, ca, responder = open_stream(g)
    g.tick(5)
    assert responder.ended is False
    start = time.monotonic()
    g.doist.exit(deeds=g.deeds)
    g.doist = None
    assert responder.closed is True and ca not in g.server.reps and ca not in g.server.servant.ixes
    peer.setblocking(True)
    peer.settimeout(5)
    while peer.recv(65536):
        pass
    assert time.monotonic() - start < 5 and sink.calls == []


def test_r4_process_control_from_the_stream_is_never_contained(graphs, monkeypatch):
    sink = Sink()
    g = graphs(owner=True, sink=sink).start()
    monkeypatch.setattr(g.mbx, "cloneTopicIter", Raising(KeyboardInterrupt()))
    open_stream(g)
    with pytest.raises(KeyboardInterrupt):
        for _ in range(TICKS):
            g.tick()
    assert sink.calls == []
    g.doist = None


def test_r4_a_raising_sink_still_ends_the_stream(graphs, monkeypatch):
    sink = Sink(raises=RuntimeError(SENTINEL))
    g = graphs(owner=True, sink=sink).start()
    boom = Raising(RuntimeError(SENTINEL))
    monkeypatch.setattr(g.mbx, "cloneTopicIter", boom)
    peer, ca, responder = open_stream(g)
    g.tick_until(lambda: responder.ended)
    assert boom.calls == 1 and len(sink.calls) == 1
