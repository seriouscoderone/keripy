# -*- encoding: utf-8 -*-
"""tests.app.test_bulkobserving module

W-138 · P8-CHO §O: the hosted observer O. Main-thread units first (the view
slot, the signing rendezvous, the reader replay and the /bulk/lookup plane)
with synthetic nontransferable keys and synthetic views; then the worker
against a loopback P double over real stores; then the O1 lifecycle and O2
privacy traces.
"""

import json
import threading
import time
from datetime import datetime, timedelta, timezone
from types import MappingProxyType

import pytest

from keri.acdc import bulkreading as br
from keri.acdc import mirroring as mr
from keri.app import bulkobserving as bo
from keri.app import bulkwiring as bw
from keri.core import Diger, Noncer
from keri.core.signing import Signer

O = Signer(raw=b"o" * 32, transferable=False)            # the observer service
P = Signer(raw=b"p" * 32, transferable=False)            # its one peer, the registrar
I = Signer(raw=b"i" * 32, transferable=False)            # a synthetic issuer
R1 = Signer(raw=b"r" * 32, transferable=False)           # enrolled readers
R2 = Signer(raw=b"s" * 32, transferable=False)
X = Signer(raw=b"x" * 32, transferable=False)            # not enrolled
EPOCH = "fedcba9876543210fedcba9876543210"
GEN = "0123456789abcdef0123456789abcdef"
NOW = 1_798_000_000_000_000                              # UTC microseconds
SKEW = 30_000_000
CAPTURED = "2026-12-23T04:20:00.000000+00:00"            # 400 s before NOW


def said(n):
    return Diger(ser=b"w138-%d" % n).qb64


PIN = br.Checkpoint(issuer=I.verfer.qb64, masterRipSaid=said(1), tuid=Noncer(raw=b"t" * 16).qb64,
                    lastMasterSn=2, lastUpdateSaid=said(2), mainRoot=said(3), kelSn=4, kelSaid=said(4),
                    capturedUtc=CAPTURED)
START = br.startCursor(PIN)
REG, REG2 = said(10), said(11)


def stamp(micros):
    return datetime.fromtimestamp(micros / 1_000_000, tz=timezone.utc).isoformat(timespec="microseconds")


OBSERVATION = mr.KelObservation(issuer=PIN.issuer, sn=4, said=said(4), observedUtc=stamp(NOW - 60_000_000))


def policy(**changes):
    args = dict(aid=O.verfer.qb64, epoch=EPOCH, peer=P.verfer.qb64, peerHttp=5701, pin=PIN,
                readers=tuple(sorted((R1.verfer.qb64, R2.verfer.qb64))), observation=OBSERVATION)
    args.update(changes)
    return bo.Policy(**args)


class Clocks:
    def __init__(self, utc=NOW, mono=1000.0):
        self.utc, self.mono = utc, mono

    def clock(self):
        return self.utc

    def monotonic(self):
        return self.mono


def view(*, fault=None, kel="current", complete=PIN, index=None, observed=NOW - 60_000_000):
    """A synthetic detached view of the complete pin with one child."""
    index = {(REG, 0): said(20)} if index is None else index
    return mr.MirrorView(trusted=PIN, complete=complete,
                         verifiedThrough=None if complete is None else (complete.lastMasterSn, said(2)),
                         index=MappingProxyType(index), fault=fault, kel=kel,
                         kelThrough=None if kel in (None, "unverified") else (4, said(4)),
                         observedAt=None if observed is None else observed / 1_000_000)


def service(clocks=None, **kwa):
    clocks = clocks or Clocks()
    diagnostics = []
    svc = bo.ObserverService(policy=kwa.pop("pol", policy()), sign=lambda raw: O.sign(raw), generation=GEN,
                             diagnostic=diagnostics.append, clock=clocks.clock, monotonic=clocks.monotonic, **kwa)
    svc.diagnostics = diagnostics
    return svc


def lookup(svc, *, reader=R1, registry=REG, sn=0, epoch=None, dt=None, dst=None, headerDst=None, body=None,
           method="POST", path=bw.LOOKUP_PATH, query="", nonce=None):
    signed = bw.lookupRequest(sender=reader.verfer.qb64, sign=lambda raw: reader.sign(raw),
                              dst=dst or svc.aid, epoch=epoch or svc.challenge, nonce=nonce or Noncer().qb64,
                              registry=registry, sn=sn, dt=NOW if dt is None else dt)
    body = signed.body if body is None else body
    headers = [("CONTENT-TYPE", bw.CESR), ("CONTENT-LENGTH", str(len(body))),
               ("CESR-ATTACHMENT", signed.attachment.decode()), ("CESR-DESTINATION", headerDst or svc.aid)]
    return signed, svc.handle(method=method, path=path, query=query, headers=headers, body=body)


def drained(reply):
    return b"".join(reply.stream) if reply.stream is not None else reply.body


def answer(svc, signed, reply, reader=R1):
    assert reply.status == 200, reply.status
    headers = dict(reply.headers)
    body = drained(reply)
    assert len(body) == reply.length and headers["Content-Type"] == bw.CESR
    assert headers["CESR-DESTINATION"] == reader.verfer.qb64
    got = bw.verifyLookupReply(body, headers["CESR-ATTACHMENT"].encode(), sender=svc.aid, dst=reader.verfer.qb64)
    assert (got.request, got.epoch) == (signed.said, svc.challenge)
    return got.result


# ---------------------------------------------------------------- the view slot

def test_o1_the_view_slot_replaces_atomically_and_refuses_stale_generations():
    slot = bo.ViewSlot(GEN)
    assert slot.current() is None
    first, second = view(), view(fault="conflict")
    slot.publish(GEN, first)
    assert slot.current() is first
    slot.publish(GEN, second)
    assert slot.current() is second                        # replaced whole, never merged
    for gen, value in (("f" * 32, first), (GEN, object()), (GEN, None), (GEN, {"fault": None})):
        with pytest.raises(bo.ObserverError):
            slot.publish(gen, value)
    assert slot.current() is second
    with pytest.raises(bo.ObserverError):
        bo.ViewSlot("not-a-generation")


# ---------------------------------------------------------------- the signing rendezvous

def test_o1_the_rendezvous_is_capacity_one_and_bounded_by_cancel_and_deadline():
    rv = bo.Rendezvous()
    built, got, errors = [], [], []

    def worker(cursor, timeout=5.0, cancel=None):
        try:
            got.append(rv.request(GEN, cursor, timeout=timeout, cancel=cancel or threading.Event()))
        except bo.ObserverError as ex:
            errors.append(str(ex))

    assert rv.serve(lambda gen, cursor: built.append(cursor)) is False      # nothing pending
    t = threading.Thread(target=worker, args=(START,))
    t.start()
    deadline = time.monotonic() + 5
    while not rv.pending() and time.monotonic() < deadline:
        time.sleep(0.001)
    with pytest.raises(bo.ObserverError):
        rv.request(GEN, START, timeout=0.05, cancel=threading.Event())       # capacity one
    assert rv.serve(lambda gen, cursor: built.append((gen, cursor)) or "signed") is True
    t.join(5)
    assert built == [(GEN, START)] and got == ["signed"] and errors == []

    # a failed build reaches the waiter as a refusal, never as bytes
    t = threading.Thread(target=worker, args=(START,))
    t.start()
    while not rv.pending():
        time.sleep(0.001)

    def refuse(gen, cursor):
        raise bo.ObserverError("refused")
    assert rv.serve(refuse) is True
    t.join(5)
    assert errors == ["refused"]

    # the deadline bounds the wait; a late completion is discarded, not delivered
    errors.clear()
    worker(START, timeout=0.05)
    assert errors == ["timeout"] and not rv.pending()
    assert rv.serve(lambda gen, cursor: "late") is False

    # cancellation wakes the waiter at once
    cancel = threading.Event()
    t = threading.Thread(target=worker, args=(START, 30.0, cancel))
    t.start()
    while not rv.pending():
        time.sleep(0.001)
    began = time.monotonic()
    cancel.set()
    rv.cancel()
    t.join(5)
    assert errors[-1] == "cancelled" and time.monotonic() - began < 2 and not t.is_alive()
    with pytest.raises(bo.ObserverError):
        rv.request(GEN, START, timeout=1.0, cancel=threading.Event())        # closed for good


# ---------------------------------------------------------------- page request signing on main

def test_o1_main_signs_only_the_exact_page_request_from_frozen_values():
    clocks = Clocks()
    svc = service(clocks)
    signed = svc.signPage(GEN, START)
    req = bw.verifyPageRequest(signed.body, signed.attachment, peers=(svc.aid,), dst=P.verfer.qb64)
    assert (req.sender, req.dst, req.epoch, req.checkpoint, req.cursor, req.dt) == (
        svc.aid, P.verfer.qb64, EPOCH, PIN, START, NOW)
    again = svc.signPage(GEN, START)
    assert json.loads(again.body)["q"]["nonce"] != json.loads(signed.body)["q"]["nonce"]   # fresh each attempt
    foreign = br.Cursor(said(99), PIN.tuid, 0, said(99))
    for gen, cursor in (("f" * 32, START), (GEN, "cursor"), (GEN, (START,)), (GEN, foreign),
                        (GEN, br.Cursor(PIN.masterRipSaid, PIN.tuid, PIN.lastMasterSn + 1, said(5)))):
        with pytest.raises(bo.ObserverError):
            svc.signPage(gen, cursor)
    svc.stop()
    with pytest.raises(bo.ObserverError):
        svc.signPage(GEN, START)


# ---------------------------------------------------------------- the reader replay

def test_o2_reader_replay_window_duplicates_cap_sweep_and_rollback():
    clocks = Clocks()
    rp = bo.ReaderReplay(clock=clocks.clock)
    reader, chal = R1.verfer.qb64, "a" * 64
    for delta in (-SKEW, 0, SKEW):                        # inclusive both ways
        assert rp.admit(challenge=chal, reader=reader, request=said(100 + delta % 7), dt=NOW + delta) \
            == NOW + delta + SKEW
    for delta in (-SKEW - 1, SKEW + 1):
        with pytest.raises(bo.ObserverError, match="unauthorized"):
            rp.admit(challenge=chal, reader=reader, request=said(200), dt=NOW + delta)
    with pytest.raises(bo.ObserverError, match="unauthorized"):
        rp.admit(challenge=chal, reader=reader, request=said(100), dt=NOW)            # duplicate
    assert rp.admit(challenge="b" * 64, reader=reader, request=said(100), dt=NOW)       # another start
    while rp.count < bo.SEEN_ROWS:
        rp.admit(challenge=chal, reader=reader, request=Noncer().qb64.replace("0", "E", 1), dt=NOW)
    with pytest.raises(bo.ObserverError, match="busy"):
        rp.admit(challenge=chal, reader=reader, request=said(300), dt=NOW)            # never evicts
    clocks.utc = NOW + 2 * SKEW + 1                       # everything has expired
    inspected, deleted = rp.sweep()
    assert inspected <= bo.SWEEP_ROWS and deleted == inspected
    while rp.count:
        rp.sweep()
    clocks.utc = NOW - 1                                  # below the floor: refuse until reliable
    with pytest.raises(bo.ObserverError, match="rollback"):
        rp.admit(challenge=chal, reader=reader, request=said(301), dt=NOW - 1)
    clocks.utc = NOW + 2 * SKEW + 1
    assert rp.admit(challenge=chal, reader=reader, request=said(301), dt=clocks.utc)


# ---------------------------------------------------------------- the lookup plane

def test_o2_lookups_answer_the_five_statuses_from_the_view_only():
    clocks = Clocks()
    svc = service(clocks)
    assert len(svc.challenge) == 64 and int(svc.challenge, 16) >= 0 and svc.challenge == svc.challenge.lower()
    signed, reply = lookup(svc)
    assert answer(svc, signed, reply)["status"] == "unknown"          # no view yet
    fresh = replace_capture(NOW - 100_000_000)
    cases = [
        (view(complete=fresh), REG, 0, "observed"),
        (view(complete=fresh), REG2, 0, "absentAtCheckpoint"),
        (view(complete=fresh, kel="newer"), REG, 0, "stale"),
        (view(complete=PIN), REG, 0, "stale"),                           # capture 400 s old
        (view(complete=fresh, fault="unknown"), REG, 0, "unknown"),
        (view(complete=fresh, fault="conflict"), REG, 0, "conflict"),
    ]
    for v, registry, sn, status in cases:
        svc.slot.publish(GEN, v)
        signed, reply = lookup(svc, registry=registry, sn=sn)
        result = answer(svc, signed, reply)
        expected = mr.lookup(view=v, registry=registry, sn=sn,
                             now=datetime.fromtimestamp(NOW / 1_000_000, tz=timezone.utc))
        assert result["status"] == status == expected.status, (status, result)
        assert list(result) == list(bw.RESULT_FIELDS)
        assert result["eventSaid"] == expected.eventSaid
        assert result["ageSeconds"] == expected.ageSeconds and result["lagBatches"] == expected.lagBatches
        assert result["verifiedThrough"] == (None if expected.verifiedThrough is None
                                             else list(expected.verifiedThrough))
        assert result["checkpoint"] == (None if expected.checkpoint is None
                                        else json.loads(br.encodeCheckpoint(expected.checkpoint)))
    assert svc.diagnostics == []


def test_o2_boundary_ages_300_and_120_seconds_and_absent_evidence_through_the_lookup_plane():
    """A capture exactly 300 s old and a KEL observation exactly 120 s old
    still answer observed; one more second of either is stale. Absent or
    unverified KEL evidence, an observation in the future and no complete
    checkpoint are unknown. The service's own clock decides, never a reader."""
    clocks = Clocks()
    svc = service(clocks)
    cases = [
        (dict(complete=replace_capture(NOW - 300_000_000)), "observed"),
        (dict(complete=replace_capture(NOW - 300_999_999)), "observed"),       # floor: still 300 s
        (dict(complete=replace_capture(NOW - 301_000_000)), "stale"),
        (dict(complete=replace_capture(NOW - 10_000_000), observed=NOW - 120_000_000), "observed"),
        (dict(complete=replace_capture(NOW - 10_000_000), observed=NOW - 120_999_999), "observed"),
        (dict(complete=replace_capture(NOW - 10_000_000), observed=NOW - 121_000_000), "stale"),
        (dict(complete=replace_capture(NOW - 10_000_000), observed=NOW + 1_000_000), "unknown"),
        (dict(complete=replace_capture(NOW - 10_000_000), kel=None), "unknown"),
        (dict(complete=replace_capture(NOW - 10_000_000), kel="unverified"), "unknown"),
        (dict(complete=None), "unknown"),
    ]
    for kwa, status in cases:
        svc.slot.publish(GEN, view(**kwa))
        signed, reply = lookup(svc, dt=NOW + 29_000_000)                      # a skewed reader clock changes nothing
        assert answer(svc, signed, reply)["status"] == status, (kwa, status)


def replace_capture(micros):
    from dataclasses import replace
    return replace(PIN, capturedUtc=stamp(micros))


def test_o2_forged_duplicate_prior_start_and_malformed_lookups_map_to_fixed_statuses():
    clocks = Clocks()
    svc = service(clocks)
    svc.slot.publish(GEN, view())
    signed, ok = lookup(svc)
    drained(ok)
    headers = [("CONTENT-TYPE", bw.CESR), ("CONTENT-LENGTH", str(len(signed.body))),
               ("CESR-ATTACHMENT", signed.attachment.decode()), ("CESR-DESTINATION", svc.aid)]
    statuses = {
        "duplicate": svc.handle(method="POST", path=bw.LOOKUP_PATH, query="", headers=headers,
                                body=signed.body).status,
        "unenrolled": lookup(svc, reader=X)[1].status,
        "prior start": lookup(svc, epoch="c" * 64)[1].status,
        "stale": lookup(svc, dt=NOW - SKEW - 1)[1].status,
        "future": lookup(svc, dt=NOW + SKEW + 1)[1].status,
        "dst": lookup(svc, dst=P.verfer.qb64)[1].status,
        "header dst": lookup(svc, headerDst=P.verfer.qb64)[1].status,
        "page path": lookup(svc, path=bw.PAGE_PATH)[1].status,
        "query": lookup(svc, query="a=1")[1].status,
        "method": lookup(svc, method="PUT")[1].status,
        "oversize": lookup(svc, body=b"{" * (bw.REQUEST_MAX + 1))[1].status,
        "malformed": lookup(svc, body=b"{}")[1].status,
    }
    assert statuses == {"duplicate": 403, "unenrolled": 403, "prior start": 403, "stale": 403, "future": 403,
                        "dst": 403, "header dst": 403, "page path": 400, "query": 400, "method": 400,
                        "oversize": 413, "malformed": 400}, statuses
    clocks.utc = NOW - 1                                  # a clock behind the replay floor
    assert lookup(svc, dt=NOW - 1)[1].status == 503
    clocks.utc = NOW
    svc.stop()                                            # drain retires the challenge first
    assert svc.challenge is None
    assert lookup(svc, epoch="d" * 64)[1].status == 503
    assert svc.diagnostics == []


# ================================================================ the worker over real stores

import contextlib  # noqa: E402
import socket  # noqa: E402

from tests.acdc.test_mirroring import (MIRROR, isolated, mirrorRoot, mirrored, mirrorRows,  # noqa: E402,F401
                                       obsHabery, observation, pages, world)


class PDouble:
    """P over loopback: verifies each signed page request from O and answers
    with the real page for its cursor, signed by P, or with a fault."""

    def __init__(self, world, pages, *, mode=None, after=0):
        self.byCursor = {p.priorCursor: p for p in pages}
        self.pin = pages[0].checkpoint
        self.mode, self.after = mode, after
        self.requests, self.connections, self.released = [], 0, threading.Event()
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.alive = True
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        while self.alive:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            self.connections += 1
            with conn:
                try:
                    self.answer(conn)
                except OSError:
                    pass

    def answer(self, conn):
        conn.settimeout(10)
        raw = b""
        while b"\r\n\r\n" not in raw:
            chunk = conn.recv(65536)
            if not chunk:
                return
            raw += chunk
        head, _, body = raw.partition(b"\r\n\r\n")
        headers = dict(line.split(b": ", 1) for line in head.split(b"\r\n")[1:])
        while len(body) < int(headers[b"Content-Length"]):
            body += conn.recv(65536)
        req = bw.verifyPageRequest(body, headers[b"CESR-ATTACHMENT"], peers=(O.verfer.qb64,),
                                   dst=P.verfer.qb64)
        self.requests.append(req)
        mode = self.mode if len(self.requests) > self.after else None
        if mode == "hang":
            self.released.wait(60)
            return
        if mode == "503":
            conn.sendall(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
            return
        page = self.byCursor[req.cursor]
        signed = bw.pageReply(sender=P.verfer.qb64, sign=lambda raw: P.sign(raw), dst=O.verfer.qb64,
                              request=said(77) if mode == "request" else req.said, epoch=req.epoch,
                              checkpoint=page.checkpoint, priorCursor=page.priorCursor,
                              batch=None if page.batch is None else br.encodeRecord(page.batch),
                              nextCursor=page.nextCursor, done=page.done, dt=req.dt)
        if mode == "forged":                                   # one signature character changed
            att = bytearray(signed.attachment)
            att[-20] = ord("A") if att[-20] != ord("A") else ord("B")
            signed = bw.Signed(body=signed.body, attachment=bytes(att), said=signed.said)
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/cesr\r\nContent-Length: %d\r\n"
                     b"CESR-ATTACHMENT: %s\r\nCESR-DESTINATION: %s\r\n\r\n%s"
                     % (len(signed.body), signed.attachment, O.verfer.qb64.encode(), signed.body))

    def close(self):
        self.alive = False
        self.released.set()
        self.sock.close()
        self.thread.join(10)


def wpolicy(world, pin, port):
    return policy(pin=pin, peerHttp=port, observation=observation(world))


def opener(root, record=None):
    """The worker's mirror factory: opened on whichever thread calls it."""
    def open_():
        if record is not None:
            record.append(threading.get_ident())
        return mr._MirrorStore(name=MIRROR, headDirPath=str(root)).openExisting()
    return open_


@contextlib.contextmanager
def observing(root, world, pin, port, **kwa):
    """A service and a worker over O's real stores, with main served by this
    test thread; the worker opens the mirror itself."""
    with obsHabery(root) as oh:
        svc = bo.ObserverService(policy=wpolicy(world, pin, port), sign=lambda raw: O.sign(raw), generation=GEN,
                                 diagnostic=lambda code: None)
        worker = bo.SyncWorker(service=svc, db=oh.db, mirror=opener(root), **kwa)
        try:
            yield SimpleNamespace(svc=svc, worker=worker, db=oh.db)
        finally:
            svc.stop()
            worker.halt()
            assert worker.finish(10.0), "worker did not join"


def main(env, until, seconds=30.0):
    """Serve the rendezvous from this thread, as the Doist would, until done."""
    end = time.monotonic() + seconds
    while not until():
        assert time.monotonic() < end, "timed out"
        env.svc.serveRendezvous()
        time.sleep(0.002)


from types import SimpleNamespace  # noqa: E402


def test_o1_the_worker_validates_then_syncs_the_pin_over_loopback(tmp_path, world, pages):
    root = mirrorRoot(tmp_path, world, label="sync")
    p = PDouble(world, pages.two)
    try:
        with observing(root, world, world.pin2, p.port) as env:
            assert env.worker.begin(10.0) is None                      # the prefix is valid: ready to serve
            first = env.svc.slot.current()
            assert first.complete is None and first.fault == "unknown"  # an empty mirror before any network
            main(env, lambda: env.worker.rounds >= 1)
            got = env.svc.slot.current()
            assert got.complete == world.pin2 and got.fault is None and got.index
            # a complete pin needs no terminal request: the final page completes it
            assert [r.cursor for r in p.requests] == [pg.priorCursor for pg in pages.two if pg.batch is not None]
            assert len({r.nonce for r in p.requests}) == 2 and p.connections == 2
        assert not env.worker.is_alive() and env.worker.daemon is False
        assert set(mirrorRows(root)) >= {br.recordKey(1), br.recordKey(2), mr.TIP_KEY, mr.COMPLETE_KEY}
    finally:
        p.close()


def test_o1_a_corrupt_prefix_blocks_readiness_with_zero_network(tmp_path, world, pages):
    root = mirrorRoot(tmp_path, world, rows={mr.TIP_KEY: mr._encodeCursor(pages.one[0].nextCursor)},
                      label="corrupt")
    p = PDouble(world, pages.two)
    try:
        with observing(root, world, world.pin2, p.port) as env:
            assert env.worker.begin(10.0) == "conflict"
            assert env.svc.slot.current() is None and not env.svc.rendezvous.pending()
            assert env.worker.done.wait(10)
        assert p.connections == 0 and p.requests == []
    finally:
        p.close()


def test_o1_a_round_resumes_from_the_committed_tip_only(tmp_path, world, pages):
    root = mirrorRoot(tmp_path, world, label="resume")
    with mirrored(root) as (db, store):
        for page in pages.one:                                       # pin 1 already committed
            mr.ingestPage(baser=store, db=db, checkpoint=world.pin1, cursor=page.priorCursor, page=page,
                          budget=None)
    p = PDouble(world, pages.two)
    try:
        with observing(root, world, world.pin2, p.port) as env:
            assert env.worker.begin(10.0) is None
            assert env.svc.slot.current().complete == world.pin1
            main(env, lambda: env.worker.rounds >= 1)
            assert env.svc.slot.current().complete == world.pin2
        assert [r.cursor for r in p.requests] == [pages.two[1].priorCursor]        # only U2, from the tip
    finally:
        p.close()


@pytest.mark.parametrize("mode,status", [("503", "stall"), ("forged", "unknown"), ("request", "unknown")])
def test_o1_a_failed_page_keeps_the_prefix_and_never_publishes_partial_as_complete(tmp_path, world, pages, mode,
                                                                                    status):
    root = mirrorRoot(tmp_path, world, label=mode)
    p = PDouble(world, pages.two, mode=mode, after=1)                 # the second page fails
    try:
        with observing(root, world, world.pin2, p.port) as env:
            assert env.worker.begin(10.0) is None
            before = env.svc.slot.current()
            main(env, lambda: env.worker.rounds >= 1)
            got = env.svc.slot.current()
            if status == "stall":
                assert got is before                                 # the previous view, with its real age
            else:
                assert got.fault == "unknown" and got.complete is None and dict(got.index) == {}
        rows = mirrorRows(root)
        assert br.recordKey(1) in rows and br.recordKey(2) not in rows and mr.COMPLETE_KEY not in rows
        assert len(p.requests) == 2
    finally:
        p.close()


# ================================================================ O1 lifecycle

class EnvProxy:
    """Delegates to a real LMDB environment, recording the thread of every
    transaction."""

    def __init__(self, env, label, trace):
        self._env, self._label, self._trace = env, label, trace

    def begin(self, *args, **kwa):
        self._trace.append((self._label, threading.get_ident()))
        return self._env.begin(*args, **kwa)

    def __getattr__(self, name):
        return getattr(self._env, name)


def test_o1_thread_and_transaction_ownership_from_transfer_through_join(tmp_path, world, pages, monkeypatch):
    root = mirrorRoot(tmp_path, world, label="own")
    p = PDouble(world, pages.two)
    trace, signs, publishes = [], [], []
    mainThread = threading.get_ident()
    try:
        opened = []

        def mirror():
            store = opener(root, opened)()
            store.env = EnvProxy(store.env, "mirror", trace)
            return store
        with obsHabery(root) as oh:
            db = oh.db
            svc = bo.ObserverService(policy=wpolicy(world, world.pin2, p.port), generation=GEN,
                                     sign=lambda raw: signs.append(threading.get_ident()) or O.sign(raw),
                                     diagnostic=lambda code: None)
            real = svc.slot.publish
            svc.slot.publish = lambda gen, v: publishes.append(threading.get_ident()) or real(gen, v)
            monkeypatch.setattr(db, "env", EnvProxy(db.env, "baser", trace))
            worker = bo.SyncWorker(service=svc, db=db, mirror=mirror)
            env = SimpleNamespace(svc=svc, worker=worker)
            assert trace == []                                       # nothing opened by main after transfer
            assert worker.begin(10.0) is None
            main(env, lambda: worker.rounds >= 1)
            svc.stop()
            worker.halt()
            assert worker.finish(10.0)
            assert not worker.is_alive()
            workerThread = worker.ident
            monkeypatch.setattr(db, "env", db.env._env)
        assert opened == [workerThread] and worker.mirror is None          # opened and closed by the worker
        labels = {label for label, _ in trace}
        assert labels == {"baser", "mirror"} and {t for _, t in trace} == {workerThread}
        assert signs and set(signs) == {mainThread}
        assert publishes and set(publishes) == {workerThread}
    finally:
        p.close()


class HangingSocket:
    """A socket whose connect, send or recv blocks until shutdown (or, with
    deaf, until released), then fails."""

    def __init__(self, stage, deaf=False):
        self.stage, self.deaf = stage, deaf
        self.woken, self.released, self.entered = threading.Event(), threading.Event(), threading.Event()
        self.closed = False
        self.inner = socket.socket()

    def settimeout(self, value):
        pass

    def _maybe(self, stage):
        if stage == self.stage:
            self.entered.set()
            (self.released if self.deaf else self.woken).wait(60)
            raise OSError("interrupted")

    def connect(self, address):
        self._maybe("connect")

    def send(self, data):
        self._maybe("send")
        return len(data)

    def recv(self, n):
        self._maybe("recv")
        return b""

    def shutdown(self, how):
        self.woken.set()

    def close(self):
        self.closed = True
        self.inner.close()


@pytest.mark.parametrize("stage", ["connect", "send", "recv", "rendezvous"])
def test_o1_a_hung_peer_or_rendezvous_is_interrupted_by_halt(tmp_path, world, pages, stage):
    root = mirrorRoot(tmp_path, world, label=stage)
    sock = HangingSocket(stage)
    with observing(root, world, world.pin2, 5999, opener=lambda: sock) as env:
        assert env.worker.begin(10.0) is None
        if stage == "rendezvous":
            deadline = time.monotonic() + 5
            while not env.svc.rendezvous.pending():                   # main never serves it
                assert time.monotonic() < deadline
                time.sleep(0.002)
        else:
            main(env, sock.entered.is_set, seconds=5)
        began = time.monotonic()
        env.svc.stop()
        env.worker.halt()
        assert env.worker.finish(5.0)
        assert time.monotonic() - began < 2.0
        assert env.worker.rounds == 1 and not env.worker.failed
    if stage != "rendezvous":
        assert sock.closed                                           # the worker closed what it owned


def test_o1_a_worker_that_cannot_be_joined_is_never_reported_finished(tmp_path, world, pages):
    root = mirrorRoot(tmp_path, world, label="deaf")
    sock = HangingSocket("recv", deaf=True)                           # ignores shutdown
    with obsHabery(root) as oh:
        svc = bo.ObserverService(policy=wpolicy(world, world.pin2, 5999), sign=lambda raw: O.sign(raw),
                                 generation=GEN, diagnostic=lambda code: None)
        worker = bo.SyncWorker(service=svc, db=oh.db, mirror=opener(root), opener=lambda: sock)
        assert worker.begin(10.0) is None
        main(SimpleNamespace(svc=svc, worker=worker), sock.entered.is_set, seconds=5)
        svc.stop()
        worker.halt()
        assert worker.finish(0.3) is False and worker.is_alive()      # custody must be retained
        sock.released.set()                                           # the test's own teardown only
        assert worker.finish(10.0)


def test_o1_rounds_run_at_the_origin_and_every_300_seconds_skipping_missed_ticks(tmp_path, world, pages):
    root = mirrorRoot(tmp_path, world, label="sched")
    p = PDouble(world, pages.two)
    clock = SimpleNamespace(t=5000.0, starts=[], waits=[])
    stop = threading.Event()

    def monotonic():
        return clock.t

    def wait(timeout):
        clock.waits.append(timeout)
        if len(clock.waits) >= 4:
            stop.set()
            return True
        clock.t += timeout
        return False

    slow = {2}                                                       # the second round overruns 700 s
    try:
        with observing(root, world, world.pin2, p.port, monotonic=monotonic, wait=wait) as env:
            real = env.worker._round

            def timed():
                clock.starts.append(clock.t)
                real()
                if len(clock.starts) in slow:
                    clock.t += 700.0
            env.worker._round = timed
            assert env.worker.begin(10.0) is None
            main(env, stop.is_set)
            assert clock.starts == [5000.0, 5300.0, 6200.0, 6500.0]     # 5600 and 5900 skipped, never queued
            assert env.worker.rounds == 4
    finally:
        p.close()


# ================================================================ O2 privacy

class TracedSocket:
    """A real socket that records every outbound action at the worker's
    scheduler time."""

    def __init__(self, trace, now):
        self.inner, self.trace, self.now = socket.socket(), trace, now

    def settimeout(self, value):
        self.inner.settimeout(value)

    def connect(self, address):
        self.trace.append(("connect", self.now(), address))
        self.inner.connect(address)

    def send(self, data):
        self.trace.append(("send", self.now(), len(data)))
        return self.inner.send(data)

    def recv(self, n):
        return self.inner.recv(n)

    def shutdown(self, how):
        self.inner.shutdown(how)

    def close(self):
        self.inner.close()


READS = ("none", "repeated", "missing", "stale", "hostile", "saturating")


def reads(svc, kind, i):
    """One burst of reader traffic of the given kind; returns its statuses."""
    if kind == "none":
        return []
    if kind == "repeated":
        signed, reply = lookup(svc, nonce=Noncer(raw=b"%016d" % i).qb64)
        drained(reply)
        headers = [("CONTENT-TYPE", bw.CESR), ("CONTENT-LENGTH", str(len(signed.body))),
                   ("CESR-ATTACHMENT", signed.attachment.decode()), ("CESR-DESTINATION", svc.aid)]
        again = svc.handle(method="POST", path=bw.LOOKUP_PATH, query="", headers=headers, body=signed.body)
        return [reply.status, again.status]
    if kind == "missing":
        return [lookup(svc, registry=said(500 + i), sn=i)[1].status]
    if kind == "stale":
        return [lookup(svc, dt=NOW - SKEW - 1)[1].status, lookup(svc, epoch="c" * 64)[1].status]
    if kind == "hostile":
        return [lookup(svc, reader=X)[1].status, lookup(svc, body=b"\x00" * 64)[1].status,
                lookup(svc, body=b"{" * (bw.REQUEST_MAX + 1))[1].status,
                svc.handle(method="POST", path=bw.LOOKUP_PATH, query="", headers=[], body=b"").status]
    return [lookup(svc)[1].status for _ in range(40)]                 # saturating


def scenario(tmp_path, world, pages, kind, *, hang=False):
    """One deterministic run: the worker's clock advances only in its own
    waits, so every send is tagged with its scheduled tick."""
    root = mirrorRoot(tmp_path, world, label=f"priv-{kind}-{hang}")
    p = PDouble(world, pages.two, mode="hang" if hang else None, after=1)
    trace, dns, signs, waits = [], [], [], []
    clock = SimpleNamespace(t=7000.0)
    stop = threading.Event()

    def wait(timeout):
        waits.append(timeout)
        if len(waits) >= 2:
            stop.set()
            return True
        clock.t += timeout
        return False

    real_getaddrinfo = socket.getaddrinfo
    socket.getaddrinfo = lambda *a, **k: dns.append(a) or real_getaddrinfo(*a, **k)
    statuses, threads = [], threading.active_count()
    try:
        with obsHabery(root) as oh:
            clocks = Clocks()
            svc = bo.ObserverService(policy=wpolicy(world, world.pin2, p.port), generation=GEN,
                                     sign=lambda raw: signs.append(len(raw)) or O.sign(raw),
                                     diagnostic=lambda code: None, clock=clocks.clock)
            worker = bo.SyncWorker(service=svc, db=oh.db, mirror=opener(root), monotonic=lambda: clock.t, wait=wait,
                                   opener=lambda: TracedSocket(trace, lambda: clock.t))
            assert worker.begin(10.0) is None
            pageSigns = []
            end, i = time.monotonic() + 30, 0
            while not stop.is_set() and not (hang and len(p.requests) >= 2 and i > 50):
                assert time.monotonic() < end
                if svc.rendezvous.pending():
                    before = len(signs)
                    svc.serveRendezvous()
                    pageSigns.append(signs[before:])
                began = time.monotonic()
                statuses += reads(svc, kind, i)
                assert time.monotonic() - began < 2.0                 # every read is bounded, hung fetch or not
                assert threading.active_count() <= threads + 2       # no read-driven task
                i += 1
                time.sleep(0.001)
            view = svc.slot.current()
            svc.stop()
            worker.halt()
            assert worker.finish(10.0)
    finally:
        socket.getaddrinfo = real_getaddrinfo
        p.close()
    # each run binds its own P double; only P's exact loopback address becomes "P"
    trace = [(e[0], e[1], "P" if e[2] == ("127.0.0.1", p.port) else e[2]) if e[0] == "connect" else e
             for e in trace]
    return SimpleNamespace(trace=trace, dns=dns, waits=waits, pageSigns=pageSigns, statuses=statuses,
                           requests=[(r.cursor, r.dst, r.epoch, len(r.nonce)) for r in p.requests],
                           rounds=worker.rounds, view=view)


def test_o2_outbound_traces_are_identical_whatever_the_readers_do(tmp_path, world, pages):
    runs = {kind: scenario(tmp_path, world, pages, kind) for kind in READS}
    base = runs["none"]
    assert base.trace and base.dns == [] and base.requests
    for kind, run in runs.items():
        assert run.trace == base.trace, kind                       # ticks, send times, destination, sizes
        assert run.requests == base.requests, kind                 # cursors, counts, nonce lengths
        assert run.waits == base.waits and run.rounds == base.rounds, kind   # the scheduler
        assert run.pageSigns == base.pageSigns, kind               # the signer, for pages only
        assert run.dns == [], kind
    assert set(runs["saturating"].statuses) <= {200, 403, 503} and 200 in runs["saturating"].statuses
    assert runs["hostile"].statuses and set(runs["hostile"].statuses) <= {400, 403, 413}
    assert all(c[2] == "P" for c in base.trace if c[0] == "connect")        # only P, on 127.0.0.1


def test_o2_a_reader_flood_during_a_hung_fetch_reads_the_previous_view(tmp_path, world, pages):
    quiet = scenario(tmp_path, world, pages, "none", hang=True)
    flood = scenario(tmp_path, world, pages, "saturating", hang=True)
    assert flood.trace == quiet.trace and flood.requests == quiet.requests and len(quiet.requests) == 2
    assert flood.statuses and 200 in flood.statuses
    assert flood.view.complete is None                             # the startup view, never a partial one


def test_o1_the_worker_refuses_a_mirror_it_cannot_open_and_retains_custody_on_a_failed_close(tmp_path, world,
                                                                                             pages):
    root = mirrorRoot(tmp_path, world, label="opens")
    with obsHabery(root) as oh:
        for bad in (lambda: None, lambda: mr._MirrorStore(name=MIRROR, headDirPath=str(root)).openExisting(True)):
            svc = bo.ObserverService(policy=wpolicy(world, world.pin2, 5999), sign=lambda raw: O.sign(raw),
                                     generation=GEN, diagnostic=lambda code: None)
            worker = bo.SyncWorker(service=svc, db=oh.db, mirror=bad)
            assert worker.begin(10.0) == "store-invalid" and worker.finish(10.0)
        store = {}

        def flaky():
            store["s"] = opener(root)()
            real = store["s"].close

            def close(clear=False):
                real()
                raise OSError("ambiguous close")
            store["s"].close = close
            return store["s"]
        svc = bo.ObserverService(policy=wpolicy(world, world.pin2, 5999), sign=lambda raw: O.sign(raw),
                                 generation=GEN, diagnostic=lambda code: None)
        worker = bo.SyncWorker(service=svc, db=oh.db, mirror=flaky)
        assert worker.begin(10.0) is None
        svc.stop()
        worker.halt()
        assert worker.finish(10.0) is False and not worker.is_alive() and worker.unclean
