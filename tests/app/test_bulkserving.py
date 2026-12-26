# -*- encoding: utf-8 -*-
"""tests.app.test_bulkserving module

W-135 · P8-CHO §H gates H1 and H2 for the registrar servant P: P's durable
bulkseen. replay table, the request plane over a verified publication of the
real W-111 issuer world, and one loopback exchange through the owned bounded
HTTP servant. Observers sign with their real nontransferable keys.
"""

import contextlib
import socket
import threading
from types import SimpleNamespace

import lmdb
import pytest
from hio.base import doing

from keri.acdc import bulkreading as br
from keri.app import bulkserving as bs
from keri.app import bulkwiring as bw
from keri.app import openHby
from keri.core import Noncer
from keri.kering import Vrsn_2_0
from tests.acdc.test_bulkreading import (EPOCH, NAME, NOW, SKEW, Clocks, extraPeers, habery, isolated,  # noqa: F401
                                         provisioned, reason, redirect, said, same, world)


# ---------------------------------------------------------------- P's replay table

def seed(db, floor, rows=()):
    """P's provisioned bulkseen. table (fixture only): the floor and raw rows."""
    with db.env.begin(write=True) as txn:
        handle = db.env.open_db(bs.SEEN_TABLE, txn=txn)
        txn.put(bs.FLOOR_KEY, floor.to_bytes(8, "big"), db=handle)
        for key, value in rows:
            txn.put(key, value, db=handle)


def seen(db):
    with db.env.begin() as txn:
        handle = db.env.open_db(bs.SEEN_TABLE, txn=txn, create=False)
        return {bytes(k): bytes(v) for k, v in txn.cursor(db=handle)}


def row(observer, request, expiry, epoch=EPOCH):
    return (b"r:%s:%s:%s" % (epoch.encode(), observer.encode(), request.encode()), expiry.to_bytes(8, "big"))


@contextlib.contextmanager
def replaying(tmp_path, world, *, floor=NOW - 1, rows=(), clocks=None):
    root = provisioned(tmp_path, world)
    clocks = clocks or Clocks()
    with habery(root) as ph:
        seed(ph.db, floor, rows)
        yield SimpleNamespace(db=ph.db, replay=bs.Replay(ph.db, clock=clocks.clock), clocks=clocks, root=root)


def admit(env, observer, request, dt=None):
    return env.replay.admit(epoch=EPOCH, observer=observer, request=request, dt=NOW if dt is None else dt)


def test_h2_admission_is_durable_advances_the_floor_and_replays_after_restart(tmp_path, world):
    with replaying(tmp_path, world) as env:
        assert admit(env, world.observer, said(1)) == NOW + SKEW
        assert seen(env.db)[row(world.observer, said(1), 0)[0]] == (NOW + SKEW).to_bytes(8, "big")
        assert int.from_bytes(seen(env.db)[bs.FLOOR_KEY], "big") == NOW
        assert reason(lambda: admit(env, world.observer, said(1))) == "unauthorized"     # duplicate or lost race
        root = env.root
    with habery(root) as ph:                                            # restart: no replay reset
        again = bs.Replay(ph.db, clock=Clocks().clock)
        assert reason(lambda: again.admit(epoch=EPOCH, observer=world.observer, request=said(1), dt=NOW)) \
            == "unauthorized"


@pytest.mark.parametrize("delta, ok", [(-SKEW, True), (-SKEW - 1, False), (SKEW, True), (SKEW + 1, False)])
def test_h2_skew_is_thirty_seconds_inclusive_in_integer_microseconds(tmp_path, world, delta, ok):
    with replaying(tmp_path, world) as env:
        before = seen(env.db)
        if ok:
            assert admit(env, world.observer, said(3), dt=NOW + delta) == NOW + delta + SKEW
        else:
            assert reason(lambda: admit(env, world.observer, said(3), dt=NOW + delta)) == "unauthorized"
            assert seen(env.db) == before


def test_h2_clock_rollback_floor_loss_and_malformed_state_refuse(tmp_path, world):
    with replaying(tmp_path, world) as env:
        env.clocks.utc = NOW - 2                                        # below the persisted floor
        before = seen(env.db)
        assert reason(lambda: admit(env, world.observer, said(6), dt=NOW - 2)) == "store-invalid"
        assert reason(lambda: env.replay.sweep()) == "store-invalid"
        assert seen(env.db) == before
    cases = {"rollback": ((), NOW + 1), "row": (((b"r:bad", b"\x00" * 8),), NOW - 1),
             "value": (((row(world.observer, said(7), 0)[0], b"\x00"),), NOW - 1)}
    for label, (rows, floor) in cases.items():
        root = provisioned(tmp_path / label, world)
        with habery(root) as ph:
            seed(ph.db, floor, rows)
            assert reason(lambda: bs.Replay(ph.db, clock=Clocks().clock)) == "store-invalid", label
    root = provisioned(tmp_path / "absent", world)
    with habery(root) as ph:                                            # floor loss: never recreated
        assert reason(lambda: bs.Replay(ph.db, clock=Clocks().clock)) == "store-invalid"
        with ph.db.env.begin() as txn:
            with pytest.raises(lmdb.NotFoundError):                    # the table is still absent
                ph.db.env.open_db(bs.SEEN_TABLE, txn=txn, create=False)
    root = provisioned(tmp_path / "nofloor", world)
    with habery(root) as ph:
        seed(ph.db, NOW - 1)
        with ph.db.env.begin(write=True) as txn:
            txn.delete(bs.FLOOR_KEY, db=ph.db.env.open_db(bs.SEEN_TABLE, txn=txn))
        assert reason(lambda: bs.Replay(ph.db, clock=Clocks().clock)) == "store-invalid"


def test_h2_full_table_at_4096_refuses_busy_without_eviction(tmp_path, world):
    rows = [row(world.outsider, said(1000 + n), NOW + SKEW) for n in range(4095)]
    with replaying(tmp_path, world, rows=rows) as env:
        admit(env, world.observer, said(8))                             # the 4096th row
        assert len(seen(env.db)) == 4096 + 1
        before = seen(env.db)
        assert reason(lambda: admit(env, world.observer, said(9))) == "busy"
        assert seen(env.db) == before
    root = provisioned(tmp_path / "over", world)
    with habery(root) as ph:
        seed(ph.db, NOW - 1, [row(world.outsider, said(9000 + n), NOW + SKEW) for n in range(4097)])
        assert reason(lambda: bs.Replay(ph.db, clock=Clocks().clock)) == "store-invalid"


def test_h2_sweep_inspects_at_most_32_rows_and_deletes_only_expired(tmp_path, world):
    rows = ([row(world.outsider, said(2000 + n), NOW - 1) for n in range(40)]
            + [row(world.outsider, said(3000 + n), NOW) for n in range(5)])
    with replaying(tmp_path, world, rows=rows) as env:
        inspected, deleted = env.replay.sweep()
        assert inspected == bs.SWEEP_ROWS == 32
        total = deleted
        for _ in range(4):
            inspected, deleted = env.replay.sweep()
            assert inspected <= 32
            total += deleted
        assert total == 40                                              # expiry == now is kept
        assert len(seen(env.db)) == 1 + 5 and env.replay.count == 5
        assert int.from_bytes(seen(env.db)[bs.FLOOR_KEY], "big") == NOW - 1   # the floor never moves back


def test_h2_an_uncertain_write_fails_closed_and_the_durable_row_still_replays(tmp_path, world, monkeypatch):
    import lmdb
    with replaying(tmp_path, world) as env:
        real = env.db.env

        class Failing:
            def __getattr__(self, name):
                return getattr(real, name)

            def sync(self, force=False):
                raise lmdb.Error("disk")
        monkeypatch.setattr(env.db, "env", Failing())
        assert reason(lambda: admit(env, world.observer, said(50))) == "store-invalid"
        monkeypatch.setattr(env.db, "env", real)
        assert row(world.observer, said(50), 0)[0] in seen(env.db)
        assert reason(lambda: admit(env, world.observer, said(51))) == "store-invalid"   # uncertain: fail closed
        assert env.replay.uncertain and reason(env.replay.sweep) == "store-invalid"     # latched until restart
        restarted = bs.Replay(env.db, clock=env.clocks.clock)
        assert reason(lambda: restarted.admit(epoch=EPOCH, observer=world.observer, request=said(50), dt=NOW)) \
            == "unauthorized"


# ---------------------------------------------------------------- the request plane

@pytest.fixture(scope="module")
def observerKey(tmp_path_factory):
    """A nontransferable observer O with its own KEL, enrolled as P's peer
    (the world's observer is transferable and its keys are gone)."""
    base = tmp_path_factory.mktemp("w135-observer")
    with pytest.MonkeyPatch.context() as mp:
        redirect(mp, base)
        with openHby(name="obs", version=Vrsn_2_0) as hby:
            hab = hby.makeHab(name="obs", transferable=False)
            replay = bytes(hab.replay())
            yield SimpleNamespace(aid=hab.pre, replay=replay, sign=lambda raw: hab.sign(raw, indexed=False)[0],
                                  hby=hby)


@contextlib.contextmanager
def serving(tmp_path, world, observerKey, *, clocks=None, rows=()):
    root = provisioned(tmp_path, world, peers=[observerKey.aid], replay=world.replay2 + observerKey.replay,
                       transferable=False)
    clocks = clocks or Clocks()
    diagnostics = []
    with habery(root) as ph:
        seed(ph.db, NOW - 1, rows)
        store = br._PublicationStore(name=NAME, headDirPath=str(root)).openExisting()
        try:
            pub = br.openPublication(baser=store, db=ph.db, checkpoint=world.pin2)
            hab = ph.habByName(NAME)
            service = bs.RegistrarService(hby=ph, hab=hab, publication=pub, diagnostic=diagnostics.append,
                                          clock=clocks.clock, monotonic=clocks.monotonic)
            yield SimpleNamespace(service=service, pub=pub, aid=hab.pre, clocks=clocks, db=ph.db,
                                  diagnostics=diagnostics, root=root)
        finally:
            store.close()


def ask(env, observerKey, *, cursor=None, dt=None, epoch=EPOCH, checkpoint=None, dst=None, headerDst=None,
        nonce=None, method="POST", path="/bulk/page", query="", extra=(), body=None):
    signed = bw.pageRequest(sender=observerKey.aid, sign=observerKey.sign, dst=dst or env.aid, epoch=epoch,
                            checkpoint=checkpoint or env.pub.checkpoint,
                            cursor=cursor or br.startCursor(env.pub.checkpoint),
                            dt=env.clocks.utc if dt is None else dt, nonce=nonce or Noncer().qb64)
    body = signed.body if body is None else body
    headers = [("HOST", "127.0.0.1:5700"), ("CONTENT-TYPE", "application/cesr"),
               ("CONTENT-LENGTH", str(len(body))), ("CESR-ATTACHMENT", signed.attachment.decode()),
               ("CESR-DESTINATION", headerDst or env.aid), *extra]
    return signed, env.service.handle(method=method, path=path, query=query, headers=headers, body=body)


def drain(reply):
    """Every byte of a 200 reply's stream, as the responder would take it."""
    out = b""
    for chunk in reply.stream:
        out += chunk
    return out


def test_h1_signed_transcripts_first_middle_final_and_terminal(tmp_path, world, observerKey):
    with serving(tmp_path, world, observerKey) as env:
        cursor, pages = br.startCursor(env.pub.checkpoint), []
        for step in range(3):
            env.clocks.utc += 1
            signed, reply = ask(env, observerKey, cursor=cursor)
            assert reply.status == 200, step
            headers = dict(reply.headers)
            body = drain(reply)
            assert len(body) == reply.length and headers["Content-Type"] == "application/cesr"
            assert headers["CESR-DESTINATION"] == observerKey.aid
            got = bw.verifyPageReply(body, headers["CESR-ATTACHMENT"].encode(), sender=env.aid, dst=observerKey.aid)
            assert (got.request, got.epoch, got.checkpoint, got.priorCursor) == (
                signed.said, EPOCH, env.pub.checkpoint, cursor)
            pages.append(got)
            cursor = got.nextCursor
        first, final, terminal = pages
        assert same(br.decodeRecord(first.batch), world.pub1) and not first.done
        assert same(br.decodeRecord(final.batch), world.pub2) and final.done
        assert terminal.batch is None and terminal.done and terminal.nextCursor == terminal.priorCursor
        assert env.service.authority._issued == {} and env.service.authority._active == {}   # released


def test_h1_forged_stale_replayed_and_conflicting_requests_map_to_fixed_statuses(tmp_path, world, observerKey):
    with serving(tmp_path, world, observerKey) as env:
        pin = env.pub.checkpoint
        signed, ok = ask(env, observerKey)
        drain(ok)
        statuses = {
            "replayed": env.service.handle(method="POST", path="/bulk/page", query="", body=signed.body,
                                           headers=[("CONTENT-TYPE", "application/cesr"),
                                                    ("CONTENT-LENGTH", str(len(signed.body))),
                                                    ("CESR-ATTACHMENT", signed.attachment.decode()),
                                                    ("CESR-DESTINATION", env.aid)]).status,
            "stale": ask(env, observerKey, dt=NOW - SKEW - 1)[1].status,
            "future": ask(env, observerKey, dt=NOW + SKEW + 1)[1].status,
            "epoch": ask(env, observerKey, epoch="f" * 32)[1].status,
            "dst": ask(env, observerKey, dst=world.outsider)[1].status,
            "header dst": ask(env, observerKey, headerDst=world.outsider)[1].status,
            "pin": ask(env, observerKey, checkpoint=world.pin1)[1].status,
            "cursor": ask(env, observerKey, cursor=br.Cursor(pin.masterRipSaid, pin.tuid, 1, said(99)))[1].status,
            "query": ask(env, observerKey, query="a=1")[1].status,
            "method": ask(env, observerKey, method="PUT")[1].status,
            "path": ask(env, observerKey, path="/bulk/lookup")[1].status,
            "keepalive": ask(env, observerKey, extra=[("CONNECTION", "keep-alive")])[1].status,
            "oversize": ask(env, observerKey, body=b"{" * (bw.REQUEST_MAX + 1))[1].status,
            "malformed": ask(env, observerKey, body=b"{}")[1].status,
        }
        assert statuses == {"replayed": 403, "stale": 403, "future": 403, "epoch": 403, "dst": 403,
                            "header dst": 403, "pin": 409, "cursor": 409, "query": 400, "method": 400,
                            "path": 400, "keepalive": 400, "oversize": 413, "malformed": 400}
        for label in ("pin", "cursor"):
            assert env.service.authority._issued == {}, label
        assert env.diagnostics == [] and env.service.fault is None


def test_h1_revocation_and_stop_between_partial_writes_discard_unsent_bytes(tmp_path, world, observerKey, monkeypatch):
    monkeypatch.setattr(bs._PageStream, "Fragment", 1024)                  # several output units
    with serving(tmp_path, world, observerKey) as env:
        _, reply = ask(env, observerKey)
        stream = iter(reply.stream)
        first = next(stream)
        assert 0 < len(first) < reply.length                            # more than one output unit
        env.service.authority.revoke(observerKey.aid)
        rest = b"".join(stream)
        assert rest == b"" and env.service.authority._issued == {}       # nothing more, released
        env.service.authority._revoked.clear()
        env.clocks.utc += 1
        _, reply = ask(env, observerKey)
        stream = iter(reply.stream)
        next(stream)
        env.service.stop()                                              # drain mid-write
        assert b"".join(stream) == b"" and env.service.authority._issued == {}
        assert ask(env, observerKey)[1].status == 503


def test_h2_one_outstanding_request_per_peer_until_its_last_write(tmp_path, world, observerKey, monkeypatch):
    monkeypatch.setattr(bs._PageStream, "Fragment", 1024)                  # several output units
    with serving(tmp_path, world, observerKey) as env:
        _, held = ask(env, observerKey)
        stream = iter(held.stream)
        next(stream)
        env.clocks.utc += 1
        assert ask(env, observerKey)[1].status == 503                   # busy while the first writes
        b"".join(stream)
        env.clocks.utc += 1
        _, again = ask(env, observerKey)
        assert again.status == 200
        again.stream.close()                                            # transport abort releases
        assert env.service.authority._issued == {}


def test_h2_crash_after_durable_admission_before_output_still_replays(tmp_path, world, observerKey):
    with serving(tmp_path, world, observerKey) as env:
        signed, reply = ask(env, observerKey)
        assert reply.status == 200                                      # admitted durably, nothing sent
        root = env.root
    with serving(tmp_path / "again", world, observerKey) as other:
        pass
    with habery(root) as ph:
        store = br._PublicationStore(name=NAME, headDirPath=str(root)).openExisting()
        try:
            pub = br.openPublication(baser=store, db=ph.db, checkpoint=world.pin2)
            clocks = Clocks()
            service = bs.RegistrarService(hby=ph, hab=ph.habByName(NAME), publication=pub, diagnostic=[].append,
                                          clock=clocks.clock, monotonic=clocks.monotonic)
            headers = [("CONTENT-TYPE", "application/cesr"), ("CONTENT-LENGTH", str(len(signed.body))),
                       ("CESR-ATTACHMENT", signed.attachment.decode()), ("CESR-DESTINATION", ph.habByName(NAME).pre)]
            assert service.handle(method="POST", path="/bulk/page", query="", headers=headers,
                                  body=signed.body).status == 403
            assert service.authority._issued == {}                      # zero grants without a fresh commit
        finally:
            store.close()


def test_h2_an_uncertain_admission_latches_a_fault(tmp_path, world, observerKey, monkeypatch):
    import lmdb
    with serving(tmp_path, world, observerKey) as env:
        real = env.db.env

        class Failing:
            def __getattr__(self, name):
                return getattr(real, name)

            def sync(self, force=False):
                raise lmdb.Error("disk")
        monkeypatch.setattr(env.db, "env", Failing())
        assert ask(env, observerKey)[1].status == 503
        monkeypatch.setattr(env.db, "env", real)
        assert env.service.fault is not None and env.diagnostics == ["registrar.policy.fault"]
        assert ask(env, observerKey)[1].status == 503
        with pytest.raises(bs.RegistrarError):
            env.service.check()


# ---------------------------------------------------------------- loopback through the owned servant

def exchange(doist, port, raw, ticks=400):
    """Send raw on a fresh loopback connection and collect until close."""
    sock = socket.create_connection(("127.0.0.1", port), timeout=2.0)
    sock.setblocking(False)
    out = b""
    try:
        sock.sendall(raw)
        for _ in range(ticks):
            doist.recur()
            try:
                chunk = sock.recv(65536)
            except BlockingIOError:
                continue
            if not chunk:
                return out
            out += chunk
        raise AssertionError("no close")
    finally:
        sock.close()


def test_h1_loopback_exchange_through_the_bounded_servant(tmp_path, world, observerKey):
    with serving(tmp_path, world, observerKey) as env:
        owned = []
        port = _free()
        doers = bs.setupRegistrar(service=env.service, httpHost="127.0.0.1", httpPort=port,
                                  owner=owned.append, diagnostic=env.diagnostics.append)
        doist = doing.Doist(doers=doers, tock=0.03125, real=False)
        doist.enter()
        try:
            signed = bw.pageRequest(sender=observerKey.aid, sign=observerKey.sign, dst=env.aid, epoch=EPOCH,
                                    checkpoint=env.pub.checkpoint, cursor=br.startCursor(env.pub.checkpoint),
                                    dt=NOW, nonce=Noncer().qb64)
            raw = bw.encodeRequest(signed, port=port, path=bw.PAGE_PATH, dst=env.aid)
            got = bw.decodeResponse(exchange(doist, port, raw), limit=bw.PAGE_REPLY_MAX)
            page = bw.verifyPageReply(got.body, got.attachment, sender=env.aid, dst=observerKey.aid)
            assert page.request == signed.said and same(br.decodeRecord(page.batch), world.pub1)
            replayed = exchange(doist, port, raw)
            assert replayed.startswith(b"HTTP/1.1 403 ") and replayed.endswith(b"\r\n\r\n")   # empty, no echo
            framed = {
                b"GET /bulk/page HTTP/1.1\r\nContent-Length: 0\r\n\r\n": b"400",
                b"POST /bulk/page HTTP/1.1\r\nContent-Length: 16385\r\n\r\n": b"413",
                b"POST /bulk/page HTTP/1.1\r\n" + b"X: y\r\n" * 25 + b"\r\n": b"413",
            }
            for request, code in framed.items():
                assert exchange(doist, port, request).startswith(b"HTTP/1.1 " + code), request[:40]
            # P8-CHO §H: ambiguous framing closes with no response at all
            assert exchange(doist, port, b"POST /bulk/page HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n") == b""
            assert env.service.authority._issued == {}
        finally:
            doist.exit()
        assert len(owned) == 2


def _free():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextlib.contextmanager
def listening(env):
    owned, port = [], _free()
    doers = bs.setupRegistrar(service=env.service, httpHost="127.0.0.1", httpPort=port, owner=owned.append,
                              diagnostic=env.diagnostics.append)
    doist = doing.Doist(doers=doers, tock=0.03125, real=False)
    doist.enter()
    try:
        yield doist, port, owned
    finally:
        doist.exit()


def head(lines, body=b""):
    return b"POST /bulk/page HTTP/1.1\r\n" + b"".join(line + b"\r\n" for line in lines) + b"\r\n" + body


def test_h1_transport_bounds_at_limit_and_limit_plus_one(tmp_path, world, observerKey):
    with serving(tmp_path, world, observerKey) as env, listening(env) as (doist, port, owned):
        def code(raw):
            return exchange(doist, port, raw)[9:12]
        length = [b"Content-Length: 0"]
        assert code(head(length + [b"X%d: y" % n for n in range(23)])) == b"400"     # 24 headers: parsed
        assert code(head(length + [b"X%d: y" % n for n in range(24)])) == b"413"     # 25
        line = len(b"POST /bulk/page HTTP/1.1\r\n") + len(b"Content-Length: 0\r\n") + 2 + len(b"X: \r\n")
        fill = bw.HEAD_MAX - line
        assert len(head(length + [b"X: " + b"y" * fill])) == bw.HEAD_MAX
        assert code(head(length + [b"X: " + b"y" * fill])) == b"400"              # exactly 8192
        assert code(head(length + [b"X: " + b"y" * (fill + 1)])) == b"413"
        assert code(head([b"Content-Length: 1", b"CESR-ATTACHMENT: " + b"A" * 4096], b"x")) == b"400"
        assert code(head([b"Content-Length: 1", b"CESR-ATTACHMENT: " + b"A" * 4097], b"x")) == b"413"
        assert code(head([b"Content-Length: 16384"], b"{" * 16384)) == b"400"           # at the body limit
        assert code(head([b"Content-Length: 16385"], b"{" * 16385)) == b"413"
        # Ambiguous framing closes with no response (§H failure row): transfer coding, conflicting,
        # duplicate or noncanonical lengths, a body without a length, folded lines and bare CR or LF.
        ambiguous = [
            head([b"Transfer-Encoding: chunked"]),
            head([b"Content-Length: 0", b"Transfer-Encoding: identity"]),
            head([b"Content-Length: 1", b"Content-Length: 1"], b"x"),
            head([b"Content-Length: 1", b"Content-Length: 2"], b"xx"),
            head([b"Content-Length: 01"], b"x"),
            head([b"Content-Length: +1"], b"x"),
            head([b"Content-Length: 1", b" folded"], b"x"),
            head([b"Content-Length: 1", b"\tfolded"], b"x"),
            head([b"Host: a"], b""),                                                  # POST without a length
            b"POST /bulk/page HTTP/1.1\r\nContent-Length: 0\nX: y\r\n\r\n",         # bare LF
            b"POST /bulk/page HTTP/1.1\r\nContent-Length: 0\rX: y\r\n\r\n",         # bare CR
        ]
        for raw in ambiguous:
            assert exchange(doist, port, raw) == b"", raw[:60]
        # Malformed but unambiguous stays an empty 400.
        assert code(head(length + [b"X: y", b"x: z"])) == b"400"                    # duplicate other header
        assert code(b"POST bulk HTTP/1.1\r\nContent-Length: 0\r\n\r\n") == b"400"
        assert code(head(length + [b"Bad Name: y"])) == b"400"
        assert code(b"POST /bulk/page HTTP/1.0\r\nContent-Length: 0\r\n\r\n") == b"400"
        assert code(b"POST /bulk/page?x=1 HTTP/1.1\r\nContent-Length: 0\r\n\r\n") == b"400"
        assert env.service.authority._issued == {} and env.service.fault is None


def test_h1_connection_cap_accept_rate_and_slow_peers(tmp_path, world, observerKey):
    with serving(tmp_path, world, observerKey) as env, listening(env) as (doist, port, owned):
        servant = owned[0]
        socks = [socket.create_connection(("127.0.0.1", port), timeout=2.0) for _ in range(17)]
        try:
            doist.recur()
            assert len(servant.ixes) + len(servant.axes) <= 2                # two accepts per tick
            for _ in range(10):
                doist.recur()
            assert len(servant.ixes) == 16                                   # the 17th was closed
            socks[0].sendall(b"POST /bulk/page HTTP/1.1\r\nContent-Le")      # a slow partial request
            for _ in range(3):
                doist.recur()
            env.clocks.mono += bs.PAGE_SECONDS + 0.001
            socks[0].setblocking(False)
            out = b""
            for _ in range(10):
                doist.recur()
                try:
                    out += socks[0].recv(4096)
                except BlockingIOError:
                    pass
            assert out.startswith(b"HTTP/1.1 400 ")                         # stalled input is malformed
        finally:
            for sock in socks:
                sock.close()


def test_r4_a_failing_recheck_is_contained_and_releases(tmp_path, world, observerKey, monkeypatch):
    with serving(tmp_path, world, observerKey) as env:
        _, reply = ask(env, observerKey)

        def boom(grant, now):
            raise RuntimeError("injected")
        monkeypatch.setattr(env.service.authority, "_still", boom)
        assert list(reply.stream) == [] and list(reply.stream) == []          # ended, never resumed
        assert env.diagnostics == ["registrar.stream.failed"] and env.service.authority._issued == {}


def test_r9_drain_mid_write_releases_every_live_reference(tmp_path, world, observerKey, monkeypatch):
    monkeypatch.setattr(bs._PageStream, "Fragment", 256)
    with serving(tmp_path, world, observerKey) as env:
        with listening(env) as (doist, port, owned):
            signed = bw.pageRequest(sender=observerKey.aid, sign=observerKey.sign, dst=env.aid, epoch=EPOCH,
                                    checkpoint=env.pub.checkpoint, cursor=br.startCursor(env.pub.checkpoint),
                                    dt=NOW, nonce=Noncer().qb64)
            sock = socket.create_connection(("127.0.0.1", port), timeout=2.0)
            sock.sendall(bw.encodeRequest(signed, port=port, path=bw.PAGE_PATH, dst=env.aid))
            for _ in range(200):
                doist.recur()
                if env.service.streams:
                    break
            assert env.service.streams and env.service.authority._issued      # mid-write
        sock.close()                                                         # doist.exit drained above
        assert env.service.streams == [] and env.service.authority._issued == {}
        assert env.service.stopped and all(getattr(r, "opened", False) is False for r in owned
                                           if hasattr(r, "opened"))


def test_h2_identical_requests_racing_on_one_root_admit_exactly_once(tmp_path, world):
    racers = 8
    with replaying(tmp_path, world) as env:
        gate = threading.Barrier(racers)
        results = []

        def race():
            replay = bs.Replay(env.db, clock=env.clocks.clock)          # an independent handle on the same root
            gate.wait()
            try:
                results.append(replay.admit(epoch=EPOCH, observer=world.observer, request=said(7), dt=NOW))
            except br.BulkReadError as ex:
                results.append(ex.reason)
        threads = [threading.Thread(target=race) for _ in range(racers)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)
        assert not any(thread.is_alive() for thread in threads)
        assert sorted(results, key=str) == [NOW + SKEW] + ["unauthorized"] * (racers - 1)
        assert [k for k in seen(env.db) if k != bs.FLOOR_KEY] == [row(world.observer, said(7), 0)[0]]


def test_h2_an_identical_request_during_the_first_reply_is_a_replay_not_busy(tmp_path, world, observerKey):
    with serving(tmp_path, world, observerKey) as env:
        signed = bw.pageRequest(sender=observerKey.aid, sign=observerKey.sign, dst=env.aid, epoch=EPOCH,
                                checkpoint=env.pub.checkpoint, cursor=br.startCursor(env.pub.checkpoint),
                                dt=env.clocks.utc, nonce=Noncer().qb64)
        headers = [("HOST", "127.0.0.1:5700"), ("CONTENT-TYPE", "application/cesr"),
                   ("CONTENT-LENGTH", str(len(signed.body))), ("CESR-ATTACHMENT", signed.attachment.decode()),
                   ("CESR-DESTINATION", env.aid)]

        def send():
            return env.service.handle(method="POST", path="/bulk/page", query="", headers=headers, body=signed.body)
        first = send()
        assert first.status == 200 and len(env.service.authority._issued) == 1
        second = send()                                                   # while the first is still unwritten
        assert (second.status, second.body, second.stream) == (403, b"", None)
        assert len(env.service.authority._issued) == 1
        assert len(drain(first)) == first.length and env.service.authority._issued == {}
        third = send()                                                    # and after it completed
        assert third.status == 403 and env.diagnostics == []


@pytest.mark.parametrize("bad", ["short-row", "short-floor", "regressed-floor", "floor-ahead-of-clock"])
def test_h2_state_changed_behind_the_handle_fails_closed_in_sweep_and_admit(tmp_path, world, bad):
    with replaying(tmp_path, world, rows=[row(world.observer, said(1), NOW - 5)]) as env:
        with env.db.env.begin(write=True) as txn:
            handle = env.db.env.open_db(bs.SEEN_TABLE, txn=txn, create=False)
            if bad == "short-row":
                txn.put(row(world.observer, said(2), 0)[0], b"\x00" * 7, db=handle)
            elif bad == "short-floor":
                txn.put(bs.FLOOR_KEY, b"\x00" * 7, db=handle)
            elif bad == "regressed-floor":
                txn.put(bs.FLOOR_KEY, (NOW - 2).to_bytes(8, "big"), db=handle)
            else:
                txn.put(bs.FLOOR_KEY, (NOW + 1).to_bytes(8, "big"), db=handle)
        assert reason(env.replay.sweep) == "store-invalid"
        if bad != "short-row":
            assert reason(lambda: admit(env, world.observer, said(3))) == "store-invalid"
