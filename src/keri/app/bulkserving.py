# -*- encoding: utf-8 -*-
"""
keri.app.bulkserving module

The hosted bulk registrar P's request plane (P8-CHO §H, W-135): durable
replay admission, the live grant authority of the verified publication and
the owned bounded HTTP servant for POST /bulk/page on IPv4 loopback.

One request per connection. P authenticates O's signed query with
keri.app.bulkwiring against its pinned peers, checks the epoch and the exact
pin, then serializes admission in one Baser write transaction on its
bulkseen. table (Replay) before any grant or cursor lookup. Only that
durable commit mints a grant (keri.acdc.bulkreading._LiveAuthority);
bulkreading.page computes the transition; P signs the reply with its own
nontransferable key through its Manager and streams it, rechecking the grant
before every fragment and releasing it after the last fragment or on abort.

Refusals are empty: 400 malformed, 413 oversize, 403 unauthorized or
replayed, 409 authenticated cursor or pin conflict, 503 busy or
unavailable. Integrity, clock or storage uncertainty latches a fault: later
requests get 503 and check() raises, which ends the node's graph. Nothing
here imports the CLI.
"""

import re
import time
from dataclasses import dataclass

import falcon
import lmdb
from hio.base import doing
from hio.core import http

from ..acdc import bulkpolicy as bp
from ..acdc import bulkreading as br
from ..core import Prefixer, Verfer
from ..db.basing import Baser
from . import bulkwiring as bw
from . import indirecting

__all__ = ["RegistrarError", "Replay", "RegistrarService", "RegistrarSink", "RegistrarDoer", "Reply",
           "setupRegistrar", "SEEN_TABLE", "FLOOR_KEY", "SEEN_ROWS", "SWEEP_ROWS"]

SEEN_TABLE = bp.SEEN_TABLE            # b"bulkseen."
FLOOR_KEY = bp.FLOOR_KEY              # b"floor"
SEEN_ROWS = bp.SEEN_ROWS              # 4096
SKEW_MICROS = br.SKEW_MICROS          # ±30 s inclusive
SWEEP_ROWS = 32                       # rows inspected per sweep step

_SEEN_ROW = bp._SEEN
_U64 = bp._FLOOR


def _micros(value):
    if type(value) is not int or not 0 <= value < 1 << 64:
        raise br.BulkReadError("store-invalid")
    return value


class Replay:
    """P's durable replay state: the bulkseen. table of the borrowed writable
    service Baser (P8-CHO §H "Replay").

    Construction validates the full bounded state: the floor, at most 4096
    well-formed rows with 8-byte values and no other key, the policy row
    (kept to recheck the epoch) and a clock not below the floor. The table is
    never created here. ``admit`` serializes one admission in one Baser write
    transaction and requires a durable commit; ``sweep`` deletes expired rows
    in bounded steps. Every refusal uses this module's fixed reasons:
    unauthorized (outside the window or a duplicate), busy (full) and
    store-invalid (malformed or rolled-back state, an uncertain write).
    """

    def __init__(self, db, *, clock):
        if not isinstance(db, Baser) or not db.opened or db.readonly or not callable(clock):
            raise br.BulkReadError("store-invalid")
        self.db, self.clock = db, clock
        self._after = b""                          # rolling sweep position
        self.uncertain = False                     # a write of unknown durability: refuse until restart
        try:
            with db.env.begin(write=False, buffers=True) as txn:
                seen = self._handle(txn)
                policy = db.env.open_db(br.POLICY_TABLE, txn=txn, create=False)
                raw = txn.get(br.POLICY_KEY, db=policy)
                self._policy = None if raw is None else bytes(raw)
                floor, count = None, 0
                with txn.cursor(db=seen) as cursor:
                    for key, value in cursor:
                        key = bytes(key)
                        if len(value) != _U64.size:
                            raise br.BulkReadError("store-invalid")
                        if key == FLOOR_KEY:
                            floor = _U64.unpack(bytes(value))[0]
                        elif _SEEN_ROW.fullmatch(key) and count < SEEN_ROWS:
                            count += 1
                        else:
                            raise br.BulkReadError("store-invalid")
        except lmdb.Error:
            raise br.BulkReadError("store-invalid") from None
        if floor is None or self._policy is None:
            raise br.BulkReadError("store-invalid")
        self.floor, self.count = floor, count
        self._now()

    def _handle(self, txn):
        try:
            handle = self.db.env.open_db(SEEN_TABLE, txn=txn, create=False)
        except lmdb.NotFoundError:
            raise br.BulkReadError("store-invalid") from None
        if any(handle.flags(txn).values()):
            raise br.BulkReadError("store-invalid")
        return handle

    def _now(self):
        """The current UTC microseconds, never below the persisted floor.
        Refuses once any write's durability is uncertain."""
        if self.uncertain:
            raise br.BulkReadError("store-invalid")
        try:
            now = self.clock()
        except Exception:
            raise br.BulkReadError("store-invalid") from None
        if _micros(now) < self.floor:
            raise br.BulkReadError("store-invalid")      # backward UTC: refuse until reliable
        return now

    def admit(self, *, epoch, observer, request, dt):
        """Record (epoch, observer, request) with expiry dt+30 s, advancing the
        floor to now, in one durable write transaction. Returns the expiry."""
        now = self._now()
        if _micros(dt) < now - SKEW_MICROS or dt > now + SKEW_MICROS:
            raise br.BulkReadError("unauthorized")
        if (type(epoch) is not str or not br._EPOCH.fullmatch(epoch) or not br._qb64(observer, Prefixer)
                or not br._qb64(request)):
            raise br.BulkReadError("unauthorized")
        key = b"r:%s:%s:%s" % (epoch.encode(), observer.encode(), request.encode())
        expiry = dt + SKEW_MICROS
        try:
            with self.db.env.begin(write=True) as txn:
                seen = self._handle(txn)
                policy = self.db.env.open_db(br.POLICY_TABLE, txn=txn, create=False)
                raw = txn.get(br.POLICY_KEY, db=policy)
                floor = txn.get(FLOOR_KEY, db=seen)
                if raw is None or bytes(raw) != self._policy or floor is None or len(floor) != _U64.size:
                    raise br.BulkReadError("store-invalid")
                floor = _U64.unpack(bytes(floor))[0]
                if floor < self.floor or now < floor:
                    raise br.BulkReadError("store-invalid")   # regressed state or a clock behind it
                if txn.stat(seen)["entries"] - 1 >= SEEN_ROWS:
                    raise br.BulkReadError("busy")            # never evict to make space
                if not txn.put(key, _U64.pack(expiry), db=seen, overwrite=False):
                    raise br.BulkReadError("unauthorized")    # a duplicate or a lost race
                txn.put(FLOOR_KEY, _U64.pack(now), db=seen)
            self.db.env.sync(True)
        except lmdb.Error:
            self.uncertain = True
            raise br.BulkReadError("store-invalid") from None
        self.floor = now
        self.count += 1
        return expiry

    def sweep(self):
        """Inspect at most 32 rows from the rolling position and delete those
        whose expiry is below now. Returns (inspected, deleted)."""
        now = self._now()
        inspected = deleted = 0
        try:
            with self.db.env.begin(write=True) as txn:
                seen = self._handle(txn)
                floor = txn.get(FLOOR_KEY, db=seen)
                if floor is None or len(floor) != _U64.size:
                    raise br.BulkReadError("store-invalid")
                floor = _U64.unpack(bytes(floor))[0]
                if floor < self.floor or now < floor:
                    raise br.BulkReadError("store-invalid")   # regressed state or a clock behind it
                with txn.cursor(db=seen) as cursor:
                    found = cursor.set_range(self._after) if self._after else cursor.first()
                    while found and inspected < SWEEP_ROWS:
                        key = bytes(cursor.key())
                        if key == self._after:
                            found = cursor.next()
                            continue
                        inspected += 1
                        self._after = key
                        value = bytes(cursor.value())
                        if len(value) != _U64.size or (key != FLOOR_KEY and not _SEEN_ROW.fullmatch(key)):
                            raise br.BulkReadError("store-invalid")
                        if key != FLOOR_KEY and _U64.unpack(value)[0] < now:
                            # delete moves to the next row; past the last row the
                            # cursor is unpositioned and its key is empty
                            found = cursor.delete() and cursor.key() != b""
                            deleted += 1
                            continue
                        found = cursor.next()
                    if not found:
                        self._after = b""                      # wrap around
            if deleted:
                self.db.env.sync(True)
        except lmdb.Error:
            self.uncertain = True
            raise br.BulkReadError("store-invalid") from None
        self.floor = floor
        self.count -= deleted
        return inspected, deleted




# ---------------------------------------------------------------- the request plane

PAGE_SECONDS = br.LIMITS["page_seconds"]       # from accept through the last byte
_FAULT = "registrar.policy.fault"
_UNHANDLED = "registrar.http.unhandled"
_STREAM = "registrar.stream.failed"


class RegistrarError(Exception):
    """The registrar service state is absent, unsafe or faulted. Fail closed.
    Messages carry no peer data."""


@dataclass(frozen=True)
class Reply:
    """One framework-free response: status, (name, value) headers, bytes
    body; a 200 carries instead a stream of exactly length body bytes."""
    status: int
    headers: tuple
    body: bytes
    stream: object = None
    length: int = 0


def _error(status):
    return Reply(status=status, headers=(), body=b"")


class _Refusal(Exception):
    def __init__(self, status):
        super().__init__(status)
        self.status = status


# bulkreading reasons -> HTTP status, after authentication
_STATUS = {"unauthorized": 403, "cursor-invalid": 409, "busy": 503, "closed": 503, "over-budget": 503,
           "cancelled": 503}


class RegistrarService:
    """The /bulk/page plane over one verified publication.

    Single threaded under the node's Doist. handle() answers one complete
    request with a Reply; a 200's stream writes the signed reply in
    fragments, each after the grant's recheck.

    Parameters:
        hby (Habery), hab (Hab): the admitted Habery and P's bound
            nontransferable habitat, whose Baser holds the bulk tables
        publication (Publication): openPublication's verified publication
        diagnostic (callable): sink for fixed codes
        clock (callable): UTC integer microseconds
        monotonic (callable): monotonic seconds
    """

    CheckTime = 0.25
    SweepTime = 1.0

    def __init__(self, *, hby, hab, publication, diagnostic, clock=None, monotonic=None):
        if not callable(diagnostic):
            raise TypeError("diagnostic must be callable")
        self.diagnostic = diagnostic
        self.clock = clock if clock is not None else _nowMicros
        self.monotonic = monotonic if monotonic is not None else time.monotonic
        if type(publication) is not br.Publication or publication.closed:
            raise RegistrarError("publication is not a verified open publication")
        policy = publication._policy
        aid = getattr(hab, "pre", None)
        if aid != policy["aid"] or hby.habs.get(aid) is not hab or Prefixer(qb64=aid).transferable:
            raise RegistrarError("hab is not the bound nontransferable service identifier")
        self.hby, self.hab, self.db, self.publication = hby, hab, hby.db, publication
        self.aid, self.epoch, self.peers = aid, policy["epoch"], tuple(policy["peers"])
        self.verfer = Verfer(qb64=aid)
        try:
            self.replay = Replay(hby.db, clock=self.clock)
            self.authority = br._LiveAuthority(publication, admit=self.replay.admit, clock=self.clock,
                                               monotonic=self.monotonic)
        except br.BulkReadError:
            raise RegistrarError("replay state or authority refused") from None
        self.budget = br.Budget(monotonic=self.monotonic)
        self.streams = []
        self.fault = None
        self.stopped = False
        self.checked = self.swept = None

    # -- policy ------------------------------------------------------------------

    def _faulted(self):
        if self.fault is None:
            self.fault = "policy"
            self.authority.stop()
            try:
                self.diagnostic(_FAULT)
            except Exception:
                pass

    def check(self):
        """Maintenance recheck: not faulted, the publication open and the
        clock not below the replay floor. Raises RegistrarError once faulted."""
        if self.fault is None and not self.stopped:
            try:
                self.replay._now()
                if self.publication.closed:
                    self._faulted()
            except br.BulkReadError:
                self._faulted()
        if self.fault is not None:
            raise RegistrarError("registrar service faulted")

    def maintain(self):
        """One bounded maintenance step: release streams past their page
        deadline, then at most one sweep step every SweepTime."""
        now = self.monotonic()
        for stream in list(self.streams):
            if now > stream.grant.deadline:
                stream.close()
        if self.fault is None and not self.stopped and self.replay.count and (
                self.swept is None or now - self.swept >= self.SweepTime):
            self.swept = now
            try:
                self.replay.sweep()
            except br.BulkReadError:
                self._faulted()

    def beginTick(self):
        """Per server tick hook of the bounded servant."""

    def stop(self):
        """Drain: refuse new work, retire every grant, discard unsent bytes."""
        self.stopped = True
        self.authority.stop()
        for stream in list(self.streams):
            stream.close()

    def _sign(self, raw):
        return self.hby.mgr.sign(ser=raw, verfers=[self.verfer], indexed=False)[0]

    # -- dispatch ----------------------------------------------------------------

    def handle(self, *, method, path, query, headers, body, protocol="HTTP/1.1"):
        """Answers one complete request. Returns Reply."""
        if self.fault is not None or self.stopped:
            return _error(503)
        try:
            return self._page(method, path, query, headers, body, protocol)
        except _Refusal as ex:
            return _error(ex.status)
        except bw.WireError as ex:
            return _error(ex.status)
        except Exception:
            self._faulted()
            return _error(503)

    def _page(self, method, path, query, headers, body, protocol):
        start = self.monotonic()
        if method != "POST" or path != bw.PAGE_PATH or query or protocol != "HTTP/1.1":
            raise _Refusal(400)
        if type(body) not in (bytes, bytearray):
            raise _Refusal(400)
        if len(body) > bw.REQUEST_MAX:
            raise _Refusal(413)
        attachment, dst = bw.checkRequestHeaders(headers, len(body))
        req = bw.verifyPageRequest(bytes(body), attachment, peers=self.peers, dst=self.aid)
        if dst != req.dst or req.epoch != self.epoch:
            raise _Refusal(403)
        if req.checkpoint != self.publication.checkpoint:
            raise _Refusal(409)
        try:
            grant = self.authority.commit(observer=req.sender, request=req.said, epoch=req.epoch,
                                          cursor=req.cursor, dt=req.dt, deadline=start + PAGE_SECONDS)
        except br.BulkReadError as ex:
            if ex.reason == "store-invalid":
                self._faulted()
                raise _Refusal(503) from None
            raise _Refusal(_STATUS.get(ex.reason, 503)) from None
        try:
            try:
                page = br.page(publication=self.publication, grant=grant, cursor=req.cursor, budget=self.budget)
            except br.BulkReadError as ex:
                if ex.reason not in _STATUS:
                    self._faulted()             # the verified publication no longer serves
                raise _Refusal(_STATUS.get(ex.reason, 503)) from None
            signed = bw.pageReply(sender=self.aid, sign=self._sign, dst=req.sender, request=req.said,
                                  epoch=req.epoch, checkpoint=page.checkpoint, priorCursor=page.priorCursor,
                                  batch=None if page.batch is None else br.encodeRecord(page.batch),
                                  nextCursor=page.nextCursor, done=page.done, dt=self.clock())
            stream = _PageStream(service=self, grant=grant, body=signed.body)
        except BaseException:
            self.authority.release(grant)
            raise
        self.streams.append(stream)
        return Reply(status=200, headers=(("Content-Type", bw.CESR),
                                          ("CESR-ATTACHMENT", signed.attachment.decode("ascii")),
                                          ("CESR-DESTINATION", req.sender)),
                     body=b"", stream=stream, length=len(signed.body))


def _nowMicros():
    return time.time_ns() // 1000


class _PageStream:
    """The body of one 200 page reply (R4 containment): yields fixed
    fragments, each only after the grant's recheck. A failed recheck or any
    error discards the unsent bytes and ends the stream, which never raises
    anything but StopIteration and is never resumed. The grant is released
    with the last fragment, on close or on failure."""

    Fragment = 16384

    def __init__(self, *, service, grant, body):
        self.service, self.grant, self.body = service, grant, body
        self.offset = 0
        self.ended = False

    def __iter__(self):
        return self

    def __next__(self):
        if self.ended:
            raise StopIteration
        try:
            if self.service.stopped or self.service.fault is not None:
                raise br.BulkReadError("closed")
            self.service.authority._still(self.grant, None)
            chunk = self.body[self.offset:self.offset + self.Fragment]
            self.offset += len(chunk)
        except Exception as ex:
            self.close()
            if not isinstance(ex, br.BulkReadError):
                _emit(self.service.diagnostic, _STREAM)
            raise StopIteration from None
        if self.offset >= len(self.body):
            self.close()                         # the last fragment is out: release
        return chunk

    def close(self):
        if not self.ended:
            self.ended = True
            self.body = b""
            try:
                self.service.authority.release(self.grant)
            finally:
                if self in self.service.streams:
                    self.service.streams.remove(self)


def _emit(diagnostic, code):
    try:
        diagnostic(code)
    except Exception:
        pass


class RegistrarSink:
    """Falcon sink adapting every request to RegistrarService.handle. The
    bounded servant has already refused duplicate headers and framing."""

    def __init__(self, service):
        self.service = service

    def __call__(self, req, rep, **kwa):
        body = req.bounded_stream.read() if req.method == "POST" else b""
        reply = self.service.handle(method=req.method, path=req.path, query=req.query_string,
                                    headers=list(req.headers.items()), body=body,
                                    protocol=req.env.get("SERVER_PROTOCOL"))
        rep.status = falcon.code_to_http_status(reply.status)
        for name, value in reply.headers:
            if name.lower() == "content-type":
                rep.content_type = value
            else:
                rep.set_header(name, value)
        if reply.stream is not None:
            rep.content_length = reply.length
            rep.stream = reply.stream
        else:
            rep.content_length = 0
            rep.data = b""


def _unhandled(diagnostic):
    """Falcon generic error handler: one fixed code and an empty 503."""

    def handler(req, rep, ex, params):
        _emit(diagnostic, _UNHANDLED)
        rep.status = falcon.HTTP_503
        rep.content_length = 0
        rep.data = b""
    return handler


def registrarApp(service, diagnostic):
    """A fresh Falcon app, CORS off, every path through RegistrarSink."""
    app = falcon.App(cors_enable=False)
    app.add_error_handler(Exception, _unhandled(diagnostic))
    app.add_sink(RegistrarSink(service), prefix="/")
    return app


# P8-CHO §H transport bounds for the bounded servant.
_P8Limits = indirecting._HttpLimits(
    clients=16, accepts=2, releases=2, read=16 * 1024, write=64 * 1024,
    receive=bw.HEAD_MAX + bw.REQUEST_MAX, input=PAGE_SECONDS, output=PAGE_SECONDS,
    queue=bw.PAGE_REPLY_MAX + bw.HEAD_MAX, line=1024, head=bw.HEAD_MAX, headers=bw.HEADERS_MAX,
    headerBytes=bw.HEAD_MAX, body=bw.REQUEST_MAX, attach=bw.ATTACH_MAX, oneShot=True)

# §H allows only 400/413/403/409/503: oversize heads and lines are 413, a
# stalled partial request is malformed.
_STATUS_MAP = {414: 413, 431: 413, 408: 400}


_CANONICAL = re.compile(rb"\A(?:0|[1-9][0-9]{0,8})\Z")


def _ambiguous(raw):
    """True when staged request bytes frame ambiguously (§H failure row): a
    bare CR or LF in the head, a folded line, any transfer coding, more than
    one or a noncanonical Content-Length, or a complete POST head without a
    length. Such a connection closes with no response at all."""
    end = raw.find(b"\r\n\r\n")
    region = raw if end < 0 else raw[:end]
    stripped = region.replace(b"\r\n", b"")
    if b"\n" in stripped or b"\r" in (stripped if end >= 0 else stripped[:-1]):
        return True
    lineEnd = region.find(b"\r\n")
    if lineEnd < 0:
        return False
    method = region[:lineEnd].split(b" ")[0]
    lengths, coded = [], False
    for line in region[lineEnd + 2:].split(b"\r\n") if len(region) > lineEnd + 2 else []:
        if line[:1] in (b" ", b"\t"):
            return True
        name, sep, value = line.partition(b":")
        key = name.rstrip(b" \t").lower()
        if key == b"transfer-encoding":
            coded = True
        elif key == b"content-length" and sep:
            lengths.append(value.strip(b" \t"))
    if coded or len(lengths) > 1 or (lengths and not _CANONICAL.match(lengths[0])):
        return True
    return end >= 0 and not lengths and method in (b"POST", b"PUT", b"PATCH")


class _P8Servant(indirecting._M1Servant):
    """The bounded M1 servant under _P8Limits, refusing before the parser
    with §H's statuses only: oversize heads and lines are an empty 413, a
    stalled partial request an empty 400 (no output has started), and
    ambiguous framing closes with no response, whether the M1 gate refused
    it or released it to the parser."""

    def _refuse(self, ix, conn, status):
        status = _STATUS_MAP.get(status, status)
        if status == 400 and _ambiguous(bytes(conn.stage)):
            self._close(conn)
            return
        super()._refuse(ix, conn, status)

    @staticmethod
    def _close(conn):
        conn.stage.clear()
        conn.closing = True

    def serviceReceivesAllIx(self):
        before = {ca: conn.released for ca, conn in self.conns.items()}
        super().serviceReceivesAllIx()
        for ca, conn in list(self.conns.items()):
            ix = self.ixes.get(ca)
            if ix is None or conn.released == before.get(ca, 0):
                continue
            if _ambiguous(bytes(ix.rxbs)):           # released this tick, before the parser sees it
                ix.rxbs.clear()
                self._close(conn)


def setupRegistrar(*, service, httpHost, httpPort, owner, diagnostic):
    """Assemble P's owned graph over a constructed RegistrarService: the
    contained HTTP doer of one bounded servant on the literal loopback host
    and bound port, and the maintenance doer. Every resource is registered
    with owner before use.

    Returns:
        doers (list): [contained HTTP doer, RegistrarDoer]"""
    if not callable(owner) or not callable(diagnostic):
        raise TypeError("owner and diagnostic must be callable")
    if type(service) is not RegistrarService:
        raise TypeError("service must be a RegistrarService")
    if type(httpHost) is not str or httpHost != "127.0.0.1":
        raise ValueError("registrar listens on 127.0.0.1 only")
    if type(httpPort) is not int or not 1 <= httpPort <= 65535:
        raise ValueError("httpPort out of range")
    app = registrarApp(service, diagnostic)
    servant = _P8Servant(ha=(httpHost, httpPort), eha=None, bs=_P8Limits.read, wl=None, tymeout=0.0,
                         limits=_P8Limits, monotonic=service.monotonic)
    indirecting._witnessRegister(owner, servant, servant.close)
    server = http.Server(host=httpHost, port=httpPort, app=app, servant=servant)
    indirecting._witnessRegister(owner, server, server.close)
    servant.reqs, servant.reps = server.reqs, server.reps
    servant.onTick = service.beginTick
    return [indirecting._ContainedServerDoer(server=server, diagnostic=diagnostic), RegistrarDoer(service)]


class RegistrarDoer(doing.Doer):
    """Maintenance for P's graph every tick: the recheck at most every
    CheckTime seconds (raising ends the graph), expired stream release and
    a bounded replay sweep. Exit drains the service."""

    def __init__(self, service, tock=0.0, **kwa):
        super().__init__(tock=tock, **kwa)
        self.service = service

    def recur(self, tyme):
        service = self.service
        now = service.monotonic()
        if service.checked is None or now - service.checked >= service.CheckTime or service.fault is not None:
            service.check()
            service.checked = now
        service.maintain()
        return False

    def exit(self):
        self.service.stop()
