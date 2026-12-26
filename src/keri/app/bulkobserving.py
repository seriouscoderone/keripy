# -*- encoding: utf-8 -*-
"""
keri.app.bulkobserving module

The hosted bulk observer O of P8-CHO §O (W-138): one registered non-daemon
sync worker that exclusively owns the mirror and its Baser, and a main-loop
plane that owns the Keeper, the listener, the reader replay and every
signature.

Main (the node's single HIO Doist) never reads the Baser, a Kever or the
mirror after the transfer. It services the worker's capacity-one signing
rendezvous before any reader work on every tick, builds the exact signed page
qry from frozen values itself, and answers POST /bulk/lookup only from the
current detached MirrorView through ``mirroring.lookup``.

The worker validates the committed prefix before anything else (a corrupt
prefix ends it with zero network), then at its start origin and every 300
monotonic seconds from it runs one ``mirroring.syncRound`` when idle, fetching
each page over one fixed loopback connection to P, and publishes the rebuilt
view, or a fault, through the capacity-one view slot.

The reader path never touches the Baser, the mirror, the worker, the
rendezvous or the schedule: lookups cannot cause, delay or shape any
outbound traffic (the release veto).

Nothing here imports the CLI.
"""

import math
import re
import secrets
import socket
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from types import MappingProxyType

import falcon
from hio.base import doing
from hio.core import http

from ..acdc import bulkreading as br
from ..acdc import mirroring as mr
from ..core import Noncer, Prefixer
from . import bulkwiring as bw
from . import indirecting
from .bulkserving import RegistrarSink, Reply, _P8Servant, _error

__all__ = ["ObserverError", "Policy", "ViewSlot", "Rendezvous", "ReaderReplay", "ObserverService",
           "SyncWorker", "ObserverDoer", "setupObserver", "ROUND_SECONDS", "SEEN_ROWS", "SWEEP_ROWS",
           "SKEW_MICROS", "STARTUP_SECONDS", "JOIN_SECONDS"]

ROUND_SECONDS = 300                       # one round at the origin and every 300 monotonic seconds
SKEW_MICROS = br.SKEW_MICROS              # ±30 s inclusive, as P's replay
SEEN_ROWS = 4096                          # reader replay cap, never evicting
SWEEP_ROWS = 32                           # rows inspected per sweep step
PAGE_SECONDS = br.LIMITS["page_seconds"]
STARTUP_SECONDS = br.LIMITS["rebuild_seconds"] * 2 + 10   # prefix proof and startup view, both bounded
JOIN_SECONDS = 10.0                       # drain's cooperative poll for the worker's end

_GENERATION = re.compile(r"[0-9a-f]{32}")
_CHALLENGE = re.compile(r"[0-9a-f]{64}")


class ObserverError(Exception):
    """A fixed refusal reason of the observer plane. Carries no peer data."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Policy:
    """The detached values frozen at startup, before the transfer."""
    aid: str                    # O, nontransferable
    epoch: str                  # the shared service policy epoch (pages)
    peer: str                   # P, nontransferable
    peerHttp: int               # P's loopback port
    pin: br.Checkpoint          # the trusted pin
    readers: tuple              # enrolled reader AIDs, sorted
    observation: mr.KelObservation   # the independent KEL observation; sync never renews it

    def __post_init__(self):
        try:
            ok = (all(type(a) is str and not Prefixer(qb64=a).transferable
                      for a in (self.aid, self.peer, *self.readers))
                  and type(self.epoch) is str and re.fullmatch(r"[0-9a-f]{32}", self.epoch) is not None
                  and type(self.peerHttp) is int and 1 <= self.peerHttp <= 65535
                  and type(self.pin) is br.Checkpoint and type(self.readers) is tuple
                  and 1 <= len(self.readers) <= br.LIMITS["peers"]
                  and list(self.readers) == sorted(set(self.readers))
                  and type(self.observation) is mr.KelObservation and self.observation.issuer == self.pin.issuer)
        except Exception:
            ok = False
        if not ok or self.aid == self.peer or self.aid in self.readers or self.peer in self.readers:
            raise ObserverError("policy-invalid")


# ---------------------------------------------------------------- the view slot

class ViewSlot:
    """Capacity one: the current detached MirrorView of this start.

    The worker replaces it whole under its own lock; a reader takes the
    reference with one atomic attribute read and never waits on the worker.
    """

    def __init__(self, generation):
        if type(generation) is not str or not _GENERATION.fullmatch(generation):
            raise ObserverError("generation-invalid")
        self.generation = generation
        self._lock = threading.Lock()
        self._view = None

    def publish(self, generation, view):
        if generation != self.generation or type(view) is not mr.MirrorView:
            raise ObserverError("view-invalid")
        with self._lock:
            self._view = view

    def current(self):
        return self._view


# ---------------------------------------------------------------- the signing rendezvous

class Rendezvous:
    """One capacity-one request/reply channel from the worker to main.

    The worker posts (generation, cursor) and waits, bounded by its deadline
    and a cancel Event; main serves at most the one pending request per call.
    A completion that arrives after the waiter gave up is discarded.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._slot = None              # [generation, cursor, Event, reply, error, live]
        self._closed = False

    def pending(self):
        slot = self._slot
        return slot is not None and slot[3] is None and slot[4] is None

    def request(self, generation, cursor, *, timeout, cancel):
        done = threading.Event()
        with self._lock:
            if self._closed or self._slot is not None:
                raise ObserverError("busy" if not self._closed else "cancelled")
            slot = [generation, cursor, done, None, None, True]
            self._slot = slot
        try:
            end = time.monotonic() + max(0.0, timeout)
            while not done.is_set():
                if cancel.is_set() or self._closed:
                    raise ObserverError("cancelled")
                remaining = end - time.monotonic()
                if remaining <= 0:
                    raise ObserverError("timeout")
                done.wait(min(remaining, 0.05))
            if slot[4] is not None:
                raise ObserverError(slot[4])
            if slot[3] is None:
                raise ObserverError("refused")
            return slot[3]
        finally:
            with self._lock:
                slot[5] = False
                if self._slot is slot:
                    self._slot = None

    def serve(self, build):
        """Main: build the reply for the one pending request. True when a
        request was taken."""
        with self._lock:
            slot = self._slot
            if slot is None or not slot[5] or slot[3] is not None or slot[4] is not None:
                return False
            generation, cursor = slot[0], slot[1]
        try:
            reply, error = build(generation, cursor), None
        except ObserverError as ex:
            reply, error = None, ex.reason
        except Exception:
            reply, error = None, "refused"
        with self._lock:
            if slot[5] and self._slot is slot:
                slot[3], slot[4] = reply, error
                slot[2].set()
        return True

    def cancel(self):
        """Drain: refuse every later request and wake the waiter."""
        with self._lock:
            self._closed = True
            slot = self._slot
            if slot is not None and slot[3] is None and slot[4] is None:
                slot[4] = "cancelled"          # a woken waiter refuses, never returns empty bytes
        if slot is not None:
            slot[2].set()


# ---------------------------------------------------------------- the reader replay

class ReaderReplay:
    """Loop-owned memory: (challenge, reader, request) admitted once within
    ±30 s of its own time, expiring at dt+30 s inclusive, never above 4096
    rows, swept in bounded steps. A clock below the floor refuses until it is
    reliable again."""

    def __init__(self, *, clock):
        if not callable(clock):
            raise ObserverError("clock-invalid")
        self.clock = clock
        self.rows = {}
        self.floor = self._read()
        self._after = None

    @property
    def count(self):
        return len(self.rows)

    def _read(self):
        try:
            now = self.clock()
        except Exception:
            raise ObserverError("rollback") from None
        if type(now) is not int or not 0 <= now < 1 << 64:
            raise ObserverError("rollback")
        return now

    def _now(self):
        now = self._read()
        if now < self.floor:
            raise ObserverError("rollback")
        return now

    def admit(self, *, challenge, reader, request, dt):
        now = self._now()
        if type(dt) is not int or dt < now - SKEW_MICROS or dt > now + SKEW_MICROS:
            raise ObserverError("unauthorized")
        key = (challenge, reader, request)
        if key in self.rows:
            raise ObserverError("unauthorized")
        if len(self.rows) >= SEEN_ROWS:
            raise ObserverError("busy")
        self.rows[key] = expiry = dt + SKEW_MICROS
        self.floor = now
        return expiry

    def sweep(self):
        """Inspect at most SWEEP_ROWS rows after the rolling position and
        delete those expired. Returns (inspected, deleted)."""
        now = self._now()
        keys = sorted(self.rows)
        start = 0
        if self._after is not None:
            start = next((i for i, k in enumerate(keys) if k > self._after), len(keys))
        chosen = keys[start:start + SWEEP_ROWS]
        deleted = 0
        for key in chosen:
            if self.rows[key] < now:
                del self.rows[key]
                deleted += 1
        self._after = chosen[-1] if chosen and start + SWEEP_ROWS < len(keys) else None
        return len(chosen), deleted


# ---------------------------------------------------------------- the main-loop plane

def _nowMicros():
    return time.time_ns() // 1000


class _Once:
    """A 200 body written once."""

    def __init__(self, body):
        self.body = body

    def __iter__(self):
        return self

    def __next__(self):
        body, self.body = self.body, None
        if body is None:
            raise StopIteration
        return body

    def close(self):
        self.body = None


def _pair(value):
    return None if value is None else [value[0], value[1]]


def _wire(result):
    """mirroring.LookupResult -> the closed wire result, in order."""
    return {
        "status": result.status,
        "checkpoint": None if result.checkpoint is None else bw._checkpointList(result.checkpoint),
        "verifiedThrough": _pair(result.verifiedThrough),
        "kelThrough": _pair(result.kelThrough),
        "ageSeconds": result.ageSeconds,
        "lagBatches": result.lagBatches,
        "eventSaid": result.eventSaid,
    }


_UNKNOWN = mr.LookupResult(status="unknown", checkpoint=None, verifiedThrough=None, kelThrough=None,
                           ageSeconds=None, lagBatches=None, eventSaid=None)
_STATUS = {"unauthorized": 403, "busy": 503, "rollback": 503}


class ObserverService:
    """O's main-loop plane: the reader exchange, the per-start challenge and
    page request signing for the worker. Single threaded under the Doist.

    Parameters:
        policy (Policy): frozen before the transfer
        sign (callable): raw -> Cigar with O's frozen key, on main only
        generation (str): this start's generation (32 hex)
        diagnostic (callable): sink for fixed codes
        clock (callable): UTC integer microseconds
        monotonic (callable): monotonic seconds
    """

    def __init__(self, *, policy, sign, generation, diagnostic, clock=None, monotonic=None):
        if type(policy) is not Policy or not callable(sign) or not callable(diagnostic):
            raise ObserverError("service-invalid")
        self.policy, self.aid = policy, policy.aid
        self._signer = sign
        self.diagnostic = diagnostic
        self.clock = clock if clock is not None else _nowMicros
        self.monotonic = monotonic if monotonic is not None else time.monotonic
        self.slot = ViewSlot(generation)
        self.generation = generation
        self.rendezvous = Rendezvous()
        self.replay = ReaderReplay(clock=self.clock)
        self.challenge = secrets.token_bytes(32).hex()
        self.stopped = False
        self.fault = None
        self.swept = None

    # -- the worker's signing rendezvous (main) --------------------------------

    def signPage(self, generation, cursor):
        """The exact signed /bulk/page qry for cursor, from frozen values only:
        fresh dt and nonce, P as destination. Refuses a stale generation, an
        untyped cursor or one outside the pin."""
        pin = self.policy.pin
        if self.stopped or generation != self.generation:
            raise ObserverError("generation-invalid")
        if (type(cursor) is not br.Cursor or cursor.masterRipSaid != pin.masterRipSaid or cursor.tuid != pin.tuid
                or type(cursor.afterMasterSn) is not int or not 0 <= cursor.afterMasterSn <= pin.lastMasterSn):
            raise ObserverError("cursor-invalid")
        try:
            return bw.pageRequest(sender=self.aid, sign=self._signer, dst=self.policy.peer,
                                  epoch=self.policy.epoch, checkpoint=pin, cursor=cursor, dt=self.clock(),
                                  nonce=Noncer().qb64)
        except bw.WireError:
            raise ObserverError("cursor-invalid") from None

    def serveRendezvous(self):
        """Main, first thing every tick: the one pending signing request."""
        return self.rendezvous.serve(self.signPage)

    # -- maintenance -----------------------------------------------------------

    def maintain(self):
        """One bounded replay sweep step at most every second."""
        now = self.monotonic()
        if self.stopped or not self.replay.count or (self.swept is not None and now - self.swept < 1.0):
            return
        self.swept = now
        try:
            self.replay.sweep()
        except ObserverError:
            pass                                   # a rolled-back clock: lookups refuse until reliable

    def stop(self):
        """Drain: retire the challenge first, then refuse every request and
        the signing rendezvous."""
        self.challenge = None
        self.stopped = True
        self.rendezvous.cancel()

    # -- the reader exchange ---------------------------------------------------

    def handle(self, *, method, path, query, headers, body, protocol="HTTP/1.1"):
        """Answers one complete request. Returns Reply."""
        if self.stopped or self.fault is not None or self.challenge is None:
            return _error(503)
        try:
            return self._lookup(method, path, query, headers, body, protocol)
        except ObserverError as ex:
            return _error(_STATUS.get(ex.reason, 503))
        except bw.WireError as ex:
            return _error(ex.status)
        except Exception:
            return _error(503)

    def _lookup(self, method, path, query, headers, body, protocol):
        if method != "POST" or path != bw.LOOKUP_PATH or query or protocol != "HTTP/1.1":
            raise bw.WireError(400)
        if type(body) not in (bytes, bytearray):
            raise bw.WireError(400)
        if len(body) > bw.REQUEST_MAX:
            raise bw.WireError(413)
        attachment, dst = bw.checkRequestHeaders(headers, len(body))
        req = bw.verifyLookupRequest(bytes(body), attachment, readers=self.policy.readers, dst=self.aid)
        challenge = self.challenge
        if dst != req.dst or challenge is None or req.epoch != challenge:
            raise ObserverError("unauthorized")
        self.replay.admit(challenge=challenge, reader=req.sender, request=req.said, dt=req.dt)
        view = self.slot.current()
        now = datetime.fromtimestamp(self.clock() / 1_000_000, tz=timezone.utc)
        result = _UNKNOWN if view is None else mr.lookup(view=view, registry=req.registry, sn=req.sn, now=now)
        signed = bw.lookupReply(sender=self.aid, sign=self._signer, dst=req.sender, request=req.said,
                                epoch=challenge, result=_wire(result), dt=self.clock())
        return Reply(status=200, headers=(("Content-Type", bw.CESR),
                                          ("CESR-ATTACHMENT", signed.attachment.decode("ascii")),
                                          ("CESR-DESTINATION", req.sender)),
                     body=b"", stream=_Once(signed.body), length=len(signed.body))


# ---------------------------------------------------------------- the sync worker

_HOST = "127.0.0.1"
_RECEIVE_MAX = bw.PAGE_REPLY_MAX + bw.HEAD_MAX + bw.CHUNK_OVERHEAD_MAX
_CONFLICT = frozenset({"conflict", "record-mismatch", "kel-duplicity"})
_CUSTODY = frozenset({"store-invalid", "store-handles", "store-role"})


class _Transport(Exception):
    """The page exchange did not complete: no connection, a stall, a refusal
    from P or cancellation. The committed prefix and the previous view stand."""


class _Unverified(Exception):
    """P's reply failed framing or verification."""


def _faultView(pin, fault):
    return mr.MirrorView(trusted=pin, complete=None, verifiedThrough=None, index=MappingProxyType({}),
                         fault=fault, kel=None, kelThrough=None, observedAt=None)


class SyncWorker(threading.Thread):
    """The one registered non-daemon worker owning O's Baser and mirror.

    ``begin`` starts it and waits for its generation-tagged acknowledgment:
    the issuer KEL and every committed row are proven and the startup view is
    published, with zero network; a corrupt prefix acknowledges its reason
    and ends the worker. Rounds then run at the start origin and every
    ROUND_SECONDS from it when idle, skipping missed ticks. ``halt`` (main,
    at drain) stops the schedule, cancels the rendezvous and shuts the owned
    socket down; the worker closes it and ends; ``finish`` polls completion
    and joins the finished thread.

    Parameters:
        service (ObserverService): main's plane; only its slot and
            rendezvous are used here
        db (Baser): the transferred service Baser, every transaction ended
        mirror (callable): () -> the opened _MirrorStore. The worker opens it
            on its own thread, owns it and closes it before it ends, so the
            mirror environment never meets main (W-138/Q1)
        monotonic (callable): seconds, for the schedule and every deadline
        wait (callable): timeout -> True when stopping (default: the stop Event)
        opener (callable): () -> an unconnected TCP socket (tests trace it)
    """

    def __init__(self, *, service, db, mirror, monotonic=None, wait=None, opener=None):
        super().__init__(name="keri-bulk-observer", daemon=False)
        if type(service) is not ObserverService or not callable(mirror):
            raise ObserverError("service-invalid")
        self.service, self.db, self.openMirror, self.mirror = service, db, mirror, None
        self.policy, self.generation = service.policy, service.generation
        self.monotonic = monotonic if monotonic is not None else time.monotonic
        self.stopping = threading.Event()
        self.wait = wait if wait is not None else self.stopping.wait
        self.opener = opener if opener is not None else (lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM))
        self.acked = threading.Event()
        self.ack = None                     # (generation, reason or None)
        self.done = threading.Event()
        self.rounds = 0
        self.lost = False                   # custody lost: the worker stopped on its own
        self.failed = False                 # an unexpected exception ended the worker
        self.unclean = False                # the worker's own mirror close failed: retain custody
        self._lock = threading.Lock()
        self._sock = None
        self._faulted = False
        self._end = 0.0

    # -- main side -----------------------------------------------------------

    def begin(self, timeout):
        """Start and wait for the acknowledgment. Returns None when the
        prefix is valid and the startup view is published, else a reason."""
        self.start()
        if not self.acked.wait(timeout):
            return "timeout"
        generation, reason = self.ack
        if generation != self.generation:
            return "generation-invalid"
        return reason

    def halt(self):
        """Main: stop the schedule, cancel the rendezvous and interrupt the
        owned socket. Never waits."""
        self.stopping.set()
        self.service.rendezvous.cancel()
        with self._lock:
            sock = self._sock
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def finish(self, bound):
        """Main: poll completion cooperatively up to bound seconds, then join
        the finished thread. True only when the worker has ended."""
        if self.ident is None:
            return True                      # never started
        end = time.monotonic() + bound
        while not self.done.wait(0.01):
            if time.monotonic() >= end:
                return False
        self.join(max(0.0, end - time.monotonic()) + 0.5)
        return not self.is_alive() and not self.unclean

    # -- worker side -----------------------------------------------------------

    def run(self):
        try:
            self._run()
        except BaseException:                 # noqa: BLE001 - reported through failed, never escapes
            self.failed = True
        finally:
            with self._lock:
                sock, self._sock = self._sock, None
            if sock is not None:
                sock.close()
            mirror, self.mirror = self.mirror, None
            if mirror is not None:
                try:
                    mirror.close()
                except Exception:                 # noqa: BLE001 - an ambiguous close is fatal
                    self.unclean = True
            if not self.acked.is_set():
                self.ack = (self.generation, "failed")
                self.acked.set()
            self.done.set()

    def _budget(self, monotonic=None):
        return br.Budget(monotonic=self.monotonic, cancelled=self.stopping.is_set)

    def _acknowledge(self, reason):
        self.ack = (self.generation, reason)
        self.acked.set()

    def _run(self):
        pin = self.policy.pin
        try:
            self.mirror = self.openMirror()
            if type(self.mirror) is not mr._MirrorStore or not self.mirror.opened or self.mirror.readonly:
                raise mr.MirrorError("store-invalid")
            mr.validatePrefix(baser=self.mirror, db=self.db, checkpoint=pin, budget=self._budget())
            view = mr.openView(baser=self.mirror, db=self.db, checkpoint=pin,
                               observation=self.policy.observation, budget=self._budget())
            self.service.slot.publish(self.generation, view)
        except (mr.MirrorError, ObserverError) as ex:
            self._acknowledge(ex.reason)
            return
        self._acknowledge(None)
        origin = self.monotonic()
        while not self.stopping.is_set():
            self._round()
            self.rounds += 1
            if self.lost or self.stopping.is_set():
                return
            now = self.monotonic()
            due = origin + (math.floor((now - origin) / ROUND_SECONDS) + 1) * ROUND_SECONDS   # skip missed ticks
            if self.wait(max(0.0, due - now)):
                return

    def _publish(self, view):
        self.service.slot.publish(self.generation, view)

    def _round(self):
        pin = self.policy.pin
        self._end = self.monotonic() + ROUND_SECONDS
        try:
            result = mr.syncRound(baser=self.mirror, db=self.db, checkpoint=pin, fetch=self._fetch,
                                  budget=self._budget())
        except _Transport:
            return                                       # the previous view stands, with its real age
        except _Unverified:
            self._faulted = True
            self._publish(_faultView(pin, "unknown"))
            return
        except mr.MirrorError as ex:
            if ex.reason == "cancelled" and self.stopping.is_set():
                return
            if ex.reason in _CUSTODY:
                self.lost = True                         # stop on lost custody
            self._faulted = True
            self._publish(_faultView(pin, "conflict" if ex.reason in _CONFLICT else "unknown"))
            return
        if result.changed or self._faulted:
            view = mr.openView(baser=self.mirror, db=self.db, checkpoint=pin,
                               observation=self.policy.observation, budget=self._budget())
            self._faulted = False
            self._publish(view)

    def _remaining(self, end):
        left = end - self.monotonic()
        if left <= 0 or self.stopping.is_set():
            raise _Transport("deadline")
        return left

    def _fetch(self, cursor):
        """One page over one fixed loopback connection to P: sign through main,
        connect, send, receive, decode and verify, each bounded by the
        remaining page and round time. No retry."""
        pol = self.policy
        end = min(self._end, self.monotonic() + PAGE_SECONDS)
        try:
            signed = self.service.rendezvous.request(self.generation, cursor, timeout=self._remaining(end),
                                                     cancel=self.stopping)
        except ObserverError:
            raise _Transport("signing") from None
        raw = bw.encodeRequest(signed, port=pol.peerHttp, path=bw.PAGE_PATH, dst=pol.peer)
        sock = self.opener()
        with self._lock:
            if self.stopping.is_set():
                sock.close()
                raise _Transport("cancelled")
            self._sock = sock
        buf = bytearray()
        try:
            sock.settimeout(self._remaining(end))
            sock.connect((_HOST, pol.peerHttp))
            view = memoryview(raw)
            while view:
                sock.settimeout(self._remaining(end))
                sent = sock.send(view)
                if sent <= 0:
                    raise _Transport("send")
                view = view[sent:]
            while True:
                sock.settimeout(self._remaining(end))
                chunk = sock.recv(65536)
                if not chunk:
                    break
                buf += chunk
                if len(buf) > _RECEIVE_MAX:
                    raise _Unverified("oversize")
        except OSError:
            raise _Transport("socket") from None
        finally:
            with self._lock:
                self._sock = None
            sock.close()
        self._remaining(end)
        line = bytes(buf[:buf.find(b"\r\n")]) if b"\r\n" in buf else b""
        status = bw._STATUS_LINE.fullmatch(line)
        if status is None:
            raise _Unverified("framing")
        if status.group(1) != b"200":
            raise _Transport("refused")                   # P refused: no data, the view ages
        try:
            got = bw.decodeResponse(bytes(buf), limit=bw.PAGE_REPLY_MAX)
            if got.dst != pol.aid:
                raise _Unverified("destination")
            reply = bw.verifyPageReply(got.body, got.attachment, sender=pol.peer, dst=pol.aid)
            if (reply.request != signed.said or reply.epoch != pol.epoch or reply.checkpoint != pol.pin
                    or reply.priorCursor != cursor):
                raise _Unverified("correlation")
            batch = None if reply.batch is None else br.decodeRecord(reply.batch)
        except (bw.WireError, br.BulkReadError):
            raise _Unverified("reply") from None
        self._remaining(end)
        return br.Page(checkpoint=pol.pin, priorCursor=cursor, batch=batch, nextCursor=reply.nextCursor,
                       done=reply.done)


# ---------------------------------------------------------------- the node graph

_UNHANDLED = "observer.http.unhandled"
_WORKER = "observer.worker.ended"

# P8-CHO §H transport bounds, sized for lookups: one request, one reply of at most 16 KiB.
_O8Limits = indirecting._HttpLimits(
    clients=16, accepts=2, releases=2, read=16 * 1024, write=16 * 1024,
    receive=bw.HEAD_MAX + bw.REQUEST_MAX, input=PAGE_SECONDS, output=PAGE_SECONDS,
    queue=bw.LOOKUP_REPLY_MAX + bw.HEAD_MAX, line=1024, head=bw.HEAD_MAX, headers=bw.HEADERS_MAX,
    headerBytes=bw.HEAD_MAX, body=bw.REQUEST_MAX, attach=bw.ATTACH_MAX, oneShot=True)


def _emit(diagnostic, code):
    try:
        diagnostic(code)
    except Exception:
        pass


def observerApp(service, diagnostic):
    """A fresh Falcon app, CORS off, every path through the service."""
    def unhandled(req, rep, ex, params):
        _emit(diagnostic, _UNHANDLED)
        rep.status = falcon.HTTP_503
        rep.content_length = 0
        rep.data = b""
    app = falcon.App(cors_enable=False)
    app.add_error_handler(Exception, unhandled)
    app.add_sink(RegistrarSink(service), prefix="/")
    return app


class ObserverDoer(doing.Doer):
    """Main's per-tick duty, ordered before the listener: the one pending
    signing request first, then liveness of the worker (a worker that ended
    on its own, through lost custody or failure, ends the graph), then a
    bounded reader replay sweep. Exit retires the challenge and halts the
    worker without waiting."""

    def __init__(self, service, worker, tock=0.0, **kwa):
        super().__init__(tock=tock, **kwa)
        self.service, self.worker = service, worker

    def recur(self, tyme):
        service = self.service
        service.serveRendezvous()
        if self.worker.done.is_set() and not service.stopped:
            service.fault = "worker"
            _emit(service.diagnostic, _WORKER)
            raise ObserverError("worker")
        service.maintain()
        return False

    def exit(self):
        self.service.stop()
        self.worker.halt()


def setupObserver(*, service, worker, httpHost, httpPort, owner, diagnostic):
    """Assemble O's owned graph over a constructed service and a begun
    worker: the observer doer, then the contained HTTP doer of one bounded
    servant on the literal loopback host and bound port. Every resource is
    registered with owner before use. The worker's own closer is the
    caller's.

    Returns:
        doers (list): [ObserverDoer, contained HTTP doer]"""
    if not callable(owner) or not callable(diagnostic):
        raise TypeError("owner and diagnostic must be callable")
    if type(service) is not ObserverService or type(worker) is not SyncWorker or worker.service is not service:
        raise TypeError("service and worker must belong together")
    if type(httpHost) is not str or httpHost != _HOST:
        raise ValueError("observer listens on 127.0.0.1 only")
    if type(httpPort) is not int or not 1 <= httpPort <= 65535:
        raise ValueError("httpPort out of range")
    app = observerApp(service, diagnostic)
    servant = _P8Servant(ha=(httpHost, httpPort), eha=None, bs=_O8Limits.read, wl=None, tymeout=0.0,
                         limits=_O8Limits, monotonic=service.monotonic)
    indirecting._witnessRegister(owner, servant, servant.close)
    server = http.Server(host=httpHost, port=httpPort, app=app, servant=servant)
    indirecting._witnessRegister(owner, server, server.close)
    servant.reqs, servant.reps = server.reqs, server.reps
    return [ObserverDoer(service, worker), indirecting._ContainedServerDoer(server=server, diagnostic=diagnostic)]
