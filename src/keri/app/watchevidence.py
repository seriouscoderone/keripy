# -*- encoding: utf-8 -*-
"""
keri.app.watchevidence module

W1 standalone watcher, Section V of docs/decisions/work-packets/P7-W1-watcher.md:
bounded witness evidence acquisition, verification, the durable conflict
latch and private remote acceptance of the next eligible event.

Evidence comes only from the declared witnesses of an enrolled subject O, at
their pinned literal loopback HTTP ports, through the existing witness query
``GET /query?typ=kel&pre=O`` with no sn and never its TEL branch. Each fetch
owns one nonblocking HIO TCP client that never reconnects; the engine drives
every client from the watcher's EvidenceDoer and closes each one explicitly.
A response counts only as exactly one complete ``200`` ``application/cesr``
body of one bounded decimal Content-Length, identity encoded. Budgets are
metered before buffering, parsing and crypto.

First scope: a preverified V2 transferable O (one key, threshold one, fixed
witness list, positive threshold, ordinary inception). Only the pinned
inception and sequential interaction events are observed; a rotation or any
other event pauses the subject without skipping across it.

Rows in the policy reservation ``w1.``:

    event:O:sn:said     {first_dt,raw,sigers,sources,wigers} one signed candidate
    conflict:O          {dt,left,right,sn} the durable latch naming both SAIDs
    pending:O           {said,sn} a transition into the local KEL in progress

A second distinct controller-signed candidate at (O, sn) latches ``conflict:O``
atomically with both candidates and stops collection for O for good; nothing
is erased, expired or chosen. A round advances only when every declared
witness returns the same valid chain, each event meets the witness threshold
by distinct verified indices and the subject is still enrolled under the same
generation. Each next event is then precommitted with ``pending:O``, fed to a
private remote non-lax Kevery whose cues are discarded (a witness cue
aborts), verified in the KEL tables and settled. A remaining pending marker
or an inconsistency quarantines O for offline review. Freshness is in memory
only: restart invalidates it.

No receipt, TEL, mailbox, OOBI resolution, query cue or CLI path is used.
"""
import errno
import socket
import re
from collections import deque, namedtuple

from hio.core.tcp import clienting
from hio.help import decking

from ..kering import Ilks, Kinds, Version
from ..core import Kevery, Parser, SerderKERI, Siger, Tholder, Verfer
from . import watchserving as ws

# Limits (P7-W1 Limits table), inclusive.
RoundsMax = 2                    # active rounds, so 2 clients globally and 1 per subject
ClientTime = 8.0                 # seconds per client
RoundTime = 60.0                 # seconds per round once scheduled
Backoff = 30.0                   # seconds after a failed round
Renew = 60.0                     # seconds after a completed round
FreshAge = 90.0                  # maximum usable age of a round's result
HistoryMax = 64                  # events per subject including inception
FrameMax = 8192                  # bytes per event frame
SourceMax = 512 * 1024           # body bytes per source
HeadMax = 8192                   # response head bytes
ReadPerTick = 8192               # bytes read per client per tick
ControllerSigsMax = 1
WitnessSigsMax = 4
SubjectDataMax = 2 * 1024 * 1024
GlobalDataMax = 4 * 1024 * 1024

Observation = namedtuple("Observation", "generation sn said end")
Conflict = namedtuple("Conflict", "sn left right witnessed")

_Status = re.compile(rb"\AHTTP/1\.[01] ([0-9]{3})(?: [\x20-\x7e]*)?\Z")
_Field = re.compile(rb"\A([!#$%&'*+.^_`|~0-9A-Za-z-]+):[ \t]*([\x21-\x7e](?:[\x20-\x7e]*[\x21-\x7e])?)?[ \t]*\Z")
_Length = re.compile(rb"\A[0-9]{1,7}\Z")
_Single = (b"content-type", b"content-length", b"content-encoding", b"transfer-encoding")
_Sn = re.compile(r"\A[1-9][0-9]{0,8}\Z")
_Groups = ("sigers", "wigers", "frcs")
_Pending = ("connect", "send", "head", "body")


class _SourceError(Exception):
    """One source proves nothing."""


class _Unsupported(Exception):
    """An event outside the first observation scope."""


def _canonicalTime(text):
    """True for a UTC instant in exactly the form the service writes it."""
    try:
        return type(text) is str and ws._iso(ws._micros(text)) == text
    except (ValueError, OverflowError):
        return False


def _parseFrame(buf):
    """Parses one framed message from at most FrameMax bytes. Returns the
    parse dom and the bytes it consumed."""
    ims = bytearray(buf)
    try:
        dom = Parser(version=Version).parseOneBare(ims=ims, framed=True, processive=False)
    except Exception:
        raise _SourceError("bad framing") from None
    return dom, len(buf) - len(ims)


class WitnessClient(clienting.Client):
    """One nonblocking HIO TCP client to one pinned witness port. It never
    reconnects: a refused or failed connect fails the fetch. H-26: hio's
    send re-raises EPIPE, so every OSError from connect, send or receive marks
    the client failed here instead of escaping the tick."""

    def __init__(self, *, port):
        super().__init__(ha=("127.0.0.1", port), bs=ReadPerTick, reconnectable=False, tymeout=0.0)
        self.failed = False

    def accept(self):
        """One nonblocking connect step. A pending socket error (a refusal)
        fails at once; success counts only with a connected peer."""
        try:
            if self.cs.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR):
                self.failed = True
                return False
            result = self.cs.connect_ex(self.ha)
            if result in (0, errno.EISCONN):
                self.cs.getpeername()
        except OSError:
            self.failed = True
            return False
        if result in (0, errno.EISCONN):
            self.ca = self.cs.getsockname()
            self.accepted = True
            self.cutoff = False
            return True
        if result not in (errno.EINPROGRESS, errno.EALREADY, errno.EWOULDBLOCK, errno.EINTR):
            self.failed = True
        return False

    def _send(self, data):
        return self.cs.send(data)

    def send(self, data):
        try:
            return self._send(data)
        except (BlockingIOError, InterruptedError):
            return 0
        except OSError:
            self.failed = self.cutoff = True
            return 0

    def receive(self):
        try:
            data = self.cs.recv(self.bs)
        except (BlockingIOError, InterruptedError):
            return None
        except OSError:
            self.failed = self.cutoff = True
            return b""
        if not data:
            self.cutoff = True
        return data


class _Fetch:
    """One GET of one subject's history from one declared witness."""

    def __init__(self, oid, witness, now):
        self.witness = witness
        self.request = (f"GET /query?typ=kel&pre={oid} HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{witness.port}\r\n"
                        f"Accept: application/cesr\r\n"
                        f"Connection: close\r\n\r\n").encode("ascii")
        self.deadline = now + ClientTime
        self.sent = 0
        self.buf = bytearray()
        self.body = None
        self.start = None
        self.length = None
        self.state = "connect"
        self.reason = None
        self.client = WitnessClient(port=witness.port)
        try:
            self.client.open()
        except OSError:
            self.fail("connect")

    def close(self):
        if self.client is not None:
            client, self.client = self.client, None
            client.close()

    def fail(self, reason):
        self.close()
        self.state, self.reason = "failed", reason

    def step(self, now, reserve):
        """Advances by at most one connect attempt, one send and one read of
        at most ReadPerTick bytes. reserve(length) admits the declared body."""
        if self.state not in _Pending:
            return
        if now > self.deadline:
            return self.fail("deadline")
        c = self.client
        if self.state == "connect":
            if not c.accept():
                return self.fail("connect") if c.failed else None
            self.state = "send"
        if self.state == "send":
            self.sent += c.send(self.request[self.sent:])
            if c.failed:
                return self.fail("send")
            if self.sent < len(self.request):
                return
            self.state = "head"
        data = c.receive()
        if data is None:
            return
        if not data:
            return self.fail("closed")            # closed or failed before a complete response
        self.buf.extend(data)
        if self.state == "head":
            end = self.buf.find(b"\r\n\r\n")
            region = bytes(self.buf if end < 0 else self.buf[:end])
            loose = region.replace(b"\r\n", b"")
            if b"\n" in loose or b"\r" in loose[:-1]:
                return self.fail("framing")
            if end + 4 > HeadMax or (end < 0 and len(self.buf) > HeadMax + 4):
                return self.fail("head size")
            if end < 0:
                return
            reason = self._head(bytes(self.buf[:end]))
            if reason is not None:
                return self.fail(reason)
            if not reserve(self.length):
                return self.fail("capacity")
            del self.buf[:end + 4]
            self.state = "body"
        if len(self.buf) > self.length:
            return self.fail("extra bytes")
        if len(self.buf) == self.length:
            self.body = bytes(self.buf)
            self.buf = bytearray()
            self.close()
            self.state = "done"

    def _head(self, head):
        """None for a head inside the contract, else why not."""
        lines = head.split(b"\r\n")
        m = _Status.match(lines[0])
        if m is None or m.group(1) != b"200":
            return "status"
        seen = {}
        for line in lines[1:]:
            f = _Field.match(line)
            if f is None:
                return "field"
            name = f.group(1).lower()
            if name in seen and name in _Single:
                return "duplicate"
            seen[name] = f.group(2) or b""
        if b"transfer-encoding" in seen or seen.get(b"content-encoding", b"identity").lower() != b"identity":
            return "encoding"
        if seen.get(b"content-type", b"").lower() != b"application/cesr":
            return "media"
        length = seen.get(b"content-length")
        if length is None or not _Length.match(length) or not 0 < int(length) <= SourceMax:
            return "length"
        self.length = int(length)
        return None


class _Source:
    """One witness's complete response, verified one event per unit of work."""

    def __init__(self, aid, body):
        self.aid, self.body = aid, body
        self.off = 0
        self.events = []             # (serder, sigers, wigers) each verified
        self.prior = None
        self.done = False
        self.paused = False


class _Round:
    def __init__(self, sub, now):
        self.sub = sub
        self.generation = sub.generation
        self.witnesses = deque(sub.spec.witnesses)
        self.deadline = now + RoundTime
        self.fetch = None
        self.sources = []
        self.queue = deque()         # sources waiting for verification work
        self.cands = {}              # sn -> {said: [serder, {idx: siger}, {idx: wiger}, set(sources)]}
        self.advance = None          # verified events to accept, in order
        self.reserved = 0
        self.closed = False

    def close(self):
        if self.fetch is not None:
            self.fetch.close()
            self.fetch = None
        self.closed = True


class _Subject:
    def __init__(self, spec):
        self.spec = spec
        self.oid = spec.oid
        self.generation = None
        self.status = "idle"
        self.due = None
        self.observation = None
        self.round = None
        self.cause = None


class EvidenceEngine:
    """Section V for one WatchService. recur() is one tick: it reconciles
    enrollment, schedules rounds FIFO, advances each active client by one
    bounded step and does at most one unit of event work globally.

    Integrity failures fault the service (its doers then end the graph);
    ordinary witness failures only fail the round.

    Parameters:
        service (WatchService): the provisioned service; its binding, store,
            clocks, enrollment and evidence commit are used"""

    def __init__(self, *, service):
        self.service = service
        self.db = service.db
        self.binding = service.binding
        self.subjects = {s.oid: _Subject(s) for s in self.binding.subjects}
        self.queue = deque()
        self.active = []
        self.data = 0
        self.rounds = 0
        self.turn = 0
        self.pinned = {}
        for s in self.binding.subjects:
            icp = self.db.evts.get(keys=(s.oid, s.inception_said))
            if icp is None:
                raise ws.WatcherPolicyError("subject inception missing")
            self.pinned[s.oid] = (icp, [Verfer(qb64=k) for k in icp.ked["k"]], Tholder(sith=icp.ked["kt"]),
                                  list(icp.ked["b"]), int(icp.ked["bt"], 16))
        self.rows = {}               # oid -> {sn: {said: doc}}
        self.conflicts = {}          # oid -> conflict document
        self._load(service.evidenceRows)

    # --- retained evidence ------------------------------------------------------------

    def _load(self, items):
        """Validates every retained evidence row; refuses the store on anything
        it cannot account for. A pending marker or an event row the accepted
        KEL does not hold quarantines its subject."""
        conflicts, pendings = {}, {}
        for key, raw in items:
            kind, oid, rest = self._parseKey(key)
            doc = ws._strictJson(raw, ws.RowMax)
            if ws._canonical(doc) != raw:
                raise ws.WatcherPolicyError("evidence row not canonical")
            if kind == "event":
                sn, said = rest
                self._checkRow(oid, sn, said, doc)
                slot = self.rows.setdefault(oid, {}).setdefault(sn, {})
                slot[said] = doc
                if len(slot) > 2:
                    raise ws.WatcherPolicyError("third candidate")
            elif kind == "conflict":
                ws._keys(doc, ("dt", "left", "right", "sn"))
                try:
                    ws._int(doc["sn"], 1, HistoryMax - 1)
                    valid = (_canonicalTime(doc["dt"])
                             and ws._str(doc["left"], ws._Qb64) != ws._str(doc["right"], ws._Qb64))
                except ws.WatcherPolicyError:
                    valid = False
                if not valid:
                    raise ws.WatcherPolicyError("invalid conflict")
                conflicts[oid] = doc
            else:
                ws._keys(doc, ("said", "sn"))
                ws._int(doc["sn"], 1, HistoryMax - 1)
                ws._str(doc["said"], ws._Qb64)
                pendings[oid] = doc
        for oid, sub in self.subjects.items():
            slots = self.rows.get(oid, {})
            c = conflicts.get(oid)
            if c is not None:
                if set(slots.get(c["sn"], {})) != {c["left"], c["right"]}:
                    raise ws.WatcherPolicyError("conflict does not name its candidates")
                sub.status, sub.cause = "conflict", "conflict"
                self.conflicts[oid] = c
            pairs = [sn for sn, slot in slots.items() if len(slot) > 1]
            if pairs and (c is None or pairs != [c["sn"]]):
                raise ws.WatcherPolicyError("two candidates without a conflict latch")
            p = pendings.get(oid)
            if p is not None:
                if p["said"] not in slots.get(p["sn"], {}):
                    raise ws.WatcherPolicyError("pending marker without its event")
                sub.status, sub.cause = "quarantined", "quarantine:pending"
            elif c is None:
                kever = self.db.kevers.get(oid)
                for sn, slot in slots.items():
                    for said in slot:
                        if kever is None or sn > kever.sn or self.db.kels.getLast(keys=oid, on=sn) != said:
                            sub.status, sub.cause = "quarantined", "quarantine:unaccepted row"

    def _parseKey(self, key):
        try:
            parts = key.decode("ascii").split(":")
        except UnicodeError:
            raise ws.WatcherPolicyError("unrecognized row") from None
        if parts[0] == "event" and len(parts) == 4 and _Sn.match(parts[2]) and ws._Qb64.match(parts[3]):
            rest = (int(parts[2]), parts[3])
        elif parts[0] in ("conflict", "pending") and len(parts) == 2:
            rest = None
        else:
            raise ws.WatcherPolicyError("unrecognized row")
        if parts[1] not in self.subjects:
            raise ws.WatcherPolicyError("unrecognized row")
        return parts[0], parts[1], rest

    def _checkRow(self, oid, sn, said, doc):
        ws._keys(doc, ("first_dt", "raw", "sigers", "sources", "wigers"))
        if not _canonicalTime(doc["first_dt"]) or sn >= HistoryMax:
            raise ws.WatcherPolicyError("invalid event row")
        raw = ws._unb64(doc["raw"])
        try:
            serder = SerderKERI(raw=raw)
        except Exception:
            raise ws.WatcherPolicyError("invalid event row") from None
        if (serder.raw != raw or serder.pvrsn.major != 2 or serder.kind != Kinds.json or serder.pre != oid
                or serder.sn != sn or serder.said != said or serder.ilk != Ilks.ixn):
            raise ws.WatcherPolicyError("invalid event row")
        icp, verfers, tholder, wits, toad = self.pinned[oid]
        sigers = self._sigs(doc["sigers"], verfers, raw)
        if not sigers or not tholder.satisfy([s.index for s in sigers]):
            raise ws.WatcherPolicyError("event row signatures invalid")
        self._sigs(doc["wigers"], [Verfer(qb64=w) for w in wits], raw)
        sources = doc["sources"]
        if (not isinstance(sources, list) or sources != sorted(set(sources))
                or not all(isinstance(x, str) and x in wits for x in sources)):
            raise ws.WatcherPolicyError("invalid event sources")

    @staticmethod
    def _sigs(texts, verfers, raw):
        if not isinstance(texts, list):
            raise ws.WatcherPolicyError("invalid signatures")
        out, last = [], -1
        for text in texts:
            try:
                siger = Siger(qb64=ws._str(text))
            except ws.WatcherPolicyError:
                raise
            except Exception:
                raise ws.WatcherPolicyError("invalid signatures") from None
            if (siger.qb64 != text or not last < siger.index < len(verfers)
                    or not verfers[siger.index].verify(siger.raw, raw)):
                raise ws.WatcherPolicyError("invalid signatures")
            last = siger.index
            out.append(siger)
        return out

    # --- public -------------------------------------------------------------------------

    def status(self, oid):
        """idle, queued, fetching, verifying, fresh, failed, capacity, paused,
        conflict or quarantined."""
        return self.subjects[oid].status

    def conflicted(self, oid):
        return self.subjects[oid].status == "conflict"

    def cause(self, oid):
        """Why oid's last round ended other than fresh, or why it is held:
        fetch:<reason>, source:<reason>, round deadline, disagree, lagging,
        threshold, kel, capacity, paused:<ilk>, paused:witnesses, conflict,
        or quarantine:<reason>. None after a fresh round."""
        return self.subjects[oid].cause

    def conflict(self, oid):
        """The latched Conflict of oid or None. witnessed distinguishes two
        independently threshold-witnessed branches from a suspected conflict
        whose retained verified witness signatures fall short on either side."""
        c = self.conflicts.get(oid)
        if c is None:
            return None
        toad = self.pinned[oid][4]
        slot = self.rows[oid][c["sn"]]
        witnessed = all(len(slot[said]["wigers"]) >= toad for said in (c["left"], c["right"]))
        return Conflict(c["sn"], c["left"], c["right"], witnessed)

    def observation(self, oid):
        """The Observation of oid's last complete round under its current
        generation, if no failure, conflict or pause followed it and it is at
        most FreshAge old; otherwise None."""
        sub = self.subjects.get(oid)
        if sub is None or sub.status in ("conflict", "quarantined", "paused", "failed", "capacity"):
            return None
        obs = sub.observation
        if (obs is None or obs.generation != self.service.active(oid)
                or self.service.monotonic() - obs.end > FreshAge):
            return None
        return obs

    def clients(self, oid=None):
        """Open witness clients, of oid or of all subjects."""
        return sum(1 for r in self.active if (oid is None or r.sub.oid == oid)
                   and r.fetch is not None and r.fetch.client is not None)

    def close(self):
        """Cancels every round and closes every client."""
        for rnd in list(self.active):
            self._end(rnd)
        self.queue.clear()

    # --- one tick -----------------------------------------------------------------------

    def recur(self):
        if self.service.fault is not None:
            return self.close()
        try:
            now = self.service.monotonic()
            self._reconcile(now)
            self._schedule(now)
            for rnd in list(self.active):
                self._drive(rnd, now)
            self._work(now)
        except ws._Fault:
            self.service._faulted()
            self.close()

    def _reconcile(self, now):
        """Follows enrollment: a cut or a new generation cancels the subject's
        round and freshness; newly enrolled subjects queue in signed order."""
        enrolled = []
        for oid, sub in self.subjects.items():
            gen = self.service.active(oid)
            if gen != sub.generation:
                sub.generation = gen
                sub.observation = None
                if sub.round is not None:
                    self._end(sub.round)
                if oid in self.queue:
                    self.queue.remove(oid)
                if sub.status not in ("conflict", "quarantined"):
                    sub.cause = None
                    sub.status, sub.due = ("idle", None) if gen is None else ("queued", now)
                    if gen is not None:
                        enrolled.append((self.service.watches[oid][2], oid))
            elif (gen is not None and sub.round is None and oid not in self.queue
                  and sub.status in ("fresh", "failed", "capacity") and now >= sub.due):
                sub.status = "queued"
                self.queue.append(oid)
        self.queue.extend(oid for _, oid in sorted(enrolled))

    def _schedule(self, now):
        while self.queue and len(self.active) < RoundsMax:
            sub = self.subjects[self.queue.popleft()]
            rnd = _Round(sub, now)
            sub.round, sub.status = rnd, "fetching"
            self.active.append(rnd)
            self.rounds += 1

    def _drive(self, rnd, now):
        if now > rnd.deadline:
            return self._finish(rnd, "failed", "round deadline")
        if rnd.fetch is None:
            if not rnd.witnesses:
                return
            rnd.fetch = _Fetch(rnd.sub.oid, rnd.witnesses.popleft(), now)
        fetch = rnd.fetch
        fetch.step(now, lambda length: self._reserve(rnd, length))
        if fetch.state == "failed":
            return self._finish(rnd, "failed", f"fetch:{fetch.reason}")
        if fetch.state == "done":
            src = _Source(fetch.witness.aid, fetch.body)
            rnd.sources.append(src)
            rnd.queue.append(src)
            rnd.fetch = None
            if not rnd.witnesses:
                rnd.sub.status = "verifying"

    def _reserve(self, rnd, length):
        if (rnd.reserved + length > SubjectDataMax or self.data + length > GlobalDataMax):
            return False
        rnd.reserved += length
        self.data += length
        return True

    def _end(self, rnd):
        rnd.close()
        if rnd in self.active:
            self.active.remove(rnd)
        self.data -= rnd.reserved
        rnd.reserved = 0
        if rnd.sub.round is rnd:
            rnd.sub.round = None

    def _finish(self, rnd, status, cause=None):
        sub = rnd.sub
        self._end(rnd)
        now = self.service.monotonic()
        sub.status, sub.cause = status, cause
        if status != "fresh":
            sub.observation = None
        sub.due = now + (Renew if status == "fresh" else Backoff)

    def _quarantine(self, sub, reason):
        if sub.round is not None:
            self._end(sub.round)
        sub.status, sub.observation, sub.cause = "quarantined", None, f"quarantine:{reason}"
        self._diagnose("watcher.evidence.quarantine")

    def _diagnose(self, code):
        try:
            self.service.diagnostic(code)
        except Exception:
            pass

    # --- event work: one unit per tick globally -----------------------------------------

    def _work(self, now):
        if not self.active:
            return
        for n in range(len(self.active)):
            rnd = self.active[(self.turn + n) % len(self.active)]
            if rnd.queue or rnd.advance is not None or (not rnd.witnesses and rnd.fetch is None):
                self.turn = (self.turn + n + 1) % max(len(self.active), 1)
                return self._unit(rnd, now)

    def _unit(self, rnd, now):
        if rnd.queue:
            src = rnd.queue[0]
            try:
                self._verifyNext(rnd, src)
            except _SourceError as ex:
                return self._finish(rnd, "failed", f"source:{ex}")
            except _Unsupported as ex:
                src.paused = str(ex)
            if src.done or src.paused:
                rnd.queue.popleft()
            return
        if rnd.advance is None:
            if rnd.witnesses or rnd.fetch is not None:
                return
            return self._adjudicate(rnd)
        if not rnd.advance:
            tip = rnd.tip
            rnd.sub.observation = Observation(rnd.generation, tip.sn, tip.said, now)
            return self._finish(rnd, "fresh")
        self._advance(rnd, rnd.advance.popleft())

    def _verifyNext(self, rnd, src):
        """Verifies the next event of one source; raises _SourceError when the
        source proves nothing and _Unsupported at an event outside scope."""
        if src.off >= len(src.body):
            if not src.events:
                raise _SourceError("empty")
            src.done = True
            return
        sn = len(src.events)
        if sn >= HistoryMax:
            raise _SourceError("history overflow")
        oid = rnd.sub.oid
        icp, verfers, tholder, wits, toad = self.pinned[oid]
        dom, used = _parseFrame(src.body[src.off:src.off + FrameMax])
        serder = dom.serder
        if (not isinstance(serder, SerderKERI) or serder.pvrsn.major != 2 or serder.kind != Kinds.json
                or serder.pre != oid or serder.sn != sn):
            raise _SourceError("unrelated event")
        for name, value in vars(dom).items():
            if isinstance(value, list) and value and name not in _Groups:
                raise _SourceError("attachment class")
        if (len(dom.frcs) > 1 or not 1 <= len(dom.sigers) <= ControllerSigsMax
                or len(dom.wigers) > WitnessSigsMax):
            raise _SourceError("attachment count")
        if sn == 0:
            if serder.raw != icp.raw or serder.said != icp.said:
                raise _SourceError("not the pinned inception")
        elif serder.ilk != Ilks.ixn:
            raise _Unsupported(serder.ilk)
        elif serder.ked.get("p") != src.prior:
            raise _SourceError("invalid prior")
        indices = set()
        for siger in dom.sigers:
            if (siger.index in indices or not siger.index < len(verfers)
                    or not verfers[siger.index].verify(siger.raw, serder.raw)):
                raise _SourceError("controller signature")
            indices.add(siger.index)
        if not tholder.satisfy(sorted(indices)):
            raise _SourceError("controller threshold")
        wigers, windices, bad = [], set(), False
        for wiger in dom.wigers:
            if (wiger.index in windices or not wiger.index < len(wits)
                    or not Verfer(qb64=wits[wiger.index]).verify(wiger.raw, serder.raw)):
                bad = True
                continue
            windices.add(wiger.index)
            wigers.append(wiger)
        if sn > 0:
            self._candidate(rnd, src, serder, list(dom.sigers), wigers)
            if rnd.closed:
                return
        if bad:
            raise _SourceError("witness signature")
        src.events.append((serder, list(dom.sigers), wigers))
        src.prior = serder.said
        src.off += used

    def _candidate(self, rnd, src, serder, sigers, wigers):
        """Compares a controller-valid candidate at (O, sn) with the accepted
        KEL, retained rows and this round's other sources before anything
        advances. A second distinct candidate latches the conflict."""
        oid, sn, said = rnd.sub.oid, serder.sn, serder.said
        known = []
        accepted = self.db.kels.getLast(keys=oid, on=sn)
        if accepted is not None:
            known.append(accepted)
        for other in list(self.rows.get(oid, {}).get(sn, {})) + list(rnd.cands.get(sn, {})):
            if other not in known:
                known.append(other)
        cand = rnd.cands.setdefault(sn, {}).setdefault(said, [serder, {}, {}, set()])
        cand[1].update({s.index: s for s in sigers})
        cand[2].update({w.index: w for w in wigers})
        cand[3].add(src.aid)
        if known and said not in known:
            self._latch(rnd, sn, known[0], said)

    def _evidence(self, rnd, sn, said):
        """The row document for one candidate, merged with any retained row."""
        oid = rnd.sub.oid
        retained = self.rows.get(oid, {}).get(sn, {}).get(said)
        cand = rnd.cands.get(sn, {}).get(said)
        if cand is None and retained is None:            # only the accepted KEL holds it
            serder = self.db.evts.get(keys=(oid, said))
            cand = [serder, {s.index: s for s in self.db.sigs.get(keys=(oid, said))},
                    {w.index: w for w in self.db.wigs.get(keys=(oid, said))}, set()]
        sigs, wigs, sources = {}, {}, set()
        raw = None
        if retained is not None:
            raw = ws._unb64(retained["raw"])
            sigs.update({Siger(qb64=t).index: t for t in retained["sigers"]})
            wigs.update({Siger(qb64=t).index: t for t in retained["wigers"]})
            sources.update(retained["sources"])
            first = retained["first_dt"]
        else:
            first = ws._iso(self.service._now())
        if cand is not None:
            raw = cand[0].raw
            sigs.update({i: s.qb64 for i, s in cand[1].items()})
            wigs.update({i: w.qb64 for i, w in cand[2].items()})
            sources.update(cand[3])
        return dict(first_dt=first, raw=ws._b64(raw), sigers=[sigs[i] for i in sorted(sigs)],
                    sources=sorted(sources), wigers=[wigs[i] for i in sorted(wigs)])

    @staticmethod
    def _key(kind, oid, sn=None, said=None):
        return (f"event:{oid}:{sn}:{said}" if kind == "event" else f"{kind}:{oid}").encode("ascii")

    def _latch(self, rnd, sn, left, right):
        """Writes both candidates and conflict:O in one transaction, which may
        use the reserve. Losing it faults the service."""
        sub = rnd.sub
        oid = sub.oid
        docs = {said: self._evidence(rnd, sn, said) for said in (left, right)}
        latch = dict(dt=ws._iso(self.service._now()), left=left, right=right, sn=sn)
        puts = [(self._key("event", oid, sn, said), ws._canonical(doc)) for said, doc in docs.items()]
        puts.append((self._key("conflict", oid), ws._canonical(latch)))
        try:
            done = self.service.commitEvidence(oid=oid, generation=rnd.generation, puts=puts, reserve=True)
        except ws._Refusal:
            raise ws._Fault("conflict latch lost") from None
        self._end(rnd)
        if not done:
            return
        self.rows.setdefault(oid, {}).setdefault(sn, {}).update(docs)
        self.conflicts[oid] = latch
        sub.status, sub.observation, sub.cause = "conflict", None, "conflict"
        self._diagnose("watcher.evidence.conflict")

    def _adjudicate(self, rnd):
        """All declared witnesses answered: advance only a complete common chain."""
        sub = rnd.sub
        paused = [src.paused for src in rnd.sources if src.paused]
        if paused:
            return self._finish(rnd, "paused", f"paused:{paused[0]}")
        chains = [[e[0].said for e in src.events] for src in rnd.sources]
        if not chains or any(c != chains[0] for c in chains):
            return self._finish(rnd, "failed", "disagree")
        icp, verfers, tholder, wits, toad = self.pinned[sub.oid]
        kever = self.db.kevers.get(sub.oid)
        tip = len(chains[0]) - 1
        if kever is None or list(kever.wits) != wits or kever.toader.num != toad:
            return self._finish(rnd, "paused", "paused:witnesses")   # the first scope keeps the inception's
        if tip < kever.sn:
            return self._finish(rnd, "failed", "lagging")
        merged = []
        for sn, said in enumerate(chains[0]):
            sigs, wigs, sources = {}, {}, set()
            for src in rnd.sources:
                serder, sigers, wigers = src.events[sn]
                sigs.update({s.index: s for s in sigers})
                wigs.update({w.index: w for w in wigers})
                sources.add(src.aid)
            if len(wigs) < toad:
                return self._finish(rnd, "failed", "threshold")
            if sn <= kever.sn and self.db.kels.getLast(keys=sub.oid, on=sn) != said:
                return self._finish(rnd, "failed", "kel")
            merged.append((rnd.sources[0].events[sn][0], [sigs[i] for i in sorted(sigs)],
                           [wigs[i] for i in sorted(wigs)], sources))
        rnd.tip = merged[-1][0]
        rnd.advance = deque(merged[kever.sn + 1:])

    def _advance(self, rnd, item):
        """Precommits pending:O with the verified event, feeds that event alone
        to a private remote non-lax Kevery, verifies acceptance and settles."""
        sub = rnd.sub
        oid = sub.oid
        serder, sigers, wigers, sources = item
        sn, said = serder.sn, serder.said
        cand = rnd.cands.setdefault(sn, {}).setdefault(said, [serder, {}, {}, set()])
        cand[1].update({s.index: s for s in sigers})
        cand[2].update({w.index: w for w in wigers})
        cand[3].update(sources)
        doc = self._evidence(rnd, sn, said)
        puts = [(self._key("event", oid, sn, said), ws._canonical(doc)),
                (self._key("pending", oid), ws._canonical(dict(said=said, sn=sn)))]
        try:
            done = self.service.commitEvidence(oid=oid, generation=rnd.generation, puts=puts)
        except ws._Refusal:
            return self._finish(rnd, "capacity", "capacity")
        if not done:
            return self._end(rnd)
        self.rows.setdefault(oid, {}).setdefault(sn, {})[said] = doc
        kvy = Kevery(db=self.db, lax=False, local=False, direct=False, cues=decking.Deck())
        try:
            kvy.processEvent(serder, sigers, wigers=wigers)
        except Exception:
            return self._quarantine(sub, "kevery")
        kinds = [cue.get("kin") for cue in kvy.cues]
        kvy.cues.clear()
        if "witness" in kinds:
            return self._quarantine(sub, "witness cue")
        if not self._accepted(oid, serder, sigers, wigers):
            return self._quarantine(sub, "acceptance")
        self._settle(oid)

    def _accepted(self, oid, serder, sigers, wigers):
        db, sn, said = self.db, serder.sn, serder.said
        kever = db.kevers.get(oid)
        evt = db.evts.get(keys=(oid, said))
        fn = db.fons.get(keys=(oid, said))
        return (kever is not None and kever.sn == sn and kever.serder.said == said
                and db.kels.getLast(keys=oid, on=sn) == said and evt is not None and evt.raw == serder.raw
                and {s.qb64 for s in sigers} <= {s.qb64 for s in db.sigs.get(keys=(oid, said))}
                and {w.qb64 for w in wigers} <= {w.qb64 for w in db.wigs.get(keys=(oid, said))}
                and fn is not None and db.fels.get(keys=oid, on=fn.num) == said
                and db.dtss.get(keys=(oid, said)) is not None)

    def _settle(self, oid):
        """Removes pending:O once the transition verified."""
        try:
            self.service.commitEvidence(oid=oid, generation=None, deletes=[self._key("pending", oid)],
                                        reserve=True)
        except ws._Refusal:
            raise ws._Fault("pending marker could not be settled") from None
