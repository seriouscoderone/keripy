# -*- encoding: utf-8 -*-
"""
keri.app.watchclient module

W1 controller library client, Section Q of
docs/decisions/work-packets/P7-W1-watcher.md: the opt-in ``w1client.``
reservation in the controller's own Baser, the confirmed enrollment of a
selected watcher W for a watched O (setWatch) and the direct signed key state
observation of O by W (requestState). Adjudication of a round of these
observations is Adjudicator.adjudicateRound in keri.app.watching.

The reservation is the non-dupsort named database ``w1client.``; only
provisionClient creates it, offline, under the caller's exclusive custody:

    C:W:O       {confirmed,dt,grant_said,pending,port,said}: one selected tuple
    clock       {dt}: the persistent nondecreasing UTC floor

``port`` is W's pinned loopback controller port and ``grant_said`` C's pinned
(C, watcher, W) grant. ``pending`` and ``confirmed`` are the SAIDs of C's
last unconfirmed and last confirmed signed /watcher update; ``dt`` and
``said`` are the outer time and SAID of the last verified state reply, the
per-source replay floor. Values are strict canonical UTF-8 JSON as in w1.

Every exchange is one direct HTTP/1.1 request to 127.0.0.1 on the pinned port,
read under fixed bounds. Nothing here resolves OOBIs, writes knas, ksns, kdts
or any KEL, or routes a state reply through the generic reply path. Direct
loopback assumes a trusted local transport: a state reply signs an
observation without a request nonce, and provides no channel binding,
confidentiality or assurance of the world's latest tip. It imports no CLI
module.
"""
import json
import time
import types
from collections import namedtuple

import lmdb
from hio.base import doing
from hio.core.http.clienting import Requester
from hio.help import Hict

from ..kering import Roles, Schemes, Kinds, Version
from ..core import Parser, SerderKERI, Diger, Prefixer
from ..core.routing import Revery
from ..recording import KeyStateRecord, ObservedRecord
from ..help import helping
from .httping import createCESRRequest, CESR_CONTENT_TYPE, CESR_DESTINATION_HEADER
from . import watchserving as ws
from .watchevidence import WitnessClient, _Fetch, _Status, _Field, _Single

ClientDb = b"w1client."
ClockKey = b"clock"
MaxTuples = 32                    # selected tuples per controller Baser
MaxWatchers = 4                   # selected W per O
RoundTime = 5.0                   # seconds from dispatch to a complete exchange
ReplyMax = 32768                  # response body bytes
FreshAge = 5_000_000              # microseconds: the oldest acceptable outer reply time
Skew = ws.WatchService.Skew       # microseconds a reply may be ahead of this clock

_BindingKeys = ("controller", "grant_said", "port", "watched", "watcher")
_RowKeys = ("confirmed", "dt", "grant_said", "pending", "port", "said")
KsrKeys = ("vn", "i", "s", "p", "d", "f", "dt", "et", "kt", "k", "nt", "n", "bt", "b", "c", "ee", "di")
EeKeys = ("s", "d", "br", "ba")
Statuses = ("observed", "missing", "denied", "conflict", "unavailable")

# the clocks, replaceable by tests
_clock = ws._nowMicros
_monotonic = time.monotonic

SetWatchResult = namedtuple("SetWatchResult", "controller watcher watched said enabled status")
SetWatchResult.__doc__ = """Outcome of one setWatch: status confirmed, refused (W answered
other than 204), unavailable (no acknowledgement) or mismatch (local
acceptance failed). Only confirmed clears pending; every other outcome
leaves the tuple suspended until a fresh setWatch."""

StateResult = namedtuple("StateResult", "controller watcher watched add_said query_said deadline frame status")
StateResult.__doc__ = """Outcome of one requestState: frame holds the exact verified reply
bytes for status observed and is empty for missing, denied, conflict and
unavailable. Only results issued here can be adjudicated, each once."""


class WatcherClientError(Exception):
    """The controller's watcher client reservation or a request is unusable."""


# --- the reservation -----------------------------------------------------------------------

def _key(c, w, o):
    return f"{c}:{w}:{o}".encode("ascii")


def _decodeRow(raw):
    try:
        doc = ws._strictJson(raw, ws.RowMax)
        ws._keys(doc, _RowKeys)
    except ws.WatcherPolicyError:
        raise WatcherClientError("invalid client row") from None
    port = doc["port"]
    if (type(port) is not int or not 1 <= port <= 65535 or not _said(doc["grant_said"])
            or not all(doc[k] is None or _said(doc[k]) for k in ("confirmed", "pending", "said"))
            or not (doc["dt"] is None or _time(doc["dt"])) or (doc["dt"] is None) != (doc["said"] is None)
            or ws._canonical(doc) != raw):
        raise WatcherClientError("invalid client row")
    return doc


def _said(val):
    return type(val) is str and ws._Qb64.match(val) is not None


def _time(val):
    try:
        return type(val) is str and ws._iso(ws._micros(val)) == val
    except (ValueError, OverflowError):
        return False


def _decodeClock(raw):
    try:
        doc = ws._strictJson(raw, ws.RowMax)
        ws._keys(doc, ("dt",))
    except ws.WatcherPolicyError:
        raise WatcherClientError("invalid clock") from None
    if not _time(doc["dt"]) or ws._clockRaw(ws._micros(doc["dt"])) != raw:
        raise WatcherClientError("invalid clock")
    return ws._micros(doc["dt"])


def _tupleKey(key):
    try:
        parts = key.decode("ascii").split(":")
    except UnicodeError:
        raise WatcherClientError("unrecognized client row") from None
    if len(parts) != 3 or not all(ws._Qb64.match(p) for p in parts):
        raise WatcherClientError("unrecognized client row")
    return tuple(parts)


def _open(env, txn):
    try:
        return env.open_db(ClientDb, txn=txn, create=False)
    except lmdb.NotFoundError:
        raise WatcherClientError("not provisioned") from None


def readClient(db):
    """Every client row of db's reservation, validated: returns a dict
    (C, W, O) -> row. Raises WatcherClientError when it is absent, corrupt or
    over its limits."""
    rows, clock = {}, None
    try:
        with db.env.begin() as txn:
            cdb = _open(db.env, txn)
            for k, v in txn.cursor(db=cdb):
                k, v = bytes(k), bytes(v)
                if k == ClockKey:
                    clock = _decodeClock(v)
                else:
                    rows[_tupleKey(k)] = _decodeRow(v)
                if len(rows) > MaxTuples:
                    raise WatcherClientError("reservation exceeds its limits")
    except lmdb.Error:
        raise WatcherClientError("reservation unreadable") from None
    if clock is None or not rows:
        raise WatcherClientError("reservation incomplete")
    return rows


def _grant(db, c, w, grantSaid):
    try:
        ws.checkGrant(db, types.SimpleNamespace(controller=c, aid=w, grant_said=grantSaid))
    except ws.WatcherPolicyError as ex:
        raise WatcherClientError(str(ex)) from None


def _location(db, w, port):
    """W's own accepted controller end and exactly its pinned loopback location."""
    end = db.ends.get(keys=(w, Roles.controller, w))
    loc = db.locs.get(keys=(w, Schemes.http))
    if end is None or end.allowed is not True or end.enabled is False:
        raise WatcherClientError("watcher controller end not accepted")
    if loc is None or loc.url != f"http://127.0.0.1:{port}/":
        raise WatcherClientError("watcher location is not the pinned loopback port")


def provisionClient(*, db, bindings):
    """Offline provisioning of the controller's watcher selection, under the
    caller's exclusive custody of db.

    Each binding is exactly {controller, watcher, watched, port, grant_said}:
    C a local nontransferable identifier of db, W with its accepted
    controller end and exact loopback location on port, and C's accepted
    signed (C, watcher, W) grant pinned to grant_said. 1..32 distinct tuples,
    at most 4 W per O. In one write transaction refuses an existing
    w1client., w1. or m1policy. reservation or a full named database table,
    then creates w1client. with every row and the clock floor.

    Returns:
        rows (dict): (C, W, O) -> row as committed"""
    if not isinstance(bindings, (list, tuple)) or not 1 <= len(bindings) <= MaxTuples:
        raise WatcherClientError("1 to 32 bindings required")
    rows, perO = {}, {}
    for b in bindings:
        if not isinstance(b, dict) or tuple(sorted(b)) != _BindingKeys:
            raise WatcherClientError("binding fields")
        c, w, o, port, grant = (b[k] for k in ("controller", "watcher", "watched", "port", "grant_said"))
        if not (_said(c) and _said(w) and _said(o) and _said(grant)):
            raise WatcherClientError("binding identifiers")
        if type(port) is not int or not 1 <= port <= 65535:
            raise WatcherClientError("binding port")
        if (c, w, o) in rows or len({c, w, o}) != 3:
            raise WatcherClientError("duplicate or degenerate tuple")
        if c not in db.prefixes or Prefixer(qb64=c).transferable or db.kevers.get(w) is None:
            raise WatcherClientError("controller or watcher not established")
        _grant(db, c, w, grant)
        _location(db, w, port)
        perO[(c, o)] = perO.get((c, o), 0) + 1
        if perO[(c, o)] > MaxWatchers:
            raise WatcherClientError("more than 4 watchers for one watched identifier")
        rows[(c, w, o)] = dict(confirmed=None, dt=None, grant_said=grant, pending=None, port=port, said=None)
    env = db.env
    try:
        with env.begin(write=True) as txn:
            for name in (ClientDb, ws.PolicyDb, ws._M1PolicyDb):
                if ws._present(env, txn, name):
                    raise WatcherClientError("store already carries a service reservation")
            if sum(1 for _ in txn.cursor()) >= ws.MaxNamedDBs:
                raise WatcherClientError("no named database capacity")
            cdb = env.open_db(ClientDb, txn=txn, create=True)
            for (c, w, o), row in rows.items():
                txn.put(_key(c, w, o), ws._canonical(row), db=cdb, overwrite=False)
            txn.put(ClockKey, ws._clockRaw(_clock()), db=cdb, overwrite=False)
    except lmdb.Error:
        raise WatcherClientError("reservation not created") from None
    if readClient(db) != rows:
        raise WatcherClientError("reservation not committed")
    return rows


def _update(db, c, w, o, change):
    """Applies change(row) -> row to one tuple and advances the clock floor,
    in one write transaction. change raises to write nothing."""
    now = _clock()
    try:
        with db.env.begin(write=True) as txn:
            cdb = _open(db.env, txn)
            raw = txn.get(ClockKey, db=cdb)
            if raw is None or now < _decodeClock(bytes(raw)):
                raise WatcherClientError("clock rollback")
            raw = txn.get(_key(c, w, o), db=cdb)
            if raw is None:
                raise WatcherClientError("tuple not selected")
            row = change(_decodeRow(bytes(raw)))
            txn.put(_key(c, w, o), ws._canonical(row), db=cdb)
            txn.put(ClockKey, ws._clockRaw(now), db=cdb)
    except lmdb.Error:
        raise WatcherClientError("reservation unwritable") from None
    return row


def _row(db, c, w, o):
    try:
        with db.env.begin() as txn:
            raw = txn.get(_key(c, w, o), db=_open(db.env, txn))
            raw = None if raw is None else bytes(raw)
    except lmdb.Error:
        raise WatcherClientError("reservation unreadable") from None
    if raw is None:
        raise WatcherClientError("tuple not selected")
    return _decodeRow(raw)


def _label(db, o):
    """The single pinned O label: C's one resolved OOBI for O, exactly a
    loopback witness OOBI. A label only: nothing here fetches it."""
    labels = [url for (url,), obr in db.roobi.getTopItemIter() if obr.cid == o]
    if len(labels) != 1:
        raise WatcherClientError("no single pinned label for the watched identifier")
    m = ws._Oobi.match(labels[0])
    if m is None or m.group(2) != o:
        raise WatcherClientError("pinned label is not a loopback witness OOBI")
    return labels[0]


# --- the bounded direct exchange -----------------------------------------------------------

class _Capture:
    """Stands in for a hio http Client to capture one createCESRRequest call."""

    def request(self, **kwa):
        self.kwa = kwa


def _requestBytes(port, method, headers, body):
    return bytes(Requester(hostname="127.0.0.1", port=port, scheme="http", method=method, path="/",
                           headers=headers, body=body).build())


class _Exchange(_Fetch):
    """One direct HTTP/1.1 exchange with W on its pinned loopback port,
    through the bounded reader of the witness fetch: one connect, the exact
    request bytes, a bounded head and one identity body of exactly its
    Content-Length. expect is 204 (no body) or 200 (an application/cesr
    body of at most ReplyMax bytes). code is the response status, if read."""

    def __init__(self, *, port, request, expect, deadline):
        self.witness = None
        self.request = request
        self.expect = expect
        self.code = None
        self.deadline = deadline
        self.sent = 0
        self.buf = bytearray()
        self.body = None
        self.start = None
        self.length = None
        self.state = "connect"
        self.reason = None
        self.client = WitnessClient(port=port)
        try:
            self.client.open()
        except OSError:
            self.fail("connect")

    Terminator = b"0\r\n\r\n"     # the empty chunked body hio's server writes after a 204

    def step(self, now):
        super().step(now, lambda length: length <= ReplyMax)
        if self.state == "done" and self.expect == 204 and self.body not in (b"", self.Terminator):
            self.fail("framing")

    def _head(self, head):
        lines = head.split(b"\r\n")
        m = _Status.match(lines[0])
        if m is None:
            return "status"
        self.code = int(m.group(1))
        if self.code != self.expect:
            return "status"
        if self.expect == 200:
            return super()._head(head)
        seen = {}
        for line in lines[1:]:
            f = _Field.match(line)
            if f is None:
                return "field"
            name = f.group(1).lower()
            if name in seen and name in _Single:
                return "duplicate"
            seen[name] = f.group(2) or b""
        coding = seen.get(b"transfer-encoding")
        if coding is not None:
            if coding.lower() != b"chunked" or b"content-length" in seen:
                return "encoding"
            self.length = len(self.Terminator)
        elif seen.get(b"content-length", b"0") != b"0":
            return "length"
        else:
            self.length = 0
        return None


# --- the private round registry ------------------------------------------------------------

_rounds = {}      # (C, W, O) -> the outstanding requestState doer
_issued = {}      # (C, W, O) -> the latest unconsumed result issued by requestState


def consume(result):
    """True exactly once for a result issued by requestState that no later
    request for its tuple superseded; False for anything else."""
    key = (getattr(result, "controller", None), getattr(result, "watcher", None),
           getattr(result, "watched", None))
    if _issued.get(key) is result:
        del _issued[key]
        return True
    return False


class _ClientDoer(doing.Doer):
    """Shared shape: one owned doer, done once result is set; close() and
    exit() release its connection."""

    def __init__(self, *, hab, watcher, watched, owner, diagnostic, **kwa):
        if not callable(owner) or not callable(diagnostic):
            raise TypeError("owner and diagnostic must be callable")
        if not (_said(watcher) and _said(watched)):
            raise WatcherClientError("watcher and watched must be qb64 identifiers")
        if getattr(hab, "pre", None) is None or hab.pre not in hab.db.prefixes or hab.kever.transferable:
            raise WatcherClientError("hab is not a local nontransferable controller")
        super().__init__(tock=0.0, **kwa)
        self.hab, self.db = hab, hab.db
        self.c, self.w, self.o = hab.pre, watcher, watched
        self.diagnostic = diagnostic
        self.result = None
        self.exchange = None
        owner(self)

    def close(self):
        if self.exchange is not None:
            self.exchange.close()

    def exit(self):
        self.close()

    def _report(self, code):
        try:
            self.diagnostic(code)
        except Exception:
            pass


# --- setWatch ------------------------------------------------------------------------------

def setWatch(*, hab, watcher, watched, enabled, owner, diagnostic):
    """Returns one owned HIO doer that changes C's enrollment of watched at
    watcher: persists the operation as pending, sends C's signed
    /watcher/W/add (or /cut) as a direct PUT / to W's pinned location, and on
    204 applies the same signed update to C's own wwas and obvs (no OOBI
    fetch). Only when both the accepted SAID and the enabled flag check does
    one transaction clear pending and record it confirmed. doer.result is
    a SetWatchResult once done. No retry."""
    return _SetWatchDoer(hab=hab, watcher=watcher, watched=watched, enabled=enabled, owner=owner,
                         diagnostic=diagnostic)


class _SetWatchDoer(_ClientDoer):

    def __init__(self, *, enabled, **kwa):
        if type(enabled) is not bool:
            raise TypeError("enabled must be a bool")
        super().__init__(**kwa)
        self.enabled = enabled
        row = _row(self.db, self.c, self.w, self.o)
        _grant(self.db, self.c, self.w, row["grant_said"])
        _location(self.db, self.w, row["port"])
        self.port = row["port"]
        self.label = _label(self.db, self.o) if enabled else None
        self.said = None
        self.msg = None

    def _finish(self, status):
        self.close()
        self.result = SetWatchResult(self.c, self.w, self.o, self.said, self.enabled, status)
        if status != "confirmed":
            self._report(f"watcher.client.set.{status}")
        return True

    def recur(self, tyme):
        if self.result is not None:
            return True
        if self.exchange is None:
            action = "add" if self.enabled else "cut"
            data = dict(cid=self.c, oid=self.o)
            if self.enabled:
                data["oobi"] = self.label
            self.msg = bytes(self.hab.reply(route=f"/watcher/{self.w}/{action}", data=data, version=Version,
                                            gvrsn=Version, kind=Kinds.json))
            self.said = SerderKERI(raw=bytearray(self.msg)).said
            try:
                _update(self.db, self.c, self.w, self.o, lambda row: dict(row, pending=self.said))
            except WatcherClientError:
                return self._finish("unavailable")           # not persisted, so never sent
            headers = Hict([("Content-Type", CESR_CONTENT_TYPE), ("Content-Length", len(self.msg)),
                            (CESR_DESTINATION_HEADER, self.w)])
            self.exchange = _Exchange(port=self.port, request=_requestBytes(self.port, "PUT", headers, self.msg),
                                      expect=204, deadline=_monotonic() + RoundTime)
        ex = self.exchange
        ex.step(_monotonic())
        if ex.state == "failed":
            return self._finish("refused" if ex.code is not None else "unavailable")
        if ex.state != "done":
            return False
        return self._finish("confirmed" if self._apply() else "mismatch")

    def _apply(self):
        """Applies C's own signed update to C's wwas and obvs under the local
        reply rules, then checks the accepted SAID and enabled flag, then
        clears pending and records confirmed in one transaction."""
        ims = bytearray(self.msg)
        dom = Parser(version=Version).parseOneBare(ims=ims, framed=True, processive=False)
        serder, keys = dom.serder, (self.c, self.w, self.o)
        saider = Diger(qb64=serder.said)
        rvy = Revery(db=self.db, lax=False, local=True)
        accepted = rvy.acceptReply(serder=serder, saider=saider, route=f"/watcher/{self.w}", aid=self.c,
                                   osaider=self.db.wwas.get(keys=keys), cigars=dom.cigars, tsgs=[])
        if accepted:
            self.db.wwas.pin(keys=keys, val=saider)
            observed = self.db.obvs.get(keys=keys)
            if observed is None:
                observed = ObservedRecord(enabled=self.enabled, datetime=helping.nowIso8601())
            observed.enabled = self.enabled
            self.db.obvs.pin(keys=keys, val=observed)
        wwa, obv = self.db.wwas.get(keys=keys), self.db.obvs.get(keys=keys)
        if wwa is None or wwa.qb64 != self.said or obv is None or obv.enabled is not self.enabled:
            return False

        def confirm(row):
            if row["pending"] != self.said:
                raise WatcherClientError("pending operation changed")
            return dict(row, pending=None, confirmed=self.said)
        try:
            _update(self.db, self.c, self.w, self.o, confirm)
        except WatcherClientError:
            return False
        return True


# --- requestState --------------------------------------------------------------------------

def requestState(*, hab, watcher, watched, owner, diagnostic):
    """Returns one owned HIO doer for one direct signed key state request:
    C's signed ksn query about watched, POSTed through createCESRRequest to
    watcher's pinned loopback location, and W's single signed /ksn/W reply
    verified independently. doer.result is None until done, then a frozen
    StateResult. At most one outstanding request per (C, W, O); the round
    expires RoundTime after dispatch and a late response is discarded."""
    key = (getattr(hab, "pre", None), watcher, watched)
    if key in _rounds:
        raise WatcherClientError("a request for this tuple is outstanding")
    doer = _StateDoer(hab=hab, watcher=watcher, watched=watched, owner=owner, diagnostic=diagnostic)
    _rounds[key] = doer
    return doer


def authorized(db, c, w, o):
    """The confirmed add SAID of (C, W, O) when C's own evidence authorizes
    using W for O now: the selected row with no pending operation, confirmed
    equal to the enabled local wwas, the signed add evidence, the grant and
    W's pinned location. Else None."""
    try:
        row = _row(db, c, w, o)
        _grant(db, c, w, row["grant_said"])
        _location(db, w, row["port"])
    except WatcherClientError:
        return None
    keys = (c, w, o)
    wwa, obv = db.wwas.get(keys=keys), db.obvs.get(keys=keys)
    if (row["pending"] is not None or row["confirmed"] is None or wwa is None or wwa.qb64 != row["confirmed"]
            or obv is None or obv.enabled is not True):
        return None
    rpy = db.rpys.get(keys=(row["confirmed"],))
    if (rpy is None or rpy.said != row["confirmed"] or rpy.ked.get("r") != f"/watcher/{w}/add"
            or rpy.ked.get("i") != c or (rpy.ked.get("a") or {}).get("cid") != c
            or (rpy.ked.get("a") or {}).get("oid") != o):
        return None
    sigs = [(v, s) for v, s in db.scgs.get(keys=(row["confirmed"],)) if v.qb64 == c]
    if len(sigs) != 1 or not sigs[0][0].verify(sigs[0][1].raw, rpy.raw):
        return None
    return row["confirmed"]


class _StateDoer(_ClientDoer):

    def __init__(self, **kwa):
        super().__init__(**kwa)
        self.addSaid = None
        self.query = None
        self.deadline = None
        self.port = None

    def _finish(self, status, frame=b""):
        self.close()
        key = (self.c, self.w, self.o)
        if _rounds.get(key) is self:
            del _rounds[key]
        self.result = StateResult(self.c, self.w, self.o, self.addSaid,
                                  None if self.query is None else self.query.said,
                                  self.deadline, frame if status == "observed" else b"", status)
        _issued[key] = self.result
        if status != "observed":
            self._report(f"watcher.client.state.{status}")
        return True

    def recur(self, tyme):
        if self.result is not None:
            return True
        if self.exchange is None:
            return self._dispatch()
        if _rounds.get((self.c, self.w, self.o)) is not self:
            return self._finish("unavailable")
        ex = self.exchange
        ex.step(_monotonic())
        if ex.state == "failed":
            return self._finish({403: "denied", 409: "conflict"}.get(ex.code, "unavailable"))
        if ex.state != "done":
            return False
        frame = ex.body
        return self._finish("observed", frame) if self._verify(frame) else self._finish("unavailable")

    def _dispatch(self):
        self.addSaid = authorized(self.db, self.c, self.w, self.o)
        if self.addSaid is None:
            return self._finish("denied")
        if self.db.kevers.get(self.o) is None:
            return self._finish("missing")
        self.port = _row(self.db, self.c, self.w, self.o)["port"]
        msg = self.hab.query(pre=self.o, src=self.w, route="ksn", query={}, version=Version, gvrsn=Version,
                             kind=Kinds.json)
        self.query = SerderKERI(raw=bytearray(msg))
        capture = _Capture()
        createCESRRequest(bytearray(msg), capture, dest=self.w)
        request = _requestBytes(self.port, capture.kwa["method"], capture.kwa["headers"], capture.kwa["body"])
        self.deadline = _monotonic() + RoundTime
        self.exchange = _Exchange(port=self.port, request=request, expect=200, deadline=self.deadline)
        return False

    def _verify(self, frame):
        """W's reply, independently: one complete V2 JSON rpy of exactly the
        received bytes, canonical, i=W, r=/ksn/W, one W Cigar over the raw,
        outer dt at least the query dt and at most FreshAge old, a canonical
        KeyStateRecord about O, and outer dt and SAID beyond the durable
        per-source floor, which then advances."""
        verified = verifyStateReply(frame, watcher=self.w, watched=self.o)
        if verified is None:
            return False
        serder = SerderKERI(raw=bytearray(frame[:verified[0]]))
        outer = ws._micros(serder.ked["dt"])
        now = _clock()
        if outer < ws._micros(self.query.ked["dt"]) or now - outer > FreshAge or outer - now > Skew:
            return False

        def advance(row):
            if row["pending"] is not None or row["confirmed"] != self.addSaid:
                raise WatcherClientError("tuple changed")
            if row["dt"] is not None and (outer <= ws._micros(row["dt"]) or serder.said == row["said"]):
                raise WatcherClientError("replayed reply")
            return dict(row, dt=serder.ked["dt"], said=serder.said)
        try:
            _update(self.db, self.c, self.w, self.o, advance)
        except WatcherClientError:
            return False
        return True


def verifyStateReply(frame, *, watcher, watched):
    """Independent structural verification of one W-signed /ksn/W reply
    frame about watched. Returns (size, KeyStateRecord) or None. Writes
    nothing: the parse extracts only and the signature is checked by hand."""
    if type(frame) is not bytes or not 0 < len(frame) <= ReplyMax:
        return None
    ims = bytearray(frame)
    try:
        dom = Parser(version=Version).parseOneBare(ims=ims, framed=True, processive=False)
    except Exception:
        return None
    if dom is None or ims:
        return None
    serder = dom.serder
    if (serder.ilk != "rpy" or serder.kind != Kinds.json or serder.pvrsn.major != Version.major
            or frame[:serder.size] != bytes(serder.raw)):
        return None
    try:
        doc = ws._strictJson(bytes(serder.raw), ReplyMax)
    except ws.WatcherPolicyError:
        return None
    if (tuple(doc) != ws._RpyKeys or json.dumps(doc, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            != bytes(serder.raw)):
        return None
    for name, val in vars(dom).items():
        if isinstance(val, list) and val and name != "cigars":
            return None
    if len(dom.cigars) != 1:
        return None
    cigar = dom.cigars[0]
    if (doc["i"] != watcher or doc["r"] != f"/ksn/{watcher}" or cigar.verfer is None
            or cigar.verfer.qb64 != watcher or not cigar.verfer.verify(cigar.raw, serder.raw)):
        return None
    if not _time(doc["dt"]):
        return None                     # the outer time becomes the durable floor: canonical only
    a = doc["a"]
    if not isinstance(a, dict) or tuple(a) != KsrKeys or not isinstance(a["ee"], dict) or tuple(a["ee"]) != EeKeys:
        return None
    try:
        ksr = KeyStateRecord._fromdict(d=a)
    except Exception:
        return None
    if ksr._asjson() != json.dumps(a, separators=(",", ":"), ensure_ascii=False).encode("utf-8"):
        return None
    if a["i"] != watched or not all(_hex(v) for v in (a["s"], a["f"], a["ee"]["s"])):
        return None
    if not _anyTime(a["dt"]) or ws._micros(a["dt"]) > ws._micros(doc["dt"]):
        return None
    return serder.size, ksr


def _hex(val):
    """Unpadded lowercase hexadecimal, as Kever.state writes sequence numbers."""
    return (type(val) is str and 0 < len(val) <= 32 and all(ch in "0123456789abcdef" for ch in val)
            and val == f"{int(val, 16):x}")


def _anyTime(val):
    """An ISO-8601 instant with an explicit offset."""
    try:
        ws._micros(val)
        return type(val) is str
    except Exception:
        return False
