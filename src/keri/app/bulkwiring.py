# -*- encoding: utf-8 -*-
"""
keri.app.bulkwiring module

The fixed hosted bulk exchange of P8-CHO §H (W-135): a codec over bounded
bytes and detached policy, shared by the registrar P (keri.app.bulkserving)
and, later, the observer O.

| Request i → dst, r, rr                         | q                                  | HTTP 200 reply i → dst, r=rr, a |
| O → P, /bulk/page, /bulk/result                 | {dst,epoch,checkpoint,cursor,nonce} | {dst,request,epoch,checkpoint,priorCursor,batch,nextCursor,done} |
| reader → O, /bulk/lookup, /bulk/observation    | {dst,epoch,nonce,registry,sn}       | {dst,request,epoch,result} |

Every body is the exact compact V2 JSON qry or rpy that
``keri.core.eventing.query`` or ``reply`` builds with pvrsn and gvrsn
Vrsn_2_0, in the standard field order, with closed q or a objects. Its
detached signature is the ``messagize(serder, cigars=[cigar],
gvrsn=Vrsn_2_0)`` suffix: one AttachmentGroup enclosing one
NonTransReceiptCouples with the sender's pinned nontransferable Verfer and
its Ed25519 Cigar over the exact body, carried as the ASCII
CESR-ATTACHMENT header. Verification bounds sizes first, rebuilds the body
and the suffix and compares both bytewise before the signature check; it
never runs the ambient CESR parser, an escrow or a generic signer. It
returns typed values; freshness, replay, epoch, pin and cursor policy are
the caller's.

The HTTP helpers frame one request per connection (POST, fixed path, no
query string, application/cesr, one canonical Content-Length, one
CESR-ATTACHMENT and CESR-DESTINATION, Connection: close) and decode one
response strictly: exact Content-Length, or chunked alone with bounded
framing, no extension or trailer; only Date and Server are incidental.

Nothing here listens, connects, stores or holds a key. No CLI import.
"""

import base64
import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from ..acdc import bulkreading as br
from ..core import Cigar, Diger, Noncer, Prefixer, Verfer, eventing
from ..core.serdering import SerderKERI
from ..kering import Kinds, Vrsn_2_0

__all__ = ["WireError", "Signed", "PageRequest", "PageReply", "LookupRequest", "LookupReply", "Response",
           "PAGE_PATH", "LOOKUP_PATH", "CESR", "stampOf", "microsOf",
           "pageRequest", "pageReply", "lookupRequest", "lookupReply",
           "verifyPageRequest", "verifyPageReply", "verifyLookupRequest", "verifyLookupReply",
           "requestHead", "encodeRequest", "checkRequestHeaders", "decodeResponse"]

PAGE_PATH, PAGE_REPLY = "/bulk/page", "/bulk/result"
LOOKUP_PATH, LOOKUP_REPLY = "/bulk/lookup", "/bulk/observation"
CESR = "application/cesr"
QUERY_FIELDS = ("v", "t", "d", "i", "dt", "r", "rr", "q")
REPLY_FIELDS = ("v", "t", "d", "i", "dt", "r", "a")
PAGE_Q = ("dst", "epoch", "checkpoint", "cursor", "nonce")
PAGE_A = ("dst", "request", "epoch", "checkpoint", "priorCursor", "batch", "nextCursor", "done")
LOOKUP_Q = ("dst", "epoch", "nonce", "registry", "sn")
LOOKUP_A = ("dst", "request", "epoch", "result")
RESULT_FIELDS = ("status", "checkpoint", "verifiedThrough", "kelThrough", "ageSeconds", "lagBatches",
                 "eventSaid")
STATUSES = ("observed", "absentAtCheckpoint", "stale", "unknown", "conflict")

REQUEST_MAX = 16 * 1024               # request body
PAGE_REPLY_MAX = 544 * 1024           # page reply body including base64 expansion
DECODED_MAX = 384 * 1024              # decoded batch record
LOOKUP_REPLY_MAX = 16 * 1024
ATTACH_MAX = 4096
HEADERS_MAX = 24
HEAD_MAX = 8192                       # request or status line, headers and framing
CHUNK_OVERHEAD_MAX = 8192
NESTING = br.LIMITS["nesting"]
SN_MAX = (1 << 63) - 1

_GROUP = b"-CAi-MAh"                  # AttachmentGroup(34 quadlets), NonTransReceiptCouples(33)
_SUFFIX = len(_GROUP) + 44 + 88
_NONCE_CODE = Noncer().code
_EPOCH = re.compile(r"[0-9a-f]{32}")
_B64 = re.compile(r"[A-Za-z0-9_-]*")
_TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_LENGTH = re.compile(r"0|[1-9][0-9]{0,8}")
_HEX = re.compile(rb"[0-9a-fA-F]{1,6}")
_STATUS_LINE = re.compile(rb"HTTP/1\.1 ([1-9][0-9]{2}) [\x20-\x7e]{0,64}")
_EPOCH0 = datetime(1970, 1, 1, tzinfo=timezone.utc)


class WireError(Exception):
    """A refusal with one HTTP status (400 malformed, 413 oversize, 403
    unauthorized). Carries no peer data."""

    def __init__(self, status):
        assert status in (400, 403, 413)
        super().__init__(status)
        self.status = status


@dataclass(frozen=True)
class Signed:
    """One signed message: exact body, ASCII attachment, its SAID."""
    body: bytes
    attachment: bytes
    said: str


@dataclass(frozen=True)
class PageRequest:
    sender: str
    said: str
    dt: int                           # UTC microseconds
    dst: str
    epoch: str
    checkpoint: br.Checkpoint
    cursor: br.Cursor
    nonce: str


@dataclass(frozen=True)
class PageReply:
    sender: str
    said: str
    dt: int
    dst: str
    request: str
    epoch: str
    checkpoint: br.Checkpoint
    priorCursor: br.Cursor
    batch: object                     # decoded encodeRecord bytes, or None at the terminal cursor
    nextCursor: br.Cursor
    done: bool


@dataclass(frozen=True)
class LookupRequest:
    sender: str
    said: str
    dt: int
    dst: str
    epoch: str
    nonce: str
    registry: str
    sn: int


@dataclass(frozen=True)
class LookupReply:
    sender: str
    said: str
    dt: int
    dst: str
    request: str
    epoch: str
    result: dict


# ---------------------------------------------------------------- values

def stampOf(micros):
    """UTC ISO 8601 with six fractional digits and +00:00."""
    if type(micros) is not int or not 0 <= micros <= SN_MAX:
        raise WireError(400)
    return (_EPOCH0 + timedelta(microseconds=micros)).isoformat(timespec="microseconds")


def microsOf(stamp):
    """Integer UTC microseconds of an exact stampOf string."""
    if type(stamp) is not str or len(stamp) != 32:
        raise WireError(400)
    try:
        when = datetime.fromisoformat(stamp)
    except ValueError:
        raise WireError(400) from None
    if when.utcoffset() != timedelta(0):
        raise WireError(400)
    delta = when - _EPOCH0
    micros = (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds
    if micros < 0 or stampOf(micros) != stamp:
        raise WireError(400)
    return micros


def _aid(value):
    return br._qb64(value, Prefixer)


def _said(value):
    return br._qb64(value, Diger)


def _nonce(value):
    return br._qb64(value, Noncer) and Noncer(qb64=value).code == _NONCE_CODE


def _nat(value, high=SN_MAX):
    return type(value) is int and 0 <= value <= high


def _cursorList(cursor):
    if type(cursor) is not br.Cursor:
        raise WireError(400)
    return [cursor.masterRipSaid, cursor.tuid, cursor.afterMasterSn, cursor.afterSaid]


def _cursorOf(value):
    if (type(value) is not list or len(value) != 4 or not _said(value[0]) or type(value[1]) is not str
            or not _nat(value[2]) or not _said(value[3])):
        raise WireError(400)
    return br.Cursor(*value)


def _checkpointList(checkpoint):
    try:
        return json.loads(br.encodeCheckpoint(checkpoint))
    except br.BulkReadError:
        raise WireError(400) from None


def _checkpointOf(value):
    if type(value) is not list:
        raise WireError(400)
    try:
        return br.decodeCheckpoint(json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode())
    except (br.BulkReadError, TypeError, ValueError):
        raise WireError(400) from None


def _b64(raw):
    return base64.urlsafe_b64encode(bytes(raw)).rstrip(b"=").decode("ascii")


def _unb64(text, limit):
    if type(text) is not str or not _B64.fullmatch(text) or len(text) % 4 == 1 or len(text) > (limit * 4 + 2) // 3:
        raise WireError(400)
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if _b64(raw) != text or len(raw) > limit:
        raise WireError(400)
    return raw


def _result(value):
    """The closed lookup result in order, or WireError(400)."""
    if type(value) is not dict or tuple(value) != RESULT_FIELDS or value["status"] not in STATUSES:
        raise WireError(400)
    if value["checkpoint"] is not None:
        _checkpointOf(value["checkpoint"])
    for name in ("verifiedThrough", "kelThrough"):
        pair = value[name]
        if pair is not None and not (type(pair) is list and len(pair) == 2 and _nat(pair[0]) and _said(pair[1])):
            raise WireError(400)
    for name in ("ageSeconds", "lagBatches"):
        if value[name] is not None and not _nat(value[name]):
            raise WireError(400)
    said = value["eventSaid"]
    if (said is not None) != (value["status"] == "observed") or (said is not None and not _said(said)):
        raise WireError(400)
    return value


# ---------------------------------------------------------------- build

def _sign(serder, sender, sign):
    cigar = sign(serder.raw)
    if (type(cigar) is not Cigar or cigar.verfer is None or cigar.verfer.qb64 != sender
            or not cigar.verfer.verify(cigar.raw, serder.raw)):
        raise WireError(403)
    msg = bytes(eventing.messagize(serder, cigars=[cigar], gvrsn=Vrsn_2_0))
    body, attachment = msg[:len(serder.raw)], msg[len(serder.raw):]
    if body != serder.raw or len(attachment) != _SUFFIX or not attachment.startswith(_GROUP):
        raise WireError(400)
    return Signed(body=body, attachment=attachment, said=serder.said)


def _query(sender, route, replyRoute, q, dt):
    return eventing.query(pre=sender, route=route, replyRoute=replyRoute, query=q, stamp=stampOf(dt),
                          pvrsn=Vrsn_2_0, gvrsn=Vrsn_2_0, kind=Kinds.json)


def _reply(sender, route, a, dt):
    return eventing.reply(pre=sender, route=route, data=a, stamp=stampOf(dt), pvrsn=Vrsn_2_0,
                          gvrsn=Vrsn_2_0, kind=Kinds.json)


def pageRequest(*, sender, sign, dst, epoch, checkpoint, cursor, dt, nonce):
    """O's signed /bulk/page query. sign(raw) returns sender's Cigar."""
    q = dict(dst=dst, epoch=epoch, checkpoint=_checkpointList(checkpoint), cursor=_cursorList(cursor), nonce=nonce)
    _pageQ(q)
    serder = _query(sender, PAGE_PATH, PAGE_REPLY, q, dt)
    if len(serder.raw) > REQUEST_MAX:
        raise WireError(413)
    return _sign(serder, sender, sign)


def pageReply(*, sender, sign, dst, request, epoch, checkpoint, priorCursor, batch, nextCursor, done, dt):
    """P's signed /bulk/result reply. batch is encodeRecord bytes or None."""
    a = dict(dst=dst, request=request, epoch=epoch, checkpoint=_checkpointList(checkpoint),
             priorCursor=_cursorList(priorCursor), batch=None if batch is None else _b64(batch),
             nextCursor=_cursorList(nextCursor), done=done)
    _pageA(a)
    serder = _reply(sender, PAGE_REPLY, a, dt)
    if len(serder.raw) > PAGE_REPLY_MAX:
        raise WireError(413)
    return _sign(serder, sender, sign)


def lookupRequest(*, sender, sign, dst, epoch, nonce, registry, sn, dt):
    """A reader's signed /bulk/lookup query."""
    q = dict(dst=dst, epoch=epoch, nonce=nonce, registry=registry, sn=sn)
    _lookupQ(q)
    serder = _query(sender, LOOKUP_PATH, LOOKUP_REPLY, q, dt)
    if len(serder.raw) > REQUEST_MAX:
        raise WireError(413)
    return _sign(serder, sender, sign)


def lookupReply(*, sender, sign, dst, request, epoch, result, dt):
    """O's signed /bulk/observation reply. result is the closed result dict."""
    a = dict(dst=dst, request=request, epoch=epoch, result=result)
    _lookupA(a)
    serder = _reply(sender, LOOKUP_REPLY, a, dt)
    if len(serder.raw) > LOOKUP_REPLY_MAX:
        raise WireError(413)
    return _sign(serder, sender, sign)


# ---------------------------------------------------------------- closed inner objects

def _pageQ(q):
    if (type(q) is not dict or tuple(q) != PAGE_Q or not _aid(q["dst"]) or type(q["epoch"]) is not str
            or not _EPOCH.fullmatch(q["epoch"]) or not _nonce(q["nonce"])):
        raise WireError(400)
    return _checkpointOf(q["checkpoint"]), _cursorOf(q["cursor"])


def _pageA(a):
    if (type(a) is not dict or tuple(a) != PAGE_A or not _aid(a["dst"]) or not _said(a["request"])
            or type(a["epoch"]) is not str or not _EPOCH.fullmatch(a["epoch"]) or type(a["done"]) is not bool):
        raise WireError(400)
    batch = None if a["batch"] is None else _unb64(a["batch"], DECODED_MAX)
    return _checkpointOf(a["checkpoint"]), _cursorOf(a["priorCursor"]), batch, _cursorOf(a["nextCursor"])


def _lookupQ(q):
    if (type(q) is not dict or tuple(q) != LOOKUP_Q or not _aid(q["dst"]) or type(q["epoch"]) is not str
            or not re.fullmatch(r"[0-9a-f]{64}", q["epoch"]) or not _nonce(q["nonce"])
            or not _said(q["registry"]) or not _nat(q["sn"])):
        raise WireError(400)


def _lookupA(a):
    if (type(a) is not dict or tuple(a) != LOOKUP_A or not _aid(a["dst"]) or not _said(a["request"])
            or type(a["epoch"]) is not str or not re.fullmatch(r"[0-9a-f]{64}", a["epoch"])):
        raise WireError(400)
    _result(a["result"])


# ---------------------------------------------------------------- verify

def _strict(raw):
    def pairs(items):
        keys = [k for k, _ in items]
        if len(set(keys)) != len(keys):
            raise ValueError("duplicate")
        return dict(items)

    def constant(name):
        raise ValueError(name)
    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise WireError(400) from None
    if not br._depth(doc, NESTING) or json.dumps(doc, separators=(",", ":"), ensure_ascii=False).encode() != raw:
        raise WireError(400)                     # whitespace, escapes or other alternate encodings
    return doc


def _verify(body, attachment, *, ilk, route, replyRoute, fields, inner, limit, senders, dst):
    """Structure, rebuild, suffix and signature of one message. Returns
    (doc, serder, dt micros)."""
    if type(body) is not bytes or type(attachment) is not bytes:
        raise WireError(400)
    if len(body) > limit or len(attachment) > ATTACH_MAX:
        raise WireError(413)
    if len(attachment) != _SUFFIX or not attachment.startswith(_GROUP):
        raise WireError(400)
    doc = _strict(body)
    if type(doc) is not dict or tuple(doc) != fields or doc["t"] != ilk or doc["r"] != route:
        raise WireError(400)
    if replyRoute is not None and doc["rr"] != replyRoute:
        raise WireError(400)
    if type(doc["i"]) is not str or type(doc["dt"]) is not str:
        raise WireError(400)
    dt = microsOf(doc["dt"])
    try:
        serder = SerderKERI(raw=body)                  # version, size and SAID
    except Exception:
        raise WireError(400) from None
    if (serder.pvrsn != Vrsn_2_0 or serder.gvrsn != Vrsn_2_0 or serder.kind != Kinds.json
            or serder.ilk != ilk or serder.raw != body):
        raise WireError(400)
    rebuilt = (_query(doc["i"], route, replyRoute, doc["q"], dt) if ilk == "qry"
               else _reply(doc["i"], route, doc["a"], dt))
    if rebuilt.raw != body:
        raise WireError(400)
    inner(doc["q"] if ilk == "qry" else doc["a"])
    try:
        verfer = Verfer(qb64b=attachment[len(_GROUP):len(_GROUP) + 44])
        cigar = Cigar(qb64b=attachment[len(_GROUP) + 44:], verfer=verfer)
    except Exception:
        raise WireError(400) from None
    if verfer.qb64 != doc["i"] or verfer.transferable:
        raise WireError(400)
    if bytes(eventing.messagize(serder, cigars=[cigar], gvrsn=Vrsn_2_0)) != body + attachment:
        raise WireError(400)                           # padded, duplicate or alternate attachment
    if doc["i"] not in senders:
        raise WireError(403)                           # not the pinned sender
    if not verfer.verify(cigar.raw, body):
        raise WireError(403)
    if (doc["q"] if ilk == "qry" else doc["a"])["dst"] != dst:
        raise WireError(403)                           # destination substitution
    return doc, serder, dt


def verifyPageRequest(body, attachment, *, peers, dst):
    """P verifies O's /bulk/page query: peers are the pinned observer AIDs."""
    doc, serder, dt = _verify(body, attachment, ilk="qry", route=PAGE_PATH, replyRoute=PAGE_REPLY,
                              fields=QUERY_FIELDS, inner=_pageQ, limit=REQUEST_MAX, senders=peers, dst=dst)
    q = doc["q"]
    checkpoint, cursor = _pageQ(q)
    return PageRequest(sender=doc["i"], said=serder.said, dt=dt, dst=q["dst"], epoch=q["epoch"],
                       checkpoint=checkpoint, cursor=cursor, nonce=q["nonce"])


def verifyPageReply(body, attachment, *, sender, dst):
    """O verifies P's /bulk/result reply from the pinned service AID."""
    doc, serder, dt = _verify(body, attachment, ilk="rpy", route=PAGE_REPLY, replyRoute=None,
                              fields=REPLY_FIELDS, inner=_pageA, limit=PAGE_REPLY_MAX, senders=(sender,), dst=dst)
    a = doc["a"]
    checkpoint, prior, batch, nxt = _pageA(a)
    return PageReply(sender=doc["i"], said=serder.said, dt=dt, dst=a["dst"], request=a["request"],
                     epoch=a["epoch"], checkpoint=checkpoint, priorCursor=prior, batch=batch, nextCursor=nxt,
                     done=a["done"])


def verifyLookupRequest(body, attachment, *, readers, dst):
    doc, serder, dt = _verify(body, attachment, ilk="qry", route=LOOKUP_PATH, replyRoute=LOOKUP_REPLY,
                              fields=QUERY_FIELDS, inner=_lookupQ, limit=REQUEST_MAX, senders=readers, dst=dst)
    q = doc["q"]
    return LookupRequest(sender=doc["i"], said=serder.said, dt=dt, dst=q["dst"], epoch=q["epoch"],
                         nonce=q["nonce"], registry=q["registry"], sn=q["sn"])


def verifyLookupReply(body, attachment, *, sender, dst):
    doc, serder, dt = _verify(body, attachment, ilk="rpy", route=LOOKUP_REPLY, replyRoute=None,
                              fields=REPLY_FIELDS, inner=_lookupA, limit=LOOKUP_REPLY_MAX, senders=(sender,),
                              dst=dst)
    a = doc["a"]
    return LookupReply(sender=doc["i"], said=serder.said, dt=dt, dst=a["dst"], request=a["request"],
                       epoch=a["epoch"], result=a["result"])


# ---------------------------------------------------------------- HTTP framing

def requestHead(*, port, path, length, attachment, dst):
    """The exact request head for one signed message."""
    if path not in (PAGE_PATH, LOOKUP_PATH) or not 1 <= port <= 65535 or not _nat(length, REQUEST_MAX):
        raise WireError(400)
    head = (f"POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: {CESR}\r\n"
            f"Content-Length: {length}\r\nCESR-ATTACHMENT: {attachment.decode('ascii')}\r\n"
            f"CESR-DESTINATION: {dst}\r\nConnection: close\r\n\r\n").encode("ascii")
    if len(head) > HEAD_MAX:
        raise WireError(413)
    return head


def encodeRequest(signed, *, port, path, dst):
    """Head and body of one request for signed."""
    return requestHead(port=port, path=path, length=len(signed.body), attachment=signed.attachment,
                       dst=dst) + signed.body


_REQUEST_ALLOWED = frozenset({"host", "content-type", "content-length", "cesr-attachment", "cesr-destination",
                              "connection"})


def checkRequestHeaders(headers, length):
    """P's checks of one received request head after framing: (name, value)
    pairs as received and the body length. Returns (attachment bytes,
    destination). Exactly one of each required header, application/cesr, one
    canonical Content-Length equal to the body, no transfer coding, upgrade,
    expectation or keepalive; unknown headers refuse."""
    if type(headers) not in (list, tuple) or len(headers) > HEADERS_MAX:
        raise WireError(400)
    seen = {}
    for name, value in headers:
        if type(name) is not str or type(value) is not str or not _TOKEN.fullmatch(name):
            raise WireError(400)
        key = name.lower()
        if key in seen or key not in _REQUEST_ALLOWED:
            raise WireError(400)
        seen[key] = value
    for key in ("content-type", "content-length", "cesr-attachment", "cesr-destination"):
        if key not in seen:
            raise WireError(400)
    if seen["content-type"] != CESR or seen.get("connection", "close").lower() != "close":
        raise WireError(400)
    if not _LENGTH.fullmatch(seen["content-length"]) or int(seen["content-length"]) != length:
        raise WireError(400)
    try:
        attachment = seen["cesr-attachment"].encode("ascii")
    except UnicodeEncodeError:
        raise WireError(400) from None
    if len(attachment) > ATTACH_MAX:
        raise WireError(413)
    return attachment, seen["cesr-destination"]


@dataclass(frozen=True)
class Response:
    """One decoded 200 response: body, attachment and destination."""
    body: bytes
    attachment: bytes
    dst: str


_RESPONSE_ALLOWED = frozenset({"content-type", "content-length", "transfer-encoding", "cesr-attachment",
                               "cesr-destination", "date", "server"})


def decodeResponse(buf, *, limit):
    """Strictly decode one complete response from buf, the bytes read until
    the peer closed. Returns Response; raises WireError(400) for anything
    but an exactly framed 200 with application/cesr, one CESR-ATTACHMENT
    and CESR-DESTINATION, and 413 beyond limit."""
    if type(buf) not in (bytes, bytearray):
        raise WireError(400)
    buf = bytes(buf)
    end = buf.find(b"\r\n\r\n")
    if end < 0 or end + 4 > HEAD_MAX:
        raise WireError(400 if end >= 0 or len(buf) <= HEAD_MAX else 413)
    lines = buf[:end].split(b"\r\n")
    status = _STATUS_LINE.fullmatch(lines[0])
    if status is None or status.group(1) != b"200" or len(lines) - 1 > HEADERS_MAX:
        raise WireError(400)                           # every non-200, 204 included, fails the fetch
    seen = {}
    for line in lines[1:]:
        name, sep, value = line.partition(b":")
        try:
            name, value = name.decode("ascii"), value.strip(b" \t").decode("ascii")
        except UnicodeDecodeError:
            raise WireError(400) from None
        key = name.lower()
        if not sep or not _TOKEN.fullmatch(name) or key in seen or key not in _RESPONSE_ALLOWED:
            raise WireError(400)
        seen[key] = value
    if seen.get("content-type") != CESR or "cesr-attachment" not in seen or "cesr-destination" not in seen:
        raise WireError(400)
    rest = buf[end + 4:]
    if "transfer-encoding" in seen:
        if seen["transfer-encoding"].lower() != "chunked" or "content-length" in seen:
            raise WireError(400)
        body = _dechunk(rest, limit)
    else:
        length = seen.get("content-length")
        if length is None or not _LENGTH.fullmatch(length):
            raise WireError(400)
        if int(length) > limit:
            raise WireError(413)
        if len(rest) != int(length):
            raise WireError(400)
        body = rest
    attachment = seen["cesr-attachment"].encode("ascii")
    if len(attachment) > ATTACH_MAX:
        raise WireError(413)
    return Response(body=body, attachment=attachment, dst=seen["cesr-destination"])


def _dechunk(rest, limit):
    body, offset, overhead = bytearray(), 0, 0
    while True:
        eol = rest.find(b"\r\n", offset, offset + 8)
        if eol < 0 or not _HEX.fullmatch(rest[offset:eol]):
            raise WireError(400)                       # extensions, padding or malformed size
        size = int(rest[offset:eol], 16)
        overhead += eol - offset + 4
        if overhead > CHUNK_OVERHEAD_MAX:
            raise WireError(413)
        offset = eol + 2
        if size == 0:
            if rest[offset:] != b"\r\n":
                raise WireError(400)                   # trailers or surplus bytes
            return bytes(body)
        if len(body) + size > limit:
            raise WireError(413)
        if rest[offset + size:offset + size + 2] != b"\r\n" or len(rest) < offset + size + 2:
            raise WireError(400)
        body += rest[offset:offset + size]
        offset += size + 2
