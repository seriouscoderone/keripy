# -*- encoding: utf-8 -*-
"""
KERI
keri.app.indirecting module

simple indirect mode demo support classes
"""
import datetime
import inspect
from collections import namedtuple
import platform
import re
import falcon
import time
import sys
import traceback
from ordered_set import OrderedSet as oset

from hio.base import doing
from hio.core import http, tcp
from hio.core.tcp import serving
from hio.core.http import serving as _httpServing
from hio.help import decking, ogler

from ..kering import (Version, Roles, Ilks, Kinds,
                      MissingEntryError)
from ..recording import TopicsRecord
from ..core import (Kevery, parsing, routing, serdering,
                    Counter, receipt, Codens)
from ..db import BaserDoer
from ..end import loadEnds as loadEndingEnds
from ..help import nowUTC
from ..peer import Exchanger

from .habbing import GroupHab, Habery
from .directing import Directant
from .storing import Mailboxer, Respondant
from .httping import (Clienter, createCESRRequest, parseCesrHttpRequest, CESR_CONTENT_TYPE,
                      _chainLater)
from .forwarding import ForwardHandler
from .mailboxing import MailboxService, MailboxPolicyError, MailboxMaintenanceDoer, mailboxApp
from .agenting import httpClient
from .oobiing import Oobiery, loadEnds as loadOobiingEnds

logger = ogler.getLogger()


_WitnessInvalid = "invalid witness configuration"


def _witnessAdmit(hby, mbx, tcpPort, httpPort, keypath, certpath, cafilepath, *,
                  reger, httpHost, tcpHost, owner):
    """Validate the setupWitness keyword-only controls before any effect.

    Raises TypeError for a wrong type and ValueError for a missing required
    argument, an unsupported combination or a bad state, both with the fixed
    text ``invalid witness configuration``. Rejected objects are never
    formatted, compared or truth-tested. With every control None nothing is
    checked and nothing is touched (ADR-012 L-5)."""
    if owner is not None and not callable(owner):
        raise TypeError(_WitnessInvalid)

    for host in (httpHost, tcpHost):
        if host is None:
            continue
        if not isinstance(host, str):
            raise TypeError(_WitnessInvalid)
        if not host or "\x00" in host or any(c.isspace() for c in host):
            raise ValueError(_WitnessInvalid)

    if ((httpHost is not None or owner is not None)
            and (keypath is not None or certpath is not None or cafilepath is not None)):
        raise ValueError(_WitnessInvalid)  # the TLS servant ignores the wrapper host

    if reger is not None:
        from ..vdr import Reger  # dynamic import because of circular import
        if not isinstance(reger, Reger):
            raise TypeError(_WitnessInvalid)
        if reger.opened is not True or reger.env is None:
            raise ValueError(_WitnessInvalid)

    if owner is None:
        return

    if reger is None or mbx is None:
        raise ValueError(_WitnessInvalid)
    if not isinstance(mbx, Mailboxer):
        raise TypeError(_WitnessInvalid)
    if mbx.opened is not True or mbx.env is None:
        raise ValueError(_WitnessInvalid)
    if not isinstance(hby, Habery):
        raise TypeError(_WitnessInvalid)
    if (hby.inited is not True
            or hby.ks is None or hby.ks.opened is not True or hby.ks.env is None
            or hby.db is None or hby.db.opened is not True or hby.db.env is None):
        raise ValueError(_WitnessInvalid)

    if httpPort is None:
        raise ValueError(_WitnessInvalid)
    for port in (httpPort, tcpPort):
        if port is None:
            continue
        if type(port) is not int:  # excludes bool and int subclasses
            raise TypeError(_WitnessInvalid)
        if not 1 <= port <= 65535:
            raise ValueError(_WitnessInvalid)
    if tcpPort is not None and tcpPort == httpPort:
        raise ValueError(_WitnessInvalid)


def _witnessRegister(owner, resource, closer):
    """Hand one constructed resource to the owner, or close it locally.

    If registration raises any BaseException the resource counts as
    unregistered: its closer is attempted, a cleanup failure is kept as
    context, and the registration failure is re-raised."""
    try:
        owner(resource)
    except BaseException as ex:
        try:
            closer()
        except BaseException as cex:
            _chainLater(ex, cex)
        raise


def _witnessHttpError(diagnostic, code="witness.http.unhandled"):
    """Return a Falcon generic error handler that emits one fixed code.

    Specific HTTPError and HTTPStatus handlers keep precedence. The handler
    never logs, formats or exposes the exception; Falcon serializes the fresh
    500 it raises."""

    def handler(req, resp, ex, params):
        try:
            diagnostic(code)
        except Exception:
            pass
        raise falcon.HTTPInternalServerError() from None

    return handler


# Selected owner mode containment (ADR-011 Wave A, R3(b) and R4/F-76). Used only
# when setupWitness receives both owner and diagnostic; every other call keeps
# the original HIO ServerDoer, HttpEnd and stream objects.

_HTTP_CONTAINED = "witness.http.connection_contained"
_MAILBOX_FAILED = "witness.mailbox.stream_failed"

# The HIO 0.7.21 code objects that prove where a failure was raised.
_SERVICE = http.Server.service.__code__
_SERVICE_REQS = http.Server.serviceReqs.__code__
_SERVICE_REPS = http.Server.serviceReps.__code__
_PARSE = _httpServing.Requestant.parse.__code__
_RESPOND = _httpServing.Responder.service.__code__


def _emit(diagnostic, code):
    """Invoke the selected sink with one literal code (ADR-010 rule 4)."""
    try:
        diagnostic(code)
    except Exception:
        pass


def _failedConnection(server, ex):
    """Return the one connection whose own parser or responder raised ex.

    Attribution is proved from the exception's own traceback against the HIO
    0.7.21 call path, never inferred from state alone:

        ServerDoer.recur -> Server.service -> Server.serviceReqs -> Requestant.parse
        ServerDoer.recur -> Server.service -> Server.serviceReps -> Responder.service

    The loop locals of the service frame name the connection, the innermost of
    the four frames must belong to that very requestant or responder, and the
    object must still be the one the server holds for that connection. A
    parser failure additionally requires a generator parser that has finished
    (a finished generator alone is also normal completion, so it is never
    enough by itself) on an unfinished request. A responder failure requires
    an open, unfinished responder. Anything else returns None."""
    frames = []
    tb = ex.__traceback__
    while tb is not None and len(frames) < 4:
        frames.append(tb.tb_frame)
        tb = tb.tb_next
    try:
        if len(frames) < 4 or frames[1].f_code is not _SERVICE:
            return None
        outer, inner = frames[2], frames[3]
        if outer.f_locals.get("self") is not server or frames[1].f_locals.get("self") is not server:
            return None
        ca = outer.f_locals.get("ca")
        if outer.f_code is _SERVICE_REQS and inner.f_code is _PARSE:
            requestant = outer.f_locals.get("requestant")
            parser = getattr(requestant, "parser", None)
            if (requestant is None or inner.f_locals.get("self") is not requestant
                    or server.reqs.get(ca) is not requestant or requestant.ended
                    or not inspect.isgenerator(parser)
                    or inspect.getgeneratorstate(parser) != inspect.GEN_CLOSED):
                return None
            return ca
        if outer.f_code is _SERVICE_REPS and inner.f_code is _RESPOND:
            responder = outer.f_locals.get("responder")
            if (responder is None or inner.f_locals.get("self") is not responder
                    or server.reps.get(ca) is not responder or responder.ended or responder.closed):
                return None
            return ca
        return None
    finally:
        del frames


class _ContainedServerDoer(http.ServerDoer):
    """HIO HTTP ServerDoer for selected owner mode (R3(b)).

    Only recurrence is guarded. An ordinary exception from server.service()
    that is attributable to exactly one connection's failed parser or
    responder closes that connection through the public closeConnection
    within the same tick, emits one fixed code and lets the server continue.
    Unattributable errors, a failed or unverified close and every
    BaseException propagate unchanged to the owner."""

    def __init__(self, server, *, diagnostic, **kwa):
        super().__init__(server=server, **kwa)
        self.diagnostic = diagnostic

    def recur(self, tyme):
        try:
            self.server.service()
        except Exception as ex:
            server = self.server
            ca = _failedConnection(server, ex)
            if ca is None:
                raise
            server.closeConnection(ca)              # a failing close propagates
            if ca in server.reqs or ca in server.reps or ca in server.servant.ixes:
                raise
            _emit(self.diagnostic, _HTTP_CONTAINED)


class _ContainedStream:
    """Selected owner mode wrapper around a mailbox event stream (R4/F-76).

    Iterates the original QryRpyMailboxIterable, and through it the inner
    MailboxIterable, unchanged. Ordinary completion passes through. On an
    ordinary exception from either iterator it latches ended, emits one fixed
    code and raises StopIteration, so the HIO Responder ends the response and
    never calls the failed iterator again. BaseException propagates."""

    def __init__(self, stream, diagnostic):
        self.stream = stream
        self.diagnostic = diagnostic
        self.ended = False

    def __iter__(self):
        return self

    def __next__(self):
        if self.ended:
            raise StopIteration
        try:
            return next(self.stream)
        except StopIteration:
            self.ended = True
            raise
        except Exception:
            self.ended = True
            self.stream = None
        _emit(self.diagnostic, _MAILBOX_FAILED)
        raise StopIteration


def setupWitness(hby, alias="witness", mbx=None, aids=None, tcpPort=5631, httpPort=5632,
                 keypath=None, certpath=None, cafilepath=None, *, reger=None,
                 httpHost=None, tcpHost=None, owner=None, diagnostic=None, **kwa):
    """
    Setup witness controller and doers

    With every keyword-only control omitted (None) the graph, binds, doer list
    and exceptions are the original ones. Each control changes only its own
    dimension (ADR-012 L-5, L-6, L-8 and LC-DIAG).

    Parameters:
        reger (Reger | None): an open Reger borrowed by identity. No regDoer is
            created for it and it is never reopened or closed here.
        httpHost (str | None): HTTP listen host. None keeps the default.
            Not allowed with any TLS path.
        tcpHost (str | None): TCP listen host. None keeps the default.
        owner (Callable[[object], object] | None): owner mode. Requires reger,
            an open Mailboxer mbx, an initialized open Habery with an existing
            alias and valid ports. Each constructed resource (Clienter, raw
            HTTP servant, HTTP wrapper, optional raw TCP server) is passed to
            it immediately after construction; nothing binds before return.
        diagnostic (Callable[[str], object] | None): sink passed to the witness
            graph's named sites. None keeps the original presentation.
    """
    if not (diagnostic is None or callable(diagnostic)):
        raise TypeError("diagnostic must be callable or None")
    _witnessAdmit(hby, mbx, tcpPort, httpPort, keypath, certpath, cafilepath,
                  reger=reger, httpHost=httpHost, tcpHost=tcpHost, owner=owner)
    dkwa = {} if diagnostic is None else dict(diagnostic=diagnostic)
    contained = owner is not None and diagnostic is not None   # ADR-011 Wave A selected owner mode

    host = "0.0.0.0"
    if platform.system() == "Windows":
        host = "127.0.0.1"
    if httpHost is not None:
        host = httpHost
    cues = decking.Deck()
    doers = []

    # make hab
    hab = hby.habByName(name=alias)
    if hab is None:
        if owner is not None:
            raise ValueError("witness alias not found")
        hab = hby.makeHab(name=alias, transferable=False, **kwa)

    from ..vdr import Reger,Verifier  # dynamic import because of circular import

    borrowed = reger is not None
    if not borrowed:
        reger = Reger(name=hab.name, db=hab.db, temp=hby.temp)
    verfer = Verifier(hby=hby, reger=reger)

    mbx = mbx if mbx is not None else Mailboxer(name=alias, base=hby.base, temp=hby.temp)
    forwarder = ForwardHandler(hby=hby, mbx=mbx, **dkwa)
    exchanger = Exchanger(hby=hby, handlers=[forwarder])
    clienter = Clienter(**dkwa)
    if owner is not None:
        _witnessRegister(owner, clienter, clienter.closeClients)
    oobiery = Oobiery(hby=hby, clienter=clienter, **dkwa)

    app = falcon.App(cors_enable=True)
    if diagnostic is not None:
        app.add_error_handler(Exception, _witnessHttpError(diagnostic))
    loadEndingEnds(app=app, hby=hby, default=hab.pre)
    loadOobiingEnds(app=app, hby=hby, prefix="/ext")
    rep = Respondant(hby=hby, mbx=mbx, aids=aids)

    rvy = routing.Revery(db=hby.db, cues=cues)
    kvy = Kevery(db=hby.db,
                cf=hby.cf,
                enableKram=True,
                lax=True,
                local=False,
                rvy=rvy,
                cues=cues)
    kvy.registerReplyRoutes(router=rvy.rtr)

    from ..vdr import Tevery  # dynamic import because of circular import

    tvy = Tevery(reger=verfer.reger,
                 db=hby.db,
                 local=False,
                 cues=cues,
                 **dkwa)

    tvy.registerReplyRoutes(router=rvy.rtr)
    parser_version = kwa.get("version", hby.version)
    parser = parsing.Parser(framed=True,
                            kvy=kvy,
                            tvy=tvy,
                            exc=exchanger,
                            rvy=rvy,
                            version=parser_version)

    if contained:
        httpEnd = _ContainedHttpEnd(rxbs=parser.ims, mbx=mbx, diagnostic=diagnostic)
    else:
        httpEnd = HttpEnd(rxbs=parser.ims, mbx=mbx)
    app.add_route("/", httpEnd)
    receiptEnd = ReceiptEnd(hab=hab, inbound=cues, aids=aids, version=parser_version)
    app.add_route("/receipts", receiptEnd)
    queryEnd = QueryEnd(hab=hab, reger=reger)
    app.add_route("/query", queryEnd)

    if owner is None:
        server = createHttpServer(host, httpPort, app, keypath, certpath, cafilepath)
        if not server.reopen():
            raise RuntimeError(f"cannot create http server on port {httpPort}")
        httpServerDoer = http.ServerDoer(server=server)
    else:  # plain unbound servant and wrapper, each registered on construction
        httpServerDoer = _ownedHttp(host=host, port=httpPort, app=app, owner=owner, diagnostic=diagnostic)

    # setup doers
    if not borrowed:
        regDoer = BaserDoer(baser=reger)

    if tcpPort is not None:
        if owner is None:
            server = serving.Server(host="" if tcpHost is None else tcpHost, port=tcpPort)
            if not server.reopen():
                raise RuntimeError(f"cannot create tcp server on port {tcpPort}")
        else:
            server = _TrackingServer(host="" if tcpHost is None else tcpHost, port=tcpPort)
            _witnessRegister(owner, server, server.close)
        serverDoer = serving.ServerDoer(server=server)

        directant = Directant(hab=hab, server=server, verifier=verfer, **dkwa)
        doers.extend([directant, serverDoer])

    witStart = WitnessStart(hab=hab, parser=parser, cues=receiptEnd.outbound,
                            kvy=kvy, tvy=tvy, rvy=rvy, exc=exchanger, replies=rep.reps,
                            responses=rep.cues, queries=httpEnd.qrycues, **dkwa)

    if not borrowed:
        doers.append(regDoer)
    doers.extend([httpServerDoer, rep, witStart, receiptEnd, *oobiery.doers])
    return doers


def _ownedHttp(*, host, port, app, owner, diagnostic, mailbox=False, limits=None):
    """Construct the owned plain HTTP servant and its HIO wrapper.

    Each is registered with owner immediately on construction, before enter;
    nothing binds here. On a registration failure the unregistered object is
    closed and the failure propagates. With diagnostic the doer is the R3(b)
    _ContainedServerDoer, otherwise the plain HIO ServerDoer. mailbox selects
    the bounded M1 servant in place of the witness _TrackingServer. limits, a
    private _HttpLimits such as _W1Limits, selects the same bounded servant
    with those limits instead of the M1 ones.

    Returns:
        doer (http.ServerDoer): the HTTP server doer"""
    if limits is not None:
        servant = _M1Servant(ha=(host, port), eha=None, bs=limits.read, wl=None, tymeout=0.0, limits=limits)
    elif mailbox:
        servant = _M1Servant(ha=(host, port), eha=None, bs=_M1Servant.ReadPerTick, wl=None, tymeout=0.0)
    else:
        servant = _TrackingServer(ha=(host, port), eha=None, bufsize=8096, wl=None,
                                  tymeout=http.Server.Tymeout)
    _witnessRegister(owner, servant, servant.close)
    server = http.Server(host=host, port=port, app=app, servant=servant)
    _witnessRegister(owner, server, server.close)
    if mailbox or limits is not None:
        servant.reqs, servant.reps = server.reqs, server.reps
    if diagnostic is not None:
        return _ContainedServerDoer(server=server, diagnostic=diagnostic)
    return http.ServerDoer(server=server)


def setupMailbox(*, hby, hab, mbx, httpHost, httpPort, owner, diagnostic):
    """Assemble the M1 standalone mailbox over admitted, borrowed handles.

    Requires open persistent Habery and Mailboxer of one completely
    provisioned root, hab the bound local identifier, the literal loopback
    host and the bound integer port. Constructs no fallback identity,
    listener, Clienter or storage, and no witness, receipt, query, OOBI
    resolution or TEL component. The driver prepends HaberyDoer.

    Returns:
        doers (list): [contained HTTP doer, mailbox maintenance doer]"""
    if not callable(owner) or not callable(diagnostic):
        raise TypeError("owner and diagnostic must be callable")
    if type(httpHost) is not str or httpHost != "127.0.0.1":
        raise ValueError("mailbox listens on 127.0.0.1 only")
    if type(httpPort) is not int:
        raise TypeError("httpPort must be an int")
    if not 1 <= httpPort <= 65535:
        raise ValueError("httpPort out of range")
    if (not isinstance(hby, Habery) or hby.temp or not hby.db.opened
            or getattr(hby, "version", Version).major != Version.major):
        raise ValueError("mailbox needs an open persistent V2 Habery")
    if not isinstance(mbx, Mailboxer) or mbx.temp or not mbx.opened:
        raise ValueError("mailbox needs an open persistent Mailboxer")
    if hby.habs.get(getattr(hab, "pre", None)) is not hab:
        raise MailboxPolicyError("hab is not this habery's identifier")
    service = MailboxService(hby=hby, hab=hab, mbx=mbx, diagnostic=diagnostic)
    loc = hby.db.locs.get(keys=(hab.pre, "http"))
    if loc is None or loc.url != f"http://127.0.0.1:{httpPort}/":
        raise ValueError("httpPort is not the bound location")
    app = mailboxApp(service, errorHandler=_witnessHttpError(diagnostic, code="mailbox.http.unhandled"))
    httpDoer = _ownedHttp(host=httpHost, port=httpPort, app=app, owner=owner, diagnostic=diagnostic,
                          mailbox=True)
    httpDoer.server.servant.onTick = service.beginTick
    return [httpDoer, MailboxMaintenanceDoer(service=service)]


_M1Line = 1024
_M1Head = 32768
_M1Headers = 32
_M1Body = 16384
_M1Attach = 24576
_M1Token = re.compile(rb"\A[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")
_M1Length = re.compile(rb"\A[0-9]{1,9}\Z")
_M1Reasons = {400: b"Bad Request", 408: b"Request Timeout", 413: b"Content Too Large",
              414: b"URI Too Long", 431: b"Request Header Fields Too Large"}

# The bounded servant's limits. The mailbox keeps the _M1Servant class values
# and the _m1Gate defaults; a watcher passes _W1Limits (P7-W1 Limits table).
_HttpLimits = namedtuple("_HttpLimits", ("clients accepts releases read write receive input output queue "
                                         "line head headers headerBytes body attach oneShot"))
_W1Limits = _HttpLimits(clients=16, accepts=2, releases=2, read=4096, write=4096,
                        receive=1024 + 2 + 8192 + 2 + 32768, input=5.0, output=2.0, queue=32768,
                        line=1024, head=1024 + 2 + 8192 + 2, headers=24, headerBytes=8192, body=32768,
                        attach=4096, oneShot=True)


def _m1Gate(buf, limits=None):
    """Judge one staged M1 request before HIO sees any of it.

    Returns ("more",) while incomplete, ("refuse", status) for a request that
    must be refused before the parser, or ("ready", n) when the first n bytes
    are one complete request: CRLF framing, origin-form target, HTTP/1.x, at
    most 32 unique headers, no transfer coding, one decimal Content-Length
    (required for bodies) within the body and attachment limits. limits, an
    _HttpLimits, replaces the M1 line, head, header count, body and
    attachment limits and adds its aggregate limit on the header lines (each
    with its CRLF, after the request line and before the empty line)."""
    lineMax, headMax, headersMax, bodyMax, attachMax, headerBytes = (
        (_M1Line, _M1Head, _M1Headers, _M1Body, _M1Attach, None) if limits is None
        else (limits.line, limits.head, limits.headers, limits.body, limits.attach, limits.headerBytes))
    lineEnd = buf.find(b"\r\n")
    if lineEnd < 0:
        if len(buf) > lineMax:
            return ("refuse", 414)
        if b"\n" in buf or b"\r" in buf[:-1]:
            return ("refuse", 400)
        return ("more",)
    if lineEnd > lineMax:
        return ("refuse", 414)
    parts = buf[:lineEnd].split(b" ")
    if (len(parts) != 3 or not _M1Token.match(parts[0]) or not parts[1].startswith(b"/")
            or parts[2] not in (b"HTTP/1.1", b"HTTP/1.0")):
        return ("refuse", 400)
    end = buf.find(b"\r\n\r\n")
    region = buf if end < 0 else buf[:end + 4]
    if b"\n" in region.replace(b"\r\n", b"") or b"\r" in region.replace(b"\r\n", b"")[:-1]:
        return ("refuse", 400)
    if end < 0:
        if (len(buf) > headMax or buf.count(b"\r\n") - 1 > headersMax
                or (headerBytes is not None and len(buf) - lineEnd - 2 > headerBytes + 2)):
            return ("refuse", 431)
        return ("more",)
    head = end + 4
    lines = buf[lineEnd + 2:end].split(b"\r\n") if end > lineEnd else []
    if (head > headMax or len(lines) > headersMax
            or (headerBytes is not None and end + 2 - (lineEnd + 2) > headerBytes)):
        return ("refuse", 431)
    seen = {}
    for line in lines:
        name, sep, value = line.partition(b":")
        if not sep or not _M1Token.match(name):
            return ("refuse", 400)
        key = name.lower()
        if key in seen:
            return ("refuse", 400)
        seen[key] = value.strip(b" \t")
    if b"transfer-encoding" in seen:
        return ("refuse", 400)
    length = 0
    if b"content-length" in seen:
        if not _M1Length.match(seen[b"content-length"]):
            return ("refuse", 400)
        length = int(seen[b"content-length"])
        if length > bodyMax:
            return ("refuse", 413)
    elif parts[0] in (b"POST", b"PUT", b"PATCH"):
        return ("refuse", 400)
    if len(seen.get(b"cesr-attachment", b"")) > attachMax:
        return ("refuse", 413)
    if len(buf) < head + length:
        return ("more",)
    return ("ready", head + length)


class _M1Conn:
    """Per connection accounting held by the M1 servant."""

    def __init__(self, now):
        self.stage = bytearray()   # received, not yet handed to HIO
        self.received = 0          # lifetime receive bytes
        self.released = 0          # bytes handed to HIO
        self.since = now           # input deadline start
        self.progress = now        # last output progress
        self.closing = False


class _TrackingServer(serving.Server):
    """Plain TCP server that keeps custody of every socket it accepts.

    Owner mode only (ADR-012 L-6). Each socket returned by ``accept`` is held
    by strong object identity (never by fd number) until it is observed closed
    or closed here, so sockets that HIO queues in ``.axes``, pops before a
    Remoter exists, or replaces in ``.ixes`` are still released. It wraps the
    public HIO methods without copying their protocol logic. TLS is out of
    scope."""

    def __init__(self, *pa, **kwa):
        super().__init__(*pa, **kwa)
        self._tracked = dict()  # id(socket) -> socket, strong references

    def accept(self):
        """Accept as HIO does, tracking a returned socket before returning it."""
        cs, ca = super().accept()
        if cs is not None:
            try:
                self._tracked[id(cs)] = cs
            except BaseException as ex:
                try:
                    cs.close()
                except BaseException as cex:
                    _chainLater(ex, cex)
                raise
        return (cs, ca)

    def serviceAxes(self):
        """Service accepted sockets as HIO does, then release orphans.

        On failure custody is kept for the next service or for close. After
        success closed sockets are forgotten and each tracked socket that is
        neither queued in ``.axes`` nor held by a current Remoter is closed."""
        super().serviceAxes()
        held = {id(cs) for cs, _ in self.axes}
        held.update(id(ix.cs) for ix in self.ixes.values() if ix.cs is not None)
        first = None
        for key, sock in list(self._tracked.items()):
            if sock.fileno() == -1:
                del self._tracked[key]
                continue
            if key in held:
                continue
            try:
                sock.close()
            except BaseException as ex:
                if first is None:
                    first = ex
                else:
                    _chainLater(first, ex)
                continue
            del self._tracked[key]
        if first is not None:
            raise first

    def close(self):
        """Close the listener and every queued, indexed and tracked socket.

        Attempts the parent close, then each still-live socket independently,
        even after an earlier failure. Failed live handles stay reachable for a
        later attempt; repeated close of released resources is safe. The first
        failure is raised after every attempt, later ones kept as its context."""
        listener = self.ss
        socks, seen = [], set()
        candidates = list(self._tracked.values())
        candidates.extend(cs for cs, _ in self.axes)
        candidates.extend(ix.cs for ix in self.ixes.values() if ix.cs is not None)
        for sock in candidates:
            if id(sock) not in seen:
                seen.add(id(sock))
                socks.append(sock)

        first = None
        try:
            super().close()
        except BaseException as ex:
            first = ex

        failed = set()
        for sock in socks:
            if sock.fileno() != -1:
                try:
                    sock.close()
                except BaseException as ex:
                    failed.add(id(sock))
                    if first is None:
                        first = ex
                    else:
                        _chainLater(first, ex)
                    continue
            self._tracked.pop(id(sock), None)
        kept = [(cs, ca) for cs, ca in self.axes if id(cs) in failed]
        self.axes.clear()
        self.axes.extend(kept)

        if listener is not None and listener.fileno() != -1:
            try:
                listener.close()
            except BaseException as ex:
                if first is None:
                    first = ex
                else:
                    _chainLater(first, ex)
        if listener is not None and listener.fileno() == -1 and self.ss is listener:
            self.ss = None
            self.opened = False

        if first is not None:
            raise first


def createHttpServer(host, port, app, keypath=None, certpath=None, cafilepath=None):
    """
    Create an HTTP or HTTPS server depending on whether TLS key material is present

    Parameters:
        host (str): host to bind to for this server, or None for default of
            '0.0.0.0', all ifaces
        port (int): port to listen on for all HTTP(s) server instances
        app (Any): WSGI application instance to pass to the http.Server
            instance
        keypath (string): the file path to the TLS private key
        certpath (string): the file path to the TLS signed certificate
            (public key)
        cafilepath (string): the file path to the TLS CA certificate chain file

    Returns:
        hio.core.http.Server"""
    if keypath is not None and certpath is not None and cafilepath is not None:
        servant = tcp.ServerTls(certify=False,
                                keypath=keypath,
                                certpath=certpath,
                                cafilepath=cafilepath,
                                port=port)
        server = http.Server(host=host, port=port, app=app, servant=servant)
    else:
        server = http.Server(host=host, port=port, app=app)
    return server


class WitnessStart(doing.DoDoer):
    """ Doer to print witness prefix after initialization"""

    def __init__(self, hab, parser, kvy, tvy, rvy, exc, cues=None, replies=None, responses=None, queries=None, *,
                 diagnostic=None, **opts):
        """
        Parameters:
            diagnostic (Callable[[str], object] | None): optional sink. None
                keeps the original start print; a callable receives the fixed
                code ``witness.start.initialized`` instead (ADR-012 LC-DIAG).
        """
        if not (diagnostic is None or callable(diagnostic)):
            raise TypeError("diagnostic must be callable or None")
        self.diagnostic = diagnostic
        self.hab = hab
        self.parser = parser
        self.kvy = kvy
        self.tvy = tvy
        self.rvy = rvy
        self.exc = exc
        self.queries = queries if queries is not None else decking.Deck()
        self.replies = replies if replies is not None else decking.Deck()
        self.responses = responses if responses is not None else decking.Deck()
        self.cues = cues if cues is not None else decking.Deck()

        doers = [doing.doify(self.start), doing.doify(self.msgDo), doing.doify(self.escrowDo), doing.doify(self.cueDo)]
        super().__init__(doers=doers, **opts)

    def start(self, tymth=None, tock=0.0, **kwa):
        """ Prints witness name and prefix

        Parameters:
            tymth (function): injected function wrapper closure returned by .tymen() of
                Tymist instance. Calling tymth() returns associated Tymist .tyme.
            tock (float): injected initial tock value"""
        self.wind(tymth)
        self.tock = tock
        _ = (yield self.tock)

        while not self.hab.inited:
            yield self.tock

        if self.diagnostic is None:
            print("Witness", self.hab.name, ":", self.hab.pre)
        else:
            try:
                self.diagnostic("witness.start.initialized")
            except Exception:
                pass

    def msgDo(self, tymth=None, tock=0.0, **kwa):
        """
        Returns doifiable Doist compatibile generator method (doer dog) to process
            incoming message stream of .kevery

        Parameters:
            tymth (function): injected function wrapper closure returned by .tymen() of
                Tymist instance. Calling tymth() returns associated Tymist .tyme.
            tock (float): injected initial tock value

        Usage:
            add result of doify on this method to doers list

        Returns:
            generator: doifiable Doist compatible generator method"""
        self.wind(tymth)
        self.tock = tock
        _ = (yield self.tock)

        if self.parser.ims:
            logger.debug("Client %s received:\n%s\n...\n", self.kvy, self.parser.ims[:1024])
        done = yield from self.parser.parsator(local=True)  # process messages continuously
        return done  # should nover get here except forced close

    def escrowDo(self, tymth=None, tock=0.0, **kwa):
        """
         Returns doifiable Doist compatibile generator method (doer dog) to process
            .kevery and .tevery escrows.

        Parameters:
            tymth (function): injected function wrapper closure returned by .tymen() of
                Tymist instance. Calling tymth() returns associated Tymist .tyme.
            tock (float): injected initial tock value

        Usage:
            add result of doify on this method to doers list"""
        self.wind(tymth)
        self.tock = tock
        _ = (yield self.tock)

        while True:
            self.kvy.processEscrows()
            self.rvy.processEscrowReply()
            if self.tvy is not None:
                self.tvy.processEscrows()
            self.exc.processEscrow()

            yield

    def cueDo(self, tymth=None, tock=0.0, **kwa):
        """
         Returns doifiable Doist compatibile generator method (doer dog) to process
            .kevery.cues deque

        Doist Injected Attributes:
            g.tock = tock  # default tock attributes
            g.done = None  # default done state
            g.opts

        Parameters:
            tymth: injected function wrapper closure returned by .tymen() of
                Tymist instance. Calling tymth() returns associated Tymist .tyme.
            tock: injected initial tock value

        Usage:
            add result of doify on this method to doers list"""
        self.wind(tymth)
        self.tock = tock
        _ = (yield self.tock)

        while True:
            while self.cues:
                cue = self.cues.pull()  # self.cues.popleft()
                cueKin = cue["kin"]
                if cueKin == "stream":
                    self.queries.append(cue)
                else:
                    self.responses.append(cue)
                yield self.tock
            yield self.tock

class Indirector(doing.DoDoer):
    """
    Base class for Indirect Mode KERI Controller Doer with habitat and
    TCP Clients for talking to witnesses

    Subclass of DoDoer with doers list from do generator methods: .msgDo, .cueDo, and .escrowDo.

    Enables continuous scheduling of doers (do generator instances or functions)

    Implements Doist like functionality to allow nested scheduling of doers.
    Each DoDoer runs a list of doers like a Doist but using the tyme from its
    injected tymist as injected by its parent DoDoer or Doist.

    Scheduling hierarchy: Doist->DoDoer...->DoDoer->Doers

    Attributes:
        .done is Boolean completion state:
                True means completed
                Otherwise incomplete. Incompletion maybe due to close or abort.

            .opts is dict of injected options for its generator .do
            .doers is list of Doers or Doer like generator functions

    Attributes:
        hab (Habitat: local controller's context
        client (serving.Client): hio TCP client instance.
            Assumes operated by another doer.

    Properties:
        tyme (float): relative cycle time of associated Tymist, obtained
            via injected .tymth function wrapper closure.
        tymth (function): function wrapper closure returned by Tymist .tymeth()
            method.  When .tymth is called it returns associated Tymist .tyme.
            .tymth provides injected dependency on Tymist tyme base.
        tock (float): desired time in seconds between runs or until next run,
            non negative, zero means run asap

    Methods:
        .wind  injects ._tymth dependency from associated Tymist to get its .tyme
        .__call__ makes instance callable
        Appears as generator function that returns generator
        .do is generator method that returns generator
        .enter is enter context action method
        .recur is recur context action method or generator method
        .clean is clean context action method
        .exit is exit context method
        .close is close context method
        .abort is abort context method

    Hidden:
        ._tymth is injected function wrapper closure returned by .tymen() of
        associated Tymist instance that returns Tymist .tyme. when called.

        ._tock is hidden attribute for .tock property"""

    def __init__(self, hab, client, direct=True, doers=None, **kwa):
        """
        Initialize instance.

        Inherited Parameters:
            tymist: Tymist instance
            tock: float seconds initial value of .tock
            doers: list of doers (do generator instances, functions or methods)

        Parameters:
            hab: Habitat instance of local controller's context
            client: TCP Client instance
            direct: Boolean, True means direwct mode process cured receipts
                False means indirect mode don't process cue'ed receipts"""
        self.hab = hab
        self.client = client  # use client for both rx and tx
        self.direct = True if direct else False
        self.kevery = Kevery(db=self.hab.db,
                            lax=False,
                            local=False,
                            cloned=not self.direct,
                            direct=self.direct)
        self.parser = parsing.Parser(ims=self.client.rxbs,
                                     framed=True,
                                     kvy=self.kevery,
                                     version=self.hab.psr.version)
        doers = doers if doers is not None else []
        doers.extend([doing.doify(self.msgDo),
                      doing.doify(self.escrowDo)])
        if self.direct:
            doers.extend([doing.doify(self.cueDo)])

        super(Indirector, self).__init__(doers=doers, **kwa)
        if self.tymth:
            self.client.wind(self.tymth)

    def wind(self, tymth):
        """
        Inject new tymist.tymth as new ._tymth. Changes tymist.tyme base.
        Updates winds .tymer .tymth"""
        super(Indirector, self).wind(tymth)
        self.client.wind(tymth)

    def msgDo(self, tymth=None, tock=0.0, **kwa):
        """
        Returns doifiable Doist compatibile generator method (doer dog) to process
            incoming message stream of .kevery

        Doist Injected Attributes:
            g.tock = tock  # default tock attributes
            g.done = None  # default done state
            g.opts

        Parameters:
            tymth: injected function wrapper closure returned by .tymen() of
                Tymist instance. Calling tymth() returns associated Tymist .tyme.
            tock: injected initial tock value

        Usage:
            add result of doify on this method to doers list

        Returns:
            generator: doifiable Doist compatible generator method"""
        self.wind(tymth)
        self.tock = tock
        _ = (yield self.tock)

        if self.parser.ims:
            logger.debug("Client %s received:\n%s\n...\n", self.hab.pre, self.parser.ims[:1024])
        done = yield from self.parser.parsator(local=True)  # process messages continuously
        return done  # should nover get here except forced close

    def cueDo(self, tymth=None, tock=0.0, **kwa):
        """
         Returns doifiable Doist compatibile generator method (doer dog) to process
            .kevery.cues deque

        Doist Injected Attributes:
            g.tock = tock  # default tock attributes
            g.done = None  # default done state
            g.opts

        Parameters:
            tymth: injected function wrapper closure returned by .tymen() of
                Tymist instance. Calling tymth() returns associated Tymist .tyme.
            tock: injected initial tock value

        Usage:
            add result of doify on this method to doers list"""
        self.wind(tymth)
        self.tock = tock
        _ = (yield self.tock)

        while True:
            for msg in self.hab.processCuesIter(self.kevery.cues):
                self.sendMessage(msg, label="chit or receipt")
                yield  # throttle just do one cue at a time
            yield

    def escrowDo(self, tymth=None, tock=0.0, **kwa):
        """
         Returns doifiable Doist compatibile generator method (doer dog) to process
            .kevery escrows.

        Doist Injected Attributes:
            g.tock = tock  # default tock attributes
            g.done = None  # default done state
            g.opts

        Parameters:
            tymth: injected function wrapper closure returned by .tymen() of
                Tymist instance. Calling tymth() returns associated Tymist .tyme.
            tock: injected initial tock value

        Usage:
            add result of doify on this method to doers list"""
        self.wind(tymth)
        self.tock = tock
        _ = (yield self.tock)

        while True:
            self.kevery.processEscrows()
            yield

    def sendMessage(self, msg, label=""):
        """
        Sends message msg and loggers label if any"""
        self.client.tx(msg)  # send to remote
        logger.debug("%s sent %s:\n%s\n\n", self.hab.pre, label, bytes(msg))


class _M1Servant(_TrackingServer):
    """Bounded plain TCP servant for the M1 mailbox HTTP listener.

    Raw input is staged here and judged by _m1Gate; HIO's Requestant only
    ever sees one complete validated request, released at most four per
    tick globally and one per client, round robin. Reads are one bounded
    recv per client per tick and pause while a request is pending. Every
    refusal before the parser answers with an empty no-store response and
    closes. HIO's own service, serviceReqs and serviceReps run unchanged, so
    the R3(b) attribution of _ContainedServerDoer still applies.

    limits, an _HttpLimits, replaces the class limits for this instance (the
    watcher). Its oneShot serves one request per connection: reads stop after
    the first release, the connection closes once that response is sent, and
    any response, not only a stream, is cut beyond the output queue limit."""

    Clients = 32
    AcceptsPerTick = 4
    ReleasesPerTick = 4
    ReadPerTick = 8192
    WritePerTick = 8192
    ReceiveMax = 49152
    InputTime = 5.0
    OutputTime = 5.0
    QueueMax = 16384

    def __init__(self, *pa, monotonic=None, limits=None, **kwa):
        super().__init__(*pa, **kwa)
        self.monotonic = monotonic if monotonic is not None else time.monotonic
        self.limits = limits
        self.oneShot = False
        if limits is not None:
            self.Clients, self.AcceptsPerTick, self.ReleasesPerTick = limits.clients, limits.accepts, limits.releases
            self.ReadPerTick, self.WritePerTick, self.ReceiveMax = limits.read, limits.write, limits.receive
            self.InputTime, self.OutputTime, self.QueueMax = limits.input, limits.output, limits.queue
            self.oneShot = limits.oneShot
        self.conns = dict()
        self.reqs = dict()   # bound to the HTTP wrapper's views by _ownedHttp
        self.reps = dict()
        self.turn = 0
        self.releasedLastTick = 0
        self.onTick = None   # the service's per-tick hook, set by setupMailbox

    def serviceAccepts(self):
        """Accept at most four per tick; close any beyond 32 clients."""
        for _ in range(self.AcceptsPerTick):
            cs, ca = self.accept()
            if cs is None:
                break
            if len(self.ixes) + len(self.axes) >= self.Clients:
                cs.close()
                continue
            self.axes.append((cs, ca))

    def _refuse(self, ix, conn, status):
        ix.tx(b"HTTP/1.1 %d %s\r\nContent-Length: 0\r\nCache-Control: no-store\r\n"
              b"Connection: close\r\n\r\n" % (status, _M1Reasons[status]))
        conn.stage.clear()
        conn.closing = True

    def _cut(self, ca, ix):
        ix.cutoff = True
        stream = getattr(self.reps.get(ca), "iterator", None)
        close = getattr(stream, "close", None)
        if callable(close):
            close()

    def serviceReceivesAllIx(self):
        if self.onTick is not None:
            self.onTick()
        now = self.monotonic()
        cas = list(self.ixes)
        released = 0
        start = self.turn % len(cas) if cas else 0
        self.turn += 1
        for k in range(len(cas)):
            ca = cas[(start + k) % len(cas)]
            ix = self.ixes.get(ca)
            if ix is None:
                continue
            conn = self.conns.get(ca)
            if conn is None:
                conn = self.conns[ca] = _M1Conn(now)
            if conn.closing or ix.cutoff:
                continue
            rep = self.reps.get(ca)
            if rep is not None and rep.ended and getattr(rep, "evented", False):
                conn.closing = True          # no keep-alive reuse after a stream
                continue
            if self.oneShot and conn.released:
                if not ix.rxbs and (rep is None or rep.ended):
                    conn.closing = True      # one request per connection
                continue
            if ix.rxbs or (rep is not None and not rep.ended):
                conn.since = now             # one pending request; reads pause
                continue
            budget = min(self.ReadPerTick, self.ReceiveMax - conn.received)
            if budget > 0:
                ix.bs = budget
                try:
                    data = ix.receive()
                except OSError:
                    ix.cutoff = True
                    continue
                if data:
                    conn.stage.extend(data)
                    conn.received += len(data)
                elif ix.cutoff:
                    continue
            verdict = _m1Gate(bytes(conn.stage), self.limits) if conn.stage else ("more",)
            if verdict[0] == "refuse":
                self._refuse(ix, conn, verdict[1])
            elif verdict[0] == "ready":
                if released < self.ReleasesPerTick:
                    n = verdict[1]
                    ix.rxbs.extend(conn.stage[:n])
                    del conn.stage[:n]
                    conn.released += n
                    conn.since = now
                    released += 1
            elif conn.received >= self.ReceiveMax:
                self._refuse(ix, conn, 413)
            elif now - conn.since > self.InputTime:
                if conn.stage:
                    self._refuse(ix, conn, 408)
                else:
                    conn.closing = True
        self.releasedLastTick = released
        for ca in list(self.conns):
            if ca not in self.ixes:
                del self.conns[ca]

    def serviceSendsAllIx(self):
        now = self.monotonic()
        for ca, ix in list(self.ixes.items()):
            conn = self.conns.get(ca)
            if ix.cutoff:
                continue
            if ix.txbs:
                rep = self.reps.get(ca)
                if (rep is not None and (self.oneShot or getattr(rep, "evented", False))
                        and len(ix.txbs) > self.QueueMax):
                    self._cut(ca, ix)
                    continue
                try:
                    count = ix.send(bytes(ix.txbs[:self.WritePerTick]))
                except OSError:
                    self._cut(ca, ix)
                    continue
                del ix.txbs[:count]
                if conn is not None:
                    if count:
                        conn.progress = now
                    elif now - conn.progress > self.OutputTime:
                        self._cut(ca, ix)
                        continue
            elif conn is not None:
                conn.progress = now
            if conn is not None and conn.closing and not ix.txbs:
                ix.cutoff = True


class MailboxDirector(doing.DoDoer):
    """
    Class for Indirect Mode KERI Controller Doer with habitat and
    TCP Clients for talking to witnesses

    Subclass of DoDoer with doers list from do generator methods: .msgDo, .cueDo, and .escrowDo.

    Enables continuous scheduling of doers (do generator instances or functions)

    Implements Doist like functionality to allow nested scheduling of doers.
    Each DoDoer runs a list of doers like a Doist but using the tyme from its
    injected tymist as injected by its parent DoDoer or Doist.

    Scheduling hierarchy: Doist->DoDoer...->DoDoer->Doers

    Attributes:
        .done is Boolean completion state:
                True means completed
                Otherwise incomplete. Incompletion maybe due to close or abort.

            .opts is dict of injected options for its generator .do
            .doers is list of Doers or Doer like generator functions

    Attributes:
        hby (Habitat: local controller's context

    Properties:
        hby (Habery): the Habery in which mailbox messages are routed
        verifier (Verifier): TEL event acceptor and validator
        exchanger (Exchanger): Exchange (exn) message delivery component
        rep (Respondant): Respondant for reply messages
        cues (Deck): Queue for new actions to schedule shared between the Revery, Kevery (and Kever), and Tevery (and Tever)

    Methods:
        .wind  injects ._tymth dependency from associated Tymist to get its .tyme
        .__call__ makes instance callable
        Appears as generator function that returns generator
        .do is generator method that returns generator
        .enter is enter context action method
        .recur is recur context action method or generator method
        .clean is clean context action method
        .exit is exit context method
        .close is close context method
        .abort is abort context method

    Hidden:
        ._tymth is injected function wrapper closure returned by .tymen() of
        associated Tymist instance that returns Tymist .tyme. when called.

        ._tock is hidden attribute for .tock property"""

    def __init__(self, hby, topics, ims=None, verifier=None, kvy=None, exc=None, rep=None, cues=None, rvy=None,
                 tvy=None, witnesses=True, version=None, gvrsn=None, kind=None, *, diagnostic=None, **kwa):
        """
        Initialize instance.

        Inherited Parameters:
            tymist: Tymist instance
            tock: float seconds initial value of .tock
            doers: list of doers (do generator instances, functions or methods)

        Parameters:
            hab: Habitat instance of local controller's context
            client: TCP Client instance
            direct: Boolean, True means direwct mode process cured receipts
                False means indirect mode don't process cue'ed receipts
            diagnostic (Callable[[str], object] | None): optional sink passed to
                every Poller this director creates. None keeps the original
                presentation; a callable receives fixed code strings instead
                (ADR-010)."""
        if not (diagnostic is None or callable(diagnostic)):
            raise TypeError("diagnostic must be callable or None")
        self.diagnostic = diagnostic
        self.hby = hby
        self.verifier = verifier
        self.exchanger = exc
        self.rep = rep
        self.topics = topics
        self.pollers = list()
        self.prefixes = oset()
        self.cues = cues if cues is not None else decking.Deck()
        self.witnesses = witnesses
        self.version = version
        self.gvrsn = version if gvrsn is None else gvrsn
        self.kind = kind

        self.ims = ims if ims is not None else bytearray()

        doers = []
        doers.extend([doing.doify(self.pollDo),
                      doing.doify(self.msgDo),
                      doing.doify(self.escrowDo)])

        self.rtr = routing.Router()
        self.rvy = rvy if rvy is not None else routing.Revery(db=self.hby.db, rtr=self.rtr, cues=cues,
                                                              lax=True, local=False)

        #  needs unique kevery with ims per remoter connnection
        self.kvy = kvy if kvy is not None else Kevery(db=self.hby.db,
                                                        cues=self.cues,
                                                        rvy=self.rvy,
                                                        lax=True,
                                                        local=False,
                                                        direct=False)
        self.kvy.registerReplyRoutes(self.rtr)

        if self.verifier is not None:
            from ..vdr import Tevery  # dynamic import because of circular import

            self.tvy = tvy if tvy is not None else Tevery(reger=self.verifier.reger,
                                                          db=self.hby.db, rvy=self.rvy,
                                                          lax=True, local=False, cues=self.cues)
            self.tvy.registerReplyRoutes(self.rtr)
        else:
            self.tvy = None

        self._registerAuxiliaryRoutes()
        parser_version = self.version if self.version is not None else Version
        self.parser = parsing.Parser(ims=self.ims,
                                     framed=True,
                                     kvy=self.kvy,
                                     tvy=self.tvy,
                                     exc=self.exchanger,
                                     rvy=self.rvy,
                                     vry=self.verifier,
                                     version=parser_version)

        super(MailboxDirector, self).__init__(doers=doers, **kwa)

    def _registerAuxiliaryRoutes(self):
        """Use the Habery's IPEX handler with the mailbox's own processors."""
        auxiliary = getattr(self.hby.kvy.queryHandler, "__self__", None)
        if auxiliary is not None:
            from ..acdc.auxing import AuxiliaryHandler
            if isinstance(auxiliary, AuxiliaryHandler):
                auxiliary.registerRoutes(self.kvy, self.rvy.rtr)

    def wind(self, tymth):
        """
        Inject new tymist.tymth as new ._tymth. Changes tymist.tyme base.
        Updates winds .tymer .tymth"""
        super(MailboxDirector, self).wind(tymth)

    def pollDo(self, tymth=None, tock=0.0, **kwa):
        """
        Returns:
            doifiable Doist compatible generator method

        Usage:
            add result of doify on this method to doers list"""
        # enter context
        self.wind(tymth)
        self.tock = tock
        _ = (yield self.tock)

        habs = list(self.hby.habs.values())
        for hab in habs:
            if hab.accepted:
                self.addPollers(hab)
                _ = (yield self.tock)

        while True:
            pres = oset(self.hby.habs.keys())
            if new := pres - self.prefixes:
                for pre in new:
                    hab = self.hby.habs[pre]
                    if hab.accepted:
                        self.addPollers(hab=hab)
                        _ = (yield self.tock)

            for msg in self.processPollIter():
                self.ims.extend(msg)
                _ = (yield self.tock)
            _ = (yield self.tock)

    def addPollers(self, hab):
        """ add mailbox pollers for every witness for this prefix identifier

        Parameters:
            hab (Hab): the Hab of the prefix"""
        for (_, erole, eid), end in hab.db.ends.getTopItemIter(keys=(hab.pre, Roles.mailbox)):
            if end.allowed:
                poller = Poller(hab=hab, topics=self.topics, witness=eid,
                                version=self.version, gvrsn=self.gvrsn, kind=self.kind,
                                **self._pollerDiagnostic())
                self.pollers.append(poller)
                self.extend([poller])

        if self.witnesses:
            wits = hab.kever.wits
            for wit in wits:
                poller = Poller(hab=hab, topics=self.topics, witness=wit,
                                version=self.version, gvrsn=self.gvrsn, kind=self.kind,
                                **self._pollerDiagnostic())
                self.pollers.append(poller)
                self.extend([poller])

        self.prefixes.add(hab.pre)

    def addPoller(self, hab, witness):
        poller = Poller(hab=hab, topics=self.topics, witness=witness,
                        version=self.version, gvrsn=self.gvrsn, kind=self.kind,
                        **self._pollerDiagnostic())
        self.pollers.append(poller)
        self.extend([poller])

    def _pollerDiagnostic(self):
        """Keyword arguments giving an owned Poller this director's sink; empty
        when none was selected, so default construction is unchanged."""
        return {} if self.diagnostic is None else dict(diagnostic=self.diagnostic)

    def processPollIter(self):
        """
        Iterate through cues and yields one or more responses for each cue."""

        mail = []
        for poller in self.pollers:  # get responses from all behaviors
            while poller.msgs:
                msg = poller.msgs.popleft()
                mail.append(msg)

        while mail:  # iteratively process each response in responses
            msg = mail.pop(0)
            yield msg

    def msgDo(self, tymth=None, tock=0.0, **kwa):
        """
        Returns doifiable Doist compatibile generator method (doer dog) to process
            incoming message stream of .kevery

        Doist Injected Attributes:
            g.tock = tock  # default tock attributes
            g.done = None  # default done state
            g.opts

        Parameters:
            tymth: injected function wrapper closure returned by .tymen() of
                Tymist instance. Calling tymth() returns associated Tymist .tyme.
            tock: injected initial tock value

        Usage:
            add result of doify on this method to doers list

        Returns:
            generator: doifiable Doist compatible generator method"""
        self.wind(tymth)
        self.tock = tock
        _ = (yield self.tock)

        self._registerAuxiliaryRoutes()
        done = yield from self.parser.parsator(local=True)  # process messages continuously
        return done  # should nover get here except forced close

    def escrowDo(self, tymth=None, tock=0.0, **kwa):
        """
         Returns doifiable Doist compatibile generator method (doer dog) to process
            .kevery escrows.

        Doist Injected Attributes:
            g.tock = tock  # default tock attributes
            g.done = None  # default done state
            g.opts

        Parameters:
            tymth: injected function wrapper closure returned by .tymen() of
                Tymist instance. Calling tymth() returns associated Tymist .tyme.
            tock: injected initial tock value

        Usage:
            add result of doify on this method to doers list"""
        self.wind(tymth)
        self.tock = tock
        _ = (yield self.tock)

        while True:
            self.kvy.processEscrows()
            self.rvy.processEscrowReply()
            if self.exchanger is not None:
                self.exchanger.processEscrow()
            if self.tvy is not None:
                self.tvy.processEscrows()
            if self.verifier is not None:
                self.verifier.processEscrows()

            yield

    @property
    def times(self):
        times = dict()
        for poller in self.pollers:  # get responses from all pollers
            times |= poller.times

        return times


class Poller(doing.DoDoer):
    """
    Polls remote SSE endpoint for event that are KERI messages to be processed"""

    def __init__(self, hab, witness, topics, msgs=None, retry=1000, version=None, gvrsn=None, kind=None, *,
                 diagnostic=None, **kwa):
        """
        Returns doist compatible doing.Doer that polls a witness for mailbox messages
        as SSE events

        Parameters:
            hab:
            witness:
            topics:
            msgs:
            diagnostic (Callable[[str], object] | None): optional sink for this
                instance's diagnostics. None keeps the original presentation; a
                callable receives a fixed code string instead (ADR-010)."""
        if not (diagnostic is None or callable(diagnostic)):
            raise TypeError("diagnostic must be callable or None")
        self.diagnostic = diagnostic
        self.hab = hab
        self.pre = hab.pre
        self.witness = witness
        self.topics = topics
        self.retry = retry
        self.version = version
        self.gvrsn = version if gvrsn is None else gvrsn
        self.kind = kind
        self.msgs = None if msgs is not None else decking.Deck()
        self.times = dict()

        doers = [doing.doify(self.eventDo)]

        super(Poller, self).__init__(doers=doers, **kwa)

    def eventDo(self, tymth=None, tock=0.0, **kwa):
        """
        Returns:
            doifiable Doist compatible generator method

        Usage:
            add result of doify on this method to doers list"""
        self.wind(tymth)
        self.tock = tock
        _ = (yield self.tock)

        witrec = self.hab.db.tops.get((self.pre, self.witness))
        if witrec is None:
            witrec = TopicsRecord(topics=dict())

        while self.retry > 0:
            try:
                client, clientDoer = httpClient(self.hab, self.witness)
            except MissingEntryError as e:
                if self.diagnostic is None:
                    traceback.print_exception(e, file=sys.stderr)  # logging
                else:
                    try:
                        self.diagnostic("poller.client.missing_entry")
                    except Exception:
                        pass
                yield self.tock
                continue

            self.extend([clientDoer])

            topics = dict()
            q = dict(pre=self.pre, topics=topics)
            for topic in self.topics:
                if topic in witrec.topics:
                    topics[topic] = witrec.topics[topic] + 1
                else:
                    topics[topic] = 0

            kwa = dict()
            if self.version is not None:
                kwa["version"] = self.version
            if self.gvrsn is not None:
                kwa["gvrsn"] = self.gvrsn
            if self.kind is not None:
                kwa["kind"] = self.kind
            elif (self.version if self.version is not None else Version).major == Version.major:
                # V2 mbx query with no kind: JSON, because CESR-native fails at HTTP intake (H-22/F-64)
                kwa["kind"] = Kinds.json
            if isinstance(self.hab, GroupHab):
                msg = self.hab.mhab.query(pre=self.pre, src=self.witness, route="mbx", query=q,
                                          **kwa)
            else:
                msg = self.hab.query(pre=self.pre, src=self.witness, route="mbx", query=q, **kwa)

            createCESRRequest(msg, client, dest=self.witness)

            while client.requests:
                yield self.tock

            created = nowUTC()
            while True:

                now = nowUTC()
                if now - created > datetime.timedelta(seconds=30):
                    self.remove([clientDoer])
                    break

                while client.events:
                    evt = client.events.popleft()
                    if "retry" in evt:
                        self.retry = evt["retry"]
                    if "id" not in evt or "data" not in evt or "name" not in evt:
                        if self.diagnostic is None:
                            logger.error(f"bad mailbox event: {evt}")
                        else:
                            try:
                                self.diagnostic("poller.event.malformed")
                            except Exception:
                                pass
                        continue
                    idx = evt["id"]
                    msg = evt["data"]
                    tpc = evt["name"]

                    if not idx or not msg or not tpc:
                        if self.diagnostic is None:
                            logger.error(f"bad mailbox event: {evt}")
                        else:
                            try:
                                self.diagnostic("poller.event.malformed")
                            except Exception:
                                pass
                        continue

                    self.msgs.append(msg.encode("utf=8"))
                    yield self.tock

                    witrec.topics[tpc] = int(idx)
                    self.times[tpc] = nowUTC()
                    self.hab.db.tops.pin((self.pre, self.witness), witrec)

                yield 0.25
            yield self.retry / 1000


class HttpEnd:
    """
    HTTP handler that accepts and KERI events POSTed as the body of a request with all attachments to
    the message as a CESR attachment HTTP header.  KEL Messages are processed and added to the database
    of the provided Habitat.

    This also handles `req`, `exn` and `tel` messages that respond with a KEL replay."""

    TimeoutQNF = 30
    TimeoutMBX = 5

    def __init__(self, rxbs=None, mbx=None, qrycues=None):
        """
        Create the KEL HTTP server from the Habitat with an optional Falcon App to
        register the routes with.

        Parameters
             rxbs (bytearray): output queue of bytes for message processing
             mbx (Mailboxer): Mailbox storage
             qrycues (Deck): inbound qry response queues"""
        self.rxbs = rxbs if rxbs is not None else bytearray()

        self.mbx = mbx
        self.qrycues = qrycues if qrycues is not None else decking.Deck()

    def on_post(self, req, rep):
        """
        Handles POST for KERI event messages.

        Parameters:
            req (Request) Falcon HTTP request
            rep (Response) Falcon HTTP response

        .. code-block:: none

            ---
            summary:  Accept KERI events with attachment headers and parse
            description:  Accept KERI events with attachment headers and parse.
            tags:
               - Events
            requestBody:
               required: true
               content:
                 application/json:
                   schema:
                     type: object
                     description: KERI event message
            responses:
               200:
                  description: Mailbox query response for server sent events
               204:
                  description: KEL or EXN event accepted."""
        if req.method == "OPTIONS":
            rep.status = falcon.HTTP_200
            return

        rep.set_header('Cache-Control', "no-cache")
        rep.set_header('connection', "close")

        cr = parseCesrHttpRequest(req=req)
        serder = serdering.SerderKERI(sad=cr.payload, verify=False)
        msg = bytearray(serder.raw)
        msg.extend(cr.attachments.encode("utf-8"))

        self.rxbs.extend(msg)

        if serder.proto in ("ACDC",):
            rep.set_header('Content-Type', "application/json")
            rep.status = falcon.HTTP_204
        else:
            ilk = serder.sad["t"]
            if ilk in (Ilks.icp, Ilks.rot, Ilks.ixn, Ilks.dip, Ilks.drt, Ilks.exn, Ilks.rpy, Ilks.xip):
                rep.set_header('Content-Type', "application/json")
                rep.status = falcon.HTTP_204
            elif ilk in (Ilks.vcp, Ilks.vrt, Ilks.iss, Ilks.rev, Ilks.bis, Ilks.brv):
                rep.set_header('Content-Type', "application/json")
                rep.status = falcon.HTTP_204
            elif ilk in (Ilks.qry,):
                if serder.sad["r"] in ("mbx",):
                    rep.set_header('Content-Type', "text/event-stream")
                    rep.status = falcon.HTTP_200
                    rep.stream = QryRpyMailboxIterable(mbx=self.mbx, cues=self.qrycues, said=serder.said)
                else:
                    rep.set_header('Content-Type', "application/json")
                    rep.status = falcon.HTTP_204

    def on_put(self, req, rep):
        """
        Handles PUT for KERI mbx event messages.

        Parameters:
            req (Request) Falcon HTTP request
            rep (Response) Falcon HTTP response

        .. code-block:: none

            ---
            summary:  Accept KERI events with attachment headers and parse
            description:  Accept KERI events with attachment headers and parse.
            tags:
               - Events
            requestBody:
               required: true
               content:
                 application/json:
                   schema:
                     type: object
                     description: KERI event message
            responses:
               200:
                  description: Mailbox query response for server sent events
               204:
                  description: KEL or EXN event accepted."""
        if req.method == "OPTIONS":
            rep.status = falcon.HTTP_200
            return

        rep.set_header('Cache-Control', "no-cache")
        rep.set_header('connection', "close")

        self.rxbs.extend(req.bounded_stream.read())

        rep.set_header('Content-Type', "application/json")
        rep.status = falcon.HTTP_204


class QryRpyMailboxIterable:

    def __init__(self, cues, mbx, said, retry=5000):
        self.mbx = mbx
        self.retry = retry
        self.cues = cues
        self.said = said
        self.iter = None

    def __iter__(self):
        return self

    def __next__(self):
        if self.iter is None:
            if self.cues:
                cue = self.cues.pull()
                serder = cue["serder"]
                if serder.said == self.said:
                    kin = cue["kin"]
                    if kin == "stream":
                        self.iter = iter(MailboxIterable(mbx=self.mbx, pre=cue["pre"], topics=cue["topics"],
                                                         retry=self.retry))
                else:
                    self.cues.append(cue)

            return b''

        return next(self.iter)


class MailboxIterable:
    TimeoutMBX = 30000000

    def __init__(self, mbx, pre, topics, retry=5000):
        self.mbx = mbx
        self.pre = pre
        self.topics = topics
        self.retry = retry

    def __iter__(self):
        self.start = self.end = time.perf_counter()
        return self

    def __next__(self):
        if self.end - self.start < self.TimeoutMBX:
            if self.start == self.end:
                self.end = time.perf_counter()
                return bytearray(f"retry: {self.retry}\n\n".encode("utf-8"))

            data = bytearray()
            for topic, idx in self.topics.items():
                key = self.pre + topic
                for fn, _, msg in self.mbx.cloneTopicIter(key, idx):
                    data.extend(bytearray("id: {}\nevent: {}\nretry: {}\ndata: ".format(fn, topic, self.retry)
                                          .encode("utf-8")))
                    data.extend(msg)
                    data.extend(b'\n\n')
                    idx = idx + 1
                    self.start = time.perf_counter()

                self.topics[topic] = idx
            self.end = time.perf_counter()
            return data

        raise StopIteration


class _ContainedHttpEnd(HttpEnd):
    """HttpEnd for selected owner mode (R4/F-76): a mailbox stream that the
    original on_post builds is wrapped in _ContainedStream. Every other
    response, and on_put, is the original behavior."""

    def __init__(self, rxbs=None, mbx=None, qrycues=None, *, diagnostic):
        super().__init__(rxbs=rxbs, mbx=mbx, qrycues=qrycues)
        self.diagnostic = diagnostic

    def on_post(self, req, rep):
        super().on_post(req, rep)
        if type(rep.stream) is QryRpyMailboxIterable:
            rep.stream = _ContainedStream(rep.stream, self.diagnostic)


class ReceiptEnd(doing.DoDoer):
    """ Endpoint class for Witnessing receipting functionality

     Most times a witness will be able to return its receipt for an event inband.  This API
     will provide that functionality.  When an event needs to be escrowed, this POST API
     will return a 202 and also provides a generic GET API for retrieving a receipt for any
     event."""

    def __init__(self, hab, inbound=None, outbound=None, aids=None, version=None):
        self.hab = hab
        self.inbound = inbound if inbound is not None else decking.Deck()
        self.outbound = outbound if outbound is not None else decking.Deck()
        self.aids = aids
        self.receipts = set()
        self.version = version if version is not None else self.hab.psr.version
        self.psr = parsing.Parser(framed=True,
                                  kvy=self.hab.kvy,
                                  version=self.version)

        super(ReceiptEnd, self).__init__(doers=[doing.doify(self.interceptDo)])

    def on_post(self, req, rep):
        """  Receipt POST endpoint handler

        Parameters:
            req (Request): Falcon HTTP request object
            rep (Response): Falcon HTTP response object"""

        if req.method == "OPTIONS":
            rep.status = falcon.HTTP_200
            return

        rep.set_header('Cache-Control', "no-cache")
        rep.set_header('connection', "close")

        cr = parseCesrHttpRequest(req=req)
        serder = serdering.SerderKERI(sad=cr.payload, kind=Kinds.json)

        pre = serder.ked["i"]
        if self.aids is not None and pre not in self.aids:
            raise falcon.HTTPBadRequest(description=f"invalid AID={pre} for witnessing receipting")

        ilk = serder.ked["t"]
        if ilk not in (Ilks.icp, Ilks.rot, Ilks.ixn, Ilks.dip, Ilks.drt):
            raise falcon.HTTPBadRequest(description=f"invalid event type ({ilk})for receipting")

        msg = bytearray(serder.raw)
        msg.extend(cr.attachments.encode("utf-8"))

        self.psr.parseOne(ims=msg, local=True)

        if pre in self.hab.kevers:
            kever = self.hab.kevers[pre]
            wits = kever.wits

            if self.hab.pre not in wits:
                raise falcon.HTTPBadRequest(description=f"{self.hab.pre} is not a valid witness for {pre} event at "
                                                        f"{serder.sn}: wits={wits}")

            rct = self.hab.receipt(serder, framed=True,
                                   version=self.version, kind=serder.kind,
                                   gvrsn=self.version)

            self.psr.parseOne(bytes(rct))

            rep.set_header('Content-Type', CESR_CONTENT_TYPE)
            rep.status = falcon.HTTP_200
            rep.data = bytes(rct)
        else:
            rep.status = falcon.HTTP_202

    def on_get(self, req, rep):
        """  Receipt GET endpoint handler

        Parameters:
            req (Request): Falcon HTTP request object
            rep (Response): Falcon HTTP response object"""
        pre = req.get_param("pre")
        sn = req.get_param_as_int("sn")
        said = req.get_param("said")

        if pre is None:
            raise falcon.HTTPBadRequest(description="query param 'pre' is required")

        preb = pre.encode("utf-8")

        if sn is None and said is None:
            raise falcon.HTTPBadRequest(description="either 'sn' or 'said' query param is required")

        if sn is not None:
            said = self.hab.db.kels.getLast(keys=preb, on=sn)
        if said is None:
            raise falcon.HTTPNotFound(description=f"event for {pre} at {sn} ({said}) not found")
        said = said.encode("utf-8")
        if not (serder := self.hab.db.evts.get(keys=(preb, said))):
            raise falcon.HTTPNotFound(description="Missing event for dig={}.".format(said))
        if serder.sn > 0:
            wits = [wit.qb64 for wit in self.hab.kvy.fetchWitnessState(pre, serder.sn)]
        else:
            wits = serder.ked["b"]

        if self.hab.pre not in wits:
            raise falcon.HTTPBadRequest(description=f"{self.hab.pre} is not a valid witness for {pre} event at "
                                                    f"{serder.sn}, {wits}")
        rserder = receipt(pre=pre,
                          sn=sn,
                          said=said.decode("utf-8"),
                          version=self.version,
                          gvrsn=self.version,
                          kind=serder.kind)
        rct = bytearray(rserder.raw)
        if wigers := self.hab.db.wigs.get(keys=(preb, said)):
            rct.extend(Counter(Codens.WitnessIdxSigs, count=len(wigers),
                               version=self.version).qb64b)
            for wiger in wigers:
                rct.extend(wiger.qb64b)

        rep.set_header('Content-Type', CESR_CONTENT_TYPE)
        rep.status = falcon.HTTP_200
        rep.data = bytes(rct)

    def interceptDo(self, tymth=None, tock=0.0, **kwa):
        """
         Returns doifiable Doist compatibile generator method (doer dog) to process
            Kevery and Tevery cues deque

        Usage:
            add result of doify on this method to doers list"""
        # enter context
        self.wind(tymth)
        self.tock = tock
        _ = (yield self.tock)

        while True:
            while self.inbound:  # iteratively process each cue in cues
                cue = self.inbound.popleft()
                cueKin = cue["kin"]  # type or kind of cue

                if cueKin in ("receipt",):  # cue to receipt a received event from other pre
                    serder = cue["serder"]  # Serder of received event for other pre
                    if serder.saidb in self.receipts:
                        self.receipts.remove(serder.saidb)
                    else:
                        self.outbound.append(cue)

                else:
                    self.outbound.append(cue)

                yield self.tock

            yield self.tock


class QueryEnd:
    """ Endpoint class for quering witness for KELs and TELs using HTTP GET"""

    def __init__(self, hab, reger):
        self.hab = hab
        self.reger = reger

    def on_get(self, req, rep):
        """ Handles GET requests to query KEL or TEL events of a pre from a witness.

            Parameters:
                req (Request) Falcon HTTP request
                rep (Response) Falcon HTTP response

                Query Parameters:
                typ (string): The type of event data to query for. Accepted values are:
                    - 'kel': Retrieve KEL events for a specified 'pre'.
                    - 'tel': Retrieve TEL events  based on 'reg' or 'vcid'.

                pre (string, optional): For 'kel' queries, the specific 'pre' to query.
                sn (int, optional): For "kel" queries. If provided, returns events with seq-num >= sn.

                reg (string, optional): For 'tel' queries, registry pre. Required if vcid not provided.
                vcid (string, optional): For 'tel' queries, credential said. Required if reg not provided.

                Response:
                    - 200 OK: Returns event data in "application/cesr" format.
                    - 400 Bad Request: Returned if required query parameters are missing or if an invalid `typ` is specified.

                Example:
                    - /query?typ=kel&pre=ELZ1KBCFOmdj1RPu6kMUnzgMBTl4YsHfpw7wIGvLgW5W
                    - /query?typ=kel&pre=ELZ1KBCFOmdj1RPu6kMUnzgMBTl4YsHfpw7wIGvLgW5W&sn=5
                    - /query?typ=tel&reg=EHrbPfpRLU9wpFXTzGY-LIo2FjMiljjEnt238eWHb7yZ&vcid=EO5y0jMXS5XKTYBKjCUPmNKPr1FWcWhtKwB2Go2ozvr0"""

        typ = req.get_param("typ")

        if not typ:
            raise falcon.HTTPBadRequest(description="'typ' query param is required")

        if typ == "kel":
            pre = req.get_param("pre")

            if not pre:
                raise falcon.HTTPBadRequest(description="'pre' query param is required")

            evnts = bytearray()

            sn = req.get_param_as_int("sn")
            vrsn = self.hab.kevers[pre].serder.pvrsn if pre in self.hab.kevers else Version
            if sn is not None: ## query for event with seq-num >= sn
                dig = self.hab.db.kels.getLast(keys=pre, on=sn)
                if dig is None:
                    raise falcon.HTTPBadRequest(description=f"non-existant event at seq-num {sn}")
                for dig in self.hab.db.kels.getAllIter(keys=pre, on=sn):
                    try:
                        dig = dig.encode("utf-8")
                        msg = self.hab.db.cloneEvtMsg(pre=pre, fn=0, dig=dig, version=vrsn)
                    except Exception:
                        continue  # skip this event
                    evnts.extend(msg)
            else:
                for msg in self.hab.db.clonePreIter(pre=pre, version=vrsn):
                    evnts.extend(msg)


            rep.set_header('Content-Type', CESR_CONTENT_TYPE)
            rep.status = falcon.HTTP_200
            rep.data = bytes(evnts)

        elif typ == "tel":
            regk = req.get_param("reg")
            vcid = req.get_param("vcid")

            if not regk and not vcid:
                raise falcon.HTTPBadRequest(description="Either 'reg' or 'vcid' query param is required for TEL query")

            evnts = bytearray()
            if regk is not None:
                cloner = self.reger.clonePreIter(pre=regk)
                for msg in cloner:
                    evnts.extend(msg)

            if vcid is not None:
                cloner = self.reger.clonePreIter(pre=vcid)
                for msg in cloner:
                    evnts.extend(msg)

            rep.set_header('Content-Type', CESR_CONTENT_TYPE)
            rep.status = falcon.HTTP_200
            rep.data = bytes(evnts)

        else:
            rep.set_header('Content-Type', "application/json")
            rep.text = "unkown query type."
            rep.status = falcon.HTTP_400
