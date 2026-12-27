# -*- encoding: utf-8 -*-
"""
tests.app.test_watch_round module

P7-W1 section Q: the watcher's direct signed key state reply to a signed
ksn query (POST /), the controller library client (provisionClient,
setWatch, requestState) and Adjudicator.adjudicateRound.

Every store is a real persistent scratch store; every exchange in the F
vectors crosses real loopback sockets.
"""
import json

import pytest

from keri.app import watchserving, watchevidence
from keri.core import Parser, SerderKERI
from keri.kering import Kinds, Vrsn_2_0, Ilks
from keri.recording import KeyStateRecord

from tests.app.test_watch_service import _is
from tests.app.test_watch_evidence import (EvWorld, Rig, History, fresh, rows, TICK)  # noqa: F401

CESR = "application/cesr"
KSR_KEYS = ["vn", "i", "s", "p", "d", "f", "dt", "et", "kt", "k", "nt", "n", "bt", "b", "c", "ee", "di"]
EE_KEYS = ["s", "d", "br", "ba"]


# --- fixtures --------------------------------------------------------------------------------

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


@pytest.fixture
def observed(rig, histories):
    """O enrolled and freshly observed at D1 by both witnesses."""
    w = rig.world
    (d1, m1), = w.chain("O", 1)
    h = histories(m1)
    rig.real("B1", h)
    rig.real("B2", h)
    rig.enroll("O")
    assert rig.until(lambda: fresh(rig) is not None)
    return d1


# --- helpers ---------------------------------------------------------------------------------

def ksnQuery(rig, offset=0.0, *, tag="C", oid=None, src=None, route="ksn", query=None, stamp=None):
    """C's signed V2 JSON ksn qry exactly as Hab.query builds it."""
    w = rig.world
    return bytes(w.rhab(tag).query(pre=oid or w.O, src=src or w.W, route=route,
                                   query=dict(query) if query is not None else {},
                                   stamp=stamp or rig.stamp(offset), version=Vrsn_2_0, gvrsn=Vrsn_2_0,
                                   kind=Kinds.json))


def split(msg):
    serder = SerderKERI(raw=bytearray(msg))
    return bytes(msg[:serder.size]), bytes(msg[serder.size:])


def post(rig, msg, *, dest=None, ctype=CESR, extra=(), drop=(), length=None, body=None, attachment=None):
    raw, att = split(msg)
    body = raw if body is None else body
    att = att if attachment is None else attachment
    headers = [("Host", "127.0.0.1"), ("Content-Type", ctype),
               ("Content-Length", str(len(body)) if length is None else length),
               ("CESR-ATTACHMENT", att.decode("latin-1") if isinstance(att, bytes) else att),
               ("CESR-DESTINATION", rig.world.W if dest is None else dest)]
    headers = [h for h in headers if h[0] not in drop] + list(extra)
    rig.svc.beginTick()
    return rig.svc.handle(method="POST", path="/", query="", headers=headers, body=body)


def drain(rig, reply, limit=400, between=None):
    """Runs the reply plane and the reply's body until it completes.
    Returns (status, body bytes) as the transport would send them."""
    if reply.status != 200 or reply.stream is None:
        return reply.status, reply.body
    stream = iter(reply.stream)
    for n in range(limit):
        if between is not None:
            between(n)
        rig.svc.serviceReplies()
        try:
            chunk = next(stream)
        except StopIteration:
            status = getattr(stream, "_status", None)
            assert status is not None and status.startswith("503")
            assert dict(stream._headers) == {"content-length": "0"}
            return 503, b""
        if chunk:
            assert len(chunk) == reply.length
            return 200, chunk
        rig.clock.advance(TICK)
    raise AssertionError("reply never completed")


def ask(rig, offset=0.0, **kw):
    reply = post(rig, ksnQuery(rig, offset, **kw))
    return drain(rig, reply)


def parseOne(raw):
    ims = bytearray(raw)
    dom = Parser(version=Vrsn_2_0).parseOneBare(ims=ims, framed=True, processive=False)
    assert dom is not None and not ims
    return dom


def verifyKsn(rig, body, qry):
    """Independent check of W's signed /ksn/W reply to qry."""
    w = rig.world
    dom = parseOne(body)
    serder = dom.serder
    assert serder.ilk == Ilks.rpy and serder.pvrsn == Vrsn_2_0 and serder.kind == Kinds.json
    assert bytes(body[:serder.size]) == bytes(serder.raw)
    assert list(serder.ked) == ["v", "t", "d", "i", "dt", "r", "a"]
    assert serder.ked["i"] == w.W and serder.ked["r"] == f"/ksn/{w.W}"
    assert len(dom.cigars) == 1 and dom.cigars[0].verfer.qb64 == w.W
    assert dom.cigars[0].verfer.verify(dom.cigars[0].raw, serder.raw)
    assert not (dom.sigers or dom.wigers or dom.tsgs or dom.frcs)
    a = serder.ked["a"]
    assert list(a) == KSR_KEYS and list(a["ee"]) == EE_KEYS
    assert KeyStateRecord._fromdict(d=a)._asdict() == a
    q = SerderKERI(raw=bytearray(split(qry)[0]))
    assert serder.ked["dt"] >= q.ked["dt"]
    return serder, a


# --- POST /: the direct signed key state reply ------------------------------------------------

def test_q_a_signed_ksn_query_gets_one_w_signed_key_state_reply(rig, observed):
    w = rig.world
    qry = ksnQuery(rig)
    reply = post(rig, qry)
    assert reply.status == 200 and reply.stream is not None
    assert ("Content-Type", CESR) in reply.headers
    status, body = drain(rig, reply)
    assert status == 200
    serder, a = verifyKsn(rig, body, qry)
    state = w.hby.db.kevers[w.O].state()._asdict()
    assert a == state and a["s"] == "1" and a["d"] == observed.said
    assert a["dt"] == state["dt"] != serder.ked["dt"]            # state time, not the signing time
    # byte-identical to W's own Hab.reply with the same stamp
    assert body == bytes(w.hab.reply(route=f"/ksn/{w.W}", data=state, stamp=serder.ked["dt"],
                                     version=Vrsn_2_0, gvrsn=Vrsn_2_0, kind=Kinds.json))
    q = SerderKERI(raw=bytearray(split(qry)[0]))
    assert rows(w, b"query:") == {f"query:{w.C}:{w.W}:{w.O}".encode(): dict(dt=q.ked["dt"], said=q.said)}


def test_q_replays_and_older_queries_are_409_and_the_floor_survives_restart(rig, observed):
    qry = ksnQuery(rig)
    assert drain(rig, post(rig, qry))[0] == 200
    _is(post(rig, qry), 409)                                       # the same signed bytes
    _is(post(rig, ksnQuery(rig, -1)), 409)                         # older
    rig.restart()
    _is(post(rig, qry), 409)
    assert rig.until(lambda: fresh(rig) is not None)
    assert drain(rig, post(rig, ksnQuery(rig, 1)))[0] == 200


def test_q_a_query_not_newer_than_the_accepted_add_is_409(rig, histories):
    w = rig.world
    (d1, m1), = w.chain("O", 1)
    h = histories(m1)
    rig.real("B1", h)
    rig.real("B2", h)
    stamp = rig.stamp()
    _is(rig.add(oid=w.O)[0], 204)                                  # signed at the same instant
    assert rig.until(lambda: fresh(rig) is not None)
    _is(post(rig, ksnQuery(rig, stamp=stamp)), 409)


def _ksn(rig, **kw):
    return ksnQuery(rig, **kw)


def _bad(rig):
    w = rig.world
    good = ksnQuery(rig)
    raw, att = split(good)
    xq = ksnQuery(rig, tag="X")
    c = w.rhab("C")
    other = ksnQuery(rig, oid=w.O2)
    forged = raw + split(xq)[1]                                    # X's signature on C's bytes
    return {
        "no attachment": (dict(drop=("CESR-ATTACHMENT",)), 400),
        "two attachments": (dict(extra=(("CESR-ATTACHMENT", att.decode()),)), 400),
        "two destinations": (dict(extra=(("CESR-DESTINATION", w.W),)), 400),
        "chunked": (dict(extra=(("Transfer-Encoding", "chunked"),)), 400),
        "credentials": (dict(extra=(("Authorization", "x"),)), 400),
        "json media": (dict(ctype="application/json"), 415),
        "length mismatch": (dict(length=str(len(raw) + 1)), 400),
        "another destination": (dict(dest=w.X), 403),
        "attachment in body": (dict(body=raw + att, attachment=b""), 400),
        "truncated attachment": (dict(attachment=att[:-4]), 400),
        "extra attachment": (dict(attachment=att + att), 400),
        "non ascii attachment": (dict(attachment=att.decode() + "\u00e9"), 400),
        "outsider": (dict(_msg=xq), 403),
        "signature over other bytes": (dict(_msg=forged), 403),
        "another route": (dict(_msg=_ksn(rig, route="logs")), 403),
        "another source": (dict(_msg=_ksn(rig, src=w.X)), 403),
        "a modifier": (dict(_msg=_ksn(rig, query=dict(s="0"))), 400),
        "not a subject": (dict(_msg=_ksn(rig, oid=w.X)), 403),
        "not enrolled": (dict(_msg=other), 403),
        "too old": (dict(_msg=lambda: ksnQuery(rig, -30.001)), 403),      # newer than the add
        "too new": (dict(_msg=ksnQuery(rig, 30.001)), 403),
        "a reply, not a query": (dict(_msg=bytes(c.reply(route=f"/watcher/{w.W}/add",
                                                         data=dict(cid=w.C, oid=w.O, oobi=w.label(w.O)),
                                                         stamp=rig.stamp()))), 400),
    }


BAD_QUERIES = ("no attachment", "two attachments", "two destinations", "chunked", "credentials",
               "json media", "length mismatch", "another destination", "attachment in body",
               "truncated attachment", "extra attachment", "non ascii attachment", "outsider",
               "signature over other bytes", "another route", "another source", "a modifier",
               "not a subject", "not enrolled", "too old", "too new", "a reply, not a query")


@pytest.mark.parametrize("name", BAD_QUERIES)
def test_q_a_query_outside_the_contract_is_refused_and_stores_no_floor(rig, observed, name):
    w = rig.world
    bad = _bad(rig)
    assert sorted(bad) == sorted(BAD_QUERIES)
    opts, status = bad[name]
    msg = opts.pop("_msg", None)
    if callable(msg):
        rig.clock.advance(31)
        msg = msg()
    _is(post(rig, msg if msg is not None else ksnQuery(rig), **opts), status)
    assert not rows(w, b"query:")


def test_q_the_thirty_second_edges_are_accepted(rig, observed):
    rig.clock.advance(31)                                          # both edges newer than the add
    for offset in (-30.0, 30.0):
        qry = ksnQuery(rig, offset)
        status, body = drain(rig, post(rig, qry))
        assert status == 200
        verifyKsn(rig, body, qry)                                  # outer dt never earlier than the query


def test_q_a_withdrawn_grant_is_403(rig, observed):
    rig.world.grant(allow=False)
    _is(post(rig, ksnQuery(rig)), 403)
    assert not rows(rig.world, b"query:")


def test_q_missing_or_stale_evidence_is_503_and_still_consumes_the_query(rig, histories):
    w = rig.world
    rig.enroll("O")                                                # nothing observed yet
    qry = ksnQuery(rig, 1)
    _is(post(rig, qry), 503)
    assert rows(w, b"query:")                                      # a retry needs a new signed query
    _is(post(rig, qry), 409)


def test_q_an_observation_older_than_90s_is_503(rig, observed, monkeypatch):
    from keri.app import watchevidence
    monkeypatch.setattr(watchevidence, "Renew", 1000.0)
    rig.clock.advance(90.5)
    _is(post(rig, ksnQuery(rig)), 503)


def test_q_a_latched_conflict_is_409_with_no_key_state(rig, histories):
    w = rig.world
    d0 = w.rhab("O").kever.serder.said
    d1, m1 = w.ixn("O", sn=1, prior=d0, data=[dict(branch="left")])
    d1x, m1x = w.ixn("O", sn=1, prior=d0, data=[dict(branch="right")])
    rig.real("B1", histories(m1))
    rig.real("B2", histories(m1x))
    rig.enroll("O")
    rig.until(lambda: rig.eng.status(w.O) == "conflict", limit=1000)
    _is(post(rig, ksnQuery(rig, 1)), 409)
    rig.restart()
    _is(post(rig, ksnQuery(rig, 2)), 409)


# --- the deferred reply plane -----------------------------------------------------------------

@pytest.fixture
def both(rig, histories):
    """O and O2 enrolled and freshly observed at D1."""
    w = rig.world
    (d1, m1), = w.chain("O", 1)
    (e1, n1), = w.chain("O2", 1)
    h = histories(m1, n1)
    rig.real("B1", h)
    rig.real("B2", h)
    rig.enroll("O")
    rig.enroll("O2", offset=0.001)
    assert rig.until(lambda: fresh(rig, "O") is not None and fresh(rig, "O2") is not None)
    return d1, e1


def states(rig):
    return [p.state for p in rig.svc.replies]


def test_q_a_reply_step_signs_at_most_one_reply(rig, both, monkeypatch):
    w = rig.world
    calls = []
    real = w.hab.endorse
    monkeypatch.setattr(w.hab, "endorse", lambda *a, **k: calls.append(1) or real(*a, **k))
    a = post(rig, ksnQuery(rig, 1))
    b = post(rig, ksnQuery(rig, 1, oid=w.O2))
    assert a.status == b.status == 200 and calls == []         # nothing signed while accepting
    rig.svc.serviceReplies()
    assert states(rig) == ["signed", "waiting"] and len(calls) == 1
    rig.svc.serviceReplies()
    assert states(rig) == ["signed", "signed"] and len(calls) == 2
    assert drain(rig, a)[0] == drain(rig, b)[0] == 200


def test_q_one_pending_reply_per_tuple_is_429_before_reservation(rig, both):
    w = rig.world
    first = post(rig, ksnQuery(rig, 1))
    before = rows(w, b"query:")
    _is(post(rig, ksnQuery(rig, 2)), 429)
    assert rows(w, b"query:") == before
    assert drain(rig, first)[0] == 200
    assert drain(rig, post(rig, ksnQuery(rig, 2)))[0] == 200     # the tuple is free once sent


def test_q_the_pending_reply_limit_is_429_before_reservation(rig, both, monkeypatch):
    w = rig.world
    monkeypatch.setattr(watchserving.WatchService, "RepliesMax", 1)
    post(rig, ksnQuery(rig, 1))
    _is(post(rig, ksnQuery(rig, 1, oid=w.O2)), 429)
    assert list(rows(w, b"query:")) == [f"query:{w.C}:{w.W}:{w.O}".encode()]


def test_q_an_unsigned_reply_expires_after_five_seconds_as_503(rig, observed):
    reply = post(rig, ksnQuery(rig, 1))
    rig.clock.advance(5.001)
    assert drain(rig, reply) == (503, b"")
    assert rig.svc.replies == []


def test_q_a_signed_reply_unsent_by_the_deadline_is_503(rig, observed):
    reply = post(rig, ksnQuery(rig, 1))
    rig.svc.serviceReplies()
    assert states(rig) == ["signed"]
    rig.clock.advance(5.001)
    rig.svc.serviceReplies()
    assert rig.svc.replies == []
    assert drain(rig, reply) == (503, b"")


def _cut(rig):
    _is(rig.cut(offset=1, oid=rig.world.O)[0], 204)


def _ungrant(rig):
    rig.world.grant(allow=False)


def _conflict(rig):
    rig.eng.conflicts[rig.world.O] = dict(sn=1, left="x", right="y")
    monkey = rig.eng.conflict
    rig.eng.conflict = lambda oid: (watchevidence.Conflict(1, "x", "y", True)
                                    if oid == rig.world.O else monkey(oid))


def _stale(rig):
    rig.eng.subjects[rig.world.O].observation = rig.eng.subjects[rig.world.O].observation._replace(end=-1e9)


def _moved(rig):
    obs = rig.eng.subjects[rig.world.O].observation
    rig.eng.subjects[rig.world.O].observation = obs._replace(sn=obs.sn + 1, said="E" + "A" * 43)


CHANGES = dict(cut=_cut, grant=_ungrant, conflict=_conflict, stale=_stale, moved=_moved)


@pytest.mark.parametrize("change", sorted(CHANGES))
@pytest.mark.parametrize("when", ["before signing", "before sending"])
def test_q_a_change_after_acceptance_turns_the_reply_into_503(rig, observed, change, when):
    reply = post(rig, ksnQuery(rig, 1))
    if when == "before sending":
        rig.svc.serviceReplies()
        assert states(rig) == ["signed"]
    CHANGES[change](rig)
    assert drain(rig, reply) == (503, b"")


def test_q_a_routine_renewal_round_keeps_an_in_flight_reply(rig, observed):
    reply = post(rig, ksnQuery(rig, 1))
    obs = rig.eng.subjects[rig.world.O].observation
    rig.eng.subjects[rig.world.O].observation = obs._replace(end=obs.end + 1.0)
    assert drain(rig, reply)[0] == 200


def test_q_a_fault_fails_every_pending_reply_and_ends_the_graph(rig, both):
    w = rig.world
    a = post(rig, ksnQuery(rig, 1))
    b = post(rig, ksnQuery(rig, 1, oid=w.O2))
    rig.svc.serviceReplies()
    rig.svc._faulted()
    with pytest.raises(watchserving.WatcherPolicyError):
        watchserving.ReplyDoer(service=rig.svc).recur(0.0)
    for r in (a, b):
        stream = iter(r.stream)
        with pytest.raises(StopIteration):
            next(stream)
        assert stream._status.startswith("503")


def test_q_the_promised_length_is_the_signed_length(rig, observed, monkeypatch):
    reply = post(rig, ksnQuery(rig, 1))
    monkeypatch.setattr(rig.world.hab, "endorse", lambda serder, **kw: bytearray(b"x" * (reply.length + 1)))
    assert drain(rig, reply) == (503, b"")


# --- the query floor row at startup -----------------------------------------------------------

def _setRow(world, key, raw):
    with world.hby.db.env.begin(write=True) as txn:
        wdb = world.hby.db.env.open_db(b"w1.", txn=txn, create=False)
        txn.put(key, raw, db=wdb)


@pytest.mark.parametrize("name", ["not canonical", "extra key", "bad said", "bad time",
                                  "unknown subject", "another controller"])
def test_q_a_stored_query_floor_is_verified_at_startup(rig, observed, name):
    w = rig.world
    assert drain(rig, post(rig, ksnQuery(rig, 1)))[0] == 200
    key = f"query:{w.C}:{w.W}:{w.O}".encode()
    doc = rows(w, b"query:")[key]
    bad = {
        "not canonical": (key, json.dumps(doc, indent=1).encode()),
        "extra key": (key, json.dumps(dict(doc, x=1), separators=(",", ":"), sort_keys=True).encode()),
        "bad said": (key, json.dumps(dict(doc, said="x"), separators=(",", ":"), sort_keys=True).encode()),
        "bad time": (key, json.dumps(dict(doc, dt="yesterday"), separators=(",", ":"), sort_keys=True).encode()),
        "unknown subject": (f"query:{w.C}:{w.W}:{w.X}".encode(), w.rows()[key]),
        "another controller": (f"query:{w.X}:{w.W}:{w.O}".encode(), w.rows()[key]),
    }[name]
    _setRow(w, *bad)
    with pytest.raises(watchserving.WatcherPolicyError):
        rig.restart()


# ==============================================================================================
# The controller library client: provisionClient, setWatch, requestState, adjudicateRound
# ==============================================================================================

from keri.app import habbing, watching
from keri.core import eventing, routing, Kevery, Salter, Cigar
from keri.kering import Roles
from keri.recording import OobiRecord
from hio.base import doing
import socket


def _port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _feed(db, msgs, local=False):
    rvy = routing.Revery(db=db, lax=False, local=local)
    kvy = Kevery(db=db, lax=False, local=local, rvy=rvy)
    kvy.registerReplyRoutes(router=rvy.rtr)
    Parser(framed=True, kvy=kvy, rvy=rvy, version=Vrsn_2_0).parse(ims=bytearray(msgs))


def _storedReply(db, said):
    """The exact stored signed reply said from db, messagized again."""
    serder = db.rpys.get(keys=(said,))
    cigars = [Cigar(raw=s.raw, code=s.code, verfer=v) for v, s in db.scgs.get(keys=(said,))]
    return bytes(eventing.messagize(serder, cigars=cigars))


class Request:
    """One request exactly as received: method, target, ordered headers, body."""

    def __init__(self, head, body):
        lines = head.split(b"\r\n")
        self.method, self.target, self.version = lines[0].decode().split(" ")
        self.headers = [tuple(x.strip() for x in line.decode("latin-1").split(":", 1)) for line in lines[1:]]
        self.body = body

    def one(self, name):
        vals = [v for k, v in self.headers if k.lower() == name.lower()]
        assert len(vals) == 1, (name, vals)
        return vals[0]


HIO204 = b"HTTP/1.1 204 No Content\r\nCache-Control: no-store\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"


def respond(status, body=b"", ctype=CESR, extra=b""):
    head = b"HTTP/1.1 %d X\r\nContent-Type: %s\r\nContent-Length: %d\r\n" % (status, ctype.encode(), len(body))
    return head + extra + b"\r\n" + body


class Scripted:
    """A raw scripted watcher endpoint on a pinned loopback port. For each
    connection it reads one complete request, records it, then sends
    put(req) or post(req): the exact response bytes, or None to stay silent."""

    def __init__(self, port):
        self.port = port
        self.requests = []
        self.put = lambda req: HIO204
        self.post = lambda req: respond(503)
        self.ls = socket.socket()
        self.ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.ls.bind(("127.0.0.1", port))
        self.ls.listen(8)
        self.ls.setblocking(False)
        self.conns = []

    def tick(self):
        if self.ls is None:
            return
        try:
            cs, _ = self.ls.accept()
            cs.setblocking(False)
            self.conns.append([cs, b"", False])
        except BlockingIOError:
            pass
        for c in list(self.conns):
            if c[2]:
                continue                                    # held: read once, never answered
            try:
                data = c[0].recv(65536)
                c[1] += data
                if not data:
                    raise ConnectionError
            except BlockingIOError:
                pass
            except OSError:
                c[0].close()
                self.conns.remove(c)
                continue
            end = c[1].find(b"\r\n\r\n")
            if end < 0:
                continue
            head = c[1][:end]
            length = [int(v) for k, v in Request(head, b"").headers if k.lower() == "content-length"]
            need = end + 4 + (length[0] if length else 0)
            if len(c[1]) < need:
                continue
            req = Request(head, c[1][end + 4:need])
            self.requests.append(req)
            out = (self.put if req.method == "PUT" else self.post)(req)
            if out is None:
                c[2] = True
                continue
            c[0].setblocking(True)
            c[0].sendall(out)
            c[0].close()
            self.conns.remove(c)

    def posts(self):
        return [r for r in self.requests if r.method == "POST"]

    def close(self):
        for c in self.conns:
            c[0].close()
        self.conns = []
        if self.ls is not None:
            self.ls.close()
            self.ls = None


class Ctl:
    """A controller C (local, nontransferable) in its own temporary Habery,
    watched O (transferable, D0 then D1) and up to four scripted watchers,
    each a nontransferable W with its controller end and loopback location
    accepted by C and C's signed watcher grant applied locally by C."""

    def __init__(self, n=2, baseline=True):
        self.cHby = habbing.Habery(name="ctl", temp=True, salt=Salter(raw=b"w114-ctl-salt-01").qb64)
        self.C = self.cHby.makeHab(name="C", transferable=False)
        self.oHby = habbing.Habery(name="obs", temp=True, salt=Salter(raw=b"w114-obs-salt-01").qb64)
        self.O = self.oHby.makeHab(name="O", isith="1", icount=1)
        self.bHby = habbing.Habery(name="bak", temp=True, salt=Salter(raw=b"w114-bak-salt-01").qb64)
        self.B = self.bHby.makeHab(name="B", transferable=False)
        self.d0 = self.O.kever.serder
        self.O.interact()
        self.d1 = self.O.kever.serder
        if baseline:
            self.feed(self.O.pre, 0, 1)
        self.wHbys, self.Ws, self.peers, self.rows = [], [], [], []
        for i in range(n):
            hby = habbing.Habery(name=f"w{i}", temp=True, salt=Salter(raw=b"w114-wat-salt-%02d" % i).qb64)
            w = hby.makeHab(name=f"W{i}", transferable=False)
            peer = Scripted(_port())
            _feed(self.db, bytes(w.msgOwnInception(framed=True)))
            _feed(self.db, bytes(w.makeEndRole(eid=w.pre, role=Roles.controller)))
            _feed(self.db, bytes(w.makeLocScheme(url=f"http://127.0.0.1:{peer.port}/")))
            _feed(self.db, bytes(self.C.makeEndRole(eid=w.pre, role=Roles.watcher)), local=True)
            self.wHbys.append(hby)
            self.Ws.append(w)
            self.peers.append(peer)
        self.label = f"http://127.0.0.1:{_port()}/oobi/{self.O.pre}/witness/{self.B.pre}"
        self.db.roobi.pin(keys=(self.label,), val=OobiRecord(cid=self.O.pre, date="2026-12-25T00:00:00.000000+00:00"))
        self.owned, self.codes = [], []

    @property
    def db(self):
        return self.cHby.db

    def feed(self, pre, start, end, src=None):
        src = src or self.oHby
        msgs = [bytes(m) for m in src.db.clonePreIter(pre=pre)]
        _feed(self.db, b"".join(msgs[start:end + 1]))

    def grantSaid(self, w):
        return self.db.eans.get(keys=(self.C.pre, Roles.watcher, w.pre)).qb64

    def binding(self, i, **kw):
        w = self.Ws[i]
        b = dict(controller=self.C.pre, watcher=w.pre, watched=self.O.pre, port=self.peers[i].port,
                 grant_said=self.grantSaid(w))
        b.update(kw)
        return b

    def provision(self, n=None):
        n = len(self.Ws) if n is None else n
        return watchclient.provisionClient(db=self.db, bindings=[self.binding(i) for i in range(n)])

    def run(self, doers, limit=2000):
        for _ in range(limit):
            for p in self.peers:
                p.tick()
            if all(d.recur(0.0) for d in doers):
                return [d.result for d in doers]
        raise AssertionError("client doers never finished")

    def set(self, i, enabled=True):
        doer = watchclient.setWatch(hab=self.C, watcher=self.Ws[i].pre, watched=self.O.pre, enabled=enabled,
                                    owner=self.owned.append, diagnostic=self.codes.append)
        return self.run([doer])[0]

    def ask(self, *idx, watched=None):
        doers = [watchclient.requestState(hab=self.C, watcher=self.Ws[i].pre, watched=watched or self.O.pre,
                                          owner=self.owned.append, diagnostic=self.codes.append) for i in idx]
        return self.run(doers)

    def answer(self, i, state=None, stamp=None, signer=None, raw=None):
        """Watcher i answers POST with its own signed /ksn/W reply of state."""
        w = self.Ws[i]

        def post(req):
            if raw is not None:
                return respond(200, raw)
            data = state if state is not None else self.O.kever.state()._asdict()
            msg = (signer or w).reply(route=f"/ksn/{w.pre}", data=data, stamp=stamp, version=Vrsn_2_0,
                                      gvrsn=Vrsn_2_0, kind=Kinds.json)
            return respond(200, bytes(msg))
        self.peers[i].post = post

    def row(self, i):
        return watchclient.readClient(self.db)[(self.C.pre, self.Ws[i].pre, self.O.pre)]

    def close(self):
        for o in self.owned:
            o.close()
        for p in self.peers:
            p.close()
        for h in [self.cHby, self.oHby, self.bHby] + self.wHbys:
            h.close(clear=True)


@pytest.fixture
def ctl():
    from keri.app import watchclient as wc
    wc._rounds.clear()
    wc._issued.clear()
    c = Ctl()
    yield c
    c.close()
    wc._rounds.clear()
    wc._issued.clear()


def _wc():
    from keri.app import watchclient
    return watchclient


watchclient = type("lazy", (), {"__getattr__": staticmethod(lambda name: getattr(_wc(), name))})()


@pytest.fixture
def ready(ctl):
    """Both scripted watchers provisioned and confirmed by setWatch."""
    ctl.provision()
    for i in range(len(ctl.Ws)):
        assert ctl.set(i).status == "confirmed"
    return ctl


def ksrOf(hab_or_kever, **over):
    kever = getattr(hab_or_kever, "kever", hab_or_kever)
    data = kever.state()._asdict()
    data.update(over)
    return data


# --- provisionClient ---------------------------------------------------------------------------

def test_c_provisioning_commits_every_tuple_with_null_state_and_a_clock(ctl):
    rows = ctl.provision()
    assert set(rows) == {(ctl.C.pre, w.pre, ctl.O.pre) for w in ctl.Ws}
    for i, w in enumerate(ctl.Ws):
        assert rows[(ctl.C.pre, w.pre, ctl.O.pre)] == dict(confirmed=None, dt=None, grant_said=ctl.grantSaid(w),
                                                            pending=None, port=ctl.peers[i].port, said=None)
    assert watchclient.readClient(ctl.db) == rows
    with ctl.db.env.begin() as txn:
        cdb = ctl.db.env.open_db(b"w1client.", txn=txn, create=False)
        keys = [bytes(k) for k, _ in txn.cursor(db=cdb)]
    assert b"clock" in keys and len(keys) == 3


def test_c_provisioning_twice_is_refused(ctl):
    ctl.provision()
    with pytest.raises(watchclient.WatcherClientError):
        ctl.provision()


@pytest.mark.parametrize("marker", [b"w1.", b"m1policy."])
def test_c_a_service_marker_excludes_the_client_reservation(ctl, marker):
    with ctl.db.env.begin(write=True) as txn:
        ctl.db.env.open_db(marker, txn=txn, create=True)
    with pytest.raises(watchclient.WatcherClientError):
        ctl.provision()
    with ctl.db.env.begin() as txn:
        with pytest.raises(Exception):
            ctl.db.env.open_db(b"w1client.", txn=txn, create=False)


def test_c_reading_an_absent_reservation_fails(ctl):
    with pytest.raises(watchclient.WatcherClientError):
        watchclient.readClient(ctl.db)


BAD_BINDINGS = {
    "extra field": lambda c: [dict(c.binding(0), x=1)],
    "missing field": lambda c: [{k: v for k, v in c.binding(0).items() if k != "port"}],
    "bool port": lambda c: [c.binding(0, port=True)],
    "port zero": lambda c: [c.binding(0, port=0)],
    "port too high": lambda c: [c.binding(0, port=65536)],
    "another port": lambda c: [c.binding(0, port=c.peers[1].port)],
    "duplicate tuple": lambda c: [c.binding(0), c.binding(0)],
    "foreign controller": lambda c: [c.binding(0, controller=c.Ws[1].pre)],
    "transferable controller": lambda c: [c.binding(0, controller=c.O.pre)],
    "another grant": lambda c: [c.binding(0, grant_said=c.grantSaid(c.Ws[1]))],
    "unknown watcher": lambda c: [c.binding(0, watcher=c.B.pre)],
    "watched is the watcher": lambda c: [c.binding(0, watched=c.Ws[0].pre)],
    "not qb64": lambda c: [c.binding(0, watched="O")],
    "none": lambda c: [],
    "not a list": lambda c: c.binding(0),
}


@pytest.mark.parametrize("name", sorted(BAD_BINDINGS))
def test_c_provisioning_refuses_a_binding_outside_the_contract(ctl, name):
    with pytest.raises(watchclient.WatcherClientError):
        watchclient.provisionClient(db=ctl.db, bindings=BAD_BINDINGS[name](ctl))
    with pytest.raises(watchclient.WatcherClientError):
        watchclient.readClient(ctl.db)                       # nothing was created


def test_c_a_withdrawn_grant_refuses_provisioning(ctl):
    _feed(ctl.db, bytes(ctl.C.makeEndRole(eid=ctl.Ws[0].pre, role=Roles.watcher, allow=False)), local=True)
    with pytest.raises(watchclient.WatcherClientError):
        ctl.provision(1)


def test_c_at_most_four_watchers_per_watched_and_32_tuples():
    c = Ctl(n=4)
    try:
        bindings = [c.binding(i) for i in range(4)]
        assert len(watchclient.provisionClient(db=c.db, bindings=bindings)) == 4
    finally:
        c.close()
    assert watchclient.MaxWatchers == 4 and watchclient.MaxTuples == 32


@pytest.mark.parametrize("name", ["not canonical", "pending not a said", "dt without said", "bad port",
                                  "unknown key", "clock missing"])
def test_c_a_corrupt_reservation_fails_closed(ctl, name):
    ctl.provision()
    key = f"{ctl.C.pre}:{ctl.Ws[0].pre}:{ctl.O.pre}".encode()
    good = json.loads(dict(_rawRows(ctl))[key])
    raw = {
        "not canonical": (key, json.dumps(good, indent=1).encode()),
        "pending not a said": (key, _canon(dict(good, pending="x"))),
        "dt without said": (key, _canon(dict(good, dt="2026-12-25T00:00:00.000000+00:00"))),
        "bad port": (key, _canon(dict(good, port="5642"))),
        "unknown key": (b"other", _canon(good)),
        "clock missing": (b"clock", None),
    }[name]
    with ctl.db.env.begin(write=True) as txn:
        cdb = ctl.db.env.open_db(b"w1client.", txn=txn, create=False)
        if raw[1] is None:
            txn.delete(raw[0], db=cdb)
        else:
            txn.put(raw[0], raw[1], db=cdb)
    with pytest.raises(watchclient.WatcherClientError):
        watchclient.readClient(ctl.db)


def _canon(doc):
    return json.dumps(doc, separators=(",", ":"), sort_keys=True).encode()


def _rawRows(ctl):
    with ctl.db.env.begin() as txn:
        cdb = ctl.db.env.open_db(b"w1client.", txn=txn, create=False)
        return [(bytes(k), bytes(v)) for k, v in txn.cursor(db=cdb)]


# --- setWatch ----------------------------------------------------------------------------------

def test_c_set_watch_puts_the_signed_add_then_confirms_it_locally(ctl):
    ctl.provision()
    seen = {}

    def put(req):
        seen["pending"] = ctl.row(0)["pending"]            # persisted before the request left
        return HIO204
    ctl.peers[0].put = put
    res = ctl.set(0)
    assert res.status == "confirmed" and res.enabled is True
    req, = ctl.peers[0].requests
    assert req.method == "PUT" and req.target == "/" and req.version == "HTTP/1.1"
    assert [k for k, _ in req.headers] == ["Host", "Accept-Encoding", "Content-Type", "Content-Length",
                                           "Cesr-Destination"]
    assert req.one("Host") == f"127.0.0.1:{ctl.peers[0].port}" and req.one("Content-Type") == CESR
    assert req.one("Cesr-Destination") == ctl.Ws[0].pre and int(req.one("Content-Length")) == len(req.body)
    body = req.body
    rpy = SerderKERI(raw=bytearray(body))
    assert body == bytes(rpy.raw) + body[rpy.size:] and len(parseOne(body).cigars) == 1
    assert rpy.ked["r"] == f"/watcher/{ctl.Ws[0].pre}/add" and rpy.ked["i"] == ctl.C.pre
    assert rpy.ked["a"] == dict(cid=ctl.C.pre, oid=ctl.O.pre, oobi=ctl.label)
    assert seen["pending"] == rpy.said == res.said
    keys = (ctl.C.pre, ctl.Ws[0].pre, ctl.O.pre)
    assert ctl.db.wwas.get(keys=keys).qb64 == rpy.said and ctl.db.obvs.get(keys=keys).enabled is True
    assert ctl.row(0)["pending"] is None and ctl.row(0)["confirmed"] == rpy.said
    assert list(ctl.db.oobis.getTopItemIter()) == []           # no generic OOBI fetch was queued


def test_c_set_watch_cut_confirms_a_disabled_watch(ready):
    res = ready.set(0, enabled=False)
    assert res.status == "confirmed"
    keys = (ready.C.pre, ready.Ws[0].pre, ready.O.pre)
    assert ready.db.obvs.get(keys=keys).enabled is False and ready.row(0)["confirmed"] == res.said
    rpy = SerderKERI(raw=bytearray(ready.peers[0].requests[-1].body))
    assert rpy.ked["r"] == f"/watcher/{ready.Ws[0].pre}/cut" and rpy.ked["a"] == dict(cid=ready.C.pre, oid=ready.O.pre)
    assert ready.ask(0)[0].status == "denied"


REFUSALS = {
    "403": respond(403), "409": respond(409), "400": respond(400), "503": respond(503),
    "200": respond(200, b"x"),
    "204 with a body": HIO204.replace(b"0\r\n\r\n", b"1\r\nx\r\n0\r\n\r\n"),
    "204 with a length": b"HTTP/1.1 204 No Content\r\nContent-Length: 1\r\n\r\nx",
    "204 gzip coded": HIO204.replace(b"chunked", b"gzip"),
}


@pytest.mark.parametrize("name", sorted(REFUSALS))
def test_c_a_refused_update_leaves_the_tuple_suspended(ready, name):
    before = ready.row(0)
    ready.peers[0].put = lambda req: REFUSALS[name]
    res = ready.set(0)
    assert res.status == "refused"
    assert ready.row(0)["pending"] == res.said and ready.row(0)["confirmed"] == before["confirmed"]
    assert ready.ask(0)[0].status == "denied"                 # suspended
    ready.peers[0].put = lambda req: HIO204
    assert ready.set(0).status == "confirmed"                  # a fresh signed operation reconciles
    assert ready.row(0)["pending"] is None


def test_c_a_lost_acknowledgement_is_unavailable_and_suspends(ready):
    ready.peers[0].close()                                     # nothing listens
    res = ready.set(0)
    assert res.status == "unavailable" and ready.row(0)["pending"] == res.said
    assert ready.ask(0)[0].status == "denied"


def test_c_a_bodiless_204_is_also_an_acknowledgement(ready):
    ready.peers[0].put = lambda req: b"HTTP/1.1 204 No Content\r\n\r\n"
    assert ready.set(0).status == "confirmed"


def test_c_a_204_whose_local_acceptance_fails_is_a_mismatch(ready, monkeypatch):
    monkeypatch.setattr(routing.Revery, "acceptReply", lambda self, **kw: False)
    res = ready.set(0)
    assert res.status == "mismatch" and ready.row(0)["pending"] == res.said


def test_c_set_watch_refuses_before_persisting_without_grant_location_row_or_label(ctl):
    ctl.provision(1)
    with pytest.raises(watchclient.WatcherClientError):           # not selected
        watchclient.setWatch(hab=ctl.C, watcher=ctl.Ws[1].pre, watched=ctl.O.pre, enabled=True,
                             owner=ctl.owned.append, diagnostic=ctl.codes.append)
    ctl.db.roobi.rem(keys=(ctl.label,))
    with pytest.raises(watchclient.WatcherClientError):           # no pinned label
        watchclient.setWatch(hab=ctl.C, watcher=ctl.Ws[0].pre, watched=ctl.O.pre, enabled=True,
                             owner=ctl.owned.append, diagnostic=ctl.codes.append)
    _feed(ctl.db, bytes(ctl.Ws[0].makeLocScheme(url=f"http://127.0.0.1:{_port()}/")))
    with pytest.raises(watchclient.WatcherClientError):           # W moved
        watchclient.setWatch(hab=ctl.C, watcher=ctl.Ws[0].pre, watched=ctl.O.pre, enabled=False,
                             owner=ctl.owned.append, diagnostic=ctl.codes.append)
    assert ctl.row(0)["pending"] is None and ctl.peers[0].requests == []
    with pytest.raises(TypeError):
        watchclient.setWatch(hab=ctl.C, watcher=ctl.Ws[0].pre, watched=ctl.O.pre, enabled=1,
                             owner=ctl.owned.append, diagnostic=ctl.codes.append)


# --- requestState ------------------------------------------------------------------------------

def test_c_request_state_posts_a_signed_query_and_verifies_the_signed_reply(ready):
    ready.answer(0)
    knas = list(ready.db.knas.getTopItemIter()), list(ready.db.ksns.getTopItemIter())
    kel = list(ready.db.kels.getItemIter(keys=ready.O.pre))
    res, = ready.ask(0)
    assert res.status == "observed" and res.add_said == ready.row(0)["confirmed"]
    req, = ready.peers[0].posts()
    assert req.target == "/" and req.version == "HTTP/1.1"
    assert [k for k, _ in req.headers] == ["Host", "Accept-Encoding", "Content-Type", "Content-Length",
                                           "Connection", "Cesr-Attachment", "Cesr-Destination"]
    q = SerderKERI(raw=bytearray(req.body))
    assert q.said == res.query_said and q.ked["r"] == "ksn" and q.ked["q"] == dict(i=ready.O.pre, src=ready.Ws[0].pre)
    assert list(q.ked) == ["v", "t", "d", "i", "dt", "r", "rr", "q"] and q.ked["rr"] == "" and q.ked["i"] == ready.C.pre
    assert req.one("Cesr-Destination") == ready.Ws[0].pre and req.one("Connection") == "close"
    dom = parseOne(req.body + req.one("Cesr-Attachment").encode())       # reconstructed, never reserialized
    assert len(dom.cigars) == 1 and dom.cigars[0].verfer.qb64 == ready.C.pre
    assert dom.cigars[0].verfer.verify(dom.cigars[0].raw, q.raw)
    rpy = SerderKERI(raw=bytearray(res.frame))
    assert rpy.ked["a"] == ready.O.kever.state()._asdict()
    assert ready.row(0)["said"] == rpy.said and ready.row(0)["dt"] == rpy.ked["dt"]
    assert (list(ready.db.knas.getTopItemIter()), list(ready.db.ksns.getTopItemIter())) == knas == ([], [])
    assert list(ready.db.kdts.getTopItemIter()) == []
    assert list(ready.db.kels.getItemIter(keys=ready.O.pre)) == kel
    with pytest.raises(AttributeError):
        res.status = "missing"                                 # frozen


@pytest.mark.parametrize("code,status", [(403, "denied"), (409, "conflict"), (503, "unavailable"),
                                         (429, "unavailable"), (400, "unavailable")])
def test_c_an_unsigned_refusal_is_a_status_never_an_observation(ready, code, status):
    ready.peers[0].post = lambda req: respond(code)
    res, = ready.ask(0)
    assert res.status == status and res.frame == b""
    assert ready.row(0)["said"] is None


def test_c_an_unselected_watched_is_denied_and_nothing_is_sent(ready):
    other = ready.oHby.makeHab(name="O9", isith="1", icount=1)
    doer = watchclient.requestState(hab=ready.C, watcher=ready.Ws[0].pre, watched=other.pre,
                                    owner=ready.owned.append, diagnostic=ready.codes.append)
    res, = ready.run([doer])
    assert res.status == "denied" and res.frame == b"" and res.query_said is None
    assert not ready.peers[0].posts()


@pytest.fixture
def bare():
    """Both watchers confirmed for O, but C never received O's KEL."""
    _wc()._rounds.clear()
    _wc()._issued.clear()
    c = Ctl(baseline=False)
    c.provision()
    for i in range(2):
        assert c.set(i).status == "confirmed"
    yield c
    c.close()


def test_c_without_a_local_baseline_the_result_is_missing_and_nothing_is_sent(bare):
    bare.answer(0)
    res, = bare.ask(0)
    assert res.status == "missing" and res.frame == b"" and res.query_said is None
    assert not bare.peers[0].posts()
    assert bare.db.kevers.get(bare.O.pre) is None


def _signedBy(ctl, i, **kw):
    """W i's signed reply. Unless told otherwise it is stamped 1 s ahead, so
    it is newer than the query the test sends next and fresh when it lands."""
    w = ctl.Ws[i]
    data = kw.pop("data", None) or ctl.O.kever.state()._asdict()
    return bytes(w.reply(route=kw.pop("route", f"/ksn/{w.pre}"), data=data, stamp=kw.pop("stamp", None) or _stamp(1.0),
                         version=Vrsn_2_0, gvrsn=Vrsn_2_0, kind=Kinds.json))


def _stamp(seconds):
    import datetime
    return (datetime.datetime.now(datetime.UTC) + datetime.timedelta(seconds=seconds)).isoformat(timespec="microseconds")


BAD_REPLIES = {
    "another signer": lambda c: _signedBy(c, 1, route=f"/ksn/{c.Ws[0].pre}"),
    "another route": lambda c: _signedBy(c, 0, route=f"/ksn/{c.Ws[1].pre}"),
    "another subject": lambda c: _signedBy(c, 0, data=c.Ws[1].kever.state()._asdict()),
    "stale": lambda c: _signedBy(c, 0, stamp=_stamp(-5.5), data=_oldState(c)),
    "older than the query": lambda c: _signedBy(c, 0, stamp=_stamp(-0.5), data=_oldState(c)),
    "far future": lambda c: _signedBy(c, 0, stamp=_stamp(31.0)),
    "outer time not canonical": lambda c: _signedBy(c, 0, stamp=_stamp(1.0).replace("+00:00", "Z")),
    "two replies": lambda c: _signedBy(c, 0) + _signedBy(c, 0),
    "trailing byte": lambda c: _signedBy(c, 0) + b"-",
    "truncated": lambda c: _signedBy(c, 0)[:-1],
    "bad signature": lambda c: _flip(_signedBy(c, 0)),
    "another key over the exact bytes": lambda c: _resigned(c, _signedBy(c, 0), c.Ws[1]),
    "the right key over other bytes": lambda c: _resigned(c, _signedBy(c, 0), c.Ws[0], other=_signedBy(c, 0, stamp=_stamp(1.2))),
    "missing ksr key": lambda c: _signedBy(c, 0, data={k: v for k, v in c.O.kever.state()._asdict().items() if k != "di"}),
    "extra ksr key": lambda c: _signedBy(c, 0, data=dict(c.O.kever.state()._asdict(), x="1")),
    "reordered ksr": lambda c: _signedBy(c, 0, data=dict(reversed(list(c.O.kever.state()._asdict().items())))),
    "padded sn": lambda c: _signedBy(c, 0, data=dict(c.O.kever.state()._asdict(), s="01")),
    "uppercase hex": lambda c: _signedBy(c, 0, data=dict(c.O.kever.state()._asdict(), f="A")),
    "bad ee": lambda c: _signedBy(c, 0, data=dict(c.O.kever.state()._asdict(), ee=dict(s="0", d="", br=[]))),
    "state after the reply": lambda c: _signedBy(c, 0, data=dict(c.O.kever.state()._asdict(), dt=_stamp(10))),
    "a query, not a reply": lambda c: bytes(c.Ws[0].query(pre=c.O.pre, src=c.Ws[0].pre, route="ksn", query={},
                                                         version=Vrsn_2_0, gvrsn=Vrsn_2_0, kind=Kinds.json)),
    "oversize": lambda c: _signedBy(c, 0) + b"x" * 32768,
}


def _resigned(c, msg, signer, other=None):
    """msg's exact body with signer's signature over it, or over other's body."""
    serder = SerderKERI(raw=bytearray(msg))
    over = SerderKERI(raw=bytearray(other)).raw if other is not None else serder.raw
    return bytes(eventing.messagize(serder, cigars=signer.sign(ser=over, indexed=False)))


def _oldState(c):
    return dict(c.O.kever.state()._asdict(), dt="2026-01-01T00:00:00.000000+00:00")


def test_c_a_good_bad_reply_control_is_observed(ready):
    """Positive control for the table below: the same construction, unmodified."""
    ready.answer(0, raw=_signedBy(ready, 0))
    assert ready.ask(0)[0].status == "observed"
    ready.answer(0, raw=_signedBy(ready, 0, stamp=_stamp(1.5), data=_oldState(ready)))
    assert ready.ask(0)[0].status == "observed"


def _flip(msg):
    s = SerderKERI(raw=bytearray(msg))
    att = bytearray(msg[s.size:])
    att[-3] = ord("A") if att[-3] != ord("A") else ord("B")
    return bytes(msg[:s.size]) + bytes(att)


@pytest.mark.parametrize("name", sorted(BAD_REPLIES))
def test_c_a_reply_outside_the_contract_is_unavailable_and_moves_no_floor(ready, name):
    frame = BAD_REPLIES[name](ready)
    ready.answer(0, raw=frame)
    res, = ready.ask(0)
    assert res.status == "unavailable" and res.frame == b""
    assert ready.row(0)["said"] is None and ready.row(0)["dt"] is None


def test_c_a_replayed_reply_is_rejected_by_the_durable_floor(ready):
    frame = _signedBy(ready, 0, stamp=_stamp(3.0))            # newer than the next queries too
    ready.answer(0, raw=frame)
    assert ready.ask(0)[0].status == "observed"
    assert ready.row(0)["said"] == SerderKERI(raw=bytearray(frame)).said
    assert ready.ask(0)[0].status == "unavailable"              # the same signed reply again
    ready.answer(0, raw=_signedBy(ready, 0, stamp=_stamp(2.0)))
    assert ready.ask(0)[0].status == "unavailable"              # newer than the query, below the floor
    ready.answer(0, raw=_signedBy(ready, 0, stamp=_stamp(4.0)))
    assert ready.ask(0)[0].status == "observed"


def test_c_the_reply_floor_survives_a_cut_and_a_re_add(ready):
    frame = _signedBy(ready, 0, stamp=_stamp(3.0))
    ready.answer(0, raw=frame)
    assert ready.ask(0)[0].status == "observed"
    floor = ready.row(0)["said"], ready.row(0)["dt"]
    assert ready.set(0, enabled=False).status == "confirmed"
    assert ready.set(0, enabled=True).status == "confirmed"
    assert (ready.row(0)["said"], ready.row(0)["dt"]) == floor
    assert ready.ask(0)[0].status == "unavailable"


def test_c_one_outstanding_request_per_tuple(ready):
    first = watchclient.requestState(hab=ready.C, watcher=ready.Ws[0].pre, watched=ready.O.pre,
                                     owner=ready.owned.append, diagnostic=ready.codes.append)
    with pytest.raises(watchclient.WatcherClientError):
        watchclient.requestState(hab=ready.C, watcher=ready.Ws[0].pre, watched=ready.O.pre,
                                 owner=ready.owned.append, diagnostic=ready.codes.append)
    ready.answer(0)
    assert ready.run([first])[0].status == "observed"
    assert ready.ask(0)[0].status == "observed"                  # free again once done


def test_c_the_round_expires_five_seconds_after_dispatch_and_a_late_reply_is_discarded(ready, monkeypatch):
    t = [1000.0]
    monkeypatch.setattr(_wc(), "_monotonic", lambda: t[0])
    held = []
    ready.peers[0].post = lambda req: held.append(req) and None          # read, never answered
    doer = watchclient.requestState(hab=ready.C, watcher=ready.Ws[0].pre, watched=ready.O.pre,
                                    owner=ready.owned.append, diagnostic=ready.codes.append)
    for _ in range(40):
        ready.peers[0].tick()
        assert doer.recur(0.0) is False
    assert doer.result is None and len(held) == 1
    t[0] += 5.001
    assert doer.recur(0.0) is True and doer.result.status == "unavailable"
    assert doer.result.deadline == 1005.0 and doer.exchange.client is None
    assert (ready.C.pre, ready.Ws[0].pre, ready.O.pre) not in _wc()._rounds
    assert ready.row(0)["said"] is None


def test_c_the_doer_is_owned_and_releases_its_connection(ready):
    owned = []
    doer = watchclient.requestState(hab=ready.C, watcher=ready.Ws[0].pre, watched=ready.O.pre,
                                    owner=owned.append, diagnostic=ready.codes.append)
    assert owned == [doer]
    doer.recur(0.0)
    assert doer.exchange is not None and doer.exchange.client is not None
    doer.exit()
    assert doer.exchange.client is None


def test_c_a_weighted_multi_key_subject_with_backers_round_trips(ctl):
    """Advisor W-114/Q1 Q4: the canonical KSR check is not vacuous."""
    hby = habbing.Habery(name="wgt", temp=True, salt=Salter(raw=b"w114-wgt-salt-01").qb64)
    try:
        o = hby.makeHab(name="M", isith=["1/2", "1/2"], icount=2, nsith=["1/2", "1/2"], ncount=2)
        for _ in range(17):
            o.interact()
        st = o.kever.state()._asdict()
        assert isinstance(st["kt"], list) and st["s"] == "11"
        w = ctl.Ws[0]
        frame = bytes(w.reply(route=f"/ksn/{w.pre}", data=st, version=Vrsn_2_0, gvrsn=Vrsn_2_0, kind=Kinds.json))
        size, ksr = watchclient.verifyStateReply(frame, watcher=w.pre, watched=o.pre)
        assert ksr._asdict() == st and size == SerderKERI(raw=bytearray(frame)).size
        assert st["k"] == [v.qb64 for v in o.kever.verfers] and len(st["k"]) == 2
        frame = bytes(w.reply(route=f"/ksn/{w.pre}", data=dict(st, b=[w.pre], bt="1"), version=Vrsn_2_0,
                              gvrsn=Vrsn_2_0, kind=Kinds.json))
        assert watchclient.verifyStateReply(frame, watcher=w.pre, watched=o.pre)[1].b == [w.pre]
        reordered = dict(st, kt=list(reversed(st["kt"])), k=list(reversed(st["k"])))
        frame = bytes(w.reply(route=f"/ksn/{w.pre}", data=reordered, version=Vrsn_2_0, gvrsn=Vrsn_2_0,
                              kind=Kinds.json))
        assert watchclient.verifyStateReply(frame, watcher=w.pre, watched=o.pre)[1].k == reordered["k"]
    finally:
        hby.close(clear=True)


# --- adjudicateRound ---------------------------------------------------------------------------

def adjudicator(ctl):
    return watching.Adjudicator(hby=ctl.cHby, hab=ctl.C)


def ahead(ctl, n=1):
    """O's state n events beyond C's baseline, made by O but not given to C."""
    for _ in range(n):
        ctl.O.interact()
    return ctl.O.kever.state()._asdict()


def forked(ctl):
    """A D1x: O's signed interaction at sn 1 with the same prior as D1 and other content."""
    serder = eventing.interact(pre=ctl.O.pre, dig=ctl.d0.said, sn=1, data=[dict(branch="x")], kind=Kinds.json)
    st = ctl.O.kever.state()._asdict()
    return dict(st, s="1", d=serder.said, p=ctl.d0.said, f="1")


def behind(ctl):
    st = ctl.O.kever.state()._asdict()
    return dict(st, s="0", d=ctl.d0.said, p="", et="icp", f="0", ee=dict(st["ee"]))


def round_(ctl, states, toad=None):
    for i, st in enumerate(states):
        if st is None:
            ctl.peers[i].post = lambda req: respond(503)
        else:
            ctl.answer(i, state=st)
    results = ctl.ask(*range(len(states)))
    return adjudicator(ctl).adjudicateRound(watched=ctl.O.pre, observations=results, toad=toad)


def test_r_all_present_and_even_is_consistent(ready):
    out = round_(ready, [ksrOf(ready.O), ksrOf(ready.O)])
    W0, W1 = ready.Ws[0].pre, ready.Ws[1].pre
    assert out["kind"] == "keyStateConsistent"
    assert out["responding"] == tuple(sorted((W0, W1))) and out["missing"] == ()
    assert [s.wit for s in out["states"]] == sorted((W0, W1))
    assert all(s.state == watching.States.even and s.sn == 1 and s.dig == ready.d1.said for s in out["states"])
    assert set(out) == {"kind", "responding", "missing", "states"}


def test_r_a_quorum_agreeing_ahead_is_an_update_and_changes_nothing(ready):
    st = ahead(ready)
    kel = list(ready.db.kels.getItemIter(keys=ready.O.pre))
    out = round_(ready, [st, st])
    assert out["kind"] == "keyStateUpdate"
    assert all(s.state == watching.States.ahead and s.sn == 2 for s in out["states"])
    assert list(ready.db.kels.getItemIter(keys=ready.O.pre)) == kel
    assert ready.db.kevers[ready.O.pre].sn == 1
    assert list(ready.db.knas.getTopItemIter()) == [] and list(ready.db.ksns.getTopItemIter()) == []


def test_r_one_of_two_ahead_at_toad_two_is_insufficient(ready):
    st = ahead(ready)
    assert round_(ready, [st, None])["kind"] == "insufficient"


def test_r_ahead_but_not_agreeing_is_insufficient(ready):
    a1 = ahead(ready)
    a2 = ahead(ready)
    out = round_(ready, [a1, a2], toad=1)
    assert out["kind"] == "insufficient"


def test_r_no_ahead_and_any_behind_is_lagging(ready):
    out = round_(ready, [behind(ready), ksrOf(ready.O)])
    assert out["kind"] == "keyStateLagging"


def test_r_even_but_not_all_present_is_insufficient(ready):
    assert round_(ready, [ksrOf(ready.O), None], toad=1)["kind"] == "insufficient"


def test_r_same_sequence_other_digest_than_local_is_duplicitous_first(ready):
    st = ahead(ready)
    out = round_(ready, [forked(ready), st])
    assert out["kind"] == "keyStateDuplicitous"
    dup = [s for s in out["states"] if s.wit == ready.Ws[0].pre][0]
    assert dup.state == watching.States.duplicitous and dup.sn == 1


def test_r_a_mismatch_against_known_earlier_history_is_duplicitous(ready):
    st = behind(ready)
    st["d"] = forked(ready)["d"]                              # sn 0 with a digest C never accepted
    assert round_(ready, [st, ksrOf(ready.O)])["kind"] == "keyStateDuplicitous"


def test_r_distinct_digests_among_reports_ahead_are_duplicitous(ready):
    a = ahead(ready)
    b = dict(a, d="E" + "B" * 43)
    out = round_(ready, [a, b])
    assert out["kind"] == "keyStateDuplicitous"


def test_r_zero_observations_is_missing(ready):
    out = round_(ready, [None, None])
    W = tuple(sorted(w.pre for w in ready.Ws))
    assert out == dict(kind="missing", responding=(), missing=W, states=())


def test_r_no_local_state_is_missing(bare):
    results = bare.ask(0, 1)
    out = adjudicator(bare).adjudicateRound(watched=bare.O.pre, observations=results)
    assert out["kind"] == "missing" and out["states"] == ()


def test_r_no_authorized_sources_is_missing(ready):
    assert ready.set(0, enabled=False).status == ready.set(1, enabled=False).status == "confirmed"
    out = adjudicator(ready).adjudicateRound(watched=ready.O.pre, observations=[])
    assert out == dict(kind="missing", responding=(), missing=(), states=())


def test_r_observations_are_consumed_once_and_caller_made_ones_are_refused(ready):
    ready.answer(0)
    ready.answer(1)
    results = ready.ask(0, 1)
    adjudicator(ready).adjudicateRound(watched=ready.O.pre, observations=results)
    with pytest.raises(ValueError):
        adjudicator(ready).adjudicateRound(watched=ready.O.pre, observations=results)
    forged = results[0]._replace()                             # equal content, not the issued result
    results = ready.ask(0, 1)
    with pytest.raises(ValueError):
        adjudicator(ready).adjudicateRound(watched=ready.O.pre, observations=[forged, results[1]])


def test_r_a_later_request_supersedes_an_unconsumed_result(ready):
    ready.answer(0)
    ready.answer(1)
    old = ready.ask(0, 1)
    new = ready.ask(0, 1)
    with pytest.raises(ValueError):
        adjudicator(ready).adjudicateRound(watched=ready.O.pre, observations=old)
    assert adjudicator(ready).adjudicateRound(watched=ready.O.pre, observations=new)["kind"] == "keyStateConsistent"


@pytest.mark.parametrize("toad", [0, 3, True, 1.0, "2", -1])
def test_r_an_invalid_toad_is_refused(ready, toad):
    ready.answer(0)
    ready.answer(1)
    results = ready.ask(0, 1)
    with pytest.raises(ValueError):
        adjudicator(ready).adjudicateRound(watched=ready.O.pre, observations=results, toad=toad)


def test_r_duplicate_and_unselected_sources_are_refused(ready):
    ready.answer(0)
    results = ready.ask(0)
    with pytest.raises(ValueError):
        adjudicator(ready).adjudicateRound(watched=ready.O.pre, observations=[results[0], results[0]])
    results = ready.ask(0)
    assert ready.set(0, enabled=False).status == "confirmed"   # no longer selected
    with pytest.raises(ValueError):
        adjudicator(ready).adjudicateRound(watched=ready.O.pre, observations=results)


def test_r_a_self_listed_source_in_ksr_b_earns_no_trust(ready):
    st = ahead(ready)
    listed = dict(st, b=[ready.Ws[0].pre], bt="1")
    out = round_(ready, [listed, None])
    assert out["kind"] == "insufficient" and out["responding"] == (ready.Ws[0].pre,)


LEGACY = {   # sha256 of each legacy definition's source at the W-112 parent fa739e20
    "__init__": "b4246b6bfe3ea5d7b315ee24492ef5e2de77736620c76ec0c7af772d4d7fa112",
    "performAdjudications": "a55a7b14e6158585e6154d2739f08e733941372ba5944373fee5e4edd3d78f26",
    "adjudicate": "16f023c7db24e559355abbc8fe62899e2a3ede3d2eeb0b9a086d44d8a80886d2",
    "AdjudicationDoer": "8900d7891dd90124fe980bd29a4aa98819649039af6107eb295f02f8ca07fcf2",
    "diffState": "70abf74d0b21abcac86e4831cd849cf383ea80d7089e5e94bc35a7f7714f9c98",
}


def test_r_legacy_adjudication_code_is_unchanged():
    import ast
    import hashlib
    import inspect
    src = inspect.getsource(watching)
    found = {}
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, ast.ClassDef) and node.name == "Adjudicator":
            for f in node.body:
                if isinstance(f, ast.FunctionDef) and f.name in LEGACY:
                    found[f.name] = ast.get_source_segment(src, f)
        elif isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in ("diffState", "AdjudicationDoer"):
            found[node.name] = ast.get_source_segment(src, node)
    assert {k: hashlib.sha256(v.encode()).hexdigest() for k, v in found.items()} == LEGACY


# ==============================================================================================
# F vectors over loopback: real watchers (setupWatcher), real witness peers, the real client
# ==============================================================================================

import os
import subprocess
import sys
import time

from tests.app import test_watch_service as tws
from tests.app.test_watch_evidence import RealPeer, kel


def _secondWorld(tmp, first):
    """W2: another watcher root and port sharing C, X, O, O2, B1 and B2 (and
    their ports) with first, with its own key."""
    ports = iter([first.ports["B1"], first.ports["B2"]])
    real = tws.Salter

    def salter(raw=None, **kw):
        return real(raw=b"w114-w2-salt-001" if raw == b"w107-w-salt-0001" else raw, **kw)
    saved = tws.freePort, tws.Salter
    tws.freePort, tws.Salter = (lambda: next(ports)), salter
    try:
        tmp.mkdir(parents=True)
        return EvWorld(tmp, port=_port())
    finally:
        tws.freePort, tws.Salter = saved


class Net:
    """F0 over loopback: watcher W (and optionally W2), each its own root and
    port running setupWatcher, witnesses B1 and B2 serving one history each,
    and controller C's own Habery with its baseline of O at D1."""

    def __init__(self, tmp, histories, two=False, baseline=1):
        _wc()._rounds.clear()
        _wc()._issued.clear()
        (tmp / "w1").mkdir(parents=True)
        self.w = EvWorld(tmp / "w1")
        self.worlds = [self.w] + ([_secondWorld(tmp / "w2", self.w)] if two else [])
        w = self.w
        self.cHby, self.C = w.remotes["C"]
        self.O = w.O
        self.d0 = w.said("O")
        self.chain = w.chain("O", 2)                         # D1, D2 (made by O, given to nobody yet)
        d0 = self.d0
        self.d1x = w.ixn("O", sn=1, prior=d0, data=[dict(branch="x")])
        self.histories = histories
        cdb = self.cHby.db
        _feed(cdb, w.icp("O"))
        if baseline >= 1:
            _feed(cdb, self.chain[0][1])
        for world in self.worlds:
            world.provision()
            _feed(cdb, bytes(world.hab.msgOwnInception(framed=True)))
            _feed(cdb, bytes(world.hab.makeEndRole(eid=world.W, role=Roles.controller)))
            _feed(cdb, bytes(world.hab.makeLocScheme(url=f"http://127.0.0.1:{world.port}/")))
            _feed(cdb, _storedReply(world.hby.db, world.grantSaid()), local=True)
        cdb.roobi.pin(keys=(w.label(w.O),), val=OobiRecord(cid=w.O, date="2026-12-25T00:00:00.000000+00:00"))
        self.owned, self.codes, self.seen = [], [], []
        self.peers = []
        self.doist = None

    def provisionClient(self):
        return watchclient.provisionClient(db=self.cHby.db, bindings=[
            dict(controller=self.C.pre, watcher=world.W, watched=self.O, port=world.port,
                 grant_said=world.grantSaid()) for world in self.worlds])

    def serve(self, *b1b2):
        """B1 and B2 serve the given histories (lists of signed messages)."""
        for p in self.peers:
            p.close()
        self.peers = [RealPeer(self.w.ports[b], self.histories(*msgs, name=f"{b}-{len(self.peers)}"))
                      for b, msgs in zip(("B1", "B2"), b1b2)]

    def start(self):
        self.graphs = []
        doers = []
        for world in self.worlds:
            gd = watching.setupWatcher(hby=world.hby, hab=world.hab, httpHost="127.0.0.1", httpPort=world.port,
                                       owner=self.owned.append, diagnostic=self.codes.append)
            svc = gd[1].service
            real = svc.handle

            def record(real=real, world=world, **kw):
                self.seen.append((world.W, kw))
                return real(**kw)
            svc.handle = record
            self.graphs.append(svc)
            doers += [habbing.HaberyDoer(habery=world.hby)] + list(gd)
        net = self

        class PeerDoer(doing.Doer):
            def recur(self, tyme):
                for p in net.peers:
                    p.tick()
                return False
        self.doist = doing.Doist(tock=0.03125, real=True, limit=60.0, doers=[PeerDoer(tock=0.0)] + doers)
        self.doist.enter()

    def until(self, pred, limit=20.0):
        end = time.monotonic() + limit
        while not pred():
            assert time.monotonic() < end, "condition not reached"
            self.doist.recur()
            time.sleep(0.002)

    def drive(self, doers):
        for d in doers:
            self.doist.extend([d])
        self.until(lambda: all(d.result is not None for d in doers))
        return [d.result for d in doers]

    def set(self, world, enabled=True):
        return self.drive([watchclient.setWatch(hab=self.C, watcher=world.W, watched=self.O, enabled=enabled,
                                                owner=self.owned.append, diagnostic=self.codes.append)])[0]

    def ask(self, *worlds):
        return self.drive([watchclient.requestState(hab=self.C, watcher=world.W, watched=self.O,
                                                    owner=self.owned.append, diagnostic=self.codes.append)
                           for world in worlds])

    def fresh(self, i=0):
        return self.graphs[i].evidence.observation(self.O)

    def adjudicate(self, results, toad=None):
        return watching.Adjudicator(hby=self.cHby, hab=self.C).adjudicateRound(watched=self.O,
                                                                              observations=results, toad=toad)

    def stop(self):
        if self.doist is not None:
            self.doist.exit()
            self.doist = None
        for o in reversed(self.owned):
            o.close()
        self.owned = []

    def close(self):
        self.stop()
        for p in self.peers:
            p.close()
        for world in self.worlds:
            world.close()
        _wc()._rounds.clear()
        _wc()._issued.clear()


@pytest.fixture
def net(tmp_path, histories):
    made = []

    def make(**kw):
        n = Net(tmp_path / f"n{len(made)}", histories, **kw)
        made.append(n)
        return n
    yield make
    for n in made:
        n.close()


def _cState(n):
    db = n.cHby.db
    return (list(db.kels.getItemIter(keys=n.O)), list(db.knas.getTopItemIter()), list(db.ksns.getTopItemIter()),
            list(db.kdts.getTopItemIter()), db.kevers[n.O].sn if db.kevers.get(n.O) else None)


def test_f1_set_watch_enrolls_over_the_wire_and_the_exact_bytes_replay_409(net):
    n = net()
    n.provisionClient()
    n.serve([n.chain[0][1]], [n.chain[0][1]])
    n.start()
    res = n.set(n.w)
    assert res.status == "confirmed"
    (wid, put), = [(w, kw) for w, kw in n.seen if kw["method"] == "PUT"]
    assert wid == n.w.W and put["path"] == "/" and dict((k.lower(), v) for k, v in put["headers"])["cesr-destination"] == n.w.W
    rpy = SerderKERI(raw=bytearray(put["body"]))
    assert rpy.said == res.said and rpy.ked["r"] == f"/watcher/{n.w.W}/add"
    row = json.loads(n.w.rows()[n.w.watchKey()])
    assert row["said"] == res.said and row["enabled"] is True          # exactly one enabled remote row
    reply = n.graphs[0].handle(**put)
    assert reply.status == 409                                          # the same signed bytes again
    keys = (n.C.pre, n.w.W, n.O)
    assert n.cHby.db.obvs.get(keys=keys).enabled is True and n.cHby.db.wwas.get(keys=keys).qb64 == res.said
    assert list(n.cHby.db.oobis.getTopItemIter()) == []


F4 = {"D1": ("keyStateConsistent", "even"), "D2": ("keyStateUpdate", "ahead"),
      "D0": ("keyStateLagging", "behind"), "D1x": ("keyStateDuplicitous", "duplicitous")}


@pytest.mark.parametrize("case", ["D1", "D2", "D0", "D1x"])
def test_f4_actual_signed_w_responses_adjudicate_each_kind(net, case):
    n = net()
    d1, d2 = n.chain
    history = {"D1": [d1[1]], "D2": [d1[1], d2[1]], "D0": [], "D1x": [n.d1x[1]]}[case]
    n.provisionClient()
    n.serve(history, history)
    n.start()
    assert n.set(n.w).status == "confirmed"
    n.until(lambda: n.fresh() is not None)
    before = _cState(n)
    res, = n.ask(n.w)
    assert res.status == "observed", (res.status, n.codes)
    post, = [kw for w, kw in n.seen if kw["method"] == "POST"]
    attachment = dict((k.lower(), v) for k, v in post["headers"])["cesr-attachment"].encode()
    qry = post["body"] + attachment
    assert SerderKERI(raw=bytearray(post["body"])).said == res.query_said
    serder, a = verifyKsn(_RigLike(n.w), res.frame, qry)
    expect = {"D1": d1[0], "D2": d2[0], "D0": None, "D1x": n.d1x[0]}[case]
    assert a["d"] == (expect.said if expect else n.d0)
    assert a == n.w.hby.db.kevers[n.O].state()._asdict()                # W's own accepted state of O
    out = n.adjudicate([res])
    kind, state = F4[case]
    assert out["kind"] == kind and out["responding"] == (n.w.W,) and out["missing"] == ()
    st, = out["states"]
    local = n.cHby.db.kevers[n.O].state()
    assert st == watching.diffState(n.w.W, local, KeyStateRecord._fromdict(d=a))
    assert st.state == state and st.dig == a["d"]
    assert _cState(n) == before                                          # C's KEL, knas, ksns, kdts unchanged


class _RigLike:
    def __init__(self, world):
        self.world = world


def test_f5_one_of_two_ahead_is_insufficient_and_missing_state_is_missing(net, monkeypatch):
    n = net(two=True)
    d1, d2 = n.chain
    n.provisionClient()
    n.serve([d1[1], d2[1]], [d1[1], d2[1]])
    n.start()
    W, W2 = n.worlds
    assert n.set(W).status == n.set(W2).status == "confirmed"
    n.until(lambda: n.fresh(0) is not None)
    monkeypatch.setattr(n.graphs[1].evidence, "observation", lambda oid: None)   # W2: no fresh state, 503
    before = _cState(n)
    rw, rw2 = n.ask(W, W2)
    assert rw.status == "observed" and rw2.status == "unavailable"
    out = n.adjudicate([rw, rw2])
    assert out["kind"] == "insufficient" and out["responding"] == (W.W,) and out["missing"] == (W2.W,)
    assert _cState(n) == before                                           # no knas/ksns for an ahead report


def test_f5_two_agreeing_ahead_at_toad_two_is_an_update(net):
    n = net(two=True)
    d1, d2 = n.chain
    n.provisionClient()
    n.serve([d1[1], d2[1]], [d1[1], d2[1]])
    n.start()
    W, W2 = n.worlds
    assert n.set(W).status == n.set(W2).status == "confirmed"
    n.until(lambda: n.fresh(0) is not None and n.fresh(1) is not None)
    before = _cState(n)
    results = n.ask(W, W2)
    assert [r.status for r in results] == ["observed", "observed"]
    out = n.adjudicate(results)
    assert out["kind"] == "keyStateUpdate" and out["responding"] == tuple(sorted((W.W, W2.W)))
    assert {(s.sn, s.dig) for s in out["states"]} == {(2, d2[0].said)}
    assert _cState(n) == before and n.cHby.db.kevers[n.O].sn == 1         # never promoted to accepted state


def test_f5_without_a_baseline_the_round_is_missing_and_nothing_is_sent(net):
    n = net(baseline=0)                                                   # C holds O's inception only
    n.provisionClient()
    n.serve([], [])
    n.start()
    assert n.set(n.w).status == "confirmed"
    n.until(lambda: n.fresh() is not None)
    res, = n.ask(n.w)
    assert res.status == "observed"
    assert n.adjudicate([res])["kind"] == "keyStateConsistent"            # D0 on both sides


def test_f5_a_replayed_actual_reply_after_restart_is_rejected(net, monkeypatch):
    n = net()
    d1 = n.chain[0]
    n.provisionClient()
    n.serve([d1[1]], [d1[1]])
    n.start()
    assert n.set(n.w).status == "confirmed"
    n.until(lambda: n.fresh() is not None)
    res, = n.ask(n.w)
    assert res.status == "observed"
    floor = watchclient.readClient(n.cHby.db)[(n.C.pre, n.w.W, n.O)]
    assert floor["said"] == SerderKERI(raw=bytearray(res.frame)).said
    n.stop()                                                             # W restarts; C's floor is durable
    port = n.w.port
    replay = Scripted(port)
    replay.post = lambda req: respond(200, res.frame)
    try:
        doer = watchclient.requestState(hab=n.C, watcher=n.w.W, watched=n.O, owner=n.owned.append,
                                        diagnostic=n.codes.append)
        for _ in range(400):
            replay.tick()
            if doer.recur(0.0):
                break
        assert doer.result.status == "unavailable" and replay.posts()
    finally:
        replay.close()


def test_f6_a_latched_conflict_is_409_and_never_a_signed_observation(net):
    n = net()
    d1 = n.chain[0]
    n.provisionClient()
    n.serve([d1[1]], [n.d1x[1]])
    n.start()
    assert n.set(n.w).status == "confirmed"
    n.until(lambda: n.graphs[0].evidence.conflict(n.O) is not None)
    before = _cState(n)
    res, = n.ask(n.w)
    assert res.status == "conflict" and res.frame == b""
    out = n.adjudicate([res])
    assert out["kind"] == "missing" and out["missing"] == (n.w.W,)       # an unsigned refusal proves nothing
    assert _cState(n) == before


def test_f3_after_a_confirmed_cut_the_client_is_denied_and_w_refuses(net):
    n = net()
    d1 = n.chain[0]
    n.provisionClient()
    n.serve([d1[1]], [d1[1]])
    n.start()
    assert n.set(n.w).status == "confirmed"
    n.until(lambda: n.fresh() is not None)
    assert n.set(n.w, enabled=False).status == "confirmed"
    res, = n.ask(n.w)
    assert res.status == "denied"
    assert not [kw for w, kw in n.seen if kw["method"] == "POST"]       # nothing was sent
    assert json.loads(n.w.rows()[n.w.watchKey()])["enabled"] is False
    assert n.set(n.w).status == "confirmed"                               # a fresh re-add
    n.until(lambda: n.fresh() is not None)
    assert n.ask(n.w)[0].status == "observed"


def test_f8_a_full_exchange_uses_no_receipt_tel_mailbox_or_oobi_path(net, monkeypatch):
    n = net()
    d1 = n.chain[0]
    n.provisionClient()
    n.serve([d1[1]], [d1[1]])                                             # peers built before the poison
    poison = tws.Poison(monkeypatch)
    n.start()
    assert n.set(n.w).status == "confirmed"
    n.until(lambda: n.fresh() is not None)
    res, = n.ask(n.w)
    assert res.status == "observed"
    assert n.adjudicate([res])["kind"] == "keyStateConsistent"
    assert poison.calls == []
    assert sorted(os.listdir(os.path.join(n.w.root, "keri"))) == ["cf", "db", "ks"]


def test_f8_watchclient_imports_no_cli_tel_receipt_mailbox_or_kel_engine():
    import ast
    from keri.app import watchclient as wc
    tree = ast.parse(open(wc.__file__, encoding="utf-8").read())
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            names.add(("." * node.level) + (node.module or ""))
            names.update(f"{'.' * node.level}{node.module}.{a.name}" for a in node.names)
        elif isinstance(node, ast.Import):
            names.update(a.name for a in node.names)
    banned = ("cli", "vdr", "storing", "oobiing", "Mailboxer", "Oobiery", "Tevery", "Reger", "ReceiptEnd",
              "WitnessStart", "QueryEnd", "MailboxDirector", "HttpEnd", "agenting", "Kevery", "querying",
              "SeqNoQuerier", "forwarding", "StreamPoster")
    assert not [n for n in names for b in banned if b in n.split(".")], names


def test_f8_poisoned_cli_imports_leave_the_client_and_round_library_importable():
    loader = (
        "import sys, importlib.abc\n"
        "class Block(importlib.abc.MetaPathFinder):\n"
        "    def find_spec(self, name, path, target=None):\n"
        "        if name == 'keri.cli' or name.startswith('keri.cli.'):\n"
        "            raise ImportError('poisoned ' + name)\n"
        "sys.meta_path.insert(0, Block())\n"
        "import keri.app.watchclient, keri.app.watching, keri.app.watchserving\n"
        "assert hasattr(keri.app.watching.Adjudicator, 'adjudicateRound')\n"
        "assert not [m for m in sys.modules if m.startswith('keri.cli')]\n"
        "print('ok')\n")
    out = subprocess.run([sys.executable, "-I", "-c", loader], capture_output=True, text=True,
                         env=dict(os.environ), timeout=120)
    assert out.returncode == 0 and out.stdout.strip() == "ok", out.stderr[-2000:]


def test_c_a_clock_below_the_floor_persists_nothing_and_sends_nothing(ready, monkeypatch):
    before = ready.row(0)
    sent = len(ready.peers[0].requests)
    monkeypatch.setattr(_wc(), "_clock", lambda: 1_000_000)          # 1970: below the stored floor
    res = ready.set(0)
    assert res.status == "unavailable" and ready.row(0) == before and len(ready.peers[0].requests) == sent


# --- caps at limit and limit + 1 ---------------------------------------------------------------

def _aid(n):
    return habbing.Habery(name=f"dummy{n}", temp=True, salt=Salter(raw=b"w114-dummy-s-%03d" % n).qb64)


def test_c_a_fifth_watcher_for_one_watched_is_refused():
    c = Ctl(n=5)
    try:
        with pytest.raises(watchclient.WatcherClientError):
            watchclient.provisionClient(db=c.db, bindings=[c.binding(i) for i in range(5)])
        with pytest.raises(watchclient.WatcherClientError):
            watchclient.readClient(c.db)
    finally:
        c.close()


def test_c_thirty_two_tuples_and_not_thirty_three():
    c = Ctl(n=4)
    hbys = []
    try:
        subjects = []
        for n in range(9):
            hby = _aid(n)
            hbys.append(hby)
            subjects.append(hby.makeHab(name="S", isith="1", icount=1).pre)
        bindings = [c.binding(i, watched=o) for o in subjects for i in range(4)]
        with pytest.raises(watchclient.WatcherClientError):
            watchclient.provisionClient(db=c.db, bindings=bindings[:33])
        assert len(watchclient.provisionClient(db=c.db, bindings=bindings[:32])) == 32
        assert len(watchclient.readClient(c.db)) == 32
    finally:
        c.close()
        for h in hbys:
            h.close(clear=True)


def test_q_a_server_clock_below_its_floor_faults_and_stores_no_query(rig, observed):
    msg = ksnQuery(rig, 1)                                   # signed while the clock was sound
    rig.clock.utc = rig.svc.floor - 1
    _is(post(rig, msg), 503)
    assert rig.svc.fault is not None and not rows(rig.world, b"query:")


# --- signatures, in-transaction rechecks and quota on POST / -----------------------------------

def _withCigar(msg, signer):
    """msg's body with signer's nontransferable signature over exactly it."""
    raw, _ = split(msg)
    serder = SerderKERI(raw=bytearray(raw))
    return bytes(eventing.messagize(serder, cigars=signer.sign(ser=serder.raw, indexed=False)))


def test_q_x_signing_c_exact_query_bytes_is_403(rig, observed):
    w = rig.world
    _is(post(rig, _withCigar(ksnQuery(rig, 1), w.rhab("X"))), 403)
    assert not rows(w, b"query:")


def test_q_a_corrupted_c_signature_is_403(rig, observed):
    msg = _withCigar(ksnQuery(rig, 1), rig.world.rhab("C"))
    raw, att = split(msg)
    bad = bytearray(att)
    bad[-3] = ord("A") if bad[-3] != ord("A") else ord("B")
    _is(post(rig, raw + bytes(bad)), 403)
    assert not rows(rig.world, b"query:")
    assert drain(rig, post(rig, msg))[0] == 200                    # control: the intact signature


def test_q_the_enabling_add_is_rechecked_inside_the_floor_transaction(rig, observed):
    w = rig.world
    key = w.watchKey()
    doc = json.loads(w.rows()[key])
    _setRow(w, key, json.dumps(dict(doc, enabled=False), separators=(",", ":"), sort_keys=True).encode())
    _is(post(rig, ksnQuery(rig, 1)), 403)                          # memory still says enabled
    assert not rows(w, b"query:")


def test_q_the_query_floor_is_rechecked_inside_its_transaction(rig, observed):
    w = rig.world
    key = f"query:{w.C}:{w.W}:{w.O}".encode()
    later = SerderKERI(raw=bytearray(split(ksnQuery(rig, 10))[0]))
    _setRow(w, key, json.dumps(dict(dt=later.ked["dt"], said=later.said), separators=(",", ":"),
                               sort_keys=True).encode())
    _is(post(rig, ksnQuery(rig, 1)), 409)                          # memory has no floor yet
    assert rows(w, b"query:")[key]["said"] == later.said


def test_q_the_query_floor_respects_the_quota(rig, observed):
    rig.svc.usage = watchserving.Quota - watchserving.Reserve - 10
    _is(post(rig, ksnQuery(rig, 1)), 507)
    assert not rows(rig.world, b"query:")


# --- client: more limits and rechecks -----------------------------------------------------------

def test_c_a_transferable_local_controller_is_refused(ctl):
    t = ctl.cHby.makeHab(name="T", isith="1", icount=1)
    _feed(ctl.db, bytes(t.makeEndRole(eid=ctl.Ws[0].pre, role=Roles.watcher)), local=True)
    grant = ctl.db.eans.get(keys=(t.pre, Roles.watcher, ctl.Ws[0].pre))
    assert grant is not None
    with pytest.raises(watchclient.WatcherClientError):
        watchclient.provisionClient(db=ctl.db, bindings=[ctl.binding(0, controller=t.pre, grant_said=grant.qb64)])


MORE_REFUSALS = {
    "200 without a body": respond(200),
    "204 declaring a length it never sends": b"HTTP/1.1 204 No Content\r\nContent-Length: 1\r\n\r\n",
    "204 chunk that is not the terminator": HIO204.replace(b"0\r\n\r\n", b"x\r\n\r\n"),
}


@pytest.mark.parametrize("name", sorted(MORE_REFUSALS))
def test_c_an_acknowledgement_outside_the_204_forms_is_refused(ready, name):
    ready.peers[0].put = lambda req: MORE_REFUSALS[name]
    res = ready.set(0)
    assert res.status == "refused" and ready.row(0)["pending"] == res.said


def test_c_a_partial_local_update_is_a_mismatch(ready, monkeypatch):
    monkeypatch.setattr(ready.db.obvs, "pin", lambda **kw: True)    # obvs keeps enabled=True
    res = ready.set(0, enabled=False)
    keys = (ready.C.pre, ready.Ws[0].pre, ready.O.pre)
    assert ready.db.wwas.get(keys=keys).qb64 == res.said            # the SAID matches, the flag does not
    assert res.status == "mismatch" and ready.row(0)["pending"] == res.said


def test_c_overlapping_set_watch_confirms_only_the_latest_pending(ready):
    mk = lambda: watchclient.setWatch(hab=ready.C, watcher=ready.Ws[0].pre, watched=ready.O.pre, enabled=True,
                                      owner=ready.owned.append, diagnostic=ready.codes.append)
    first, second = mk(), mk()
    first.recur(0.0)                                                # persists pending A
    time.sleep(0.002)
    second.recur(0.0)                                               # persists pending B
    a, b = ready.run([first, second])
    assert a.status == "mismatch" and b.status == "confirmed"
    assert ready.row(0)["confirmed"] == b.said and ready.row(0)["pending"] is None


def test_c_a_disabled_local_observation_denies(ready):
    keys = (ready.C.pre, ready.Ws[0].pre, ready.O.pre)
    obv = ready.db.obvs.get(keys=keys)
    obv.enabled = False
    ready.db.obvs.pin(keys=keys, val=obv)
    assert ready.ask(0)[0].status == "denied" and not ready.peers[0].posts()


@pytest.mark.parametrize("extra,reason", [(32768, None), (32769, "capacity")])
def test_c_the_response_body_cap_is_32_kib(ready, extra, reason):
    ready.peers[0].post = lambda req: respond(200, b"x" * extra)
    doer = watchclient.requestState(hab=ready.C, watcher=ready.Ws[0].pre, watched=ready.O.pre,
                                    owner=ready.owned.append, diagnostic=ready.codes.append)
    assert ready.run([doer])[0].status == "unavailable"
    assert doer.exchange.reason == reason                          # read whole, then refused, or never read


def test_c_verification_refuses_an_oversize_frame(ready):
    good = _signedBy(ready, 0)
    assert watchclient.verifyStateReply(good, watcher=ready.Ws[0].pre, watched=ready.O.pre) is not None
    s = SerderKERI(raw=bytearray(good))
    big = dict(ready.O.kever.state()._asdict(), b=[ready.B.pre] * 800)
    frame = _signedBy(ready, 0, data=big)
    assert len(frame) > 32768
    assert watchclient.verifyStateReply(frame, watcher=ready.Ws[0].pre, watched=ready.O.pre) is None
    assert s.size < 32768


def test_c_a_tuple_changed_while_in_flight_moves_no_floor(ready):
    ready.answer(0)
    doer = watchclient.requestState(hab=ready.C, watcher=ready.Ws[0].pre, watched=ready.O.pre,
                                    owner=ready.owned.append, diagnostic=ready.codes.append)
    doer.recur(0.0)                                                  # dispatched
    _wc()._update(ready.db, ready.C.pre, ready.Ws[0].pre, ready.O.pre, lambda row: dict(row, pending=row["confirmed"]))
    assert ready.run([doer])[0].status == "unavailable"
    assert ready.row(0)["said"] is None


# --- adjudicateRound: ordering and binding ------------------------------------------------------

def test_r_duplicity_is_decided_before_the_threshold(ready):
    out = round_(ready, [forked(ready), None])                        # one of two, toad 2
    assert out["kind"] == "keyStateDuplicitous"


def test_r_an_ahead_report_short_of_toad_with_an_even_one_is_insufficient(ready):
    even = ksrOf(ready.O)                                             # D1, before O moves on
    st = ahead(ready)
    out = round_(ready, [st, even])
    assert out["kind"] == "insufficient"
    assert sorted(s.state for s in out["states"]) == ["ahead", "even"]


def test_r_a_duplicate_source_is_named(ready):
    ready.answer(0)
    r, = ready.ask(0)
    with pytest.raises(ValueError, match="duplicate"):
        adjudicator(ready).adjudicateRound(watched=ready.O.pre, observations=[r, r])


def test_r_a_result_under_a_superseded_add_is_refused(ready):
    ready.answer(0)
    ready.answer(1)
    results = ready.ask(0, 1)
    assert ready.set(0).status == "confirmed"                         # a fresh add: a new confirmed SAID
    with pytest.raises(ValueError, match="unselected"):
        adjudicator(ready).adjudicateRound(watched=ready.O.pre, observations=results)


def test_c_a_reply_older_than_five_seconds_on_arrival_is_unavailable(ready, monkeypatch):
    ready.answer(0, raw=_signedBy(ready, 0))                          # newer than the query
    real = _wc()._clock
    monkeypatch.setattr(_wc(), "_clock", lambda: real() + 6_500_000)   # it arrives 6.5 s later
    assert ready.ask(0)[0].status == "unavailable"
    assert ready.row(0)["said"] is None


# --- boundaries a second check would otherwise mask ---------------------------------------------

def test_q_a_body_that_carries_its_own_attachment_is_400(rig, observed):
    msg = ksnQuery(rig, 1)
    raw, att = split(msg)
    _is(post(rig, msg, body=raw + att, attachment=""), 400)        # parses whole, but is not the bare body
    assert not rows(rig.world, b"query:")
    assert drain(rig, post(rig, msg))[0] == 200                    # control: the same query, framed


def test_q_a_replay_is_409_even_once_it_is_also_out_of_skew(rig, observed):
    msg = ksnQuery(rig, 1)
    assert drain(rig, post(rig, msg))[0] == 200
    rig.clock.advance(40)                                           # the replay is now 39 s old too
    _is(post(rig, msg), 409)


def test_c_a_bool_port_is_refused_as_a_port(ctl):
    with pytest.raises(watchclient.WatcherClientError, match="binding port"):
        watchclient.provisionClient(db=ctl.db, bindings=[ctl.binding(0, port=True)])


def test_c_verification_bounds_the_whole_frame_not_only_its_body(ready):
    W, O = ready.Ws[0].pre, ready.O.pre
    frames = {}
    for n in range(560, 760):
        frame = _signedBy(ready, 0, data=dict(ready.O.kever.state()._asdict(), b=[ready.B.pre] * n))
        frames[n] = (SerderKERI(raw=bytearray(frame)).size, frame)
    over = min(n for n, (size, frame) in frames.items() if len(frame) > watchclient.ReplyMax)
    size, frame = frames[over]
    assert size <= watchclient.ReplyMax < len(frame)                # the body alone is within the cap
    assert watchclient.verifyStateReply(frame, watcher=W, watched=O) is None
    assert watchclient.verifyStateReply(frames[over - 1][1], watcher=W, watched=O) is not None


def test_r_missing_sources_are_sorted():
    _wc()._rounds.clear()
    _wc()._issued.clear()
    c = Ctl(n=4)
    try:
        c.provision()
        for i in range(4):
            assert c.set(i).status == "confirmed"
        out = adjudicator(c).adjudicateRound(watched=c.O.pre, observations=[])
        assert out["kind"] == "missing"
        assert out["missing"] == tuple(sorted(w.pre for w in c.Ws))   # a set's order would pass 1 time in 24
    finally:
        c.close()


# ==============================================================================================
# P8-W joined gate: live V0-V11 for a version 2 watcher. setupWatcher opted in, over a store
# converted offline by prepareRotation; every pin of S (B1-B4) is a loopback peer on its pinned
# port (the real witness query endpoint, or scripted bytes where a real witness could not hold
# the frame); C is the real client in its own store. Library edges (every V2/V3 variation, each
# limit, the crash windows) are proven in tests/app/test_watch_{rotation,evidence,precedence}.py.
# ==============================================================================================

from keri.app import watchrotation
from keri.help import helping
from keri.core.signing import Signer
from tests.app.test_watch_evidence import (H, KEYS, RotWorld, ScriptedPeer, response, S1, cutB1addB3, _a1,
                                           _badR2, fetched)  # noqa: F401  (fetched: fixture)


class RotNet(Net):
    """One watcher W over RotWorld. provisioned as version 1, then (v2) converted
    offline so S pins B3 and B4 beside B1 and B2; started with the opt-in given
    by rotation. C's store holds W, its grant and S's KEL to the baseline."""

    def __init__(self, tmp, *, v2=True, rotation=True, baseline=1):
        _wc()._rounds.clear()
        _wc()._issued.clear()
        tmp.mkdir(parents=True)
        self.w = w = RotWorld(tmp)
        self.worlds = [w]
        self.rotation = rotation
        w.provision()
        if v2:
            prior = watchserving.readWatcherPolicy(w.hby.db)
            pins = [dict(aid=getattr(w, t), port=w.ports[t]) for t in ("B3", "B4")]
            watchrotation.prepareRotation(db=w.hby.db, priorBinding=prior, budget=10000,
                                          subjects={s.oid: (pins if s.oid == w.S else []) for s in prior.subjects})
        self.cHby, self.C = w.remotes["C"]
        self.O = w.S
        self.x1 = S1(w)
        cdb = self.cHby.db
        _feed(cdb, w.sicp)
        if baseline >= 1:
            _feed(cdb, self.x1[1])
        _feed(cdb, bytes(w.hab.msgOwnInception(framed=True)))
        _feed(cdb, bytes(w.hab.makeEndRole(eid=w.W, role=Roles.controller)))
        _feed(cdb, bytes(w.hab.makeLocScheme(url=f"http://127.0.0.1:{w.port}/")))
        _feed(cdb, _storedReply(w.hby.db, w.grantSaid()), local=True)
        cdb.roobi.pin(keys=(w.label(w.S),), val=OobiRecord(cid=w.S, date="2026-12-25T00:00:00.000000+00:00"))
        self.owned, self.codes, self.seen, self.peers, self.made = [], [], [], [], []
        self.doist = None

    def provisionClient(self):
        w = self.w
        return watchclient.provisionClient(db=self.cHby.db, bindings=[
            dict(controller=self.C.pre, watcher=w.W, watched=w.S, port=w.port, grant_said=w.grantSaid())])

    def serve(self, **tags):
        """Each tag in B1-B4 serves a real witness history of S (a list of
        messages after S's inception; None: a witness that does not know S),
        scripted bytes (bytes) or a ScriptedPeer script (callable). A tag
        left out has no listener at all."""
        for p in self.peers:
            p.close()
        self.peers = []
        w = self.w
        for tag, msgs in tags.items():
            if isinstance(msgs, bytes) or callable(msgs):
                script = msgs if callable(msgs) else (lambda head, data=msgs: [response(data)])
                self.peers.append(ScriptedPeer(w.ports[tag], script))
                continue
            h = History(w, f"{tag}-{len(self.made)}", *(() if msgs is None else (w.sicp, *msgs)))
            self.made.append(h)
            self.peers.append(RealPeer(w.ports[tag], h))

    def start(self):
        self.graphs = []
        world = self.w
        gd = watching.setupWatcher(hby=world.hby, hab=world.hab, httpHost="127.0.0.1", httpPort=world.port,
                                   owner=self.owned.append, diagnostic=self.codes.append, rotation=self.rotation)
        svc = gd[1].service
        real = svc.handle

        def record(real=real, **kw):
            self.seen.append((world.W, kw))
            return real(**kw)
        svc.handle = record
        self.graphs.append(svc)
        net = self

        class PeerDoer(doing.Doer):
            def recur(self, tyme):
                for p in net.peers:
                    p.tick()
                return False
        self.doist = doing.Doist(tock=0.03125, real=True, limit=60.0,
                                 doers=[PeerDoer(tock=0.0), habbing.HaberyDoer(habery=world.hby), *gd])
        self.doist.enter()

    def restart(self):
        """W stops (its graph and connections closed) and starts again on the same root."""
        self.stop()
        self.start()

    @property
    def eng(self):
        return self.graphs[0].evidence

    def settled(self, status, limit=30.0):
        self.until(lambda: self.eng.status(self.O) == status, limit=limit)

    def tip(self):
        return kel(self.w, "S")

    def close(self):
        super().close()
        for h in self.made:
            h.close()


@pytest.fixture
def rnet(tmp_path):
    made = []

    def make(**kw):
        n = RotNet(tmp_path / f"r{len(made)}", **kw)
        made.append(n)
        return n
    yield make
    for n in made:
        n.close()


class _Live:
    """The service-side seams of tests.app.test_watch_service.Served over a
    live graph: W's world and service, stamped with the real clock."""
    put = tws.Served.put
    cut = tws.Served.cut

    def __init__(self, n):
        self.world, self.svc = n.w, n.graphs[0]

    def stamp(self, offset=0.0):
        return helping.nowIso8601()


def _rows(n, prefix):
    return {k for k in n.w.rows() if k.startswith(prefix)}


def _live(n):
    """C's real requestState to W; returns (result, the POSTed query bytes)."""
    sent = len(n.seen)
    res, = n.ask(n.w)
    posts = [kw for w, kw in n.seen[sent:] if kw["method"] == "POST"]
    qry = None
    if posts:
        attachment = dict((k.lower(), v) for k, v in posts[-1]["headers"])["cesr-attachment"].encode()
        qry = posts[-1]["body"] + attachment
    return res, qry


def _ixn(w, prior, sn, key, wits=(("B1", 0), ("B2", 1)), data=None):
    return w.ixn("S", sn=sn, prior=prior, key=key, receipts=wits, data=data)


# --- V0, V1 and V11 (valid new KSN through the direct client, stale local view) -----------------

@pytest.mark.parametrize("baseline", [0, 1])
def test_j_v0_a_rotation_is_followed_live_and_c_verifies_the_new_key_state(rnet, fetched, baseline):
    n = rnet(baseline=baseline)
    w = n.w
    x1, m1 = n.x1
    r2, m2 = cutB1addB3(w, x1.said)
    x3, m3 = _ixn(w, r2.said, 3, 1, wits=(("B2", 0), ("B3", 1)))
    n.provisionClient()
    n.serve(B1=[m1], B2=[m1, m2, m3], B3=[m1, m2, m3], B4=None)        # B1 ends at its cut, B4 never knew S
    n.start()
    assert n.set(n.w).status == "confirmed"
    n.until(lambda: n.fresh() is not None and n.fresh().sn == 3)
    assert fetched[w.S][:4] == [w.B1, w.B2, w.B3, w.B4]                    # each pin once, in binding order
    assert n.tip() == (3, x3.said)
    before = _cState(n)
    res, qry = _live(n)
    assert res.status == "observed", (res.status, n.codes)
    serder, a = verifyKsn(_RigLike(n.w), res.frame, qry)
    assert a == w.hby.db.kevers[w.S].state()._asdict()
    assert (a["s"], a["d"], a["b"], a["ee"]["s"], a["ee"]["d"]) == ("3", x3.said, [w.B2, w.B3], "2", r2.said)
    assert a["k"] == [KEYS[1].verfer.qb64] and a["n"] == [r2.ked["n"][0]]
    out = n.adjudicate([res])
    assert out["kind"] == "keyStateUpdate" and out["responding"] == (w.W,)
    assert _cState(n) == before                                            # C's own KEL never replaced
    assert not _rows(n, b"hold:") and not _rows(n, b"conflict:")
    n.restart()                                                            # reopen: freshness needs a new round
    assert n.fresh() is None
    n.until(lambda: n.fresh() is not None and n.fresh().sn == 3)
    assert n.adjudicate([_live(n)[0]])["kind"] == "keyStateUpdate"


def test_j_v1_two_rotations_keep_each_events_own_receipt_order_live(rnet):
    n = rnet()
    w = n.w
    x1, m1 = n.x1
    r2, m2 = w.rot(sn=2, prior=x1.said, key=1, nxt=2, wits=("B1", "B2"), toad=1,
                   receipts=(("B1", 0), ("B2", 1)))
    r3, m3 = w.rot(sn=3, prior=r2.said, key=2, nxt=3, wits=("B1", "B2"), cuts=("B2",), adds=("B4", "B3"),
                   receipts=(("B1", 0), ("B3", 2)))
    n.provisionClient()
    n.serve(B1=[m1, m2, m3], B2=[m1, m2], B3=[m1, m2, m3], B4=[m1, m2, m3])
    n.start()
    assert n.set(n.w).status == "confirmed"
    n.until(lambda: n.fresh() is not None and n.fresh().sn == 3)
    res, qry = _live(n)
    _, a = verifyKsn(_RigLike(n.w), res.frame, qry)
    assert a["b"] == [w.B1, w.B4, w.B3] and a["bt"] == "2" and a["ee"]["s"] == "3"
    assert n.adjudicate([res])["kind"] == "keyStateUpdate"


def _chain3(n):
    """X1 X2 X3 accepted live from B1 and B2, C enrolled and answered once."""
    w = n.w
    x1, m1 = n.x1
    x2, m2 = _ixn(w, x1.said, 2, 0)
    x3, m3 = _ixn(w, x2.said, 3, 0)
    n.provisionClient()
    n.serve(B1=[m1, m2, m3], B2=[m1, m2, m3], B3=None, B4=None)
    n.start()
    assert n.set(n.w).status == "confirmed"
    n.until(lambda: n.fresh() is not None and n.fresh().sn == 3)
    assert _live(n)[0].status == "observed"
    return (x1, m1), (x2, m2), (x3, m3)


def _unavailable(n):
    """C's real round about S: 503 (unavailable), no signed frame, and a
    missing adjudication that changes nothing in C's store."""
    before = _cState(n)
    res, qry = _live(n)
    assert qry is not None and res.status == "unavailable" and res.frame == b"", (res.status, n.codes)
    out = n.adjudicate([res])
    assert out["kind"] == "missing" and out["missing"] == (n.w.W,)
    assert _cState(n) == before
    return res


# --- V2-V4: invalid frames, unsupported transitions and incomplete acquisition ------------------

@pytest.mark.parametrize("fault", ["an invalid extra receipt", "a duplicate receipt index", "no ondex"])
def test_j_v2_an_invalid_rotation_frame_is_unavailable_live_and_promotes_nothing(rnet, fault):
    n = rnet()
    w = n.w
    x1, m1 = n.x1
    bad = _badR2(w, x1, fault)
    n.provisionClient()
    n.serve(B1=[m1], B2=b"".join((w.sicp, m1, bad)), B3=b"".join((w.sicp, m1, bad)), B4=None)
    n.start()
    assert n.set(n.w).status == "confirmed"
    n.until(lambda: n.eng.cause(w.S) is not None)
    assert n.eng.cause(w.S).startswith("source:") and n.tip()[0] == 0
    assert not _rows(n, b"hold:") and not _rows(n, b"conflict:") and not _rows(n, b"event:")
    _unavailable(n)


def test_j_v3_an_unpinned_addition_pauses_live_with_no_request_to_it(rnet, fetched):
    n = rnet()
    w = n.w
    x1, m1 = n.x1
    r2, m2 = w.rot(sn=2, prior=x1.said, key=1, nxt=2, wits=("B1", "B2"), cuts=("B1",), adds=("X",),
                   receipts=(("B2", 0), ("X", 1)))
    n.provisionClient()
    n.serve(B1=[m1, m2], B2=[m1, m2], B3=[m1, m2], B4=[m1, m2])
    n.start()
    assert n.set(n.w).status == "confirmed"
    n.settled("paused")
    assert n.eng.cause(w.S) == "paused:unpinned witness"
    assert w.X not in fetched[w.S] and set(fetched[w.S]) <= {w.B1, w.B2, w.B3, w.B4}
    _unavailable(n)
    assert not _rows(n, b"hold:") and not _rows(n, b"conflict:")


@pytest.mark.parametrize("v2", [True, False], ids=["v2", "v1"])
def test_j_v11_a_group_rotation_gives_no_answer_live_as_under_v1(rnet, v2):
    """A rotation to two current keys at threshold two (a group-shaped
    subject), accepted by both real witnesses, is a frame W does not take:
    with or without the conversion, the round fails at the source on the
    controller signature count. S stays unavailable to C and nothing is
    promoted, held or latched."""
    n = rnet(v2=v2)
    w = n.w
    x1, m1 = n.x1
    serder = eventing.rotate(pre=w.S, keys=[KEYS[1].verfer.qb64, KEYS[2].verfer.qb64], dig=x1.said, sn=2,
                             isith="2", ndigs=[H(3)], nsith="1", toad=2, wits=[w.B1, w.B2], kind=Kinds.json)
    sigers = [KEYS[1].sign(serder.raw, index=0), KEYS[2].sign(serder.raw, index=1, only=True)]
    wigers = [w.rhab(t).sign(ser=serder.raw, indexed=True, indices=[i])[0] for t, i in (("B1", 0), ("B2", 1))]
    m2 = bytes(eventing.messagize(serder, sigers=sigers, wigers=wigers))
    n.provisionClient()
    n.serve(B1=[m1, m2], B2=[m1, m2], B3=None, B4=None)
    assert all(h.hby.db.kevers[w.S].sn == 2 for h in n.made if w.S in h.hby.db.kevers)   # real KERI accepts it
    n.start()
    assert n.set(n.w).status == "confirmed"
    n.until(lambda: n.eng.cause(w.S) is not None)
    assert (n.eng.status(w.S), n.eng.cause(w.S)) == ("failed", "source:attachment count")
    assert n.tip()[0] == 0 and not _rows(n, b"hold:") and not _rows(n, b"conflict:")
    assert watchserving.readWatcherPolicy(w.hby.db, rotation=True).v == (2 if v2 else 1)
    _unavailable(n)


def test_j_v4_an_unreachable_added_witness_gives_no_positive_answer_live(rnet):
    n = rnet()
    w = n.w
    x1, m1 = n.x1
    r2, m2 = cutB1addB3(w, x1.said)
    n.provisionClient()
    n.serve(B1=[m1], B2=[m1, m2], B4=None)                                 # D (B3) has no listener
    n.start()
    assert n.set(n.w).status == "confirmed"
    n.until(lambda: n.eng.cause(w.S) is not None)
    assert n.eng.cause(w.S).startswith("fetch:") and n.tip()[0] == 0
    _unavailable(n)


def test_j_v4_a_fifth_pin_j_on_6105_is_refused_before_any_service_or_request(rnet):
    """#6290: a fifth distinct disposable nontransferable J on 6105 beside the
    four pins of S is refused by the offline conversion before activation."""
    n = rnet(v2=False)
    w = n.w
    j = Signer(raw=bytes(range(32)), transferable=False).verfer.qb64
    prior = watchserving.readWatcherPolicy(w.hby.db)
    before = w.rows()
    pins = [dict(aid=w.B3, port=w.ports["B3"]), dict(aid=w.B4, port=w.ports["B4"]), dict(aid=j, port=6105)]
    with pytest.raises(watchserving.WatcherPolicyError, match="too many pins"):
        watchrotation.prepareRotation(db=w.hby.db, priorBinding=prior, budget=10000,
                                      subjects={s.oid: (pins if s.oid == w.S else []) for s in prior.subjects})
    assert w.rows() == before and watchserving.readWatcherPolicy(w.hby.db).v == 1
    assert watchserving.readWatcherPolicy(w.hby.db, rotation=True).v == 1
    assert n.peers == [] and n.seen == [] and not _wc()._rounds             # no client, peer or request


# --- V5-V9: competing histories, held (503) or latched (409), across restart, cut and re-add ----

def _swap(n, **tags):
    """W stops, the peers change, and W starts again (a new round at once)."""
    n.stop()
    n.serve(**tags)
    n.start()


@pytest.fixture
def renew(monkeypatch):
    """A running W renews a fresh subject after 0.25 s instead of 60 s."""
    monkeypatch.setattr(watchevidence, "Renew", 0.25)


def _next(n, **tags):
    """The peers change under a running W that holds a fresh observation of S;
    the next scheduled round meets them."""
    assert n.fresh() is not None
    n.serve(**tags)


def _durable(n, status, *, cut=True):
    """The record survives a restart and a cut followed by C's re-add."""
    n.restart()
    assert n.eng.status(n.O) == status                                  # loaded from the store, before any round
    if cut:
        assert n.set(n.w, enabled=False).status == "confirmed"
        assert n.set(n.w).status == "confirmed"
        n.restart()
        assert n.eng.status(n.O) == status


@pytest.mark.parametrize("vector", ["V5", "V6"])
def test_j_v5_v6_a_recovery_is_held_live_and_the_live_tip_never_switches(rnet, fetched, renew, vector):
    n = rnet()
    w = n.w
    (x1, m1), (x2, m2), (x3, m3) = _chain3(n)
    if vector == "V5":                                                  # unchanged [B1, B2] at threshold two
        r2, mr = w.rot(sn=2, prior=x1.said, key=1, nxt=2, wits=("B1", "B2"), receipts=(("B1", 0), ("B2", 1)))
        peers = dict(B1=[m1, m2, m3], B2=b"".join((w.sicp, m1, mr)), B3=None, B4=None)
    else:                                                               # R2: cut B1, add B3
        r2, mr = cutB1addB3(w, x1.said)
        peers = dict(B1=[m1, m2, m3], B2=[m1, mr], B3=[m1, mr], B4=None)
    _next(n, **peers)
    n.settled("held")
    assert n.fresh() is None                                            # the earlier observation is gone
    hold = n.eng.hold(w.S)
    assert (hold.sn, hold.reason) == (2, "recovery") and {hold.left, hold.right} == {x2.said, r2.said}
    assert n.tip() == (3, x3.said) and n.eng.conflict(w.S) is None
    assert any(c.startswith("watcher.evidence.recovery.") for c in n.codes)
    _unavailable(n)
    seen = len(fetched[w.S])
    _durable(n, "held")
    assert n.tip() == (3, x3.said) and len(fetched[w.S]) == seen        # a held subject is never fetched again
    _unavailable(n)


@pytest.mark.parametrize("order", ["R2 first", "R'2 first"])
def test_j_v8_two_complete_rotations_latch_a_conflict_live_that_c_reads_as_409(rnet, order):
    n = rnet()
    w = n.w
    (x1, m1), (r2, m2), (rr2, mm2) = _a1(w)
    left, right = ((m2, mm2) if order == "R2 first" else (mm2, m2))
    n.provisionClient()
    n.serve(B1=[m1], B2=[m1, left], B3=[m1, right], B4=None)
    n.start()
    assert n.set(n.w).status == "confirmed"
    n.settled("conflict")
    c = n.eng.conflict(w.S)
    assert c.sn == 2 and {c.left, c.right} == {r2.said, rr2.said} and n.eng.hold(w.S) is None
    assert n.tip()[0] <= 1 and _rows(n, b"conflict:") and not _rows(n, b"hold:")
    before = _cState(n)
    res, _ = _live(n)
    assert res.status == "conflict" and res.frame == b""
    assert n.adjudicate([res])["kind"] == "missing" and _cState(n) == before
    _durable(n, "conflict")
    assert _live(n)[0].status == "conflict"


def test_j_v8_a_partial_rotation_pair_is_held_incomplete_live(rnet):
    n = rnet()
    w = n.w
    (x1, m1), (r2, m2), (rr2, mm2) = _a1(w, partial=True)
    n.provisionClient()
    n.serve(B1=[m1], B2=[m1, m2], B3=b"".join((w.sicp, m1, mm2)), B4=None)   # R'2 lacks B3's receipt
    n.start()
    assert n.set(n.w).status == "confirmed"
    n.settled("held")
    assert n.eng.hold(w.S).reason == "incomplete" and n.eng.conflict(w.S) is None
    _unavailable(n)
    _durable(n, "held", cut=False)
    _unavailable(n)


def test_j_v7_a_stale_rotation_below_an_accepted_rotation_is_held_live(rnet, renew):
    n = rnet()
    w = n.w
    x1, m1 = n.x1
    x2, m2 = _ixn(w, x1.said, 2, 0)
    r3, m3 = cutB1addB3(w, x2.said, sn=3)
    n.provisionClient()
    n.serve(B1=[m1, m2], B2=[m1, m2, m3], B3=[m1, m2, m3], B4=None)
    n.start()
    assert n.set(n.w).status == "confirmed"
    n.until(lambda: n.fresh() is not None and n.fresh().sn == 3)
    stale, ms = cutB1addB3(w, x1.said)                                  # a competing rotation at 2 after X1
    _next(n, B1=[m1, m2], B2=b"".join((w.sicp, m1, ms)), B3=[m1, m2, m3], B4=None)
    n.settled("held")
    assert n.fresh() is None and n.eng.hold(w.S).reason == "precedence" and n.eng.conflict(w.S) is None
    assert n.tip() == (3, r3.said)
    _unavailable(n)


@pytest.mark.parametrize("pair", ["X2 then R2", "R2 then X2", "two interactions", "identical"])
def test_j_v9_competing_interactions_are_held_live_and_a_duplicate_is_idempotent(rnet, pair):
    n = rnet()
    w = n.w
    x1, m1 = n.x1
    x2, mx = _ixn(w, x1.said, 2, 0)
    if pair == "two interactions":
        other, mo = _ixn(w, x1.said, 2, 0, data=[dict(branch="other")])
    elif pair == "identical":
        other, mo = x2, mx
    else:
        other, mo = cutB1addB3(w, x1.said)
    first, second = (mx, mo) if pair != "R2 then X2" else (mo, mx)
    n.provisionClient()
    n.serve(B1=b"".join((w.sicp, m1, first)), B2=b"".join((w.sicp, m1, second)),
            B3=b"".join((w.sicp, m1, mo)) if pair in ("X2 then R2", "R2 then X2") else None, B4=None)
    n.start()
    assert n.set(n.w).status == "confirmed"
    if pair == "identical":
        n.until(lambda: n.fresh() is not None and n.fresh().sn == 2)
        assert _live(n)[0].status == "observed" and not _rows(n, b"hold:")
        return
    n.settled("held")
    assert n.eng.hold(w.S).reason == "precedence" and n.eng.conflict(w.S) is None
    assert n.tip()[0] <= 1 and not _rows(n, b"conflict:")
    _unavailable(n)
    _durable(n, "held", cut=False)


# --- V10: a change of G during acquisition; v1 and v2 reopened independently -------------------

def test_j_v10_a_cut_during_a_slow_round_publishes_nothing_and_a_re_add_needs_a_new_round(rnet):
    n = rnet()
    w = n.w
    x1, m1 = n.x1
    r2, m2 = cutB1addB3(w, x1.said)
    n.provisionClient()
    n.serve(B1=[m1], B2=[m1, m2], B3=lambda head: [("wait", 10 ** 6)], B4=None)   # B3 never answers
    n.start()
    assert n.set(n.w).status == "confirmed"
    n.until(lambda: n.eng.status(w.S) == "fetching")
    assert n.set(n.w, enabled=False).status == "confirmed"              # G changes mid-acquisition
    sent = len(n.seen)
    res, _ = _live(n)
    assert res.status == "denied" and not [kw for _, kw in n.seen[sent:] if kw["method"] == "POST"]
    for _ in range(40):
        n.doist.recur()
    assert n.fresh() is None and n.tip()[0] == 0
    assert not _rows(n, b"hold:") and not _rows(n, b"conflict:") and not _rows(n, b"event:")
    _swap(n, B1=[m1], B2=[m1, m2], B3=[m1, m2], B4=None)
    assert n.fresh() is None
    assert n.set(n.w).status == "confirmed"
    n.until(lambda: n.fresh() is not None and n.fresh().sn == 2)
    assert _live(n)[0].status == "observed"


def test_j_v10_a_v1_root_opted_in_keeps_the_w1_pause_and_is_never_migrated(rnet):
    n = rnet(v2=False)
    w = n.w
    x1, m1 = n.x1
    r2, m2 = cutB1addB3(w, x1.said)
    raw = watchserving.readWatcherPolicy(w.hby.db)
    n.provisionClient()
    n.serve(B1=[m1], B2=[m1, m2], B3=[m1, m2], B4=None)
    n.start()
    assert n.set(n.w).status == "confirmed"
    n.settled("paused")
    assert n.eng.cause(w.S) == "paused:rot" and n.tip()[0] == 0          # the round that met R2 promotes nothing
    _unavailable(n)
    n.restart()
    assert watchserving.readWatcherPolicy(w.hby.db) == raw and raw.v == 1
    assert not _rows(n, b"hold:") and not _rows(n, b"conflict:")


def test_j_v10_a_v2_root_without_the_opt_in_is_refused_before_any_request(rnet):
    n = rnet(rotation=False)
    w = n.w
    n.provisionClient()
    n.serve(B1=[n.x1[1]], B2=[n.x1[1]], B3=None, B4=None)
    with pytest.raises(watchserving.WatcherPolicyError):
        n.start()
    assert watchserving.readWatcherPolicy(w.hby.db, rotation=True).v == 2       # no downgrade, no migration
    for p in n.peers:
        p.tick()
    assert n.seen == [] and n.owned == []


# --- V11: the existing client and custody protections remain ----------------------------------

def test_j_v11_an_unauthorized_query_is_403_live(rnet):
    n = rnet()
    w = n.w
    n.provisionClient()
    n.serve(B1=[n.x1[1]], B2=[n.x1[1]], B3=None, B4=None)
    n.start()
    assert n.set(n.w).status == "confirmed"
    n.until(lambda: n.fresh() is not None)
    live = _Live(n)
    floors = _rows(n, b"query:")
    _is(post(live, ksnQuery(live, tag="X", oid=w.S, stamp=helping.nowIso8601())), 403)
    assert _rows(n, b"query:") == floors


def test_j_v11_a_rolled_back_client_clock_gets_no_observation_and_moves_no_floor(rnet, monkeypatch):
    n = rnet()
    w = n.w
    n.provisionClient()
    n.serve(B1=[n.x1[1]], B2=[n.x1[1]], B3=None, B4=None)
    n.start()
    assert n.set(n.w).status == "confirmed"
    n.until(lambda: n.fresh() is not None)
    assert _live(n)[0].status == "observed"
    row = _wc()._row(n.cHby.db, n.C.pre, w.W, w.S)
    assert row["dt"] is not None
    monkeypatch.setattr(_wc(), "_clock", lambda: 1_000_000)               # 1970: below C's stored clock floor
    res, qry = _live(n)
    assert qry is not None and res.status == "unavailable" and res.frame == b""   # W's signed reply is refused
    assert _wc()._row(n.cHby.db, n.C.pre, w.W, w.S) == row                         # and C's floor never moves


def test_j_v11_a_controller_cut_while_a_reply_is_pending_turns_it_into_503(rnet):
    n = rnet()
    w = n.w
    x1, m1 = n.x1
    r2, m2 = cutB1addB3(w, x1.said)
    n.provisionClient()
    n.serve(B1=[m1], B2=[m1, m2], B3=[m1, m2], B4=None)
    n.start()
    assert n.set(n.w).status == "confirmed"
    n.until(lambda: n.fresh() is not None and n.fresh().sn == 2)
    svc = n.graphs[0]
    inner = svc.handle
    cuts = []

    def handle(**kw):
        reply = inner(**kw)
        if kw["method"] == "POST" and not cuts:                       # accepted, its signed reply still pending
            cuts.append(_Live(n).cut(oid=w.S)[0])
        return reply
    svc.handle = handle
    _unavailable(n)
    _is(cuts[0], 204)
    assert json.loads(w.rows()[w.watchKey(w.S)])["enabled"] is False
