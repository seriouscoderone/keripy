# -*- encoding: utf-8 -*-
"""tests.app.test_bulkwiring module

W-135 · P8-CHO §H: the fixed hosted bulk exchange codec. Synthetic
nontransferable identities, a synthetic checkpoint and cursor; no store,
socket or clock.
"""

import ast
import base64
import json
from pathlib import Path

import pytest

from keri.acdc import bulkreading as br
from keri.app import bulkwiring as bw
from keri.core import Diger, Noncer, eventing
from keri.core.signing import Signer
from keri.kering import Kinds, Vrsn_1_0, Vrsn_2_0

P = Signer(raw=b"P" * 32, transferable=False)
O = Signer(raw=b"O" * 32, transferable=False)
I = Signer(raw=b"I" * 32, transferable=False)
X = Signer(raw=b"X" * 32, transferable=False)
EPOCH = "0123456789abcdef0123456789abcdef"
START = 64 * "a"
DT = 1_798_000_000_000_000
STAMP = "2026-12-23T04:26:40.000000+00:00"


def said(n):
    return Diger(ser=b"w135-%d" % n).qb64


PIN = br.Checkpoint(issuer=I.verfer.qb64, masterRipSaid=said(1), tuid=Noncer(raw=b"t" * 16).qb64,
                    lastMasterSn=2, lastUpdateSaid=said(2), mainRoot=said(3), kelSn=4, kelSaid=said(4),
                    capturedUtc="2026-12-20T00:00:00.000000+00:00")
CURSOR = br.Cursor(said(1), PIN.tuid, 1, said(5))
NEXT = br.Cursor(said(1), PIN.tuid, 2, said(2))


def signer(s):
    return lambda raw: s.sign(raw)


def request(**kwa):
    args = dict(sender=O.verfer.qb64, sign=signer(O), dst=P.verfer.qb64, epoch=EPOCH, checkpoint=PIN,
                cursor=CURSOR, dt=DT, nonce=Noncer().qb64)
    args.update(kwa)
    return bw.pageRequest(**args)


def reply(**kwa):
    args = dict(sender=P.verfer.qb64, sign=signer(P), dst=O.verfer.qb64, request=said(9), epoch=EPOCH,
                checkpoint=PIN, priorCursor=CURSOR, batch=b"\x01record", nextCursor=NEXT, done=True, dt=DT)
    args.update(kwa)
    return bw.pageReply(**args)


def verifyRequest(body, attachment, peers=None, dst=None):
    return bw.verifyPageRequest(body, attachment, peers=peers or (O.verfer.qb64,), dst=dst or P.verfer.qb64)


def status(call):
    with pytest.raises(bw.WireError) as caught:
        call()
    return caught.value.status


# ---------------------------------------------------------------- round trips

def test_h1_page_request_round_trip_is_exact_and_typed():
    signed = request()
    got = verifyRequest(signed.body, signed.attachment)
    assert (got.sender, got.dst, got.epoch, got.checkpoint, got.cursor, got.dt) == (
        O.verfer.qb64, P.verfer.qb64, EPOCH, PIN, CURSOR, DT)
    assert got.said == signed.said and len(signed.attachment) == 140 and signed.attachment.startswith(b"-CAi-MAh")
    doc = json.loads(signed.body)
    assert list(doc) == ["v", "t", "d", "i", "dt", "r", "rr", "q"] and list(doc["q"]) == list(bw.PAGE_Q)
    assert (doc["t"], doc["r"], doc["rr"], doc["dt"]) == ("qry", "/bulk/page", "/bulk/result", STAMP)
    assert doc["v"].startswith("KERICAACAAJSON")
    assert doc["q"]["checkpoint"] == json.loads(br.encodeCheckpoint(PIN))
    assert doc["q"]["cursor"] == [said(1), PIN.tuid, 1, said(5)]
    assert request().body != signed.body                       # fresh nonce on each attempt


@pytest.mark.parametrize("batch, done", [(b"\x01record", True), (b"\x02" * 100, False), (None, True)])
def test_h1_page_reply_round_trip_first_middle_final_and_terminal(batch, done):
    nxt = CURSOR if batch is None else NEXT
    signed = reply(batch=batch, done=done, nextCursor=nxt)
    got = bw.verifyPageReply(signed.body, signed.attachment, sender=P.verfer.qb64, dst=O.verfer.qb64)
    assert (got.batch, got.done, got.priorCursor, got.nextCursor, got.request) == (batch, done, CURSOR, nxt, said(9))
    a = json.loads(signed.body)["a"]
    assert list(a) == list(bw.PAGE_A)
    assert a["batch"] == (None if batch is None else base64.urlsafe_b64encode(batch).rstrip(b"=").decode())


def test_lookup_request_and_reply_round_trip():
    q = bw.lookupRequest(sender=O.verfer.qb64, sign=signer(O), dst=P.verfer.qb64, epoch=START,
                         nonce=Noncer().qb64, registry=said(7), sn=3, dt=DT)
    got = bw.verifyLookupRequest(q.body, q.attachment, readers=(O.verfer.qb64,), dst=P.verfer.qb64)
    assert (got.registry, got.sn, got.epoch) == (said(7), 3, START)
    result = dict(status="observed", checkpoint=json.loads(br.encodeCheckpoint(PIN)), verifiedThrough=[2, said(2)],
                  kelThrough=[4, said(4)], ageSeconds=10, lagBatches=0, eventSaid=said(8))
    r = bw.lookupReply(sender=P.verfer.qb64, sign=signer(P), dst=O.verfer.qb64, request=q.said, epoch=START,
                       result=result, dt=DT)
    assert bw.verifyLookupReply(r.body, r.attachment, sender=P.verfer.qb64, dst=O.verfer.qb64).result == result
    for bad in (dict(result, eventSaid=None), dict(result, status="stale"), dict(result, sn=1),
                dict(result, ageSeconds=True), dict(result, verifiedThrough=[2])):
        assert status(lambda: bw.lookupReply(sender=P.verfer.qb64, sign=signer(P), dst=O.verfer.qb64,
                                             request=q.said, epoch=START, result=bad, dt=DT)) == 400


# ---------------------------------------------------------------- refusals before dispatch

def resign(doc, s=O):
    """A correctly signed and SAIDed variant of a query doc."""
    serder = eventing.query(pre=doc["i"], route=doc["r"], replyRoute=doc["rr"], query=doc["q"], stamp=doc["dt"],
                            pvrsn=Vrsn_2_0, gvrsn=Vrsn_2_0, kind=Kinds.json)
    msg = bytes(eventing.messagize(serder, cigars=[s.sign(serder.raw)], gvrsn=Vrsn_2_0))
    return msg[:len(serder.raw)], msg[len(serder.raw):]


def mutated(change):
    doc = json.loads(request().body)
    change(doc)
    return resign(doc)


@pytest.mark.parametrize("label, make, code", [
    ("unpinned sender", lambda: resign(dict(json.loads(request().body), i=X.verfer.qb64), X), 403),
    ("dst substitution", lambda: mutated(lambda d: d["q"].update(dst=X.verfer.qb64)), 403),
    ("route", lambda: mutated(lambda d: d.update(r="/bulk/other")), 400),
    ("reply route", lambda: mutated(lambda d: d.update(rr="/bulk/page")), 400),
    ("unknown q field", lambda: mutated(lambda d: d["q"].update(extra=1)), 400),
    ("q order", lambda: mutated(lambda d: d.update(q=dict(reversed(list(d["q"].items()))))), 400),
    ("stamp without micros", lambda: mutated(lambda d: d.update(dt="2026-12-23T04:26:40+00:00")), 400),
    ("stamp Z", lambda: mutated(lambda d: d.update(dt="2026-12-23T04:26:40.000000Z")), 400),
    ("nonce code", lambda: mutated(lambda d: d["q"].update(nonce=said(3))), 400),
    ("cursor bool", lambda: mutated(lambda d: d["q"]["cursor"].__setitem__(2, True)), 400),
    ("cursor float", lambda: mutated(lambda d: d["q"]["cursor"].__setitem__(2, 1.0)), 400),
    ("checkpoint", lambda: mutated(lambda d: d["q"]["checkpoint"].__setitem__(3, "2")), 400),
    ("epoch", lambda: mutated(lambda d: d["q"].update(epoch=EPOCH.upper())), 400),
])
def test_h1_forged_or_malformed_requests_refuse(label, make, code):
    body, attachment = make()
    assert status(lambda: verifyRequest(body, attachment)) == code, label


def test_h1_body_attachment_and_framing_tampering_refuse():
    signed = request()
    body, att = signed.body, signed.attachment
    other = request()
    cases = {
        "changed body byte": (body.replace(b"/bulk/page", b"/bulk/pagf"), att),
        "changed version": (body.replace(b"KERICAACAA", b"KERICAABAA"), att),
        "whitespace": (body.replace(b'","t"', b'", "t"'), att),
        "trailing body": (body + b" ", att),
        "other signature": (body, other.attachment),
        "surplus attachment": (body, att + b"AAAA"),
        "duplicate couple": (body, b"-CAt-MBC" + att[8:] + att[8:]),
        "other group": (body, b"-BAi" + att[4:]),
        "short attachment": (body, att[:-4]),
        "not bytes": (bytearray(body), att),
    }
    for label, (b, a) in cases.items():
        assert status(lambda: verifyRequest(b, a)) in (400, 403), label
    assert status(lambda: verifyRequest(body, att, peers=(X.verfer.qb64,))) == 403
    assert status(lambda: verifyRequest(body, att, dst=X.verfer.qb64)) == 403
    v1 = eventing.query(pre=O.verfer.qb64, route="/bulk/page", replyRoute="/bulk/result",
                        query=json.loads(body)["q"], stamp=STAMP, pvrsn=Vrsn_1_0, kind=Kinds.json)
    assert status(lambda: verifyRequest(v1.raw, att)) == 400
    dup = body.replace(b'"rr":"/bulk/result"', b'"rr":"/bulk/result","rr":"/bulk/result"')
    assert status(lambda: verifyRequest(dup, att)) == 400


def test_h1_sizes_at_limit_and_limit_plus_one():
    signed = request()
    assert status(lambda: verifyRequest(signed.body + b" " * (bw.REQUEST_MAX + 1 - len(signed.body)),
                                        signed.attachment)) == 413
    assert status(lambda: verifyRequest(signed.body + b" " * (bw.REQUEST_MAX - len(signed.body)),
                                        signed.attachment)) == 400   # within the size limit, then malformed
    assert status(lambda: verifyRequest(signed.body, b"A" * (bw.ATTACH_MAX + 1))) == 413
    full = reply(batch=b"\xff" * bw.DECODED_MAX)
    got = bw.verifyPageReply(full.body, full.attachment, sender=P.verfer.qb64, dst=O.verfer.qb64)
    assert len(got.batch) == bw.DECODED_MAX and len(full.body) <= bw.PAGE_REPLY_MAX
    assert status(lambda: reply(batch=b"\xff" * (bw.DECODED_MAX + 1))) == 400
    padded = json.loads(reply(batch=b"\x01\x02").body)
    padded["a"]["batch"] += "=="
    serder = eventing.reply(pre=P.verfer.qb64, route="/bulk/result", data=padded["a"], stamp=STAMP,
                            pvrsn=Vrsn_2_0, gvrsn=Vrsn_2_0, kind=Kinds.json)
    msg = bytes(eventing.messagize(serder, cigars=[P.sign(serder.raw)], gvrsn=Vrsn_2_0))
    assert status(lambda: bw.verifyPageReply(msg[:len(serder.raw)], msg[len(serder.raw):], sender=P.verfer.qb64,
                                             dst=O.verfer.qb64)) == 400


def test_builders_refuse_a_foreign_or_failing_signer():
    assert status(lambda: request(sign=signer(X))) == 403
    assert status(lambda: request(sign=lambda raw: b"sig")) == 403


# ---------------------------------------------------------------- HTTP framing

HEADERS = [("Host", "127.0.0.1:5700"), ("Content-Type", "application/cesr"), ("Content-Length", "10"),
           ("CESR-ATTACHMENT", "-CAi"), ("CESR-DESTINATION", "B" * 44), ("Connection", "close")]


def test_h1_request_head_and_header_checks():
    signed = request()
    raw = bw.encodeRequest(signed, port=5700, path=bw.PAGE_PATH, dst=P.verfer.qb64)
    head, body = raw.split(b"\r\n\r\n", 1)
    assert body == signed.body and head.startswith(b"POST /bulk/page HTTP/1.1\r\nHost: 127.0.0.1:5700\r\n")
    assert bw.checkRequestHeaders(HEADERS, 10) == (b"-CAi", "B" * 44)
    bad = {
        "duplicate": HEADERS + [("cesr-attachment", "-CAi")],
        "unknown": HEADERS + [("X-Extra", "1")],
        "upgrade": HEADERS + [("Upgrade", "h2c")],
        "transfer": HEADERS + [("Transfer-Encoding", "chunked")],
        "keepalive": [h for h in HEADERS if h[0] != "Connection"] + [("Connection", "keep-alive")],
        "length zero padded": [(k, "010" if k == "Content-Length" else v) for k, v in HEADERS],
        "length mismatch": [(k, "11" if k == "Content-Length" else v) for k, v in HEADERS],
        "type params": [(k, "application/cesr; x=1" if k == "Content-Type" else v) for k, v in HEADERS],
        "missing destination": [h for h in HEADERS if h[0] != "CESR-DESTINATION"],
        "too many": HEADERS * 5,
    }
    for label, headers in bad.items():
        assert status(lambda: bw.checkRequestHeaders(headers, 10)) == 400, label
    big = [(k, "A" * 4097 if k == "CESR-ATTACHMENT" else v) for k, v in HEADERS]
    assert status(lambda: bw.checkRequestHeaders(big, 10)) == 413


def response(body=b"0123456789", head=None, chunks=None):
    head = head or [b"HTTP/1.1 200 OK", b"Content-Type: application/cesr", b"CESR-ATTACHMENT: -CAi",
                    b"CESR-DESTINATION: " + b"B" * 44, b"Server: Ioflo WSGI Server", b"Date: Sat, 26 Dec 2026"]
    if chunks is None:
        head = head + [b"Content-Length: %d" % len(body)]
        return b"\r\n".join(head) + b"\r\n\r\n" + body
    return b"\r\n".join(head + [b"Transfer-Encoding: chunked"]) + b"\r\n\r\n" + chunks


def test_response_decoding_is_strict():
    assert bw.decodeResponse(response(), limit=100) == bw.Response(body=b"0123456789", attachment=b"-CAi",
                                                                   dst="B" * 44)
    chunked = response(chunks=b"4\r\n0123\r\n6\r\n456789\r\n0\r\n\r\n")
    assert bw.decodeResponse(chunked, limit=100).body == b"0123456789"
    bad = {
        "204": response(head=[b"HTTP/1.1 204 No Content"]),
        "503": response().replace(b"200 OK", b"503 Service Unavailable"),
        "extension": response(chunks=b"4;x=1\r\n0123\r\n0\r\n\r\n"),
        "trailer": response(chunks=b"4\r\n0123\r\n0\r\nX-T: 1\r\n\r\n"),
        "surplus": response() + b"x",
        "short": response()[:-1],
        "unterminated chunk": response(chunks=b"4\r\n0123\r\n"),
        "both lengths": response(chunks=b"0\r\n\r\n").replace(b"Transfer-Encoding: chunked",
                                                             b"Transfer-Encoding: chunked\r\nContent-Length: 0"),
        "other header": response().replace(b"Server:", b"X-Server:"),
        "keepalive": response().replace(b"Server: Ioflo WSGI Server", b"Connection: keep-alive"),
        "type": response().replace(b"application/cesr", b"application/json"),
    }
    for label, raw in bad.items():
        assert status(lambda: bw.decodeResponse(raw, limit=100)) == 400, label
    assert status(lambda: bw.decodeResponse(response(b"x" * 101), limit=100)) == 413
    many = b"".join(b"1\r\nx\r\n" for _ in range(2000)) + b"0\r\n\r\n"
    assert status(lambda: bw.decodeResponse(response(chunks=many), limit=1 << 20)) == 413


def test_the_codec_holds_no_transport_store_key_or_cli_imports():
    tree = ast.parse(Path(bw.__file__).read_text())
    modules = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            modules.add(("." * node.level) + (node.module or ""))
    assert modules == {"base64", "json", "re", "dataclasses", "datetime", "..acdc", "..core", "..core.serdering",
                       "..kering"}
