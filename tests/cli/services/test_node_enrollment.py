# -*- encoding: utf-8 -*-
"""
tests.cli.services.test_node_enrollment module

W-127 · P8-P Wave 1 (work-packets/P8-P-offline-custody.md at 6b7dd218 §C):
the strict manifest reader (M input), the evidence frame boundary (W-116
single-step groupParsator, never an unbounded parse loop), and the pure
semantic checks. Real V2 frames come from temporary in-memory habitats.
"""
import base64
import json

import pytest

from keri.app import habbing
from keri.cli.services import node_enrollment as ne
from keri.kering import Roles, Vrsn_2_0
from tests.cli.services.test_node_coordination import _require_scratch  # noqa: F401  (scratch guard)

A = "B" + "A" * 43
B = "B" + "B" * 43
C = "B" + "C" * 43
D = "E" + "D" * 43
EPOCH = "0123456789abcdef0123456789abcdef"


def b64(raw):
    return base64.urlsafe_b64encode(bytes(raw)).rstrip(b"=").decode("ascii")


def canonical(doc):
    return (json.dumps(doc, sort_keys=True, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")


@pytest.fixture(scope="module")
def frames():
    with habbing.openHby(name="w127-frames", temp=True) as hby:
        hab = hby.makeHab(name="m", transferable=False)
        icp = bytes(hab.replay(pre=hab.pre))
        end = bytes(hab.makeEndRole(eid=B, role=Roles.mailbox))
        loc = bytes(hab.makeLocScheme(url="http://127.0.0.1:5631/", scheme="http"))
        yield dict(pre=hab.pre, icp=icp, end=end, loc=loc)


# ---------------------------------------------------------------------------
# the frame boundary
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("key, ilk", [("icp", "icp"), ("end", "rpy"), ("loc", "rpy")])
def test_an_intact_v2_frame_is_exactly_one_message(frames, key, ilk):
    raw, dom = ne.verify_frame(b64(frames[key]))
    assert raw == frames[key]
    assert dom.serder.ilk == ilk and dom.serder.pvrsn == Vrsn_2_0 and dom.nests == []


@pytest.mark.parametrize("mangle", [
    lambda raw: raw[:-1],                                  # short: the parsator would wait
    lambda raw: raw[:len(raw) // 2],
    lambda raw: raw + b"x",                                # trailing garbage
    lambda raw: raw + raw,                                 # two complete messages
    lambda raw: b"",                                       # nothing
])
def test_short_long_and_doubled_frames_refuse_without_hanging(frames, mangle):
    with pytest.raises(ne.EvidenceError):
        ne.verify_frame(b64(mangle(frames["icp"])))


@pytest.mark.parametrize("text", [
    lambda raw: b64(raw) + "==",                                 # padded
    lambda raw: b64(raw[:-1]) + "=",
    lambda raw: "+" + b64(raw)[1:],                              # standard alphabet
    lambda raw: b64(raw)[:-1] + "/",
    lambda raw: b64(raw) + " ",
    lambda raw: b64(raw)[:-1],                                   # a dangling sextet: length 1 mod 4
    lambda raw: b64(raw[:-2])[:-1] + "B",                        # non-zero trailing bits (not canonical)
])
def test_noncanonical_frame_encodings_refuse(frames, text):
    with pytest.raises(ne.EvidenceError):
        ne.verify_frame(text(frames["end"]))


def test_frames_above_the_decoded_cap_refuse_before_parsing(frames, monkeypatch):
    calls = []
    monkeypatch.setattr(ne, "_prove", lambda raw: calls.append(1))
    with pytest.raises(ne.EvidenceError):
        ne.verify_frame(b64(b"\x00" * 65537))
    assert calls == []


def test_a_reply_body_above_reply_max_refuses(frames, monkeypatch):
    monkeypatch.setattr(ne, "REPLY_MAX", 16)
    with pytest.raises(ne.EvidenceError):
        ne.verify_frame(b64(frames["end"]))


def test_a_generic_group_wrapper_refuses(frames):
    from keri.core.counting import Counter
    group = Counter(code="-T", count=len(frames["end"]) // 3 // 4 * 3 // 3, version=Vrsn_2_0).qb64b
    with pytest.raises(ne.EvidenceError):
        ne.verify_frame(b64(group + frames["end"]))


def test_evidence_errors_carry_no_input(frames):
    with pytest.raises(ne.EvidenceError) as info:
        ne.verify_frame(b64(frames["icp"][:-3]))
    assert str(info.value) == "INVALID_STATE" and frames["pre"] not in repr(info.value)


# ---------------------------------------------------------------------------
# the strict manifest reader
# ---------------------------------------------------------------------------

def grant(recipient=A, senders=(C,), topics=("/challenge",)):
    return dict(recipient=recipient, end_said=D, senders=list(senders), topics=list(topics))


MANIFESTS = {
    "witness": dict(schema_version="1", operation="provision", role="witness", aid=B),
    "mailbox": dict(schema_version="1", operation="provision", role="mailbox", aid=B, grants=[grant()],
                    evidence=["AAAA"]),
    "watcher": dict(schema_version="1", operation="provision", role="watcher", aid=B, controller=C,
                    grant_said=D, evidence=["AAAA"],
                    subjects=[dict(oid=D, inception_said=D, oobi="http://127.0.0.1:5632/oobi/x/witness/y",
                                   witnesses=[dict(aid=A, port=5632)])]),
    "client": dict(schema_version="1", operation="client-provision", role="client", aid=C,
                   bindings=[dict(controller=C, watcher=B, watched=D, port=5631, grant_said=D)]),
    "revise": dict(schema_version="1", operation="mailbox-revise", role="mailbox", aid=B, expected_epoch=EPOCH,
                   clear=[], grants=[grant()], evidence=[]),
    "deny": dict(schema_version="1", operation="mailbox-deny", role="mailbox", aid=B, expected_epoch=EPOCH,
                 revoked=[A]),
}


@pytest.mark.parametrize("key", sorted(MANIFESTS))
def test_each_branch_parses_from_canonical_bytes(key):
    assert ne.parse_manifest(canonical(MANIFESTS[key])) == MANIFESTS[key]


@pytest.mark.parametrize("bad", [
    lambda d: canonical(d)[:-1],                                      # the boundary form ends in one LF
    lambda d: canonical(d) + b"\n",
    lambda d: b"\xef\xbb\xbf" + canonical(d),
    lambda d: json.dumps(d).encode() + b"\n",                         # not compact
    lambda d: canonical(d).replace(b'"aid":', b'"aid":"x","aid":', 1),
    lambda d: canonical({**d, "extra": 1}),
    lambda d: canonical({k: v for k, v in d.items() if k != "grants"}),
    lambda d: canonical({**d, "grants": [grant(), grant()]}),         # duplicate recipient
    lambda d: canonical({**d, "grants": [grant(recipient=C), grant(recipient=A)]}),   # unsorted
    lambda d: canonical({**d, "grants": [grant(senders=(C, A))]}),    # unsorted senders
    lambda d: canonical({**d, "grants": [grant(topics=("/receipt", "/challenge"))]}),
    lambda d: canonical({**d, "grants": [grant(topics=("/nope",))]}),
    lambda d: canonical({**d, "grants": [grant(senders=())]}),
    lambda d: canonical({**d, "aid": B[:-1]}),
    lambda d: canonical({**d, "schema_version": 1}),
    lambda d: canonical({**d, "operation": "mailbox-deny"}),          # branch mismatch
    lambda d: canonical({**d, "evidence": []}),                      # provision needs evidence
    lambda d: canonical({**d, "evidence": ["A"]}),                   # frame too short
    lambda d: canonical({**d, "evidence": ["AA=A"]}),
    lambda d: canonical(d).replace(b'"schema_version":"1"', b'"schema_version":"\\ud800"'),
    lambda d: canonical({**d, "grants": [{**grant(), "senders": [C], "x": 1.5}]}),
    lambda d: b"[" * 13 + b"]" * 13 + b"\n",
    lambda d: canonical(d).replace(b'"schema_version":"1"', b'"schema_version":NaN'),
    lambda d: b"x" * (8 * 1024 * 1024 + 2),
    lambda d: "not bytes",
])
def test_every_malformed_or_noncanonical_manifest_refuses(bad):
    with pytest.raises(ne.ManifestError) as info:
        ne.parse_manifest(bad(MANIFESTS["mailbox"]))
    assert str(info.value) == "INVALID_ARGUMENT"


@pytest.mark.parametrize("key, field, value", [
    ("client", "bindings", [dict(controller=C, watcher=B, watched=D, port=5631, grant_said=D)] * 2),
    ("client", "bindings", [dict(controller=C, watcher=B, watched=D, port=0, grant_said=D)]),
    ("client", "bindings", [dict(controller=C, watcher=B, watched=D, port=True, grant_said=D)]),
    ("deny", "revoked", [C, A]),
    ("deny", "revoked", []),
    ("deny", "expected_epoch", EPOCH.upper()),
    ("revise", "clear", [C, A]),
    ("watcher", "subjects", []),
    ("watcher", "subjects", [dict(oid=D, inception_said=D, oobi="", witnesses=[dict(aid=A, port=5632)])]),
    ("watcher", "subjects", [dict(oid=D, inception_said=D, oobi="x", witnesses=[])]),
])
def test_branch_specific_limits_and_orders_refuse(key, field, value):
    with pytest.raises(ne.ManifestError):
        ne.parse_manifest(canonical({**MANIFESTS[key], field: value}))


def test_witness_order_inside_a_subject_is_preserved_not_sorted():
    doc = MANIFESTS["watcher"]
    subj = dict(doc["subjects"][0], witnesses=[dict(aid=C, port=5633), dict(aid=A, port=5632)])
    parsed = ne.parse_manifest(canonical({**doc, "subjects": [subj]}))
    assert [w["aid"] for w in parsed["subjects"][0]["witnesses"]] == [C, A]


# ---------------------------------------------------------------------------
# W-132 · P8-CHO §B, M: the closed hosted bulk branches (structure only)
# ---------------------------------------------------------------------------

F = "eyJ2IjoiS0VSSUNB"                       # any canonical base64url frame text (structure only)
CP = [A, D, "AAB3MTMy", 1, D, D, 2, D, "2026-12-20T00:00:00.000000+00:00"]


def bulk(operation="provision", role="registrar", **over):
    registrar = role == "registrar"
    doc = dict(schema_version="1", operation=operation, role=role, aid=B, prior=None if operation == "provision"
               else EPOCH, epoch="f" * 32, checkpoint=list(CP), capture="a" * 64 if registrar else None,
               peers=[dict(aid=C, http=5702, end=D, loc=D, evidence=[F, F, F])],
               readers=[] if registrar else [dict(aid=A, evidence=[F])], kel=[F],
               observation=None if registrar else [A, 2, D, "2026-12-21T00:00:00.000000+00:00"])
    doc.update(over)
    return doc


@pytest.mark.parametrize("operation,role", [("provision", "registrar"), ("provision", "observer"),
                                            ("registrar-revise", "registrar"), ("observer-revise", "observer")])
def test_b1_each_bulk_branch_parses_exactly(operation, role):
    doc = bulk(operation, role)
    assert ne.parse_manifest(canonical(doc)) == doc


@pytest.mark.parametrize("change", [
    dict(capture=None), dict(readers=[dict(aid=A, evidence=[F])]), dict(observation=[A, 2, D, "x"]),
    dict(prior=EPOCH), dict(epoch="F" * 32), dict(checkpoint=CP[:8]), dict(checkpoint=CP[:3] + [0] + CP[4:]),
    dict(checkpoint=CP[:8] + ["2026-12-20T00:00:00+00:00"]), dict(kel=[]), dict(kel=[F] * 513),
    dict(peers=[]), dict(peers=[dict(aid=C, http=5702, end=D, loc=D, evidence=[F, F])]),
    dict(peers=[dict(aid=C, http=0, end=D, loc=D, evidence=[F, F, F])]),
    dict(peers=[dict(aid=C, http=5702, end=D, loc=D, evidence=[F, F, F], extra=1)]),
    dict(peers=[dict(aid=c, http=5702 + i, end=D, loc=D, evidence=[F, F, F]) for i, c in enumerate((C, A))]),
    dict(peers=[dict(aid=C, http=5702, end=D, loc=D, evidence=[F, F, F])] * 2),
    dict(extra=1),
])
def test_b1_registrar_branch_refuses_every_shape_change(change):
    with pytest.raises(ne.ManifestError):
        ne.parse_manifest(canonical(bulk(**change)))


@pytest.mark.parametrize("change", [
    dict(capture="a" * 64), dict(readers=[]), dict(observation=None),
    dict(peers=[dict(aid=c, http=5702 + i, end=D, loc=D, evidence=[F, F, F]) for i, c in enumerate((A, C))]),
    dict(readers=[dict(aid=A, evidence=[F, F])]), dict(observation=[A, -1, D, "2026-12-21T00:00:00.000000+00:00"]),
])
def test_b1_observer_branch_refuses_every_shape_change(change):
    with pytest.raises(ne.ManifestError):
        ne.parse_manifest(canonical(bulk(role="observer", **change)))


@pytest.mark.parametrize("operation,role", [("registrar-revise", "observer"), ("observer-revise", "registrar"),
                                            ("mailbox-revise", "registrar"), ("provision", "client")])
def test_b1_no_role_takes_another_roles_operation(operation, role):
    with pytest.raises(ne.ManifestError):
        ne.parse_manifest(canonical(bulk(operation, role)))
