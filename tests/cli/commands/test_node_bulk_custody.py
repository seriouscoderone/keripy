# -*- encoding: utf-8 -*-
"""
W-133 (P8-CHO at keripy-wt-arch 8b64819a, section B): the registrar and
observer roles of the offline custody leaves, with the service seam replaced
by a double bound both in sys.modules and on the keri.cli.services package
(W-129/D2), and the capture directory --capture-fd.

- F0: the two separate frozen bulk documents (node-bulk-manifest-v1 and
  node-bulk-result-v1). An independent copy of their recipe, run twice,
  reproduces the packaged bytes (length, SHA-256, one final LF). Every
  alternative validates offline, each only on its own branch, and every
  required key, bound, tuple position, constant and extra field is mutated.
  Drifted digests and swapped branches fail closed.
- Admission: init takes --role registrar|observer with --no-tcp only;
  --capture-fd is required exactly on a registrar's provision and revise and
  refused everywhere else (usage 2, before any input).
- Each bulk leaf through the real entrypoint: one exact service call (the
  registrar's two also receive capture=, a plain int: the adapter's held
  duplicate of the checked D, W-133/Q1 architect #5862-63 and dev-core #5885;
  every other call none), one terminal record, JSON and human, and a
  pre-bound real-looking service is never called.
- Capture custody: D must be a private 0700 directory owned by the effective
  user, opened read-only on its own descriptor, disjoint from R, the lock root
  and every other input including its descendants (exit 4, before the
  passcode is consumed).
- A subprocess with real inherited descriptors.
"""
import base64
import copy
import dataclasses
import hashlib
import json
import os
import subprocess
import sys
import types
from types import MappingProxyType

import pytest

from keri.cli.common import catalog, dispatching, node_custody_options as nco
from keri.cli.common.errors import KliError
from keri.cli.common.outputting import OutputMode, Renderer
from keri.cli.common.runtime import parse_runtime_flags
from keri.cli.services.types import Observation, ServiceFailure, ServiceOutcome
from tests.cli.commands import test_node_custody as base

AID, PASSCODE = base.AID, base.PASSCODE
aid, frame = base.aid, base.frame

# ---------------------------------------------------------------------------
# F0 · an independent copy of the W-133 recipe (sorted compact UTF-8, one LF),
# executed only by this test
# ---------------------------------------------------------------------------

RECIPE = r'''
import json
draft = "https://json-schema.org/draft/2020-12/schema"
END = "(?![\\s\\S])"            # a strict end: "$" would also match before a final LF
def obj(**p):
    return dict(type="object", properties=p, required=sorted(p), additionalProperties=False)
def seq(item, lo, hi):
    return dict(type="array", items=item, minItems=lo, maxItems=hi, uniqueItems=True)
def tup(*items):
    return dict(type="array", prefixItems=list(items), items=False, minItems=len(items), maxItems=len(items))
def token(n):
    return dict(type="string", minLength=n, maxLength=n, pattern="^[A-Za-z0-9_-]+" + END)
def hexa(n):
    return dict(type="string", minLength=n, maxLength=n, pattern="^[0-9a-f]+" + END)
def const(x):
    return dict(const=x)
def doc(stem, branches):
    return {"$schema": draft, "$id": "urn:keri:kli:node-" + stem + ":1", "anyOf": branches}
aid = token(44)
said = token(44)
epoch = hexa(32)
digest = hexa(64)
port = dict(type="integer", minimum=1, maximum=65535)
nat = dict(type="integer", minimum=0, maximum=2 ** 63 - 1)
pos = dict(type="integer", minimum=1, maximum=2 ** 63 - 1)
tuid = dict(type="string", minLength=4, maxLength=88, pattern="^[A-Za-z0-9_-]+" + END)
utc = dict(type="string", minLength=32, maxLength=32,
           pattern="^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\\.[0-9]{6}\\+00:00" + END)
frame = dict(type="string", minLength=2, maxLength=87382, pattern="^[A-Za-z0-9_-]+" + END)
kelframe = dict(type="string", minLength=2, maxLength=21846, pattern="^[A-Za-z0-9_-]+" + END)    # 16 KiB
diger = dict(type="string", minLength=44, maxLength=88,
             pattern="^(?:[A-Za-z0-9_-]{44}|[A-Za-z0-9_-]{88})" + END)                   # Diger: 44 or 88
prefixer = dict(type="string", minLength=44, maxLength=88, pattern="^[A-Za-z0-9_-]+" + END)   # Prefixer
checkpoint = tup(prefixer, diger, tuid, pos, diger, diger, nat, diger, utc)
observation = tup(prefixer, nat, diger, utc)
peer = obj(aid=aid, http=port, end=said, loc=said, evidence=seq(frame, 3, 3))
reader = obj(aid=aid, evidence=seq(frame, 1, 1))
kel = dict(type="array", items=kelframe, minItems=1, maxItems=512)
def base(op, role):
    return dict(schema_version=const("1"), operation=const(op), role=const(role), aid=aid)
def m(op, role, prior):
    publication = role == "registrar"
    return obj(**base(op, role), prior=prior, epoch=epoch, checkpoint=checkpoint,
               capture=digest if publication else const(None),
               peers=seq(peer, 1, 8) if publication else seq(peer, 1, 1),
               readers=seq(reader, 0, 0) if publication else seq(reader, 1, 8),
               kel=kel, observation=const(None) if publication else observation)
manifest = doc("bulk-manifest", [
    m("provision", "registrar", const(None)),
    m("provision", "observer", const(None)),
    m("registrar-revise", "registrar", epoch),
    m("observer-revise", "observer", epoch)])
def result(op, role, state):
    return obj(**base(op, role), state=const(state))
output = doc("bulk-result", [
    result("init", "registrar", "pending"), result("init", "observer", "pending"),
    result("provision", "registrar", "provisioned"), result("provision", "observer", "provisioned"),
    result("registrar-revise", "registrar", "revised"), result("observer-revise", "observer", "revised")])
OUT = {}
for name, schema in (("bulk-manifest", manifest), ("bulk-result", output)):
    OUT[name] = (json.dumps(schema, sort_keys=True, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
'''

FROZEN = {"bulk-manifest": (12578, "3760ba06b76571b2f9162972e861b65f9c798fedaeba005884269b9afbd2ea3d"),
          "bulk-result": (2163, "3af5ecee2a1f8de1f41673ff0ca6f9e4b4f58a0bfc861550598f469f403fb88b")}


def _recipe():
    namespace = {}
    exec(compile(RECIPE, "<W-133 bulk recipe>", "exec"), namespace)
    return namespace["OUT"]


def _packaged(kind):
    from importlib import resources
    return resources.files(nco.SCHEMA_PACKAGE).joinpath(nco.SCHEMAS[kind][0]).read_bytes()


# ---------------------------------------------------------------------------
# Example documents: one valid instance of every bulk alternative
# ---------------------------------------------------------------------------

EPOCH = "0123456789abcdef0123456789abcdef"
PRIOR = "fedcba9876543210fedcba9876543210"
DIGEST = "ab" * 32
TUID = "0A" + "B" * 22
UTC = "2026-12-25T12:00:00.000000+00:00"
CHECKPOINT = [aid("ISS"), aid("MRIP"), TUID, 2, aid("UPD"), aid("ROOT"), 3, aid("KELS"), UTC]
LEAK = base.LEAK                                       # appears only inside manifests


def peer(tag, port, aid_=None):
    return {"aid": aid_ or aid(tag), "http": port, "end": aid("END" + tag), "loc": aid("LOC" + tag),
            "evidence": [frame(tag + "a"), frame(tag + "b"), frame(tag + "c")]}


def reader(tag, aid_=None):
    return {"aid": aid_ or aid(tag), "evidence": [frame("r" + tag)]}


def bulk_manifest(operation, role, **over):
    publication = role == "registrar"
    doc = {"schema_version": "1", "operation": operation, "role": role, "aid": AID,
           "prior": None if operation == "provision" else PRIOR, "epoch": EPOCH, "checkpoint": list(CHECKPOINT),
           "capture": DIGEST if publication else None,
           "peers": [peer("O1", 5701, LEAK), peer("O2", 5702)] if publication else [peer("P1", 5700, LEAK)],
           "readers": [] if publication else [reader("R1"), reader("R2")],
           "kel": [frame("k1"), frame("k0")],                # issuer order, never sorted
           "observation": None if publication else [aid("ISS"), 3, aid("KELS"), UTC]}
    doc.update(over)
    return doc


def bulk_result(operation, role):
    return {"schema_version": "1", "operation": operation, "role": role, "aid": AID,
            "state": nco.STATES[operation]}


@pytest.fixture(scope="module")
def schemas():
    return nco.load_schemas(catalog.describe(nco.PROVISION_PATH))


# ---------------------------------------------------------------------------
# F0 · the frozen bulk documents
# ---------------------------------------------------------------------------

def test_f0_recipe_run_twice_reproduces_the_packaged_bulk_bytes_exactly():
    first, second = _recipe(), _recipe()
    assert first == second
    for kind, (size, digest) in FROZEN.items():
        data = _packaged(kind)
        assert first[kind] == data
        assert len(data) == size and hashlib.sha256(data).hexdigest() == digest
        assert data.endswith(b"}\n") and not data.endswith(b"\n\n")
        assert nco.SCHEMAS[kind][2:] == (size, digest)


def test_f0_p8p_documents_are_unchanged():
    assert nco.SCHEMAS["manifest"][2:] == (5935, "caca043497e4f5b7b3fbc3118a10cdbb0e6f3283877794c96b08edbcb5457c22")
    assert nco.SCHEMAS["result"][2:] == (3078, "1654e062de664c65f68a2c041944218e48af4ec4a0988e3776452c13a96ed02e")
    for kind in ("manifest", "result"):
        data = _packaged(kind)
        assert (len(data), hashlib.sha256(data).hexdigest()) == nco.SCHEMAS[kind][2:]


def test_f0_bulk_documents_have_their_ids_and_ordered_branches():
    manifest_doc, result_doc = nco.schema_document("bulk-manifest"), nco.schema_document("bulk-result")
    assert manifest_doc["$id"] == "urn:keri:kli:node-bulk-manifest:1"
    assert result_doc["$id"] == "urn:keri:kli:node-bulk-result:1"
    keys = lambda d: [(b["properties"]["operation"]["const"], b["properties"]["role"]["const"]) for b in d["anyOf"]]
    assert keys(manifest_doc) == list(nco.BULK_MANIFEST_BRANCHES) == [
        ("provision", "registrar"), ("provision", "observer"), ("registrar-revise", "registrar"),
        ("observer-revise", "observer")]
    assert keys(result_doc) == list(nco.BULK_RESULT_BRANCHES) == [
        ("init", "registrar"), ("init", "observer"), ("provision", "registrar"), ("provision", "observer"),
        ("registrar-revise", "registrar"), ("observer-revise", "observer")]
    assert [b["properties"]["state"]["const"] for b in result_doc["anyOf"]] == [
        "pending", "pending", "provisioned", "provisioned", "revised", "revised"]


def test_f0_bulk_documents_are_not_public_catalog_urns():
    assert not any("bulk" in urn for urn in catalog.SCHEMA_URNS)
    for kind in ("bulk-manifest", "bulk-result"):
        with pytest.raises(KliError):
            catalog.validate_against(nco.SCHEMAS[kind][1], {})


@pytest.mark.parametrize("index,key", list(enumerate(nco.BULK_MANIFEST_BRANCHES)))
def test_f0_each_bulk_manifest_alternative_validates_only_on_its_own_branch(schemas, index, key):
    doc = bulk_manifest(*key)
    assert schemas.bulk_manifest.is_valid(doc) and not schemas.manifest.is_valid(doc)
    assert [v.is_valid(doc) for v in schemas.bulk_manifest_branches] == [i == index for i in range(4)]


@pytest.mark.parametrize("index,key", list(enumerate(nco.BULK_RESULT_BRANCHES)))
def test_f0_each_bulk_result_alternative_validates_only_on_its_own_branch(schemas, index, key):
    doc = bulk_result(*key)
    assert schemas.bulk_result.is_valid(doc) and not schemas.result.is_valid(doc)
    assert [v.is_valid(doc) for v in schemas.bulk_result_branches] == [i == index for i in range(6)]


def _mutations(doc):
    out = []
    for key in doc:
        out.append((f"drop {key}", {k: v for k, v in doc.items() if k != key}))
        retyped = dict(doc)
        retyped[key] = "7" if isinstance(doc[key], int) and not isinstance(doc[key], bool) else 7
        out.append((f"type {key}", retyped))
    out += [("extra field", {**doc, "extra": "x"}), ("schema_version", {**doc, "schema_version": "2"}),
            ("bool aid", {**doc, "aid": True}), ("short aid", {**doc, "aid": doc["aid"][:-1]}),
            ("aid alphabet", {**doc, "aid": doc["aid"][:-1] + "+"})]
    return out


@pytest.mark.parametrize("key", nco.BULK_MANIFEST_BRANCHES)
def test_f0_every_bulk_manifest_mutation_is_refused(schemas, key):
    for label, doc in _mutations(bulk_manifest(*key)):
        assert not schemas.bulk_manifest.is_valid(doc), label
    for operation, role in nco.BULK_MANIFEST_BRANCHES:
        if (operation, role) != key:
            swapped = {**bulk_manifest(*key), "operation": operation, "role": role}
            assert not schemas.bulk_manifest_branches[nco.BULK_MANIFEST_BRANCHES.index(key)].is_valid(swapped)


def _checkpoint(index, value):
    point = list(CHECKPOINT)
    point[index] = value
    return point


REGISTRAR_REFUSED = [
    ("no peer", dict(peers=[])),
    ("nine peers", dict(peers=[peer(f"O{i}", 5701 + i) for i in range(9)])),
    ("a reader", dict(readers=[reader("R1")])),
    ("capture null", dict(capture=None)),
    ("capture upper", dict(capture=DIGEST.upper())),
    ("capture short", dict(capture=DIGEST[:-1])),
    ("observation set", dict(observation=[aid("ISS"), 3, aid("KELS"), UTC])),
    ("prior set on provision", dict(prior=PRIOR)),
    ("epoch upper", dict(epoch=EPOCH.upper())),
    ("epoch short", dict(epoch=EPOCH[:-1])),
    ("two peer frames", dict(peers=[{**peer("O1", 5701), "evidence": [frame("a"), frame("b")]}])),
    ("four peer frames", dict(peers=[{**peer("O1", 5701), "evidence": [frame(c) for c in "abcd"]}])),
    ("repeated frame", dict(peers=[{**peer("O1", 5701), "evidence": [frame("a")] * 3}])),
    ("peer port 0", dict(peers=[{**peer("O1", 5701), "http": 0}])),
    ("peer port 65536", dict(peers=[{**peer("O1", 5701), "http": 65536}])),
    ("peer port text", dict(peers=[{**peer("O1", 5701), "http": "5701"}])),
    ("peer port bool", dict(peers=[{**peer("O1", 5701), "http": True}])),
    ("peer extra", dict(peers=[{**peer("O1", 5701), "oobi": "x"}])),
    ("peer no loc", dict(peers=[{k: v for k, v in peer("O1", 5701).items() if k != "loc"}])),
    ("duplicate peer", dict(peers=[peer("O1", 5701)] * 2)),
    ("no kel", dict(kel=[])),
    ("kel frame short", dict(kel=["A"])),
    ("kel event over 16 KiB", dict(kel=["A" * 21847])),
    ("kel 513 events", dict(kel=[frame(f"k{i}") for i in range(513)])),
    ("digest 45", dict(checkpoint=_checkpoint(1, aid("MRIP") + "A"))),
    ("digest 66", dict(checkpoint=_checkpoint(5, "E" * 66))),
    ("digest 89", dict(checkpoint=_checkpoint(7, "E" * 89))),
    ("issuer 43", dict(checkpoint=_checkpoint(0, "B" * 43))),
    ("issuer 89", dict(checkpoint=_checkpoint(0, "B" * 89))),
    ("kel frame padded", dict(kel=["AA=="])),
    ("checkpoint short", dict(checkpoint=CHECKPOINT[:-1])),
    ("checkpoint long", dict(checkpoint=CHECKPOINT + [UTC])),
    ("checkpoint object", dict(checkpoint=dict(enumerate(CHECKPOINT)))),
    ("lastMasterSn zero", dict(checkpoint=_checkpoint(3, 0))),
    ("lastMasterSn text", dict(checkpoint=_checkpoint(3, "2"))),
    ("lastMasterSn bool", dict(checkpoint=_checkpoint(3, True))),
    ("kelSn negative", dict(checkpoint=_checkpoint(6, -1))),
    ("tuid short", dict(checkpoint=_checkpoint(2, "0AB"))),
    ("tuid alphabet", dict(checkpoint=_checkpoint(2, "0A+B" + "B" * 20))),
    ("issuer short", dict(checkpoint=_checkpoint(0, aid("ISS")[:-1]))),
    ("utc zulu", dict(checkpoint=_checkpoint(8, "2026-12-25T12:00:00.000000Z"))),
    ("utc millis", dict(checkpoint=_checkpoint(8, "2026-12-25T12:00:00.000+00:00"))),
    ("utc offset", dict(checkpoint=_checkpoint(8, "2026-12-25T12:00:00.000000+01:00"))),
    ("utc trailing", dict(checkpoint=_checkpoint(8, UTC + "\n"))),
]
OBSERVER_REFUSED = [
    ("two peers", dict(peers=[peer("P1", 5700), peer("P2", 5701)])),
    ("no reader", dict(readers=[])),
    ("nine readers", dict(readers=[reader(f"R{i}") for i in range(9)])),
    ("two reader frames", dict(readers=[{**reader("R1"), "evidence": [frame("a"), frame("b")]}])),
    ("no reader frame", dict(readers=[{**reader("R1"), "evidence": []}])),
    ("reader bare frame", dict(readers=[{**reader("R1"), "evidence": frame("a")}])),
    ("reader extra", dict(readers=[{**reader("R1"), "http": 5}])),
    ("capture set", dict(capture=DIGEST)),
    ("observation null", dict(observation=None)),
    ("observation short", dict(observation=[aid("ISS"), 3, aid("KELS")])),
    ("observation sn text", dict(observation=[aid("ISS"), "3", aid("KELS"), UTC])),
    ("observation utc", dict(observation=[aid("ISS"), 3, aid("KELS"), "2026-12-25"])),
]


@pytest.mark.parametrize("label,over", REGISTRAR_REFUSED, ids=[label for label, _ in REGISTRAR_REFUSED])
def test_f0_registrar_manifest_bounds_tuples_and_closure_are_refused(schemas, label, over):
    assert not schemas.bulk_manifest.is_valid(bulk_manifest("provision", "registrar", **over))


@pytest.mark.parametrize("label,over", OBSERVER_REFUSED, ids=[label for label, _ in OBSERVER_REFUSED])
def test_f0_observer_manifest_bounds_tuples_and_closure_are_refused(schemas, label, over):
    assert not schemas.bulk_manifest.is_valid(bulk_manifest("provision", "observer", **over))


def test_f0_revise_needs_the_prior_epoch_and_the_limits_hold(schemas):
    for key in (("registrar-revise", "registrar"), ("observer-revise", "observer")):
        assert not schemas.bulk_manifest.is_valid(bulk_manifest(*key, prior=None))
        assert not schemas.bulk_manifest.is_valid(bulk_manifest(*key, prior=PRIOR.upper()))
    edge = bulk_manifest("provision", "registrar", peers=[peer(f"O{i}", 5701 + i) for i in range(8)],
                         kel=["A" * 21846] + [frame(f"k{i}") for i in range(511)],     # LIMITS kel_events, 16 KiB
                         checkpoint=[aid("ISS") + "A" * 44, "E" * 88, "0A" + "B" * 86, 2 ** 63 - 1, "E" * 88,
                                     "E" * 88, 2 ** 63 - 1, "E" * 88, UTC])            # 88-char Diger slots
    assert schemas.bulk_manifest.is_valid(edge)
    assert not schemas.bulk_manifest.is_valid({**edge, "kel": edge["kel"] + [frame("k512")]})
    assert not schemas.bulk_manifest.is_valid({**edge, "checkpoint": _checkpoint(6, 2 ** 63)})
    observer = bulk_manifest("provision", "observer", observation=["B" * 88, 0, "E" * 88, UTC])
    assert schemas.bulk_manifest.is_valid(observer)
    assert not schemas.bulk_manifest.is_valid({**observer, "observation": ["B" * 88, 0, "E" * 60, UTC]})
    assert schemas.bulk_manifest.is_valid(bulk_manifest("provision", "observer",
                                                        readers=[reader(f"R{i}") for i in range(8)]))


@pytest.mark.parametrize("key", nco.BULK_RESULT_BRANCHES)
def test_f0_every_bulk_result_mutation_is_refused(schemas, key):
    for label, doc in _mutations(bulk_result(*key)):
        assert not schemas.bulk_result.is_valid(doc), label
    assert not schemas.bulk_result.is_valid({**bulk_result(*key), "state": "applied"})
    assert not schemas.bulk_result.is_valid({**bulk_result(*key), "role": "witness"})


def test_f0_a_drifted_bulk_digest_length_or_id_fails_closed(monkeypatch):
    for kind in ("bulk-manifest", "bulk-result"):
        name, urn, size, digest = nco.SCHEMAS[kind]
        for entry in ((name, urn, size, "0" * 64), (name, urn, size + 1, digest), (name, urn + "x", size, digest),
                      (name.replace("-v1", "-v2"), urn, size, digest)):
            with monkeypatch.context() as patch:
                patch.setattr(nco, "SCHEMAS", MappingProxyType({**nco.SCHEMAS, kind: entry}))
                with pytest.raises(KliError) as info:
                    nco.load_schemas(catalog.describe(nco.MAILBOX_DENY_PATH))     # every leaf verifies all four
                assert info.value.code == "INTERNAL_ERROR"


@pytest.mark.parametrize("kind", ["bulk-manifest", "bulk-result"])
def test_f0_swapped_bulk_branches_fail_closed_even_when_the_descriptor_agrees(monkeypatch, kind):
    real = nco.schema_document

    def swapped(name):
        doc = real(name)
        if name == kind:
            doc["anyOf"][0], doc["anyOf"][1] = doc["anyOf"][1], doc["anyOf"][0]
        return doc

    monkeypatch.setattr(nco, "schema_document", swapped)
    for path in (nco.PROVISION_PATH, nco.REGISTRAR_REVISE_PATH):
        spec = {**catalog.describe(path), "result_schema": nco.result_document(path)}
        with pytest.raises(KliError) as info:
            nco.load_schemas(spec)
        assert info.value.code == "INTERNAL_ERROR"


def test_f0_each_leaf_pins_its_result_document_and_nothing_else():
    p8p, bulk = nco.schema_document("result"), nco.schema_document("bulk-result")
    for path in (nco.INIT_PATH, nco.PROVISION_PATH):
        assert catalog.describe(path)["result_schema"] == {"anyOf": [p8p, bulk]}
    for path in nco.BULK_PATHS:
        assert catalog.describe(path)["result_schema"] == bulk
        for drift in (p8p, {"anyOf": [bulk]}, {"anyOf": [p8p, bulk]}, {**bulk, "anyOf": bulk["anyOf"][:-1]}):
            with pytest.raises(KliError):
                nco.load_schemas({**catalog.describe(path), "result_schema": drift})
        assert nco.load_schemas(catalog.describe(path))


def test_f0_bulk_documents_hold_no_reference_to_resolve(schemas):
    for validator in (schemas.bulk_manifest, schemas.bulk_result, schemas.leaf_result) + \
            schemas.bulk_manifest_branches + schemas.bulk_result_branches:
        text = json.dumps(validator.schema)
        assert "$ref" not in text and "$dynamicRef" not in text


# ---------------------------------------------------------------------------
# Descriptors and admission (input-free)
# ---------------------------------------------------------------------------

def test_e_bulk_revise_descriptors_are_the_adapter_contract():
    for path, row in ((nco.REGISTRAR_REVISE_PATH, ["expected_aid", "manifest_fd", "capture_fd"]),
                      (nco.OBSERVER_REVISE_PATH, ["expected_aid", "manifest_fd"])):
        spec = catalog.describe(path)
        nco.check_descriptor(path, spec)
        assert [p["name"] for p in spec["parameters"]] == ["head_dir", "name", "base", "alias", *row, "yes"]
        assert spec["input_schema"]["required"] == ["head_dir", "name", "base", "alias", *row]
        assert "role" not in spec["input_schema"]["properties"]
        assert spec["protocol_versions"] == {"reads": ["2.0"], "emits": []}
        assert spec["command"] == "kli " + " ".join(path) and spec["status"] == "upgraded"
    assert catalog.describe(nco.REGISTRAR_REVISE_PATH)["effects"] == [
        "read", "local-write", "kel-irreversible", "tel-irreversible"]
    assert catalog.describe(nco.OBSERVER_REVISE_PATH)["effects"] == ["read", "local-write", "kel-irreversible"]


def test_e_only_the_registrar_claims_a_tel_change_in_the_one_provision_descriptor():
    provision = catalog.describe(nco.PROVISION_PATH)
    assert provision["mutability"] == "kel-irreversible"
    assert provision["effects"] == ["read", "local-write", "kel-irreversible", "tel-irreversible"]
    assert "for a registrar only imported TEL rows (no other role writes or claims a TEL change)" in \
        provision["summary"]
    for path in (nco.INIT_PATH, nco.OBSERVER_REVISE_PATH, nco.MAILBOX_REVISE_PATH):
        assert "tel-irreversible" not in catalog.describe(path)["effects"]
    assert catalog.describe(nco.CLIENT_PROVISION_PATH)["effects"] == ["read", "local-write"]


def test_e_provision_takes_capture_only_on_a_registrar_and_init_has_none():
    provision = catalog.describe(nco.PROVISION_PATH)["input_schema"]
    assert provision["properties"]["role"]["enum"] == ["witness", "mailbox", "watcher", "registrar", "observer"]
    assert "capture_fd" in provision["properties"] and "capture_fd" not in provision["required"]
    assert provision["if"] == {"required": ["role"], "properties": {"role": {"const": "registrar"}}}
    assert provision["then"] == {"required": ["capture_fd"]}
    assert provision["else"] == {"not": {"required": ["capture_fd"]}}
    init = catalog.describe(nco.INIT_PATH)["input_schema"]
    assert init["properties"]["role"]["enum"] == ["witness", "mailbox", "watcher", "registrar", "observer"]
    assert "capture_fd" not in init["properties"]


HEAD = "/srv/w133/heads/r1"


def argv_for(path, **over):
    return base.argv_for(path, HEAD, fd=9, **over)


def admitted(argv, env=None):
    flags, error = parse_runtime_flags(argv, env or {}, raising=False)
    if error is not None:
        raise error
    prepared = dispatching.prepare(catalog.lex(list(flags.argv)), OutputMode.JSON)
    return nco.admit(prepared, flags, env or {})


GOOD = ["--yes", "--passcode-fd", "7"]


@pytest.mark.parametrize("path,role", [(nco.INIT_PATH, "registrar"), (nco.INIT_PATH, "observer"),
                                       (nco.PROVISION_PATH, "registrar"), (nco.PROVISION_PATH, "observer"),
                                       (nco.REGISTRAR_REVISE_PATH, "registrar"),
                                       (nco.OBSERVER_REVISE_PATH, "observer")])
def test_a_bulk_admission_types_the_request(path, role):
    request = admitted(argv_for(path, role=role if path in nco.ROLE_PATHS else None) + GOOD)
    assert (request.path, request.operation, request.role) == (path, nco.OPERATIONS[path], role)
    if path == nco.INIT_PATH:
        assert (request.http, request.tcp, request.enrollment_fd, request.capture_fd) == (5631, None, 9, None)
    else:
        assert (request.http, request.tcp, request.manifest_fd, request.expected_aid) == (None, None, 9, AID)
        assert request.capture_fd == (10 if role == "registrar" else None)
    assert repr(request) == "CustodyInvocation(<redacted>)"


def _usage(argv, env=None):
    with pytest.raises(KliError) as info:
        admitted(argv, env)
    return info.value


@pytest.mark.parametrize("path,over,argument", [
    (nco.INIT_PATH, {"role": "registrar", "no_tcp": None, "tcp": "5632"}, "--tcp"),
    (nco.INIT_PATH, {"role": "observer", "no_tcp": None, "tcp": "5632"}, "--tcp"),
    (nco.PROVISION_PATH, {"role": "registrar", "capture_fd": None}, "--capture-fd"),
    (nco.PROVISION_PATH, {"role": "observer", "capture_fd": "10"}, "--capture-fd"),
    (nco.PROVISION_PATH, {"role": "witness", "capture_fd": "10"}, "--capture-fd"),
    (nco.PROVISION_PATH, {"role": "mailbox", "capture_fd": "10"}, "--capture-fd"),
    (nco.PROVISION_PATH, {"role": "registrar", "capture_fd": "2"}, "--capture-fd"),
    (nco.PROVISION_PATH, {"role": "registrar", "capture_fd": "010"}, "--capture-fd"),
    (nco.PROVISION_PATH, {"role": "registrar", "capture_fd": "2147483648"}, "--capture-fd"),
    (nco.REGISTRAR_REVISE_PATH, {"capture_fd": None}, "--capture-fd"),
    (nco.REGISTRAR_REVISE_PATH, {"capture_fd": "+10"}, "--capture-fd"),
    (nco.REGISTRAR_REVISE_PATH, {"expected_aid": AID[:-1]}, "--expected-aid"),
    (nco.OBSERVER_REVISE_PATH, {"manifest_fd": None}, "--manifest-fd")])
@pytest.mark.parametrize("consent", [True, False])
def test_a_bulk_syntax_is_usage_2_naming_the_flag_before_consent(path, over, argument, consent):
    over = dict(over)
    role = over.pop("role", None)
    argv = argv_for(path, role=role, **over) + ["--passcode-fd", "7"] + (["--yes"] if consent else [])
    error = _usage(argv)
    assert error.exit_code == 2 and error.argument == argument


@pytest.mark.parametrize("path,extra", [
    (nco.OBSERVER_REVISE_PATH, ["--capture-fd", "10"]), (nco.INIT_PATH, ["--capture-fd", "10"]),
    (nco.MAILBOX_REVISE_PATH, ["--capture-fd", "10"]), (nco.CLIENT_PROVISION_PATH, ["--capture-fd", "10"]),
    (nco.REGISTRAR_REVISE_PATH, ["--role", "registrar"]), (nco.OBSERVER_REVISE_PATH, ["--role", "observer"])])
def test_a_capture_and_role_flags_outside_their_leaves_are_usage_2(capsys, path, extra):
    full = argv_for(path, role="registrar" if path == nco.INIT_PATH else None) + extra + GOOD + ["--output", "json"]
    code = base.kli.main(full)
    out, err = capsys.readouterr()
    assert code == 2 and err == "" and base.record(out)["ok"] is False


def test_a_bulk_consent_then_passcode_source_are_exit_8():
    error = _usage(argv_for(nco.REGISTRAR_REVISE_PATH) + ["--passcode-fd", "7"])
    assert (error.code, error.exit_code, error.argument) == ("CONFIRMATION_REQUIRED", 8, "--yes")
    error = _usage(argv_for(nco.PROVISION_PATH, role="registrar") + ["--yes"])
    assert (error.code, error.exit_code) == ("INPUT_REQUIRED", 8)


# ---------------------------------------------------------------------------
# The manifest and the terminal record at the options layer
# ---------------------------------------------------------------------------

def request_for(path, role, **over):
    fields = dict(path=path, parsed=MappingProxyType({}), operation=nco.OPERATIONS[path], role=role,
                  head_dir=HEAD, name="svc", base="", alias="box",
                  expected_aid=None if path == nco.INIT_PATH else AID,
                  http=5631 if path == nco.INIT_PATH else None, tcp=None,
                  manifest_fd=None if path == nco.INIT_PATH else 9,
                  enrollment_fd=9 if path == nco.INIT_PATH else None,
                  capture_fd=10 if (nco.OPERATIONS[path], role) in nco.CAPTURE_BRANCHES else None,
                  passcode_source="passcode-fd", passcode_value=7)
    fields.update(over)
    return nco.CustodyInvocation(**fields)


PATH_FOR = {("provision", "registrar"): nco.PROVISION_PATH, ("provision", "observer"): nco.PROVISION_PATH,
            ("registrar-revise", "registrar"): nco.REGISTRAR_REVISE_PATH,
            ("observer-revise", "observer"): nco.OBSERVER_REVISE_PATH}


@pytest.mark.parametrize("key", nco.BULK_MANIFEST_BRANCHES)
def test_f1_bulk_check_manifest_returns_the_canonical_bytes_of_the_requested_branch(schemas, key):
    doc = bulk_manifest(*key)
    assert nco.check_manifest(doc, request_for(PATH_FOR[key], key[1]), schemas) == nco.canonical_bytes(doc)


def test_f1_bulk_check_manifest_refuses_another_family_branch_role_or_aid(schemas):
    registrar = request_for(nco.PROVISION_PATH, "registrar")
    witness = request_for(nco.PROVISION_PATH, "witness")
    refused = [(registrar, bulk_manifest("provision", "observer")),
               (registrar, bulk_manifest("registrar-revise", "registrar")),
               (registrar, bulk_manifest("provision", "registrar", aid=aid("OTHER"))),
               (registrar, {"schema_version": "1", "operation": "provision", "role": "witness", "aid": AID}),
               (registrar, {"schema_version": "1", "operation": "provision", "role": "registrar", "aid": AID}),
               (witness, bulk_manifest("provision", "registrar")),
               (request_for(nco.OBSERVER_REVISE_PATH, "observer"), bulk_manifest("registrar-revise", "registrar"))]
    for request, doc in refused:
        with pytest.raises(KliError) as info:
            nco.check_manifest(doc, request, schemas)
        assert (info.value.code, info.value.exit_code, info.value.argument) == ("MANIFEST_INVALID", 2,
                                                                                "--manifest-fd")


def test_f1_peers_and_readers_are_sorted_unique_by_aid_and_kel_order_is_kept(schemas):
    registrar = request_for(nco.PROVISION_PATH, "registrar")
    observer = request_for(nco.PROVISION_PATH, "observer")
    for request, doc in ((registrar, bulk_manifest("provision", "registrar",
                                                   peers=[peer("O2", 5702), peer("O1", 5701)])),
                         (registrar, bulk_manifest("provision", "registrar",
                                                   peers=[peer("O1", 5701), {**peer("O1", 5702), "end": aid("X")}])),
                         (observer, bulk_manifest("provision", "observer", readers=[reader("R2"), reader("R1")])),
                         (observer, bulk_manifest("provision", "observer",
                                                  readers=[reader("R1"), {**reader("R1"), "evidence": [frame("z")]}]))):
        with pytest.raises(KliError):
            nco.check_manifest(doc, request, schemas)
    kept = bulk_manifest("provision", "registrar", kel=[frame("k9"), frame("k1"), frame("k5")])
    assert nco.check_manifest(kept, registrar, schemas) == nco.canonical_bytes(kept)


class _Unchanged:
    def unchanged(self):
        return True


class _Sink:
    aid, uncertain = AID, False


OBS_CHANGED = Observation(local="changed", network="not-started", cleanup="complete", stage="execute", aid=None,
                          sn=None, said=None)


def _finish(capsys, data, path, role, mode=OutputMode.JSON):
    schemas = nco.load_schemas(catalog.describe(path))
    renderer = Renderer(mode, "kli " + " ".join(path))
    code = nco.finish(renderer, ServiceOutcome(value=data, failure=None, observation=OBS_CHANGED),
                      request=request_for(path, role), held=_Unchanged(),
                      sink=_Sink() if path == nco.INIT_PATH else None, schemas=schemas,
                      public_flags=catalog.public_flags(path), public_names=catalog.public_paths())
    out, err = capsys.readouterr()
    return code, out, err


BULK_KEYS = [(nco.INIT_PATH, "registrar"), (nco.INIT_PATH, "observer"), (nco.PROVISION_PATH, "registrar"),
             (nco.PROVISION_PATH, "observer"), (nco.REGISTRAR_REVISE_PATH, "registrar"),
             (nco.OBSERVER_REVISE_PATH, "observer")]


@pytest.mark.parametrize("path,role", BULK_KEYS)
def test_t_bulk_success_is_exactly_the_requests_result(capsys, path, role):
    data = bulk_result(nco.OPERATIONS[path], role)
    code, out, err = _finish(capsys, data, path, role)
    assert code == 0 and json.loads(out)["data"] == data and err == ""
    code, out, err = _finish(capsys, data, path, role, mode=OutputMode.HUMAN)
    assert out == f"node {data['operation']}: role {role}, aid {AID}, state {data['state']}\n" and err == ""
    other = "observer" if role == "registrar" else "registrar"
    for wrong in ({**data, "role": other}, {**data, "state": "applied"}, {**data, "aid": aid("OTHER")},
                  {**data, "extra": 1}, {**data, "role": "witness"}):
        code, out, _ = _finish(capsys, wrong, path, role)
        assert code == 1 and json.loads(out)["error"]["code"] == "INTERNAL_ERROR"


@pytest.mark.parametrize("path,role,data", [
    (nco.PROVISION_PATH, "witness", bulk_result("provision", "registrar")),
    (nco.PROVISION_PATH, "registrar", {"schema_version": "1", "operation": "provision", "role": "witness",
                                       "aid": AID, "state": "provisioned"}),
    (nco.REGISTRAR_REVISE_PATH, "registrar", bulk_result("observer-revise", "observer")),
    (nco.OBSERVER_REVISE_PATH, "observer", {"schema_version": "1", "operation": "mailbox-revise",
                                            "role": "mailbox", "aid": AID, "state": "revised"})])
def test_t_results_of_the_other_family_or_branch_are_internal(capsys, path, role, data):
    code, out, _ = _finish(capsys, data, path, role)
    assert code == 1 and json.loads(out)["error"]["code"] == "INTERNAL_ERROR"


# ---------------------------------------------------------------------------
# The service double (bound in sys.modules and on the package) and inputs
# ---------------------------------------------------------------------------

class BulkFake:
    def __init__(self):
        self.calls = []

    def execute(self, request, *, passcode, budget, select_root, export, **extra):
        capture = extra.get("capture")
        seen = None
        if capture is not None:
            st = os.fstat(capture)
            seen = (st.st_dev, st.st_ino, oct(st.st_mode & 0o7777))
        self.calls.append({"request": request, "extra": sorted(extra), "capture": capture, "seen": seen,
                           "root": select_root(), "export": export})
        assert passcode() == PASSCODE
        if request.operation == "init":
            export(base.enrollment_for(request.role))
        data = {"schema_version": "1", "operation": request.operation, "role": request.role, "aid": AID,
                "state": nco.STATES[request.operation]}
        return ServiceOutcome(value=data, failure=None, observation=OBS_CHANGED)


def install(monkeypatch, double=None):
    double = BulkFake() if double is None else double
    module = types.ModuleType(base.SERVICE)
    module.CustodyRequest = base.FakeRequest
    module.execute = double.execute
    base.bind_service(monkeypatch, module)
    for name in list(os.environ):
        if name.startswith("KLI_") or name == "DEBUG_KLI":
            monkeypatch.delenv(name)
    return double


@pytest.fixture
def fake(monkeypatch):
    return install(monkeypatch)


class Inputs(base.Inputs):
    def capture(self, name="capture", mode=0o700, files=("b:0000000000000001", "manifest-0000000000000001.json"),
                flags=os.O_RDONLY | os.O_DIRECTORY):
        directory = self.root / name
        directory.mkdir()
        for entry in files:
            path = directory / entry
            path.write_bytes(b"{}\n")
            os.chmod(path, 0o600)
        os.chmod(directory, mode)
        self.capture_dir = directory
        return self.open(directory, flags)


@pytest.fixture
def inputs(tmp_path):
    made = Inputs(tmp_path)
    yield made
    made.close()


def setup_bulk(inputs, path, role, *, capture=None, manifest_fd=None):
    doc = None
    if path == nco.INIT_PATH:
        argv = base.argv_for(path, inputs.head, fd=inputs.enrollment(), role=role)
    else:
        doc = bulk_manifest(nco.OPERATIONS[path], role)
        fd = inputs.manifest(doc) if manifest_fd is None else manifest_fd
        if capture is None and role == "registrar":
            capture = inputs.capture()
        argv = base.argv_for(path, inputs.head, fd=fd, role=role if path in nco.ROLE_PATHS else None,
                             capture=capture)
    return argv + ["--yes", "--passcode-fd", str(inputs.passcode_pipe())], doc, capture


# ---------------------------------------------------------------------------
# Each bulk leaf through the real entrypoint
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("path,role", BULK_KEYS)
def test_each_bulk_leaf_makes_one_exact_service_call_and_one_json_record(capsys, fake, inputs, path, role):
    from keri.app.keeping import Keeper
    from keri.cli.common.runtime import installation_lock_root
    argv, doc, capture = setup_bulk(inputs, path, role)
    code, out, err = base.main(capsys, argv)
    data = base.record(out)
    operation = nco.OPERATIONS[path]
    assert code == 0 and err == "" and data["ok"] is True
    assert data["data"] == bulk_result(operation, role) and data["command"] == "kli " + " ".join(path)
    assert len(fake.calls) == 1
    call = fake.calls[0]
    request = call["request"]
    assert (request.operation, request.role, request.head_dir, request.name, request.base, request.alias) == \
           (operation, role, str(inputs.head), base.NAME, "", base.ALIAS)
    assert request.authorized is True and request.tcp is None
    assert call["root"] == installation_lock_root(Keeper)
    if path == nco.INIT_PATH:
        assert request.http == 5631 and request.manifest is None and request.expected_aid is None
        assert inputs.enrollment_path.read_bytes() == base.enrollment_for(role)
    else:
        assert request.http is None and request.expected_aid == AID
        assert request.manifest == nco.canonical_bytes(doc) and call["export"] is None
    if (operation, role) in nco.CAPTURE_BRANCHES:
        st = os.stat(inputs.capture_dir)
        assert call["extra"] == ["capture"] and type(call["capture"]) is int and call["capture"] >= 3
        assert call["capture"] != capture                      # the adapter's own duplicate, not the caller's number
        assert call["seen"] == (st.st_dev, st.st_ino, "0o700")
        with pytest.raises(OSError):
            os.fstat(call["capture"])                          # the duplicate is closed after finish
        assert (os.fstat(capture).st_dev, os.fstat(capture).st_ino) == (st.st_dev, st.st_ino)   # caller's kept
    else:
        assert call["extra"] == [] and call["capture"] is None      # the unchanged P8-P call


@pytest.mark.parametrize("path,role", BULK_KEYS)
def test_bulk_human_output_names_only_operation_role_aid_and_state(capsys, fake, inputs, path, role):
    argv, _, _ = setup_bulk(inputs, path, role)
    code, out, err = base.main(capsys, argv, output=None)
    state = nco.STATES[nco.OPERATIONS[path]]
    assert code == 0 and err == ""
    assert out == f"node {nco.OPERATIONS[path]}: role {role}, aid {AID}, state {state}\n"
    assert LEAK not in out and DIGEST not in out and EPOCH not in out


@pytest.mark.parametrize("path,role", BULK_KEYS)
def test_d2_each_bulk_leaf_calls_the_double_not_a_prebound_service(capsys, inputs, monkeypatch, path, role):
    decoy = base.prebind(monkeypatch)
    double = install(monkeypatch)
    argv, _, _ = setup_bulk(inputs, path, role)
    code, out, err = base.main(capsys, argv)
    assert code == 0 and err == "" and base.record(out)["ok"] is True
    assert len(double.calls) == 1 and decoy.calls == []


def test_the_service_seam_has_no_capture_type_and_old_calls_pass_no_capture(capsys, inputs, monkeypatch):
    """dev-core #5885: there is no CaptureDirectory type; a P8-P-shaped
    execute without a capture parameter still serves every other branch."""
    calls = []

    def p8p_execute(request, *, passcode, budget, select_root, export):
        calls.append(request.operation)
        passcode()
        if request.operation == "init":
            export(base.enrollment_for(request.role))
        return ServiceOutcome(value=bulk_result(request.operation, request.role), failure=None,
                              observation=OBS_CHANGED)

    install(monkeypatch)
    import keri.cli.services as services
    assert not hasattr(services.node_custody, "CaptureDirectory")
    monkeypatch.setattr(services.node_custody, "execute", p8p_execute)
    for path, role in ((nco.OBSERVER_REVISE_PATH, "observer"), (nco.INIT_PATH, "registrar"),
                       (nco.PROVISION_PATH, "observer")):
        argv, _, _ = setup_bulk(inputs, path, role)
        code, out, _ = base.main(capsys, argv)
        assert code == 0 and base.record(out)["ok"] is True
    assert calls == ["observer-revise", "init", "provision"]


# ---------------------------------------------------------------------------
# Capture custody: exit 4 before the passcode is consumed
# ---------------------------------------------------------------------------

def _refused_before_consuming(capsys, fake, argv, passcode_fd, argument="--capture-fd"):
    code, out, err = base.main(capsys, argv)
    error = base.record(out)["error"]
    assert code == 4 and err == "" and error["code"] == "INVALID_PERMISSIONS" and fake.calls == []
    if argument is not None:
        assert error["details"]["argument"] == argument
    assert os.read(passcode_fd, 4096) == (PASSCODE + "\n").encode()          # never consumed
    return error


def _capture_case(inputs, path, label):
    if label == "mode-0750":
        return inputs.capture(mode=0o750)
    if label == "mode-0755":
        return inputs.capture(mode=0o755)
    if label == "mode-0500":
        return inputs.capture(mode=0o500)
    if label == "regular-file":
        return inputs.open(inputs.private("notdir", b"{}\n"))
    if label == "closed":
        return 1000
    if label == "under-head":
        (inputs.head / "cap").mkdir(mode=0o700)
        os.chmod(inputs.head / "cap", 0o700)
        return inputs.open(inputs.head / "cap", os.O_RDONLY | os.O_DIRECTORY)
    if label == "contains-head":
        inputs.root.joinpath("outer").mkdir()
        os.rename(inputs.head, inputs.root / "outer" / inputs.head.name)
        inputs.head = inputs.root / "outer" / inputs.head.name
        os.chmod(inputs.root / "outer", 0o700)
        return inputs.open(inputs.root / "outer", os.O_RDONLY | os.O_DIRECTORY)
    if label == "under-lock-root":
        from keri.app.keeping import Keeper
        from keri.cli.common.runtime import installation_lock_root
        root = installation_lock_root(Keeper)
        os.makedirs(root, mode=0o700, exist_ok=True)
        target = os.path.join(root, "w133cap-" + os.path.basename(str(inputs.root)))
        os.mkdir(target, 0o700)
        inputs.extra_dirs = [target]
        return inputs.open(target, os.O_RDONLY | os.O_DIRECTORY)
    raise AssertionError(label)


@pytest.mark.parametrize("path", [nco.PROVISION_PATH, nco.REGISTRAR_REVISE_PATH])
@pytest.mark.parametrize("label", ["mode-0750", "mode-0755", "mode-0500", "regular-file", "closed", "under-head",
                                   "contains-head", "under-lock-root"])
def test_f1_unsafe_capture_directories_are_exit_4(capsys, fake, inputs, path, label):
    capture = _capture_case(inputs, path, label)
    try:
        argv, _, _ = setup_bulk(inputs, path, "registrar", capture=capture)
        passcode_fd = int(argv[argv.index("--passcode-fd") + 1])
        error = _refused_before_consuming(capsys, fake, argv, passcode_fd)
        assert "0700" in error["suggested_action"]
    finally:
        for target in getattr(inputs, "extra_dirs", ()):
            os.rmdir(target)


def test_f1_a_capture_directory_sharing_a_descriptor_or_holding_an_input_is_exit_4(capsys, fake, inputs):
    doc = bulk_manifest("provision", "registrar")
    # the same descriptor number as the manifest
    manifest_fd = inputs.manifest(doc)
    argv = base.argv_for(nco.PROVISION_PATH, inputs.head, fd=manifest_fd, role="registrar", capture=manifest_fd)
    passcode_fd = inputs.passcode_pipe()
    argv += ["--yes", "--passcode-fd", str(passcode_fd)]
    _refused_before_consuming(capsys, fake, argv, passcode_fd, argument=None)
    # the manifest is a file inside D
    capture = inputs.capture(name="holds")
    inside = inputs.capture_dir / "m.json"
    inside.write_bytes(nco.canonical_bytes(doc))
    os.chmod(inside, 0o600)
    fd = inputs.open(inside)
    passcode_fd = inputs.passcode_pipe()
    argv = base.argv_for(nco.PROVISION_PATH, inputs.head, fd=fd, role="registrar", capture=capture)
    _refused_before_consuming(capsys, fake, argv + ["--yes", "--passcode-fd", str(passcode_fd)], passcode_fd)
    # ... or deeper, under a subdirectory of D
    capture = inputs.capture(name="deeper")
    sub = inputs.capture_dir / "sub"
    sub.mkdir(mode=0o700)
    deep = sub / "m.json"
    deep.write_bytes(nco.canonical_bytes(doc))
    os.chmod(deep, 0o600)
    fd = inputs.open(deep)
    passcode_fd = inputs.passcode_pipe()
    argv = base.argv_for(nco.PROVISION_PATH, inputs.head, fd=fd, role="registrar", capture=capture)
    _refused_before_consuming(capsys, fake, argv + ["--yes", "--passcode-fd", str(passcode_fd)], passcode_fd)
    # a passcode file inside D
    capture = inputs.capture(name="secret")
    secret = inputs.capture_dir / "p"
    secret.write_bytes((PASSCODE + "\n").encode())
    os.chmod(secret, 0o600)
    argv = base.argv_for(nco.PROVISION_PATH, inputs.head, fd=inputs.manifest(doc, name="m2.json"),
                         role="registrar", capture=capture)
    code, out, _ = base.main(capsys, argv + ["--yes", "--passcode-file", str(secret)])
    assert code == 4 and base.record(out)["error"]["details"]["argument"] == "--capture-fd" and fake.calls == []


def test_f1_a_capture_directory_changed_after_the_checks_is_never_handed_over(capsys, fake, inputs, monkeypatch):
    from contextlib import contextmanager
    real_hold = nco.hold_inputs

    @contextmanager
    def hold_then_chmod(request):
        with real_hold(request) as held:
            os.chmod(inputs.capture_dir, 0o755)                # D changes after every check passed
            yield held
    monkeypatch.setattr(nco, "hold_inputs", hold_then_chmod)
    argv, _, _ = setup_bulk(inputs, nco.REGISTRAR_REVISE_PATH, "registrar")
    code, out, err = base.main(capsys, argv)
    error = base.record(out)["error"]
    assert code == 4 and error["details"]["argument"] == "--capture-fd" and fake.calls == [] and err == ""


def test_f1_the_borrowed_capture_descriptor_keeps_its_position_and_d_is_unchanged(capsys, fake, inputs):
    argv, _, capture = setup_bulk(inputs, nco.PROVISION_PATH, "registrar")
    names = sorted(os.listdir(inputs.capture_dir))
    st = os.stat(inputs.capture_dir)
    before = os.lseek(capture, 0, os.SEEK_CUR)
    code, _, _ = base.main(capsys, argv)
    assert code == 0 and names == ["b:0000000000000001", "manifest-0000000000000001.json"]
    assert os.lseek(capture, 0, os.SEEK_CUR) == before          # the adapter walks its own descriptors
    after = os.stat(inputs.capture_dir)
    assert sorted(os.listdir(inputs.capture_dir)) == names      # nothing written under D
    assert (after.st_mode, after.st_mtime_ns, after.st_nlink) == (st.st_mode, st.st_mtime_ns, st.st_nlink)


def test_f1_bulk_manifest_refusals_are_usage_2_and_leak_nothing(capsys, fake, inputs):
    cases = [bulk_manifest("provision", "observer"), bulk_manifest("provision", "registrar", aid=aid("OTHER")),
             bulk_manifest("provision", "registrar", peers=[peer("O2", 5702), peer("O1", 5701, LEAK)]),
             {"schema_version": "1", "operation": "provision", "role": "witness", "aid": AID}]
    for index, doc in enumerate(cases):
        fd = inputs.manifest(doc, name=f"m{index}.json")
        argv, _, _ = setup_bulk(inputs, nco.PROVISION_PATH, "registrar", manifest_fd=fd,
                                capture=inputs.capture(name=f"capture{index}"))
        code, out, err = base.main(capsys, argv)
        error = base.record(out)["error"]
        assert code == 2 and error["code"] == "MANIFEST_INVALID" and fake.calls == [] and err == ""
        assert LEAK not in out and DIGEST not in out and EPOCH not in out


def test_f1_registrar_revise_without_its_capture_never_reads_an_input(capsys, fake, inputs):
    fd = inputs.manifest(bulk_manifest("registrar-revise", "registrar"))
    passcode_fd = inputs.passcode_pipe()
    argv = base.argv_for(nco.REGISTRAR_REVISE_PATH, inputs.head, fd=fd, capture_fd=None)
    code, out, err = base.main(capsys, argv + ["--yes", "--passcode-fd", str(passcode_fd)])
    assert code == 2 and base.record(out)["error"]["details"]["argument"] == "--capture-fd" and fake.calls == []
    assert os.read(passcode_fd, 4096) == (PASSCODE + "\n").encode()
    assert os.lseek(fd, 0, os.SEEK_CUR) == 0


# ---------------------------------------------------------------------------
# A subprocess with real inherited descriptors
# ---------------------------------------------------------------------------

_E2E_CHILD = r"""
import dataclasses, json, os, socket, sys, types
sys.path.insert(0, SRC)
""" + base._PIN + r"""
calls = {"socket": 0, "execute": 0, "capture": None}
class NoNetwork(socket.socket):
    def __init__(self, family=-1, *a, **k):        # hio's local AF_UNIX syslog socket stays allowed
        if family in (socket.AF_INET, socket.AF_INET6):
            calls["socket"] += 1
            raise OSError("no network")
        super().__init__(family, *a, **k)
def no_resolution(*a, **k):
    calls["socket"] += 1
    raise OSError("no network")
socket.socket = NoNetwork
socket.getaddrinfo = socket.create_connection = socket.gethostbyname = no_resolution
from keri.cli.services.types import Observation, ServiceOutcome
@dataclasses.dataclass(frozen=True, kw_only=True)
class CustodyRequest:
    operation: str
    role: str
    head_dir: str
    name: str
    base: str
    alias: str
    expected_aid: object
    http: object
    tcp: object
    manifest: object
    authorized: bool
AID = sys.argv[1]
def execute(request, *, passcode, budget, select_root, export, capture=None):
    calls["execute"] += 1
    passcode()
    if capture is not None:
        assert type(capture) is int and capture >= 3
        st = os.fstat(capture)
        calls["capture"] = [capture, oct(st.st_mode & 0o7777), sorted(os.listdir(capture))]
    return ServiceOutcome(value={"schema_version": "1", "operation": request.operation, "role": request.role,
                                 "aid": AID, "state": {"provision": "provisioned"}.get(request.operation, "revised")},
                          failure=None, observation=Observation(local="changed", network="not-started",
                                                                cleanup="complete", stage="execute", aid=None,
                                                                sn=None, said=None))
module = types.ModuleType("keri.cli.services.node_custody")
module.CustodyRequest, module.execute = CustodyRequest, execute
sys.modules["keri.cli.services.node_custody"] = module
import keri.cli.services
keri.cli.services.node_custody = module
from keri.cli.kli import main
rc = main(sys.argv[2:])
sys.stderr.write("W133CALLS " + json.dumps(calls) + "\n")
sys.exit(rc)
"""


@pytest.mark.parametrize("path", [nco.PROVISION_PATH, nco.REGISTRAR_REVISE_PATH])
def test_subprocess_registrar_with_a_real_inherited_capture_directory(tmp_path, path):
    made = Inputs(tmp_path)
    try:
        doc = bulk_manifest(nco.OPERATIONS[path], "registrar")
        manifest_fd = made.manifest(doc)
        capture = made.capture()
        passcode_fd = made.passcode_pipe()
        argv = base.argv_for(path, made.head, fd=manifest_fd, role="registrar" if path == nco.PROVISION_PATH else None,
                             capture=capture) + ["--yes", "--passcode-fd", str(passcode_fd), "--output", "json"]
        env = {k: v for k, v in os.environ.items() if not k.startswith("KLI_") and k != "DEBUG_KLI"}
        r = subprocess.run([sys.executable, "-I", "-c", "SRC = " + repr(base.SRC) + "\n" + _E2E_CHILD, AID] + argv,
                           capture_output=True, text=True, timeout=180, stdin=subprocess.DEVNULL, env=env,
                           pass_fds=(manifest_fd, capture, passcode_fd))
        lines = r.stdout.splitlines()
        assert r.returncode == 0 and len(lines) == 1, (r.returncode, r.stdout[-400:], r.stderr[-800:])
        assert json.loads(lines[0])["data"] == bulk_result(nco.OPERATIONS[path], "registrar")
        tail = [line for line in r.stderr.splitlines() if line.startswith("W133CALLS ")]
        assert len(tail) == 1 and r.stderr.strip() == tail[0]
        calls = json.loads(tail[0][len("W133CALLS "):])
        assert calls["execute"] == 1 and calls["socket"] == 0
        assert calls["capture"][1:] == ["0o700", ["b:0000000000000001", "manifest-0000000000000001.json"]]
        assert calls["capture"][0] != capture                   # the adapter's own duplicate
        assert PASSCODE not in r.stdout + r.stderr and LEAK not in r.stdout + r.stderr
    finally:
        made.close()


def test_subprocess_an_uninherited_capture_descriptor_is_exit_4(tmp_path):
    made = Inputs(tmp_path)
    try:
        manifest_fd = made.manifest(bulk_manifest("provision", "registrar"))
        capture = made.capture()
        passcode_fd = made.passcode_pipe()
        argv = base.argv_for(nco.PROVISION_PATH, made.head, fd=manifest_fd, role="registrar", capture=capture) + \
            ["--yes", "--passcode-fd", str(passcode_fd), "--output", "json"]
        env = {k: v for k, v in os.environ.items() if not k.startswith("KLI_") and k != "DEBUG_KLI"}
        r = subprocess.run([sys.executable, "-I", "-c", "SRC = " + repr(base.SRC) + "\n" + _E2E_CHILD, AID] + argv,
                           capture_output=True, text=True, timeout=180, stdin=subprocess.DEVNULL, env=env,
                           pass_fds=(manifest_fd, passcode_fd))
        assert r.returncode == 4, r.stdout[-400:]
        assert json.loads(r.stdout.splitlines()[0])["error"]["details"]["argument"] == "--capture-fd"
        assert '"execute": 0' in r.stderr
    finally:
        made.close()
