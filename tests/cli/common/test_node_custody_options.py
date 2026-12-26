# -*- encoding: utf-8 -*-
"""
W-128 (P8-P at keripy-wt-arch 6b7dd218, sections A, D and E): the CLI
custody options layer, without the entrypoint.

F0: the normative section D recipe, run twice, reproduces the packaged
documents byte for byte (length, SHA-256, one final LF). All six manifest
and nine result alternatives validate offline, each only on its own branch.
Every required key, enum, type, constant, extra field, branch order and
digest is mutated. F1 at this layer covers strict manifest JSON, the closed
input checks, descriptor drift, the enrollment export capability, the
terminal record and redacted reprs. Entry-point, descriptor and subprocess
vectors are in tests/cli/commands/test_node_custody.py.

W-133 (P8-CHO at keripy-wt-arch 8b64819a, section B) keeps every P8-P vector
here and adds only what the shared layer changed: init and provision pin the
ordered anyOf of both whole result documents, provision declares the TEL
effect, and init now accepts the registrar and observer roles. The bulk
documents and branches are in tests/cli/commands/test_node_bulk_custody.py.
"""
import base64
import copy
import hashlib
import json
import os
import stat
from types import MappingProxyType

import pytest

from keri.cli.common import catalog, dispatching, errors, node_custody_options as nco
from keri.cli.common.errors import KliError
from keri.cli.common.outputting import OutputMode, Renderer
from keri.cli.common.runtime import parse_runtime_flags
from keri.cli.services.types import Cancellation, ExecutionBudget, Observation, ServiceFailure, ServiceOutcome

# ---------------------------------------------------------------------------
# The normative recipe of P8-P section D, verbatim (keripy-wt-arch 6b7dd218,
# docs/decisions/work-packets/P8-P-offline-custody.md lines 320-378), with its
# print replaced by a return. It is executed only by this test.
# ---------------------------------------------------------------------------

RECIPE = '''
import hashlib, json
draft = "https://json-schema.org/draft/2020-12/schema"
def obj(**p):
    return dict(type="object", properties=p, required=sorted(p),
                additionalProperties=False)
def seq(item, lo, hi):
    return dict(type="array", items=item, minItems=lo, maxItems=hi,
                uniqueItems=True)
def token(n):
    return dict(type="string", minLength=n, maxLength=n,
                pattern="^[A-Za-z0-9_-]+$")
def const(x):
    return dict(const=x)
def doc(stem, branches):
    return {"$schema": draft, "$id": "urn:keri:kli:node-"+stem+":1",
            "anyOf": branches}
aid = token(44)
epoch = dict(type="string", minLength=32, maxLength=32, pattern="^[0-9a-f]+$")
port = dict(type="integer", minimum=1, maximum=65535)
frame = dict(type="string", minLength=2, maxLength=87382,
             pattern="^[A-Za-z0-9_-]+$")
topics = dict(enum=["/challenge","/credential","/delegate","/multisig",
                    "/receipt","/replay"])
grant = obj(recipient=aid, end_said=aid, senders=seq(aid,1,16),
            topics=seq(topics,1,6))
subject = obj(oid=aid, inception_said=aid,
              oobi=dict(type="string",minLength=1,maxLength=160),
              witnesses=seq(obj(aid=aid,port=port),1,4))
binding = obj(controller=aid,watcher=aid,watched=aid,port=port,grant_said=aid)
def base(op,role):
    return dict(schema_version=const("1"),operation=const(op),
                role=const(role),aid=aid)
def m(role, op="provision", **fields):
    return obj(**base(op,role), **fields)
roles = ["witness","mailbox","watcher"]
proof = seq(frame,1,1024)
manifest = doc("custody-manifest", [
    m("witness"),
    m("mailbox",grants=seq(grant,1,32),evidence=proof),
    m("watcher",controller=aid,grant_said=aid,subjects=seq(subject,1,8),
      evidence=proof),
    m("client","client-provision",bindings=seq(binding,1,32)),
    m("mailbox","mailbox-revise",expected_epoch=epoch,clear=seq(aid,0,32),
      grants=seq(grant,1,32),evidence=seq(frame,0,1024)),
    m("mailbox","mailbox-deny",expected_epoch=epoch,revoked=seq(aid,1,32))])
def result(op,role,state):
    return obj(**base(op,role),state=const(state))
output = doc("custody-result",
    [result("init",r,"pending") for r in roles] +
    [result("provision",r,"provisioned") for r in roles] +
    [result("client-provision","client","provisioned"),
     result("mailbox-revise","mailbox","revised"),
     result("mailbox-deny","mailbox","denied")])
OUT = {}
for name, schema in (("manifest",manifest),("result",output)):
    raw = (json.dumps(schema, sort_keys=True, ensure_ascii=False,
                      separators=(",",":"))+"\\n").encode("utf-8")
    OUT[name] = raw
'''

FROZEN = {"manifest": (5935, "caca043497e4f5b7b3fbc3118a10cdbb0e6f3283877794c96b08edbcb5457c22"),
          "result": (3078, "1654e062de664c65f68a2c041944218e48af4ec4a0988e3776452c13a96ed02e")}


def _recipe():
    namespace = {}
    exec(compile(RECIPE, "<P8-P section D recipe>", "exec"), namespace)
    return namespace["OUT"]


def _packaged(kind):
    from importlib import resources
    return resources.files(nco.SCHEMA_PACKAGE).joinpath(nco.SCHEMAS[kind][0]).read_bytes()


# ---------------------------------------------------------------------------
# Example documents: one valid instance of every alternative
# ---------------------------------------------------------------------------

def aid(tag):
    """A 44-character base64url token, distinct per tag (sorted by tag)."""
    return ("B" + tag + "A" * 44)[:44]


AID = aid("SVC")
EPOCH = "0123456789abcdef0123456789abcdef"
def frame(tag):
    return base64.urlsafe_b64encode(b"\x01signed-v2-frame-" + tag.encode()).rstrip(b"=").decode()


FRAME = frame("0")
_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
_SEVENTEEN = base64.urlsafe_b64encode(b"\x01" * 17).rstrip(b"=").decode()       # 23 characters, 2 spare bits
NONCANONICAL = _SEVENTEEN[:-1] + _ALPHABET[_ALPHABET.index(_SEVENTEEN[-1]) + 1]  # a spare bit set
GRANT = {"recipient": aid("R1"), "end_said": aid("E1"), "senders": [aid("S1"), aid("S2")],
         "topics": ["/challenge", "/credential"]}
SUBJECT = {"oid": aid("O1"), "inception_said": aid("I1"), "oobi": "label-one",
           "witnesses": [{"aid": aid("W2"), "port": 5642}, {"aid": aid("W1"), "port": 5641}]}
BINDING = {"controller": aid("C1"), "watcher": aid("W1"), "watched": aid("O1"), "port": 5650,
           "grant_said": aid("G1")}


def manifest(operation, role, **over):
    doc = {"schema_version": "1", "operation": operation, "role": role, "aid": AID}
    if (operation, role) == ("provision", "mailbox"):
        doc.update(grants=[copy.deepcopy(GRANT)], evidence=[FRAME])
    elif (operation, role) == ("provision", "watcher"):
        doc.update(controller=aid("C1"), grant_said=aid("G1"), subjects=[copy.deepcopy(SUBJECT)], evidence=[FRAME])
    elif operation == "client-provision":
        doc.update(bindings=[copy.deepcopy(BINDING)])
    elif operation == "mailbox-revise":
        doc.update(expected_epoch=EPOCH, clear=[], grants=[copy.deepcopy(GRANT)], evidence=[])
    elif operation == "mailbox-deny":
        doc.update(expected_epoch=EPOCH, revoked=[aid("R1")])
    doc.update(over)
    return doc


def result(operation, role):
    return {"schema_version": "1", "operation": operation, "role": role, "aid": AID,
            "state": nco.STATES[operation]}


def _spec(path):
    return catalog.describe(path)


@pytest.fixture(scope="module")
def schemas():
    return nco.load_schemas(_spec(nco.INIT_PATH))


# ---------------------------------------------------------------------------
# F0 · the frozen documents
# ---------------------------------------------------------------------------

def test_f0_recipe_run_twice_reproduces_the_packaged_bytes_exactly():
    first, second = _recipe(), _recipe()
    assert first == second
    for kind, (size, digest) in FROZEN.items():
        data = _packaged(kind)
        assert first[kind] == data
        assert len(data) == size and hashlib.sha256(data).hexdigest() == digest
        assert data.endswith(b"}\n") and not data.endswith(b"\n\n")
        assert nco.SCHEMAS[kind][2:] == (size, digest)


def test_f0_documents_have_their_ids_and_ordered_branches():
    manifest_doc, result_doc = nco.schema_document("manifest"), nco.schema_document("result")
    assert manifest_doc["$id"] == "urn:keri:kli:node-custody-manifest:1"
    assert result_doc["$id"] == "urn:keri:kli:node-custody-result:1"
    assert [(b["properties"]["operation"]["const"], b["properties"]["role"]["const"])
            for b in manifest_doc["anyOf"]] == list(nco.MANIFEST_BRANCHES)
    assert [(b["properties"]["operation"]["const"], b["properties"]["role"]["const"])
            for b in result_doc["anyOf"]] == list(nco.RESULT_BRANCHES)
    assert len(nco.MANIFEST_BRANCHES) == 6 and len(nco.RESULT_BRANCHES) == 9


def test_f0_private_documents_are_not_public_catalog_urns():
    assert not any("custody" in urn for urn in catalog.SCHEMA_URNS)
    for kind in ("manifest", "result"):
        with pytest.raises(KliError):
            catalog.validate_against(nco.SCHEMAS[kind][1], {})


@pytest.mark.parametrize("index,key", list(enumerate(nco.MANIFEST_BRANCHES)))
def test_f0_each_manifest_alternative_validates_only_on_its_own_branch(schemas, index, key):
    doc = manifest(*key)
    assert schemas.manifest.is_valid(doc)
    assert [v.is_valid(doc) for v in schemas.manifest_branches] == [i == index for i in range(6)]


@pytest.mark.parametrize("index,key", list(enumerate(nco.RESULT_BRANCHES)))
def test_f0_each_result_alternative_validates_only_on_its_own_branch(schemas, index, key):
    doc = result(*key)
    assert schemas.result.is_valid(doc)
    assert [v.is_valid(doc) for v in schemas.result_branches] == [i == index for i in range(9)]


def _mutations(doc):
    """(label, mutated) pairs: drop each required key, add an extra field,
    retype every value, and swap each constant for another branch's."""
    out = []
    for key in doc:
        out.append((f"drop {key}", {k: v for k, v in doc.items() if k != key}))
        retyped = dict(doc)
        retyped[key] = 7 if not isinstance(doc[key], int) or isinstance(doc[key], bool) else "7"
        out.append((f"type {key}", retyped))
    out.append(("extra field", {**doc, "extra": "x"}))
    out.append(("schema_version", {**doc, "schema_version": "2"}))
    out.append(("bool for string", {**doc, "aid": True}))
    out.append(("short aid", {**doc, "aid": doc["aid"][:-1]}))
    out.append(("aid alphabet", {**doc, "aid": doc["aid"][:-1] + "+"}))
    return out


@pytest.mark.parametrize("key", nco.MANIFEST_BRANCHES)
def test_f0_every_manifest_mutation_is_refused(schemas, key):
    for label, doc in _mutations(manifest(*key)):
        assert not schemas.manifest.is_valid(doc), label
    others = [k for k in nco.MANIFEST_BRANCHES if k != key]
    for operation, role in others:
        swapped = {**manifest(*key), "operation": operation, "role": role}
        assert not schemas.manifest_branches[nco.MANIFEST_BRANCHES.index(key)].is_valid(swapped)


def test_f0_manifest_member_enums_bounds_and_nested_closure_are_refused(schemas):
    cases = [
        manifest("provision", "mailbox", grants=[{**GRANT, "topics": ["/bogus"]}]),
        manifest("provision", "mailbox", grants=[{**GRANT, "extra": 1}]),
        manifest("provision", "mailbox", grants=[{k: v for k, v in GRANT.items() if k != "end_said"}]),
        manifest("provision", "mailbox", grants=[{**GRANT, "senders": []}]),
        manifest("provision", "mailbox", grants=[{**GRANT, "senders": [aid("S1"), aid("S1")]}]),
        manifest("provision", "mailbox", grants=[GRANT] * 2),
        manifest("provision", "mailbox", evidence=[]),
        manifest("provision", "mailbox", evidence=["A"]),
        manifest("provision", "mailbox", evidence=["AA=="]),
        manifest("provision", "watcher", subjects=[{**SUBJECT, "witnesses": []}]),
        manifest("provision", "watcher", subjects=[{**SUBJECT, "witnesses": [{"aid": aid("W1"), "port": 0}]}]),
        manifest("provision", "watcher", subjects=[{**SUBJECT, "witnesses": [{"aid": aid("W1"), "port": 65536}]}]),
        manifest("provision", "watcher", subjects=[{**SUBJECT, "witnesses": [{"aid": aid("W1"), "port": True}]}]),
        manifest("provision", "watcher", subjects=[{**SUBJECT, "oobi": ""}]),
        manifest("provision", "watcher", subjects=[{**SUBJECT, "oobi": "x" * 161}]),
        manifest("provision", "watcher", subjects=[SUBJECT] * 9),
        manifest("client-provision", "client", bindings=[{**BINDING, "port": "5650"}]),
        manifest("client-provision", "client", bindings=[]),
        manifest("mailbox-revise", "mailbox", expected_epoch=EPOCH.upper()),
        manifest("mailbox-revise", "mailbox", expected_epoch=EPOCH[:-1]),
        manifest("mailbox-deny", "mailbox", revoked=[]),
    ]
    for doc in cases:
        assert not schemas.manifest.is_valid(doc), doc


@pytest.mark.parametrize("key", nco.RESULT_BRANCHES)
def test_f0_every_result_mutation_is_refused(schemas, key):
    for label, doc in _mutations(result(*key)):
        assert not schemas.result.is_valid(doc), label
    assert not schemas.result.is_valid({**result(*key), "state": "applied"})


def test_f0_a_drifted_digest_length_or_id_fails_closed(monkeypatch):
    name, urn, size, digest = nco.SCHEMAS["result"]
    for entry in ((name, urn, size, "0" * 64), (name, urn, size + 1, digest), (name, urn + "x", size, digest),
                  ("node-custody-result-v2.schema.json", urn, size, digest)):
        monkeypatch.setattr(nco, "SCHEMAS", MappingProxyType({**nco.SCHEMAS, "result": entry}))
        with pytest.raises(KliError) as info:
            nco.load_schemas(_spec(nco.INIT_PATH))
        assert info.value.code == "INTERNAL_ERROR"


def test_f0_swapped_branches_fail_closed_even_when_the_descriptor_agrees(monkeypatch):
    real = nco.schema_document

    def swapped(kind):
        doc = real(kind)
        doc["anyOf"][0], doc["anyOf"][1] = doc["anyOf"][1], doc["anyOf"][0]
        return doc

    monkeypatch.setattr(nco, "schema_document", swapped)
    spec = {**_spec(nco.INIT_PATH), "result_schema": nco.result_document(nco.INIT_PATH)}    # it agrees
    with pytest.raises(KliError) as info:
        nco.load_schemas(spec)
    assert info.value.code == "INTERNAL_ERROR"


def test_f0_the_descriptor_result_schema_must_be_the_whole_document():
    result_doc = nco.schema_document("result")
    deny = nco.MAILBOX_DENY_PATH
    assert nco.load_schemas({**_spec(deny), "result_schema": result_doc})
    for drift in ({**result_doc, "anyOf": result_doc["anyOf"][:-1]}, result_doc["anyOf"][0],
                  {"$ref": result_doc["$id"]}, None, {"anyOf": [result_doc, nco.schema_document("bulk-result")]}):
        with pytest.raises(KliError):
            nco.load_schemas({**_spec(deny), "result_schema": drift})
    # W-133: init and provision pin exactly the ordered anyOf of both whole documents
    for drift in (result_doc, {**result_doc, "anyOf": result_doc["anyOf"][:-1]}, None,
                  {"anyOf": [nco.schema_document("bulk-result"), result_doc]}):
        with pytest.raises(KliError):
            nco.load_schemas({**_spec(nco.INIT_PATH), "result_schema": drift})
    with pytest.raises(KliError):
        nco.load_schemas({**_spec(nco.INIT_PATH), "item_schema": result_doc})


def test_f0_documents_hold_no_reference_to_resolve(schemas):
    for validator in (schemas.manifest, schemas.result) + schemas.manifest_branches + schemas.result_branches:
        assert "$ref" not in json.dumps(validator.schema) and "$dynamicRef" not in json.dumps(validator.schema)


# ---------------------------------------------------------------------------
# The closed descriptor contract and drift
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("path", nco.CUSTODY_PATHS)
def test_e_installed_descriptor_is_the_adapter_contract(path):
    spec = _spec(path)
    nco.check_descriptor(path, spec)
    expected = nco.contract(path)
    assert {k: v for k, v in spec.items() if k not in ("summary", "result_schema")} == \
           {k: v for k, v in expected.items() if k != "result_schema"}
    assert spec["result_schema"] == nco.result_document(path)
    if path in nco.ROLE_PATHS:                       # W-133: the ordered anyOf of both whole documents
        assert spec["result_schema"] == {"anyOf": [nco.schema_document("result"),
                                                   nco.schema_document("bulk-result")]}
    elif path in nco.BULK_PATHS:
        assert spec["result_schema"] == nco.schema_document("bulk-result")
    else:
        assert spec["result_schema"] == nco.schema_document("result")
    assert [p["name"] for p in spec["parameters"]] == list(nco.parameter_names(path))
    assert all(p["env"] == [] and p["secret"] is False and len(p["flags"]) == 1 for p in spec["parameters"])
    assert spec["formats"] == ["human", "json"] and spec["features"] == ["--yes"]
    assert spec["exit_codes"] == [0, 1, 2, 3, 4, 5, 6, 7, 8, 130]
    assert spec["protocol_versions"] == {"reads": ["2.0"], "emits": ["2.0"] if path == nco.INIT_PATH else []}
    assert "offline" in spec["summary"].lower() and "refused" in spec["summary"]


def test_e_effect_classes_follow_the_packet_table():
    kel = ("kel-irreversible", ["read", "local-write", "kel-irreversible"])
    tel = ("kel-irreversible", ["read", "local-write", "kel-irreversible", "tel-irreversible"])     # W-133
    local = ("local-write", ["read", "local-write"])
    assert {p: (_spec(p)["mutability"], _spec(p)["effects"]) for p in nco.CUSTODY_PATHS} == {
        nco.INIT_PATH: kel, nco.PROVISION_PATH: tel, nco.CLIENT_PROVISION_PATH: local,
        nco.MAILBOX_REVISE_PATH: kel, nco.MAILBOX_DENY_PATH: local,
        nco.REGISTRAR_REVISE_PATH: tel, nco.OBSERVER_REVISE_PATH: kel}


def test_e_input_schemas_require_every_applicable_field():
    assert _spec(nco.INIT_PATH)["input_schema"]["required"] == ["head_dir", "name", "base", "alias", "role", "http",
                                                                "enrollment_fd"]
    assert _spec(nco.PROVISION_PATH)["input_schema"]["required"] == ["head_dir", "name", "base", "alias", "role",
                                                                     "expected_aid", "manifest_fd"]
    for path in (nco.CLIENT_PROVISION_PATH, nco.MAILBOX_REVISE_PATH, nco.MAILBOX_DENY_PATH):
        assert _spec(path)["input_schema"]["required"] == ["head_dir", "name", "base", "alias", "expected_aid",
                                                           "manifest_fd"]
        assert "role" not in _spec(path)["input_schema"]["properties"]


@pytest.mark.parametrize("field,value", [
    ("summary", ""), ("summary", "   "), ("mutability", "local-write"), ("effects", ["read", "local-write"]),
    ("formats", ["human", "json", "ndjson"]), ("features", []), ("exit_codes", [0, 1, 2]),
    ("protocol_versions", {"reads": ["2.0"], "emits": []}), ("item_schema", {}), ("status", "legacy"),
    ("command", "kli node init2"), ("contract_version", "2")])
def test_e_any_drifted_descriptor_field_fails_closed(field, value):
    spec = copy.deepcopy(_spec(nco.INIT_PATH))
    spec[field] = value
    with pytest.raises(KliError) as info:
        nco.check_descriptor(nco.INIT_PATH, spec)
    assert info.value.code == "CATALOG_INVALID"


def test_e_loosened_input_or_parameters_fail_closed():
    base = _spec(nco.PROVISION_PATH)
    drifts = []
    spec = copy.deepcopy(base)
    spec["input_schema"]["required"].remove("manifest_fd")
    drifts.append(spec)
    spec = copy.deepcopy(base)
    spec["input_schema"]["properties"]["expected_aid"]["maxLength"] = 256
    drifts.append(spec)
    spec = copy.deepcopy(base)
    spec["input_schema"]["additionalProperties"] = True
    drifts.append(spec)
    spec = copy.deepcopy(base)
    spec["parameters"][0]["env"] = ["KLI_W128"]
    drifts.append(spec)
    spec = copy.deepcopy(base)
    spec["parameters"].reverse()
    drifts.append(spec)
    spec = copy.deepcopy(base)
    spec["extra"] = 1
    drifts.append(spec)
    for spec in drifts:
        with pytest.raises(KliError):
            nco.check_descriptor(nco.PROVISION_PATH, spec)


# ---------------------------------------------------------------------------
# Admission (input-free): order, syntax and the closed input checks
# ---------------------------------------------------------------------------

HEAD = "/srv/w128/heads/r1"


def argv_for(path, **over):
    values = {"head_dir": HEAD, "name": "svc", "base": "", "alias": "box"}
    if path == nco.INIT_PATH:
        values.update(role="witness", http="5631", tcp="5632", enrollment_fd="9")
    elif path == nco.PROVISION_PATH:
        values.update(role="witness", expected_aid=AID, manifest_fd="9")
    else:
        values.update(expected_aid=AID, manifest_fd="9")
    if path == nco.REGISTRAR_REVISE_PATH:
        values.update(capture_fd="10")
    values.update(over)
    argv = list(path)
    for name, value in values.items():
        if value is None:
            continue
        argv += ["--" + name.replace("_", "-")] + ([] if value is True else [value])
    return argv


def admitted(argv, env=None):
    flags, error = parse_runtime_flags(argv, env or {}, raising=False)
    if error is not None:
        raise error
    lexed = catalog.lex(list(flags.argv))
    prepared = dispatching.prepare(lexed, OutputMode.JSON)
    return nco.admit(prepared, flags, env or {})


GOOD = ["--yes", "--passcode-fd", "7"]


@pytest.mark.parametrize("path", nco.CUSTODY_PATHS)
def test_a_admission_types_the_request_and_holds_no_secret(path):
    request = admitted(argv_for(path) + GOOD)
    assert request.operation == nco.OPERATIONS[path] and request.path == path
    assert request.role == ("witness" if path in nco.ROLE_PATHS else nco.FIXED_ROLES[path])
    assert request.passcode_source == "passcode-fd" and request.passcode_value == 7
    if path == nco.INIT_PATH:
        assert (request.http, request.tcp, request.enrollment_fd, request.expected_aid) == (5631, 5632, 9, None)
    else:
        assert (request.http, request.tcp, request.manifest_fd, request.expected_aid) == (None, None, 9, AID)
    assert request.capture_fd == (10 if path == nco.REGISTRAR_REVISE_PATH else None)
    assert repr(request) == "CustodyInvocation(<redacted>)" and str(request) == repr(request)


def _usage(argv, env=None):
    with pytest.raises(KliError) as info:
        admitted(argv, env)
    return info.value


@pytest.mark.parametrize("extra,argument", [
    (["--once"], "--once"), (["--timeout", "5"], "--timeout"), (["--lock-timeout", "1"], "--lock-timeout"),
    (["--salt-file", "/s"], "--salt-file"), (["--seed-fd", "5"], "--seed-fd"), (["--new-file", "/n"], "--new-file"),
    (["--passcode-file", "/p"], "--passcode-fd"), (["--non-interactive", "--non-interactive"], "--non-interactive"),
    (["--name", "again"], "--name"), (["--yes", "--yes"], "--yes")])
@pytest.mark.parametrize("consent", [True, False])
def test_a_s1_controls_are_usage_2_with_or_without_consent(extra, argument, consent):
    base = argv_for(nco.MAILBOX_DENY_PATH) + ["--passcode-fd", "7"] + (["--yes"] if consent else [])
    error = _usage(base + extra)
    assert error.category is errors.Category.USAGE and error.exit_code == 2
    assert error.argument == argument


@pytest.mark.parametrize("name", ["KLI_TIMEOUT", "KLI_NODE", "KLI_HEAD_DIR", "KLI_KEYSTORE_PASSCODE", "KLI_SALT",
                                  "KLI_SEED", "KLI_KEYSTORE_NEW_PASSCODE"])
def test_a_ambient_selections_are_refused_even_when_empty(name):
    value = "5" if name == "KLI_TIMEOUT" else ""
    error = _usage(argv_for(nco.INIT_PATH) + GOOD, {name: value})
    assert error.exit_code == 2 and error.argument == name
    if name == "KLI_TIMEOUT":                       # an unparsable value is refused earlier, still usage 2
        assert _usage(argv_for(nco.INIT_PATH) + GOOD, {name: ""}).exit_code == 2


def test_a_ambient_names_come_from_their_single_sources():
    from keri.cli.common.runtime import TIMEOUT_ENV
    from keri.cli.common.secrets import SLOTS
    names = set(nco.ambient_names())
    assert TIMEOUT_ENV in names and {s["env"] for s in SLOTS.values()} <= names
    online = {e for p in catalog.NODE_SERVICE_PATHS for q in catalog.describe(p)["parameters"] for e in q["env"]}
    assert online and online <= names
    assert len(names) == len(nco.ambient_names())


@pytest.mark.parametrize("path,over,argument", [
    (nco.INIT_PATH, {"http": "0"}, "--http"), (nco.INIT_PATH, {"http": "65536"}, "--http"),
    (nco.INIT_PATH, {"http": "0563"}, "--http"), (nco.INIT_PATH, {"http": "+5631"}, "--http"),
    (nco.INIT_PATH, {"tcp": "5631"}, "--tcp"), (nco.INIT_PATH, {"tcp": None}, "--tcp"),
    (nco.INIT_PATH, {"no_tcp": True}, "--no-tcp"), (nco.INIT_PATH, {"role": "mailbox"}, "--tcp"),
    (nco.INIT_PATH, {"role": "watcher"}, "--tcp"), (nco.INIT_PATH, {"role": "client", "tcp": None, "no_tcp": True},
                                                     "--role"),
    (nco.INIT_PATH, {"role": "registrar"}, "--tcp"), (nco.INIT_PATH, {"role": "observer"}, "--tcp"),
    (nco.INIT_PATH, {"enrollment_fd": "2"}, "--enrollment-fd"), (nco.INIT_PATH, {"enrollment_fd": "09"},
                                                                 "--enrollment-fd"),
    (nco.INIT_PATH, {"enrollment_fd": "2147483648"}, "--enrollment-fd"), (nco.INIT_PATH, {"enrollment_fd": " 9"},
                                                                         "--enrollment-fd"),
    (nco.PROVISION_PATH, {"expected_aid": AID[:-1]}, "--expected-aid"),
    (nco.PROVISION_PATH, {"expected_aid": AID[:-1] + "="}, "--expected-aid"),
    (nco.PROVISION_PATH, {"manifest_fd": "-3"}, "--manifest-fd"),
    (nco.PROVISION_PATH, {"role": "client"}, "--role"),
    (nco.MAILBOX_DENY_PATH, {"head_dir": "relative/r"}, "--head-dir"),
    (nco.MAILBOX_DENY_PATH, {"head_dir": "/srv/../r"}, "--head-dir"),
    (nco.MAILBOX_DENY_PATH, {"head_dir": "/srv/r/"}, "--head-dir"),
    (nco.MAILBOX_DENY_PATH, {"head_dir": "/srv/~r"}, "--head-dir"),
    (nco.MAILBOX_DENY_PATH, {"name": "../x"}, "--name"), (nco.MAILBOX_DENY_PATH, {"base": ".b"}, "--base"),
    (nco.MAILBOX_DENY_PATH, {"alias": "a/b"}, "--alias"), (nco.MAILBOX_DENY_PATH, {"alias": None}, "--alias"),
    (nco.MAILBOX_DENY_PATH, {"manifest_fd": None}, "--manifest-fd")])
@pytest.mark.parametrize("consent", [True, False])
def test_a_syntax_is_usage_2_naming_the_flag_before_consent(path, over, argument, consent):
    argv = argv_for(path, **over) + ["--passcode-fd", "7"] + (["--yes"] if consent else [])
    error = _usage(argv)
    assert error.exit_code == 2 and error.argument == argument


@pytest.mark.parametrize("raw", ["0", "1", "2", "07", "+7", "7.0", "x", "", "2147483648"])
def test_a_passcode_descriptor_syntax_is_usage_2(raw):
    error = _usage(argv_for(nco.INIT_PATH) + ["--yes", "--passcode-fd", raw])
    assert error.exit_code == 2 and error.argument == "--passcode-fd"


@pytest.mark.parametrize("raw", ["-", ""])
def test_a_passcode_file_may_not_be_stdin_or_empty(raw):
    error = _usage(argv_for(nco.INIT_PATH) + ["--yes", "--passcode-file", raw])
    assert error.exit_code == 2


def test_a_consent_then_passcode_source_are_exit_8_after_every_usage_check():
    error = _usage(argv_for(nco.INIT_PATH) + ["--passcode-fd", "7"])
    assert (error.code, error.exit_code, error.argument) == ("CONFIRMATION_REQUIRED", 8, "--yes")
    error = _usage(argv_for(nco.INIT_PATH) + ["--yes"])
    assert (error.code, error.exit_code) == ("INPUT_REQUIRED", 8)
    error = _usage(argv_for(nco.INIT_PATH, http="0"))               # syntax first, even without consent
    assert error.exit_code == 2


def test_a_a_forged_or_foreign_descriptor_is_internal():
    flags = parse_runtime_flags(argv_for(nco.INIT_PATH) + GOOD, {})
    prepared = dispatching.prepare(catalog.lex(list(flags.argv)), OutputMode.JSON)
    for forged in (dataclass_replace(prepared, path=("node", "run")),
                   dataclass_replace(prepared, spec={**prepared.spec, "summary": "forged"})):
        with pytest.raises(KliError) as info:
            nco.admit(forged, flags, {})
        assert info.value.category is errors.Category.INTERNAL


def dataclass_replace(obj, **changes):
    import dataclasses
    return dataclasses.replace(obj, **changes)


def test_a_typed_library_input_has_the_same_closed_checks():
    good = {"head_dir": HEAD, "name": "svc", "base": "", "alias": "box", "role": "witness", "http": "5631",
            "no_tcp": True, "enrollment_fd": 9, "yes": True}
    assert nco.check_input(nco.INIT_PATH, dict(good)) == good
    for bad in ({**good, "enrollment_fd": "9"}, {**good, "enrollment_fd": True}, {**good, "extra": 1},
                {**good, "no_tcp": False}, {**good, "tcp": "5632"}, {**good, "http": 5631},
                {k: v for k, v in good.items() if k != "alias"}, {**good, "head_dir": "/a//b"}):
        with pytest.raises(KliError) as info:
            nco.check_input(nco.INIT_PATH, bad)
        assert info.value.exit_code == 2


# ---------------------------------------------------------------------------
# F1 at this layer: strict manifest JSON
# ---------------------------------------------------------------------------

def canon(doc):
    return nco.canonical_bytes(doc)


@pytest.mark.parametrize("data", [
    b"\xef\xbb\xbf" + canon({"a": 1}), b' {"a":1}', b'{"a":1} ', b'{"a":1}\n\n', b'{"a":1}x', b'{"a":1}{}',
    b'{"a":1,"a":2}', b'{"a":{"b":1,"b":1}}', b'{"a":1.0}', b'{"a":1e3}', b'{"a":NaN}', b'{"a":Infinity}',
    b'{"a":-1}', b'{"a":9223372036854775808}', b'{"a":' + b"9" * 4000 + b"}", b'{"a":"\\ud800"}',
    b'{"\\udfff":1}', b"\xff", b"[]", b'"x"', b"", b"\n", b'{"a":' + b"[" * 12 + b"]" * 12 + b"}"])
def test_f1_strict_json_refuses(data):
    with pytest.raises(nco._Reject):
        nco.strict_json(data, limit=nco.MANIFEST_MAX)


def test_f1_strict_json_accepts_canonical_text_with_an_optional_final_lf_and_bounds():
    doc = {"a": [1, 2, {"b": "\u00e9"}], "c": 9223372036854775807}
    assert nco.strict_json(canon(doc), limit=nco.MANIFEST_MAX) == doc
    assert nco.strict_json(canon(doc)[:-1], limit=nco.MANIFEST_MAX) == doc
    deep = b'{"a":' + b"[" * 11 + b"]" * 11 + b"}"
    assert nco.strict_json(deep, limit=nco.MANIFEST_MAX)
    many = {"a": [0] * 65534}
    assert nco.strict_json(canon(many), limit=nco.MANIFEST_MAX)          # 65536 values with the object and list
    with pytest.raises(nco._Reject):
        nco.strict_json(canon({"a": [0] * 65535}), limit=nco.MANIFEST_MAX)
    with pytest.raises(nco._Reject):
        nco.strict_json(canon(doc), limit=len(canon(doc)) - 1)


def test_f1_depth_scan_ignores_brackets_inside_strings():
    assert nco._depth_ok('{"a":"[[[[[[[[[[[[[[[[[[[[\\"[[[[["}', 12)
    assert not nco._depth_ok("[" * 13, 12)


def request_for(path, **over):
    fields = dict(path=path, parsed=MappingProxyType({}), operation=nco.OPERATIONS[path],
                  role="witness" if path in nco.ROLE_PATHS else nco.FIXED_ROLES[path], head_dir=HEAD, name="svc",
                  base="", alias="box", expected_aid=None if path == nco.INIT_PATH else AID,
                  http=5631 if path == nco.INIT_PATH else None, tcp=None,
                  manifest_fd=None if path == nco.INIT_PATH else 9,
                  enrollment_fd=9 if path == nco.INIT_PATH else None, capture_fd=None,
                  passcode_source="passcode-fd", passcode_value=7)
    fields.update(over)
    return nco.CustodyInvocation(**fields)


PATH_FOR = {("provision", "witness"): nco.PROVISION_PATH, ("provision", "mailbox"): nco.PROVISION_PATH,
            ("provision", "watcher"): nco.PROVISION_PATH, ("client-provision", "client"): nco.CLIENT_PROVISION_PATH,
            ("mailbox-revise", "mailbox"): nco.MAILBOX_REVISE_PATH, ("mailbox-deny", "mailbox"): nco.MAILBOX_DENY_PATH}


@pytest.mark.parametrize("key", nco.MANIFEST_BRANCHES)
def test_f1_check_manifest_returns_the_canonical_bytes_of_the_requested_branch(schemas, key):
    request = request_for(PATH_FOR[key], role=key[1])
    assert nco.check_manifest(manifest(*key), request, schemas) == canon(manifest(*key))


def test_f1_check_manifest_refuses_another_branch_role_or_aid(schemas):
    request = request_for(nco.PROVISION_PATH, role="mailbox")
    for doc in (manifest("provision", "witness"), manifest("provision", "watcher"),
                manifest("provision", "mailbox", aid=aid("OTHER")), manifest("mailbox-revise", "mailbox")):
        with pytest.raises(KliError) as info:
            nco.check_manifest(doc, request, schemas)
        assert (info.value.code, info.value.exit_code, info.value.argument) == ("MANIFEST_INVALID", 2,
                                                                                "--manifest-fd")


def test_f1_lists_must_be_sorted_and_unique_but_witness_and_evidence_order_are_kept(schemas):
    mailbox = request_for(nco.PROVISION_PATH, role="mailbox")
    two = [{**GRANT, "recipient": aid("R2")}, copy.deepcopy(GRANT)]
    refused = [
        (mailbox, manifest("provision", "mailbox", grants=two)),
        (mailbox, manifest("provision", "mailbox", grants=[{**GRANT, "senders": [aid("S2"), aid("S1")]}])),
        (mailbox, manifest("provision", "mailbox", grants=[{**GRANT, "topics": ["/credential", "/challenge"]}])),
        (request_for(nco.MAILBOX_REVISE_PATH), manifest("mailbox-revise", "mailbox", clear=[aid("R2"), aid("R1")])),
        (request_for(nco.MAILBOX_DENY_PATH), manifest("mailbox-deny", "mailbox", revoked=[aid("R2"), aid("R1")])),
        (request_for(nco.PROVISION_PATH, role="watcher"),
         manifest("provision", "watcher", subjects=[{**SUBJECT, "oid": aid("O2")}, copy.deepcopy(SUBJECT)])),
        (request_for(nco.CLIENT_PROVISION_PATH),
         manifest("client-provision", "client", bindings=[{**BINDING, "watched": aid("O2")}, copy.deepcopy(BINDING)])),
    ]
    for request, doc in refused:
        with pytest.raises(KliError):
            nco.check_manifest(doc, request, schemas)
    kept = manifest("provision", "watcher", evidence=[FRAME + "B", FRAME])      # dependency order, not sorted
    assert SUBJECT["witnesses"][0]["aid"] > SUBJECT["witnesses"][1]["aid"]   # inception order, not sorted
    assert nco.check_manifest(kept, request_for(nco.PROVISION_PATH, role="watcher"), schemas) == canon(kept)


# ---------------------------------------------------------------------------
# The init-only enrollment export capability
# ---------------------------------------------------------------------------

def enrollment(role="witness", frames=3, **over):
    doc = {"schema_version": "1", "role": role, "aid": AID, "evidence": [frame(c) for c in "abcd"[:frames]]}
    doc.update(over)
    return canon(doc)


def test_e_enrollment_document_checks():
    assert nco.check_enrollment(enrollment(), "witness") == AID
    assert nco.check_enrollment(enrollment(frames=4), "witness") == AID
    big = base64.urlsafe_b64encode(b"\x01" * 65537).rstrip(b"=").decode()
    for bad in (enrollment(frames=2), enrollment(evidence=[frame(c) for c in "abcde"]), enrollment(role="mailbox"), enrollment()[:-1],
                enrollment() + b"\n", enrollment().replace(b",", b", ", 1), enrollment(path="/x"),
                enrollment(evidence=["A", frame("a"), frame("b")]),
                enrollment(evidence=["AB==", frame("a"), frame("b")]),
                enrollment(evidence=[NONCANONICAL, frame("b"), frame("c")]),
                enrollment(evidence=[big, frame("a"), frame("b")]), enrollment(aid=AID[:-1]),
                enrollment(schema_version="2"), "text", b"x" * (nco.ENROLLMENT_MAX + 1)):
        with pytest.raises(KliError):
            nco.check_enrollment(bad, "witness")


class _Held:
    def __init__(self, fd):
        self.inputs = {"--enrollment-fd": (fd, False, nco._snapshot(os.fstat(fd)))}

    fd = nco.Held.fd
    recheck = nco.Held.recheck


def _destination(tmp_path, name="e.json", flags=os.O_WRONLY):
    path = tmp_path / name
    path.write_bytes(b"")
    os.chmod(path, 0o600)
    fd = os.open(path, flags)
    return path, fd


def test_e_sink_writes_everything_fsyncs_and_records_the_aid(tmp_path):
    path, fd = _destination(tmp_path)
    try:
        sink = nco.EnrollmentSink(_Held(fd), "witness")
        document = enrollment()
        sink(document)
        assert path.read_bytes() == document and sink.aid == AID and not sink.uncertain
        with pytest.raises(KliError):
            sink(document)                                    # one call only
        assert sink.uncertain
        assert repr(sink) == "EnrollmentSink(<redacted>)"
    finally:
        os.close(fd)


def test_e_sink_refuses_a_changed_destination_and_reports_a_short_write(tmp_path, monkeypatch):
    path, fd = _destination(tmp_path)
    try:
        held = _Held(fd)
        os.write(fd, b"x")                                    # the destination changed after the check
        sink = nco.EnrollmentSink(held, "witness")
        with pytest.raises(KliError):
            sink(enrollment())
        assert sink.aid is None
    finally:
        os.close(fd)
    path2, fd2 = _destination(tmp_path, "e2.json")
    try:
        sink = nco.EnrollmentSink(_Held(fd2), "witness")
        with monkeypatch.context() as patch:
            patch.setattr(nco.os, "write", lambda fd, data: 0)
            with pytest.raises(OSError):
                sink(enrollment())
        assert sink.uncertain and sink.aid is None
    finally:
        os.close(fd2)


def test_e_sink_refuses_a_bad_document_before_writing(tmp_path):
    path, fd = _destination(tmp_path)
    try:
        sink = nco.EnrollmentSink(_Held(fd), "witness")
        with pytest.raises(KliError):
            sink(enrollment(role="watcher"))
        assert path.read_bytes() == b"" and not sink.uncertain
    finally:
        os.close(fd)


# ---------------------------------------------------------------------------
# The terminal record
# ---------------------------------------------------------------------------

class _Unchanged:
    def __init__(self, ok=True):
        self.ok = ok

    def unchanged(self):
        return self.ok


class _Sink:
    def __init__(self, aid_=AID, uncertain=False):
        self.aid, self.uncertain = aid_, uncertain


OBS_CHANGED = Observation(local="changed", network="not-started", cleanup="complete", stage="execute", aid=None,
                          sn=None, said=None)
OBS_UNCHANGED = Observation(local="unchanged", network="not-started", cleanup="complete", stage="bootstrap",
                            aid=None, sn=None, said=None)


def _finish(capsys, outcome, *, path=nco.MAILBOX_DENY_PATH, held=None, sink=None, mode=OutputMode.JSON, **over):
    schemas = nco.load_schemas(_spec(path))
    renderer = Renderer(mode, "kli " + " ".join(path))
    code = nco.finish(renderer, outcome, request=request_for(path, **over), held=held or _Unchanged(), sink=sink,
                      schemas=schemas, public_flags=catalog.public_flags(path), public_names=catalog.public_paths())
    out, err = capsys.readouterr()
    return code, out, err


def ok(data):
    return ServiceOutcome(value=data, failure=None, observation=OBS_CHANGED)


def failed(kind, code, observation=OBS_CHANGED):
    return ServiceOutcome(value=None, failure=ServiceFailure(kind=kind, code=code), observation=observation)


def test_t_success_is_exactly_the_requests_result(capsys):
    code, out, err = _finish(capsys, ok(result("mailbox-deny", "mailbox")))
    record = json.loads(out)
    assert code == 0 and record["ok"] and record["data"] == result("mailbox-deny", "mailbox") and err == ""
    code, out, err = _finish(capsys, ok(result("mailbox-deny", "mailbox")), mode=OutputMode.HUMAN)
    assert code == 0 and out == f"node mailbox-deny: role mailbox, aid {AID}, state denied\n" and err == ""


@pytest.mark.parametrize("data", [
    result("mailbox-revise", "mailbox"), {**result("mailbox-deny", "mailbox"), "aid": aid("OTHER")},
    {**result("mailbox-deny", "mailbox"), "state": "revised"}, {**result("mailbox-deny", "mailbox"), "extra": 1},
    {**result("mailbox-deny", "mailbox"), "role": "client"}, {"schema_version": "1"}])
def test_t_any_other_success_data_is_internal(capsys, data):
    code, out, _ = _finish(capsys, ok(data))
    record = json.loads(out)
    assert code == 1 and record["error"]["code"] == "INTERNAL_ERROR" and record["data"] is None
    assert record["error"]["partial_state"]["local"] in ("changed", "unknown")


def test_t_init_success_needs_the_exported_aid(capsys):
    good = result("init", "witness")
    assert _finish(capsys, ok(good), path=nco.INIT_PATH, sink=_Sink())[0] == 0
    for sink in (None, _Sink(aid_=None), _Sink(aid_=aid("OTHER")), _Sink(uncertain=True)):
        assert _finish(capsys, ok(good), path=nco.INIT_PATH, sink=sink)[0] == 1


def test_t_no_success_when_an_input_changed(capsys):
    code, out, _ = _finish(capsys, ok(result("mailbox-deny", "mailbox")), held=_Unchanged(False))
    assert code == 1 and json.loads(out)["error"]["code"] == "INTERNAL_ERROR"


@pytest.mark.parametrize("kind,code_,exit_", [
    ("invalid_input", "INVALID_ARGUMENT", 2), ("missing_resource", "KEYSTORE_NOT_FOUND", 3),
    ("authentication", "INVALID_PERMISSIONS", 4), ("authentication", "KEYSTORE_AUTH_FAILED", 4),
    ("invalid_state", "INVALID_STATE", 5), ("pending", "INVALID_STATE", 5), ("busy", "KEYSTORE_BUSY", 6),
    ("deadline", "OPERATION_TIMEOUT", 7), ("needs_input", "INPUT_REQUIRED", 8),
    ("interrupted", "INTERRUPTED", 130), ("internal", "PUBLICATION_FAILED", 1), ("verification", "BAD_EVIDENCE", 5)])
def test_t_failures_keep_the_public_mapping_inside_the_declared_exit_codes(capsys, kind, code_, exit_):
    code, out, _ = _finish(capsys, failed(kind, code_))
    record = json.loads(out)
    assert code == exit_ and exit_ in _spec(nco.MAILBOX_DENY_PATH)["exit_codes"]
    assert record["error"]["code"] == code_ and record["data"] is None


def test_t_an_uncertain_export_reports_possible_local_effects(capsys):
    code, out, _ = _finish(capsys, failed("internal", "INTERNAL_ERROR", OBS_UNCHANGED), path=nco.INIT_PATH,
                           sink=_Sink(uncertain=True))
    assert code == 1 and json.loads(out)["error"]["partial_state"]["local"] == "unknown"


def test_t_a_non_outcome_is_internal(capsys):
    code, out, _ = _finish(capsys, {"ok": True})
    assert code == 1 and json.loads(out)["error"]["code"] == "INTERNAL_ERROR"


def test_b_bound_refuses_a_direct_call_another_leaf_or_another_parse():
    parsed = MappingProxyType({})
    request = request_for(nco.MAILBOX_DENY_PATH, parsed=parsed)
    with pytest.raises(KliError):
        nco.bound(nco.MAILBOX_DENY_PATH, parsed)
    with nco.bind(request, schemas=None, observe=lambda: None):
        assert nco.bound(nco.MAILBOX_DENY_PATH, parsed).request is request
        with pytest.raises(KliError):
            nco.bound(nco.INIT_PATH, parsed)
        with pytest.raises(KliError):
            nco.bound(nco.MAILBOX_DENY_PATH, MappingProxyType({}))
    with pytest.raises(KliError):
        nco.bound(nco.MAILBOX_DENY_PATH, parsed)


def test_b_budget_is_one_120_second_window_from_the_given_start():
    budget = nco.budget(100.0)
    assert isinstance(budget, ExecutionBudget) and isinstance(budget.cancel, Cancellation)
    assert (budget.started, budget.deadline) == (100.0, 220.0) and not budget.cancel.requested


def test_b_importing_the_options_module_loads_no_service_store_or_scheduler():
    """Beyond the common errors module's own footprint (its observation
    types), importing the options layer loads nothing: no custody service,
    store, Keeper, LMDB, scheduler or schema library."""
    import subprocess
    import sys
    code = (f"import sys; sys.path[:0] = {sys.path!r}\n"
            "import keri.cli.common.errors\n"
            "before = set(sys.modules)\n"
            "import keri.cli.common.node_custody_options\n"
            "print(sorted(set(sys.modules) - before))")
    r = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr[-400:]
    added = json.loads(r.stdout.strip().replace("'", '"'))
    assert [m for m in added if m.startswith(("keri.cli.services", "keri.app", "keri.db", "keri.core", "lmdb",
                                              "hio", "jsonschema", "referencing"))] == []
    assert "keri.cli.common.node_custody_options" in added
