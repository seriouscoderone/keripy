# -*- encoding: utf-8 -*-
"""
W-43 S1 / P3-T2-credentials: the typed credential operations
(keri.cli.services.credentials), driven directly through the runtime.

Every store and lock root is under pytest's tmp_path through the shared
``scratch`` fixture. Fixtures are real LMDB keystores with a registry whose
inception and issuance TEL events are anchored in the issuer's KEL, and a
credential chained to another through an edge.
"""
import base64
import hashlib
import json
import os

import pytest

from keri.cli.services import credentials as svc
from keri.cli.services import runtime
from keri.cli.services.identifiers import KeystoreSelector
from keri.cli.services.planning import confirmation_token
from keri.cli.services.types import AccessMode, RunPolicy
from tests.cli.services.test_identifiers_read import SALT, scratch   # noqa: F401  (fixture)

NAME = "w43"
SCHEMA = "EMQWEcCnVRk1hatTNyK3sIykYSrrFvafX3bHQ9Gkk1kC"


def execute(operation):
    return runtime.execute(operation, policy=RunPolicy(timeout_s=30.0))


def run(builder, request, scratch):
    return execute(builder(request, credential=None, lock_root=scratch.lock_root))


def plain(value):
    if hasattr(value, "items"):
        return {k: plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [plain(v) for v in value]
    return value


def sel(name=NAME, base=""):
    return KeystoreSelector(name=name, base=base)


class Issued:
    """What ``issued`` built: issuer prefix, registry key, and the two
    credential SAIDs (``chained`` has an edge to ``root``)."""
    issuer = regk = root = chained = None


def issued(name=NAME, *, base="", registry=True, credentials=True, proofless=False):
    """A persistent keystore with identifier ``issuer``; optionally the
    registry ``reg`` (inception anchored), and two issued credentials, the
    second chained to the first, each with its issuance TEL event anchored
    and the credential saved with its anchor (Reger.logCred)."""
    from keri.app import habbing
    from keri.core import Diger, Number, Saider, Seqner
    from keri.core.coring import MtrDex, Saids
    from keri.core.eventing import SealEvent
    from keri.help import helping
    from keri.kering import Kinds, Vrsn_1_0
    from keri.vc import credential
    from keri.vdr import Regery
    out = Issued()
    hby = habbing.Habery(name=name, base=base, temp=False, salt=SALT, free=True)
    try:
        hab = hby.makeHab(name="issuer")
        out.issuer = hab.pre
        if not registry:
            return out
        rgy = Regery(hby=hby, name=name, base=base)
        try:
            reg = rgy.makeRegistry(prefix=hab.pre, name="reg", version=Vrsn_1_0, kind=Kinds.json)
            out.regk = reg.regk

            def anchor(pre, said):
                hab.interact(data=[SealEvent(pre, "0", said)._asdict()], framed=True)
                seqner = Seqner(sn=hab.kever.sn)
                diger = Diger(qb64=hab.kever.serder.said)
                reg.anchorMsg(pre=pre, regd=said, seqner=seqner, saider=diger)
                rgy.processEscrows()
                return Number(num=hab.kever.sn), diger

            anchor(reg.regk, reg.regd)
            if not credentials:
                return out
            saids = []
            for label, source in (("root", None), ("chained", "ROOT")):
                subject = dict(d="", i=hab.pre, dt=helping.nowIso8601(), label=label)
                _, subject = Saider.saidify(sad=subject, code=MtrDex.Blake3_256, label=Saids.d)
                edges = None
                if source:
                    edges = dict(d="", acdc=dict(n=saids[0], s=SCHEMA))
                    _, edges = Saider.saidify(sad=edges, code=MtrDex.Blake3_256, label=Saids.d)
                creder = credential(issuer=hab.pre, schema=SCHEMA, data=subject, status=reg.regk, source=edges,
                                    version=Vrsn_1_0, kind=Kinds.json)
                iss = reg.issue(said=creder.said)
                number, diger = anchor(iss.pre, iss.said)
                if not (proofless and label == "chained"):
                    rgy.reger.logCred(creder, hab.kever.prefixer, number, diger)
                else:
                    rgy.reger.creds.put(keys=(creder.said,), val=creder)
                saids.append(creder.said)
            out.root, out.chained = saids
            return out
        finally:
            rgy.reger.close()
    finally:
        hby.close()


# ---------------------------------------------------------------------------
# vc registry list

def test_registry_list_projects_the_regs_table(scratch):
    made = issued(credentials=False)
    out = run(svc.registry_list_operation, svc.RegistryListRequest(keystore=sel()), scratch)
    assert out.failure is None and out.public_warnings == ()
    assert plain(out.value) == {"registries": [{"name": "reg", "registry": made.regk, "issuer": made.issuer}],
                                "store": "present"}


def test_registry_list_absent_store_is_reported_and_not_created(scratch):
    issued(registry=False)
    reg = svc.store_paths(sel())["reg"]
    assert not os.path.exists(reg)
    out = run(svc.registry_list_operation, svc.RegistryListRequest(keystore=sel(), verbose=True), scratch)
    assert out.failure is None and plain(out.value) == {"registries": [], "store": "absent"}
    assert [w["code"] for w in out.public_warnings] == ["OPTION_UNUSED"]
    assert not os.path.exists(reg)


def test_registry_list_is_readonly_and_constructs_no_regery(scratch, monkeypatch):
    from keri import vdr
    from keri.vdr import credentialing
    issued(credentials=False)
    before = scratch.snapshot(NAME)

    def poisoned(*a, **k):
        raise AssertionError("Regery constructed")
    monkeypatch.setattr(credentialing.Regery, "__init__", poisoned)
    out = run(svc.registry_list_operation, svc.RegistryListRequest(keystore=sel()), scratch)
    assert out.failure is None and scratch.snapshot(NAME) == before


def test_registry_list_missing_keystore(scratch):
    out = run(svc.registry_list_operation, svc.RegistryListRequest(keystore=sel("absent")), scratch)
    assert out.failure.code == "KEYSTORE_NOT_FOUND"


def test_registry_list_claims_are_shared(scratch):
    op = svc.registry_list_operation(svc.RegistryListRequest(keystore=sel()), lock_root=scratch.lock_root)
    assert {c.mode for c in op.access.claims} == {AccessMode.READ} and len(op.access.claims) == 3


# ---------------------------------------------------------------------------
# vc schema import_

def schema_bytes(title="w43"):
    from keri.core import Saider
    from keri.core.coring import Saids
    sad = {"$id": "", "$schema": "http://json-schema.org/draft-07/schema#", "title": title,
           "type": "object", "properties": {"a": {"type": "string"}}}
    _, sad = Saider.saidify(sad=sad, label=Saids.dollar)
    return json.dumps(sad).encode("utf-8"), sad["$id"]


def stored_schema(said, name=NAME):
    from keri.db import basing
    db = basing.Baser(name=name, temp=False, reopen=True)
    try:
        found = db.schema.get(keys=(said,))
        return None if found is None else bytes(found.raw)
    finally:
        db.close()


def test_parse_schema_validates_before_any_effect():
    raw, said = schema_bytes()
    assert svc.parse_schema(raw) == (said, raw)
    assert svc.parse_schema(b'{"$id": "Ewrong", "type": "object"}') is None
    assert svc.parse_schema(b"not json") is None
    with pytest.raises(ValueError):
        svc.parse_schema(b"")


def test_schema_import_plan_token_and_pin(scratch):
    issued(registry=False)
    raw, said = schema_bytes()
    req = lambda approval, token=None: svc.SchemaImportRequest(keystore=sel(), said=said, raw=raw,
                                                               approval=approval, token=token)
    before = scratch.snapshot(NAME)
    plan = run(svc.schema_import_operation, req("plan"), scratch)
    assert plan.failure is None and scratch.snapshot(NAME) == before
    params = plan.value["parameters"]
    assert params["said"] == said and params["stored"] == "absent" and params["action"] == "pin"
    token = confirmation_token(svc.schema_plan(req("plan"), aeid=None, paths=svc.store_paths(sel()),
                                               state={"said": said, "stored": "absent", "digest": None}))
    out = run(svc.schema_import_operation, req("token", token), scratch)
    assert out.failure is None and plain(out.value) == {"said": said, "imported": True}
    assert out.observation.local == "changed" and stored_schema(said) == raw
    again = run(svc.schema_import_operation, req("yes"), scratch)            # already stored: no rewrite
    assert plain(again.value) == {"said": said, "imported": False} and again.observation.local == "unchanged"


def test_schema_import_stale_token_writes_nothing(scratch):
    issued(registry=False)
    raw, said = schema_bytes()
    req = svc.SchemaImportRequest(keystore=sel(), said=said, raw=raw, approval="token", token="0" * 64)
    out = run(svc.schema_import_operation, req, scratch)
    assert out.failure.code == "STALE_CONFIRMATION" and stored_schema(said) is None


def test_schema_import_request_rejects_unvalidated_bytes():
    raw, said = schema_bytes()
    with pytest.raises(ValueError):
        svc.SchemaImportRequest(keystore=sel(), said="E" + "x" * 43, raw=raw, approval="yes")
    with pytest.raises(ValueError):
        svc.SchemaImportRequest(keystore=sel(), said=said, raw=b"{}", approval="yes")
    with pytest.raises(TypeError):
        svc.SchemaImportRequest(keystore=sel(), said=said, raw=bytearray(raw), approval="yes")


def test_schema_import_same_said_with_different_bytes_is_pinned(scratch):
    """Schemer keeps the exact bytes and verifies the SAID over the parsed
    content, so whitespace-different bytes share a SAID; the plan shows the
    stored copy differs and the import pins the given bytes, as before."""
    issued(registry=False)
    raw, said = schema_bytes()
    assert run(svc.schema_import_operation,
               svc.SchemaImportRequest(keystore=sel(), said=said, raw=raw, approval="yes"), scratch).failure is None
    spaced = raw + b"\n"
    plan = run(svc.schema_import_operation,
               svc.SchemaImportRequest(keystore=sel(), said=said, raw=spaced, approval="plan"), scratch)
    assert plan.value["parameters"]["stored"] == "present" and plan.value["parameters"]["action"] == "pin"
    out = run(svc.schema_import_operation,
              svc.SchemaImportRequest(keystore=sel(), said=said, raw=spaced, approval="yes"), scratch)
    assert out.value["imported"] is True and stored_schema(said) == spaced


def test_schema_import_claims_keeper_and_baser_exclusively(scratch):
    raw, said = schema_bytes()
    op = svc.schema_import_operation(svc.SchemaImportRequest(keystore=sel(), said=said, raw=raw, approval="yes"),
                                     lock_root=scratch.lock_root)
    assert {c.mode for c in op.access.claims} == {AccessMode.WRITE} and len(op.access.claims) == 2


def test_schema_import_failure_part_way_is_reported(scratch, monkeypatch):
    from keri.db import subing
    issued(registry=False)
    raw, said = schema_bytes()

    def broken(self, *a, **k):
        raise OSError("disk")
    with monkeypatch.context() as m:
        m.setattr(subing.SchemerSuber, "pin", broken)
        out = run(svc.schema_import_operation,
                  svc.SchemaImportRequest(keystore=sel(), said=said, raw=raw, approval="yes"), scratch)
    assert out.failure.code == "SCHEMA_IMPORT_INCOMPLETE" and out.observation.local == "unknown"
    assert "disk" not in repr(out)


# ---------------------------------------------------------------------------
# vc export

def export(scratch, **kwa):
    return run(svc.credential_export_operation, svc.CredentialExportRequest(keystore=sel(), **kwa), scratch)


def decoded(out):
    return [(a["kind"], a["id"], base64.b64decode(a["data"])) for a in out.value["artifacts"]]


def test_export_one_credential_is_its_exact_serialized_bytes(scratch):
    from keri.app import serialize
    from keri.vdr.eventing import Reger
    made = issued()
    out = export(scratch, said=made.root)
    assert out.failure is None and out.value["output"] == "data"
    reger = Reger(name=NAME, temp=False, reopen=True)
    try:
        creder, prefixer, number, diger = reger.cloneCred(said=made.root)
        expected = bytes(serialize(creder, prefixer, number, diger))
    finally:
        reger.close()
    assert decoded(out) == [("acdc", made.root, expected)]


def test_export_full_keeps_the_legacy_order_and_chains(scratch):
    made = issued()
    out = export(scratch, said=made.chained, tels=True, kels=True, chains=True)
    order = [(k, i) for k, i, _ in decoded(out)]
    assert order == [("kel", made.issuer), ("tel", made.regk), ("tel", made.chained),
                     ("kel", made.issuer), ("tel", made.regk), ("tel", made.root), ("acdc", made.root),
                     ("acdc", made.chained)]
    kel = decoded(out)[0][2]
    assert kel.startswith(b'{"v":"KERI')                          # the stored KEL, attachments included


def test_export_all_credentials_and_empty_store(scratch):
    made = issued()
    out = export(scratch)
    assert sorted(i for _, i, _ in decoded(out)) == sorted([made.root, made.chained])
    issued("empty", registry=False)
    out = run(svc.credential_export_operation, svc.CredentialExportRequest(keystore=sel("empty")), scratch)
    assert out.failure is None and out.value["artifacts"] == ()


def test_export_missing_credential_and_missing_proof(scratch):
    made = issued(proofless=True)
    out = export(scratch, said="E" + "Q" * 43)
    assert out.failure.code == "CREDENTIAL_NOT_FOUND"
    out = export(scratch, said=made.chained)                     # stored without its anchor attachment
    assert out.failure.code == "CREDENTIAL_UNREADABLE"
    out = export(scratch, said=made.root)
    assert out.failure is None


def test_export_chain_to_a_missing_credential_is_typed(scratch):
    made = issued()
    from keri.vdr.eventing import Reger
    reger = Reger(name=NAME, temp=False, reopen=True)
    try:
        reger.creds.rem(keys=(made.root,))
    finally:
        reger.close()
    out = export(scratch, said=made.chained, chains=True)
    assert out.failure.code == "CREDENTIAL_NOT_FOUND"


def test_export_is_readonly(scratch):
    made = issued()
    before = scratch.snapshot(NAME)
    assert export(scratch, said=made.chained, tels=True, kels=True, chains=True).failure is None
    assert scratch.snapshot(NAME) == before


def bound(path):
    st = os.stat(path)
    return dict(directory=str(path), identity=(st.st_dev, st.st_ino))


def test_export_files_are_new_0600_files_named_by_identifier(scratch, tmp_path):
    made = issued()
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    data = export(scratch, said=made.chained, tels=True, kels=True, chains=True)
    out = export(scratch, said=made.chained, tels=True, kels=True, chains=True, **bound(out_dir))
    assert out.failure is None and out.value["output"] == "files" and out.observation.local == "changed"
    files = {a["file"]: a for a in out.value["artifacts"]}
    assert set(files) == {f"{made.issuer}-kel.cesr", f"{made.regk}-tel.cesr", f"{made.root}-tel.cesr",
                          f"{made.chained}-tel.cesr", f"{made.root}-acdc.cesr", f"{made.chained}-acdc.cesr"}
    assert sorted(os.listdir(out_dir)) == sorted(files)                 # no temporary file left
    for kind, ident, raw in decoded(data):
        path = out_dir / f"{ident}-{kind}.cesr"
        assert path.read_bytes() == raw and (os.stat(path).st_mode & 0o777) == 0o600
        assert files[path.name]["sha256"] == hashlib.sha256(raw).hexdigest()


def test_export_existing_file_refuses_before_any_write(scratch, tmp_path):
    made = issued()
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    (out_dir / f"{made.root}-acdc.cesr").write_bytes(b"keep")
    os.symlink(tmp_path / "nowhere", out_dir / f"{made.issuer}-kel.cesr")       # a dangling link counts
    out = export(scratch, said=made.root, kels=True, **bound(out_dir))
    assert out.failure.code == "EXPORT_FILE_EXISTS" and out.observation.local == "unchanged"
    assert sorted(os.listdir(out_dir)) == sorted([f"{made.root}-acdc.cesr", f"{made.issuer}-kel.cesr"])
    assert (out_dir / f"{made.root}-acdc.cesr").read_bytes() == b"keep"


def test_export_directory_replaced_after_binding_is_refused(scratch, tmp_path):
    made = issued()
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    binding = bound(out_dir)
    out_dir.rmdir()
    out_dir.mkdir()                                     # same path, different directory
    out = export(scratch, said=made.root, **binding)
    assert out.failure.code == "EXPORT_DIRECTORY_CHANGED" and os.listdir(out_dir) == []


def test_export_failure_part_way_reports_completed_files(scratch, tmp_path, monkeypatch):
    made = issued()
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    real = os.link
    calls = []

    def flaky(src, dst, **kwa):
        calls.append(dst)
        if len(calls) == 2:
            raise OSError("no space")
        return real(src, dst, **kwa)
    with monkeypatch.context() as m:
        m.setattr(svc.os, "link", flaky)
        out = export(scratch, said=made.root, kels=True, **bound(out_dir))
    assert out.failure.code == "EXPORT_INCOMPLETE" and out.observation.local == "changed"
    assert [w["code"] for w in out.public_warnings] == ["EXPORT_PARTIAL"]
    assert f"{made.issuer}-kel.cesr" in out.public_warnings[0]["message"]
    assert os.listdir(out_dir) == [f"{made.issuer}-kel.cesr"]            # the staged file was removed
    assert "no space" not in repr(out) and str(tmp_path) not in repr(out)


def test_export_base64_round_trips_non_utf8_bytes():
    raw = bytes(range(256))
    item = svc._encode("acdc", "E" + "A" * 43, raw)
    assert base64.b64decode(item["data"]) == raw and item["encoding"] == "base64"


def test_export_conflicting_names_are_refused_before_writing():
    with pytest.raises(svc._Refused) as info:
        svc._file_set([("kel", "Eabcd", b"one"), ("kel", "Eabcd", b"two")])
    assert info.value.code == "EXPORT_CONFLICT"
    assert svc._file_set([("kel", "Eabcd", b"one"), ("kel", "Eabcd", b"one")]) == {"Eabcd-kel.cesr": b"one"}


def test_export_request_validation(tmp_path):
    with pytest.raises(ValueError):
        svc.CredentialExportRequest(keystore=sel(), said="../etc")
    with pytest.raises(ValueError):
        svc.CredentialExportRequest(keystore=sel(), directory="relative", identity=(1, 2))
    with pytest.raises(ValueError):
        svc.CredentialExportRequest(keystore=sel(), directory=str(tmp_path))


def test_direct_services_write_nothing_to_the_process_streams(scratch, capfd):
    made = issued()
    raw, said = schema_bytes()
    export(scratch, said=made.chained, tels=True, kels=True, chains=True)
    run(svc.registry_list_operation, svc.RegistryListRequest(keystore=sel()), scratch)
    run(svc.schema_import_operation, svc.SchemaImportRequest(keystore=sel(), said=said, raw=raw, approval="yes"),
        scratch)
    out, err = capfd.readouterr()
    assert out == "" and err == ""


def test_export_refuses_a_chain_that_returns_to_its_own_path():
    """SAIDs make a real cycle impossible; a damaged store could still name a
    credential on its own chain, and the export must refuse, not recurse."""
    from types import SimpleNamespace

    class Store:
        def __init__(self, rows):
            self.rows = rows

        def get(self, keys):
            return self.rows.get(keys[0])

    loop = lambda said, nxt: SimpleNamespace(said=said, israid="Eissuer", regid=None,
                                             edge={"d": "", "x": {"n": nxt, "s": "Eschema"}})
    reger = SimpleNamespace(creds=Store({"Eaaaa": loop("Eaaaa", "Ebbbb"), "Ebbbb": loop("Ebbbb", "Eaaaa")}),
                            cancs=Store({"Eaaaa": (None, None, None), "Ebbbb": (None, None, None)}))
    request = svc.CredentialExportRequest(keystore=sel(), said="Eaaaa", chains=True)
    with pytest.raises(svc._Refused) as info:
        svc.export_artifacts(None, reger, request)
    assert info.value.code == "CREDENTIAL_UNREADABLE"
