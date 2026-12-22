# -*- encoding: utf-8 -*-
"""
W-43 / P3-T2-credentials S1: CLI tests for ``kli vc registry list``,
``kli vc export`` and ``kli vc schema import_`` through kli.main (in
process, non-TTY stdin, every store under scratch). Fixtures are real
keystores with an anchored registry and issued, chained credentials
(tests.cli.services.test_credentials.issued).
"""
import base64
import builtins
import importlib
import json
import os

import pytest

from tests.cli.services.test_credentials import NAME, issued, schema_bytes, stored_schema
from tests.cli.services.test_identifiers_read import cli, envelope, scratch, secret_file   # noqa: F401

LIST = ("vc", "registry", "list")
EXPORT = ("vc", "export")
IMPORT = ("vc", "schema", "import_")
ALL = (LIST, EXPORT, IMPORT)
K = ("--name", NAME)


@pytest.fixture
def no_input(monkeypatch):
    import getpass

    def poisoned(*a, **k):
        raise AssertionError("unguarded input")
    monkeypatch.setattr(builtins, "input", poisoned)
    monkeypatch.setattr(getpass, "getpass", poisoned)


def code(out, path):
    return envelope(out, path)["error"]["code"]


def legacy_export(made, said, *, tels=False, kels=False, chains=False):
    """What the legacy ExportDoer wrote to stdout, rebuilt from the stores."""
    from keri.app import serialize
    from keri.db import basing
    from keri.vdr.eventing import Reger, edgesOf
    db = basing.Baser(name=NAME, temp=False, reopen=True)
    reger = Reger(name=NAME, temp=False, reopen=True, db=db)
    out = bytearray()
    try:
        def one(s):
            creder, *_ = reger.cloneCred(said=s)
            if kels:
                for msg in db.clonePreIter(pre=creder.israid):
                    out.extend(msg)
            if tels:
                for pre in (creder.regid, creder.said):
                    for msg in reger.clonePreIter(pre=pre):
                        out.extend(msg)
            if chains:
                for _, edge in edgesOf(creder.edge or {}):
                    one(edge["n"])
            prefixer, number, diger = reger.cancs.get(keys=(creder.said,))
            out.extend(serialize(creder, prefixer, number, diger))
        one(said)
    finally:
        reger.close()
        db.close()
    return bytes(out)


# ---------------------------------------------------------------------------
# vc registry list
# ---------------------------------------------------------------------------

def test_registry_list_human_keeps_the_legacy_line(cli, no_input):
    made = issued(credentials=False)
    rc, out, err = cli(*LIST, *K)
    assert rc == 0 and err == "" and out == f"reg : {made.regk} : {made.issuer}\n"


def test_registry_list_json(cli, no_input):
    made = issued(credentials=False)
    rc, out, err = cli("--output", "json", *LIST, *K, "--verbose")
    rec = envelope(out, LIST)
    assert rc == 0 and err == ""
    assert rec["data"] == {"registries": [{"name": "reg", "registry": made.regk, "issuer": made.issuer}],
                           "store": "present"}
    assert [w["code"] for w in rec["warnings"]] == ["OPTION_UNUSED"]


def test_registry_list_absent_store_and_missing_keystore(cli, scratch):
    issued(registry=False)
    rc, out, _ = cli("--output", "json", *LIST, *K)
    assert rc == 0 and envelope(out, LIST)["data"] == {"registries": [], "store": "absent"}
    rc, out, err = cli(*LIST, "--name", "absent")                 # legacy printed a message and returned -1
    assert rc == 3 and out == "" and "[KEYSTORE_NOT_FOUND]" in err


def test_registry_list_is_readonly(cli, scratch):
    issued(credentials=False)
    before = scratch.snapshot(NAME)
    assert cli("--output", "json", *LIST, *K)[0] == 0
    assert scratch.snapshot(NAME) == before


def test_registry_list_encrypted_keystore_passcode_from_file(cli, tmp_path):
    from keri.app import habbing
    bran = "0123456789abcdefghijk"
    hby = habbing.Habery(name="enc", temp=False, bran=bran, free=True)
    hby.makeHab(name="a")
    hby.close()
    rc, out, _ = cli("--output", "json", *LIST, "--name", "enc")
    assert rc == 8 and code(out, LIST) == "INPUT_REQUIRED"
    rc, out, err = cli("--output", "json", *LIST, "--name", "enc", "--passcode-file", secret_file(tmp_path, bran))
    assert rc == 0 and envelope(out, LIST)["data"]["store"] == "absent" and bran not in out + err


# ---------------------------------------------------------------------------
# vc export
# ---------------------------------------------------------------------------

def test_export_human_writes_the_legacy_stream(cli, no_input):
    made = issued()
    rc, out, err = cli(*EXPORT, *K, "--alias", "issuer", "--said", made.chained, "--full")
    assert rc == 0 and "OPTION_UNUSED" in err
    assert out.encode("utf-8") == legacy_export(made, made.chained, tels=True, kels=True, chains=True)
    rc, out, _ = cli(*EXPORT, *K, "--alias", "x", "--said", made.root)
    assert out.encode("utf-8") == legacy_export(made, made.root)


def test_export_json_carries_exact_base64_bytes(cli, no_input):
    made = issued()
    rc, out, err = cli("--output", "json", *EXPORT, *K, "--alias", "issuer", "--said", made.chained, "--tels",
                       "--chains")
    rec = envelope(out, EXPORT)
    assert rc == 0 and err == "" and rec["data"]["output"] == "data"
    raw = b"".join(base64.b64decode(a["data"]) for a in rec["data"]["artifacts"])
    assert raw == legacy_export(made, made.chained, tels=True, chains=True)
    assert [(a["kind"], a["id"]) for a in rec["data"]["artifacts"]] == [
        ("tel", made.regk), ("tel", made.chained), ("tel", made.regk), ("tel", made.root),
        ("acdc", made.root), ("acdc", made.chained)]
    assert [w["code"] for w in rec["warnings"]] == ["OPTION_UNUSED"]


def test_export_all_credentials(cli):
    made = issued()
    rc, out, _ = cli("--output", "json", *EXPORT, *K, "--alias", "issuer")
    assert rc == 0 and sorted(a["id"] for a in envelope(out, EXPORT)["data"]["artifacts"]) == sorted(
        [made.root, made.chained])


def test_export_files_in_the_working_directory(cli, tmp_path, monkeypatch, scratch):
    made = issued()
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    before = scratch.snapshot(NAME)
    rc, out, err = cli("--output", "json", *EXPORT, *K, "--alias", "issuer", "--said", made.root, "--full",
                       "--files")
    rec = envelope(out, EXPORT)
    assert rc == 0 and rec["data"]["output"] == "files" and str(work) not in out
    names = sorted(a["file"] for a in rec["data"]["artifacts"])
    assert names == sorted([f"{made.issuer}-kel.cesr", f"{made.regk}-tel.cesr", f"{made.root}-tel.cesr",
                            f"{made.root}-acdc.cesr"]) == sorted(os.listdir(work))
    assert (work / f"{made.root}-acdc.cesr").read_bytes() == legacy_export(made, made.root)
    assert scratch.snapshot(NAME) == before                          # the keystore is only read
    rc, out, err = cli(*EXPORT, *K, "--alias", "issuer", "--said", made.root, "--files")
    assert rc == 5 and out == "" and "[EXPORT_FILE_EXISTS]" in err and str(work) not in err


def test_export_human_files_lists_the_new_files(cli, tmp_path, monkeypatch):
    made = issued()
    monkeypatch.chdir(tmp_path)
    rc, out, _ = cli(*EXPORT, *K, "--alias", "issuer", "--said", made.root, "--files")
    assert rc == 0 and out == f"{made.root}-acdc.cesr\n"


@pytest.mark.parametrize("argv,rc_,code_", [
    (("--said", "E" + "Q" * 43), 3, "CREDENTIAL_NOT_FOUND"),
    (("--dry-run",), 2, "PREVIEW_UNSUPPORTED"),
])
def test_export_errors(cli, argv, rc_, code_):
    issued()
    rc, out, _ = cli("--output", "json", *EXPORT, *K, "--alias", "issuer", *argv)
    assert rc == rc_ and code(out, EXPORT) == code_


def test_export_alias_is_required_by_the_parser_and_the_sidecar_alike(cli):
    """D-W43-EXPORT-ALIAS-MINOR (W-61): the parser requires --alias, so the
    published input schema says so too (--name stays env-backed and
    unlisted); without it the command is a usage error (2) before any
    store opens."""
    from keri.cli.common import catalog
    module = importlib.import_module("keri.cli.commands.vc.export")
    parser_required = sorted(a.dest for a in module.parser._actions if a.required and a.option_strings)
    published = catalog.describe(EXPORT)["input_schema"]
    assert "alias" in parser_required and published["required"] == ["alias"]
    assert set(published["required"]) <= set(parser_required)
    issued()
    rc, out, _ = cli("--output", "json", *EXPORT, *K)
    assert rc == 2 and envelope(out, EXPORT)["error"]["category"] == "usage"


def test_schema_import_without_schema_is_a_usage_error_not_a_crash(cli, scratch):
    """W-61 (supervisor #3295): the sidecar publishes the --schema the
    command needs, so leaving it out is usage (2) in both modes before any
    store opens; it was INTERNAL_ERROR (1) from a KeyError in run_cli."""
    from keri.cli.common import catalog
    assert catalog.describe(IMPORT)["input_schema"]["required"] == ["schema"]
    issued()
    before = scratch.snapshot(NAME)
    rc, out, _ = cli("--output", "json", *IMPORT, *K, "--yes")
    assert rc == 2 and envelope(out, IMPORT)["error"]["category"] == "usage"
    rc, out, err = cli(*IMPORT, *K, "--yes")
    assert rc == 2 and out == "" and "INTERNAL_ERROR" not in err
    assert scratch.snapshot(NAME) == before


def test_export_proofless_credential_is_typed_not_a_crash(cli):
    made = issued(proofless=True)
    rc, out, err = cli(*EXPORT, *K, "--alias", "issuer", "--said", made.chained)
    assert rc == 5 and out == "" and "[CREDENTIAL_UNREADABLE]" in err


# ---------------------------------------------------------------------------
# vc schema import_
# ---------------------------------------------------------------------------

def schema_file(tmp_path, raw):
    path = tmp_path / "schema.json"
    path.write_bytes(raw)
    return str(path)


def test_schema_import_human_imports_at_once(cli, tmp_path, no_input):
    issued(registry=False)
    raw, said = schema_bytes()
    rc, out, err = cli(*IMPORT, *K, "--schema", schema_file(tmp_path, raw))
    assert rc == 0 and err == "" and out == f"Schema successfully imported with SAID: {said}\n"
    assert stored_schema(said) == raw
    rc, out, _ = cli(*IMPORT, *K, "-s", schema_file(tmp_path, raw))          # already stored: same line
    assert rc == 0 and out == f"Schema successfully imported with SAID: {said}\n"


def test_schema_import_machine_needs_approval_then_preview_token(cli, tmp_path, scratch, no_input):
    issued(registry=False)
    raw, said = schema_bytes()
    path = schema_file(tmp_path, raw)
    rc, out, _ = cli("--output", "json", *IMPORT, *K, "--schema", path)
    assert rc == 8 and code(out, IMPORT) == "CONFIRMATION_REQUIRED" and stored_schema(said) is None
    before = scratch.snapshot(NAME)
    rc, out, _ = cli("--output", "json", *IMPORT, *K, "--schema", path, "--dry-run")
    preview = envelope(out, IMPORT)["data"]
    assert rc == 10 and scratch.snapshot(NAME) == before
    assert preview["plan"]["parameters"]["action"] == "pin" and preview["plan"]["parameters"]["said"] == said
    token = preview["confirm_token"]
    assert raw.decode() not in out                                         # the plan holds no schema body
    rc, out, _ = cli("--output", "json", *IMPORT, *K, "--schema", path, "--confirm-token", token)
    assert rc == 0 and envelope(out, IMPORT)["data"] == {"said": said, "imported": True}
    rc, out, _ = cli("--output", "json", *IMPORT, *K, "--schema", path, "--confirm-token", token)
    assert rc == 5 and code(out, IMPORT) == "STALE_CONFIRMATION"           # the stored state changed
    rc, out, _ = cli("--output", "json", *IMPORT, *K, "--schema", path, "--yes")
    assert rc == 0 and envelope(out, IMPORT)["data"] == {"said": said, "imported": False}


def test_schema_import_validates_before_opening_the_keystore(cli, tmp_path, monkeypatch):
    from keri.cli.services import credentials
    issued(registry=False)
    bad = schema_file(tmp_path, b'{"$id": "Enot-a-said", "type": "object", "secret": "s3cr3t-body"}')
    calls = []
    monkeypatch.setattr(credentials, "schema_import_operation", lambda *a, **k: calls.append(1))
    rc, out, err = cli(*IMPORT, *K, "--schema", bad)
    assert rc == 2 and "[SCHEMA_INVALID]" in err and "s3cr3t-body" not in out + err and calls == []
    rc, out, _ = cli("--output", "json", *IMPORT, *K, "--schema", str(tmp_path / "missing.json"))
    assert rc == 3 and code(out, IMPORT) == "INPUT_FILE_NOT_FOUND" and str(tmp_path) not in out
    big = schema_file(tmp_path, b" " * ((1 << 20) + 1))
    rc, out, _ = cli("--output", "json", *IMPORT, *K, "--schema", big)
    assert rc == 2 and code(out, IMPORT) == "INVALID_ARGUMENT" and calls == []


def test_schema_import_usage_controls(cli, tmp_path):
    issued(registry=False)
    raw, _ = schema_bytes()
    rc, out, _ = cli("--output", "json", *IMPORT, *K, "--schema", schema_file(tmp_path, raw), "--yes", "--dry-run")
    assert rc == 2 and code(out, IMPORT) == "INVALID_ARGUMENT"


def test_schema_import_keystore_environment(cli, tmp_path, monkeypatch):
    """The legacy parser bypassed Parsery.keystore, so KLI_KEYSTORE_NAME was ignored."""
    issued(registry=False)
    raw, said = schema_bytes()
    monkeypatch.setenv("KLI_KEYSTORE_NAME", NAME)
    rc, out, _ = cli("--output", "json", *IMPORT, "--schema", schema_file(tmp_path, raw), "--yes")
    assert rc == 0 and envelope(out, IMPORT)["data"]["said"] == said


# ---------------------------------------------------------------------------
# catalog, parsers and legacy entries
# ---------------------------------------------------------------------------

def test_sidecars_match_the_parsers():
    from keri.cli.common import catalog
    for path in ALL:
        mod = importlib.import_module("keri.cli.commands." + ".".join(path))
        flags = {opt for a in mod.parser._actions for opt in a.option_strings if opt not in ("-h", "--help")}
        declared = {f for p in catalog.describe(path)["parameters"] for f in p["flags"]}
        assert declared == flags, path
        assert catalog.describe(path)["status"] == "upgraded"


def test_parsers_use_the_shared_keystore_options():
    for path in ALL:
        mod = importlib.import_module("keri.cli.commands." + ".".join(path))
        opts = {opt: a.dest for a in mod.parser._actions for opt in a.option_strings}
        assert {k: opts[k] for k in ("--name", "-n", "--base", "-b", "--passcode", "-p")} == {
            "--name": "name", "-n": "name", "--base": "base", "-b": "base", "--passcode": "bran", "-p": "bran"}


def test_no_input_calls_and_no_writable_legacy_opens_remain():
    import inspect
    for path in ALL:
        source = inspect.getsource(importlib.import_module("keri.cli.commands." + ".".join(path)))
        code_only = "\n".join(line for line in source.splitlines() if not line.lstrip().startswith(("#", "``")))
        code_only = code_only.split('"""', 2)[-1]                      # past the module docstring
        for banned in ("input(", "setupHby", "existingHby", "Regery(", "open(f\""):
            assert banned not in code_only, (path, banned)


def _drive(doers):
    from hio.base import doing
    doing.Doist(limit=10.0, tock=0.03125, real=False).do(doers=doers)


def test_legacy_entries_use_the_typed_paths(scratch, capsys, tmp_path, no_input):
    from keri.cli.commands.vc import export
    from keri.cli.commands.vc.registry import list as rlist
    from keri.cli.commands.vc.schema import import_
    made = issued()
    raw, said = schema_bytes()
    _drive(rlist.list_registries(rlist.parser.parse_args(["--name", NAME])))
    assert capsys.readouterr().out == f"reg : {made.regk} : {made.issuer}\n"
    _drive(export.export_credentials(export.parser.parse_args(["--name", NAME, "--alias", "a", "--said",
                                                               made.root])))
    assert capsys.readouterr().out.encode() == legacy_export(made, made.root)
    doer = import_.ImportDoer(name=NAME, base="", bran=None, schema=schema_file(tmp_path, raw))
    _drive([doer])
    assert capsys.readouterr().out == f"Schema successfully imported with SAID: {said}\n"
    assert stored_schema(said) == raw


# ===========================================================================
# W-51 / P3-T2-credentials S2, Option B: vc registry incept, vc create and
# vc revoke stay legacy leaves (no sidecars; notifier sites the W-36 seam
# does not delegate) with in-place safety fixes.
# ===========================================================================

INCEPT = ("vc", "registry", "incept")
CREATE = ("vc", "create")
REVOKE = ("vc", "revoke")
S2 = (INCEPT, CREATE, REVOKE)
V1 = "w51"


def credential_schema():
    """A credential-shaped schema: the attributes block ``a`` is an object."""
    from keri.core import Saider
    from keri.core.coring import Saids
    sad = {"$id": "", "$schema": "http://json-schema.org/draft-07/schema#", "title": "w51", "type": "object",
           "properties": {"a": {"type": "object", "properties": {"n": {"type": "string"}}}}}
    _, sad = Saider.saidify(sad=sad, label=Saids.dollar)
    return json.dumps(sad).encode("utf-8"), sad["$id"]


class Made:
    issuer = regk = said = schema = None


def v1_issuer(name=V1, *, registry=True, credential=False, revoked=False, head="1.0"):
    """A persistent keystore whose issuer ``iss`` is KERI 1.0 throughout
    (inception, every anchor), with optionally the registry ``reg``, the
    credential-shaped schema, and one issued (optionally revoked)
    credential. ``head="2.0"`` leaves one default-version interaction last."""
    from keri.app import habbing
    from keri.core import Diger, Saider, Schemer, Seqner
    from keri.core.coring import MtrDex, Saids
    from keri.core.eventing import SealEvent
    from keri.help import helping
    from keri.kering import Kinds, Vrsn_1_0
    from keri.vc import credential as acdc
    from keri.vdr import Regery
    from tests.cli.services.test_identifiers_read import SALT
    out = Made()
    raw, out.schema = credential_schema()
    hby = habbing.Habery(name=name, temp=False, salt=SALT, free=True)
    try:
        hab = hby.makeHab(name="iss", transferable=True, version=Vrsn_1_0)
        out.issuer = hab.pre
        hby.db.schema.pin(keys=(out.schema,), val=Schemer(raw=raw))
        if registry:
            rgy = Regery(hby=hby, name=name)
            try:
                reg = rgy.makeRegistry(prefix=hab.pre, name="reg", version=Vrsn_1_0, kind=Kinds.json)
                out.regk = reg.regk

                def anchor(pre, sn, said):
                    hab.interact(data=[SealEvent(pre, sn, said)._asdict()], framed=True, version=Vrsn_1_0)
                    reg.anchorMsg(pre=pre, regd=said, seqner=Seqner(sn=hab.kever.sn),
                                  saider=Diger(qb64=hab.kever.serder.said))
                    rgy.processEscrows()

                anchor(reg.regk, "0", reg.regd)
                if credential:
                    subject = dict(d="", dt=helping.nowIso8601(), n="x")
                    _, subject = Saider.saidify(sad=subject, code=MtrDex.Blake3_256, label=Saids.d)
                    creder = acdc(issuer=hab.pre, schema=out.schema, data=subject, status=reg.regk,
                                  version=Vrsn_1_0, kind=Kinds.json)
                    iss = reg.issue(said=creder.said)
                    anchor(iss.pre, iss.snh, iss.said)
                    from keri.core import Number
                    rgy.reger.logCred(creder, hab.kever.prefixer, Number(num=hab.kever.sn), Diger(qb64=iss.said))
                    out.said = creder.said
                    if revoked:
                        rev = reg.revoke(said=creder.said)
                        anchor(rev.pre, rev.snh, rev.said)
            finally:
                rgy.reger.close()
        if head == "2.0":
            hab.interact()                                   # the library default version
    finally:
        hby.close()
    return out


def all_stores(scratch, name=V1):
    """Every store directory of the keystore (Keeper, Baser, Reger, Noter,
    Configer) with the sha256 of each data.mdb."""
    import hashlib
    out = {}
    root = os.path.join(scratch.primary, "keri")
    for kind in ("ks", "db", "reg", "not", "cf"):
        top = os.path.join(root, kind, name)
        for dirpath, _, filenames in os.walk(top):
            for fn in filenames:
                path = os.path.join(dirpath, fn)
                digest = None
                if fn == "data.mdb":
                    with open(path, "rb") as f:
                        digest = hashlib.sha256(f.read()).hexdigest()
                out[os.path.relpath(path, root)] = digest
    return out


def reopenable(name=V1):
    """Every store a legacy constructor opens can be opened again in this
    process: an LMDB environment left open makes this raise."""
    from keri.app.notifying import Noter
    from keri.db.basing import Baser
    from keri.app.keeping import Keeper
    from keri.vdr.eventing import Reger
    for klas in (Keeper, Baser, Reger, Noter):
        store = klas(name=name, temp=False, reopen=True)
        store.close()
    return True


def tel_state(made, name=V1):
    from keri.db.basing import Baser
    from keri.vdr.eventing import Reger
    db = Baser(name=name, temp=False, reopen=True)
    reger = Reger(name=name, temp=False, reopen=True, db=db)
    try:
        return reger.tevers[made.regk].vcState(made.said).et
    finally:
        reger.close()
        db.close()


def kel_sn(made, name=V1):
    from keri.db.basing import Baser
    db = Baser(name=name, temp=False, reopen=True)
    try:
        return int(db.states.get(keys=made.issuer).s, 16)
    finally:
        db.close()


def err_code(err):
    import re
    found = re.search(r"\[([A-Z_]+)\]", err)
    return found.group(1) if found else None


def own_base_fails(klass, original, boom):
    """DoDoer.__init__ that fails only for the command's own doer (its
    super().__init__, the last step of the constructor); Counselor and the
    other DoDoers it builds first still initialise."""
    def init(self, *a, **k):
        if type(self) is klass:
            return boom()
        return original(self, *a, **k)
    return init


# ---------------------------------------------------------------------------
# vc registry incept
# ---------------------------------------------------------------------------

def test_incept_backers_conflict_is_typed_before_any_store(cli, scratch, no_input):
    v1_issuer(registry=False)
    before = all_stores(scratch)
    rc, out, err = cli(*INCEPT, "--name", V1, "--alias", "iss", "--backers", "B" + "A" * 43)
    assert rc == 2 and out == "" and err_code(err) == "INVALID_ARGUMENT"      # legacy printed and returned -1
    assert all_stores(scratch) == before


def test_incept_h8_v2_head_is_refused_before_writable_setup(cli, scratch, monkeypatch, no_input):
    """H-8 (advisor W-51/A5): a registry inception event cannot be built
    after a KERI 2.0 key event; the legacy command failed only after its
    writable setup. Now it is refused readonly, before any store opens for
    writing, and no registry store is created."""
    from keri.cli.common import existing
    v1_issuer(registry=False, head="2.0")
    before = all_stores(scratch)

    def poisoned(*a, **k):
        raise AssertionError("writable setup before the H-8 check")
    monkeypatch.setattr(existing, "setupHby", poisoned)
    monkeypatch.setattr("keri.cli.commands.vc.registry.incept.setupHby", poisoned)
    rc, out, err = cli(*INCEPT, "--name", V1, "--alias", "iss", "--registry-name", "reg")
    assert rc == 5 and out == "" and err_code(err) == "REGISTRY_VERSION_UNSUPPORTED"
    assert all_stores(scratch) == before and not os.path.exists(os.path.join(scratch.primary, "keri", "reg", V1))


@pytest.mark.parametrize("argv,rc_,code_", [
    (("--alias", "nobody"), 3, "ALIAS_NOT_FOUND"),
    (("--alias", "iss", "--registry-name", "reg"), 5, "REGISTRY_EXISTS"),
])
def test_incept_prechecks(cli, scratch, monkeypatch, no_input, argv, rc_, code_):
    from keri.cli.commands.vc.registry import incept
    v1_issuer()
    before = all_stores(scratch)
    monkeypatch.setattr(incept, "setupHby", lambda *a, **k: (_ for _ in ()).throw(AssertionError("writable")))
    rc, out, err = cli(*INCEPT, "--name", V1, *argv)
    assert rc == rc_ and out == "" and err_code(err) == code_
    assert all_stores(scratch) == before


def test_incept_group_issuer_without_usage_needs_input_before_effects(cli, scratch, no_input):
    """The legacy command called input() for a group issuer's --usage after
    the anchor was written; now it is asked first, bounded, and without a
    terminal it is INPUT_REQUIRED (8) with nothing changed."""
    from tests.cli.services.test_identifiers_read import build
    build("grp", aliases=("m1",), group=True, version=__import__("keri.kering", fromlist=["Vrsn_1_0"]).Vrsn_1_0)
    before = all_stores(scratch, "grp")
    rc, out, err = cli(*INCEPT, "--name", "grp", "--alias", "grp", "--registry-name", "r")
    assert rc == 8 and out == "" and err_code(err) == "INPUT_REQUIRED" and "--usage" in err
    assert all_stores(scratch, "grp") == before


@pytest.mark.parametrize("site", ["Regery", "Counselor", "Notifier", "MailboxDirector", "Registrar", "DoDoer"])
def test_incept_constructor_failure_closes_every_store(cli, scratch, monkeypatch, no_input, site):
    """D-VC-CREATE-HANDLE on registry incept: a failure at any constructor
    after the Habery opened, including Registrar and the DoDoer base (W-51
    review M1), closes every store it opened."""
    from hio.base import doing
    from keri.cli.commands.vc.registry import incept

    def boom(*a, **k):
        raise RuntimeError("late constructor")
    v1_issuer(registry=False)
    if site == "DoDoer":
        monkeypatch.setattr(doing.DoDoer, "__init__", own_base_fails(incept.RegistryInceptor, doing.DoDoer.__init__, boom))
    else:
        monkeypatch.setattr(incept, site, boom)
    rc, out, err = cli(*INCEPT, "--name", V1, "--alias", "iss", "--registry-name", "reg")
    assert rc == 1 and "late constructor" not in out + err
    assert reopenable()


# ---------------------------------------------------------------------------
# vc create
# ---------------------------------------------------------------------------

def create_argv(made, *more):
    return (*CREATE, "--name", V1, "--alias", "iss", "--registry-name", "reg", "--schema", made.schema, *more)


@pytest.mark.parametrize("kind", ["bad-json", "missing-file", "nothing"])
def test_create_inputs_are_read_once_and_typed(cli, scratch, tmp_path, monkeypatch, no_input, kind):
    """B10: --data/--edges/--rules/--credential files are read once through a
    closed handle; a decode failure or a missing file is typed, before any
    store opens."""
    import builtins
    made = v1_issuer()
    before = all_stores(scratch)
    bad = tmp_path / "data.json"
    bad.write_text("{not json")
    opened = []
    real_open = builtins.open

    def tracking(path, *a, **k):
        f = real_open(path, *a, **k)
        if str(path) == str(bad):
            opened.append(f)
        return f
    monkeypatch.setattr(builtins, "open", tracking)
    argv = {"bad-json": ("--data", f"@{bad}"), "missing-file": ("--data", f"@{tmp_path / 'none.json'}"),
            "nothing": ()}[kind]
    rc, out, err = cli(*create_argv(made, *argv))
    expected = {"bad-json": (2, "INVALID_ARGUMENT"), "missing-file": (3, "INPUT_FILE_NOT_FOUND"),
                "nothing": (2, "MISSING_ARGUMENT")}[kind]
    assert (rc, err_code(err)) == expected and out == ""
    assert all(f.closed for f in opened) and len(opened) == (1 if kind == "bad-json" else 0)
    assert all_stores(scratch) == before


@pytest.mark.parametrize("change,rc_,code_", [
    ({"registry": "nope"}, 3, "REGISTRY_NOT_FOUND"),
    ({"schema": "E" + "Q" * 43}, 3, "SCHEMA_NOT_FOUND"),
    ({"recipient": "nobody"}, 3, "RECIPIENT_NOT_FOUND"),
    ({"alias": "nobody"}, 3, "ALIAS_NOT_FOUND"),
])
def test_create_prechecks_refuse_before_writable_setup(cli, scratch, monkeypatch, no_input, change, rc_, code_):
    from keri.cli.commands.vc import create
    made = v1_issuer()
    before = all_stores(scratch)
    monkeypatch.setattr(create.existing, "setupHby", lambda *a, **k: (_ for _ in ()).throw(AssertionError("writable")))
    argv = [*CREATE, "--name", V1, "--alias", change.get("alias", "iss"),
            "--registry-name", change.get("registry", "reg"), "--schema", change.get("schema", made.schema),
            "--data", json.dumps({"n": "x"})]
    if "recipient" in change:
        argv += ["--recipient", change["recipient"]]
    rc, out, err = cli(*argv)
    assert rc == rc_ and out == "" and err_code(err) == code_
    assert all_stores(scratch) == before


@pytest.mark.parametrize("site", ["Regery", "Counselor", "Registrar", "Notifier", "MailboxDirector",
                                  "Credentialer", "DoDoer"])
def test_create_handle_every_owner_closes_on_a_constructor_failure(cli, scratch, monkeypatch, no_input, site):
    """D-VC-CREATE-HANDLE: a failure at any constructor after the Habery
    opened closes the Habery, the Reger and the Noter (whichever opened),
    and keeps the primary failure."""
    from hio.base import doing
    from keri.cli.commands.vc import create
    made = v1_issuer()

    def boom(*a, **k):
        raise RuntimeError("constructor " + site)
    if site == "DoDoer":
        monkeypatch.setattr(doing.DoDoer, "__init__", own_base_fails(create.CredentialIssuer, doing.DoDoer.__init__, boom))
    else:
        monkeypatch.setattr(create, site, boom)
    rc, out, err = cli(*create_argv(made, "--data", json.dumps({"n": "x"})))
    assert rc == 1 and out == "" and err_code(err) == "INTERNAL_ERROR"
    assert reopenable()


def test_create_invalid_credential_is_typed_and_closes_every_owner(cli, scratch, no_input):
    """The legacy command printed the library text and handed a half-built
    doer to hio; now it is CREDENTIAL_INVALID (2) and every store closes."""
    made = v1_issuer()
    rc, out, err = cli(*create_argv(made, "--data", json.dumps({"n": 5})))
    assert rc == 2 and out == "" and err_code(err) == "CREDENTIAL_INVALID"
    assert "is not of type" not in err
    assert reopenable()


def test_create_handle_regery_setup_failure_closes_its_reger(cli, scratch, monkeypatch, no_input):
    """The Reger is registered before Regery.setup runs, so a failure inside
    Regery still closes it (it was the open store D-VC-CREATE-HANDLE lost)."""
    from keri.vdr import credentialing
    made = v1_issuer()

    def boom(self):
        raise RuntimeError("Regery.setup")
    monkeypatch.setattr(credentialing.Regery, "setup", boom)
    rc, out, err = cli(*create_argv(made, "--data", json.dumps({"n": "x"})))
    assert rc == 1 and err_code(err) == "INTERNAL_ERROR"
    assert reopenable()


# ---------------------------------------------------------------------------
# vc revoke
# ---------------------------------------------------------------------------

def revoke_argv(made, *more):
    return (*REVOKE, "--name", V1, "--alias", "iss", "--registry-name", "reg", "--said", made.said, *more)


def test_revoke_prechecks_refuse_before_writable_setup(cli, scratch, monkeypatch, no_input):
    from keri.cli.commands.vc import revoke
    made = v1_issuer(credential=True)
    before = all_stores(scratch)
    monkeypatch.setattr(revoke, "setupHby", lambda *a, **k: (_ for _ in ()).throw(AssertionError("writable")))
    cases = [
        ((*REVOKE, "--name", V1, "--alias", "iss", "--registry-name", "reg"), 2, "MISSING_ARGUMENT"),
        ((*REVOKE, "--name", V1, "--alias", "iss", "--registry-name", "nope", "--said", made.said), 3,
         "REGISTRY_NOT_FOUND"),                                     # legacy printed it and exited 0
        ((*REVOKE, "--name", V1, "--alias", "iss", "--registry-name", "reg", "--said", "E" + "Q" * 43), 3,
         "CREDENTIAL_NOT_FOUND"),                                   # legacy printed it and exited 0
        ((*REVOKE, "--name", V1, "--alias", "nobody", "--registry-name", "reg", "--said", made.said), 3,
         "ALIAS_NOT_FOUND"),
        (revoke_argv(made, "--send", "nobody"), 3, "RECIPIENT_NOT_FOUND"),   # legacy: after the revocation
    ]
    for argv, rc_, code_ in cases:
        rc, out, err = cli(*argv)
        assert (rc, err_code(err), out) == (rc_, code_, ""), argv
    assert all_stores(scratch) == before and tel_state(made) == "iss"


def test_revoke_an_already_revoked_credential_is_refused_before_effects(cli, scratch, no_input):
    """The legacy state check let a revoked credential through, and the
    library then failed with a duplicitous-event error after writable
    setup; now it is CREDENTIAL_NOT_REVOCABLE (5) and nothing changes."""
    made = v1_issuer(credential=True, revoked=True)
    before = all_stores(scratch)
    rc, out, err = cli(*revoke_argv(made))
    assert rc == 5 and out == "" and err_code(err) == "CREDENTIAL_NOT_REVOCABLE"
    assert all_stores(scratch) == before and tel_state(made) == "rev"


@pytest.mark.parametrize("site", ["Regery", "Counselor", "Registrar", "Notifier", "MailboxDirector", "DoDoer"])
def test_revoke_constructor_failure_closes_every_store(cli, scratch, monkeypatch, no_input, site):
    from hio.base import doing
    from keri.cli.commands.vc import revoke
    made = v1_issuer(credential=True)

    def boom(*a, **k):
        raise RuntimeError("late")
    if site == "DoDoer":
        monkeypatch.setattr(doing.DoDoer, "__init__", own_base_fails(revoke.RevokeDoer, doing.DoDoer.__init__, boom))
    else:
        monkeypatch.setattr(revoke, site, boom)
    sn = kel_sn(made)
    rc, out, err = cli(*revoke_argv(made))
    assert rc == 1 and err_code(err) == "INTERNAL_ERROR"
    assert reopenable() and tel_state(made) == "iss" and kel_sn(made) == sn


# ---------------------------------------------------------------------------
# end to end, one process per invocation (legacy leaves hold their stores
# until the process exits)
# ---------------------------------------------------------------------------

def run_kli(tmp_path, *argv):
    import subprocess
    import sys
    import pysodium
    env = {k: v for k, v in os.environ.items() if not k.startswith("KLI_")}
    env.update(HOME=str(tmp_path), NO_COLOR="1",
               DYLD_FALLBACK_LIBRARY_PATH=os.path.dirname(os.path.realpath(pysodium.sodium._name)))
    proc = subprocess.run([sys.executable, "-m", "keri.cli.kli", *argv], stdin=subprocess.DEVNULL,
                          capture_output=True, text=True, env=env, cwd=str(tmp_path), timeout=120)
    return proc.returncode, proc.stdout, proc.stderr


def test_end_to_end_witnessless_v1_issuer_keeps_the_legacy_goals(tmp_path):
    """Registry inception, two issuances, revocation and the refusals, each
    in its own process: the legacy success lines and Registrar/Credentialer
    completion goals are unchanged (advisor W-51/A1: a second legacy
    issuance on the registry completes). The second registry inception is
    refused before writable setup: the first registry's anchor was written
    with the library's default KERI 2.0 version (advisor W-51/A5, H-8)."""
    K = ("--name", "e2e")
    assert run_kli(tmp_path, "init", *K, "--nopasscode", "--salt", "0ACDEyMzQ1Njc4OWxtbm9aBc")[0] == 0
    rc, out, err = run_kli(tmp_path, "incept", *K, "--alias", "iss", "--transferable", "--isith", "1", "--icount",
                           "1", "--nsith", "1", "--ncount", "1", "--toad", "0", "--version", "1.0")
    assert rc == 0, err
    rc, out, err = run_kli(tmp_path, *INCEPT, *K, "--alias", "iss", "--registry-name", "reg")
    assert rc == 0 and "Registry:  reg(" in out and "created for Identifier Prefix:" in out, err
    raw, said = credential_schema()
    (tmp_path / "schema.json").write_bytes(raw)
    assert run_kli(tmp_path, "vc", "schema", "import_", *K, "--schema", "schema.json")[0] == 0
    (tmp_path / "data.json").write_text(json.dumps({"n": "x"}))
    created = []
    for _ in range(2):
        rc, out, err = run_kli(tmp_path, *CREATE, *K, "--alias", "iss", "--registry-name", "reg", "--schema", said,
                               "--data", "@data.json")
        assert rc == 0 and out.strip().endswith("has been created."), err
        created.append(out.strip().splitlines()[-1].split()[0])
    rc, out, err = run_kli(tmp_path, *REVOKE, *K, "--alias", "iss", "--registry-name", "reg", "--said", created[0])
    assert rc == 0, err
    rc, out, err = run_kli(tmp_path, *REVOKE, *K, "--alias", "iss", "--registry-name", "reg", "--said", created[0])
    assert rc == 5 and err_code(err) == "CREDENTIAL_NOT_REVOCABLE"
    rc, out, err = run_kli(tmp_path, *INCEPT, *K, "--alias", "iss", "--registry-name", "second")
    assert rc == 5 and err_code(err) == "REGISTRY_VERSION_UNSUPPORTED" and out == ""


# ---------------------------------------------------------------------------
# catalog and sources
# ---------------------------------------------------------------------------

def test_s2_leaves_stay_legacy_without_sidecars():
    from keri.cli.common import catalog
    for path in S2:
        assert catalog.describe(path)["status"] == "legacy", path
        side = os.path.join(os.path.dirname(catalog.__file__), "..", "commands", *path[:-1], f"{path[-1]}.spec.json")
        assert not os.path.exists(side), path


def test_s2_sources_have_no_unguarded_input_or_print_and_return():
    import inspect
    import re
    for path in S2:
        source = inspect.getsource(importlib.import_module("keri.cli.commands." + ".".join(path)))
        code = "\n".join(line.split("#", 1)[0] for line in source.split('"""')[-1].splitlines()
                         if not line.lstrip().startswith("#"))
        assert not re.search(r"(?<![\w.])input\(", code), path
        assert not re.search(r"print\([^)]*\)\s*\n\s*return\b", source), path
        assert "return -1" not in source, path


# ===========================================================================
# W-52 / P3-T2-credentials S3, Path 1: vc import_ stays a legacy leaf (no
# sidecar, human output only) with in-place safety fixes (F-44, F-45).
# ===========================================================================

VCIMPORT = ("vc", "import_")
HOLDER = "w52h"


def holder(schema=True):
    """A separate keystore with no identifiers and no registry store,
    optionally holding the credential-shaped schema."""
    from keri.app import habbing
    from keri.core import Salter, Schemer
    hby = habbing.Habery(name=HOLDER, temp=False, salt=Salter(raw=b"w52holder0000000").qb64, free=True)
    try:
        if schema:
            raw, said = credential_schema()
            hby.db.schema.pin(keys=(said,), val=Schemer(raw=raw))
    finally:
        hby.close()


def issuer_stream(made, *parts, name=V1):
    """The issuer's material for ``made.said`` as a CESR stream, in the
    order given: "kel", "tel" (registry then credential) and "acdc" (the
    credential with its anchor attachment, as kli vc export writes it)."""
    from keri.app import serialize
    from keri.db import basing
    from keri.vdr.eventing import Reger
    parts = parts or ("kel", "tel", "acdc")
    db = basing.Baser(name=name, temp=False, reopen=True)
    reger = Reger(name=name, temp=False, reopen=True, db=db)
    out = bytearray()
    try:
        creder, *_ = reger.cloneCred(said=made.said)
        for part in parts:
            if part == "kel":
                for msg in db.clonePreIter(pre=creder.israid):
                    out.extend(msg)
            elif part == "tel":
                for pre in (creder.regid, creder.said):
                    for msg in reger.clonePreIter(pre=pre):
                        out.extend(msg)
            else:
                prefixer, number, diger = reger.cancs.get(keys=(creder.said,))
                out.extend(serialize(creder, prefixer, number, diger))
    finally:
        reger.close()
        db.close()
    return bytes(out)


def stream_file(tmp_path, data, fn="cred.cesr"):
    path = tmp_path / fn
    path.write_bytes(data)
    return str(path)


def holder_state(said):
    """(saved, creds row, escrows holding it, TEL ilk) in the holder."""
    from keri.cli.commands.vc import import_
    from keri.db.basing import Baser
    from keri.vdr.eventing import Reger
    db = Baser(name=HOLDER, temp=False, reopen=True)
    reger = Reger(name=HOLDER, temp=False, reopen=True, db=db)
    try:
        saved, pending, tel = import_.markers(reger, said)
        return saved, reger.creds.get(keys=(said,)) is not None, pending, tel
    finally:
        reger.close()
        db.close()


def import_argv(path, *more):
    return (*VCIMPORT, "--name", HOLDER, "--file", path, *more)


def count_passes(monkeypatch):
    from keri.cli.commands.vc import import_
    calls = []
    original = import_.ImportDoer.escrows

    def escrows(self):
        calls.append(1)
        return original(self)
    monkeypatch.setattr(import_.ImportDoer, "escrows", escrows)
    return calls


def test_import_said_full_stream_is_accepted_and_every_store_closes(cli, scratch, tmp_path, monkeypatch, no_input):
    """The success goal is saved plus a recorded TEL state. A keystore with
    no registry store still gets one (legacy kept). The Reger is closed: the
    legacy command left it open."""
    made = v1_issuer(credential=True)
    holder()
    reg = os.path.join(scratch.primary, "keri", "reg", HOLDER)
    assert not os.path.exists(reg)
    passes = count_passes(monkeypatch)
    rc, out, err = cli(*import_argv(stream_file(tmp_path, issuer_stream(made)), "--said", made.said))
    assert rc == 0 and out == "Credential successfully imported.\n"
    assert "every pending (escrowed) event in this keystore" in err and "already accepted" not in err
    assert holder_state(made.said) == (True, True, (), "iss")
    assert os.path.exists(reg) and reopenable(HOLDER)
    assert 1 <= len(passes) <= 7 + 2


def test_import_said_escrowed_credential_is_not_reported_imported(cli, scratch, tmp_path, monkeypatch, no_input):
    """F-44: the credential alone (no KEL, no TEL) is escrowed for its
    registry, and the Verifier still writes its creds row. The legacy
    command printed "Credential successfully imported." for it; now it is
    IMPORT_INCOMPLETE (5), says what it waits for, and stops after a pass
    that changes nothing (bounded, no wait for ever)."""
    made = v1_issuer(credential=True)
    holder()
    passes = count_passes(monkeypatch)
    rc, out, err = cli(*import_argv(stream_file(tmp_path, issuer_stream(made, "acdc")), "--said", made.said))
    assert rc == 5 and out == "" and err_code(err) == "IMPORT_INCOMPLETE" and "registry state" in err
    assert holder_state(made.said) == (False, True, ("mre",), None)
    assert len(passes) == 2 and reopenable(HOLDER)


def test_import_said_missing_schema_is_pending_not_imported(cli, scratch, tmp_path, no_input):
    made = v1_issuer(credential=True)
    holder(schema=False)
    rc, out, err = cli(*import_argv(stream_file(tmp_path, issuer_stream(made)), "--said", made.said))
    assert rc == 5 and out == "" and err_code(err) == "IMPORT_INCOMPLETE" and "schema" in err
    saved, creds, pending, _ = holder_state(made.said)
    assert (saved, creds, pending) == (False, True, ("mse",))


def test_import_said_out_of_order_stream_resolves_within_the_cap(cli, scratch, tmp_path, monkeypatch, no_input):
    """The credential first, then its TEL, then the KEL: escrow passes make
    progress and the credential is accepted within (messages + 2) passes."""
    from keri.cli.commands.vc import import_
    made = v1_issuer(credential=True)
    holder()
    data = issuer_stream(made, "acdc", "tel", "kel")
    passes = count_passes(monkeypatch)
    rc, out, err = cli(*import_argv(stream_file(tmp_path, data), "--said", made.said))
    assert rc == 0 and out == "Credential successfully imported.\n"
    assert holder_state(made.said)[0] is True
    assert len(passes) <= len(import_.stream_messages(data)) + 2


def test_import_said_passes_stop_at_messages_plus_two(cli, scratch, tmp_path, monkeypatch, no_input):
    """When every pass appears to change something, the cap still bounds
    the passes: one normal pass plus extra passes up to messages + 2."""
    from keri.cli.commands.vc import import_
    made = v1_issuer(credential=True)
    holder()
    data = issuer_stream(made, "acdc")
    ticks = iter(range(1000))
    monkeypatch.setattr(import_, "fingerprint", lambda *a: next(ticks))
    passes = count_passes(monkeypatch)
    rc, out, err = cli(*import_argv(stream_file(tmp_path, data), "--said", made.said))
    assert rc == 5 and err_code(err) == "IMPORT_INCOMPLETE"
    assert len(import_.stream_messages(data)) == 1 and len(passes) == 1 + 2


@pytest.mark.parametrize("outcome,rc_,code_", [("deadline", 7, "OPERATION_TIMEOUT"), ("cancel", 130, None)])
def test_import_said_budget_is_checked_between_passes(cli, scratch, tmp_path, monkeypatch, no_input,
                                                     outcome, rc_, code_):
    from keri.cli.commands.vc import import_
    from keri.cli.common import errors
    made = v1_issuer(credential=True)
    holder()

    def expired(self):
        if outcome == "cancel":
            raise errors.interrupted_error()
        return True
    monkeypatch.setattr(import_.Budget, "expired", expired)
    rc, out, err = cli(*import_argv(stream_file(tmp_path, issuer_stream(made, "acdc")), "--said", made.said))
    assert rc == rc_ and out == ""
    if code_:
        assert err_code(err) == code_ and "registry state" in err
    assert reopenable(HOLDER)


def test_import_said_absent_from_the_stream_is_refused_before_any_store(cli, scratch, tmp_path, monkeypatch, no_input):
    """The legacy command applied the stream, then waited for ever for a
    SAID the file did not hold. Now an effect-free enumeration refuses it
    before any store opens, and no registry store is created."""
    from keri.cli.commands.vc import import_
    made = v1_issuer(credential=True)
    holder()
    before = all_stores(scratch, HOLDER)
    monkeypatch.setattr(import_, "setupHby", lambda *a, **k: (_ for _ in ()).throw(AssertionError("writable")))
    path = stream_file(tmp_path, issuer_stream(made, "kel", "tel"))
    for said in (made.said, made.regk, "E" + "A" * 43):
        rc, out, err = cli(*import_argv(path, "--said", said))
        assert rc == 3 and out == "" and err_code(err) == "CREDENTIAL_NOT_IN_STREAM"
    assert all_stores(scratch, HOLDER) == before


@pytest.mark.parametrize("kind,rc_,code_", [("missing", 3, "INPUT_FILE_NOT_FOUND"), ("directory", 2, "INVALID_ARGUMENT")])
def test_import_unreadable_file_is_typed_before_any_store(cli, scratch, tmp_path, monkeypatch, no_input,
                                                         kind, rc_, code_):
    """The legacy command opened the keystore, then crashed on open()."""
    from keri.cli.commands.vc import import_
    holder()
    before = all_stores(scratch, HOLDER)
    monkeypatch.setattr(import_, "setupHby", lambda *a, **k: (_ for _ in ()).throw(AssertionError("writable")))
    path = str(tmp_path / "absent.cesr") if kind == "missing" else str(tmp_path)
    rc, out, err = cli(*import_argv(path))
    assert rc == rc_ and out == "" and err_code(err) == code_ and "--file" in err
    assert all_stores(scratch, HOLDER) == before


def test_import_reads_the_file_once_and_parses_those_bytes(cli, scratch, tmp_path, monkeypatch, no_input):
    """Frozen input: one open of --file, before any store; the bytes
    enumerated are the bytes applied, even if the file changes after."""
    from keri.cli.commands.vc import import_
    made = v1_issuer(credential=True)
    holder()
    path = stream_file(tmp_path, issuer_stream(made))
    opened = []
    real_open = builtins.open

    def spy(file, *a, **k):
        if str(file) == path:
            opened.append(1)
        return real_open(file, *a, **k)
    real_setup = import_.setupHby

    def setup(*a, **k):
        with real_open(path, "wb") as f:        # the file changes once the stores begin to open
            f.write(b"not a stream")
        return real_setup(*a, **k)
    monkeypatch.setattr(builtins, "open", spy)
    monkeypatch.setattr(import_, "setupHby", setup)
    rc, out, err = cli(*import_argv(path, "--said", made.said))
    assert rc == 0 and out == "Credential successfully imported.\n" and opened == [1]


def test_import_without_said_keeps_the_legacy_single_pass_and_silence(cli, scratch, tmp_path, monkeypatch, no_input):
    made = v1_issuer(credential=True)
    holder()
    passes = count_passes(monkeypatch)
    rc, out, err = cli(*import_argv(stream_file(tmp_path, issuer_stream(made))))
    assert rc == 0 and out == "" and "every pending (escrowed) event" in err
    assert len(passes) == 1 and holder_state(made.said)[0] is True and reopenable(HOLDER)
    rc, out, err = cli(*import_argv(stream_file(tmp_path, issuer_stream(made, "acdc"), "only.cesr")))
    assert rc == 0 and out == ""                 # no claim is made without --said, as before


def test_import_malformed_tail_keeps_the_legacy_partial_apply(cli, scratch, tmp_path, no_input):
    """Path 1 keeps the library's behaviour: the messages before a malformed
    tail are applied. The enumeration falls back to that same extractable
    prefix, so --said finds the credential when it precedes a truncated
    trailing message, and is refused before any store when the bytes after
    it make it unextractable (the processing parse drops it too)."""
    from keri.cli.commands.vc import import_
    from keri.core import Parser
    made = v1_issuer(credential=True)
    holder()
    full = issuer_stream(made)
    truncated = full + issuer_stream(made, "kel")[:40]
    assert Parser().parse(ims=bytes(truncated), processive=False) is None
    assert [d.serder.said for d in import_.stream_messages(truncated)][-1] == made.said
    rc, out, err = cli(*import_argv(stream_file(tmp_path, truncated), "--said", made.said))
    assert rc == 0 and out == "Credential successfully imported.\n"

    garbled = full + b"#garbage#" * 4
    assert made.said not in [d.serder.said for d in import_.stream_messages(garbled)]
    rc, out, err = cli(*import_argv(stream_file(tmp_path, garbled, "garbled.cesr"), "--said", made.said))
    assert rc == 3 and err_code(err) == "CREDENTIAL_NOT_IN_STREAM"


def test_import_again_and_revoked_are_noted_on_stderr(cli, scratch, tmp_path, no_input):
    """Saved is not "valid": a revoked credential is saved too, so its TEL
    state is reported. A re-import keeps the legacy line and notes that the
    credential was already accepted."""
    made = v1_issuer(credential=True, revoked=True)
    holder()
    path = stream_file(tmp_path, issuer_stream(made))
    rc, out, err = cli(*import_argv(path, "--said", made.said))
    assert rc == 0 and out == "Credential successfully imported.\n"
    assert "is revoked in its registry" in err and "already accepted" not in err
    assert holder_state(made.said)[3] == "rev"
    rc, out, err = cli(*import_argv(path, "--said", made.said))
    assert rc == 0 and out == "Credential successfully imported.\n" and "already accepted" in err


@pytest.mark.parametrize("site", ["Regery", "owned_reger", "Tevery", "Verifier", "uninited", "DoDoer"])
def test_import_constructor_failure_closes_every_store(cli, scratch, tmp_path, monkeypatch, no_input, site):
    """F-45 and D-VC-CREATE-HANDLE: a Verifier that is not set up is refused
    (it would drop credentials silently), and a failure anywhere in the
    constructor closes the Habery and the Reger."""
    import types
    from hio.base import doing
    from keri.cli.commands.vc import create, import_

    def boom(*a, **k):
        raise RuntimeError("late constructor")
    made = v1_issuer(credential=True)
    holder()
    if site == "DoDoer":
        monkeypatch.setattr(doing.DoDoer, "__init__", own_base_fails(import_.ImportDoer, doing.DoDoer.__init__, boom))
    elif site == "uninited":
        monkeypatch.setattr(import_, "Verifier", lambda **k: types.SimpleNamespace(inited=False))
    elif site == "owned_reger":
        real = create.owned_reger

        def late(owned, *a, **k):
            real(owned, *a, **k)
            raise RuntimeError("late constructor")
        monkeypatch.setattr(create, "owned_reger", late)
    else:
        monkeypatch.setattr(import_, site, boom)
    rc, out, err = cli(*import_argv(stream_file(tmp_path, issuer_stream(made)), "--said", made.said))
    assert rc == 1 and out == "" and "late constructor" not in err
    if site == "uninited":
        assert err_code(err) == "INTERNAL_ERROR"
    assert reopenable(HOLDER)


def test_import_runtime_failure_closes_every_store(cli, scratch, tmp_path, monkeypatch, no_input):
    from keri.cli.commands.vc import import_
    made = v1_issuer(credential=True)
    holder()
    monkeypatch.setattr(import_.ImportDoer, "escrows", lambda self: (_ for _ in ()).throw(RuntimeError("pass")))
    rc, out, err = cli(*import_argv(stream_file(tmp_path, issuer_stream(made)), "--said", made.said))
    assert rc == 1 and out == "" and reopenable(HOLDER)


def test_import_stays_a_human_only_legacy_leaf_and_discloses_the_escrow_pass(cli):
    import inspect
    from keri.cli.common import catalog
    from keri.cli.commands.vc import import_
    assert catalog.describe(VCIMPORT)["status"] == "legacy"
    assert catalog.describe(VCIMPORT)["formats"] == ["human"]
    side = os.path.join(os.path.dirname(catalog.__file__), "..", "commands", "vc", "import_.spec.json")
    assert not os.path.exists(side)
    rc, out, err = cli("--output", "json", *VCIMPORT, "--name", HOLDER, "--file", "x")
    assert rc == 2 and "UNSUPPORTED_CAPABILITY" in out + err
    rc, out, _ = cli(*VCIMPORT, "--help")
    assert rc == 0 and "every pending event" in " ".join(out.split())
    source = inspect.getsource(import_)
    code = source.split('"""', 2)[-1]
    assert "creds.get(" not in code and "while " not in code.replace("while not accepted(", "").replace("while ims", "")
    assert code.index("setupHby(name") < code.index("Verifier(hby")


def test_import_doer_direct_construction_runs_the_same_checks(scratch, tmp_path, no_input):
    """The vc package exports ImportDoer; a direct caller gets the same
    pre-store membership check and the (messages + 2) cap."""
    from keri.cli.commands.vc import import_
    from keri.cli.common import errors
    made = v1_issuer(credential=True)
    holder()
    before = all_stores(scratch, HOLDER)
    with pytest.raises(errors.KliError) as caught:
        import_.ImportDoer(name=HOLDER, base="", bran=None, file=stream_file(tmp_path, issuer_stream(made, "kel")),
                           said=made.said)
    assert caught.value.code == "CREDENTIAL_NOT_IN_STREAM" and all_stores(scratch, HOLDER) == before
    data = issuer_stream(made)
    doer = import_.ImportDoer(name=HOLDER, base="", bran=None, file=stream_file(tmp_path, data), said=made.said)
    try:
        assert doer.msgs == len(import_.stream_messages(data)) == 6 and doer.vry.inited
    finally:
        doer.exit()
    assert reopenable(HOLDER)
