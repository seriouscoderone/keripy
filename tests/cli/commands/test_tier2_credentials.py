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
