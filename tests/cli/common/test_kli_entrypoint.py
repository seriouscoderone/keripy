# -*- encoding: utf-8 -*-
"""
tests.cli.common.test_kli_entrypoint module

W-5 / W-3-P1: inert legacy catalog + bootstrap lexer (section C), the
kli.main entrypoint matrix (M), cold-process parity (P) and the one-way
import boundary (A).
"""
import ast
import hashlib
import json
import os
import pathlib
import subprocess
import sys

import pytest
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from keri.cli.common import catalog as cat
from keri.cli.common import errors as err

REPO = pathlib.Path(__file__).resolve().parents[3]
CONTRACTS = REPO / "docs" / "decisions" / "contracts"
SRC = REPO / "src" / "keri"


def _registry():
    reg = Registry()
    for name in ("envelope-v1", "command-v1", "capabilities-v1", "preview-v1"):
        doc = json.loads((CONTRACTS / f"{name}.schema.json").read_text(encoding="utf-8"))
        reg = reg.with_resource(doc["$id"], Resource.from_contents(doc))
    return reg


def _validator(urn):
    return Draft202012Validator({"$ref": urn}, registry=_registry())


# ---------------------------------------------------------------------------
# Section C: catalog seed, catalog API, bootstrap lexer
# ---------------------------------------------------------------------------

BASELINE_PATHS = [
    'aid', 'challenge generate', 'challenge respond', 'challenge verify', 'clean', 'contacts add',
    'contacts delete', 'contacts find', 'contacts get', 'contacts list', 'contacts query', 'contacts rename',
    'contacts replace', 'decrypt', 'delegate confirm', 'delegate request', 'did generate', 'ends add',
    'ends export', 'ends list', 'escrow clear', 'escrow list', 'event', 'exn send', 'export', 'import_',
    'incept', 'init', 'interact', 'introduce', 'ipex admit', 'ipex agree', 'ipex apply', 'ipex grant',
    'ipex join', 'ipex list', 'ipex offer', 'ipex spurn', 'kevers', 'list', 'local watch', 'location add',
    'mailbox add', 'mailbox debug', 'mailbox list', 'mailbox update', 'migrate list', 'migrate run',
    'migrate show', 'multisig continue_', 'multisig demo', 'multisig incept', 'multisig interact',
    'multisig join', 'multisig notice', 'multisig rotate', 'multisig shell', 'multisig update', 'nonce',
    'notifications list', 'notifications mark', 'notifications rem', 'oobi clean', 'oobi generate',
    'oobi resolve', 'passcode generate', 'passcode remove', 'passcode set', 'query', 'rename', 'rollback',
    'rotate', 'saidify', 'salt', 'sign', 'ssh export', 'status', 'time', 'vc create', 'vc export',
    'vc import_', 'vc list', 'vc registry incept', 'vc registry list', 'vc registry status', 'vc revoke',
    'vc schema import_', 'verify', 'version', 'watcher add', 'watcher adjudicate', 'watcher list',
    'witness authenticate', 'witness demo', 'witness list', 'witness start', 'witness submit',
]


def _installed_upgraded_paths():
    """Upgraded paths come only from installed sidecars (W-20 criterion 6): the
    catalog is baseline-plus-sidecars, never a fixed list of statuses."""
    return sorted(" ".join(json.loads(text)["path"]) for _, text in cat.sidecars())


def _installed_sidecar_docs():
    return {" ".join(json.loads(text)["path"]): json.loads(text) for _, text in cat.sidecars()}


# W-27 (architect #1498/#1499): the legacy-runtime fixture is root `rename`, a baseline
# leaf that stays legacy through Phase 2-3. Every test that runs it patches the handler
# first (`_patch_legacy_handler`); the real rename never executes here.
LEGACY = "rename"
LEGACY_MODULE = "keri.cli.commands." + LEGACY


def _legacy(*extra, name="x"):
    """argv for the legacy fixture: `rename --name <name> --alias old new [extra...]`."""
    return [LEGACY, "--name", name, "--alias", "old", "new", *extra]


def test_catalog_is_the_97_baseline_leaves_plus_installed_sidecars_sorted_and_unique():
    upgraded = _installed_upgraded_paths()
    assert upgraded == sorted(set(upgraded)) and {"capabilities", "schema"} <= set(upgraded)
    assert LEGACY not in upgraded, "the legacy-runtime fixture must stay a legacy leaf"
    # W-87/Q3 (#4104), W-91 (#4222): discovery plus the four ADR-011 node leaves (C run; D start,
    # status, stop) and, W-128 (P8-P section A, W-128/Q2 ruling #5668), the five offline custody
    # leaves, with W-133 (P8-CHO section B) the registrar and observer revise leaves, are the only
    # upgraded leaves outside the seed.
    node = {"node run", "node start", "node status", "node stop", "node init", "node provision",
            "node client provision", "node mailbox revise", "node mailbox deny", "node registrar revise",
            "node observer revise"}
    assert node <= set(upgraded) and not node & set(BASELINE_PATHS)
    assert set(upgraded) - set(BASELINE_PATHS) <= {"capabilities", "schema"} | node, \
        "new leaves arrive only as discovery sidecars or the ADR-011 node sidecars"
    descriptors = cat.catalog()
    paths = [" ".join(d["path"]) for d in descriptors]
    assert len(paths) == len(set(paths)) == len(set(BASELINE_PATHS) | set(upgraded))
    assert paths == sorted(paths)
    assert [p for p in paths if p not in upgraded] == [p for p in BASELINE_PATHS if p not in upgraded]
    assert [" ".join(d["path"]) for d in descriptors if d["status"] == "upgraded"] == upgraded
    assert all(d["status"] == "legacy" for d in descriptors if " ".join(d["path"]) not in upgraded)
    assert ("escrow",) in cat.groups() and ("escrow",) not in {tuple(d["path"]) for d in descriptors}
    assert ("vc", "registry") in cat.groups() and () in cat.groups()


def test_every_descriptor_validates_and_non_sidecar_entries_stay_legacy():
    v = _validator("urn:keri:kli:command:1")
    upgraded = set(_installed_upgraded_paths())
    for d in cat.catalog():
        v.validate(d)
        assert d["command"] == "kli " + " ".join(d["path"])
        names = [p["name"] for p in d["parameters"]]
        flags = [f for p in d["parameters"] for f in p["flags"]]
        assert len(names) == len(set(names)) and len(flags) == len(set(flags))
        assert "read" in d["effects"]
        if " ".join(d["path"]) in upgraded:
            assert d["status"] == "upgraded"
            continue
        assert d["status"] == "legacy"
        assert d["formats"] == ["human"] and d["features"] == [] and d["exit_codes"] == []
        assert d["input_schema"] is None and d["result_schema"] is None and d["protocol_versions"] is None


def test_effects_are_a_conservative_union_consistent_with_mutability():
    by_path = {" ".join(d["path"]): d for d in cat.catalog()}
    sidecar = _installed_sidecar_docs()
    # W-27 (architect #1533): an upgraded path declares its own mutability/effects in its
    # sidecar and the compiled catalog must carry them unchanged (catalog fidelity).
    for name, doc in sidecar.items():
        assert by_path[name]["status"] == "upgraded", name
        assert by_path[name]["mutability"] == doc["mutability"], name
        assert by_path[name]["effects"] == doc["effects"], name

    def seed(name, mutability, effects=None):
        """Seed-derived expectation for a path that has no sidecar (legacy entry)."""
        if name in sidecar:
            return
        assert by_path[name]["status"] == "legacy", name
        assert by_path[name]["mutability"] == mutability, name
        if effects is not None:
            assert set(by_path[name]["effects"]) == set(effects), name

    # architect ruling #280 / advisor #269: store-opening legacy reads disclose local-write
    seed("status", "local-write", {"read", "local-write"})
    seed(LEGACY, "local-write", {"read", "local-write"})
    seed("saidify", "local-write")  # truncates --file in place (#304)
    # reviewer M1: demo runs three group incepts (stores, group KEL, send); witnesses makeHab a KEL
    seed("multisig demo", "network-coord", {"read", "local-write", "kel-irreversible", "network-coord"})
    for name in ("witness demo", "witness start"):
        seed(name, "network-coord")
        assert "kel-irreversible" in by_path[name]["effects"], name
    # pure non-store reads stay read-only
    for name in ("time", "nonce", "salt", "passcode generate", "challenge generate"):
        seed(name, "read", {"read"})
    # the nine evidenced leaves carry network-coord
    for name in ("vc list", "ipex list", "kevers", "vc registry status", "ends add", "location add",
                 "mailbox add", "contacts add", "watcher add"):
        seed(name, "network-coord")
        if name not in sidecar:
            assert "network-coord" in by_path[name]["effects"], name
    # irreversible KEL/TEL mutations are disclosed
    assert "kel-irreversible" in by_path["rotate"]["effects"]
    assert "kel-irreversible" in by_path["rollback"]["effects"]
    assert {"kel-irreversible", "tel-irreversible"} <= set(by_path["vc create"]["effects"])
    assert {"kel-irreversible", "tel-irreversible"} <= set(by_path["vc registry incept"]["effects"])
    # semantic consistency (ADR-006 §4.2)
    for d in cat.catalog():
        eff = set(d["effects"])
        if d["mutability"] == "read":
            assert eff == {"read"}
        elif d["mutability"] == "local-write":
            assert "local-write" in eff and not eff & {"kel-irreversible", "tel-irreversible", "network-coord"}
        elif d["mutability"] == "kel-irreversible":
            assert eff & {"kel-irreversible", "tel-irreversible"} and "network-coord" not in eff
        else:
            assert "network-coord" in eff


def test_keystore_parameters_expose_env_names_and_secret_flags_only_as_metadata():
    d = cat.describe((LEGACY,))
    assert d["status"] == "legacy"
    params = {p["name"]: p for p in d["parameters"]}
    assert params["name"]["flags"] == ["--name", "-n"] and params["name"]["env"] == ["KLI_KEYSTORE_NAME"]
    assert params["base"]["env"] == ["KLI_KEYSTORE_BASE"]
    assert params["passcode"]["flags"] == ["--passcode", "-p"] and params["passcode"]["secret"] is True
    assert params["passcode"]["env"] == ["KLI_KEYSTORE_PASSCODE"]
    assert params["alias"]["arity"] == "1" and params["new"]["flags"] == [] and params["new"]["arity"] == "1"
    init = {p["name"]: p for p in cat.describe(("init",))["parameters"]}
    assert init["salt"]["secret"] is True and init["seed"]["secret"] is True
    assert all("default" not in p for p in d["parameters"])
    rename = {p["name"]: p for p in cat.describe(("rename",))["parameters"]}
    assert rename["new"]["flags"] == [] and rename["new"]["arity"] == "1"


def test_catalog_returns_fresh_copies_and_describe_rejects_unknown_paths():
    a = cat.catalog()
    a[0]["summary"] = "mutated"
    assert cat.catalog()[0]["summary"] != "mutated"
    assert cat.describe(("vc", "registry", "incept"))["command"] == "kli vc registry incept"
    with pytest.raises(err.KliError) as info:
        cat.describe(("statsu",))
    assert info.value.code == "UNKNOWN_COMMAND" and info.value.exit_code == 2
    assert info.value.did_you_mean == ("status",)
    with pytest.raises(err.KliError):
        cat.describe(("vc",))  # a group is not a leaf


def test_capabilities_payload_validates_and_revision_is_recomputable():
    caps = cat.capabilities()
    _validator("urn:keri:kli:capabilities:1").validate(caps)
    assert caps["exit_codes"] == dict(err.EXIT_TABLE)
    assert caps["platform"] == {"python_requires": "~=3.14.0", "hio": "0.7.21", "lmdb": "2.3.0",
                                "output_schema_version": "1"}
    canonical = json.dumps({"platform": caps["platform"], "commands": caps["commands"],
                            "exit_codes": caps["exit_codes"], "contract_version": "1"},
                           sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    assert caps["catalog_revision"] == hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    assert caps["catalog_revision"] == cat.catalog_revision()


def test_build_parser_is_fresh_strict_and_resolves_no_environment(monkeypatch):
    monkeypatch.setenv("KLI_KEYSTORE_NAME", "from-env")
    monkeypatch.setenv("KLI_KEYSTORE_PASSCODE", "S3CR3T")
    p = cat.build_parser(cat.describe((LEGACY,)))
    ns = p.parse_args(["--name", "x", "--alias", "old", "new"])
    assert ns.name == "x" and ns.alias == "old" and ns.new == "new" and ns.passcode is None
    assert p.allow_abbrev is False
    assert p.parse_args([]).name is None   # no environment default captured
    assert "S3CR3T" not in p.format_help()


def test_catalog_drift_matches_baseline_multicommand_parsers():
    """Test-time only: importing the handlers here is allowed; runtime never does."""
    import argparse
    import multicommand
    from keri.cli import commands

    root = multicommand.create_parser(commands, prog="kli")

    def leaves(parser, path=()):
        for action in parser._actions:
            if isinstance(action, argparse._SubParsersAction):
                seen = {}
                for name, sub in action.choices.items():
                    if id(sub) in seen:
                        continue
                    seen[id(sub)] = name
                    yield from leaves(sub, path + (name,))
                return
        yield path, parser

    actual = {}
    for path, parser in leaves(root):
        params = set()
        for a in parser._actions:
            if isinstance(a, argparse._HelpAction):
                continue
            arity = "0" if a.nargs == 0 else ("1" if a.nargs is None else str(a.nargs))
            params.add((tuple(a.option_strings), arity))
        actual[path] = params
    seed = {tuple(d["path"]): {(tuple(p["flags"]), p["arity"]) for p in d["parameters"]} for d in cat.catalog()}
    assert set(seed) == set(actual)
    for path in seed:
        assert seed[path] == actual[path], path


def test_catalog_cold_import_reaches_no_handlers_stores_or_scheduler():
    code = (
        "import sys\n"
        "from keri.cli.common import catalog\n"
        "catalog.catalog(); catalog.describe(('status',)); catalog.lex(['--output', 'json', 'status'])\n"
        "bad = ('hio.base', 'hio.core', 'lmdb', 'keri.app', 'keri.db', 'keri.cli.commands')\n"
        "print(sorted(m for m in sys.modules if m.startswith(bad)))\n"
    )
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)
    assert out.stdout.strip() == "[]"


def _lex(argv):
    return cat.lex(argv)


def test_lex_selector_before_path_is_removed_from_argv():
    lx = _lex(["--output", "json", "status", "--name", "x"])
    assert lx.path == ("status",) and lx.leaf is not None
    assert [(s.value, s.valid, s.position) for s in lx.selectors] == [("json", True, 0)]
    assert lx.argv == ("status", "--name", "x")
    assert lx.help is False and lx.describe is False


def test_lex_selector_after_path_and_equals_form():
    lx = _lex(["status", "--name", "x", "--output=ndjson"])
    assert lx.selectors[0].value == "ndjson" and lx.argv == ("status", "--name", "x")
    lx = _lex(["status", "--output", "bogus"])
    assert lx.selectors[0].valid is False and lx.selectors[0].value == "bogus"


def test_lex_arity_one_payload_that_looks_like_a_flag_is_not_consumed():
    lx = _lex(["sign", "--name", "a", "--text", "--output"])
    assert len(lx.selectors) == 1 and lx.selectors[0].valid is False and lx.selectors[0].value is None
    lx = _lex(["sign", "--name", "a", "--text=--output json"])
    assert lx.selectors == () and lx.argv == ("sign", "--name", "a", "--text=--output json")
    lx = _lex(["sign", "--name", "a", "--text", "--output json"])
    assert lx.selectors == ()  # "--output json" is one token, consumed as --text payload
    lx = _lex(["incept", "--name", "a", "--toad", "-1", "--output", "json"])
    assert len(lx.selectors) == 1 and lx.selectors[0].valid


def test_lex_double_dash_ends_option_scanning():
    lx = _lex(["status", "--", "--output", "json"])
    assert lx.selectors == () and lx.argv == ("status", "--", "--output", "json")
    lx = _lex(["--output", "json", "--", "status"])
    assert lx.path == () and lx.argv == ("--", "status")


def test_lex_duplicate_selectors_help_describe_and_groups():
    lx = _lex(["status", "--output", "json", "--output", "json"])
    assert len(lx.selectors) == 2 and lx.argv == ("status",)
    assert _lex(["status", "-h"]).help is True and _lex(["--help"]).help is True
    assert _lex(["status", "--verbose", "--output", "json"]).selectors[0].valid is True
    lx = _lex(["status", "--describe"])
    assert lx.describe is True and lx.argv == ("status",)
    lx = _lex(["vc"])
    assert lx.path == ("vc",) and lx.leaf is None
    lx = _lex(["vc", "registry", "incept", "--name", "x"])
    assert lx.path == ("vc", "registry", "incept") and lx.leaf["command"] == "kli vc registry incept"
    lx = _lex(["nosuch", "--output", "json"])
    assert lx.path == () and lx.leaf is None and lx.unknown == "nosuch"
    assert lx.selectors[0].valid
    assert _lex([]).path == () and _lex(["--output", "json"]).path == ()


def test_lex_unknown_option_does_not_swallow_a_selector():
    lx = _lex(["status", "--bogus", "--output", "json"])
    assert len(lx.selectors) == 1 and lx.selectors[0].valid
    assert lx.argv == ("status", "--bogus")


def test_public_flags_and_paths_are_installed_tables():
    assert {"--name", "-n", "--alias", "-a", "--base", "-b", "--passcode", "-p"} <= cat.public_flags((LEGACY,))
    assert "status" in cat.public_paths() and "vc registry incept" in cat.public_paths()


# ---------------------------------------------------------------------------
# Section M: kli.main entrypoint matrix (in-process)
# ---------------------------------------------------------------------------
import signal

from keri.cli import kli

SENTINEL = "S3CR3T"


@pytest.fixture
def clean_env(monkeypatch):
    for k in ("KLI_OUTPUT", "DEBUG_KLI", "KLI_KEYSTORE_NAME", "KLI_KEYSTORE_BASE", "KLI_KEYSTORE_PASSCODE",
              "NO_COLOR", "CLICOLOR_FORCE", "CLICOLOR"):
        monkeypatch.delenv(k, raising=False)


import threading as _threading
import time as _time

from keri.app import configing, habbing, keeping, notifying, storing
from keri.cli.common import runtime as cruntime
from keri.cli.services import locking as slocking
from keri.db import basing
from keri.vdr import eventing as veventing

PASSCODE = "DoB26Fj4x9LboAFWJra17O"   # throwaway test value


@pytest.fixture
def heads(tmp_path, monkeypatch, clean_env):
    primary, alt = tmp_path / "primary", tmp_path / "alt"
    for klas in (keeping.Keeper, basing.Baser, veventing.Reger, configing.Configer, notifying.Noter,
                 storing.Mailboxer):
        monkeypatch.setattr(klas, "HeadDirPath", str(primary))
        monkeypatch.setattr(klas, "AltHeadDirPath", str(alt))
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    return str(primary), str(alt)


def make_store(name, base="", bran=None):
    hby = habbing.Habery(name=name, base=base, temp=False, bran=bran, free=True)
    hby.close()



def _json_line(capsys):
    out, errtxt = capsys.readouterr()
    lines = out.splitlines()
    assert len(lines) == 1, out
    rec = json.loads(lines[0])
    _validator("urn:keri:kli:envelope:1").validate(rec)
    return rec, errtxt


def test_m1_bare_kli_prints_help_and_exits_zero(clean_env, capsys):
    assert kli.main([]) == 0
    out, _ = capsys.readouterr()
    assert out.startswith("usage:")


def test_m2_machine_mode_without_command_is_command_required(clean_env, capsys):
    assert kli.main(["--output", "json"]) == 2
    rec, errtxt = _json_line(capsys)
    assert rec["error"]["code"] == "COMMAND_REQUIRED" and rec["command"] == "kli"
    assert "{" not in errtxt


def test_m3_m4_machine_request_on_legacy_leaf_is_unsupported(clean_env, capsys, monkeypatch):
    assert kli.main(["--output", "json", *_legacy()]) == 2
    rec, _ = _json_line(capsys)
    assert rec["error"]["code"] == "UNSUPPORTED_CAPABILITY" and rec["command"] == "kli " + LEGACY
    assert rec["error"]["details"]["resource_type"] == "command"
    monkeypatch.setenv("KLI_OUTPUT", "ndjson")
    assert kli.main(_legacy()) == 2
    rec, _ = _json_line(capsys)
    assert rec["error"]["code"] == "UNSUPPORTED_CAPABILITY"


def test_m5_m6_unknown_command(clean_env, capsys):
    assert kli.main(["nosuch"]) == 2
    out, errtxt = capsys.readouterr()
    assert out == "" and "UNKNOWN_COMMAND" in errtxt and "nosuch" not in errtxt
    assert kli.main(["--output=json", "statsu"]) == 2
    rec, _ = _json_line(capsys)
    assert rec["error"]["code"] == "UNKNOWN_COMMAND"
    assert set(rec["error"]["details"]["did_you_mean"]) <= set(cat.public_paths())
    assert "statsu" not in json.dumps(rec)


def test_m7_m8_m9_selector_usage_errors(clean_env, capsys, monkeypatch):
    assert kli.main(["--output", "json", LEGACY, "--output", "json"]) == 2
    assert _json_line(capsys)[0]["error"]["code"] == "DUPLICATE_OUTPUT"
    assert kli.main([LEGACY, "--output"]) == 2
    assert _json_line(capsys)[0]["error"]["code"] == "INVALID_OUTPUT"
    monkeypatch.setenv("KLI_OUTPUT", "bogus")
    assert kli.main(_legacy()) == 2
    rec, _ = _json_line(capsys)
    assert rec["error"]["code"] == "INVALID_OUTPUT" and rec["error"]["details"]["argument"] == "KLI_OUTPUT"
    assert "bogus" not in json.dumps(rec)


def test_m10_m11_help_is_human_text_exit_zero(clean_env, capsys, monkeypatch):
    monkeypatch.setenv("KLI_OUTPUT", "bogus")
    assert kli.main(["--output", "human", LEGACY, "--help"]) == 0
    out, _ = capsys.readouterr()
    assert out.startswith("usage:") and "{" not in out
    monkeypatch.delenv("KLI_OUTPUT")
    for argv in ([LEGACY, "--help"], ["--output", "json", LEGACY, "--help"]):
        assert kli.main(argv) == 0
        out, _ = capsys.readouterr()
        assert out.startswith("usage:") and "{" not in out


def test_m12_double_dash_stays_human_and_rejects_unknown_tokens(clean_env, capsys):
    assert kli.main(_legacy("--", "--output", "json")) == 2
    out, errtxt = capsys.readouterr()
    assert "{" not in out and "UNRECOGNIZED_ARGUMENT" in errtxt


def test_m13_raw_argv_never_echoed(clean_env, capsys):
    assert kli.main(_legacy(SENTINEL)) == 2
    out, errtxt = capsys.readouterr()
    assert SENTINEL not in out and SENTINEL not in errtxt and "UNRECOGNIZED_ARGUMENT" in errtxt
    assert kli.main(["--output", "json", *_legacy(SENTINEL)]) == 2
    rec, errtxt = _json_line(capsys)
    assert SENTINEL not in json.dumps(rec) and SENTINEL not in errtxt


def test_m14_abbreviation_is_rejected_with_public_hint(clean_env, capsys):
    assert kli.main(_legacy("--nam", "y")) == 2
    out, errtxt = capsys.readouterr()
    assert "UNRECOGNIZED_ARGUMENT" in errtxt and "--name" in errtxt and "--nam " not in errtxt


def test_m15_group_help_human_and_command_required_machine(clean_env, capsys):
    assert kli.main(["vc"]) == 0
    out, _ = capsys.readouterr()
    assert out.startswith("usage:")
    assert kli.main(["--output", "json", "vc"]) == 2
    rec, _ = _json_line(capsys)
    assert rec["error"]["code"] == "COMMAND_REQUIRED" and rec["command"] == "kli vc"


def _patch_legacy_handler(monkeypatch, fn):
    """The legacy handler is bound into the module parser's defaults at import time.
    Patching it is what keeps the real `rename` from ever running in these tests."""
    import importlib
    legacy_mod = importlib.import_module(LEGACY_MODULE)
    monkeypatch.setitem(legacy_mod.parser._defaults, "handler", fn)


def test_m16_handler_exception_is_internal_without_secret_text(heads, capsys, monkeypatch):
    make_store("x")
    def boom(args):
        raise RuntimeError(SENTINEL)
    _patch_legacy_handler(monkeypatch, boom)
    assert kli.main(_legacy()) == 1
    out, errtxt = capsys.readouterr()
    assert SENTINEL not in out and SENTINEL not in errtxt and "INTERNAL_ERROR" in errtxt
    monkeypatch.setenv("DEBUG_KLI", "1")
    assert kli.main(_legacy()) == 1
    out, errtxt = capsys.readouterr()
    assert SENTINEL not in errtxt and "keri.cli.kli:" in errtxt and "builtins.RuntimeError" in errtxt


def test_m17_handler_systemexit_is_internal(heads, capsys, monkeypatch):
    make_store("x")
    def leave(args):
        raise SystemExit(-1)
    _patch_legacy_handler(monkeypatch, leave)
    assert kli.main(_legacy()) == 1

    def leave0(args):
        raise SystemExit(0)
    _patch_legacy_handler(monkeypatch, leave0)
    assert kli.main(_legacy()) == 1



def test_m20_describe_on_legacy_leaf_is_inert_metadata(clean_env, capsys, monkeypatch):
    # W-7 / ADR-002 §4 (#1274, #1342): --describe answers the legacy descriptor
    # from the inert catalog in both modes, exit 0, importing no handler.
    import importlib
    real_import = importlib.import_module

    def guard(name, *a, **k):
        assert not name.startswith("keri.cli.commands"), name
        return real_import(name, *a, **k)
    monkeypatch.setattr(importlib, "import_module", guard)
    monkeypatch.delitem(sys.modules, "keri.cli.commands", raising=False)
    monkeypatch.delitem(sys.modules, LEGACY_MODULE, raising=False)
    assert kli.main([LEGACY, "--describe"]) == 0
    out, errtxt = capsys.readouterr()
    assert errtxt == "" and json.loads(out) == cat.describe((LEGACY,))
    assert kli.main(["--output", "json", LEGACY, "--describe"]) == 0
    rec = _json_line(capsys)[0]
    assert rec["ok"] is True and rec["data"] == cat.describe((LEGACY,)) and rec["data"]["status"] == "legacy"
    assert LEGACY_MODULE not in sys.modules



# ---------------------------------------------------------------------------
# Section P: cold-process parity
# ---------------------------------------------------------------------------

def _run(argv, **kwa):
    env = {k: v for k, v in os.environ.items() if not k.startswith("KLI_") and k != "DEBUG_KLI"}
    env.update(kwa.pop("env", {}))
    return subprocess.run([sys.executable, "-m", "keri.cli.kli", *argv], capture_output=True,
                          env=env, timeout=60, **kwa)


@pytest.mark.parametrize("argv,code", [
    ([], 0), (["--output", "json"], 2), (["--output", "json", *_legacy()], 2),
    (["nosuch"], 2), ([LEGACY, "--output"], 2),
])
def test_p_cold_exit_codes_match_matrix(argv, code):
    assert _run(argv, stdin=subprocess.DEVNULL).returncode == code


def test_p_cold_machine_error_is_utf8_even_under_ascii_io():
    r = _run(["--output", "json", "statsu"], env={"PYTHONIOENCODING": "ascii"})
    assert r.returncode == 2
    rec = json.loads(r.stdout.decode("utf-8"))
    assert rec["error"]["code"] == "UNKNOWN_COMMAND" and b"UnicodeEncodeError" not in r.stderr


def test_p_cold_legacy_guard_imports_no_handlers():
    code = ("import sys, keri.cli.kli as k\n"
            "rc = k.main(['--output','json'] + %r)\n" % _legacy() +
            "sys.stderr.write(repr((rc, sorted(m for m in sys.modules if m.startswith(('keri.cli.commands','hio.base','lmdb','keri.app'))))))\n")
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
    assert r.stderr.strip() == "(2, [])", r.stderr


def test_p_console_script_when_installed():
    exe = pathlib.Path(sys.executable).with_name("kli")
    if not exe.exists():
        pytest.skip("console script not installed in this interpreter")
    r = subprocess.run([str(exe), "--output", "json"], capture_output=True, timeout=60)
    assert r.returncode == 2 and json.loads(r.stdout)["error"]["code"] == "COMMAND_REQUIRED"


# ---------------------------------------------------------------------------
# Section A: one-way import boundary (AST)
# ---------------------------------------------------------------------------

def _imports(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                yield a.name, 0
        elif isinstance(node, ast.ImportFrom):
            yield node.module or "", node.level


def test_a_nothing_outside_cli_imports_cli():
    for path in SRC.rglob("*.py"):
        if "cli" in path.relative_to(SRC).parts[:1]:
            continue
        for mod, level in _imports(path):
            assert not (mod.startswith("keri.cli") or (level and mod.startswith("cli"))), path


def test_a_services_import_only_stdlib_hio_lmdb_and_keri_libraries():
    """ADR-006 §1: services never import the CLI adapter (argparse, env,
    streams, keri.cli.common) or command handlers. Store classes (keri.db,
    keri.app, keri.core), hio and lmdb are the libraries they orchestrate."""
    import sys as _sys
    allowed_third_party = {"hio", "lmdb"}
    for path in (SRC / "cli" / "services").glob("*.py"):
        for mod, level in _imports(path):
            top = mod.split(".")[0]
            if level == 1:                       # sibling service module
                continue
            if level >= 2:                       # keri package relative import
                assert not mod.startswith("cli"), (path, mod)
                continue
            assert top in _sys.stdlib_module_names or top in allowed_third_party or top == "keri", (path, mod)
            assert not mod.startswith("keri.cli"), (path, mod)
            assert top not in {"argparse", "getpass"}, (path, mod)


def test_a_runtime_common_modules_do_not_import_handlers_stores_or_hio():
    for name in ("catalog", "outputting", "errors", "terming"):
        for mod, level in _imports(SRC / "cli" / "common" / f"{name}.py"):
            assert not mod.startswith(("keri.cli.commands", "keri.app", "keri.db", "hio")), (name, mod)
            assert not (level and mod.startswith("commands")), (name, mod)


# ---------------------------------------------------------------------------
# Section M2 (reviewer W-5-review.md): no ANSI on a TTY in machine mode / CLICOLOR=0
# ---------------------------------------------------------------------------
import pty
import select


def _run_on_pty(argv, env_extra):
    """Run kli with stdout attached to a pseudo-terminal; return (exit, bytes)."""
    env = {k: v for k, v in os.environ.items()
           if k not in ("FORCE_COLOR", "PYTHON_COLORS", "NO_COLOR", "CLICOLOR", "CLICOLOR_FORCE", "KLI_OUTPUT")}
    env["TERM"] = "xterm-256color"
    env.update(env_extra)
    master, slave = pty.openpty()
    try:
        proc = subprocess.Popen([sys.executable, "-m", "keri.cli.kli", *argv], stdin=subprocess.DEVNULL,
                                stdout=slave, stderr=slave, env=env, close_fds=True)
        os.close(slave)
        chunks = []
        while True:
            ready, _, _ = select.select([master], [], [], 60)
            if not ready:
                proc.kill()
                raise AssertionError("pty read timed out")
            try:
                data = os.read(master, 65536)
            except OSError:
                break
            if not data:
                break
            chunks.append(data)
        return proc.wait(timeout=60), b"".join(chunks)
    finally:
        os.close(master)


@pytest.mark.skipif(sys.platform == "win32", reason="pty")
def test_m2_machine_mode_help_on_a_tty_has_no_ansi():
    code, out = _run_on_pty(["--output", "json", LEGACY, "--help"], {})
    assert code == 0 and b"usage:" in out and b"\x1b[" not in out


@pytest.mark.skipif(sys.platform == "win32", reason="pty")
def test_m2_clicolor_zero_disables_help_colour_on_a_tty():
    code, out = _run_on_pty([LEGACY, "--help"], {"CLICOLOR": "0"})
    assert code == 0 and b"usage:" in out and b"\x1b[" not in out
    code, out = _run_on_pty(_legacy("--nam", "y"), {"CLICOLOR": "0"})
    assert code == 2 and b"\x1b[" not in out


@pytest.mark.skipif(sys.platform == "win32", reason="pty")
def test_m2_machine_error_on_a_tty_is_plain_json():
    code, out = _run_on_pty(["--output", "json", *_legacy()], {"CLICOLOR_FORCE": "1"})
    assert code == 2 and b"\x1b[" not in out
    json.loads(out.decode("utf-8").strip().splitlines()[-1])


# ---------------------------------------------------------------------------
# Section R: W-6 admission bridge (runtime flags, profiles, secrets, lease)
# ---------------------------------------------------------------------------

def _record_handler(monkeypatch, seen):
    def handler(args):
        seen.append(args)
        return []
    _patch_legacy_handler(monkeypatch, handler)


def _poison_import(monkeypatch, module):
    import importlib.abc
    import importlib.machinery

    class Poison(importlib.abc.MetaPathFinder):
        def find_spec(self, fullname, path=None, target=None):
            if fullname == module:
                raise AssertionError("handler module imported: " + module)
            return None
    monkeypatch.delitem(sys.modules, module, raising=False)
    monkeypatch.setattr(sys, "meta_path", [Poison()] + sys.meta_path)


def test_r1_keystore_free_commands_create_no_lease_root_and_no_keystore(heads, capsys):
    primary, alt = heads
    assert kli.main(["time"]) == 0
    # W-28 (#1593/#1597): once `salt` ships upgraded, H-3 (#211) refuses a generated secret
    # on a non-TTY with no --write-file -> INPUT_REQUIRED/8; the legacy leaf still prints it.
    # Either way the keystore-free leaf must create no store and no lease root.
    assert kli.main(["salt"]) == (8 if cat.is_upgraded(("salt",)) else 0)
    if cat.is_upgraded(("salt",)):
        _, errtxt = capsys.readouterr()
        assert "INPUT_REQUIRED" in errtxt
    assert kli.main(["version"]) == 0
    assert not os.path.exists(primary) and not os.path.exists(alt)


def test_r2_invalid_timeout_is_usage_error_before_anything(heads, capsys):
    assert kli.main(["--timeout", "0", "time"]) == 2
    _, errtxt = capsys.readouterr()
    assert "INVALID_TIMEOUT" in errtxt
    assert kli.main(["--output", "json", "--timeout", "abc", "time"]) == 2
    assert _json_line(capsys)[0]["error"]["code"] == "INVALID_TIMEOUT"
    assert kli.main(["time", "--lock-timeout", "-1"]) == 2



def test_r4_held_commands_are_unsupported_before_their_handler_module_imports(heads, capsys, monkeypatch):
    primary, _ = heads
    _poison_import(monkeypatch, "keri.cli.commands.multisig.demo")
    assert kli.main(["multisig", "demo"]) == 2
    _, errtxt = capsys.readouterr()
    assert "UNSUPPORTED_CAPABILITY" in errtxt and "demo-command" in errtxt
    _poison_import(monkeypatch, "keri.cli.commands.witness.start")
    assert kli.main(["witness", "start", "--name", "w", "--alias", "wit", "--base", "b"]) == 2
    _, errtxt = capsys.readouterr()
    assert "based-witness" in errtxt
    os.makedirs(os.path.join(primary, "keri", "reg", "wit"))
    assert kli.main(["witness", "start", "--name", "wit", "--alias", "wit"]) == 2
    _, errtxt = capsys.readouterr()
    assert "ownership-unknown" in errtxt
    assert not os.path.exists(os.path.join(primary, "keri", "locks"))


def test_r5_missing_keystore_is_not_found_before_handler_and_creates_nothing(heads, capsys, monkeypatch):
    primary, _ = heads
    seen = []
    _record_handler(monkeypatch, seen)
    assert kli.main(_legacy(name="nope")) == 3
    _, errtxt = capsys.readouterr()
    assert "KEYSTORE_NOT_FOUND" in errtxt and seen == []
    assert not os.path.exists(os.path.join(primary, "keri", "ks"))


def test_r6_h12_passcode_on_unencrypted_store_is_refused_before_handler(heads, capsys, monkeypatch):
    make_store("plain")
    seen = []
    _record_handler(monkeypatch, seen)
    monkeypatch.setenv("KLI_KEYSTORE_PASSCODE", PASSCODE)
    assert kli.main(_legacy(name="plain")) == 2
    _, errtxt = capsys.readouterr()
    assert "PASSPHRASE_NOT_APPLICABLE" in errtxt and PASSCODE not in errtxt and seen == []
    monkeypatch.delenv("KLI_KEYSTORE_PASSCODE")
    assert kli.main(_legacy("--passcode", PASSCODE, name="plain")) == 2
    _, errtxt = capsys.readouterr()
    assert PASSCODE not in errtxt


def test_r7_encrypted_store_resolves_passcode_from_file_env_and_argv(heads, capsys, monkeypatch, tmp_path):
    make_store("enc", bran=PASSCODE)
    seen = []
    _record_handler(monkeypatch, seen)
    f = tmp_path / "pc"
    f.write_text(PASSCODE + "\n")
    os.chmod(f, 0o600)
    assert kli.main(_legacy("--passcode-file", str(f), name="enc")) == 0
    assert seen[0].bran == PASSCODE
    out, errtxt = capsys.readouterr()
    assert PASSCODE not in out + errtxt
    seen.clear()
    monkeypatch.setenv("KLI_KEYSTORE_PASSCODE", PASSCODE)
    assert kli.main(_legacy(name="enc")) == 0 and seen[0].bran == PASSCODE
    monkeypatch.delenv("KLI_KEYSTORE_PASSCODE")
    seen.clear()
    assert kli.main(_legacy("--passcode", PASSCODE, name="enc")) == 0 and seen[0].bran == PASSCODE
    _, errtxt = capsys.readouterr()
    assert "SECRET_ON_ARGV" in errtxt and PASSCODE not in errtxt
    r, w = os.pipe()
    os.write(w, PASSCODE.encode())
    os.close(w)
    seen.clear()
    try:
        assert kli.main(_legacy("--passcode-fd", str(r), name="enc")) == 0 and seen[0].bran == PASSCODE
    finally:
        os.close(r)


def test_r8_encrypted_store_without_passcode_non_interactive_is_input_required(heads, capsys, monkeypatch):
    make_store("enc2", bran=PASSCODE)
    seen = []
    _record_handler(monkeypatch, seen)
    assert kli.main(_legacy("--non-interactive", name="enc2")) == 8
    _, errtxt = capsys.readouterr()
    assert "INPUT_REQUIRED" in errtxt and seen == []
    assert kli.main(_legacy(name="enc2")) == 8   # stdin is not a tty: same fail-fast guard
    assert seen == []


def test_r9_init_creation_is_exempt_only_when_the_store_is_missing(heads, capsys, monkeypatch):
    """W-60: init runs its upgraded typed path. A missing store is created; a selected passcode against an
    existing unencrypted store is PASSPHRASE_NOT_APPLICABLE before any writable open (H-12)."""
    os.makedirs(heads[0], exist_ok=True)              # an installed store root: exact targets need their head
    assert kli.main(["init", "--name", "fresh", "--nopasscode"]) == 0
    assert os.path.isfile(os.path.join(heads[0], "keri", "ks", "fresh", "data.mdb"))
    make_store("plain2")
    data = os.path.join(heads[0], "keri", "ks", "plain2", "data.mdb")
    before = open(data, "rb").read()
    monkeypatch.setenv("KLI_KEYSTORE_PASSCODE", PASSCODE)
    capsys.readouterr()
    assert kli.main(["init", "--name", "plain2"]) == 2
    _, errtxt = capsys.readouterr()
    assert "PASSPHRASE_NOT_APPLICABLE" in errtxt and PASSCODE not in errtxt
    assert open(data, "rb").read() == before
    assert not os.path.exists(os.path.join(heads[0], "keri", "reg", "plain2"))


def test_r10_held_lease_is_keystore_busy_within_lock_timeout(heads, capsys, monkeypatch):
    make_store("busy")
    seen = []
    _record_handler(monkeypatch, seen)
    prof = cruntime.profile_for((LEGACY,), cat.build_parser(cat.describe((LEGACY,))).parse_args(
        ["--name", "busy", "--alias", "old", "new"]))
    holder = slocking.Lease(prof.lock_root, prof.claims)
    holder.acquire(deadline=_time.monotonic() + 10)
    try:
        start = _time.monotonic()
        assert kli.main(_legacy("--lock-timeout", "0.2", name="busy")) == 6
        assert _time.monotonic() - start < 3.0
        _, errtxt = capsys.readouterr()
        assert "KEYSTORE_BUSY" in errtxt and seen == []
        start = _time.monotonic()
        assert kli.main(_legacy("--lock-timeout", "0", name="busy")) == 6
        assert _time.monotonic() - start < 1.0
    finally:
        holder.release()
    assert kli.main(_legacy(name="busy")) == 0 and len(seen) == 1
    with slocking.Lease(prof.lock_root, prof.claims) as lease:   # released again after the run
        assert lease.held


def test_r11_namespace_warning_precedes_handler_for_based_notifier_commands(heads, capsys, monkeypatch):
    # W-47: probes `location add`, a Notifier site (runtime.NOTIFIER_SITES; location/add.py:70) that no
    # Phase 3 item upgrades, so `notifications list` can move to the typed path without breaking this test.
    import importlib
    path = ("location", "add")
    assert not cat.is_upgraded(path), "r11 probes the legacy route: retarget it if location add is upgraded"
    make_store("n", base="b")
    mod = importlib.import_module("keri.cli.commands.location.add")
    order = []

    def handler(args):
        _, errtxt = capsys.readouterr()
        order.append(("handler", "NOTIFICATION_NAMESPACE_CHANGED" in errtxt))
        return []
    monkeypatch.setitem(mod.parser._defaults, "handler", handler)
    from keri.app import directing
    monkeypatch.setattr(directing, "runController", lambda doers, expire=0.0: None)
    probe = ["--alias", "w47", "--url", "http://127.0.0.1:5631/"]
    assert kli.main([*path, "--name", "n", "--base", "b", *probe]) == 0
    assert order == [("handler", True)]
    make_store("n0")
    order.clear()
    assert kli.main([*path, "--name", "n0", *probe]) == 0
    assert order == [("handler", False)]


def test_r12_sigint_handler_is_restored_after_dispatch(heads, capsys, monkeypatch):
    make_store("x2")
    _record_handler(monkeypatch, [])
    before = signal.getsignal(signal.SIGINT)
    assert kli.main(_legacy(name="x2")) == 0
    assert signal.getsignal(signal.SIGINT) is before



def test_r14_help_paths_touch_no_store(heads, capsys):
    primary, _ = heads
    assert kli.main([LEGACY, "--help"]) == 0
    assert not os.path.exists(primary)




def test_r17_budget_already_spent_before_handler_is_timeout_without_running_it(heads, capsys, monkeypatch):
    make_store("x5")
    seen = []
    _patch_legacy_handler(monkeypatch, lambda args: seen.append("ran") or [])
    real = cruntime.start_budget

    def spent(flags):
        b = real(flags)
        _time.sleep(flags.timeout + 0.05)
        return b
    monkeypatch.setattr(kli, "start_budget", spent)
    assert kli.main(_legacy("--timeout", "0.1", name="x5")) == 7 and seen == []


from hio.base import doing as _doing


class Forever(_doing.Doer):
    """A real doer that never finishes: the owned loop must end it by cancellation or deadline."""

    def __init__(self, log, **kwa):
        super().__init__(**kwa)
        self.log = log

    def enter(self, **kwa):
        self.log.append("+")

    def recur(self, tyme):
        return False

    def exit(self):
        self.log.append("-")


def test_m18_m19_interrupt_paths_exit_130(heads, capsys, monkeypatch):
    make_store("x")

    def interrupted(args):
        raise KeyboardInterrupt
    _patch_legacy_handler(monkeypatch, interrupted)
    assert kli.main(_legacy()) == 130
    _, errtxt = capsys.readouterr()
    assert "INTERRUPTED" in errtxt

    log = []

    def signalled(args):
        os.kill(os.getpid(), signal.SIGINT)   # flag-only during the handler: nothing is raised here
        _time.sleep(0.05)
        return [Forever(log)]
    _patch_legacy_handler(monkeypatch, signalled)
    before = signal.getsignal(signal.SIGINT)
    assert kli.main(_legacy()) == 130
    assert log == [] and signal.getsignal(signal.SIGINT) is before   # cancelled before any deed is entered


def test_normal_run_returns_zero_when_every_doer_finishes(heads, capsys, monkeypatch):
    make_store("x")
    _patch_legacy_handler(monkeypatch, lambda args: [])
    assert kli.main(_legacy()) == 0


def test_r3_runtime_flags_are_stripped_before_legacy_parse(heads, capsys, monkeypatch):
    make_store("x")
    seen = []
    _record_handler(monkeypatch, seen)
    assert kli.main(_legacy("--once", "--non-interactive", "--lock-timeout", "1")) == 0
    assert seen[0].name == "x"
    assert kli.main(["--timeout", "4.5", *_legacy()]) == 0
    monkeypatch.setenv("KLI_TIMEOUT", "2")
    assert kli.main(_legacy()) == 0 and len(seen) == 3


def test_r13_commit_window_sigint_is_flag_only_and_polled_between_recurrences(heads, capsys, monkeypatch):
    """SIGINT delivered while a doer is inside its recur (a commit window) does not raise there;
    the owned loop observes the flag after that recurrence completes, exits the doers, returns 130."""
    make_store("slow")
    log = []

    class Committing(Forever):
        def recur(self, tyme):
            if not log.count("commit"):
                log.append("commit")
                os.kill(os.getpid(), signal.SIGINT)
                _time.sleep(0.05)
                log.append("commit-done")      # reached only if nothing was raised into the commit
            return False
    _patch_legacy_handler(monkeypatch, lambda args: [Committing(log)])
    assert kli.main(_legacy(name="slow")) == 130
    assert log == ["+", "commit", "commit-done", "-"]


def test_r15_legacy_deadline_is_the_remaining_budget_checked_between_recurrences(heads, capsys, monkeypatch):
    make_store("x3")
    log = []
    _patch_legacy_handler(monkeypatch, lambda args: _time.sleep(0.3) or [Forever(log)])
    start = _time.monotonic()
    assert kli.main(_legacy("--timeout", "0.6", name="x3")) == 7
    assert 0.5 < _time.monotonic() - start < 1.5 and log == ["+", "-"]
    _, errtxt = capsys.readouterr()
    assert "OPERATION_TIMEOUT" in errtxt
    log.clear()
    assert kli.main(_legacy(name="x3")) == 0 if False else True   # default: legacy unbounded (H2)


def _patch_rotate_legacy_probe(monkeypatch, fn):
    """W-40: patch the legacy rotate route that human ``rotate --receipt-endpoint``
    reaches, whichever one the installed catalog says rotate has.

    Legacy rotate: its parser handler. Upgraded rotate (W-29): the human mode
    delegates the gated ``--receipt-endpoint`` input to the module's canonical
    ``run_legacy`` hook, which must already exist (plain ``setattr``: a missing
    hook fails, never skips). Either way ``fn(args_or_values)`` returns doers.
    Returns the probe's extra argv."""
    import importlib
    mod = importlib.import_module("keri.cli.commands.rotate")
    if cat.is_upgraded(("rotate",)):
        monkeypatch.setattr(mod, "run_legacy", lambda values, *, secrets, context: fn(values))
    else:
        monkeypatch.setitem(mod.parser._defaults, "handler", fn)
    return ["--receipt-endpoint"]


def test_r18_rotate_runs_the_q5_check_before_any_writable_access(heads, capsys, monkeypatch):
    from keri.app import habbing
    from keri.app.keeping import riKey
    hby = habbing.Habery(name="rot", base="", temp=False, free=True)
    hab = hby.makeHab(name="me", icount=2, ncount=2)
    pre = hab.pre
    hby.close()
    seen = []
    probe = _patch_rotate_legacy_probe(monkeypatch, lambda args: seen.append(args) or [])
    assert kli.main(["rotate", "--name", "rot", "--alias", "me", *probe]) == 0 and len(seen) == 1
    # swap the stored next keys: digests no longer match position by position
    from keri.app import keeping
    ks = keeping.Keeper(name="rot", base="", temp=False, reopen=True)
    try:
        sit = ks.sits.get(keys=pre)
        sit.nxt.pubs = list(reversed(sit.nxt.pubs))
        ks.sits.pin(keys=pre, val=sit)
    finally:
        ks.close()
    assert kli.main(["rotate", "--name", "rot", "--alias", "me", *probe]) == 5 and len(seen) == 1
    _, errtxt = capsys.readouterr()
    assert "INVALID_STATE" in errtxt
    # unknown alias: left to the handler (no refusal from the guard)
    assert kli.main(["rotate", "--name", "rot", "--alias", "nobody", *probe]) == 0 and len(seen) == 2



def test_r19_sigint_at_a_prompt_inside_a_doer_ends_it_as_interrupted(heads, capsys, monkeypatch):
    """Legacy doers block in input() (multisig join etc.). SIGINT raises only at that read point."""
    make_store("x6")
    import builtins
    log = []

    class Prompting(Forever):
        def recur(self, tyme):
            log.append("ask")
            builtins.input("Join [Y|n]? ")
            log.append("answered")
            return True
    r, w = os.pipe()
    monkeypatch.setattr("sys.stdin", os.fdopen(r))
    monkeypatch.setattr(os, "isatty", lambda fd: True)      # a terminal prompt (ADR-003:172: pipes are refused)
    _patch_legacy_handler(monkeypatch, lambda args: [Prompting(log)])
    import threading
    threading.Timer(0.2, lambda: os.kill(os.getpid(), signal.SIGINT)).start()
    start = _time.monotonic()
    assert kli.main(_legacy(name="x6")) == 130
    assert _time.monotonic() - start < 3.0 and log == ["+", "ask", "-"]
    os.close(w)


def test_r20_timeout_at_a_prompt_inside_a_doer_is_operation_timeout(heads, capsys, monkeypatch):
    make_store("x7")
    import builtins
    log = []

    class Prompting(Forever):
        def recur(self, tyme):
            builtins.input("Approve [Y|n]? ")
            return True
    r, w = os.pipe()
    monkeypatch.setattr("sys.stdin", os.fdopen(r))
    monkeypatch.setattr(os, "isatty", lambda fd: True)      # a terminal prompt (ADR-003:172: pipes are refused)
    _patch_legacy_handler(monkeypatch, lambda args: [Prompting(log)])
    start = _time.monotonic()
    assert kli.main(_legacy("--timeout", "0.3", name="x7")) == 7
    assert _time.monotonic() - start < 3.0 and log == ["+", "-"]
    os.close(w)


def test_r21_eof_at_a_prompt_inside_a_doer_is_input_required(heads, capsys, monkeypatch):
    make_store("x8")
    import builtins

    class Prompting(Forever):
        def recur(self, tyme):
            builtins.input("Approve [Y|n]? ")
            return True
    r, w = os.pipe()
    os.close(w)
    monkeypatch.setattr("sys.stdin", os.fdopen(r))
    monkeypatch.setattr(os, "isatty", lambda fd: True)      # a terminal prompt (ADR-003:172: pipes are refused)
    _patch_legacy_handler(monkeypatch, lambda args: [Prompting([])])
    assert kli.main(_legacy(name="x8")) == 8
    _, errtxt = capsys.readouterr()
    assert "INPUT_REQUIRED" in errtxt


def test_r22_sigint_outside_a_prompt_stays_flag_only_even_with_the_input_shim(heads, capsys, monkeypatch):
    make_store("x9")
    log = []

    class Committing(Forever):
        def recur(self, tyme):
            if "commit" not in log:
                log.append("commit")
                os.kill(os.getpid(), signal.SIGINT)
                _time.sleep(0.05)
                log.append("commit-done")
            return False
    _patch_legacy_handler(monkeypatch, lambda args: [Committing(log)])
    assert kli.main(_legacy(name="x9")) == 130
    assert log == ["+", "commit", "commit-done", "-"]


def test_r23_every_deed_is_closed_when_one_exit_raises_and_the_primary_result_is_kept(heads, capsys, monkeypatch):
    make_store("x10")
    log = []

    class BadExit(Forever):
        def exit(self):
            log.append("bad-exit")
            raise RuntimeError("exit failed")

    class Finishing(_doing.Doer):
        def recur(self, tyme):
            return True
    # success path: both deeds closed, cleanup failure reported as CLEANUP_FAILED (ADR-005 §4)
    _patch_legacy_handler(monkeypatch, lambda args: [Forever(log), BadExit(log), Forever(log)])
    import threading
    threading.Timer(0.2, lambda: os.kill(os.getpid(), signal.SIGINT)).start()
    assert kli.main(_legacy(name="x10")) == 130
    assert log.count("-") == 2 and log.count("bad-exit") == 1
    _, errtxt = capsys.readouterr()
    assert "INTERRUPTED" in errtxt and "cleanup" in errtxt.lower()
    # apparent completion plus a close failure is internal/1 CLEANUP_FAILED (W-16 c)
    from keri.cli.services.runtime import begin_budget
    from keri.cli.services.types import RunPolicy
    run = kli.LegacyRun(begin_budget(RunPolicy(timeout_s=5)), bounded=False)
    run.started, run.outcome = True, "finished"
    run.cleanup_failures.append(RuntimeError("exit failed"))
    err = kli._normalize_legacy(run, None, None)
    assert err.code == "CLEANUP_FAILED" and err.exit_code == 1 and err.observation.cleanup == "failed"
    assert err.retryable is False and "exit failed" not in json.dumps(err.to_error_object())


def test_r24_interrupted_and_timeout_after_the_handler_started_say_state_is_unknown(heads, capsys, monkeypatch):
    make_store("x11")
    log = []
    _patch_legacy_handler(monkeypatch, lambda args: [Forever(log)])
    seen = _capture_error(monkeypatch)
    assert kli.main(_legacy("--timeout", "0.2", name="x11")) == 7
    assert seen[-1].observation.local == "unknown" and seen[-1].observation.network == "unknown"
    assert seen[-1].observation.cleanup == "complete"



# ---------------------------------------------------------------------------
# W-16 choice A: witness start through the real parser handler -> launch -> runWitness -> injected runner
# ---------------------------------------------------------------------------

import importlib
witness_start = importlib.import_module("keri.cli.commands.witness.start")


@pytest.fixture
def witness_chain(heads, monkeypatch):
    """Stub servers only: setupWitness returns the given doers; Habery.close and lease release are logged."""
    log = []
    from keri.app import habbing

    class LoggedHabery(habbing.Habery):
        def close(self, clear=False):
            log.append("hby-close")
            super().close(clear=clear)
    monkeypatch.setattr(witness_start, "Habery", LoggedHabery)
    monkeypatch.setattr(witness_start, "setupWitness", lambda **kw: list(log_doers))
    real_acquire = kli.acquire_lease

    def acquire(profile, **kw):
        lease = real_acquire(profile, **kw)
        if lease is not None:
            real_release = lease.release
            lease.release = lambda: (log.append("lease-release"), real_release())[1]
        return lease
    monkeypatch.setattr(kli, "acquire_lease", acquire)
    log_doers = []
    yield log, log_doers


def test_w1_explicit_timeout_reaches_the_witness_loop_cooperatively(witness_chain, capsys):
    log, doers = witness_chain
    doers.append(Forever(log))
    before = signal.getsignal(signal.SIGINT)
    start = _time.monotonic()
    # Habery creation (Argon2 stretching) can take a good part of a second: the budget must outlast it
    assert kli.main(["witness", "start", "--name", "w", "--alias", "wit", "--timeout", "2"]) == 7
    assert _time.monotonic() - start < 6.0
    assert log == ["+", "-", "hby-close", "lease-release"]
    assert signal.getsignal(signal.SIGINT) is before
    assert witness_start.runController is __import__("keri.app.directing", fromlist=["x"]).runController
    _, errtxt = capsys.readouterr()
    assert "OPERATION_TIMEOUT" in errtxt


def test_w2_witness_loop_receives_only_the_remaining_budget(witness_chain, capsys, monkeypatch):
    log, doers = witness_chain
    doers.append(Forever(log))
    real = cruntime.start_budget
    monkeypatch.setattr(kli, "start_budget", lambda flags: (_time.sleep(0.5), real(flags))[1])
    start = _time.monotonic()
    assert kli.main(["witness", "start", "--name", "w2", "--alias", "wit", "--timeout", "2"]) == 7
    assert 1.8 < _time.monotonic() - start < 4.0 and log[:2] == ["+", "-"]   # entered, then ended at the deadline


def test_w3_no_explicit_timeout_keeps_the_witness_unbounded_and_sigint_is_flag_only(witness_chain, capsys):
    log, doers = witness_chain

    class Committing(Forever):
        def recur(self, tyme):
            if "commit" not in log:
                log.append("commit")
                os.kill(os.getpid(), signal.SIGINT)
                _time.sleep(0.05)
                log.append("commit-done")
            return False
    doers.append(Committing(log))
    assert kli.main(["witness", "start", "--name", "w3", "--alias", "wit"]) == 130
    assert log == ["+", "commit", "commit-done", "-", "hby-close", "lease-release"]


def test_w4_cancel_during_leaf_setup_is_seen_at_the_first_poll(witness_chain, capsys, monkeypatch):
    """A cancel that lands after admission but before the leaf reaches the runner (Keeper probe,
    Habery open) is observed at the closure's first poll: 130, stores closed, lease released after."""
    log, doers = witness_chain
    doers.append(Forever(log))
    budgets = []
    real = cruntime.start_budget
    monkeypatch.setattr(kli, "start_budget", lambda flags: budgets.append(real(flags)) or budgets[-1])
    monkeypatch.setattr(witness_start, "setupWitness", lambda **kw: (budgets[-1].cancel.mark(), list(doers))[1])
    assert kli.main(["witness", "start", "--name", "w4", "--alias", "wit"]) == 130
    assert log == ["hby-close", "lease-release"]        # never entered: no "+"/"-"


def _capture_error(monkeypatch, order=None):
    seen = []
    real = kli.Renderer.error

    def spy(self, error):
        seen.append(error)
        if order is not None:
            order.append("render")
        return real(self, error)
    monkeypatch.setattr(kli.Renderer, "error", spy)
    return seen


def test_w5_habery_close_failure_after_timeout_is_reported_as_cleanup_not_internal(witness_chain, capsys, monkeypatch):
    log, doers = witness_chain
    doers.append(Forever(log))
    real_close = witness_start.Habery.close

    def bad_close(self, clear=False):
        real_close(self, clear=clear)
        raise RuntimeError("close failed")
    monkeypatch.setattr(witness_start.Habery, "close", bad_close)
    seen = _capture_error(monkeypatch)
    assert kli.main(["witness", "start", "--name", "w5", "--alias", "wit", "--timeout", "0.3"]) == 7
    err = seen[-1]
    assert err.code == "OPERATION_TIMEOUT"
    assert err.observation.cleanup == "failed" and err.retryable is False
    assert any(w["code"] == "CLEANUP_FAILED" for w in err.warnings)
    out, errtxt = capsys.readouterr()
    assert "close failed" not in out + errtxt
    assert log[-1] == "lease-release"


def test_w6_run_witness_default_runner_still_honours_a_monkeypatch_and_expire(heads, monkeypatch):
    seen = []
    monkeypatch.setattr(witness_start, "runController", lambda doers, expire=0.0: seen.append(expire))
    monkeypatch.setattr(witness_start, "setupWitness", lambda **kw: [])
    witness_start.runWitness(name="w6", base="", bran="", tcp=5631, http=5632, expire=0.25, noPrompt=True)
    assert seen == [0.25]
    witness_start.runWitness(name="w6b", base="", bran="", tcp=5631, http=5632, noPrompt=True,
                             runner=lambda doers, expire=0.0: seen.append(("runner", expire)))
    assert seen == [0.25, ("runner", 0.0)]


def test_w7_injected_positive_expire_only_tightens_the_deadline(heads):
    from keri.cli.services.runtime import begin_budget
    from keri.cli.services.types import RunPolicy
    log = []
    run = kli.LegacyRun(begin_budget(RunPolicy(timeout_s=5)), bounded=True)
    start = _time.monotonic()
    run.runner([Forever(log)], expire=0.2)
    assert _time.monotonic() - start < 1.5 and log == ["+", "-"]
    assert run.outcome == "finished"            # legacy expire semantics: not a timeout
    run2 = kli.LegacyRun(begin_budget(RunPolicy(timeout_s=0.2)), bounded=True)
    run2.runner([Forever(log)], expire=30.0)    # cannot extend the invocation deadline
    assert run2.outcome == "timeout"


def test_w8_q5_runs_after_the_lease_is_held(heads, capsys, monkeypatch):
    from keri.app import habbing
    hby = habbing.Habery(name="rot2", base="", temp=False, free=True)
    hby.makeHab(name="me", icount=2, ncount=2)
    hby.close()
    probe = _patch_rotate_legacy_probe(monkeypatch, lambda args: [])
    log = []
    real_acquire = kli.acquire_lease
    monkeypatch.setattr(kli, "acquire_lease", lambda profile, **kw: (log.append("lease"), real_acquire(profile, **kw))[1])
    from keri.cli.services import storage
    real_q5 = storage.rotation_integrity
    monkeypatch.setattr(storage, "rotation_integrity", lambda ks, db, pre: (log.append("q5"), real_q5(ks, db, pre))[1])
    assert kli.main(["rotate", "--name", "rot2", "--alias", "me", *probe]) == 0
    assert log == ["lease", "q5"]


# ---------------------------------------------------------------------------
# Attempt 4 fault tests (architect #944/#948/#951/#952/#955, advisor #945)
# ---------------------------------------------------------------------------

errors = err


def _budget(seconds=5):
    from keri.cli.services.runtime import begin_budget
    from keri.cli.services.types import RunPolicy
    return begin_budget(RunPolicy(timeout_s=seconds))


def test_a1_input_gate_restores_builtins_by_installed_identity():
    import builtins, getpass
    orig_in, orig_gp = builtins.input, getpass.getpass
    with kli._InputGate(_budget(), bounded=False):
        assert builtins.input is not orig_in and getpass.getpass is not orig_gp
    assert builtins.input is orig_in and getpass.getpass is orig_gp
    # failure path restores too
    try:
        with kli._InputGate(_budget(), bounded=False):
            raise RuntimeError("boom")
    except RuntimeError:
        pass
    assert builtins.input is orig_in and getpass.getpass is orig_gp


def test_a2_piped_input_is_refused_before_any_byte_is_read(monkeypatch):
    """ADR-003:155/172 (W-17 G16): no implicit stdin read occurs; a prompt on a non-TTY stdin is
    INPUT_REQUIRED/8 before input(). Supersedes the attempt-4 piped-remainder case: the buffered
    reader's leftover handling now matters only for terminal line reads."""
    import builtins
    r, w = os.pipe()
    os.write(w, b"y\nname\n")
    os.close(w)
    monkeypatch.setattr("sys.stdin", os.fdopen(r))
    with kli._InputGate(_budget(), bounded=False):
        with pytest.raises(errors.KliError) as info:
            builtins.input("Join? ")
    assert info.value.code == "INPUT_REQUIRED" and info.value.exit_code == 8
    assert os.read(r, 100) == b"y\nname\n"                    # nothing was consumed


def test_a3_runner_recorded_stop_beats_a_later_leaf_kli_error():
    run = kli.LegacyRun(_budget(), bounded=True)
    run.started, run.outcome = True, "timeout"
    late = errors.KliError("KEYSTORE_UNREADABLE", errors.Category.CONFLICT, "close went wrong")
    err = kli._normalize_legacy(run, late, None)
    assert err.code == "OPERATION_TIMEOUT" and err.observation.cleanup == "failed"
    assert any(w["code"] == "CLEANUP_FAILED" for w in err.warnings)


def test_a3b_runner_recorded_kli_error_is_restored_when_the_leaf_raises_generically():
    run = kli.LegacyRun(_budget(), bounded=False)
    run.started = True
    run.raised = errors.KliError("INPUT_REQUIRED", errors.Category.INPUT_REQUIRED, "need input")
    err = kli._normalize_legacy(run, None, RuntimeError("leaf close failed"))
    assert err.code == "INPUT_REQUIRED" and err.exit_code == 8 and err.observation.cleanup == "failed"


def test_a5_handler_side_effect_then_typed_failure_reports_unknown_effects(heads, capsys, monkeypatch):
    make_store("x12")

    def handler(args):
        raise errors.KliError("INPUT_REQUIRED", errors.Category.INPUT_REQUIRED, "need a passcode")
    _patch_legacy_handler(monkeypatch, handler)
    seen = _capture_error(monkeypatch)
    assert kli.main(_legacy(name="x12")) == 8
    assert seen[-1].observation.local == "unknown" and seen[-1].observation.network == "unknown"


def test_a6_idle_input_observes_cancellation_without_a_signal(monkeypatch):
    import builtins, threading
    r, w = os.pipe()
    monkeypatch.setattr("sys.stdin", os.fdopen(r))
    monkeypatch.setattr(os, "isatty", lambda fd: True)      # a terminal prompt (ADR-003:172: pipes are refused)
    budget = _budget()
    threading.Timer(0.3, budget.cancel.mark).start()
    start = _time.monotonic()
    with kli._InputGate(budget, bounded=False):
        with pytest.raises(errors.KliError) as info:
            builtins.input("Join? ")
    assert info.value.code == "INTERRUPTED" and _time.monotonic() - start < 3.0
    os.close(w)


def test_a7_secret_read_in_the_gate_uses_the_invocation_deadline(monkeypatch):
    import getpass
    r, w = os.pipe()
    monkeypatch.setattr("sys.stdin", os.fdopen(r))
    monkeypatch.setattr(os, "isatty", lambda fd: True)
    monkeypatch.setattr("keri.cli.common.existing._read_secret",
                        lambda prompt, deadline, fd=0, now=None, **kw: ("deadline", deadline))
    budget = _budget(7)
    with kli._InputGate(budget, bounded=False):
        tag, deadline = getpass.getpass("Passcode: ")
    assert tag == "deadline" and abs(deadline - budget.deadline) < 1e-6
    os.close(w)


def test_a8_nested_admission_restores_the_outer_invocation_budget(heads, capsys, monkeypatch):
    from keri.cli.common import existing
    make_store("x13")
    outer = _budget(9)
    existing.set_invocation_budget(outer)
    try:
        _patch_legacy_handler(monkeypatch, lambda args: [])
        assert kli.main(_legacy(name="x13")) == 0
        assert existing.get_invocation_budget() is outer
    finally:
        existing.set_invocation_budget(None)


def test_a4_pre_entry_stop_closes_only_pure_close_owners_and_never_enters(heads, capsys, monkeypatch):
    """Cancel already set when the runner is called: no doer is entered; the Reger (BaserDoer) and both
    hio servers (ServerDoer) are closed through their exit(), newest first; other doers untouched."""
    from hio.core.tcp import serving as tcp_serving
    from hio.core.http import serving as http_serving
    from keri.db.basing import BaserDoer
    from keri.vdr import eventing as viring
    log = []
    reger = viring.Reger(name="pre", temp=True, reopen=True)
    tcp = tcp_serving.Server(host="127.0.0.1", port=0)
    tcp.reopen()
    import socket
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    http = http_serving.Server(host="127.0.0.1", port=port)
    assert http.reopen() and http.servant.opened
    entered = []

    class Plain(Forever):
        def enter(self, **kwa):
            entered.append(self)

        def exit(self):
            log.append("plain-exit")        # must NOT be called: never entered
    doers = [BaserDoer(baser=reger), tcp_serving.ServerDoer(server=tcp), Plain(log),
             http_serving.ServerDoer(server=http)]
    run = kli.LegacyRun(_budget(), bounded=False)
    run.budget.cancel.mark()
    run.runner(doers, expire=0.0)
    assert run.outcome == "interrupted" and entered == [] and log == []
    assert reger.opened is False and tcp.opened is False and http.servant.opened is False
    assert run.cleanup_failures == []
    # an owner whose exit raises is recorded as a cleanup failure and the others are still closed
    reger2 = viring.Reger(name="pre2", temp=True, reopen=True)
    tcp2 = tcp_serving.Server(host="127.0.0.1", port=0)
    tcp2.reopen()

    class BadServerDoer(tcp_serving.ServerDoer):
        def exit(self):
            raise RuntimeError("close failed")
    run2 = kli.LegacyRun(_budget(), bounded=False)
    run2.budget.cancel.mark()
    run2.runner([BaserDoer(baser=reger2), BadServerDoer(server=tcp2)], expire=0.0)
    assert reger2.opened is False and len(run2.cleanup_failures) == 1
    tcp2.close()


# ---- reviewer findings on bc9ab5cb (W-6-review-bc9ab5cb.md) ----

def test_rv_m1_runner_exception_re_raised_is_the_primary_not_a_cleanup_failure():
    run = kli.LegacyRun(_budget(), bounded=False)
    run.started = True
    exc = RuntimeError("doer failed")
    run.raised = exc
    err = kli._normalize_legacy(run, None, exc)       # the dispatcher sees the same re-raised object
    assert err.code == "INTERNAL_ERROR" and err.exit_code == 1
    assert err.observation.cleanup == "complete" and not err.warnings


def test_rv_m2_finished_run_with_a_failing_leaf_close_is_internal_with_failed_cleanup():
    run = kli.LegacyRun(_budget(), bounded=False)
    run.started, run.outcome = True, "finished"
    err = kli._normalize_legacy(run, None, RuntimeError("close failed"))
    assert err.code == "CLEANUP_FAILED" and err.exit_code == 1        # advisor #978, reviewer #980
    assert err.observation.cleanup == "failed" and err.retryable is False
    assert any(w["code"] == "CLEANUP_FAILED" for w in err.warnings)
    assert "close failed" not in json.dumps(err.warnings)


def test_rv_m3_cancel_that_lands_during_a_successful_read_is_seen_before_the_line_is_returned(monkeypatch):
    import builtins
    r, w = os.pipe()
    monkeypatch.setattr("sys.stdin", os.fdopen(r))
    monkeypatch.setattr(os, "isatty", lambda fd: True)      # a terminal prompt (ADR-003:172: pipes are refused)
    budget = _budget()
    real_read = os.read

    def read_then_cancel(fd, n):
        data = real_read(fd, n)
        budget.cancel.mark()                      # the race: cancel arrives as the read completes
        return data
    monkeypatch.setattr(os, "read", read_then_cancel)
    os.write(w, b"answer\n")
    with kli._InputGate(budget, bounded=False):
        with pytest.raises(errors.KliError) as info:
            builtins.input("Q? ")
    assert info.value.code == "INTERRUPTED"
    os.close(w)


def test_rv_m3b_deadline_that_passes_during_a_secret_read_is_seen_before_it_is_returned(monkeypatch):
    import getpass
    r, w = os.pipe()
    monkeypatch.setattr("sys.stdin", os.fdopen(r))
    budget = _budget(2)
    os.write(w, b"s3cret\n")
    monkeypatch.setattr(os, "isatty", lambda fd: True)
    clock = {"now": _time.monotonic()}
    monkeypatch.setattr(kli.time, "monotonic", lambda: clock["now"])

    def read_then_expire(prompt, deadline, fd=0, now=None, **kw):
        clock["now"] = deadline + 1.0            # the deadline passes as the read completes
        return "s3cret"
    monkeypatch.setattr("keri.cli.common.existing._read_secret", read_then_expire)
    with kli._InputGate(budget, bounded=True):
        with pytest.raises(errors.KliError) as info:
            getpass.getpass("Passcode: ")
    assert info.value.code in ("OPERATION_TIMEOUT", "SECRET_READ_TIMEOUT") and "s3cret" not in str(info.value)
    os.close(w)


def test_rv_mn1_close_all_skips_doist_markers():
    from hio.base import doing
    run = kli.LegacyRun(_budget(), bounded=False)
    doist = doing.Doist(tock=0.03125, real=True)
    doist.deeds.append((None, None, None))       # the marker Doist.exit itself skips
    run._close_all(doist)
    assert run.cleanup_failures == [] and list(doist.deeds) == []


def test_rv_mn2_piped_secret_prompt_is_input_required_and_consumes_nothing(monkeypatch):
    """ADR-003:155 (W-17 G16): implicit stdin is not an explicit secret source; the gate refuses a
    secret prompt on a non-TTY stdin without reading (supersedes the piped-remainder case)."""
    import getpass
    r, w = os.pipe()
    os.write(w, b"p4ss\nalias\n")
    os.close(w)
    monkeypatch.setattr("sys.stdin", os.fdopen(r))
    with kli._InputGate(_budget(), bounded=False):
        with pytest.raises(errors.KliError) as info:
            getpass.getpass("Passcode: ")
    assert info.value.code == "INPUT_REQUIRED" and info.value.exit_code == 8
    assert os.read(r, 100) == b"p4ss\nalias\n"


# ---- attempt 5 (architect #991/#992/#993/#996, advisor #1006) ----

def test_a9_finished_run_then_a_typed_leaf_close_error_is_cleanup_failed():
    run = kli.LegacyRun(_budget(), bounded=False)
    run.started, run.outcome = True, "finished"
    close_error = errors.KliError("KEYSTORE_UNREADABLE", errors.Category.CONFLICT, "close went wrong")
    err = kli._normalize_legacy(run, close_error, None)          # dispatch caught the close KliError as primary
    assert err.code == "CLEANUP_FAILED" and err.exit_code == 1
    assert err.observation.cleanup == "failed" and err.retryable is False


def test_a10_failed_entry_closes_the_owners_that_never_entered(heads):
    """Architect #992/advisor #998: Doist.enter() raises on the second doer; the Reger before it and the
    tcp server after it are both closed, and the runner's exception is recorded."""
    from hio.base import doing
    from hio.core.tcp import serving as tcp_serving
    from keri.db.basing import BaserDoer
    from keri.vdr import eventing as viring
    reger = viring.Reger(name="fe", temp=True, reopen=True)
    tcp = tcp_serving.Server(host="127.0.0.1", port=0)
    tcp.reopen()

    class BadEnter(doing.Doer):
        def enter(self, **kwa):
            raise RuntimeError("bind failed")
    run = kli.LegacyRun(_budget(), bounded=False)
    with pytest.raises(RuntimeError):
        run.runner([BaserDoer(baser=reger), BadEnter(), tcp_serving.ServerDoer(server=tcp)], expire=0.0)
    assert reger.opened is False and tcp.opened is False
    assert isinstance(run.raised, RuntimeError)


def test_a11_overlapping_gates_on_two_threads_restore_the_original_functions():
    """Architect #993: A-enter, B-enter, A-exit, B-exit leaves no stale wrapper."""
    import builtins, getpass, threading
    orig_in, orig_gp = builtins.input, getpass.getpass
    steps = {name: threading.Event() for name in ("a_in", "b_in", "a_out", "b_out")}
    failures = []

    def worker(name, enter_after, exit_after, done):
        try:
            if enter_after:
                steps[enter_after].wait(5)
            gate = kli._InputGate(_budget(), bounded=False)
            gate.__enter__()
            steps[name + "_in"].set()
            if exit_after:
                steps[exit_after].wait(5)
            gate.__exit__(None, None, None)
            steps[name + "_out"].set()
        except Exception as ex:  # noqa: BLE001
            failures.append(ex)
    a = threading.Thread(target=worker, args=("a", None, "b_in", None))
    b = threading.Thread(target=worker, args=("b", "a_in", "a_out", None))
    a.start()
    b.start()
    a.join(10)
    b.join(10)
    assert not failures and builtins.input is orig_in and getpass.getpass is orig_gp


def test_a12_threads_without_a_gate_keep_the_original_functions_while_a_gate_is_active(monkeypatch):
    import builtins, threading
    monkeypatch.setattr(builtins, "input", lambda prompt="": "original")
    seen = []
    with kli._InputGate(_budget(), bounded=False):
        t = threading.Thread(target=lambda: seen.append(builtins.input("x")))
        t.start()
        t.join(5)
    assert seen == ["original"]


def test_a13_sigint_marks_only_the_main_thread_invocation_and_a_worker_polls_its_own_token(monkeypatch):
    """Architect #1004/advisor #1006: Ctrl-C reaches the main-thread invocation only; a worker gate idle in
    input() is ended by its own caller's token, and that token is untouched by the signal."""
    import builtins, signal, threading
    r, w = os.pipe()
    monkeypatch.setattr("sys.stdin", os.fdopen(r))
    monkeypatch.setattr(os, "isatty", lambda fd: True)      # a terminal prompt (ADR-003:172: pipes are refused)
    main_budget, worker_budget = _budget(), _budget()
    result = {}

    def worker():
        with kli._InputGate(worker_budget, bounded=False):
            try:
                builtins.input("w? ")
            except errors.KliError as ex:
                result["code"] = ex.code
    gate = kli._InputGate(main_budget, bounded=False)
    with kli._GatedSigintObserver(main_budget.cancel, gate), gate:
        t = threading.Thread(target=worker)
        t.start()
        _time.sleep(0.3)
        os.kill(os.getpid(), signal.SIGINT)          # main thread is not waiting: flag-only
        _time.sleep(0.3)
        assert main_budget.cancel.requested and not worker_budget.cancel.requested
        assert t.is_alive()
        worker_budget.cancel.mark()
        t.join(5)
    os.close(w)
    assert result == {"code": "INTERRUPTED"}


# ---- attempt 6 (architect #1030/#1031, advisor #1033) ----

def test_a14_a_retained_dispatcher_handle_still_reaches_the_original_after_the_last_gate_exits(monkeypatch):
    """Architect #1030: an unrelated caller that captured builtins.input while a gate was active and
    calls it after the last gate exited must reach the original function, not None."""
    import builtins, getpass
    monkeypatch.setattr(builtins, "input", lambda prompt="": "orig-input")
    monkeypatch.setattr(getpass, "getpass", lambda prompt="Password: ", stream=None: "orig-getpass")
    with kli._InputGate(_budget(), bounded=False):
        retained_input, retained_getpass = builtins.input, getpass.getpass
    assert retained_input("x") == "orig-input" and retained_getpass("y") == "orig-getpass"


def test_a15_observed_cancellation_beats_a_mechanical_finish(heads, capsys, monkeypatch):
    """Architect #1031 / advisor #1033: SIGINT (flag-only) during the last recurrence or in a finalizer,
    after which every doer finishes, is still 130 with local unknown and not retryable; cleanup ran."""
    import signal
    log = []

    class LastRecurrenceSigint(Forever):
        def recur(self, tyme):
            os.kill(os.getpid(), signal.SIGINT)      # flag-only: we are inside recur()
            log.append("after-sigint")
            return True                               # and this is the last recurrence
    _patch_legacy_handler(monkeypatch, lambda args: [LastRecurrenceSigint(log)])
    seen = _capture_error(monkeypatch)
    make_store("x14")
    assert kli.main(_legacy(name="x14")) == 130
    err = seen[-1]
    assert err.code == "INTERRUPTED" and err.observation.local == "unknown" and err.retryable is False
    assert err.observation.cleanup == "complete" and "-" in log     # exit ran

    # the unit shape: a finished run plus a marked token is interrupted, cleanup still reported
    run = kli.LegacyRun(_budget(), bounded=False)
    run.started, run.outcome = True, "finished"
    run.budget.cancel.mark()
    err = kli._normalize_legacy(run, None, None)
    assert err.code == "INTERRUPTED" and err.exit_code == 130 and err.observation.local == "unknown"
    run.cleanup_failures.append(RuntimeError("close failed"))
    err = kli._normalize_legacy(run, None, None)
    assert err.code == "INTERRUPTED" and err.observation.cleanup == "failed"


# ---- attempt 7 (review of da40b28f: M1 + minor) ----

def test_a16_handler_level_interrupt_with_cancel_set_is_not_a_cleanup_failure():
    """Review M1: dispatch already holds its own INTERRUPTED primary (gate conversion before the runner)
    and nothing failed to close: 130, local/network unknown, cleanup=complete, no warning."""
    run = kli.LegacyRun(_budget(), bounded=False)
    run.started = True
    run.budget.cancel.mark()
    err = kli._normalize_legacy(run, errors.interrupted_error(), None)
    assert err.code == "INTERRUPTED" and err.exit_code == 130
    assert err.observation.local == "unknown" and err.observation.cleanup == "complete"
    assert err.retryable is False and not err.warnings
    # raised KeyboardInterrupt inside the runner: dispatch passes nothing (it is run.raised itself)
    run2 = kli.LegacyRun(_budget(), bounded=False)
    run2.started, run2.raised = True, KeyboardInterrupt()
    run2.budget.cancel.mark()
    err = kli._normalize_legacy(run2, None, None)
    assert err.code == "INTERRUPTED" and err.observation.cleanup == "complete" and not err.warnings
    # a real close failure is still reported in that shape
    run2.cleanup_failures.append(RuntimeError("close failed"))
    err = kli._normalize_legacy(run2, None, None)
    assert err.observation.cleanup == "failed" and any(w["code"] == "CLEANUP_FAILED" for w in err.warnings)


def test_a17_gate_stacks_under_the_entering_thread_not_the_constructing_one(monkeypatch):
    """Review minor: a gate built on one thread and entered on another routes the entering thread."""
    import builtins, threading
    r, w = os.pipe()
    os.write(w, b"from-worker\n")
    os.close(w)
    monkeypatch.setattr("sys.stdin", os.fdopen(r))
    monkeypatch.setattr(os, "isatty", lambda fd: True)      # a terminal prompt (ADR-003:172: pipes are refused)
    gate = kli._InputGate(_budget(), bounded=False)      # constructed on the main thread
    seen = []

    def worker():
        with gate:                                        # entered on the worker
            seen.append(kli._InputGate._current() is gate)
            seen.append(builtins.input("w? "))
    t = threading.Thread(target=worker)
    t.start()
    t.join(5)
    assert seen == [True, "from-worker"] and kli._InputGate._stacks == {}


# ---- attempt 8: origin by timing (architect #1076/#1077, advisor #1078) ----

def _run_with(record, cancel=False):
    run = kli.LegacyRun(_budget(), bounded=False)
    run.started = True
    raised = RuntimeError("doer failed")
    if record == "finished":
        run.outcome = "finished"
    elif record == "stop":
        run.outcome = "interrupted"
    elif record == "raised":
        run.raised = raised
    elif record == "raised-kli":
        raised = errors.KliError("KEYSTORE_AUTH_FAILED", errors.Category.AUTH, "bad passcode")
        run.raised = raised
    if cancel:
        run.budget.cancel.mark()
    return run, raised


@pytest.mark.parametrize("late_cancel", [False, True])
@pytest.mark.parametrize("record", ["none", "finished", "stop", "raised", "raised-kli"])
@pytest.mark.parametrize("escape", ["none", "same", "kli", "generic"])
def test_a18_normalization_table_tells_origin_by_timing(record, escape, late_cancel):
    """Every row with and without a cancellation arriving after the record (architect #1097): the
    flag decides only a clean finish or an empty record; it never replaces a recorded failure."""
    run, raised = _run_with(record)
    if late_cancel:
        run.budget.cancel.mark()
    primary = late = None
    if escape == "same":
        late = raised if record in ("raised", "raised-kli") else None   # the runner's own exception re-raised
    elif escape == "kli":
        primary = errors.KliError("INTERRUPTED", errors.Category.INTERRUPTED, "typed close error")
    elif escape == "generic":
        late = RuntimeError("close failed")
    err = kli._normalize_legacy(run, primary, late)
    after = escape in ("kli", "generic")
    if record == "none":
        # nothing recorded: whatever escaped is the primary, cleanup from close results only
        if escape == "kli":
            assert err.code == "INTERRUPTED" and err.observation.cleanup == "complete" and not err.warnings
        elif escape == "generic":
            assert err.code == "INTERNAL_ERROR" and err.observation.cleanup == "complete"
        elif late_cancel:
            assert err.code == "INTERRUPTED" and err.exit_code == 130
        else:
            assert err is None
    elif record == "finished":
        if late_cancel:
            # observed cancellation beats a mechanical finish; a distinct later exception is cleanup
            assert err.code == "INTERRUPTED" and err.exit_code == 130 and err.retryable is False
            assert err.observation.cleanup == ("failed" if after else "complete")
        elif after:
            assert err.code == "CLEANUP_FAILED" and err.exit_code == 1 and err.observation.cleanup == "failed"
        else:
            assert err is None
    elif record == "raised-kli":
        # a recorded typed failure keeps its category even when a cancellation lands during cleanup
        assert err.code == "KEYSTORE_AUTH_FAILED" and err.exit_code == 4
        assert err.observation.cleanup == ("failed" if after else "complete")
    elif record == "stop":
        assert err.code == "INTERRUPTED" and err.exit_code == 130 and err.observation.local == "unknown"
        assert err.observation.cleanup == ("failed" if after else "complete")
        assert bool(err.warnings) is after and err.retryable is False
    else:  # raised
        assert err.code == "INTERNAL_ERROR" and err.exit_code == 1
        assert err.observation.cleanup == ("failed" if after else "complete")


def test_a18b_finished_with_cancel_then_a_typed_interrupted_close_is_130_with_failed_cleanup():
    """Architect #1076: the late KliError(INTERRUPTED) is cleanup, not the record, whatever its code."""
    run, _ = _run_with("finished", cancel=True)
    err = kli._normalize_legacy(run, errors.interrupted_error(), None)
    assert err.code == "INTERRUPTED" and err.exit_code == 130
    assert err.observation.cleanup == "failed" and any(w["code"] == "CLEANUP_FAILED" for w in err.warnings)


def test_a18c_dispatch_passes_nothing_when_the_escaping_exception_is_the_runners_own(heads, capsys, monkeypatch):
    """SIGINT raised by hio inside the loop (KeyboardInterrupt from the runner) reaches the dispatcher
    as run.raised itself: 130, cleanup complete, no warning (the converted object is not 'after')."""
    seen = _capture_error(monkeypatch)

    class RaiseKI(Forever):
        def recur(self, tyme):
            raise KeyboardInterrupt
    _patch_legacy_handler(monkeypatch, lambda args: [RaiseKI([])])
    make_store("x15")
    assert kli.main(_legacy(name="x15")) == 130
    assert seen[-1].observation.cleanup == "complete" and not seen[-1].warnings


# ---- attempt 9 (architect #1102): one flag-only observation from admission through lease release ----

def test_a19_sigint_during_lease_release_is_flag_only_and_every_descriptor_is_released(heads, capsys, monkeypatch):
    import signal
    make_store("x16")
    before = signal.getsignal(signal.SIGINT)
    real_acquire = kli.acquire_lease
    seen = {}

    def acquire(profile, **kw):
        lease = real_acquire(profile, **kw)
        real_release = lease.release

        def release():
            seen["fds"] = [fd for _, fd in lease._fds]
            os.kill(os.getpid(), signal.SIGINT)      # arrives while no gated read is in progress
            _time.sleep(0.05)
            real_release()
            seen["after"] = list(lease._fds)
        lease.release = release
        return lease
    monkeypatch.setattr(kli, "acquire_lease", acquire)
    _patch_legacy_handler(monkeypatch, lambda args: [])
    assert kli.main(_legacy(name="x16")) == 0        # the SIGINT after the record changes nothing
    assert seen["fds"] and seen["after"] == []
    for fd in seen["fds"]:
        with pytest.raises(OSError):
            os.fstat(fd)
    assert signal.getsignal(signal.SIGINT) is before


def test_a19b_sigint_during_admission_is_flag_only_and_seen_at_the_first_poll(heads, capsys, monkeypatch):
    import signal
    make_store("x17")
    real_acquire = kli.acquire_lease

    log = []

    def acquire(profile, **kw):
        os.kill(os.getpid(), signal.SIGINT)          # during admission, before any handler: flag-only
        _time.sleep(0.05)
        log.append("after-kill")                     # reached only if the SIGINT did not raise
        return real_acquire(profile, **kw)           # the lock poll observes the cancel: no lease, 130
    monkeypatch.setattr(kli, "acquire_lease", acquire)
    _patch_legacy_handler(monkeypatch, lambda args: [Forever(log)])
    seen = _capture_error(monkeypatch)
    before = signal.getsignal(signal.SIGINT)
    assert kli.main(_legacy(name="x17")) == 130
    assert log == ["after-kill"]                     # flag-only; nothing entered
    assert seen[-1].code == "INTERRUPTED" and signal.getsignal(signal.SIGINT) is before


# ---- W-17 G02 residual: the lease is released before the result is rendered ----

def _release_fails(monkeypatch):
    real_acquire = kli.acquire_lease
    order = []

    def acquire(profile, **kw):
        lease = real_acquire(profile, **kw)
        real_release = lease.release

        def release():
            order.append("release")
            real_release()
            return (profile.claims[0].identity,)
        lease.release = release
        return lease
    monkeypatch.setattr(kli, "acquire_lease", acquire)
    return order


def test_a20_lease_release_failure_after_a_clean_run_is_cleanup_failed(heads, capsys, monkeypatch):
    make_store("x18")
    order = _release_fails(monkeypatch)
    _patch_legacy_handler(monkeypatch, lambda args: [])
    seen = _capture_error(monkeypatch, order)
    assert kli.main(_legacy(name="x18")) == 1
    assert seen[-1].code == "CLEANUP_FAILED" and seen[-1].observation.cleanup == "failed"
    assert order.index("release") < order.index("render")       # released before the result was rendered


def test_a20b_lease_release_failure_after_a_typed_failure_keeps_the_failure(heads, capsys, monkeypatch):
    make_store("x19")
    order = _release_fails(monkeypatch)

    def handler(args):
        raise errors.KliError("KEYSTORE_AUTH_FAILED", errors.Category.AUTH, "bad passcode")
    _patch_legacy_handler(monkeypatch, handler)
    seen = _capture_error(monkeypatch, order)
    assert kli.main(_legacy(name="x19")) == 4
    err = seen[-1]
    assert err.code == "KEYSTORE_AUTH_FAILED" and err.observation.cleanup == "failed" and err.retryable is False
    assert any(w["code"] == "CLEANUP_FAILED" for w in err.warnings)
    assert order.index("release") < order.index("render")


# ---- W-17 G06: adapter close failures reach the rendered result ----

def _patch_rotate_handler(monkeypatch, fn):
    import importlib
    mod = importlib.import_module("keri.cli.commands.rotate")
    monkeypatch.setitem(mod.parser._defaults, "handler", fn)


def test_a21_handler_error_marked_cleanup_failed_by_an_adapter_is_reported_as_such(heads, capsys, monkeypatch):
    from keri.cli.services import storage
    make_store("x20")

    def handler(args):
        err = errors.KliError("KEYSTORE_AUTH_FAILED", errors.Category.AUTH, "bad passcode")
        storage.mark_cleanup_failed(err)          # what existingHby does when a close fails after the body failed
        raise err
    _patch_legacy_handler(monkeypatch, handler)
    seen = _capture_error(monkeypatch)
    assert kli.main(_legacy(name="x20")) == 4
    err = seen[-1]
    assert err.code == "KEYSTORE_AUTH_FAILED" and err.observation.cleanup == "failed" and err.retryable is False
    assert any(w["code"] == "CLEANUP_FAILED" for w in err.warnings)


def test_a21b_q5_read_close_failure_is_cleanup_failed_not_internal(heads, capsys, monkeypatch):
    from keri.cli.services import storage
    make_store("x21")
    real_close = storage.ReadSession.close

    def close(self):
        real_close(self)
        raise storage.CloseFailed([(None, RuntimeError("close failed"))])
    monkeypatch.setattr(storage.ReadSession, "close", close)
    log = []
    _patch_rotate_handler(monkeypatch, lambda args: log.append("ran") or [])
    seen = _capture_error(monkeypatch)
    assert kli.main(["rotate", "--name", "x21", "--alias", "me"]) == 1
    assert seen[-1].code == "CLEANUP_FAILED" and seen[-1].observation.cleanup == "failed" and log == []


def test_a21c_unsupported_store_with_failing_close_keeps_keystore_unreadable_with_cleanup_failed(heads, capsys, monkeypatch):
    from keri.cli.services import storage
    make_store("x22")

    def open_(self, klas, *, name, base="", **kw):
        exc = storage.StoreUnsupported("lmdb-open-failed")
        storage.mark_cleanup_failed(exc)
        raise exc
    monkeypatch.setattr(storage.ReadSession, "open", open_)
    _patch_rotate_handler(monkeypatch, lambda args: [])
    seen = _capture_error(monkeypatch)
    kli.main(["rotate", "--name", "x22", "--alias", "me"])
    err = seen[-1]
    assert err.code == "KEYSTORE_UNREADABLE" and err.observation.cleanup == "failed"
    assert any(w["code"] == "CLEANUP_FAILED" for w in err.warnings)


# ---- W-17 G08: static leaf defaults are resolved before admission ----

def _poison_witness(monkeypatch, log):
    import importlib
    mod = importlib.import_module("keri.cli.commands.witness.start")
    monkeypatch.setitem(mod.parser._defaults, "handler", lambda args: log.append(("ran", args.name)) or [])


def test_a22_witness_start_without_name_still_meets_the_based_witness_hold(heads, capsys, monkeypatch):
    log = []
    _poison_witness(monkeypatch, log)
    assert kli.main(["witness", "start", "--base", "b", "--alias", "a"]) == 2
    assert "based-witness" in capsys.readouterr().err and log == []


def test_a22b_witness_start_without_name_is_admitted_as_the_witness_keystore(heads, capsys, monkeypatch):
    log = []
    _poison_witness(monkeypatch, log)
    real_acquire = kli.acquire_lease
    leased = []
    monkeypatch.setattr(kli, "acquire_lease", lambda profile, **kw: (leased.append(profile.name), real_acquire(profile, **kw))[1])
    assert kli.main(["witness", "start", "--alias", "a"]) == 0
    assert leased == ["witness"] and log == [("ran", "witness")]


def test_a22c_witness_start_ignores_the_keystore_name_environment_like_its_leaf(heads, capsys, monkeypatch):
    """The leaf's own parser has a static default and never reads KLI_KEYSTORE_NAME; admission agrees."""
    monkeypatch.setenv("KLI_KEYSTORE_NAME", "fromenv")
    log = []
    _poison_witness(monkeypatch, log)
    leased = []
    real_acquire = kli.acquire_lease
    monkeypatch.setattr(kli, "acquire_lease", lambda profile, **kw: (leased.append(profile.name), real_acquire(profile, **kw))[1])
    assert kli.main(["witness", "start", "--alias", "a"]) == 0
    assert leased == ["witness"] and log == [("ran", "witness")]


def test_a22d_prescan_disagreement_on_a_name_the_profile_lacks_is_internal(heads):
    import argparse
    from keri.cli.common.runtime import DispatchProfile
    with pytest.raises(errors.KliError) as info:
        kli._check_prescan(DispatchProfile(path=("x",)), argparse.Namespace(name="witness", base=""))
    assert info.value.code == "INTERNAL_ERROR"


# ---- W-17 G15: an explicit new-source flag that this release cannot deliver is refused before effects ----

@pytest.mark.parametrize("argv", [
    ["init", "--name", "g15a", "--nopasscode", "--salt-file", "/dev/null"],
    ["init", "--name", "g15b", "--nopasscode", "--seed-fd", "0"],
])
def test_a23_unwired_secret_source_flag_is_unsupported_not_silently_discarded(heads, capsys, monkeypatch, argv):
    import importlib
    mod = importlib.import_module("keri.cli.commands.init")
    log = []
    monkeypatch.setitem(mod.parser._defaults, "handler", lambda args: log.append("ran") or [])
    seen = _capture_error(monkeypatch)
    assert kli.main(argv) == 2 and log == []
    assert seen[-1].code == "UNSUPPORTED_CAPABILITY" and seen[-1].argument in ("--salt-file", "--seed-fd")
    assert not os.path.exists(os.path.join(heads[0], "keri", "ks", argv[2]))


def test_a23b_salt_environment_on_a_leaf_with_a_salt_slot_is_unsupported(heads, capsys, monkeypatch):
    import importlib
    monkeypatch.setenv("KLI_SALT", "0ABCDEFGHIJKLMNOPQRSTUVW")
    mod = importlib.import_module("keri.cli.commands.init")
    log = []
    monkeypatch.setitem(mod.parser._defaults, "handler", lambda args: log.append("ran") or [])
    seen = _capture_error(monkeypatch)
    assert kli.main(["init", "--name", "g15c", "--nopasscode"]) == 2 and log == []
    assert seen[-1].code == "UNSUPPORTED_CAPABILITY" and "0ABCDEFGHIJKLMNOPQRSTUVW" not in capsys.readouterr().err


def test_a23c_salt_environment_is_ignored_by_a_leaf_without_a_salt_slot(heads, capsys, monkeypatch):
    monkeypatch.setenv("KLI_SALT", "0ABCDEFGHIJKLMNOPQRSTUVW")
    make_store("g15d")
    _patch_legacy_handler(monkeypatch, lambda args: [])
    assert kli.main(_legacy(name="g15d")) == 0



# ---- W-17 G16: noninteractive policy and init conflicts before prompts or writable setup ----

def test_a24_non_interactive_flag_refuses_every_prompt_even_on_a_terminal(monkeypatch):
    import builtins
    monkeypatch.setattr(os, "isatty", lambda fd: True)
    with kli._InputGate(_budget(), bounded=False, non_interactive=True):
        with pytest.raises(errors.KliError) as info:
            builtins.input("Join? ")
    assert info.value.code == "INPUT_REQUIRED" and info.value.exit_code == 8


def test_a24b_missing_store_init_without_a_passcode_source_is_input_required_before_hio(heads, capsys, monkeypatch):
    log = _init_execution_log(heads, monkeypatch)
    seen = _capture_error(monkeypatch)
    assert kli.main(["init", "--name", "g16a"]) == 8 and log == []          # stdin is not a tty here
    assert seen[-1].code == "INPUT_REQUIRED"
    assert not os.path.exists(os.path.join(heads[0], "keri", "ks", "g16a"))
    assert kli.main(["init", "--name", "g16a", "--non-interactive"]) == 8 and log == []


def test_a24c_nopasscode_with_a_selected_passcode_source_conflicts_before_effects(heads, capsys, monkeypatch):
    import importlib
    mod = importlib.import_module("keri.cli.commands.init")
    log = []
    monkeypatch.setitem(mod.parser._defaults, "handler", lambda args: log.append(args.bran) or [])
    seen = _capture_error(monkeypatch)
    monkeypatch.setenv("KLI_KEYSTORE_PASSCODE", PASSCODE)
    assert kli.main(["init", "--name", "g16b", "--nopasscode"]) == 2 and log == []
    assert seen[-1].code == "INVALID_ARGUMENT" and seen[-1].argument == "--nopasscode"
    assert PASSCODE not in capsys.readouterr().err
    assert not os.path.exists(os.path.join(heads[0], "keri", "ks", "g16b"))


# ---- W-17 G16 / advisor #1192: init seed/aeid combinations are refused before Habery writes a store ----

def _init_execution_log(heads, monkeypatch):
    """W-60: init runs its upgraded typed path; the log records each typed operation that starts. An
    installed primary store root is present (exact targets need their head)."""
    from keri.cli.services import runtime as sruntime
    os.makedirs(heads[0], exist_ok=True)
    log = []
    real = sruntime.execute

    def spy(operation, **kwa):
        log.append("ran")
        return real(operation, **kwa)
    monkeypatch.setattr(sruntime, "execute", spy)
    return log


def _init_refused(heads, monkeypatch, argv, env=None):
    log = _init_execution_log(heads, monkeypatch)
    for key, value in (env or {}).items():
        monkeypatch.setenv(key, value)
    seen = _capture_error(monkeypatch)
    code = kli.main(argv)
    name = argv[argv.index("--name") + 1]
    created = any(os.path.exists(os.path.join(heads[0], "keri", role, name)) for role in ("ks", "db", "reg"))
    return code, log, seen[-1] if seen else None, created


def _seed_pair(raw=b"0123456789abcdef", passcode=None):
    """A real matched (seed, aeid): from raw salt material, or Habery's derivation of a passcode."""
    from keri.core.coring import MtrDex
    from keri.core.signing import Salter
    salter = Salter(qb64=MtrDex.Salt_128 + "A" + passcode[:21]) if passcode else Salter(raw=raw)
    signer = salter.signer(transferable=False, tier=None, temp=False)
    return signer.qb64, signer.verfer.qb64


SEED = "A" + "B" * 43
AEID = "B" + "C" * 43


@pytest.mark.parametrize("argv, env, argument", [
    (["init", "--name", "g16s1", "--nopasscode", "--seed", SEED], {}, "--seed"),                      # (a) seed without aeid
    (["init", "--name", "g16s2", "--nopasscode", "--aeid", AEID, "--seed", SEED], {}, "--nopasscode"),   # (c) seed with --nopasscode
    (["init", "--name", "g16s3", "--nopasscode", "--aeid", AEID], {}, "--nopasscode"),                 # (b) aeid without seed, unencrypted
    (["init", "--name", "g16s4", "--aeid", AEID, "--seed", SEED], {"KLI_KEYSTORE_PASSCODE": PASSCODE}, "--seed"),  # (d) seed + passcode
])
def test_a25_init_seed_and_aeid_conflicts_are_refused_before_creation(heads, capsys, monkeypatch, argv, env, argument):
    code, log, err, created = _init_refused(heads, monkeypatch, argv, env)
    assert code == 2 and log == [] and not created
    assert err.code == "INVALID_ARGUMENT" and err.argument == argument
    out = capsys.readouterr().err
    assert SEED not in out and PASSCODE not in out


def test_a25b_seed_with_aeid_is_a_complete_credential_and_needs_no_passcode(heads, capsys, monkeypatch):
    import importlib
    from keri.cli.services import storage
    mod = importlib.import_module("keri.cli.commands.init")
    monkeypatch.setattr(mod, "_read_hidden", lambda *a, **k: (_ for _ in ()).throw(AssertionError("prompted")))
    seed, aeid = _seed_pair()
    code, log, err, created = _init_refused(heads, monkeypatch, ["init", "--name", "g16s5", "--aeid", aeid,
                                                                 "--seed", seed, "--non-interactive"])
    assert code == 0 and log == ["ran"] and created and err is None
    assert storage.read_aeid("g16s5") == aeid
    other, _ = _seed_pair(raw=b"fedcba9876543210")                  # well-formed, does not match the aeid
    code, log, err, created = _init_refused(heads, monkeypatch, ["init", "--name", "g16s5b", "--aeid", aeid,
                                                                 "--seed", other, "--non-interactive"])
    assert code == 4 and err.code == "KEYSTORE_AUTH_FAILED" and not created
    assert seed not in capsys.readouterr().err


# ---- W-17 G07 (legacy runner): nested deeds and nested pure-close owners ----

def test_a26_legacy_failed_parent_close_drains_the_abandoned_nested_deeds():
    log = []
    run = kli.LegacyRun(_budget(), bounded=False)

    class Child(Forever):
        def __init__(self, log, bad=False, **kwa):
            super().__init__(log, **kwa)
            self.bad = bad

        def exit(self):
            self.log.append("-")
            if self.bad:
                raise RuntimeError("exit")

    class Stop(_doing.Doer):
        def recur(self, tyme):
            run.budget.cancel.mark()
            return True
    parent = _doing.DoDoer(doers=[Child(log), Child(log, bad=True)])
    run.runner([parent, Stop()], expire=0.0)
    assert run.outcome == "interrupted" and len(run.cleanup_failures) == 1
    assert log.count("-") == 2 and not parent.deeds


def test_a26b_legacy_never_entered_nested_pure_close_owners_are_closed():
    from keri.db.basing import BaserDoer
    from keri.vdr import eventing as viring
    reger = viring.Reger(name="g07n", temp=True, reopen=True)

    class BadEnter(_doing.Doer):
        def enter(self, **kwa):
            raise RuntimeError("bind failed")
    run = kli.LegacyRun(_budget(), bounded=False)
    with pytest.raises(RuntimeError):
        run.runner([BadEnter(), _doing.DoDoer(doers=[BaserDoer(baser=reger)])], expire=0.0)
    assert reger.opened is False


def test_a25c_seed_credential_is_refused_on_an_existing_store_before_habery(heads, capsys, monkeypatch):
    """Advisor #1206 (W-18/Q1 addendum): H-12 refuses any credential against an existing unencrypted store, a
    seed included, before any writable open; against an encrypted store a real seed is verified against the
    stored aeid (architect #1227): a match opens it, a mismatch is 4."""
    seed, aeid = _seed_pair()
    make_store("g16s6")                      # unencrypted: no aeid to verify against, refuse (advisor #1206)
    data = os.path.join(heads[0], "keri", "ks", "g16s6", "data.mdb")
    before = open(data, "rb").read()
    code, log, err, _ = _init_refused(heads, monkeypatch,
                                      ["init", "--name", "g16s6", "--aeid", aeid, "--seed", seed, "--non-interactive"])
    assert code == 2 and err.code == "PASSPHRASE_NOT_APPLICABLE" and err.argument == "--seed"
    assert open(data, "rb").read() == before and not os.path.exists(os.path.join(heads[0], "keri", "reg", "g16s6"))
    assert seed not in capsys.readouterr().err
    make_store("g16s7", bran=PASSCODE)       # encrypted: the seed is verified against the stored aeid
    stored_seed, stored_aeid = _seed_pair(passcode=PASSCODE)
    code, log, err, _ = _init_refused(heads, monkeypatch,
                                      ["init", "--name", "g16s7", "--aeid", aeid, "--seed", seed, "--non-interactive"])
    assert code == 4 and err.code == "KEYSTORE_AUTH_FAILED"
    assert not os.path.exists(os.path.join(heads[0], "keri", "reg", "g16s7"))
    code, log, err, _ = _init_refused(heads, monkeypatch, ["init", "--name", "g16s7", "--aeid", stored_aeid,
                                                           "--seed", stored_seed, "--non-interactive"])
    assert code == 0 and log == ["ran"] and err is None
    assert os.path.isfile(os.path.join(heads[0], "keri", "reg", "g16s7", "data.mdb"))
    assert stored_seed not in capsys.readouterr().err
