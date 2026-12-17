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


def test_catalog_has_all_97_baseline_leaves_sorted_and_unique():
    descriptors = cat.catalog()
    paths = [" ".join(d["path"]) for d in descriptors]
    assert len(paths) == 97
    assert paths == BASELINE_PATHS
    assert len(set(paths)) == 97
    assert ("escrow",) in cat.groups() and ("escrow",) not in {tuple(d["path"]) for d in descriptors}
    assert ("vc", "registry") in cat.groups() and () in cat.groups()


def test_every_legacy_descriptor_validates_against_command_schema():
    v = _validator("urn:keri:kli:command:1")
    for d in cat.catalog():
        v.validate(d)
        assert d["status"] == "legacy"
        assert d["command"] == "kli " + " ".join(d["path"])
        assert d["formats"] == ["human"] and d["features"] == [] and d["exit_codes"] == []
        assert d["input_schema"] is None and d["result_schema"] is None and d["protocol_versions"] is None
        names = [p["name"] for p in d["parameters"]]
        flags = [f for p in d["parameters"] for f in p["flags"]]
        assert len(names) == len(set(names)) and len(flags) == len(set(flags))
        assert "read" in d["effects"]


def test_effects_are_a_conservative_union_consistent_with_mutability():
    by_path = {" ".join(d["path"]): d for d in cat.catalog()}
    # architect ruling #280 / advisor #269: store-opening legacy reads disclose local-write
    assert by_path["status"]["mutability"] == "local-write"
    assert set(by_path["status"]["effects"]) == {"read", "local-write"}
    # pure non-store reads stay read-only
    for name in ("time", "nonce", "salt", "saidify", "passcode generate"):
        assert by_path[name]["mutability"] == "read" and by_path[name]["effects"] == ["read"]
    # the nine evidenced leaves carry network-coord
    for name in ("vc list", "ipex list", "kevers", "vc registry status", "ends add", "location add",
                 "mailbox add", "contacts add", "watcher add"):
        assert "network-coord" in by_path[name]["effects"], name
        assert by_path[name]["mutability"] == "network-coord"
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
    d = cat.describe(("status",))
    params = {p["name"]: p for p in d["parameters"]}
    assert params["name"]["flags"] == ["--name", "-n"] and params["name"]["env"] == ["KLI_KEYSTORE_NAME"]
    assert params["base"]["env"] == ["KLI_KEYSTORE_BASE"]
    assert params["passcode"]["flags"] == ["--passcode", "-p"] and params["passcode"]["secret"] is True
    assert params["passcode"]["env"] == ["KLI_KEYSTORE_PASSCODE"]
    assert params["verbose"]["arity"] == "0" and params["alias"]["arity"] == "1"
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
    p = cat.build_parser(cat.describe(("status",)))
    ns = p.parse_args(["--name", "x", "--verbose"])
    assert ns.name == "x" and ns.verbose is True and ns.passcode is None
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
    assert {"--name", "-n", "--alias", "-a", "--verbose", "-V", "--base", "-b", "--passcode", "-p"} <= cat.public_flags(("status",))
    assert "status" in cat.public_paths() and "vc registry incept" in cat.public_paths()
