# -*- encoding: utf-8 -*-
"""
W-7 / P3: descriptor compiler and semantic validator (ADR-002 §3, §6, §7;
ADR-006 §4). Sidecar discovery without command imports, upgraded descriptor
override of the legacy seed, duplicate fail-closed, W-2 m1-m4 semantic
counterexamples, group subsets and the full-catalog revision.
"""
import copy
import hashlib
import json
import sys

import pytest

from keri.cli.common import catalog as cat
from keri.cli.common import errors as err

SEED = json.loads(cat._seed_text())


def _upgraded(path=("probe", "echo"), **over):
    d = {
        "contract_version": "1",
        "command": "kli " + " ".join(path),
        "path": list(path),
        "status": "upgraded",
        "summary": "probe descriptor",
        "mutability": "read",
        "effects": ["read"],
        "input_schema": {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object", "additionalProperties": False,
            "properties": {
                "name": {"type": "string"},
                "verbose": {"type": "boolean", "default": False},
            },
        },
        "parameters": [
            {"name": "name", "flags": ["--name", "-n"], "arity": "1", "secret": False, "env": ["KLI_KEYSTORE_NAME"]},
            {"name": "verbose", "flags": ["--verbose"], "arity": "0", "secret": False, "env": []},
        ],
        "result_schema": {"type": "object", "additionalProperties": False,
                          "properties": {"ok": {"type": "boolean"}}},
        "item_schema": None,
        "formats": ["human", "json"],
        "features": [],
        "exit_codes": [0, 1, 2],
        "protocol_versions": {"reads": [], "emits": []},
    }
    d.update(over)
    return d


def _compile(*sidecars):
    """Compile the real seed plus synthetic sidecars (name, document)."""
    return cat._compile(copy.deepcopy(SEED), [(f"probe-{i}.spec.json", json.dumps(d)) for i, d in enumerate(sidecars)])


def _invalid(*sidecars):
    with pytest.raises(err.KliError) as info:
        _compile(*sidecars)
    assert info.value.code == "CATALOG_INVALID" and info.value.exit_code == 1
    return info.value


# ---------------------------------------------------------------------------
# Section D: discovery of sidecars without initialising command packages
# ---------------------------------------------------------------------------

def test_d_sidecar_discovery_imports_no_command_package():
    before = {m for m in sys.modules if m.startswith("keri.cli.commands")}
    found = cat.sidecars()
    after = {m for m in sys.modules if m.startswith("keri.cli.commands")}
    assert after == before
    names = sorted(name for name, _ in found)
    assert "capabilities.spec.json" in names and "schema.spec.json" in names
    assert all(name.endswith(".spec.json") for name in names)


def _installed_sidecar_paths():
    """W-27: upgraded leaves are whatever sidecars are installed, never a fixed pair."""
    return sorted(tuple(json.loads(text)["path"]) for _, text in cat.sidecars())


def test_d_installed_catalog_is_the_97_baseline_leaves_plus_installed_sidecars():
    descriptors = cat.catalog()
    sidecar = _installed_sidecar_paths()
    seed_paths = {tuple(d["path"]) for d in json.loads(cat._seed_text())["commands"]}
    assert len(seed_paths) == 97
    assert {("capabilities",), ("schema",)} <= set(sidecar) and len(sidecar) == len(set(sidecar))
    assert set(sidecar) - seed_paths <= {("capabilities",), ("schema",)}
    paths = [tuple(d["path"]) for d in descriptors]
    assert paths == sorted(paths) and len(paths) == len(set(paths)) == len(seed_paths | set(sidecar))
    assert sorted(tuple(d["path"]) for d in descriptors if d["status"] == "upgraded") == sidecar
    assert sum(1 for d in descriptors if d["status"] == "legacy") == len(seed_paths - set(sidecar))


def _installed_sidecar_docs():
    return {tuple(json.loads(text)["path"]): json.loads(text) for _, text in cat.sidecars()}


def _assert_conservative_union(d):
    """ADR-006 §4.2 effect/mutability consistency, the rule the catalog compiler
    enforces (catalog._check_effects), restated here so a drift in either fails."""
    eff = set(d["effects"])
    name = " ".join(d["path"])
    assert "read" in eff, name
    if d["mutability"] == "read":
        assert eff == {"read"}, name
    elif d["mutability"] == "local-write":
        assert "local-write" in eff and not eff & {"kel-irreversible", "tel-irreversible", "network-coord"}, name
    elif d["mutability"] == "kel-irreversible":
        assert eff & {"kel-irreversible", "tel-irreversible"} and "network-coord" not in eff, name
    else:
        assert d["mutability"] == "network-coord" and "network-coord" in eff, name


def test_d_upgraded_descriptors_validate_against_the_packaged_command_schema():
    # W-31 (W-24/D4, architect #1533/#1641): an upgraded leaf declares its own
    # mutability/effects in its sidecar (read, local-write, KEL/TEL-irreversible or
    # network-coord); the compiled descriptor must carry exactly those values and
    # satisfy the conservative-union rule, instead of being pinned to read-only.
    sidecar = _installed_sidecar_docs()
    assert sidecar, "the discovery sidecars are always installed"
    for path in _installed_sidecar_paths():
        d = cat.describe(path)
        assert d["status"] == "upgraded"
        cat.validate_against("urn:keri:kli:command:1", d)
        assert "json" in d["formats"] and "human" in d["formats"]
        assert d["exit_codes"] and d["input_schema"] is not None and d["result_schema"] is not None
        assert d["mutability"] == sidecar[path]["mutability"], path
        assert d["effects"] == sidecar[path]["effects"], path
        _assert_conservative_union(d)


def test_d_legacy_descriptors_keep_their_seed_mutability_and_effects():
    seed = {tuple(e["path"]): e for e in SEED["commands"]}
    sidecar = _installed_sidecar_docs()
    for d in cat.catalog():
        path = tuple(d["path"])
        if path in sidecar:
            continue
        assert d["status"] == "legacy", path
        assert d["mutability"] == seed[path]["mutability"], path
        assert d["effects"] == seed[path]["effects"], path
        _assert_conservative_union(d)


# ---------------------------------------------------------------------------
# Section E: override, duplicates, and semantic validation (W-2 m1-m4)
# ---------------------------------------------------------------------------

def test_e_sidecar_overrides_matching_seed_entry_without_registry_edit():
    tables = _compile(_upgraded(path=("status",), summary="upgraded status probe"))
    d = tables.by_path[("status",)]
    assert d["status"] == "upgraded" and d["summary"] == "upgraded status probe"
    assert len(tables.commands) == len(SEED["commands"])          # replaced, not appended


def test_e_new_sidecar_path_is_appended_and_sorted():
    tables = _compile(_upgraded(path=("probe", "echo")))
    paths = [tuple(d["path"]) for d in tables.commands]
    assert ("probe", "echo") in paths and paths == sorted(paths)
    assert ("probe",) in tables.groups


def test_e_duplicate_upgraded_paths_fail_closed():
    _invalid(_upgraded(), _upgraded(summary="second"))


def test_e_sidecar_must_be_json_object_with_contract_version_one():
    with pytest.raises(err.KliError):
        cat._compile(copy.deepcopy(SEED), [("x.spec.json", "not json")])
    _invalid(_upgraded(contract_version="2"))
    _invalid({**_upgraded(), "status": "legacy"})   # a sidecar may only carry an upgraded descriptor


@pytest.mark.parametrize("over", [
    {"command": "kli probe echoo"},                                   # m1 canonical command/path mismatch
    {"path": ["probe", "Echo"]},                                      # path token pattern
    {"parameters": [{"name": "name", "flags": ["--name"], "arity": "1", "secret": False, "env": []},
                    {"name": "name", "flags": ["--other"], "arity": "1", "secret": False, "env": []}]},  # dup name
    {"parameters": [{"name": "name", "flags": ["--name"], "arity": "1", "secret": False, "env": []},
                    {"name": "verbose", "flags": ["--name"], "arity": "0", "secret": False, "env": []}]},  # dup flag
    {"parameters": [{"name": "missing", "flags": ["--missing"], "arity": "1", "secret": False, "env": []}]},  # not an input property
    {"input_schema": {"type": "object", "properties": {"name": {"type": "string"}}}},  # open root
])
def test_e_m1_identity_and_uniqueness_counterexamples(over):
    _invalid(_upgraded(**over))


@pytest.mark.parametrize("mutability,effects", [
    ("read", ["read", "local-write"]),
    ("local-write", ["read"]),
    ("local-write", ["read", "local-write", "kel-irreversible"]),
    ("kel-irreversible", ["read", "local-write"]),
    ("kel-irreversible", ["read", "kel-irreversible", "network-coord"]),
    ("network-coord", ["read", "local-write"]),
])
def test_e_m2_underclassified_effects_fail_closed(mutability, effects):
    _invalid(_upgraded(mutability=mutability, effects=effects))


@pytest.mark.parametrize("secret_schema", [
    {"type": "string", "writeOnly": True, "default": "x"},
    {"type": "string", "writeOnly": True, "examples": ["x"]},
    {"type": "string"},                                              # missing writeOnly
])
def test_e_m3_secret_inputs_are_writeonly_without_defaults_or_examples(secret_schema):
    d = _upgraded()
    d["input_schema"]["properties"]["passcode"] = secret_schema
    d["parameters"].append({"name": "passcode", "flags": ["--passcode"], "arity": "1", "secret": True, "env": []})
    _invalid(d)


def test_e_m3_nested_secret_schema_is_checked_too():
    d = _upgraded()
    d["input_schema"]["properties"]["auth"] = {
        "type": "object", "additionalProperties": False,
        "properties": {"passcode": {"type": "string", "writeOnly": True, "default": "x"}}}
    _invalid(d)


def test_e_m3_non_static_default_is_rejected():
    d = _upgraded()
    d["input_schema"]["properties"]["name"]["default"] = {"$env": "KLI_KEYSTORE_NAME"}
    _invalid(d)


@pytest.mark.parametrize("ref", [
    "https://example.invalid/schema.json",
    "urn:keri:kli:unregistered:1",
])
def test_e_embedded_schema_refs_are_local_only(ref):
    d = _upgraded()
    d["input_schema"]["properties"]["name"] = {"$ref": ref}
    _invalid(d)


def test_e_embedded_schema_must_be_valid_draft_2020_12():
    d = _upgraded()
    d["input_schema"]["properties"]["name"] = {"type": "strng"}
    _invalid(d)


def test_e_upgraded_descriptor_shape_follows_the_frozen_command_schema():
    _invalid(_upgraded(formats=["human"]))          # upgraded needs json
    _invalid(_upgraded(exit_codes=[]))
    _invalid(_upgraded(formats=["human", "json", "ndjson"]))   # ndjson needs an item schema
    _invalid(_upgraded(features=["--not-implemented"]))         # features must be declared parameters


def test_e_m4_catalog_revision_is_recomputed_over_the_full_catalog():
    caps = cat.capabilities()
    canonical = json.dumps({"platform": caps["platform"], "commands": caps["commands"],
                            "exit_codes": caps["exit_codes"], "contract_version": "1"},
                           sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    assert caps["catalog_revision"] == hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    mutated = copy.deepcopy(caps["commands"])
    mutated[0]["summary"] += "!"
    assert cat.catalog_revision(mutated) != caps["catalog_revision"]


# ---------------------------------------------------------------------------
# Section F: group subsets and strict upgraded parsers
# ---------------------------------------------------------------------------

def test_f_group_subset_retains_full_catalog_revision_and_is_exact():
    full = cat.capabilities()
    vc = cat.capabilities(group=("vc",))
    assert vc["catalog_revision"] == full["catalog_revision"]
    assert vc["commands"] and all(d["path"][0] == "vc" for d in vc["commands"])
    assert [d["path"] for d in vc["commands"]] == [d["path"] for d in full["commands"] if d["path"][0] == "vc"]
    registry = cat.capabilities(group=("vc", "registry"))
    assert [tuple(d["path"]) for d in registry["commands"]] == [
        ("vc", "registry", "incept"), ("vc", "registry", "list"), ("vc", "registry", "status")]
    cat.validate_against("urn:keri:kli:capabilities:1", vc)


def test_f_group_subset_of_unknown_or_leaf_path_is_a_usage_error():
    for bad in (("nope",), ("status",)):
        with pytest.raises(err.KliError) as info:
            cat.capabilities(group=bad)
        assert info.value.exit_code == 2


def test_f_upgraded_parser_and_schema_agree_and_reject_unknowns():
    d = cat.describe(("schema",))
    parser = cat.build_parser(d)
    assert parser.allow_abbrev is False
    with pytest.raises(SystemExit):
        parser.parse_args(["--bogus"])
    normalized = cat.normalize_input(d, parser.parse_args([]))
    cat.validate_input(d, normalized)
    with pytest.raises(err.KliError) as info:
        cat.validate_input(d, {**normalized, "unknown": 1})
    assert info.value.exit_code == 2
