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
    # W-87/Q3 (#4104), W-91 (#4222): discovery plus the four ADR-011 node leaves (C run; D start, status,
    # stop) and, W-128 (P8-P section A), the five offline custody leaves, with W-133 (P8-CHO section B)
    # the registrar and observer revise leaves, are the only upgraded leaves outside the seed.
    node = {("node", "run"), ("node", "start"), ("node", "status"), ("node", "stop"),
            ("node", "init"), ("node", "provision"), ("node", "client", "provision"),
            ("node", "mailbox", "revise"), ("node", "mailbox", "deny"),
            ("node", "registrar", "revise"), ("node", "observer", "revise")}
    assert node <= set(sidecar) and not node & seed_paths
    assert set(sidecar) - seed_paths <= {("capabilities",), ("schema",)} | node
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


# ---------------------------------------------------------------------------
# Section R: repeated flags on upgraded descriptors (W-32, W-24/D5; architect
# #1657/#1663/#1664/#1721/#1723). Legacy descriptors keep argparse last-wins.
# ---------------------------------------------------------------------------

DUP_TEXT = "this option may be given only once"
DUP_MARKER = "ZZ-dup-value-W32"


def _repeat_spec(**over):
    props = {
        "name": {"type": "string"},
        "verbose": {"type": "boolean"},
        "sig": {"type": "array", "items": {"type": "string"}},
        "many": {"type": "array", "items": {"type": "string"}},
        "items": {"type": "array", "items": {"type": "string"}, "minItems": 1},
        "either": {"type": ["string", "array"]},
        "new": {"type": "string"},
    }
    params = [
        {"name": "name", "flags": ["--name", "-n"], "arity": "1", "secret": False, "env": []},
        {"name": "verbose", "flags": ["--verbose", "-V"], "arity": "0", "secret": False, "env": []},
        {"name": "sig", "flags": ["--signature", "-s"], "arity": "1", "secret": False, "env": []},
        {"name": "many", "flags": ["--many"], "arity": "*", "secret": False, "env": []},
        {"name": "items", "flags": ["--items"], "arity": "+", "secret": False, "env": []},
        {"name": "either", "flags": ["--either"], "arity": "1", "secret": False, "env": []},
        {"name": "new", "flags": [], "arity": "1", "secret": False, "env": []},
    ]
    return _upgraded(("probe", "repeat"), parameters=params,
                     input_schema={"$schema": "https://json-schema.org/draft/2020-12/schema", "type": "object",
                                   "additionalProperties": False, "properties": props}, **over)


def _dup(info, flag):
    e = info.value
    assert isinstance(e, err.KliError) and e.code == "INVALID_ARGUMENT" and e.exit_code == 2
    assert e.argument == flag and e.message == DUP_TEXT
    assert DUP_MARKER not in str(e) + repr(vars(e))
    return e


def test_r_repeat_spec_is_a_valid_upgraded_descriptor():
    cat.validate_against("urn:keri:kli:command:1", _repeat_spec())


def test_r_array_arity_one_appends_one_token_per_occurrence_in_order():
    p = cat.build_parser(_repeat_spec())
    ns, extras = p.parse_known_args(["-s", "A", "--signature", "B", "-s", "A", "--signature=C", "-sD"])
    assert ns.sig == ["A", "B", "A", "C", "D"] and extras == []
    ns, extras = p.parse_known_args(["-s", "A", "B"])
    assert ns.sig == ["A"] and ns.new == "B" and extras == []          # positional takes the bare token
    ns, extras = p.parse_known_args(["-s", "A", "B", "C"])
    assert ns.sig == ["A"] and extras == ["C"]                         # a bare second signature is never appended
    ns, _ = p.parse_known_args(["-s", "x y"])
    assert ns.sig == ["x y"]                                            # one token, never split


def test_r_star_and_plus_flatten_ordered_repeats():
    p = cat.build_parser(_repeat_spec())
    ns, _ = p.parse_known_args(["--many", "x", "y", "--many", "z", "--many", "x"])
    assert ns.many == ["x", "y", "z", "x"]
    ns, _ = p.parse_known_args(["--items", "a", "--items", "b", "c"])
    assert ns.items == ["a", "b", "c"]
    ns, _ = p.parse_known_args(["--many"])
    assert ns.many == []                                                # explicit empty '*'
    ns, _ = p.parse_known_args([])
    assert ns.many is None and ns.items is None and ns.sig is None      # omitted stays absent
    assert "many" not in cat.normalize_input(_repeat_spec(), ns)


@pytest.mark.parametrize("argv,flag", [
    (["--name", DUP_MARKER, "--name", "b"], "--name"),
    (["--name", DUP_MARKER, "-n", DUP_MARKER], "--name"),               # equal values, alias
    (["--name=" + DUP_MARKER, "-n" + DUP_MARKER], "--name"),            # --flag=value and short-attached
    (["-n", DUP_MARKER, "--name=" + DUP_MARKER], "--name"),
    (["--verbose", "--verbose"], "--verbose"),
    (["-V", "--verbose"], "--verbose"),
    (["--either", DUP_MARKER, "--either", "b"], "--either"),           # scalar/array union stays strict
])
def test_r_repeated_singletons_raise_a_fixed_usage_error_naming_the_canonical_flag(argv, flag):
    p = cat.build_parser(_repeat_spec())
    with pytest.raises(err.KliError) as info:
        p.parse_known_args(argv)
    _dup(info, flag)
    with pytest.raises(err.KliError):
        p.parse_args(argv)


def test_r_plain_syntax_errors_still_exit_through_argparse():
    p = cat.build_parser(_repeat_spec())
    with pytest.raises(SystemExit):
        p.parse_args(["--name"])                                        # missing value is not a duplicate


def test_r_the_same_parser_is_fresh_after_success_and_after_a_duplicate_failure():
    p = cat.build_parser(_repeat_spec())
    ns, _ = p.parse_known_args(["--name", "a", "-s", "A", "--verbose"])
    assert ns.name == "a" and ns.sig == ["A"] and ns.verbose is True
    ns, _ = p.parse_known_args(["--name", "b", "-s", "B", "--verbose"])     # no memory of the first parse
    assert ns.name == "b" and ns.sig == ["B"]
    with pytest.raises(err.KliError):
        p.parse_known_args(["--name", "c", "--name", "d"])
    ns, _ = p.parse_known_args(["--name", "e", "--verbose"])                # clean after the failure
    assert ns.name == "e" and ns.verbose is True


def test_r_a_preset_namespace_value_is_not_mistaken_for_a_repeat():
    import argparse
    p = cat.build_parser(_repeat_spec())
    ns, _ = p.parse_known_args(["--name", "a", "--verbose"], namespace=argparse.Namespace(name="preset", verbose=True))
    assert ns.name == "a" and ns.verbose is True


def test_r_double_dash_and_payload_lookalikes_are_not_repeats():
    p = cat.build_parser(_repeat_spec())
    ns, extras = p.parse_known_args(["--name", "a", "--", "--name", "b"])
    assert ns.name == "a" and "--name" not in (ns.sig or [])
    ns, _ = p.parse_known_args(["--name=--name"])
    assert ns.name == "--name"
    ns, _ = p.parse_known_args(["--signature=--name", "-s-n", "--name=-s"])
    assert ns.sig == ["--name", "-n"] and ns.name == "-s"              # attached flag-shaped values are payloads
    with pytest.raises(SystemExit):
        p.parse_args(["-s", "-n"])                                      # a detached flag-shaped token is a flag (argparse, unchanged)


def test_r_legacy_descriptors_keep_argparse_last_wins():
    legacy = cat.describe(("rename",))
    assert legacy["status"] == "legacy"
    p = cat.build_parser(legacy)
    ns = p.parse_args(["--name", "a", "--name", "b", "--alias", "x", "-a", "y", "new"])
    assert ns.name == "b" and ns.alias == "y"                          # aligned with the real legacy parser


def test_r_upgraded_and_legacy_disagree_only_on_upgraded_paths():
    legacy = cat.build_parser(cat.describe(("rename",)))
    upgraded = cat.build_parser(_repeat_spec())
    assert legacy.parse_args(["--name", "a", "--name", "b", "--alias", "x", "new"]).name == "b"
    with pytest.raises(err.KliError):
        upgraded.parse_known_args(["--name", "a", "--name", "b"])


# ---------------------------------------------------------------------------
# Section Q: a missing required input names its public flag (W-67,
# D-CATALOG-REQUIRED-ARG, architect #3427). The first absent required key in
# schema order maps to the parameter's canonical flag; a key with no declared
# flag maps to nothing. The validator's text is never read and no input value
# is ever echoed.
# ---------------------------------------------------------------------------

REQ_MARKER = "ZZ-req-value-W67"


def _required_spec(required, **props):
    spec = _repeat_spec()
    schema = spec["input_schema"]
    schema["properties"].update(props)
    schema["required"] = list(required)
    return spec


def _missing(spec, values):
    with pytest.raises(err.KliError) as info:
        cat.validate_input(spec, values)
    e = info.value
    assert e.code == "INVALID_ARGUMENT" and e.exit_code == 2 and e.category.value == "usage"
    assert e.message == err.public_message("INVALID_ARGUMENT")
    assert REQ_MARKER not in str(e) + repr(vars(e))
    return e.argument


def test_q_a_single_missing_required_input_names_its_canonical_flag():
    spec = _required_spec(["name"])
    assert _missing(spec, {"sig": [REQ_MARKER]}) == "--name"
    assert cat.validate_input(spec, {"name": REQ_MARKER}) == {"name": REQ_MARKER}


def test_q_several_missing_name_the_first_absent_in_schema_order_not_parameter_order():
    spec = _required_spec(["sig", "verbose", "name"])        # parameters declare name, verbose, sig
    assert _missing(spec, {}) == "--signature"
    assert _missing(spec, {"sig": [REQ_MARKER]}) == "--verbose"
    assert _missing(spec, {"sig": [REQ_MARKER], "verbose": True}) == "--name"
    assert _missing(spec, {"verbose": False, "many": [REQ_MARKER]}) == "--signature"


def test_q_a_required_key_without_a_declared_flag_names_nothing():
    assert _missing(_required_spec(["new"]), {"name": REQ_MARKER}) is None          # positional
    ghost = _required_spec(["ghost"], ghost={"type": "string"})                      # no parameter
    assert _missing(ghost, {"name": REQ_MARKER}) is None
    assert _missing(_required_spec(["ghost", "name"], ghost={"type": "string"}), {}) is None


def test_q_the_flag_comes_from_the_schema_not_the_validator_text():
    # jsonschema words this "\"it's\" is a required property"; a text parser
    # would misread the quoting, the schema key is exact
    spec = _required_spec(["it's"], **{"it's": {"type": "string"}})
    spec["parameters"].append({"name": "it's", "flags": ["--its"], "arity": "1", "secret": False, "env": []})
    assert _missing(spec, {"name": REQ_MARKER}) == "--its"


def test_q_errors_other_than_required_keep_their_argument():
    spec = _required_spec(["name"])
    assert _missing(spec, {"name": 1}) == "--name"                                   # wrong type at a path
    assert _missing(spec, {"name": REQ_MARKER, REQ_MARKER: 1}) is None               # unknown property


@pytest.mark.parametrize("path,present,expected", [
    (("verify",), (), "--prefix"),
    (("verify",), ("prefix",), "--text"),
    (("verify",), ("prefix", "text"), "--signature"),
    (("contacts", "replace"), (), "--alias"),
    (("contacts", "replace"), ("alias",), "--prefix"),
    (("sign",), (), "--alias"),
    (("vc", "schema", "import_"), (), "--schema"),
    (("contacts", "rename"), (), "--alias"),
])
def test_q_installed_descriptors_name_the_first_missing_flag(path, present, expected):
    spec = cat.describe(path)
    values = {k: REQ_MARKER for k in present}
    assert _missing(spec, values) == expected
