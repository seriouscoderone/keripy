# -*- encoding: utf-8 -*-
"""
W-20 / P1-upgraded-dispatch criterion 6: the catalog grows by sidecar only.
The compiler is exercised with the installed sidecars plus a synthetic
upgraded descriptor for an existing baseline leaf, proving the override,
duplicate and validation rules without touching the production tree.
"""
import copy
import json

import pytest

from keri.cli.common import catalog as cat
from keri.cli.common import errors

BASELINE_LEAVES = 97


def _upgraded(path, **over):
    doc = {
        "contract_version": "1", "command": "kli " + " ".join(path), "path": list(path), "status": "upgraded",
        "summary": "synthetic upgraded descriptor", "mutability": "read", "effects": ["read"],
        "input_schema": {"type": "object", "additionalProperties": False,
                         "properties": {"name": {"type": "string"}}},
        "parameters": [{"name": "name", "flags": ["--name", "-n"], "arity": "1", "secret": False, "env": ["KLI_NAME"]}],
        "result_schema": {"type": "object"}, "item_schema": None, "formats": ["human", "json"], "features": [],
        "exit_codes": [0, 2], "protocol_versions": {"reads": [], "emits": []}}
    doc.update(over)
    return json.dumps(doc)


def _compile(extra):
    return cat._compile(json.loads(cat._seed_text()), list(cat.sidecars()) + list(extra))


def _leaves(tables):
    return [tuple(d["path"]) for d in tables.commands]


def test_installed_sidecars_are_exactly_the_discovery_commands():
    names = sorted(name for name, _ in cat.sidecars())
    assert names == ["capabilities.spec.json", "schema.spec.json"]
    tables = _compile(())
    assert len(tables.commands) == BASELINE_LEAVES + 2
    assert sorted(" ".join(d["path"]) for d in tables.commands if d["status"] == "upgraded") == ["capabilities", "schema"]


def test_a_sidecar_for_a_baseline_leaf_overrides_the_seed_entry_in_place():
    tables = _compile([("status.spec.json", _upgraded(("status",)))])
    paths = _leaves(tables)
    assert len(paths) == BASELINE_LEAVES + 2 and len(set(paths)) == len(paths)
    assert paths == sorted(paths)
    status = tables.by_path[("status",)]
    assert status["status"] == "upgraded" and status["formats"] == ["human", "json"]
    assert sum(1 for d in tables.commands if d["status"] == "upgraded") == 3
    for d in tables.commands:
        if tuple(d["path"]) not in {("status",), ("capabilities",), ("schema",)}:
            assert d["status"] == "legacy"
            assert d["formats"] == ["human"] and d["features"] == [] and d["exit_codes"] == []
            assert d["input_schema"] is None and d["result_schema"] is None


def test_a_nested_sidecar_adds_a_new_leaf_and_keeps_the_group():
    tables = _compile([("vc/w20new.spec.json", _upgraded(("vc", "w20new")))])
    assert ("vc", "w20new") in tables.by_path and ("vc",) in tables.groups
    assert len(tables.commands) == BASELINE_LEAVES + 3
    assert _leaves(tables) == sorted(_leaves(tables))


def test_every_compiled_descriptor_validates_against_the_frozen_command_schema():
    tables = _compile([("status.spec.json", _upgraded(("status",))), ("vc/w20new.spec.json", _upgraded(("vc", "w20new")))])
    for d in tables.commands:
        cat.validate_against("urn:keri:kli:command:1", d)
        assert d["command"] == "kli " + " ".join(d["path"])
        names = [p["name"] for p in d["parameters"]]
        flags = [f for p in d["parameters"] for f in p["flags"]]
        assert len(names) == len(set(names)) and len(flags) == len(set(flags))


def test_duplicate_upgraded_paths_fail_closed():
    with pytest.raises(errors.KliError) as e:
        _compile([("status.spec.json", _upgraded(("status",))), ("x/status.spec.json", _upgraded(("status",)))])
    assert e.value.code == "CATALOG_INVALID" and e.value.exit_code == 1


def test_an_invalid_sidecar_fails_closed_without_partial_tables():
    with pytest.raises(errors.KliError) as e:
        _compile([("status.spec.json", _upgraded(("status",), status="legacy"))])
    assert e.value.code == "CATALOG_INVALID"
    with pytest.raises(errors.KliError):
        _compile([("broken.spec.json", "{not json")])


def test_is_upgraded_follows_the_compiled_tables(monkeypatch):
    tables = _compile([("status.spec.json", _upgraded(("status",)))])
    monkeypatch.setattr(cat, "_load", lambda: tables)
    assert cat.is_upgraded(("status",)) and cat.is_upgraded(("schema",))
    assert not cat.is_upgraded(("rotate",)) and not cat.is_upgraded(("vc", "create"))
