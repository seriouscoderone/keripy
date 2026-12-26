# -*- encoding: utf-8 -*-
"""
W-20 / P1-upgraded-dispatch criterion 6: the catalog grows by sidecar only.
The compiler is exercised against an isolated baseline (the frozen seed plus
whatever sidecars are installed, captured once) and synthetic upgraded
descriptors for a baseline leaf that has no sidecar and for a new nested leaf,
proving the override, duplicate and validation rules without touching the
production tree and without pinning which leaves ship upgraded (W-27).
"""
import json

import pytest

from keri.cli.common import catalog as cat
from keri.cli.common import errors

BASELINE_LEAVES = 97
# The legacy-runtime fixture (architect #1498): a baseline leaf that never ships a sidecar.
LEGACY_LEAF = ("rename",)


class Baseline:
    """Seed + installed sidecars, compiled once, isolated from later synthetic growth."""

    def __init__(self):
        self.seed = json.loads(cat._seed_text())
        self.sidecars = list(cat.sidecars())
        self.tables = cat._compile(self.seed, list(self.sidecars))
        self.seed_paths = {tuple(d["path"]) for d in self.seed["commands"]}
        self.upgraded = {tuple(json.loads(text)["path"]) for _, text in self.sidecars}

    def compile(self, extra):
        return cat._compile(json.loads(json.dumps(self.seed)), list(self.sidecars) + list(extra))


@pytest.fixture(scope="module")
def baseline():
    b = Baseline()
    assert LEGACY_LEAF in b.seed_paths and LEGACY_LEAF not in b.upgraded
    return b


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


def _leaves(tables):
    return [tuple(d["path"]) for d in tables.commands]


def test_installed_sidecars_are_the_only_upgraded_leaves(baseline):
    names = sorted(name for name, _ in baseline.sidecars)
    assert all(name.endswith(".spec.json") for name in names) and len(names) == len(set(names))
    assert {"capabilities.spec.json", "schema.spec.json"} <= set(names)
    assert len(baseline.seed_paths) == BASELINE_LEAVES
    # W-87 (ADR-011 C), W-91 (ADR-011 D): the four node leaves, and W-128 (P8-P) the five offline custody
    # leaves, are the new upgraded leaves outside the seed besides discovery.
    assert baseline.upgraded - baseline.seed_paths <= {("capabilities",), ("schema",)} | set(ALL_NODE_LEAVES)
    assert len(baseline.tables.commands) == len(baseline.seed_paths | baseline.upgraded)
    assert {tuple(d["path"]) for d in baseline.tables.commands if d["status"] == "upgraded"} == baseline.upgraded
    assert all(d["status"] == "legacy" for d in baseline.tables.commands
               if tuple(d["path"]) not in baseline.upgraded)


def test_a_sidecar_for_a_baseline_leaf_overrides_the_seed_entry_in_place(baseline):
    before = _leaves(baseline.tables)
    tables = baseline.compile([("rename.spec.json", _upgraded(LEGACY_LEAF))])
    paths = _leaves(tables)
    assert paths == before, "overriding a baseline leaf adds no path"
    assert len(set(paths)) == len(paths) and paths == sorted(paths)
    promoted = tables.by_path[LEGACY_LEAF]
    assert promoted["status"] == "upgraded" and promoted["formats"] == ["human", "json"]
    upgraded_now = {tuple(d["path"]) for d in tables.commands if d["status"] == "upgraded"}
    assert upgraded_now == baseline.upgraded | {LEGACY_LEAF}
    for d in tables.commands:
        if tuple(d["path"]) not in upgraded_now:
            assert d["status"] == "legacy"
            assert d["formats"] == ["human"] and d["features"] == [] and d["exit_codes"] == []
            assert d["input_schema"] is None and d["result_schema"] is None
    # the isolated baseline is untouched by the synthetic growth
    assert baseline.tables.by_path[LEGACY_LEAF]["status"] == "legacy"


def test_a_nested_sidecar_adds_a_new_leaf_and_keeps_the_group(baseline):
    assert ("vc", "w20new") not in baseline.tables.by_path
    tables = baseline.compile([("vc/w20new.spec.json", _upgraded(("vc", "w20new")))])
    assert ("vc", "w20new") in tables.by_path and ("vc",) in tables.groups
    assert len(tables.commands) == len(baseline.tables.commands) + 1
    assert _leaves(tables) == sorted(_leaves(tables))


def test_every_compiled_descriptor_validates_against_the_frozen_command_schema(baseline):
    tables = baseline.compile([("rename.spec.json", _upgraded(LEGACY_LEAF)),
                               ("vc/w20new.spec.json", _upgraded(("vc", "w20new")))])
    for d in tables.commands:
        cat.validate_against("urn:keri:kli:command:1", d)
        assert d["command"] == "kli " + " ".join(d["path"])
        names = [p["name"] for p in d["parameters"]]
        flags = [f for p in d["parameters"] for f in p["flags"]]
        assert len(names) == len(set(names)) and len(flags) == len(set(flags))


def test_duplicate_upgraded_paths_fail_closed(baseline):
    with pytest.raises(errors.KliError) as e:
        baseline.compile([("rename.spec.json", _upgraded(LEGACY_LEAF)), ("x/rename.spec.json", _upgraded(LEGACY_LEAF))])
    assert e.value.code == "CATALOG_INVALID" and e.value.exit_code == 1
    # a second copy of an already-installed sidecar path is a duplicate too
    installed = sorted(baseline.upgraded)[0]
    with pytest.raises(errors.KliError) as e:
        baseline.compile([("x/dup.spec.json", _upgraded(installed))])
    assert e.value.code == "CATALOG_INVALID"


def test_an_invalid_sidecar_fails_closed_without_partial_tables(baseline):
    with pytest.raises(errors.KliError) as e:
        baseline.compile([("rename.spec.json", _upgraded(LEGACY_LEAF, status="legacy"))])
    assert e.value.code == "CATALOG_INVALID"
    with pytest.raises(errors.KliError):
        baseline.compile([("broken.spec.json", "{not json")])
    with pytest.raises(errors.KliError) as e:   # under-classified effects stay refused
        baseline.compile([("rename.spec.json", _upgraded(LEGACY_LEAF, mutability="read", effects=["read", "local-write"]))])
    assert e.value.code == "CATALOG_INVALID"


def test_is_upgraded_follows_the_compiled_tables(baseline, monkeypatch):
    tables = baseline.compile([("rename.spec.json", _upgraded(LEGACY_LEAF))])
    monkeypatch.setattr(cat, "_load", lambda: tables)
    assert cat.is_upgraded(LEGACY_LEAF) and cat.is_upgraded(("schema",))
    # W-37: the negative control is derived, not pinned: every seed leaf without an installed
    # sidecar (other than the synthetic one) stays legacy, whichever sidecars ship (W-27).
    legacy = baseline.seed_paths - baseline.upgraded - {LEGACY_LEAF}
    assert legacy and not any(cat.is_upgraded(p) for p in legacy)
    monkeypatch.setattr(cat, "_load", lambda: baseline.tables)
    assert not cat.is_upgraded(LEGACY_LEAF)


# ---------------------------------------------------------------------------
# W-87 (ADR-011 C): the `node` group is reserved. Only the four packet paths
# compile, each with its exact mutability and effects, upgraded only, with no
# preview, token, finite-control or secret parameter.
# ---------------------------------------------------------------------------

_NODE_ALL = ["read", "local-write", "kel-irreversible", "tel-irreversible", "network-coord"]
NODE_LEAVES = (("node", "run"), ("node", "start"), ("node", "status"), ("node", "stop"))
D_LEAVES = NODE_LEAVES[1:]
# W-128 (P8-P sections A and E): the five offline custody leaves and their two subgroups;
# W-133 (P8-CHO section B): the registrar and observer revise leaves and their two subgroups.
CUSTODY_LEAVES = (("node", "init"), ("node", "provision"), ("node", "client", "provision"),
                  ("node", "mailbox", "revise"), ("node", "mailbox", "deny"),
                  ("node", "registrar", "revise"), ("node", "observer", "revise"))
ALL_NODE_LEAVES = NODE_LEAVES + CUSTODY_LEAVES


def _node(path, **over):
    base = {"mutability": "network-coord", "effects": list(_NODE_ALL), "formats": ["human", "json", "ndjson"],
            "exit_codes": [0, 1, 2], "item_schema": {"type": "object"}}
    if path in {("node", "status")}:
        base.update(mutability="read", effects=["read"])
    if path in {("node", "stop")}:
        base.update(mutability="local-write", effects=["read", "local-write"])
    base.update(over)
    return _upgraded(path, **base)


def _refused(baseline, name, text):
    with pytest.raises(errors.KliError) as e:
        baseline.compile([(name, text)])
    assert e.value.code == "CATALOG_INVALID" and e.value.exit_code == 1


def _replacing(baseline, path, extra):
    """W-91 (#4223): compile the seed and every installed sidecar except the
    one for ``path``, plus ``extra``. A synthetic descriptor for a shipped
    node path then replaces it instead of duplicating it, so its refusal can
    only come from its own effects, flags or secrets."""
    kept = [(name, text) for name, text in baseline.sidecars if tuple(json.loads(text)["path"]) != path]
    assert len(kept) == len(baseline.sidecars) - 1, "the path must have exactly one installed sidecar"
    return cat._compile(json.loads(json.dumps(baseline.seed)), kept + list(extra))


def _refused_replacing(baseline, path, name, text):
    with pytest.raises(errors.KliError) as e:
        _replacing(baseline, path, [(name, text)])
    assert e.value.code == "CATALOG_INVALID" and e.value.exit_code == 1


def test_the_installed_node_descriptors_are_the_only_node_leaves(baseline):
    node = sorted(p for p in baseline.upgraded if p[0] == "node")
    assert node == sorted(ALL_NODE_LEAVES) and len(node) == 11 and ("node",) in baseline.tables.groups
    assert {("node", "client"), ("node", "mailbox"), ("node", "registrar"), ("node", "observer")} <= \
        set(baseline.tables.groups)
    assert not any(p[0] == "node" for p in baseline.seed_paths)
    for path in ALL_NODE_LEAVES:
        assert baseline.tables.by_path[path]["status"] == "upgraded"


@pytest.mark.parametrize("path", D_LEAVES)
def test_the_reserved_d_paths_compile_with_their_exact_effects(baseline, path):
    tables = _replacing(baseline, path, [("node/x.spec.json", _node(path))])
    assert path in tables.by_path and tables.by_path[path]["status"] == "upgraded"
    assert tables.by_path[path]["summary"] == "synthetic upgraded descriptor"      # the replacement, not the shipped one


@pytest.mark.parametrize("path", [("node", "watch"), ("node",), ("node", "run", "extra"), ("node", "Run")])
def test_an_unreserved_node_path_fails_closed(baseline, path):
    _refused(baseline, "node/y.spec.json", _node(path))


@pytest.mark.parametrize("path,over", [
    (("node", "start"), {"mutability": "local-write", "effects": ["read", "local-write"]}),
    (("node", "start"), {"effects": ["read", "local-write", "kel-irreversible", "network-coord"]}),
    (("node", "status"), {"mutability": "network-coord", "effects": _NODE_ALL}),
    (("node", "stop"), {"mutability": "network-coord", "effects": _NODE_ALL}),
])
def test_node_paths_with_other_effects_fail_closed(baseline, path, over):
    _refused_replacing(baseline, path, "node/z.spec.json", _node(path, **over))


@pytest.mark.parametrize("flag", ["--dry-run", "--confirm-token", "--once", "--timeout", "--passcode"])
def test_node_paths_refuse_preview_token_finite_and_cleartext_secret_flags(baseline, flag):
    params = [{"name": "x", "flags": [flag], "arity": "0", "secret": False, "env": []}]
    descriptor = _node(("node", "start"), parameters=params,
                       input_schema={"type": "object", "additionalProperties": False,
                                     "properties": {"x": {"type": "boolean"}}})
    _refused_replacing(baseline, ("node", "start"), "node/f.spec.json", descriptor)


def test_node_paths_refuse_secret_parameters(baseline):
    params = [{"name": "code", "flags": ["--code"], "arity": "1", "secret": True, "env": []}]
    descriptor = _node(("node", "start"), parameters=params,
                       input_schema={"type": "object", "additionalProperties": False,
                                     "properties": {"code": {"type": "string"}}})
    _refused_replacing(baseline, ("node", "start"), "node/s.spec.json", descriptor)


def test_a_legacy_node_entry_fails_closed(baseline):
    seed = json.loads(json.dumps(baseline.seed))
    legacy = dict(seed["commands"][0])
    legacy.update(path=["node", "start"], command="kli node start")
    seed["commands"].append(legacy)
    seed["commands"].sort(key=lambda d: d["path"])               # in seed order, so only the node rule refuses it
    with pytest.raises(errors.KliError) as e:
        cat._compile(seed, list(baseline.sidecars))
    assert e.value.code == "CATALOG_INVALID"
    seed["commands"] = [d for d in seed["commands"] if d is not legacy]
    legacy.update(path=["nodex"], command="kli nodex")             # control: the same entry elsewhere compiles
    seed["commands"].append(legacy)
    seed["commands"].sort(key=lambda d: d["path"])
    assert ("nodex",) in cat._compile(seed, list(baseline.sidecars)).by_path


@pytest.mark.parametrize("path", NODE_LEAVES)
def test_a_second_node_descriptor_is_a_duplicate(baseline, path):
    # genuine duplicate controls: an otherwise valid copy beside the installed sidecar
    _refused(baseline, "x/node-%s.spec.json" % path[1], _node(path))
    _replacing(baseline, path, [("x/node-%s.spec.json" % path[1], _node(path))])      # alone it compiles


# ---------------------------------------------------------------------------
# W-128 (P8-P section E): each custody path compiles only with its exact
# contract: formats, features, exit codes, effects, protocol versions, the
# closed parameter set, no environment, no runtime-control or secret flag,
# and the frozen private result document.
# ---------------------------------------------------------------------------

def _installed(baseline, path):
    return next(json.loads(text) for _, text in baseline.sidecars if tuple(json.loads(text)["path"]) == path)


def _custody(baseline, path, change):
    descriptor = json.loads(json.dumps(_installed(baseline, path)))
    change(descriptor)
    return json.dumps(descriptor)


@pytest.mark.parametrize("path", CUSTODY_LEAVES)
def test_each_installed_custody_descriptor_recompiles_alone(baseline, path):
    tables = _replacing(baseline, path, [("node/c.spec.json", json.dumps(_installed(baseline, path)))])
    assert tables.by_path[path]["status"] == "upgraded"


def _add_param(name, flag, *, secret=False, env=()):
    def change(d):
        d["parameters"].append({"name": name, "flags": [flag], "arity": "1", "secret": secret, "env": list(env)})
        d["input_schema"]["properties"][name] = {"type": "string"}
    return change


_CUSTODY_DRIFT = [
    ("formats", lambda d: d.update(formats=["human", "json", "ndjson"])),
    ("features", lambda d: d.update(features=["--yes", "--dry-run"])),
    ("item schema", lambda d: d.update(item_schema={"type": "object"})),
    ("exit codes", lambda d: d.update(exit_codes=[0, 1, 2, 3, 4, 5, 6, 7, 8])),
    ("blank summary", lambda d: d.update(summary="  ")),
    ("result id", lambda d: d["result_schema"].update({"$id": "urn:kli:node-custody-result:v2"})),
    ("env", lambda d: d["parameters"][0].update(env=["KLI_HEAD_DIR"])),
    ("two flags", lambda d: d["parameters"][0].update(flags=d["parameters"][0]["flags"] + ["--hd"])),
    ("extra property", lambda d: d["input_schema"]["properties"].update(extra={"type": "string"})),
    ("dry-run flag", _add_param("preview", "--dry-run")),
    ("confirm-token flag", _add_param("token", "--confirm-token")),
    ("timeout flag", _add_param("limit", "--timeout")),
    ("node selector", _add_param("node", "--node")),
    ("passcode file flag", _add_param("source", "--passcode-file")),
    ("salt flag", _add_param("salt", "--salt")),
    ("secret parameter", _add_param("code", "--code", secret=True)),
]


@pytest.mark.parametrize("path", CUSTODY_LEAVES)
@pytest.mark.parametrize("label,change", _CUSTODY_DRIFT, ids=[label for label, _ in _CUSTODY_DRIFT])
def test_a_drifted_custody_descriptor_fails_closed(baseline, path, label, change):
    _refused_replacing(baseline, path, "node/d.spec.json", _custody(baseline, path, change))


@pytest.mark.parametrize("path,effects", [
    (("node", "init"), ["read", "local-write"]), (("node", "provision"), ["read", "local-write"]),
    (("node", "mailbox", "revise"), ["read", "local-write"]),
    (("node", "client", "provision"), ["read", "local-write", "kel-irreversible"]),
    (("node", "mailbox", "deny"), ["read", "local-write", "kel-irreversible"]),
    (("node", "init"), ["read", "local-write", "kel-irreversible", "network-coord"]),
    # W-133: provision and registrar revise declare the TEL effect; init and observer revise never do
    (("node", "provision"), ["read", "local-write", "kel-irreversible"]),
    (("node", "registrar", "revise"), ["read", "local-write", "kel-irreversible"]),
    (("node", "init"), ["read", "local-write", "kel-irreversible", "tel-irreversible"]),
    (("node", "observer", "revise"), ["read", "local-write", "kel-irreversible", "tel-irreversible"]),
    (("node", "mailbox", "revise"), ["read", "local-write", "kel-irreversible", "tel-irreversible"])])
def test_custody_paths_with_other_effects_fail_closed(baseline, path, effects):
    mutability = "kel-irreversible" if effects[-1] == "tel-irreversible" else effects[-1]
    _refused_replacing(baseline, path, "node/e.spec.json",
                       _custody(baseline, path, lambda d: d.update(effects=effects, mutability=mutability)))


@pytest.mark.parametrize("path,emits", [
    (("node", "init"), []), (("node", "provision"), ["2.0"]), (("node", "mailbox", "deny"), ["2.0"])])
def test_custody_protocol_versions_are_exact(baseline, path, emits):
    _refused_replacing(baseline, path, "node/p.spec.json", _custody(
        baseline, path, lambda d: d.update(protocol_versions={"reads": ["2.0"], "emits": emits})))


@pytest.mark.parametrize("path,role", [(("node", "client", "provision"), "--role"),
                                       (("node", "mailbox", "deny"), "--role"),
                                       (("node", "registrar", "revise"), "--role"),
                                       (("node", "observer", "revise"), "--role")])
def test_only_init_and_provision_take_a_role(baseline, path, role):
    _refused_replacing(baseline, path, "node/r.spec.json", _custody(baseline, path, _add_param("role", role)))


@pytest.mark.parametrize("path", [("node", "init"), ("node", "client", "provision"), ("node", "mailbox", "revise"),
                                  ("node", "mailbox", "deny"), ("node", "observer", "revise")])
def test_only_provision_and_registrar_revise_take_a_capture_directory(baseline, path):
    """W-133 (P8-CHO section B): --capture-fd belongs to provision and registrar revise alone."""
    _refused_replacing(baseline, path, "node/k.spec.json",
                       _custody(baseline, path, _add_param("capture_fd", "--capture-fd")))


@pytest.mark.parametrize("path", [("node", "provision"), ("node", "registrar", "revise")])
def test_the_capture_directory_cannot_be_dropped(baseline, path):
    def drop(d):
        d["parameters"] = [p for p in d["parameters"] if p["name"] != "capture_fd"]
        d["input_schema"]["properties"].pop("capture_fd")
        d["input_schema"]["required"] = [n for n in d["input_schema"]["required"] if n != "capture_fd"]
        for key in ("if", "then", "else"):
            d["input_schema"].pop(key, None)
    _refused_replacing(baseline, path, "node/k.spec.json", _custody(baseline, path, drop))


@pytest.mark.parametrize("path,change", [
    (("node", "init"), lambda d: d.update(result_schema=d["result_schema"]["anyOf"][0])),
    (("node", "provision"), lambda d: d["result_schema"]["anyOf"].reverse()),
    (("node", "provision"), lambda d: d["result_schema"]["anyOf"].pop()),
    (("node", "registrar", "revise"), lambda d: d["result_schema"].update({"$id": "urn:keri:kli:node-custody-result:1"})),
    (("node", "mailbox", "deny"), lambda d: d["result_schema"].update({"$id": "urn:keri:kli:node-bulk-result:1"}))])
def test_custody_result_schemas_pin_their_documents(baseline, path, change):
    """W-133: init and provision pin [P8-P result, bulk result] in order, the bulk revise leaves the bulk result."""
    _refused_replacing(baseline, path, "node/s.spec.json", _custody(baseline, path, change))


@pytest.mark.parametrize("path", [("node", "client"), ("node", "mailbox"), ("node", "client", "list"),
                                  ("node", "mailbox", "clear"), ("node", "witness", "provision"),
                                  ("node", "mailbox", "deny", "extra"), ("node", "Init"),
                                  ("node", "registrar"), ("node", "registrar", "provision"),
                                  ("node", "observer", "deny"), ("node", "observer", "revise", "x")])
def test_an_unreserved_custody_like_path_fails_closed(baseline, path):
    descriptor = json.loads(json.dumps(_installed(baseline, ("node", "mailbox", "deny"))))
    descriptor.update(path=list(path), command="kli " + " ".join(path))
    _refused(baseline, "node/u.spec.json", json.dumps(descriptor))


@pytest.mark.parametrize("path", CUSTODY_LEAVES)
def test_a_second_custody_descriptor_is_a_duplicate(baseline, path):
    text = json.dumps(_installed(baseline, path))
    _refused(baseline, "x/custody.spec.json", text)
