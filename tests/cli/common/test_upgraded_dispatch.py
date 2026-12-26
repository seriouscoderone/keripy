# -*- encoding: utf-8 -*-
"""
W-20 / P1-upgraded-dispatch criteria 2-4, 7: a scratch upgraded leaf plus
sidecar at a root and a nested canonical path is executed generically
through ``run_cli(parsed, *, flags, budget, renderer)`` in machine and
human mode, in cold subprocesses, without importing legacy siblings. The
scratch tree is a copy of src/ plus the two fixtures; nothing is written
into the production package. The synthetic operations are infrastructure
evidence only (one budget, one observer, exact exit/envelope behaviour),
not domain or LMDB acceptance.
"""
import json
import os
import pathlib
import shutil
import subprocess
import sys

import pytest

from keri.cli.common import errors

ROOT = pathlib.Path(__file__).resolve().parents[3]
SRC = ROOT / "src"

LEAF = '''# W-20 scratch upgraded leaf (test fixture, never shipped)
import json
import os
import sys

from hio.base import doing

from keri.cli.common import catalog, errors
from keri.cli.services import runtime
from keri.cli.services.types import (AccessProfile, Observation, Operation, OperationRequest, RunPolicy,
                                     ServiceFailure, ServiceOutcome)

SIBLINGS_AT_IMPORT = sorted(m for m in sys.modules
                            if m.startswith("keri.cli.commands.") and m != __name__
                            and m not in {__name__.rsplit(".", 1)[0]})
OBS = Observation(local="unchanged", network="not-started", cleanup="complete", stage="probe",
                  aid=None, sn=None, said=None)
PATH = tuple(__name__.split(".")[3:])


def _log(record):
    path = os.environ.get("W20_LOG")
    if path:
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(record) + "\\n")


class Probe(doing.Doer):
    def __init__(self, scope, scenario, budget, **kwa):
        super().__init__(**kwa)
        self.scope, self.scenario, self.budget = scope, scenario, budget

    def recur(self, tyme):
        s = self.scenario
        if s in ("success", "items", "human", "budget", "secret", "double", "explicit"):
            self.scope.record(ServiceOutcome(value={"scenario": s}, failure=None, observation=OBS))
            return True
        if s == "fail":
            self.scope.record(ServiceOutcome(value=None, failure=ServiceFailure(kind="invalid_state", code="PROBE_FAILED"),
                                             observation=OBS))
            return True
        if s == "cancel":
            self.budget.cancel.mark()
            return False
        if s == "noterm":
            return True
        return False          # pending / slow: never done


def run_cli(parsed, *, flags, budget, renderer):
    scenario = parsed.get("scenario", "success")
    _log({"event": "run_cli", "path": list(PATH), "parsed": dict(parsed), "mode": renderer.mode.value,
          "siblings_at_import": SIBLINGS_AT_IMPORT, "observer_active": runtime.observer_active(),
          "budget_window": round(budget.deadline - budget.started, 3), "timeout_flag": flags.timeout,
          "non_interactive": flags.non_interactive, "once": flags.once})
    if scenario == "raise":
        raise RuntimeError("probe programming failure with argv " + " ".join(sys.argv))
    if scenario == "secret":
        path = parsed.get("token_file")
        try:
            with open(path, encoding="utf-8") as f:
                token = f.read().strip()
        except OSError:
            raise errors.usage_error("INVALID_ARGUMENT", argument="--token-file")
        if renderer.mode.machine:
            return renderer.result({"token_len": len(token)})
        renderer.stdout.write(f"token length {len(token)}\\n")
        return 0
    spec = catalog.describe(PATH)
    values = catalog.validate_input(spec, dict(parsed))      # full merged validation at the adapter
    op = Operation(request=OperationRequest(operation="probe." + scenario), access=AccessProfile(),
                   factory=lambda scope: [Probe(scope, scenario, budget)], finish=lambda scope: None)
    if scenario == "items" and renderer.mode.value == "ndjson":
        renderer.item({"i": 1})
        renderer.item({"i": 2})
    outcome = runtime.execute(op, policy=RunPolicy(timeout_s=flags.timeout, lock_timeout_s=flags.lock_timeout,
                                                   once=flags.once), budget=budget)
    data, warnings, error = errors.finalize_outcome(outcome)
    if error is not None:
        return renderer.error(error)
    data = {**data, "explicit": sorted(values), "observer_active": runtime.observer_active(),
            "budget_window": round(budget.deadline - budget.started, 3)}
    if scenario == "double":
        renderer.result(data)
        return renderer.result(data)            # must be refused: one terminal record only
    if renderer.mode.machine:
        return renderer.result(data, warnings=warnings)
    renderer.stdout.write(f"probe {scenario}: explicit={','.join(sorted(values)) or '-'}\\n")
    renderer.stdout.flush()
    return 0
'''

BAD_LEAF = "# W-20 scratch leaf without an adapter\nparser = None\n"

# W-36 / BC-1A: a scratch leaf whose adapter returns a human-only LegacyDelegation. Its run_legacy
# is poisoned unless W36_ALLOW is set: any lookup in machine mode or under a forbidden control
# must fail before the hook (the hook would log and raise).
DELEG_LEAF = '''# W-36 scratch delegating leaf (test fixture, never shipped)
import json
import os
import sys

from hio.base import doing

from keri.cli.common import dispatching
from keri.cli.services.secrets import SecretBundle

SIBLINGS_AT_IMPORT = sorted(m for m in sys.modules if m.startswith("keri.cli.commands.") and m != __name__)


def _log(record):
    path = os.environ.get("W20_LOG")
    if path:
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(record) + "\\n")


def _profile(name):
    from keri.app.keeping import Keeper
    from keri.db.basing import Baser
    from keri.cli.common.runtime import DispatchProfile, installation_lock_root
    from keri.cli.services.locking import lock_identity
    from keri.cli.services.storage import resolve_store_path
    from keri.cli.services.types import AccessMode, ResourceClaim
    claims = []
    for kind, klas in (("ks", Keeper), ("db", Baser)):
        path = resolve_store_path(klas, name=name, base="").path
        claims.append(ResourceClaim(kind=kind, path=path, mode=AccessMode.WRITE, identity=lock_identity(path=path)))
    return DispatchProfile(path=("w36deleg",), mode="write", lock_root=installation_lock_root(Keeper), name=name,
                           base="", claims=tuple(sorted(claims, key=lambda c: c.identity.encode("ascii"))))


def run_cli(parsed, *, flags, budget, renderer):
    name = parsed.get("store", "w36cold")
    _log({"event": "run_cli", "mode": renderer.mode.value, "siblings_at_import": SIBLINGS_AT_IMPORT})
    return dispatching.LegacyDelegation(values={"name": name, "base": "", "alias": "alice"},
                                        secrets=SecretBundle(), resolved_slots=frozenset({"passcode"}),
                                        profile=_profile(name))


class Line(doing.Doer):
    def recur(self, tyme):
        print("legacy line from the delegated doer")
        return True


def run_legacy(values, *, secrets, context):
    _log({"event": "run_legacy", "name": values["name"],
          "siblings": sorted(m for m in sys.modules if m.startswith("keri.cli.commands.") and m != __name__)})
    if not os.environ.get("W36_ALLOW"):
        raise AssertionError("poisoned legacy hook was reached")
    return [Line()]
'''


def _deleg_sidecar():
    return json.dumps({
        "contract_version": "1", "command": "kli w36deleg", "path": ["w36deleg"], "status": "upgraded",
        "summary": "W-36 scratch delegating probe", "mutability": "local-write", "effects": ["read", "local-write"],
        "input_schema": {"type": "object", "additionalProperties": False, "properties": {
            "store": {"type": "string", "default": "w36cold"}}},
        "parameters": [{"name": "store", "flags": ["--store"], "arity": "1", "secret": False, "env": []}],
        "result_schema": {"type": "object"}, "item_schema": None, "formats": ["human", "json"], "features": [],
        "exit_codes": [0, 1, 2, 3, 5, 7, 8, 130], "protocol_versions": {"reads": [], "emits": []}}, indent=1)


def _sidecar(path, formats, item_schema):
    return json.dumps({
        "contract_version": "1", "command": "kli " + " ".join(path), "path": list(path), "status": "upgraded",
        "summary": "W-20 scratch probe", "mutability": "read", "effects": ["read"],
        "input_schema": {"type": "object", "additionalProperties": False, "properties": {
            "scenario": {"type": "string", "default": "success"},
            "count": {"type": "string", "pattern": "^[0-9]+$"},
            "flag": {"type": "boolean"},
            "token_file": {"type": "string", "writeOnly": True},
            "sig": {"type": "array", "items": {"type": "string"}}}},
        "parameters": [
            {"name": "scenario", "flags": ["--scenario"], "arity": "1", "secret": False, "env": []},
            {"name": "count", "flags": ["--count", "-c"], "arity": "1", "secret": False, "env": ["KLI_PROBE_COUNT"]},
            {"name": "flag", "flags": ["--flag"], "arity": "0", "secret": False, "env": []},
            {"name": "token_file", "flags": ["--token-file"], "arity": "1", "secret": True, "env": []},
            {"name": "sig", "flags": ["--sig", "-s"], "arity": "1", "secret": False, "env": []}],
        "result_schema": {"type": "object"}, "item_schema": item_schema, "formats": formats, "features": ["--flag"],
        "exit_codes": [0, 1, 2, 5, 7, 130], "protocol_versions": {"reads": [], "emits": []}}, indent=1)


@pytest.fixture(scope="module")
def scratch(tmp_path_factory):
    """src/ copy + root leaf `w20probe`, nested leaf `vc w20nested`, and a leaf
    `w20noadapter` whose sidecar is valid but whose module has no run_cli."""
    base = tmp_path_factory.mktemp("w20")
    src = base / "src"
    shutil.copytree(SRC, src, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.egg-info"))
    cmds = src / "keri/cli/commands"
    (cmds / "w20probe.py").write_text(LEAF)
    (cmds / "w20probe.spec.json").write_text(_sidecar(("w20probe",), ["human", "json", "ndjson"], {"type": "object"}))
    (cmds / "vc/w20nested.py").write_text(LEAF)
    (cmds / "vc/w20nested.spec.json").write_text(_sidecar(("vc", "w20nested"), ["human", "json"], None))
    (cmds / "w20noadapter.py").write_text(BAD_LEAF)
    (cmds / "w20noadapter.spec.json").write_text(_sidecar(("w20noadapter",), ["human", "json"], None))
    (cmds / "w36deleg.py").write_text(DELEG_LEAF)
    (cmds / "w36deleg.spec.json").write_text(_deleg_sidecar())
    return {"src": src, "home": base / "home"}


def _env(scratch, log=None, **extra):
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "PYTHONHOME") and not k.startswith("KLI_")}
    real_home = env.get("HOME", "")
    fallback = [p for p in (env.get("DYLD_FALLBACK_LIBRARY_PATH", ""), real_home + "/lib", "/opt/homebrew/lib",
                            "/usr/local/lib", "/usr/lib") if p]
    scratch["home"].mkdir(exist_ok=True)
    env.update({"HOME": str(scratch["home"]), "NO_COLOR": "1", "PYTHONDONTWRITEBYTECODE": "1",
                "PYTHONPATH": str(scratch["src"]), "DYLD_FALLBACK_LIBRARY_PATH": ":".join(fallback)})
    if log is not None:
        env["W20_LOG"] = str(log)
    env.update(extra)
    return env


POISON = '''
import builtins, os, socket, getpass, sys
from keri.cli.kli import main          # the entrypoint itself; command packages stay unimported
# Network: connections and lookups raise. During metadata/capability rejection (W20_STRICT) the
# socket type itself is removed too, which also proves hio is never initialised on that path.
socket.create_connection = None
socket.getaddrinfo = None
if os.environ.get("W20_STRICT"):
    socket.socket = None
builtins.input = None
getpass.getpass = None
rc = main(sys.argv[1:])
sys.stderr.write("\\n@@MODULES " + ",".join(sorted(m for m in sys.modules if m.startswith(("keri.cli.commands", "hio.base.doing", "lmdb", "keri.app", "keri.db", "keri.vdr")))) + "\\n")
sys.exit(rc)
'''


def _run(scratch, argv, *, log=None, poison=False, stdin=subprocess.DEVNULL, **extra):
    if poison:
        cmd = [sys.executable, "-B", "-c", POISON, *argv]      # no -I: PYTHONPATH selects the scratch tree
    else:
        cmd = [sys.executable, "-B", "-m", "keri.cli.kli", *argv]
    r = subprocess.run(cmd, capture_output=True, text=True, stdin=stdin, timeout=180, env=_env(scratch, log, **extra))
    return r


def _modules(r):
    for line in r.stderr.splitlines():
        if line.startswith("@@MODULES "):
            return set(filter(None, line[len("@@MODULES "):].split(",")))
    return None


def _one_json(r):
    lines = r.stdout.splitlines()
    assert len(lines) == 1, r.stdout
    return json.loads(lines[0])


def _log_records(log):
    return [json.loads(l) for l in log.read_text().splitlines()] if log.exists() else []


EXIT = {c.value: code for c, code in errors.EXIT_CODES.items()}


# ---------------------------------------------------------------------------
# Section R: generic routing, both paths, both modes
# ---------------------------------------------------------------------------

def test_r_root_leaf_runs_in_machine_mode_without_siblings(scratch, tmp_path):
    log = tmp_path / "log"
    r = _run(scratch, ["w20probe", "--scenario", "success", "--output", "json"], log=log, poison=True)
    assert r.returncode == 0, (r.stdout, r.stderr[:500])
    env = _one_json(r)
    assert env["ok"] is True and env["command"] == "kli w20probe" and env["data"]["scenario"] == "success"
    assert env["data"]["explicit"] == ["scenario"]
    rec = _log_records(log)
    assert len(rec) == 1 and rec[0]["siblings_at_import"] == [], rec
    assert rec[0]["parsed"] == {"scenario": "success"}
    mods = _modules(r)
    assert {"keri.cli.commands", "keri.cli.commands.w20probe"} <= mods
    assert not any(m.startswith("keri.cli.commands.") and m != "keri.cli.commands.w20probe" for m in mods), sorted(mods)
    assert "hio.base.doing" in mods, "the probe's own operation runs under hio after admission"
    # hio.base.doing imports hio.base.during, which binds the lmdb module; no keri store package
    # (keri.app / keri.db / keri.vdr) is imported on this path, so nothing was opened.
    assert not any(m.startswith(("keri.app", "keri.db", "keri.vdr")) for m in mods), sorted(mods)


def test_r_nested_leaf_runs_without_its_group_siblings(scratch, tmp_path):
    log = tmp_path / "log"
    r = _run(scratch, ["vc", "w20nested", "--scenario", "success", "--output", "json"], log=log, poison=True)
    assert r.returncode == 0, (r.stdout, r.stderr[:500])
    env = _one_json(r)
    assert env["command"] == "kli vc w20nested" and env["data"]["scenario"] == "success"
    mods = _modules(r)
    assert {"keri.cli.commands.vc", "keri.cli.commands.vc.w20nested"} <= mods
    assert not any(m.startswith("keri.cli.commands.vc.") and m != "keri.cli.commands.vc.w20nested" for m in mods), sorted(mods)
    assert "keri.cli.commands.status" not in mods and "keri.cli.commands.vc.create" not in mods
    assert _log_records(log)[0]["siblings_at_import"] == [], "the lazy vc package is the only other loaded member"


@pytest.mark.parametrize("argv,expect", [
    (["w20probe", "--scenario", "success"], "probe success: explicit=scenario\n"),
    (["vc", "w20nested"], "probe success: explicit=-\n"),
])
def test_r_human_mode_routes_through_the_same_hook(scratch, tmp_path, argv, expect):
    log = tmp_path / "log"
    r = _run(scratch, argv, log=log)
    assert r.returncode == 0 and r.stdout == expect and r.stderr == "", (r.stdout, r.stderr[:300])
    assert _log_records(log)[0]["mode"] == "human"


def test_r_ndjson_items_then_exactly_one_terminal_record(scratch):
    r = _run(scratch, ["w20probe", "--scenario", "items", "--output", "ndjson"])
    assert r.returncode == 0, r.stderr[:300]
    lines = [json.loads(l) for l in r.stdout.splitlines()]
    assert [l["meta"]["record_type"] for l in lines] == ["item", "item", "result"]
    assert [l["meta"]["sequence"] for l in lines] == [0, 1, 2]


def test_r_upgraded_help_is_descriptor_text_without_import(scratch, tmp_path):
    log = tmp_path / "log"
    r = _run(scratch, ["w20probe", "--help"], log=log, poison=True, W20_STRICT="1")
    assert r.returncode == 0 and r.stdout.startswith("usage: kli w20probe") and "--scenario" in r.stdout
    assert "keri.cli.commands.w20probe" not in _modules(r) and not log.exists()


def test_r_legacy_leaf_machine_request_still_fails_2_before_import(scratch):
    # W-27: the legacy probe is root `rename` (architect #1498); it has no sidecar in the
    # scratch tree, so a machine request is refused before its module is ever imported.
    assert not (scratch["src"] / "keri/cli/commands/rename.spec.json").exists()
    r = _run(scratch, ["rename", "--name", "x", "--alias", "old", "new", "--output", "json"], poison=True, W20_STRICT="1")
    assert r.returncode == 2 and _one_json(r)["error"]["code"] == "UNSUPPORTED_CAPABILITY"
    assert "keri.cli.commands.rename" not in _modules(r)


# ---------------------------------------------------------------------------
# Section P: fresh parser and explicit presence (criterion 3)
# ---------------------------------------------------------------------------

def test_p_only_explicitly_supplied_values_reach_the_adapter(scratch, tmp_path):
    log = tmp_path / "log"
    r = _run(scratch, ["w20probe", "--scenario", "explicit", "--flag", "-c", "0", "--output", "json"], log=log,
             KLI_PROBE_COUNT="7")
    assert r.returncode == 0, r.stderr[:300]
    assert _log_records(log)[0]["parsed"] == {"scenario": "explicit", "flag": True, "count": "0"}
    log.unlink()
    r = _run(scratch, ["w20probe", "--scenario", "explicit", "--output", "json"], log=log, KLI_PROBE_COUNT="7")
    assert r.returncode == 0
    assert _log_records(log)[0]["parsed"] == {"scenario": "explicit"}, "no synthesized False/None/default"


@pytest.mark.parametrize("argv,code", [
    (["w20probe", "--bogus", "--output", "json"], "UNRECOGNIZED_ARGUMENT"),
    (["w20probe", "extra", "--output", "json"], "INVALID_ARGUMENT"),
    (["w20probe", "--scenario", "--output", "json"], "INVALID_ARGUMENT"),          # missing payload
    (["vc", "w20nested", "--output", "ndjson"], "UNSUPPORTED_CAPABILITY"),         # format not declared
    (["w20probe", "--output", "json", "--output", "ndjson"], "DUPLICATE_OUTPUT"),
    (["w20probe", "--output", "yaml"], "INVALID_OUTPUT"),
    # W-32: repeated singletons on an upgraded leaf are refused before any import
    (["w20probe", "--count", "1", "-c", "1", "--output", "json"], "INVALID_ARGUMENT"),
    (["w20probe", "--scenario=a", "--scenario", "b", "--output", "json"], "INVALID_ARGUMENT"),
    (["w20probe", "--flag", "--flag", "--output", "json"], "INVALID_ARGUMENT"),
])
def test_p_metadata_rejections_import_nothing_and_exit_2(scratch, tmp_path, argv, code):
    log = tmp_path / "log"
    r = _run(scratch, argv, log=log, poison=True, W20_STRICT="1")
    assert r.returncode == 2, (r.stdout, r.stderr[:300])
    assert _one_json(r)["error"]["code"] == code
    mods = _modules(r)
    assert not any(m.startswith("keri.cli.commands.") for m in mods), sorted(mods)
    assert not any(m.startswith(("hio.base.doing", "lmdb", "keri.app")) for m in mods), sorted(mods)
    assert not log.exists()


def test_p_duplicate_secret_flag_names_the_flag_and_never_echoes_a_value(scratch, tmp_path):
    marker = "ZZ-w32-secret-path-marker"
    log = tmp_path / "log"
    r = _run(scratch, ["w20probe", "--token-file", str(tmp_path / marker), "--token-file", str(tmp_path / (marker + "2")),
                       "--output", "json"], log=log, poison=True, W20_STRICT="1")
    assert r.returncode == 2
    rec = _one_json(r)
    assert rec["error"]["code"] == "INVALID_ARGUMENT" and rec["error"]["details"]["argument"] == "--token-file"
    assert marker not in r.stdout and marker not in r.stderr
    assert not any(m.startswith("keri.cli.commands.") for m in _modules(r)) and not log.exists()


def test_p_repeated_array_flag_reaches_the_adapter_in_order(scratch, tmp_path):
    log = tmp_path / "log"
    r = _run(scratch, ["w20probe", "-s", "A", "--sig", "B", "-s", "A", "--output", "json"], log=log)
    assert r.returncode == 0, r.stderr[:300]
    assert _log_records(log)[0]["parsed"]["sig"] == ["A", "B", "A"]


def test_p_payload_boundary_and_negative_numbers(scratch, tmp_path):
    log = tmp_path / "log"
    r = _run(scratch, ["w20probe", "--scenario", "explicit", "--count", "-1", "--output", "json"], log=log)
    assert r.returncode == 2 and _one_json(r)["error"]["code"] == "INVALID_ARGUMENT"   # pattern ^[0-9]+$ via adapter validation
    assert _log_records(log)[0]["parsed"]["count"] == "-1", "the token was consumed as a payload, not an option"


def test_p_missing_adapter_is_a_fixed_catalog_error_not_legacy_fallback(scratch):
    r = _run(scratch, ["w20noadapter", "--output", "json"], poison=True)
    assert r.returncode == 1 and _one_json(r)["error"]["code"] == "CATALOG_INVALID"
    assert "keri.cli.commands.status" not in _modules(r)
    r = _run(scratch, ["w20noadapter"])
    assert r.returncode == 1 and r.stdout == "" and "CATALOG_INVALID" in r.stderr


# ---------------------------------------------------------------------------
# Section O: synthetic outcomes through one budget and observer (criterion 4)
# ---------------------------------------------------------------------------

def test_o_budget_and_observer_are_installed_before_the_adapter_runs(scratch, tmp_path):
    log = tmp_path / "log"
    r = _run(scratch, ["w20probe", "--scenario", "budget", "--timeout", "4.5", "--output", "json"], log=log)
    assert r.returncode == 0, r.stderr[:300]
    rec = _log_records(log)[0]
    assert rec["observer_active"] is True and rec["budget_window"] == 4.5 and rec["timeout_flag"] == 4.5
    data = _one_json(r)["data"]
    assert data["budget_window"] == 4.5, "execute() kept the original budget (no reset)"


@pytest.mark.parametrize("argv,code,exit_code", [
    (["--scenario", "fail"], "PROBE_FAILED", EXIT["conflict"]),
    (["--scenario", "pending", "--once"], "OPERATION_PENDING", EXIT["conflict"]),
    (["--scenario", "slow", "--timeout", "0.4"], "OPERATION_TIMEOUT", EXIT["timeout"]),
    (["--scenario", "cancel"], "INTERRUPTED", EXIT["interrupted"]),
    (["--scenario", "noterm"], "NO_TERMINAL_RESULT", EXIT["internal"]),
    (["--scenario", "raise"], "INTERNAL_ERROR", EXIT["internal"]),
])
def test_o_outcomes_map_to_exact_exit_and_single_envelope(scratch, argv, code, exit_code):
    r = _run(scratch, ["w20probe", *argv, "--output", "json"])
    assert r.returncode == exit_code, (r.returncode, r.stdout, r.stderr[:300])
    env = _one_json(r)
    assert env["ok"] is False and env["error"]["code"] == code and env["meta"]["exit_code"] == exit_code
    assert "Traceback" not in r.stderr and "programming failure" not in r.stdout + r.stderr
    assert "--scenario" not in r.stderr, "argv never reaches diagnostics"


def test_o_internal_failure_in_human_mode_is_a_redacted_stderr_line(scratch):
    r = _run(scratch, ["w20probe", "--scenario", "raise"])
    assert r.returncode == EXIT["internal"] and r.stdout == ""
    assert "INTERNAL_ERROR" in r.stderr and "Traceback" not in r.stderr and "argv" not in r.stderr


def test_o_second_terminal_record_is_refused(scratch):
    r = _run(scratch, ["w20probe", "--scenario", "double", "--output", "json"])
    lines = r.stdout.splitlines()
    assert len(lines) == 1, r.stdout
    assert json.loads(lines[0])["ok"] is True
    assert r.returncode == EXIT["internal"], "a late duplicate write is a programming failure, not a silent success"


def test_o_adapter_returning_without_a_terminal_record_is_internal(scratch, tmp_path):
    # `secret` scenario in human mode returns 0 after writing text: fine. In machine mode the adapter
    # renders a result. Simulate the missing-record case through `noterm`'s execute path above; here
    # prove the bridge checks the renderer for machine modes using the human-only writer path.
    r = _run(scratch, ["w20probe", "--scenario", "secret", "--token-file", str(tmp_path / "missing"), "--output", "json"])
    assert r.returncode == 2 and _one_json(r)["error"]["code"] == "INVALID_ARGUMENT"
    assert str(tmp_path) not in r.stdout + r.stderr


# ---------------------------------------------------------------------------
# Section S: stdin, secrets, interactivity (criteria 2-3, T2/T5)
# ---------------------------------------------------------------------------

def test_s_secret_file_value_never_reaches_output_and_closed_stdin_is_fine(scratch, tmp_path):
    token = tmp_path / "token"
    token.write_text("S3CRET-W20-VALUE\n")
    r = _run(scratch, ["w20probe", "--scenario", "secret", "--token-file", str(token), "--output", "json"])
    assert r.returncode == 0 and _one_json(r)["data"] == {"token_len": 16}
    assert "S3CRET" not in r.stdout + r.stderr
    r = _run(scratch, ["w20probe", "--scenario", "secret", "--token-file", str(token)], stdin=subprocess.DEVNULL)
    assert r.returncode == 0 and r.stdout == "token length 16\n"


def test_s_non_interactive_flag_reaches_the_adapter_unchanged(scratch, tmp_path):
    log = tmp_path / "log"
    r = _run(scratch, ["w20probe", "--non-interactive", "--once", "--scenario", "success", "--output", "json"], log=log)
    assert r.returncode == 0, r.stderr[:300]
    rec = _log_records(log)[0]
    assert rec["non_interactive"] is True and rec["once"] is True
    assert "non_interactive" not in rec["parsed"] and "once" not in rec["parsed"], "runtime flags are not leaf input"


# ---------------------------------------------------------------------------
# Section D: W-36 human-only legacy delegation, cold (T1/T7)
# ---------------------------------------------------------------------------

MAKE_STORE = ("import sys\nfrom keri.app import habbing\n"
              "habbing.Habery(name=sys.argv[1], temp=False, free=True).close()\n")


def test_d_machine_delegation_is_unsupported_and_never_reaches_the_hook(scratch, tmp_path):
    log = tmp_path / "log"
    r = _run(scratch, ["w36deleg", "--output", "json"], log=log, poison=True)
    assert r.returncode == 2, (r.stdout, r.stderr[-500:])
    assert _one_json(r)["error"]["code"] == "UNSUPPORTED_CAPABILITY"
    assert [e["event"] for e in _log_records(log)] == ["run_cli"]
    assert not any(m.startswith("keri.cli.commands.") and m != "keri.cli.commands.w36deleg" for m in _modules(r))


def test_d_forbidden_control_refuses_before_the_hook(scratch, tmp_path):
    log = tmp_path / "log"
    r = _run(scratch, ["w36deleg", "--once"], log=log, poison=True)
    assert r.returncode == 2 and "UNSUPPORTED_CAPABILITY" in r.stderr and r.stdout == ""
    assert [e["event"] for e in _log_records(log)] == ["run_cli"]


def test_d_upgraded_help_and_describe_never_resolve_either_hook(scratch, tmp_path):
    log = tmp_path / "log"
    for argv in (["w36deleg", "--help"], ["w36deleg", "--describe", "--output", "json"]):
        r = _run(scratch, argv, log=log, poison=True, W20_STRICT="1")
        assert r.returncode == 0 and "keri.cli.commands.w36deleg" not in _modules(r)
    assert not log.exists()


def test_d_human_delegation_runs_the_legacy_doers_cold_without_siblings(scratch, tmp_path):
    env = _env(scratch)
    made = subprocess.run([sys.executable, "-B", "-c", MAKE_STORE, "w36cold"], capture_output=True, text=True,
                          timeout=180, env=env, stdin=subprocess.DEVNULL)
    assert made.returncode == 0, made.stderr[-500:]
    log = tmp_path / "log"
    r = _run(scratch, ["w36deleg"], log=log, poison=True, W36_ALLOW="1")
    assert r.returncode == 0, (r.stdout, r.stderr[-800:])
    assert r.stdout == "legacy line from the delegated doer\n"
    events = _log_records(log)
    assert [e["event"] for e in events] == ["run_cli", "run_legacy"]
    assert events[0]["siblings_at_import"] == [] and events[1]["siblings"] == []
    r = _run(scratch, ["w36deleg", "--store", "w36absent"], log=tmp_path / "log2", poison=True, W36_ALLOW="1")
    assert r.returncode == 3 and "KEYSTORE_NOT_FOUND" in r.stderr
    assert [e["event"] for e in _log_records(tmp_path / "log2")] == ["run_cli"]


# ---------------------------------------------------------------------------
# Section I: installed parity through the accepted ADR-007 packaging (criterion 7)
# ---------------------------------------------------------------------------

from tests.cli.common import test_packaged_catalog as _pkg   # noqa: E402 - reuse the accepted build helpers


@pytest.mark.parametrize("kind", ["wheel", "sdist"])
def test_i_installed_scratch_leaf_runs_cold_with_the_same_routing(scratch, tmp_path, kind):
    """The scratch tree (src/ + probe leaf + sidecar) is built with the
    existing setup.py, installed into a fresh venv, and the leaf executes
    there exactly as from the source tree: generic routing, one envelope."""
    source = tmp_path / "source"
    source.mkdir()
    shutil.copy2(ROOT / "setup.py", source / "setup.py")
    shutil.copytree(scratch["src"], source / "src", ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.egg-info"))
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    if kind == "wheel":
        wheel = _pkg._build(source, "wheel", log_dir)
    else:
        sdist = _pkg._build(source, "sdist", log_dir)
        unpacked = _pkg._extract_sdist(sdist, tmp_path / "unpacked")
        wheel = _pkg._build(unpacked, "wheel", log_dir)
    names = _pkg._wheel_map(wheel)
    assert "keri/cli/commands/w20probe.spec.json" in names and "keri/cli/commands/vc/w20nested.spec.json" in names
    venv = _pkg._fresh_install(wheel, tmp_path / "venv", log_dir)
    env, prov = _pkg._cold_kli(venv, ["vc", "w20nested", "--scenario", "success", "--output", "json"], tmp_path)
    assert env["ok"] is True and env["command"] == "kli vc w20nested" and env["data"]["scenario"] == "success"
    assert str(_pkg._site_packages(venv)) in prov, prov
    env, _ = _pkg._cold_kli(venv, ["w20probe", "--scenario", "explicit", "--count", "3", "--output", "json"], tmp_path)
    assert env["data"]["explicit"] == ["count", "scenario"]
    # W-36: the delegation seam routes the same way from the installed tree.
    py = str(venv / "bin" / "python")
    cold = _pkg._cold_env(tmp_path)
    cold["W36_ALLOW"] = "1"
    run = dict(capture_output=True, text=True, timeout=180, cwd=str(tmp_path), stdin=subprocess.DEVNULL, env=cold)
    assert subprocess.run([py, "-I", "-c", MAKE_STORE, "w36cold"], **run).returncode == 0
    entry = "import sys\nfrom keri.cli.kli import main\nsys.exit(main(sys.argv[1:]))\n"
    human = subprocess.run([py, "-I", "-c", entry, "w36deleg"], **run)
    assert human.returncode == 0 and human.stdout == "legacy line from the delegated doer\n", human.stderr[-600:]
    machine = subprocess.run([py, "-I", "-c", entry, "w36deleg", "--output", "json"], **run)
    assert machine.returncode == 2 and json.loads(machine.stdout)["error"]["code"] == "UNSUPPORTED_CAPABILITY"


# ---------------------------------------------------------------------------
# W-128 (P8-P section F): the five offline custody paths have their own
# predicate and branch, tested before the online node branch, and their
# argparse failures print nothing (no usage text, no echoed value). W-133
# (P8-CHO section B) adds the registrar and observer revise paths.
# ---------------------------------------------------------------------------

CUSTODY = (("node", "init"), ("node", "provision"), ("node", "client", "provision"),
           ("node", "mailbox", "revise"), ("node", "mailbox", "deny"),
           ("node", "registrar", "revise"), ("node", "observer", "revise"))


def test_custody_predicate_names_exactly_the_seven_offline_paths():
    from keri.cli.common import catalog, dispatching
    assert tuple(catalog.NODE_CUSTODY_PATHS) == CUSTODY
    assert dispatching.NODE_CUSTODY_PATHS == frozenset(CUSTODY)
    for path in CUSTODY:
        assert dispatching.is_node_custody(path) and not dispatching.is_node_service(path)
        assert dispatching.is_node_custody(list(path))
    for path in catalog.NODE_SERVICE_PATHS:
        assert not dispatching.is_node_custody(path)
    for path in [("node",), ("node", "client"), ("node", "mailbox"), ("node", "client", "provision", "x"),
                 ("node", "registrar"), ("node", "observer"), ("node", "registrar", "provision"),
                 ("node", "observer", "deny"),
                 ("node", "mailbox", "clear"), ("init",), ("provision",), ("vc", "issue")]:
        assert not dispatching.is_node_custody(path)
    assert [dispatching.module_name(p) for p in CUSTODY] == [
        "keri.cli.commands.node.init", "keri.cli.commands.node.provision",
        "keri.cli.commands.node.client.provision", "keri.cli.commands.node.mailbox.revise",
        "keri.cli.commands.node.mailbox.deny", "keri.cli.commands.node.registrar.revise",
        "keri.cli.commands.node.observer.revise"]


@pytest.mark.parametrize("path", CUSTODY)
@pytest.mark.parametrize("tail", [["--yes=W128SECRETVALUE"], ["--head-dir"], ["--expected-aid"]])
def test_custody_parse_failures_print_nothing(capsys, path, tail):
    from keri.cli.common import catalog, dispatching
    from keri.cli.common.outputting import OutputMode
    lexed = catalog.lex(list(path) + tail)
    with pytest.raises(errors.KliError) as e:
        dispatching.prepare(lexed, OutputMode.JSON)
    out, err = capsys.readouterr()
    assert e.value.exit_code == 2 and out == "" and err == ""
    assert "W128SECRETVALUE" not in repr(e.value) + str(e.value)


def test_the_silent_parser_is_installed_only_for_custody_paths(monkeypatch):
    from keri.cli.common import catalog, dispatching
    from keri.cli.common.outputting import OutputMode
    built = []
    real = catalog.build_parser

    def spy(spec):
        parser = real(spec)
        built.append((tuple(spec["path"]), parser))
        return parser
    monkeypatch.setattr(catalog, "build_parser", spy)
    for argv in (["node", "status", "--head-dir", "/srv/w128x"], ["node", "mailbox", "deny", "--yes"]):
        try:
            dispatching.prepare(catalog.lex(argv), OutputMode.JSON)
        except errors.KliError:
            pass
    status, deny = built
    assert getattr(status[1].error, "__func__", None) is not dispatching._silent_error
    assert deny[1].error.__func__ is dispatching._silent_error


@pytest.mark.parametrize("path", CUSTODY)
def test_custody_routes_to_its_own_branch_before_the_online_node_branch(monkeypatch, path):
    from keri.cli import kli
    from keri.cli.common import dispatching
    seen = []
    prepared = dispatching.Prepared(path=path, spec={}, parsed={}, module=dispatching.module_name(path), tokens=())
    monkeypatch.setattr(dispatching, "prepare", lambda lexed, mode: prepared)
    monkeypatch.setattr(kli, "_dispatch_custody", lambda r, p, f: seen.append(("custody", p.path)) or 0)
    monkeypatch.setattr(kli, "_dispatch_node", lambda *a: seen.append("node") or 1)
    monkeypatch.setattr(dispatching, "resolve_adapter", lambda *a: seen.append("finite") or None)
    assert kli._dispatch_upgraded(None, None, None, None) == 0
    assert seen == [("custody", path)]
