# -*- encoding: utf-8 -*-
"""
W-7 / P3: `kli capabilities`, `kli schema [path...]` and leaf `--describe`
routed through the inert catalog in every output mode (ADR-002 §4-§6,
P3 criteria 1-3). Cold subprocesses prove no handler import, no store, no
prompt, no network and stream purity.
"""
import json
import os
import pathlib
import subprocess
import sys

import pytest

from keri.cli.common import catalog as cat

HERE = pathlib.Path(__file__).resolve()
ROOT = HERE.parents[3]


def _env(home, **extra):
    env = {k: v for k, v in os.environ.items() if not k.startswith("KLI_")}
    # A disposable HOME hides ~/lib from the dyld fallback search that
    # pysodium relies on; keep the real library search path explicit.
    real_home = os.environ.get("HOME", "")
    fallback = [p for p in (real_home + "/lib", "/opt/homebrew/lib", "/usr/local/lib", "/usr/lib") if p]
    if os.environ.get("DYLD_FALLBACK_LIBRARY_PATH"):
        fallback.insert(0, os.environ["DYLD_FALLBACK_LIBRARY_PATH"])
    env.update({"HOME": str(home), "XDG_CONFIG_HOME": str(home / ".config"), "NO_COLOR": "1",
                "PYTHONDONTWRITEBYTECODE": "1", "DYLD_FALLBACK_LIBRARY_PATH": ":".join(fallback)})
    env.update(extra)
    return env


def _run(argv, home, **extra):
    return subprocess.run([sys.executable, "-I", "-m", "keri.cli.kli", *argv], capture_output=True, text=True,
                          stdin=subprocess.DEVNULL, timeout=120, env=_env(home, PYTHONPATH=str(ROOT / "src"), **extra))


def _ok(r):
    assert r.returncode == 0, (r.returncode, r.stdout[:300], r.stderr[:300])
    lines = r.stdout.splitlines()
    assert len(lines) == 1, r.stdout
    env = json.loads(lines[0])
    assert env["ok"] is True and env["error"] is None and env["meta"]["exit_code"] == 0
    assert r.stderr == ""
    return env


def _err(r, code, exit_code=2):
    assert r.returncode == exit_code, (r.returncode, r.stdout[:300], r.stderr[:300])
    env = json.loads(r.stdout.strip())
    assert env["ok"] is False and env["error"]["code"] == code
    return env


# ---------------------------------------------------------------------------
# Section R: routes and equalities
# ---------------------------------------------------------------------------

def test_r_capabilities_json_is_the_full_installed_catalog(tmp_path):
    env = _ok(_run(["capabilities", "--output", "json"], tmp_path))
    assert env["command"] == "kli capabilities"
    cat.validate_against("urn:keri:kli:capabilities:1", env["data"])
    assert env["data"] == cat.capabilities()


def test_r_schema_without_path_equals_capabilities(tmp_path):
    a = _ok(_run(["schema", "--output", "json"], tmp_path))["data"]
    b = _ok(_run(["--output", "json", "capabilities"], tmp_path))["data"]
    assert a == b


def test_r_leaf_schema_equals_describe_equals_catalog(tmp_path):
    a = _ok(_run(["schema", "vc", "registry", "incept", "--output", "json"], tmp_path))
    b = _ok(_run(["vc", "registry", "incept", "--describe", "--output", "json"], tmp_path))
    assert a["data"] == b["data"] == cat.describe(("vc", "registry", "incept"))
    assert a["command"] == "kli schema" and b["command"] == "kli vc registry incept"
    cat.validate_against("urn:keri:kli:command:1", a["data"])


def test_r_group_schema_is_the_exact_subset_with_full_revision(tmp_path):
    env = _ok(_run(["schema", "vc", "--output", "json"], tmp_path))
    assert env["data"] == cat.capabilities(group=("vc",))
    assert env["data"]["catalog_revision"] == cat.capabilities()["catalog_revision"]


def test_r_upgraded_leaves_describe_themselves(tmp_path):
    for path in (("capabilities",), ("schema",)):
        env = _ok(_run([*path, "--describe", "--output", "json"], tmp_path))
        assert env["data"] == cat.describe(path) and env["data"]["status"] == "upgraded"


@pytest.mark.parametrize("argv,code", [
    (["schema", "nope", "--output", "json"], "UNKNOWN_COMMAND"),
    (["schema", "vc", "nope", "--output", "json"], "UNKNOWN_COMMAND"),
    (["vc", "--describe", "--output", "json"], "COMMAND_REQUIRED"),             # a group has no descriptor
    (["status", "--describe", "--name", "x", "--output", "json"], "INVALID_ARGUMENT"),   # execution flag
    (["status", "--describe", "--timeout", "5", "--output", "json"], "INVALID_ARGUMENT"),  # stripped runtime flag
    (["status", "--describe", "--once", "--output", "json"], "INVALID_ARGUMENT"),
    (["status", "--describe", "--passcode-file", "/nonexistent/p", "--output", "json"], "INVALID_ARGUMENT"),
    (["status", "--describe", "extra", "--output", "json"], "INVALID_ARGUMENT"),
    (["capabilities", "--bogus", "--output", "json"], "UNRECOGNIZED_ARGUMENT"),
    (["capabilities", "--output", "ndjson"], "UNSUPPORTED_CAPABILITY"),         # formats lack ndjson
    (["capabilities", "--timeout", "3", "--output", "json"], "INVALID_ARGUMENT"),
    (["schema", "--passcode", "secret-value", "--output", "json"], "UNRECOGNIZED_ARGUMENT"),  # not a schema flag
])
def test_r_usage_errors_are_exit_2_before_any_execution(tmp_path, argv, code):
    env = _err(_run(argv, tmp_path), code)
    assert "secret-value" not in json.dumps(env)
    assert "/nonexistent" not in json.dumps(env)


def test_r_describe_never_demands_required_execution_arguments(tmp_path):
    # incept requires --alias at execution; description must not.
    env = _ok(_run(["incept", "--describe", "--output", "json"], tmp_path))
    assert env["data"]["command"] == "kli incept"


def test_r_explicit_help_stays_text_without_an_envelope(tmp_path):
    r = _run(["capabilities", "--help", "--output", "json"], tmp_path)
    assert r.returncode == 0 and r.stdout.startswith("usage:") and "{" not in r.stdout.splitlines()[0]


# ---------------------------------------------------------------------------
# Section H: human mode
# ---------------------------------------------------------------------------

def test_h_human_capabilities_prints_deliberate_text_and_exits_zero(tmp_path):
    r = _run(["capabilities"], tmp_path)
    assert r.returncode == 0 and r.stderr == ""
    assert "kli capabilities" in r.stdout and "kli vc registry incept" in r.stdout
    assert "\x1b[" not in r.stdout


def test_h_human_describe_prints_the_descriptor(tmp_path):
    r = _run(["status", "--describe"], tmp_path)
    assert r.returncode == 0 and r.stderr == ""
    assert '"command": "kli status"' in r.stdout


def test_h_human_unknown_path_is_a_stderr_usage_error(tmp_path):
    r = _run(["schema", "nope"], tmp_path)
    assert r.returncode == 2 and r.stdout == "" and "UNKNOWN_COMMAND" in r.stderr


# ---------------------------------------------------------------------------
# Section I: inertness (T2/T3/T4/T5/T8)
# ---------------------------------------------------------------------------

def test_i_discovery_imports_no_handlers_stores_hio_or_network(tmp_path):
    code = (
        "import sys, io, builtins\n"
        "import keri.cli.kli as k\n"
        "import socket\n"
        "socket.socket = None\n"
        "builtins.input = None\n"
        "import getpass; getpass.getpass = None\n"
        "rcs = [k.main(a) for a in (['capabilities','--output','json'], ['schema','vc','--output','json'],"
        " ['status','--describe','--output','json'])]\n"
        "bad = ('keri.cli.commands', 'hio.base', 'hio.core', 'lmdb', 'keri.app', 'keri.db', 'keri.vdr')\n"
        "sys.stderr.write(repr((rcs, sorted(m for m in sys.modules if m.startswith(bad)))))\n"
    )
    r = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, timeout=120,
                       stdin=subprocess.DEVNULL, env=_env(tmp_path, PYTHONPATH=str(ROOT / "src")))
    assert r.stderr.strip() == "([0, 0, 0], [])", r.stderr


def test_i_discovery_creates_no_files_under_home(tmp_path):
    before = sorted(p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*"))
    for argv in (["capabilities", "--output", "json"], ["schema", "--output", "json"],
                 ["incept", "--describe", "--output", "json"], ["capabilities"]):
        r = _run(argv, tmp_path)
        assert r.returncode == 0
    after = sorted(p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*"))
    assert after == before


def test_i_machine_output_has_no_ansi_even_when_colour_is_forced(tmp_path):
    r = _run(["capabilities", "--output", "json"], tmp_path, FORCE_COLOR="1", NO_COLOR="")
    _ok(r)
    assert "\x1b[" not in r.stdout


def test_i_secret_environment_values_never_reach_discovery_output(tmp_path):
    env = _ok(_run(["schema", "init", "--output", "json"], tmp_path, KLI_KEYSTORE_PASSCODE="S3CR3T-ENV",
                   KLI_SALT="S4LT-ENV"))
    text = json.dumps(env)
    assert "S3CR3T-ENV" not in text and "S4LT-ENV" not in text
    assert "KLI_KEYSTORE_PASSCODE" in text        # the variable name is public metadata
