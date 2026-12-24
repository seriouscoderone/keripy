# -*- encoding: utf-8 -*-
"""
W-21 / PKG-ENTRY (H-4, Bug 11; human #1397 P2-D3): the distribution exposes
exactly one CLI console script, ``kli = keri.cli.kli:main``. The dangling
``klid = keri.cli.klid:main`` entry pointed at a module that does not exist,
so an installed ``klid`` launcher failed with an import error. These tests
build the wheel and the sdist with the existing setup.py from a clean
snapshot, read the packaged entry-point metadata, install the wheel into a
fresh venv and run the installed ``kli`` cold.
"""
import configparser
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tarfile
import zipfile

import pytest

from tests.cli.common import test_packaged_catalog as _pkg   # accepted ADR-007 build/install helpers

ROOT = pathlib.Path(__file__).resolve().parents[2]

EXPECTED_CONSOLE_SCRIPTS = {
    "kli": "keri.cli.kli:main",
    "keri_bob": "keri.demo.demo_bob:main",
    "keri_eve": "keri.demo.demo_eve:main",
    "keri_sam": "keri.demo.demo_sam:main",
}


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    base = tmp_path_factory.mktemp("w21")
    source = base / "source"
    source.mkdir()
    shutil.copy2(ROOT / "setup.py", source / "setup.py")
    shutil.copytree(ROOT / "src", source / "src", ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.egg-info"))
    logs = base / "logs"
    logs.mkdir()
    wheel = _pkg._build(source, "wheel", logs)
    sdist = _pkg._build(source, "sdist", logs)
    unpacked = _pkg._extract_sdist(sdist, base / "unpacked")
    wheel_from_sdist = _pkg._build(unpacked, "wheel", logs)
    venv = _pkg._fresh_install(wheel, base / "venv", logs)
    return {"wheel": wheel, "sdist": sdist, "wheel_from_sdist": wheel_from_sdist, "venv": venv, "home": base / "home",
            "logs": logs}


def _console_scripts(wheel):
    with zipfile.ZipFile(wheel) as z:
        name = next(n for n in z.namelist() if n.endswith(".dist-info/entry_points.txt"))
        text = z.read(name).decode("utf-8")
    cp = configparser.ConfigParser()
    cp.read_string(text)
    return dict(cp["console_scripts"]) if cp.has_section("console_scripts") else {}


def _sdist_entry_points(sdist):
    with tarfile.open(sdist) as t:
        for m in t.getmembers():
            if m.isfile() and m.name.endswith(".egg-info/entry_points.txt"):
                cp = configparser.ConfigParser()
                cp.read_string(t.extractfile(m).read().decode("utf-8"))
                return dict(cp["console_scripts"])
    raise AssertionError("sdist carries no entry_points.txt")


# ---------------------------------------------------------------------------
# Section S: the source of truth
# ---------------------------------------------------------------------------

def test_s_setup_py_declares_no_klid_console_script():
    text = (ROOT / "setup.py").read_text()
    assert "klid" not in text
    assert "'kli = keri.cli.kli:main'" in text
    for name in ("keri_bob", "keri_eve", "keri_sam"):
        assert f"'{name} = keri.demo.demo_{name.split('_')[1]}:main'" in text
    assert not (ROOT / "src/keri/cli/klid.py").exists(), "no daemon module is introduced"


# ---------------------------------------------------------------------------
# Section M: packaged metadata, wheel and sdist
# ---------------------------------------------------------------------------

def test_m_wheel_console_scripts_are_exactly_the_declared_ones(built):
    assert _console_scripts(built["wheel"]) == EXPECTED_CONSOLE_SCRIPTS
    assert _console_scripts(built["wheel_from_sdist"]) == EXPECTED_CONSOLE_SCRIPTS


def test_m_sdist_metadata_carries_no_klid(built):
    assert _sdist_entry_points(built["sdist"]) == EXPECTED_CONSOLE_SCRIPTS


def test_m_every_console_script_target_is_importable_and_callable(built):
    code = ("import importlib, json, sys\n"
            "out = {}\n"
            "for name, target in json.loads(sys.argv[1]).items():\n"
            "    mod, attr = target.split(':')\n"
            "    out[name] = callable(getattr(importlib.import_module(mod), attr, None))\n"
            "print(json.dumps(out))\n")
    r = subprocess.run([str(built["venv"] / "bin" / "python"), "-I", "-c", code, json.dumps(EXPECTED_CONSOLE_SCRIPTS)],
                       capture_output=True, text=True, timeout=180, env=_pkg._cold_env(built["home"]))
    assert r.returncode == 0, r.stderr[-600:]
    assert json.loads(r.stdout) == {name: True for name in EXPECTED_CONSOLE_SCRIPTS}


def test_m_the_wheel_installs_no_klid_module(built):
    with zipfile.ZipFile(built["wheel"]) as z:
        names = z.namelist()
    assert "keri/cli/kli.py" in names
    assert not any(n.endswith("/klid.py") for n in names)


# ---------------------------------------------------------------------------
# Section R: the installed kli runs cold
# ---------------------------------------------------------------------------

def _installed_kli(built, argv):
    built["home"].mkdir(exist_ok=True)
    # The console script launcher sets argv[0] to the script name; mirror that so help shows "kli".
    code = "import sys; sys.argv[0] = 'kli'; from keri.cli.kli import main; sys.exit(main(sys.argv[1:]))"
    return subprocess.run([str(built["venv"] / "bin" / "python"), "-I", "-c", code, *argv], capture_output=True, text=True,
                          timeout=180, cwd=str(built["home"]), stdin=subprocess.DEVNULL, env=_pkg._cold_env(built["home"]))


def test_r_installed_capabilities_and_schema_run_cleanly(built):
    r = _installed_kli(built, ["capabilities", "--output", "json"])
    assert r.returncode == 0 and r.stderr == "", r.stderr[-400:]
    env = json.loads(r.stdout)
    assert env["ok"] is True and env["command"] == "kli capabilities"
    paths = [" ".join(d["path"]) for d in env["data"]["commands"]]
    assert "status" in paths and "klid" not in paths and len(paths) == 103 and "node run" in paths
    assert {"node start", "node status", "node stop"} <= set(paths)          # Wave D Join (W-92)
    r = _installed_kli(built, ["schema", "status", "--output", "json"])
    assert r.returncode == 0, (r.stdout[:200], r.stderr[-400:])
    assert json.loads(r.stdout)["ok"] is True


def test_r_installed_help_runs_cleanly(built):
    r = _installed_kli(built, ["--help"])
    assert r.returncode == 0 and r.stdout.startswith("usage: kli"), (r.returncode, r.stdout[:120], r.stderr[-300:])
    assert "klid" not in r.stdout
