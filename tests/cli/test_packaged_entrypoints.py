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
    # P8-P Wave 3 (W-129): 103 plus the five offline custody leaves; P8-CHO C and B join (W-134): plus
    # the registrar and observer revise leaves
    assert "status" in paths and "klid" not in paths and len(paths) == 110 and "node run" in paths
    assert {"node start", "node status", "node stop"} <= set(paths)          # Wave D Join (W-92)
    assert {" ".join(p) for p in P8_LEAVES + CHO_LEAVES} <= set(paths)
    r = _installed_kli(built, ["schema", "status", "--output", "json"])
    assert r.returncode == 0, (r.stdout[:200], r.stderr[-400:])
    assert json.loads(r.stdout)["ok"] is True


def test_r_installed_help_runs_cleanly(built):
    r = _installed_kli(built, ["--help"])
    assert r.returncode == 0 and r.stdout.startswith("usage: kli"), (r.returncode, r.stdout[:120], r.stderr[-300:])
    assert "klid" not in r.stdout


# ---------------------------------------------------------------------------
# M1 Wave 3 join (W-97 P7-M1 F7): the mailbox role from the clean install
# ---------------------------------------------------------------------------

M1_MODULES = ("keri/app/mailboxing.py", "keri/app/indirecting.py", "keri/app/storing.py",
              "keri/cli/services/node_mailbox.py", "keri/cli/services/node_runtime.py",
              "keri/cli/services/node_admission.py", "keri/cli/services/node_planning.py",
              "keri/cli/services/node_coordination.py", "keri/cli/services/node_daemon.py",
              "keri/cli/commands/node/run.spec.json", "keri/cli/commands/node/start.spec.json",
              "keri/cli/common/schemas/node-profile-v2.schema.json",
              "keri/cli/common/schemas/node-ready-v2.schema.json",
              "keri/cli/common/schemas/node-run-result-v2.schema.json")
# W1 join (W-120): the watcher library, driver and v3 schemas ship the same way
W1_MODULES = ("keri/app/watching.py", "keri/app/watchserving.py", "keri/app/watchevidence.py",
              "keri/app/watchclient.py", "keri/cli/services/node_watcher.py",
              "keri/cli/common/schemas/node-profile-v3.schema.json",
              "keri/cli/common/schemas/node-ready-v3.schema.json",
              "keri/cli/common/schemas/node-run-result-v3.schema.json")

# P8-P Wave 3 (W-129): the custody services, adapters, sidecars and both frozen schemas ship the same way
P8_MODULES = ("keri/cli/services/node_custody.py", "keri/cli/services/node_enrollment.py",
              "keri/cli/common/node_custody_options.py",
              "keri/cli/commands/node/init.py", "keri/cli/commands/node/init.spec.json",
              "keri/cli/commands/node/provision.py", "keri/cli/commands/node/provision.spec.json",
              "keri/cli/commands/node/client/__init__.py", "keri/cli/commands/node/client/provision.py",
              "keri/cli/commands/node/client/provision.spec.json",
              "keri/cli/commands/node/mailbox/__init__.py", "keri/cli/commands/node/mailbox/revise.py",
              "keri/cli/commands/node/mailbox/revise.spec.json", "keri/cli/commands/node/mailbox/deny.py",
              "keri/cli/commands/node/mailbox/deny.spec.json",
              "keri/cli/common/schemas/node-custody-manifest-v1.schema.json",
              "keri/cli/common/schemas/node-custody-result-v1.schema.json")
# P8-P section D: the frozen digests (one final LF included)
P8_SCHEMA_DIGESTS = {
    "keri/cli/common/schemas/node-custody-manifest-v1.schema.json":
        "caca043497e4f5b7b3fbc3118a10cdbb0e6f3283877794c96b08edbcb5457c22",
    "keri/cli/common/schemas/node-custody-result-v1.schema.json":
        "1654e062de664c65f68a2c041944218e48af4ec4a0988e3776452c13a96ed02e"}
P8_LEAVES = (("node", "init"), ("node", "provision"), ("node", "client", "provision"),
             ("node", "mailbox", "revise"), ("node", "mailbox", "deny"))
# P8-CHO C and B join (W-134): the two bulk revise leaves (init and provision gain two roles)
CHO_LEAVES = (("node", "registrar", "revise"), ("node", "observer", "revise"))
# ... the capture and policy libraries, the services, the adapters and both bulk schemas ship the same way
CHO_MODULES = ("keri/acdc/bulkcapture.py", "keri/acdc/bulkpolicy.py", "keri/acdc/bulkreading.py",
               "keri/acdc/mirroring.py", "keri/cli/services/node_custody.py", "keri/cli/services/node_enrollment.py",
               "keri/cli/services/node_planning.py", "keri/cli/services/node_admission.py",
               "keri/cli/common/node_custody_options.py",
               "keri/cli/commands/node/registrar/__init__.py", "keri/cli/commands/node/registrar/revise.py",
               "keri/cli/commands/node/registrar/revise.spec.json",
               "keri/cli/commands/node/observer/__init__.py", "keri/cli/commands/node/observer/revise.py",
               "keri/cli/commands/node/observer/revise.spec.json",
               "keri/cli/common/schemas/node-bulk-manifest-v1.schema.json",
               "keri/cli/common/schemas/node-bulk-result-v1.schema.json")
# P8-H and N4 join (W-137): the wire codec, the registrar servant, its driver and the v4 schemas ship the same way
HN4_MODULES = ("keri/app/bulkwiring.py", "keri/app/bulkserving.py", "keri/cli/services/node_registrar.py",
               "keri/cli/services/node_runtime.py", "keri/cli/services/node_daemon.py",
               "keri/cli/commands/node/run.py", "keri/cli/commands/node/run.spec.json",
               "keri/cli/commands/node/start.py", "keri/cli/commands/node/start.spec.json",
               "keri/cli/common/schemas/node-profile-v4.schema.json",
               "keri/cli/common/schemas/node-ready-v4.schema.json",
               "keri/cli/common/schemas/node-run-result-v4.schema.json")
# P8-O and N5 join (W-140): the observer worker and lookup plane, its driver and the v5 schemas ship the same way
ON5_MODULES = ("keri/app/bulkobserving.py", "keri/acdc/mirroring.py", "keri/cli/services/node_observer.py",
               "keri/cli/services/node_runtime.py", "keri/cli/services/node_admission.py",
               "keri/cli/commands/node/run.py", "keri/cli/commands/node/run.spec.json",
               "keri/cli/commands/node/start.py", "keri/cli/commands/node/start.spec.json",
               "keri/cli/common/schemas/node-profile-v5.schema.json",
               "keri/cli/common/schemas/node-ready-v5.schema.json",
               "keri/cli/common/schemas/node-run-result-v5.schema.json")
# P8-CHO §N: the frozen v5 digests (one final LF included)
ON5_SCHEMA_DIGESTS = {
    "keri/cli/common/schemas/node-profile-v5.schema.json":
        "f7290c499f991cefecb466ee30ee8d6af3bf82eceaa5e78fe808e12ebacb253e",
    "keri/cli/common/schemas/node-ready-v5.schema.json":
        "fb56d1140e2caad6ecb1fd8ff68149c5356086d95e195ffbee1dab5acc77a504",
    "keri/cli/common/schemas/node-run-result-v5.schema.json":
        "0e8b420c185e3cd8d6738529db150e628571ea9e4aa1ee34dd34a8f749ff52f6"}
# P8-CHO §N: the frozen v4 digests (one final LF included)
HN4_SCHEMA_DIGESTS = {
    "keri/cli/common/schemas/node-profile-v4.schema.json":
        "d5fb31b1fcace15245bfd8a982c22e08cf9e06719a203e6b09db969c262c59d6",
    "keri/cli/common/schemas/node-ready-v4.schema.json":
        "afa4fc6f9d9f3edea01da890221175afcba0d32b90e913f43fd13455b5137ba8",
    "keri/cli/common/schemas/node-run-result-v4.schema.json":
        "d404888ee9fd5cd366b8500d09e39a5edf7017fc33c399186a3e0f208d578422"}
# W-133 F0: the frozen bulk digests (one final LF included)
CHO_SCHEMA_DIGESTS = {
    "keri/cli/common/schemas/node-bulk-manifest-v1.schema.json":
        "3760ba06b76571b2f9162972e861b65f9c798fedaeba005884269b9afbd2ea3d",
    "keri/cli/common/schemas/node-bulk-result-v1.schema.json":
        "3af5ecee2a1f8de1f41673ff0ca6f9e4b4f58a0bfc861550598f469f403fb88b"}


def _installed_python(built, code):
    built["home"].mkdir(exist_ok=True)
    return subprocess.run([str(built["venv"] / "bin" / "python"), "-I", "-c", code], capture_output=True, text=True,
                          timeout=180, cwd=str(built["home"]), stdin=subprocess.DEVNULL,
                          env=_pkg._cold_env(built["home"]))


@pytest.mark.parametrize("modules", [M1_MODULES, W1_MODULES, P8_MODULES, CHO_MODULES, HN4_MODULES, ON5_MODULES],
                         ids=["m1", "w1", "p8", "cho", "hn4", "on5"])
def test_f7_wheel_sdist_and_install_carry_the_service_modules_byte_for_byte(built, modules):
    local = {rel: (ROOT / "src" / rel).read_bytes() for rel in modules}
    with zipfile.ZipFile(built["wheel"]) as z:
        assert {rel: z.read(rel) for rel in modules} == local
    with zipfile.ZipFile(built["wheel_from_sdist"]) as z:
        assert {rel: z.read(rel) for rel in modules} == local
    with tarfile.open(built["sdist"]) as t:
        members = {m.name.split("/", 1)[1]: m for m in t.getmembers() if m.isfile()}
        assert {rel: t.extractfile(members["src/" + rel]).read() for rel in modules} == local
    site = pathlib.Path(_pkg._site_packages(built["venv"]))
    assert {rel: (site / rel).read_bytes() for rel in modules} == local


def test_f7_the_installed_catalog_has_eleven_node_leaves_and_five_custody_roles(built):
    """W1 join (W-120): the installed catalog offers the watcher role beside
    witness and mailbox, with the ready-v3 schema appended after v1 and v2.
    P8-P Wave 3 (W-129): the five offline custody leaves join the four online
    ones. P8-CHO C and B join (W-134): the registrar and observer revise
    leaves join them, and init and provision offer the two bulk roles after
    the three service roles. P8-H and N4 join (W-137): run and start offer
    the registrar after the three, with ready v4 appended. P8-O and N5 join
    (W-140): then the observer, with ready v5 appended. No other node leaf
    exists."""
    r = _installed_kli(built, ["capabilities", "--output", "json"])
    assert r.returncode == 0 and r.stderr == "", r.stderr[-400:]
    paths = sorted(" ".join(d["path"]) for d in json.loads(r.stdout)["data"]["commands"])
    assert [p for p in paths if p.startswith("node ")] == [
        "node client provision", "node init", "node mailbox deny", "node mailbox revise",
        "node observer revise", "node provision", "node registrar revise", "node run", "node start",
        "node status", "node stop"]
    for leaf in ("init", "provision"):
        r = _installed_kli(built, ["schema", "node", leaf, "--output", "json"])
        assert r.returncode == 0, r.stderr[-400:]
        assert json.loads(r.stdout)["data"]["input_schema"]["properties"]["role"]["enum"] == [
            "witness", "mailbox", "watcher", "registrar", "observer"]
    for leaf in ("run", "start"):
        r = _installed_kli(built, ["schema", "node", leaf, "--output", "json"])
        assert r.returncode == 0, r.stderr[-400:]
        d = json.loads(r.stdout)["data"]
        assert d["input_schema"]["properties"]["role"] == {"type": "string",
                                                           "enum": ["witness", "mailbox", "watcher", "registrar",
                                                                    "observer"],
                                                           "default": "witness"}
        ready = d["item_schema"] if leaf == "run" else d["result_schema"]
        assert [b["$id"] for b in ready["anyOf"]] == ["urn:keri:kli:node-ready:1", "urn:keri:kli:node-ready:2",
                                                      "urn:keri:kli:node-ready:3", "urn:keri:kli:node-ready:4",
                                                      "urn:keri:kli:node-ready:5"]
    r = _installed_kli(built, ["node", "run", "--role", "watcher", "--head-dir", "/virtual/m1", "--name", "a",
                               "--base", "", "--alias", "b", "--http", "5999", "--no-tcp", "--expected-aid", "BAAA",
                               "--yes", "--output", "json"])
    env = json.loads(r.stdout)
    # the role is enabled: with no passcode source it stops at the passcode requirement, before any store
    assert r.returncode == 8 and env["error"]["code"] == "INPUT_REQUIRED", env["error"]
    assert not os.path.exists("/virtual/m1")
    r = _installed_kli(built, ["node", "run", "--role", "registrar", "--head-dir", "/virtual/p1", "--name", "a",
                               "--base", "", "--alias", "b", "--http", "5998", "--no-tcp", "--expected-aid", "BAAA",
                               "--yes", "--output", "json"])
    env = json.loads(r.stdout)
    assert r.returncode == 8 and env["error"]["code"] == "INPUT_REQUIRED", env["error"]     # enabled since W-137
    assert not os.path.exists("/virtual/p1")
    r = _installed_kli(built, ["node", "run", "--role", "observer", "--head-dir", "/virtual/o1", "--name", "a",
                               "--base", "", "--alias", "b", "--http", "5997", "--no-tcp", "--expected-aid", "BAAA",
                               "--yes", "--output", "json"])
    env = json.loads(r.stdout)
    assert r.returncode == 8 and env["error"]["code"] == "INPUT_REQUIRED", env["error"]     # enabled since W-140
    assert not os.path.exists("/virtual/o1")


def test_f7_the_installed_watcher_library_imports_with_the_cli_poisoned(built):
    code = ("import sys\n"
            "for m in ('keri.cli', 'keri.cli.common', 'keri.cli.commands', 'keri.cli.services'):\n"
            "    sys.modules[m] = None\n"
            "from keri.app import watching, watchserving, watchevidence, watchclient\n"
            "assert callable(watching.setupWatcher) and callable(watchserving.provisionWatcher)\n"
            "assert callable(watchclient.setWatch) and callable(watching.Adjudicator.adjudicateRound)\n"
            "print(sorted(m for m in sys.modules if m.startswith('keri.cli') and sys.modules[m] is not None))\n")
    r = _installed_python(built, code)
    assert r.returncode == 0 and r.stdout.strip() == "[]", (r.stdout, r.stderr[-600:])


def test_f7_the_installed_mailbox_library_imports_with_the_cli_poisoned(built):
    code = ("import sys\n"
            "for m in ('keri.cli', 'keri.cli.common', 'keri.cli.commands', 'keri.cli.services'):\n"
            "    sys.modules[m] = None\n"
            "from keri.app import mailboxing, indirecting\n"
            "assert callable(indirecting.setupMailbox) and callable(mailboxing.provisionMailbox)\n"
            "print(sorted(m for m in sys.modules if m.startswith('keri.cli') and sys.modules[m] is not None))\n")
    r = _installed_python(built, code)
    assert r.returncode == 0 and r.stdout.strip() == "[]", (r.stdout, r.stderr[-600:])


def test_f7_installed_discovery_never_imports_a_node_service(built):
    code = ("import sys, json\n"
            "for m in ('keri.cli.services.node_mailbox', 'keri.cli.services.node_runtime',\n"
            "          'keri.cli.services.node_witness', 'keri.cli.services.node_watcher', 'keri.app.mailboxing',\n"
            "          'keri.app.watching', 'keri.app.watchserving', 'keri.app.watchevidence',\n"
            "          'keri.app.watchclient', 'keri.cli.services.node_custody',\n"
            "          'keri.cli.services.node_enrollment', 'keri.app.habbing'):\n"
            "    sys.modules[m] = None\n"
            "from keri.cli.common import catalog\n"
            "caps = catalog.capabilities()\n"
            "for leaf in (('node', 'run'), ('node', 'start'), ('node', 'status'), ('node', 'stop'),\n"
            "             ('node', 'init'), ('node', 'provision'), ('node', 'client', 'provision'),\n"
            "             ('node', 'mailbox', 'revise'), ('node', 'mailbox', 'deny'),\n"
            "             ('node', 'registrar', 'revise'), ('node', 'observer', 'revise')):\n"
            "    catalog.describe(leaf)\n"
            "print(json.dumps([len(caps['commands']), caps['catalog_revision']]))\n")
    r = _installed_python(built, code)
    assert r.returncode == 0, r.stderr[-800:]
    count, revision = json.loads(r.stdout)
    from keri.cli.common import catalog as local
    assert count == 110 and revision == local.catalog_revision()        # W-129: 103 + 5 custody; W-134: + 2 revise


def test_f7_the_installed_mailbox_driver_imports_no_cli_layer_by_ast(built):
    import ast
    site = pathlib.Path(_pkg._site_packages(built["venv"]))
    tree = ast.parse((site / "keri/cli/services/node_mailbox.py").read_text(encoding="utf-8"))
    mods = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            mods.add("." * node.level + (node.module or ""))
        elif isinstance(node, ast.Import):
            mods.update(a.name for a in node.names)
    assert mods == {"os", "hio.core", "...app", "...app.storing", "...kering"}, mods


@pytest.mark.parametrize("digests", [P8_SCHEMA_DIGESTS, CHO_SCHEMA_DIGESTS, HN4_SCHEMA_DIGESTS, ON5_SCHEMA_DIGESTS],
                         ids=["p8", "cho", "hn4", "on5"])
def test_p8_f0_the_frozen_custody_schemas_keep_their_digests_in_source_wheel_sdist_and_install(built, digests):
    """P8-P F0: the two section D resources hash to the frozen digests in the
    source tree, the wheel, the wheel rebuilt from the sdist, the sdist and
    the installed site. P8-CHO C and B join (W-134): so do the two bulk
    resources."""
    import hashlib
    digest = lambda b: hashlib.sha256(b).hexdigest()  # noqa: E731
    assert {rel: digest((ROOT / "src" / rel).read_bytes()) for rel in digests} == digests
    for wheel in (built["wheel"], built["wheel_from_sdist"]):
        with zipfile.ZipFile(wheel) as z:
            assert {rel: digest(z.read(rel)) for rel in digests} == digests
    with tarfile.open(built["sdist"]) as t:
        members = {m.name.split("/", 1)[1]: m for m in t.getmembers() if m.isfile()}
        assert {rel: digest(t.extractfile(members["src/" + rel]).read())
                for rel in digests} == digests
    site = pathlib.Path(_pkg._site_packages(built["venv"]))
    assert {rel: digest((site / rel).read_bytes()) for rel in digests} == digests
