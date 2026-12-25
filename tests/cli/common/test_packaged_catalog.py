# -*- encoding: utf-8 -*-
"""
W-7 / W-8 PKG-DATA: packaged schema copies, ADR-007 resource selection and
installed-catalog parity. Section S: the schema resource package. Section B:
scratch wheel/sdist/rebuilt-wheel resource maps and decoy exclusion. Section I:
fresh non-editable venv cold-subprocess parity.
"""
import hashlib
from importlib import resources

import pytest

# Frozen contract bytes at keripy-wt-arch 22abf8471ecda2bc6dc2de41c6aed933263cb374
# (docs/decisions/contracts/). The documentation checkout is not needed here.
# preview-v1 was re-pinned by W-65 under the approved W-63 Part 2 contract
# (keripy-wt-arch 4f71fc8462009f5e8cbbffe7ac66d7395082d0da): its anchor store
# enum gained contact, baser-escrows, notices and schema, additively. Its
# docs/decisions/contracts copy in this tree is byte-identical.
FROZEN_SCHEMA_SHA256 = {
    "envelope-v1.schema.json": "80b463bbdb73e786860c95146648be8d35eb3f5e5a617ea4cd654f62ae047934",
    "command-v1.schema.json": "80aec75f6173cdb387d58f21befdc22f023e9d78d5e6a869be70b6cada44af40",
    "capabilities-v1.schema.json": "4cf10c3247a94c837b1bb2ebb79e36f0de49b7d5ebca19c3effcbf447ede2741",
    "preview-v1.schema.json": "becf030bba3ca5debd293181b91d09f052d29be883a4a954b98e9e6fb00c6f08",
    # W-74 (ADR-011 Step (b) Part B, keripy-wt-arch 697fa225): the private
    # node-profile-v1 resource, packaged byte-for-byte but never registered as
    # a public catalog URN. Its docs/decisions/contracts copy is identical.
    "node-profile-v1.schema.json": "bce5be600a30183feb525d7789fb63b87872b07419a39830d835454b63372f4e",
    # W-87 (ADR-011 C, keripy-wt-arch 22ba121a docs/decisions/contracts/): the
    # private node run operation-data schemas, packaged byte-for-byte and
    # embedded whole in commands/node/run.spec.json, never public catalog URNs.
    "node-ready-v1.schema.json": "714c31b9920ccf3620e545804c4d2274af5354f36788fab55e30dbdf23bee267",
    "node-run-result-v1.schema.json": "fc5400741c637f7468c5a58e85d2aef5aa7e9759fb7606b6ad6be0b4ecb81497",
    # W-104 (M1 section N, P7-M1-mailbox.md "Three versioned resources" at
    # keripy-wt-arch dda20f22): the frozen v2 mailbox alternatives, private
    # like their v1 counterparts and embedded as {"anyOf": [v1, v2]}.
    "node-profile-v2.schema.json": "9ccfd76ab0c1ffc686ecc817fafaa00739bf1d634d91112d005ab084a416c9f3",
    "node-ready-v2.schema.json": "628455e7e6f7438c8cc0fc8baaaf84cd1e3487117bb52ea3116c0c054ed90032",
    "node-run-result-v2.schema.json": "a0b1744ed91e3c0f7b891704b71bf6779df5db935afe2c64a8f81267221f7f8b",
    # W-119 (W1 section N, P7-W1-watcher.md "Frozen schemas and examples" at
    # keripy-wt-arch 18328b19): the frozen v3 watcher alternatives, private
    # like the others and embedded as the ordered {"anyOf": [v1, v2, v3]}.
    "node-profile-v3.schema.json": "744b979c2a9548cf634c4ec148e169659bea3bfa407fc2297ad545fff64c484a",
    "node-ready-v3.schema.json": "0063b0f573f5fd23c86489dd0cf149e3c6aeca3324d4bc21eb5e5c556043df08",
    "node-run-result-v3.schema.json": "85a2d1e4a61ebdecfe8943e321e47758e4daadacd75b0d9e0fc77c3b5fc1d651",
}
FROZEN_V2_BYTES = {"node-profile-v2.schema.json": 1322, "node-ready-v2.schema.json": 1564,
                   "node-run-result-v2.schema.json": 785}
FROZEN_V3_BYTES = {"node-profile-v3.schema.json": 1322, "node-ready-v3.schema.json": 1564,
                   "node-run-result-v3.schema.json": 785}


# ---------------------------------------------------------------------------
# Section S: schema resource package
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("name,digest", sorted(FROZEN_SCHEMA_SHA256.items()))
def test_s_packaged_schema_copy_is_byte_identical_to_frozen_contract(name, digest):
    data = resources.files("keri.cli.common.schemas").joinpath(name).read_bytes()
    assert hashlib.sha256(data).hexdigest() == digest


@pytest.mark.parametrize("name,size", sorted({**FROZEN_V2_BYTES, **FROZEN_V3_BYTES}.items()))
def test_s_v2_and_v3_resources_have_the_frozen_byte_length_and_one_final_lf(name, size):
    data = resources.files("keri.cli.common.schemas").joinpath(name).read_bytes()
    assert len(data) == size and data.endswith(b"}\n") and not data.endswith(b"\n\n")
    assert json.loads(data)["$id"] == "urn:keri:kli:" + name[:-15] + ":" + name[-13]


def test_s_setup_lists_exactly_the_frozen_schemas_and_no_decoy():
    text = (ROOT / "setup.py").read_text()
    listed = set(re.findall(r"'([a-z0-9-]+-v[0-9]+\.schema\.json)'", text))
    assert listed == set(FROZEN_SCHEMA_SHA256)
    assert not {pathlib.PurePosixPath(rel).name for rel in DECOYS} & listed


def test_s_schema_package_initializer_is_empty_and_inert():
    init = resources.files("keri.cli.common.schemas").joinpath("__init__.py").read_bytes()
    assert init == b""


# ---------------------------------------------------------------------------
# Section B: ADR-007 resource selection in scratch wheel / sdist / rebuilt wheel
# ---------------------------------------------------------------------------

import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tarfile
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[3]
SRC = ROOT / "src"
SCHEMA_NAMES = tuple(sorted(FROZEN_SCHEMA_SHA256))

# Synthetic public fixtures (never valid descriptors, never loaded by the CLI):
# root, nested, deeper regular package, and a future arbitrary-depth package.
FIXTURES = {
    "keri/cli/commands/w7-root-fixture.spec.json": b'{"fixture":"root"}\n',
    "keri/cli/commands/vc/w7-nested-fixture.spec.json": b'{"fixture":"nested"}\n',
    "keri/cli/commands/vc/schema/w7-deep-fixture.spec.json": b'{"fixture":"deep"}\n',
    "keri/cli/commands/w7_probe/a/b/c/w7-arbitrary-fixture.spec.json": b'{"fixture":"arbitrary"}\n',
}
# W-104 (W-97 review note on lines 79-80) moved the node schema decoys from
# -v2, then shipped, to -v99 and added a run-result decoy. W-119 (W1 section
# N.6: "Move unshipped-version poison fixtures to v4") moves them to the next
# unshipped version, -v4, so every node schema stem keeps a negative
# packaging fixture next to the shipped -v3.
DECOYS = {
    "keri/cli/common/schemas/unapproved-v2.schema.json": b'{"exclude":true}\n',
    "keri/cli/common/schemas/node-profile-v4.schema.json": b'{"exclude":true}\n',
    "keri/cli/common/schemas/node-ready-v4.schema.json": b'{"exclude":true}\n',
    "keri/cli/common/schemas/node-run-result-v4.schema.json": b'{"exclude":true}\n',
    "keri/cli/commands/node/w87-unrelated.json": b'{"exclude":true}\n',
    "keri/cli/common/w7-unrelated.json": b'{"exclude":true}\n',
    "keri/cli/commands/w7-unrelated.json": b'{"exclude":true}\n',
    "keri/cli/commands/vc/schema/w7-unrelated.json": b'{"exclude":true}\n',
    "keri/app/w7-unrelated.spec.json": b'{"exclude":true}\n',
}


def _tracked_resources():
    """Expected {relative_path: sha256} for the real seed, every frozen
    schema and every tracked command sidecar in the source tree."""
    expected = {"keri/cli/common/legacy-catalog.json": _sha(SRC / "keri/cli/common/legacy-catalog.json")}
    for name in SCHEMA_NAMES:
        expected["keri/cli/common/schemas/" + name] = _sha(SRC / "keri/cli/common/schemas" / name)
    for path in sorted((SRC / "keri/cli/commands").rglob("*.spec.json")):
        expected[path.relative_to(SRC).as_posix()] = _sha(path)
    return expected


def _sha(path_or_bytes):
    data = path_or_bytes if isinstance(path_or_bytes, bytes) else pathlib.Path(path_or_bytes).read_bytes()
    return hashlib.sha256(data).hexdigest()


def _scratch_tree(target, *, synthetic=True):
    """Fresh snapshot of setup.py + src/ (no build/, dist/, egg-info, caches).
    With synthetic=False the tree is the exact source: that build is the one
    installed for parity, because the synthetic sidecars are deliberately
    invalid descriptors and make the compiled catalog fail closed."""
    target.mkdir()
    shutil.copy2(ROOT / "setup.py", target / "setup.py")
    shutil.copytree(SRC, target / "src", ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.egg-info"))
    if not synthetic:
        return
    for rel, data in {**FIXTURES, **DECOYS}.items():
        p = target / "src" / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    probe = target / "src/keri/cli/commands/w7_probe"
    for d in (probe, probe / "a", probe / "a/b", probe / "a/b/c"):
        (d / "__init__.py").write_text("# W-7 packaging fixture only\n")


def _build(source, kind, log_dir):
    dist = source / "dist"
    dist.mkdir(exist_ok=True)
    code = ("import setuptools.build_meta as b; "
            f"print(b.__legacy__.build_{kind}({str(dist)!r}))")
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    env.pop("PYTHONPATH", None)
    log = log_dir / f"{source.name}-{kind}.log"
    with log.open("wb") as out:
        r = subprocess.run([sys.executable, "-B", "-c", code], cwd=source, env=env,
                           stdout=out, stderr=subprocess.STDOUT, timeout=600)
    assert r.returncode == 0, log.read_text()
    return next(dist.glob("*.whl" if kind == "wheel" else "*.tar.gz"))


def _wheel_map(path):
    with zipfile.ZipFile(path) as z:
        return {n: _sha(z.read(n)) for n in z.namelist() if n.endswith(".json")}


def _sdist_map(path):
    out = {}
    with tarfile.open(path) as t:
        for m in t.getmembers():
            parts = pathlib.Path(m.name).parts
            if m.isfile() and len(parts) > 2 and parts[1] == "src" and m.name.endswith(".json"):
                out["/".join(parts[2:])] = _sha(t.extractfile(m).read())
    return out


def _extract_sdist(path, target):
    with tarfile.open(path) as t:
        t.extractall(target, filter="data")
    return next(p for p in target.iterdir() if p.is_dir())


@pytest.fixture(scope="module")
def artifacts(tmp_path_factory):
    """Build wheel and sdist from a scratch snapshot, then rebuild a wheel
    from the extracted sdist. Everything lives under a disposable directory."""
    run = tmp_path_factory.mktemp("w7-pkg")
    source = run / "source"
    _scratch_tree(source)
    wheel = _build(source, "wheel", run)
    sdist = _build(source, "sdist", run)
    rebuilt_root = _extract_sdist(sdist, run / "from-sdist")
    rebuilt = _build(rebuilt_root, "wheel", run)
    return {"wheel": _wheel_map(wheel), "sdist": _sdist_map(sdist), "rebuilt": _wheel_map(rebuilt),
            "paths": {"wheel": wheel, "sdist": sdist, "rebuilt": rebuilt}}


@pytest.mark.parametrize("artifact", ["wheel", "sdist", "rebuilt"])
def test_b_artifact_carries_seed_schemas_and_every_tracked_sidecar(artifacts, artifact):
    expected = _tracked_resources()
    got = artifacts[artifact]
    missing = {k: v for k, v in expected.items() if got.get(k) != v}
    assert not missing, f"{artifact}: missing/different {sorted(missing)}"


@pytest.mark.parametrize("artifact", ["wheel", "sdist", "rebuilt"])
def test_b_artifact_selects_synthetic_sidecars_at_every_depth(artifacts, artifact):
    got = artifacts[artifact]
    assert all(got.get(k) == _sha(v) for k, v in FIXTURES.items()), sorted(set(FIXTURES) - set(got))


@pytest.mark.parametrize("artifact", ["wheel", "sdist", "rebuilt"])
def test_b_artifact_excludes_decoys(artifacts, artifact):
    assert not set(DECOYS) & set(artifacts[artifact])


def test_b_decoys_never_collide_with_a_shipped_or_tracked_resource():
    shipped = set(_tracked_resources())
    assert not set(DECOYS) & shipped
    for rel in DECOYS:
        assert not (SRC / rel).exists(), rel


def test_b_three_artifacts_agree_on_the_resource_map(artifacts):
    keys = set(_tracked_resources()) | set(FIXTURES)
    maps = [{k: artifacts[a].get(k) for k in keys} for a in ("wheel", "sdist", "rebuilt")]
    assert maps[0] == maps[1] == maps[2]


# ---------------------------------------------------------------------------
# Section I: installed-wheel parity in fresh venvs, run outside the source tree
# (ADR-007 criteria 4-5; P3 criterion 5). Cold subprocesses, no PYTHONPATH.
# ---------------------------------------------------------------------------

def _cold_env(cwd):
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "PYTHONHOME") and not k.startswith("KLI_")}
    real_home = env.get("HOME", "")
    fallback = [p for p in (real_home + "/lib", "/opt/homebrew/lib", "/usr/local/lib", "/usr/lib") if p]
    if env.get("DYLD_FALLBACK_LIBRARY_PATH"):
        fallback.insert(0, env["DYLD_FALLBACK_LIBRARY_PATH"])
    env.update({"NO_COLOR": "1", "PYTHONDONTWRITEBYTECODE": "1", "DYLD_FALLBACK_LIBRARY_PATH": ":".join(fallback),
                "HOME": str(cwd)})
    return env


def _site_packages(venv):
    out = subprocess.run([str(venv / "bin" / "python"), "-c",
                          "import sysconfig; print(sysconfig.get_paths()['purelib'])"],
                         capture_output=True, text=True, check=True)
    return pathlib.Path(out.stdout.strip())


def _fresh_install(wheel, target, log_dir):
    """Create a fresh venv and install the wheel non-editably, resolving
    dependencies from the running interpreter's site-packages (offline)."""
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(target)], check=True)
    # Offline dependency resolution: expose the test interpreter's packages via a .pth
    # file, then shadow keri with the wheel's own files. Wheel contents win because
    # they live in the venv's purelib, which precedes .pth additions on sys.path.
    purelib = _site_packages(target)
    host_purelib = pathlib.Path(sysconfig_purelib())
    (purelib / "_w7_host_deps.pth").write_text(str(host_purelib) + "\n")
    with zipfile.ZipFile(wheel) as z:
        z.extractall(purelib)
    # The host's editable/installed keri must never be reachable from this venv.
    for name in os.listdir(host_purelib):
        if name.startswith("keri") or name == "keri.egg-link" or name.startswith("__editable__"):
            (log_dir / "host-keri-shadowed.txt").open("a").write(name + "\n")
    return target


def sysconfig_purelib():
    import sysconfig
    return sysconfig.get_paths()["purelib"]


def _cold_kli(venv, argv, cwd):
    code = ("import json, sys, keri.cli\n"
            "from keri.cli.kli import main\n"
            "sys.stderr.write(keri.cli.__file__ + '\\n')\n"
            "sys.exit(main(sys.argv[1:]))\n")
    r = subprocess.run([str(venv / "bin" / "python"), "-I", "-c", code, *argv], capture_output=True, text=True,
                       timeout=180, cwd=str(cwd), stdin=subprocess.DEVNULL, env=_cold_env(cwd))
    assert r.returncode == 0, (r.returncode, r.stdout[:300], r.stderr[-600:])
    lines = r.stdout.splitlines()
    assert len(lines) == 1, r.stdout
    provenance = r.stderr.strip().splitlines()[-1]
    return json.loads(lines[0]), provenance


@pytest.fixture(scope="module")
def installs(tmp_path_factory):
    """Exact-source wheel, sdist and sdist-rebuilt wheel installed into two
    fresh venvs (no synthetic fixtures: those are invalid descriptors)."""
    run = tmp_path_factory.mktemp("w7-install")
    source = run / "source"
    _scratch_tree(source, synthetic=False)
    wheel = _build(source, "wheel", run)
    sdist = _build(source, "sdist", run)
    rebuilt = _build(_extract_sdist(sdist, run / "from-sdist"), "wheel", run)
    venvs = {"wheel": _fresh_install(wheel, run / "venv-wheel", run),
             "rebuilt": _fresh_install(rebuilt, run / "venv-rebuilt", run)}
    return {"venvs": venvs, "cwd": run / "elsewhere", "paths": {"wheel": wheel, "sdist": sdist, "rebuilt": rebuilt}}


def test_i_a_wheel_carrying_an_invalid_sidecar_fails_closed_in_a_cold_process(artifacts, tmp_path):
    """The synthetic-fixture wheel compiles to CATALOG_INVALID: an unreadable
    sidecar never degrades to a partial catalog (ADR-006 §4)."""
    venv = _fresh_install(artifacts["paths"]["wheel"], tmp_path / "venv-synthetic", tmp_path)
    cwd = tmp_path / "elsewhere"
    cwd.mkdir()
    code = "import sys; from keri.cli.kli import main; sys.exit(main(sys.argv[1:]))"
    r = subprocess.run([str(venv / "bin" / "python"), "-I", "-c", code, "capabilities", "--output", "json"],
                       capture_output=True, text=True, timeout=180, cwd=str(cwd), stdin=subprocess.DEVNULL,
                       env=_cold_env(cwd))
    assert r.returncode == 1 and json.loads(r.stdout)["error"]["code"] == "CATALOG_INVALID"


def _source_truth():
    from keri.cli.common import catalog as cat
    return cat.capabilities(), cat.capabilities(group=("vc",)), cat.describe(("vc", "registry", "incept"))


@pytest.mark.parametrize("label", ["wheel", "rebuilt"])
def test_i_installed_wheel_emits_the_same_catalog_as_source(installs, label):
    venv = installs["venvs"][label]
    cwd = installs["cwd"]
    cwd.mkdir(exist_ok=True)
    caps, prov = _cold_kli(venv, ["capabilities", "--output", "json"], cwd)
    vc, _ = _cold_kli(venv, ["schema", "vc", "--output", "json"], cwd)
    leaf, _ = _cold_kli(venv, ["vc", "registry", "incept", "--describe", "--output", "json"], cwd)
    s_caps, s_vc, s_leaf = _source_truth()
    assert pathlib.Path(prov).resolve().is_relative_to(venv.resolve()), prov
    assert not pathlib.Path(prov).resolve().is_relative_to(ROOT.resolve()), prov
    assert caps["data"] == s_caps and caps["data"]["catalog_revision"] == s_caps["catalog_revision"]
    assert vc["data"] == s_vc and leaf["data"] == s_leaf


def test_i_installed_schemas_are_byte_identical_to_the_frozen_copies(installs):
    for venv in installs["venvs"].values():
        purelib = _site_packages(venv)
        for name, expected in FROZEN_SCHEMA_SHA256.items():
            assert _sha((purelib / "keri" / "cli" / "common" / "schemas" / name).read_bytes()) == expected


# ---------------------------------------------------------------------------
# W-74: the installed wheel resolves a node profile from its own packaged
# schema, with no dependency on a checkout (ADR-011 Step (b) Part B, T5).
# ---------------------------------------------------------------------------

_NODE_CHILD = ("import json, sys\n"
               "from importlib import resources\n"
               "from keri.cli.common import node_addressing as na\n"
               "from keri.cli.common.errors import KliError\n"
               "role = sys.argv[1]\n"
               "try:\n"
               "    got = na.resolve_address(tuple(sys.argv[2:]), environ={}, role=role)\n"
               "except KliError as error:\n"
               "    print(json.dumps({'error': [error.code, error.exit_code]}))\n"
               "    sys.exit(3)\n"
               "schema = resources.files(na.SCHEMA_PACKAGE).joinpath(na.PROFILE_SCHEMAS[role][1])\n"
               "print(json.dumps({'fields': dict(got), 'module': na.__file__, 'schema': str(schema)}))\n")


def _private_profile_dir():
    """A fresh 0700 directory below a canonical private parent whose
    ancestors are root/euid-owned without group or other write (the parser
    refuses profiles below world-writable temp directories)."""
    import stat
    import tempfile
    candidates = []
    if sys.platform == "darwin":
        out = subprocess.run(["/usr/bin/getconf", "DARWIN_USER_TEMP_DIR"], capture_output=True, text=True)
        candidates.append(out.stdout.strip())
    candidates.append(os.environ.get("XDG_RUNTIME_DIR", ""))
    for candidate in filter(None, candidates):
        real = os.path.realpath(candidate)
        parts, ok, current = real.strip("/").split("/"), True, "/"
        for part in [""] + parts:
            current = os.path.join(current, part) if part else "/"
            st = os.lstat(current)
            ok = ok and stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode) \
                and st.st_uid in (0, os.geteuid()) and not st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
        if ok:
            path = tempfile.mkdtemp(prefix="kli-w74-pkg-", dir=real)
            os.chmod(path, 0o700)
            return pathlib.Path(path)
    pytest.fail("no canonical private test parent outside world-writable temp ancestors is available")


_PROFILES = {
    "witness": ({"schema_version": "1", "kind": "keri.node.profile", "role": "witness",
                 "head_dir": "/srv/nodes/east", "name": "witness", "base": "", "alias": "east",
                 "http_port": 5631, "tcp_port": None}, "node-profile-v1.schema.json"),
    "mailbox": ({"schema_version": "2", "kind": "keri.node.profile", "role": "mailbox",
                 "head_dir": "/srv/nodes/post", "name": "post", "base": "east", "alias": "box",
                 "http_port": 5641, "tcp_port": None}, "node-profile-v2.schema.json"),
    "watcher": ({"schema_version": "3", "kind": "keri.node.profile", "role": "watcher",
                 "head_dir": "/srv/nodes/watch", "name": "watch", "base": "east", "alias": "eye",
                 "http_port": 5632, "tcp_port": None}, "node-profile-v3.schema.json"),
}


@pytest.mark.parametrize("role", ["witness", "mailbox", "watcher"])
@pytest.mark.parametrize("label", ["wheel", "rebuilt"])
def test_i_installed_wheel_resolves_a_node_profile_from_its_own_schema(installs, label, role):
    venv = installs["venvs"][label]
    cwd = installs["cwd"]
    cwd.mkdir(exist_ok=True)
    pdir = _private_profile_dir()
    doc, schema_name = _PROFILES[role]
    try:
        prof = pdir / "node.json"
        prof.write_text(json.dumps(doc))
        os.chmod(prof, 0o600)
        r = subprocess.run([str(venv / "bin" / "python"), "-I", "-c", _NODE_CHILD, role, "--node", str(prof)],
                           capture_output=True, text=True, timeout=180, cwd=str(cwd),
                           stdin=subprocess.DEVNULL, env=_cold_env(cwd))
        assert r.returncode == 0, r.stderr[-600:]
        out = json.loads(r.stdout)
        assert out["fields"] == {k: doc[k] for k in ("head_dir", "name", "base", "alias", "http_port", "tcp_port")}
        for key in ("module", "schema"):
            path = pathlib.Path(out[key]).resolve()
            assert path.is_relative_to(venv.resolve()) and not path.is_relative_to(ROOT.resolve()), out[key]
        assert _sha(pathlib.Path(out["schema"]).read_bytes()) == FROZEN_SCHEMA_SHA256[schema_name]
        for other in sorted(set(_PROFILES) - {role}):                 # every other role refuses this profile
            r = subprocess.run([str(venv / "bin" / "python"), "-I", "-c", _NODE_CHILD, other, "--node", str(prof)],
                               capture_output=True, text=True, timeout=180, cwd=str(cwd),
                               stdin=subprocess.DEVNULL, env=_cold_env(cwd))
            assert r.returncode == 3 and json.loads(r.stdout) == {"error": ["INVALID_ARGUMENT", 2]}, \
                (other, r.stderr[-600:])
    finally:
        shutil.rmtree(pdir, ignore_errors=True)


# ---------------------------------------------------------------------------
# W-87: the installed wheel carries `node run` with its own packaged ready and
# stopped schemas, verified by digest, and its discovery stays inert
# (ADR-011 C, gate T1). The service seam itself belongs to W-86 and the Join.
# ---------------------------------------------------------------------------

_NODE_RUN_CHILD = ("import hashlib, json, sys\n"
                   "from importlib import resources\n"
                   "from keri.cli.common import catalog, node_options\n"
                   "spec = catalog.describe(('node', 'run'))\n"
                   "branches = {}\n"
                   "for role in ('witness', 'mailbox', 'watcher'):\n"
                   "    schemas = node_options.packaged_schemas(spec, role)\n"
                   "    branches[role] = [schemas.ready.schema['$id'], schemas.stopped.schema['$id']]\n"
                   "files = {name: str(resources.files(node_options.SCHEMA_PACKAGE).joinpath(name))\n"
                   "         for alternatives in node_options.SCHEMAS.values() for name, urn, digest in alternatives}\n"
                   "heavy = sorted(m for m in sys.modules if m.endswith(('node_addressing', 'node_planning',\n"
                   "               'node_runtime')) or m.startswith(('keri.app', 'keri.db', 'hio.base', 'lmdb')))\n"
                   "print(json.dumps({'spec': spec, 'files': files, 'module': node_options.__file__,\n"
                   "                  'branches': branches,\n"
                   "                  'urns': sorted(catalog.SCHEMA_URNS), 'heavy': heavy}))\n")


@pytest.mark.parametrize("label", ["wheel", "rebuilt"])
def test_i_installed_wheel_carries_node_run_and_its_verified_private_schemas(installs, label):
    from keri.cli.common import catalog as cat
    venv = installs["venvs"][label]
    cwd = installs["cwd"]
    cwd.mkdir(exist_ok=True)
    r = subprocess.run([str(venv / "bin" / "python"), "-I", "-c", _NODE_RUN_CHILD], capture_output=True, text=True,
                       timeout=180, cwd=str(cwd), stdin=subprocess.DEVNULL, env=_cold_env(cwd))
    assert r.returncode == 0, r.stderr[-800:]
    out = json.loads(r.stdout)
    assert out["spec"] == cat.describe(("node", "run")) and out["heavy"] == []
    assert out["urns"] == sorted(cat.SCHEMA_URNS) and len(out["urns"]) == 4
    for path in [out["module"], *out["files"].values()]:
        resolved = pathlib.Path(path).resolve()
        assert resolved.is_relative_to(venv.resolve()) and not resolved.is_relative_to(ROOT.resolve()), path
    assert sorted(out["files"]) == sorted(n for n in FROZEN_SCHEMA_SHA256 if n.startswith(("node-ready", "node-run")))
    for name, path in out["files"].items():
        assert _sha(pathlib.Path(path).read_bytes()) == FROZEN_SCHEMA_SHA256[name], name
    assert out["branches"] == {"witness": ["urn:keri:kli:node-ready:1", "urn:keri:kli:node-run-result:1"],
                               "mailbox": ["urn:keri:kli:node-ready:2", "urn:keri:kli:node-run-result:2"],
                               "watcher": ["urn:keri:kli:node-ready:3", "urn:keri:kli:node-run-result:3"]}
    described, _ = _cold_kli(venv, ["node", "run", "--describe", "--output", "json"], cwd)
    assert described["data"] == cat.describe(("node", "run"))


@pytest.mark.parametrize("artifact", ["wheel", "sdist", "rebuilt"])
def test_b_artifact_carries_the_node_package_descriptor_and_both_node_schemas(artifacts, artifact):
    got = artifacts[artifact]
    for rel in ("keri/cli/commands/node/run.spec.json", "keri/cli/common/schemas/node-ready-v1.schema.json",
                "keri/cli/common/schemas/node-run-result-v1.schema.json",
                "keri/cli/common/schemas/node-profile-v2.schema.json",
                "keri/cli/common/schemas/node-ready-v2.schema.json",
                "keri/cli/common/schemas/node-run-result-v2.schema.json",
                "keri/cli/common/schemas/node-profile-v3.schema.json",
                "keri/cli/common/schemas/node-ready-v3.schema.json",
                "keri/cli/common/schemas/node-run-result-v3.schema.json"):
        assert got.get(rel) == _sha(SRC / rel), (artifact, rel)


# ---------------------------------------------------------------------------
# W-91: the installed wheel carries the three ADR-011 D leaves (start, status,
# stop) with their closed D2 result shapes, the detached child's fixed
# launcher, and an inert discovery path. The node_daemon service belongs to
# W-90 and the installed start → status → stop chain to the W-92 Join.
# ---------------------------------------------------------------------------

D_LEAVES = (("node", "start"), ("node", "status"), ("node", "stop"))
NODE_PACKAGE = ("__init__.py", "run.py", "run.spec.json", "start.py", "start.spec.json", "status.py",
                "status.spec.json", "stop.py", "stop.spec.json")

_NODE_D_CHILD = ("import importlib, json, sys\n"
                 "from keri.cli.common import catalog, node_options\n"
                 "specs, modules = {}, {}\n"
                 "for leaf in ('start', 'status', 'stop'):\n"
                 "    spec = catalog.describe(('node', leaf))\n"
                 "    if leaf == 'start':\n"
                 "        for index, role in enumerate(('witness', 'mailbox', 'watcher')):\n"
                 "            validator = node_options.result_validator(spec, role)\n"
                 "            assert validator.schema == spec['result_schema']['anyOf'][index]\n"
                 "    else:\n"
                 "        assert node_options.result_validator(spec).schema == spec['result_schema']\n"
                 "    specs[leaf] = spec\n"
                 "for leaf in ('run', 'start', 'status', 'stop'):\n"
                 "    modules[leaf] = importlib.import_module('keri.cli.commands.node.' + leaf).__file__\n"
                 "launch = sys.modules['keri.cli.commands.node.run'].LAUNCH\n"
                 "heavy = sorted(m for m in sys.modules if m.startswith(('keri.cli.services.node', 'keri.app',\n"
                 "               'keri.db', 'hio.base', 'lmdb')) or m.endswith('node_addressing'))\n"
                 "print(json.dumps({'specs': specs, 'modules': modules, 'launch': launch, 'heavy': heavy,\n"
                 "                  'revision': catalog.catalog_revision()}))\n")


@pytest.mark.parametrize("label", ["wheel", "rebuilt"])
def test_i_installed_wheel_carries_the_d_leaves_and_their_closed_results(installs, label):
    from keri.cli.commands.node import run as run_module
    from keri.cli.common import catalog as cat
    venv = installs["venvs"][label]
    cwd = installs["cwd"]
    cwd.mkdir(exist_ok=True)
    r = subprocess.run([str(venv / "bin" / "python"), "-I", "-c", _NODE_D_CHILD], capture_output=True, text=True,
                       timeout=180, cwd=str(cwd), stdin=subprocess.DEVNULL, env=_cold_env(cwd))
    assert r.returncode == 0, r.stderr[-800:]
    out = json.loads(r.stdout)
    assert out["heavy"] == [] and out["launch"] == run_module.LAUNCH
    assert out["revision"] == cat.catalog_revision()
    for path in D_LEAVES:
        assert out["specs"][path[1]] == cat.describe(path)
        described, _ = _cold_kli(venv, ["node", path[1], "--describe", "--output", "json"], cwd)
        assert described["data"] == cat.describe(path)
    for module in out["modules"].values():
        resolved = pathlib.Path(module).resolve()
        assert resolved.is_relative_to(venv.resolve()) and not resolved.is_relative_to(ROOT.resolve()), module
    group, _ = _cold_kli(venv, ["schema", "node", "--output", "json"], cwd)
    assert group["data"] == cat.schema_data(("node",))


@pytest.mark.parametrize("artifact", ["wheel", "sdist", "rebuilt"])
def test_b_artifact_carries_the_three_d_descriptors(artifacts, artifact):
    got = artifacts[artifact]
    for path in D_LEAVES:
        rel = f"keri/cli/commands/node/{path[1]}.spec.json"
        assert got.get(rel) == _sha(SRC / rel), (artifact, rel)


def _node_package_members(kind, path):
    prefix = "keri/cli/commands/node/"
    if kind == "sdist":
        with tarfile.open(path) as t:
            members = {}
            for m in t.getmembers():
                parts = pathlib.Path(m.name).parts
                rel = "/".join(parts[2:]) if len(parts) > 2 and parts[1] == "src" else ""
                if m.isfile() and rel.startswith(prefix):
                    members[rel[len(prefix):]] = _sha(t.extractfile(m).read())
            return members
    with zipfile.ZipFile(path) as z:
        return {n[len(prefix):]: _sha(z.read(n)) for n in z.namelist() if n.startswith(prefix)}


@pytest.mark.parametrize("artifact", ["wheel", "sdist", "rebuilt"])
def test_b_artifact_node_package_is_exactly_the_four_leaves(installs, artifact):
    """The exact-source wheel, sdist and rebuilt wheel carry the node package's
    four leaf modules and descriptors, byte-identical, and nothing else."""
    members = _node_package_members(artifact, installs["paths"][artifact])
    assert sorted(members) == sorted(NODE_PACKAGE), (artifact, sorted(members))
    for name, digest in members.items():
        assert digest == _sha(SRC / "keri/cli/commands/node" / name), (artifact, name)
