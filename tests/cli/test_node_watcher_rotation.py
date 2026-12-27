# -*- encoding: utf-8 -*-
"""
tests.cli.test_node_watcher_rotation module

W-143 (P8-W Step 2b, keripy-wt-arch
docs/decisions/work-packets/P8-W-watcher-rotation.md at 7572c7f0, section
"Ownership and release sequence" item 2): the command-line invariants of
watcher subject rotation, proven with doubles only.

The packet adds version 2 watcher bindings, forward rotations, pinned
witness transitions and the hold:O quarantine to the watcher library, behind
an explicit stopped, offline library operation prepareRotation. It adds no
route, command, daemon mode or CLI schema, and no controller authority
("Policy and authority"). This module pins that, against the parent
eed24e16, for every surface kli owns:

- the catalog revision, the command paths, the public flags and the node
  sidecars are byte-for-byte the parent's, and no rotation-shaped command,
  flag or role is accepted;
- ``kli node run`` and ``kli node start --role watcher`` reach their service
  seams with the same keywords and defaults, and render the frozen v3 ready
  and stopped documents exactly as before; a document carrying rotation
  state is refused;
- failures render through the unchanged catalog: INVALID_STATE and
  KEYSTORE_AUTH_FAILED keep their fixed text and exit codes, and no hold,
  quarantine or rotation code gains a public message;
- on the controller side, the unchanged watchclient reads a 503 (no current
  observation, the W1 pause, a hold or a quarantine) as ``unavailable`` and a
  409 (a latched conflict) as ``conflict``, from a loopback HTTP double;
- no CLI module names the offline operation or the rotation module;
- every kli invocation in docs/kli-node-watcher.md names a real command and
  real flags.

The service seams are recording stand-ins installed in sys.modules, as in
tests/cli/commands/test_node_run.py and test_node_daemon.py. No store, lock or
node is opened; the only socket is the loopback HTTP double. Subprocesses
get a private HOME and TMPDIR under pytest's tmp_path. The real watcher
engine is the parallel W-142, and the joined gate owns live V0-V11.
"""
import hashlib
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from types import MappingProxyType, ModuleType

import pytest

import keri
from keri.app import watchclient
from keri.cli import kli
from keri.cli.common import catalog, errors, node_addressing, node_options
from keri.cli.services.types import Observation, ServiceFailure, ServiceOutcome

AID = "BKxy2sgzfplyr-tgwIxS19f2OchFHtLwPWD3v4oYimBx"
GEN = "0123456789abcdef0123456789abcdef"
CHILD_PID = os.getpid() + 1000003
SECRET = "W143SENTINELpasscodeVALUE"
RUNTIME = "keri.cli.services.node_runtime"
DAEMON = "keri.cli.services.node_daemon"
KERI_ROOT = Path(keri.__file__).resolve().parent
REPO_ROOT = KERI_ROOT.parent.parent
GUIDE = REPO_ROOT / "docs" / "kli-node-watcher.md"

WATCH_ADDR = ("--head-dir", "/srv/nodes/watch", "--name", "watch", "--base", "east", "--alias", "eye",
              "--http", "5651", "--no-tcp")
WATCH_RUN = ("node", "run", "--role", "watcher", *WATCH_ADDR, "--expected-aid", AID, "--yes")
WATCH_START = ("node", "start", "--role", "watcher", *WATCH_ADDR, "--expected-aid", AID, "--yes")
VERBS = {"run": WATCH_RUN, "start": WATCH_START}

# ---------------------------------------------------------------------------
# The parent's frozen surface (eed24e16)
# ---------------------------------------------------------------------------

# The W-139 catalog revision, unchanged by W-140 and W-141.
PARENT_CATALOG_REVISION = "65eac37058818b4297ca554c56ecdeccb8d08565cbfd8faabf7a882977eebfaa"
PARENT_COMMAND_COUNT = 110
NODE_PATHS = frozenset({"node run", "node start", "node status", "node stop", "node init", "node provision",
                        "node client provision", "node mailbox deny", "node mailbox revise",
                        "node observer revise", "node registrar revise"})
LEGACY_WATCHER_PATHS = frozenset({"watcher add", "watcher adjudicate", "watcher list"})

_ADDRESS_FLAGS = ["--alias", "--base", "--head-dir", "--http", "--name", "--no-tcp"]
PARENT_FLAGS = {
    ("node", "run"): sorted([*_ADDRESS_FLAGS, "--duration", "--expected-aid", "--node", "--ready-file", "--role",
                             "--startup-timeout", "--tcp", "--yes"]),
    ("node", "start"): sorted([*_ADDRESS_FLAGS, "--duration", "--expected-aid", "--node", "--ready-file", "--role",
                               "--startup-timeout", "--tcp", "--yes"]),
    ("node", "status"): ["--head-dir", "--startup-timeout"],
    ("node", "stop"): ["--generation", "--head-dir", "--startup-timeout", "--yes"],
    ("node", "init"): sorted([*_ADDRESS_FLAGS, "--enrollment-fd", "--role", "--tcp", "--yes"]),
    ("node", "provision"): ["--alias", "--base", "--capture-fd", "--expected-aid", "--head-dir", "--manifest-fd",
                            "--name", "--role", "--yes"],
    ("node", "client", "provision"): ["--alias", "--base", "--expected-aid", "--head-dir", "--manifest-fd", "--name",
                                      "--yes"],
}
# The input properties of run and start: the flags above, nothing for rotation.
RUN_PROPERTIES = ["alias", "base", "duration", "expected_aid", "head_dir", "http", "name", "no_tcp", "node",
                  "ready_file", "role", "startup_timeout", "tcp", "yes"]
ROLES = ["witness", "mailbox", "watcher", "registrar", "observer"]

# (bytes, SHA-256) of every node sidecar a watcher operator uses, at eed24e16.
PARENT_SIDECARS = {
    "node/run.spec.json": (23943, "2eb4dec21304a9bc62e6fb32bc028c6add92ebeff2bfe7929b2f329a791c3200"),
    "node/start.spec.json": (19284, "69b798ad67c28656c315b7e122d6250dd41c8eda5d807c283bfc9fd9d02a4533"),
    "node/status.spec.json": (3572, "d9221a5a6bb6664217fb4ba22a6735b4e204694cb142f7505d0f83b800c79e54"),
    "node/stop.spec.json": (3393, "4a33266249f89d73e21b49a6374a2fc3c3281d27ce43856354677dd822a0023b"),
    "node/init.spec.json": (17939, "2644895ad007858384bc90d41d3e63325c9e08c02c11c12560d742b63274277a"),
    "node/provision.spec.json": (17769, "847a83ab972de11c2412f714e61639c5e61dd9943b17e9fcf9c0bf9fd0dece67"),
    "node/client/provision.spec.json": (10156, "1a89d88083e8f78fe9411d45871ff83c1815a2719e09dfdf80224262644eab9a"),
}

# The complete packaged schema set at eed24e16: no new document for rotation.
PARENT_SCHEMA_NAMES = frozenset({
    "capabilities-v1.schema.json", "command-v1.schema.json", "envelope-v1.schema.json", "preview-v1.schema.json",
    "node-bulk-manifest-v1.schema.json", "node-bulk-result-v1.schema.json",
    "node-custody-manifest-v1.schema.json", "node-custody-result-v1.schema.json",
    *(f"node-{kind}-v{v}.schema.json" for kind in ("profile", "ready", "run-result") for v in range(1, 6)),
})
# (bytes, SHA-256) of the documents a watcher's profile, ready, stopped and
# offline custody use.
PARENT_WATCHER_SCHEMAS = {
    "node-profile-v3.schema.json": (1322, "744b979c2a9548cf634c4ec148e169659bea3bfa407fc2297ad545fff64c484a"),
    "node-ready-v3.schema.json": (1564, "0063b0f573f5fd23c86489dd0cf149e3c6aeca3324d4bc21eb5e5c556043df08"),
    "node-run-result-v3.schema.json": (785, "85a2d1e4a61ebdecfe8943e321e47758e4daadacd75b0d9e0fc77c3b5fc1d651"),
    "node-custody-manifest-v1.schema.json": (5935,
                                             "caca043497e4f5b7b3fbc3118a10cdbb0e6f3283877794c96b08edbcb5457c22"),
    "node-custody-result-v1.schema.json": (3078, "1654e062de664c65f68a2c041944218e48af4ec4a0988e3776452c13a96ed02e"),
}

# Words a rotation, migration or quarantine surface would carry.
ROTATION_WORDS = ("rotat", "migrat", "prepare", "epoch", "extra", "pin", "hold", "quarantin", "binding")


def _sha(path):
    data = Path(path).read_bytes()
    return len(data), hashlib.sha256(data).hexdigest()


def test_the_catalog_revision_and_command_count_are_the_parents():
    assert catalog.catalog_revision() == PARENT_CATALOG_REVISION
    assert len(catalog.public_paths()) == PARENT_COMMAND_COUNT


def test_no_node_or_watcher_command_was_added_and_none_is_rotation_shaped():
    paths = set(catalog.public_paths())
    assert {p for p in paths if p.split()[0] == "node"} == NODE_PATHS
    assert {p for p in paths if p.split()[0] == "watcher"} == LEGACY_WATCHER_PATHS
    for path in NODE_PATHS | LEGACY_WATCHER_PATHS:     # (legacy "migrate run/show" upgrade databases, not watchers)
        assert not any(word in path for word in ROTATION_WORDS), path


@pytest.mark.parametrize("path", sorted(PARENT_FLAGS), ids=" ".join)
def test_watcher_commands_keep_their_exact_public_flags(path):
    flags = sorted(catalog.public_flags(path))
    assert flags == PARENT_FLAGS[path]
    for flag in flags:
        assert not any(word in flag for word in ROTATION_WORDS), flag


@pytest.mark.parametrize("rel", sorted(PARENT_SIDECARS))
def test_the_node_sidecars_are_byte_identical_to_the_parent(rel):
    assert _sha(KERI_ROOT / "cli" / "commands" / rel) == PARENT_SIDECARS[rel]


def test_the_packaged_schema_set_is_unchanged_and_the_watcher_documents_are_frozen():
    folder = KERI_ROOT / "cli" / "common" / "schemas"
    assert {p.name for p in folder.glob("*.json")} == PARENT_SCHEMA_NAMES
    for name, frozen in PARENT_WATCHER_SCHEMAS.items():
        assert _sha(folder / name) == frozen, name


def test_the_watcher_stays_a_v3_role_and_no_role_is_added():
    assert node_options.BRANCH_ROLES == tuple(ROLES)
    assert node_options.EXPLICIT_ROLES == frozenset(ROLES[1:])
    assert node_options.UNSUPPORTED_ROLES == frozenset({"backer", "registry", "oobi", "query"})
    assert "watcher" not in node_options.NO_OOBI_ROLES          # the watcher still publishes its controller OOBI
    v3 = ("3", "node-profile-v3.schema.json", "urn:keri:kli:node-profile:3",
          PARENT_WATCHER_SCHEMAS["node-profile-v3.schema.json"][1])
    assert node_addressing.PROFILE_SCHEMAS["watcher"] == v3
    assert node_options.SCHEMAS["ready"][2] == ("node-ready-v3.schema.json", "urn:keri:kli:node-ready:3",
                                                PARENT_WATCHER_SCHEMAS["node-ready-v3.schema.json"][1])
    assert node_options.SCHEMAS["stopped"][2] == ("node-run-result-v3.schema.json", "urn:keri:kli:node-run-result:3",
                                                  PARENT_WATCHER_SCHEMAS["node-run-result-v3.schema.json"][1])
    assert len(node_options.SCHEMAS["ready"]) == len(node_options.SCHEMAS["stopped"]) == 5


@pytest.mark.parametrize("path", [("node", "run"), ("node", "start")], ids=" ".join)
def test_run_and_start_describe_the_same_roles_and_no_rotation_parameter(path):
    d = catalog.describe(path)
    schema = d["input_schema"]
    assert sorted(schema["properties"]) == RUN_PROPERTIES and schema["required"] == ["expected_aid"]
    assert schema["properties"]["role"]["enum"] == ROLES
    assert [p["name"] for p in d["parameters"]] == ["node", "head_dir", "name", "base", "alias", "http", "tcp",
                                                     "no_tcp", "role", "expected_aid", "yes", "startup_timeout",
                                                     "duration", "ready_file"]
    assert d["exit_codes"] == [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 130]
    assert [alt["$id"] for alt in d["result_schema"]["anyOf"]] == \
        [f"urn:keri:kli:node-{'run-result' if path[1] == 'run' else 'ready'}:{v}" for v in range(1, 6)]


def test_the_cli_never_names_the_offline_rotation_operation():
    """prepareRotation is a library operation for a separately approved
    offline caller; no kli module, sidecar or schema reaches it."""
    hits = []
    for file in sorted((KERI_ROOT / "cli").rglob("*")):
        if file.suffix not in (".py", ".json") or "__pycache__" in file.parts:
            continue
        text = file.read_text(encoding="utf-8")
        for token in ("prepareRotation", "watchrotation"):
            if token in text:
                hits.append((str(file.relative_to(KERI_ROOT)), token))
    assert hits == []


# ---------------------------------------------------------------------------
# Recording stand-ins for the frozen service seams
# ---------------------------------------------------------------------------

RUN_KEYWORDS = {"role", "expected_aid", "authorized", "budget", "lock_timeout_s", "duration_s", "ready_name",
                "passcode", "select_root", "publish", "observe"}
START_KEYWORDS = {"role", "expected_aid", "authorized", "budget", "lock_timeout_s", "duration_s", "ready_name",
                  "passcode", "observe"}


def _obs(local="changed", stage="drain"):
    return Observation(local=local, network="complete", cleanup="complete", stage=stage, aid=None, sn=None,
                       said=None)


PRISTINE = Observation(local="unchanged", network="not-started", cleanup="complete", stage="bootstrap", aid=None,
                       sn=None, said=None)


def ready3(address, *, pid):
    return MappingProxyType({"schema_version": "3", "kind": "keri.node.ready", "role": "watcher", "pid": pid,
                             "generation": GEN, "aid": AID,
                             "ports": MappingProxyType({"http": address.http_port, "tcp": address.tcp_port}),
                             "oobis": (f"http://127.0.0.1:{address.http_port}/oobi/{AID}/controller",)})


STOPPED3 = MappingProxyType({"schema_version": "3", "kind": "keri.node.stopped", "role": "watcher",
                             "generation": GEN, "aid": AID, "reason": "duration-expired"})
READY3_JSON = {"schema_version": "3", "kind": "keri.node.ready", "role": "watcher", "generation": GEN, "aid": AID,
               "ports": {"http": 5651, "tcp": None}, "oobis": [f"http://127.0.0.1:5651/oobi/{AID}/controller"]}


class Seams:
    """run_node and start_node stand-ins. Each consumes the passcode once,
    as the real services do, and records its keywords."""

    def __init__(self):
        self.calls = []
        self.run = self.run_success
        self.start = lambda address, kw: ServiceOutcome(value=ready3(address, pid=CHILD_PID), failure=None,
                                                        observation=_obs(stage="handoff"))
        self.runtime = ModuleType(RUNTIME)
        self.runtime.run_node = self.run_node
        self.daemon = ModuleType(DAEMON)
        self.daemon.start_node = self.start_node
        self.daemon.node_status = self.daemon.stop_node = self.refuse

    @staticmethod
    def run_success(address, kw):
        kw["publish"](ready3(address, pid=os.getpid()))
        return ServiceOutcome(value=STOPPED3, failure=None, observation=_obs())

    def run_node(self, address, **kw):
        kw["secret_seen"] = kw["passcode"]()
        self.calls.append(("run", address, kw))
        return self.run(address, kw)

    def start_node(self, address, **kw):
        kw["secret_seen"] = kw["passcode"]()
        self.calls.append(("start", address, kw))
        return self.start(address, kw)

    def refuse(self, *pa, **kw):
        raise AssertionError("status and stop are not part of this module")


@pytest.fixture
def seams(monkeypatch):
    s = Seams()
    monkeypatch.setitem(sys.modules, RUNTIME, s.runtime)
    monkeypatch.setitem(sys.modules, DAEMON, s.daemon)
    return s


@pytest.fixture
def clean_env(monkeypatch):
    for name in list(os.environ):
        if name.startswith("KLI_"):
            monkeypatch.delenv(name)


@pytest.fixture
def spies(monkeypatch):
    seen = []
    real_resolve, real_read = node_options.resolve_address, node_options.read_passcode

    def resolve(request):
        seen.append("resolve")
        return real_resolve(request)

    def read(flags, budget):
        seen.append("read")
        return real_read(flags, budget)
    monkeypatch.setattr(node_options, "resolve_address", resolve)
    monkeypatch.setattr(node_options, "read_passcode", read)
    return seen


def main(capsys, *argv):
    code = kli.main(list(argv))
    out, err = capsys.readouterr()
    return code, out, err


def with_secret(capsys, *argv):
    r, w = os.pipe()
    os.write(w, (SECRET + "\n").encode())
    os.close(w)
    try:
        return main(capsys, *argv, "--passcode-fd", str(r))
    finally:
        os.close(r)


def records(out):
    return [json.loads(line) for line in out.splitlines()]


# ---------------------------------------------------------------------------
# Unchanged options, defaults and seams
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("verb", ["run", "start"])
def test_a_watcher_reaches_its_seam_with_the_parents_keywords_and_defaults(seams, clean_env, capsys, verb):
    from keri.cli.services.node_planning import NodeAddress
    code, out, err = with_secret(capsys, "--output", "json", *VERBS[verb])
    assert code == 0 and err == "", (out, err)
    [(kind, address, kw)] = seams.calls
    assert kind == verb and type(address) is NodeAddress
    assert set(kw) == (RUN_KEYWORDS if verb == "run" else START_KEYWORDS) | {"secret_seen"}
    assert (address.head_dir, address.name, address.base, address.alias, address.http_port, address.tcp_port) == \
        ("/srv/nodes/watch", "watch", "east", "eye", 5651, None)
    assert (kw["role"], kw["expected_aid"], kw["authorized"], kw["lock_timeout_s"], kw["duration_s"],
            kw["ready_name"], kw["secret_seen"]) == ("watcher", AID, True, None, None, None, SECRET)
    budget = kw["budget"]
    assert budget.deadline - budget.started == pytest.approx(30.0)          # --startup-timeout default
    assert SECRET not in out


ROTATION_FLAGS = [("--rotate",), ("--prepare-rotation",), ("--migrate",), ("--binding-version", "2"),
                  ("--binding-version=2",), ("--epoch", "f" * 32), ("--extra-pin", "BAid:6104"), ("--pin", "6104"),
                  ("--hold",), ("--release-hold",), ("--quarantine",), ("--adjudicate",), ("--subjects", "-"),
                  ("--daemon",), ("--foreground",), ("--controller", AID)]


@pytest.mark.parametrize("extra", ROTATION_FLAGS, ids=lambda e: e[0])
@pytest.mark.parametrize("verb", ["run", "start"])
def test_rotation_shaped_options_are_unrecognized_before_any_secret_or_service(seams, clean_env, spies, monkeypatch,
                                                                              capsys, verb, extra):
    module = f"keri.cli.commands.node.{verb}"
    monkeypatch.delitem(sys.modules, module, raising=False)
    code, out, err = main(capsys, "--output", "json", *VERBS[verb], "--passcode-fd", "9", *extra)
    [rec] = records(out)
    assert code == 2 and err == "" and rec["error"]["code"] == "UNRECOGNIZED_ARGUMENT"
    assert seams.calls == [] and spies == [] and module not in sys.modules


@pytest.mark.parametrize("path", [("node", "rotate"), ("node", "watcher"), ("node", "watcher", "rotate"),
                                  ("node", "prepare-rotation"), ("node", "migrate"), ("node", "hold"),
                                  ("node", "release"), ("watcher", "rotate"), ("watcher", "hold")], ids=" ".join)
def test_rotation_shaped_commands_do_not_exist(seams, clean_env, capsys, path):
    code, out, err = main(capsys, "--output", "json", *path)
    [rec] = records(out)
    assert code == 2 and err == "" and rec["error"]["code"] == "UNKNOWN_COMMAND" and seams.calls == []


@pytest.mark.parametrize("role", ["watcher-v2", "watcher2", "rotation", "Watcher", "hold"])
@pytest.mark.parametrize("verb", ["run", "start"])
def test_rotation_shaped_roles_are_invalid_before_secrets(seams, clean_env, spies, capsys, verb, role):
    argv = list(VERBS[verb])
    argv[argv.index("watcher")] = role
    code, out, err = main(capsys, "--output", "json", *argv, "--passcode-fd", "9")
    [rec] = records(out)
    assert code == 2 and rec["error"]["code"] == "INVALID_ARGUMENT" and seams.calls == [] and spies == []


def _private_dir():
    """A fresh directory whose every ancestor is owned by root or this user
    and writable by neither group nor others, as node_addressing requires of
    a profile (the same rule as tests/cli/commands/test_node_run.py)."""
    candidates = []
    if sys.platform == "darwin":
        res = subprocess.run(["/usr/bin/getconf", "DARWIN_USER_TEMP_DIR"], capture_output=True, text=True)
        candidates.append(res.stdout.strip())
    candidates.append(os.environ.get("XDG_RUNTIME_DIR", ""))
    for candidate in filter(None, candidates):
        real = os.path.realpath(candidate)
        current, ok = "/", True
        for part in [""] + real.strip("/").split("/"):
            current = os.path.join(current, part) if part else "/"
            st = os.lstat(current)
            ok = ok and stat.S_ISDIR(st.st_mode) and st.st_uid in (0, os.geteuid()) \
                and not st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
        if ok:
            path = tempfile.mkdtemp(prefix="kli-w143-", dir=real)
            os.chmod(path, 0o700)
            return path
    pytest.fail("no canonical private test parent is available")


@pytest.fixture
def profile_dir():
    path = _private_dir()
    yield path
    shutil.rmtree(path, ignore_errors=True)


PROFILE_V3 = {"schema_version": "3", "kind": "keri.node.profile", "role": "watcher", "head_dir": "/srv/nodes/watch",
              "name": "watch", "base": "east", "alias": "eye", "http_port": 5651, "tcp_port": None}


@pytest.mark.parametrize("doc", [
    {**PROFILE_V3, "binding_version": "2"}, {**PROFILE_V3, "epoch": GEN},
    {**PROFILE_V3, "extra": [{"aid": AID, "port": 6104}]}, {**PROFILE_V3, "subjects": []},
    {**PROFILE_V3, "schema_version": "6"}, {**PROFILE_V3, "role": "watcher-v2"},
], ids=["binding-version", "epoch", "extra-pins", "subjects", "version-6", "role"])
@pytest.mark.parametrize("verb", ["run", "start"])
def test_a_profile_carrying_rotation_fields_is_refused_before_secrets(seams, clean_env, spies, profile_dir, capsys,
                                                                     verb, doc):
    prof = os.path.join(profile_dir, "watch.json")
    with open(prof, "w") as f:
        json.dump(doc, f)
    os.chmod(prof, 0o600)
    code, out, err = main(capsys, "--output", "json", "node", verb, "--role", "watcher", "--node", prof,
                          "--expected-aid", AID, "--yes", "--passcode-fd", "9")
    [rec] = records(out)
    assert code == 2 and rec["error"]["code"] == "INVALID_ARGUMENT" and spies == ["resolve"] and seams.calls == []
    assert prof not in out


def test_the_plain_v3_profile_still_selects_the_watcher(seams, clean_env, profile_dir, capsys):
    prof = os.path.join(profile_dir, "watch.json")
    with open(prof, "w") as f:
        json.dump(PROFILE_V3, f)
    os.chmod(prof, 0o600)
    code, out, err = with_secret(capsys, "--output", "json", "node", "run", "--role", "watcher", "--node", prof,
                                 "--expected-aid", AID, "--yes")
    assert code == 0 and err == "" and records(out)[0]["data"] == dict(STOPPED3)


# ---------------------------------------------------------------------------
# Unchanged v3 documents
# ---------------------------------------------------------------------------

def test_a_watcher_run_renders_the_v3_ready_and_stopped_exactly(seams, clean_env, capsys):
    code, out, err = with_secret(capsys, "--output", "ndjson", *WATCH_RUN)
    assert code == 0 and err == ""
    ready, stopped = records(out)
    assert (ready["meta"]["record_type"], stopped["meta"]["record_type"]) == ("item", "result")
    assert ready["data"] == {**READY3_JSON, "pid": os.getpid()} and stopped["data"] == dict(STOPPED3)
    code, out, err = with_secret(capsys, *WATCH_RUN)
    assert code == 0 and err == ""
    assert out.splitlines() == [f"watcher ready: aid {AID} http 5651 tcp disabled oobi "
                                f"http://127.0.0.1:5651/oobi/{AID}/controller generation {GEN}",
                                f"watcher stopped: duration expired, generation {GEN}"]


def test_a_watcher_start_renders_the_v3_ready_exactly(seams, clean_env, capsys):
    code, out, err = with_secret(capsys, "--output", "json", *WATCH_START)
    assert code == 0 and err == ""
    [rec] = records(out)
    assert rec["ok"] is True and rec["data"] == {**READY3_JSON, "pid": CHILD_PID}
    code, out, err = with_secret(capsys, *WATCH_START)
    assert code == 0 and err == ""
    assert out == (f"watcher started: aid {AID} pid {CHILD_PID} http 5651 tcp disabled "
                   f"oobi http://127.0.0.1:5651/oobi/{AID}/controller generation {GEN}\n")


ROTATION_STATE = {"binding-version": {"binding_version": "2"}, "epoch": {"epoch": GEN},
                  "holds": {"holds": []}, "subjects": {"subjects": []}, "extra": {"extra": []},
                  "controller": {"controller": AID}, "rotation": {"rotation": "prepared"}}


@pytest.mark.parametrize("field", sorted(ROTATION_STATE))
def test_a_run_ready_carrying_rotation_state_is_refused_before_any_item(seams, clean_env, capsys, field):
    refused = []

    def publish_extra(address, kw):
        try:
            kw["publish"]({**ready3(address, pid=os.getpid()), **ROTATION_STATE[field]})
        except Exception as error:                      # noqa: BLE001 - the service sees the refusal
            refused.append(type(error).__name__)
        return ServiceOutcome(value=STOPPED3, failure=None, observation=_obs())
    seams.run = publish_extra
    code, out, err = with_secret(capsys, "--output", "ndjson", *WATCH_RUN)
    [rec] = records(out)
    assert refused == ["KliError"] and code == 1
    assert rec["meta"]["record_type"] == "result" and rec["data"] is None
    assert rec["error"]["code"] == "INTERNAL_ERROR"


@pytest.mark.parametrize("field", sorted(ROTATION_STATE))
def test_a_start_ready_carrying_rotation_state_is_internal(seams, clean_env, capsys, field):
    seams.start = lambda address, kw: ServiceOutcome(
        value={**ready3(address, pid=CHILD_PID), **ROTATION_STATE[field]}, failure=None,
        observation=_obs(stage="handoff"))
    code, out, err = with_secret(capsys, "--output", "json", *WATCH_START)
    [rec] = records(out)
    assert code == 1 and rec["ok"] is False and rec["data"] is None and rec["error"]["code"] == "INTERNAL_ERROR"


@pytest.mark.parametrize("value", [
    {**STOPPED3, "reason": "hold"}, {**STOPPED3, "reason": "quarantine"}, {**STOPPED3, "reason": "conflict"},
    {**STOPPED3, "reason": "rotation-prepared"}, {**STOPPED3, "reason": "migrated"},
    {**STOPPED3, "binding_version": "2"}, {**STOPPED3, "schema_version": "6"},
], ids=["hold", "quarantine", "conflict", "rotation-prepared", "migrated", "binding-version", "version-6"])
def test_a_stopped_result_carrying_rotation_state_is_internal(seams, clean_env, capsys, value):
    def stopped(address, kw):
        kw["publish"](ready3(address, pid=os.getpid()))
        return ServiceOutcome(value=value, failure=None, observation=_obs())
    seams.run = stopped
    code, out, err = with_secret(capsys, "--output", "ndjson", *WATCH_RUN)
    recs = records(out)
    assert code == 1 and [r["meta"]["record_type"] for r in recs] == ["item", "result"]
    assert recs[1]["data"] is None and recs[1]["error"]["code"] == "INTERNAL_ERROR"


# ---------------------------------------------------------------------------
# Unchanged error rendering
# ---------------------------------------------------------------------------

FIXED = {"INVALID_STATE": ("conflict", 5, "the existing state does not allow this operation"),
         "KEYSTORE_AUTH_FAILED": ("auth", 4, "the keystore could not be opened with the supplied passcode")}
KINDS = {"INVALID_STATE": "invalid_state", "KEYSTORE_AUTH_FAILED": "authentication"}


@pytest.mark.parametrize("code", sorted(FIXED))
@pytest.mark.parametrize("verb", ["run", "start"])
def test_a_watcher_refusal_renders_through_the_unchanged_catalog(seams, clean_env, capsys, verb, code):
    """A held, quarantined or unreadable root refuses a start as it did
    before, with INVALID_STATE; a wrong passcode stays KEYSTORE_AUTH_FAILED."""
    category, exit_code, message = FIXED[code]

    def refuse(address, kw):
        return ServiceOutcome(value=None, failure=ServiceFailure(kind=KINDS[code], code=code), observation=PRISTINE)
    setattr(seams, verb, refuse)
    got, out, err = with_secret(capsys, "--output", "json", *VERBS[verb])
    [rec] = records(out)
    assert got == exit_code and err == "" and rec["ok"] is False and rec["data"] is None
    assert rec["meta"]["exit_code"] == exit_code
    assert {k: rec["error"][k] for k in ("code", "category", "message", "retryable")} == \
        {"code": code, "category": category, "message": message, "retryable": False}
    assert rec["error"]["details"] == {"argument": None, "did_you_mean": [], "resource_type": None}
    assert rec["error"]["partial_state"] == {"local": "unchanged", "network": "not-started", "cleanup": "complete",
                                             "stage": "bootstrap", "aid": None, "sn": None, "said": None}
    got, out, err = with_secret(capsys, *VERBS[verb])
    assert got == exit_code and out == "" and err == f"kli: error [{code}]: {message}\n"
    assert SECRET not in out + err


ROTATION_CODES = ["HOLD", "SUBJECT_HELD", "HELD", "QUARANTINED", "ROTATION_PENDING", "ROTATION_HOLD",
                  "MIGRATION_REQUIRED", "BINDING_VERSION_UNSUPPORTED", "CONFLICT", "WATCH_CONFLICT"]


def test_no_hold_quarantine_or_rotation_code_has_a_public_message():
    generic = errors.public_message("INTERNAL_ERROR")
    for code in ROTATION_CODES:
        assert errors.public_message(code) == generic, code
    assert errors.public_message("INVALID_STATE") == FIXED["INVALID_STATE"][2]


@pytest.mark.parametrize("code", ["SUBJECT_HELD", "ROTATION_PENDING"])
def test_a_service_code_without_a_template_never_gains_a_message(seams, clean_env, capsys, code):
    def refuse(address, kw):
        return ServiceOutcome(value=None, failure=ServiceFailure(kind="invalid_state", code=code),
                              observation=PRISTINE)
    seams.run = refuse
    got, out, err = with_secret(capsys, "--output", "json", *WATCH_RUN)
    [rec] = records(out)
    assert got == 5 and rec["error"]["message"] == errors.public_message("INTERNAL_ERROR")


# ---------------------------------------------------------------------------
# The controller's reading of hold (503) and conflict (409), unchanged
# ---------------------------------------------------------------------------

C = "BCcontrollerXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX"
W = "BWwatcherXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX"
O = "EOsubjectXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX"
ADD = "EAaddXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX"


class OneShot:
    """A loopback HTTP double: accepts one connection, reads one request
    with its Content-Length body, then answers one fixed head with an empty
    body (or closes with no answer when head is None)."""

    def __init__(self, head):
        self.head = head
        self.received = b""
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.listener.settimeout(10)
        self.port = self.listener.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        try:
            conn, _ = self.listener.accept()
        except OSError:
            return
        with conn:
            conn.settimeout(10)
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                data += chunk
            head, _, body = data.partition(b"\r\n\r\n")
            m = re.search(rb"(?im)^content-length:\s*(\d+)\s*$", head)
            while m and len(body) < int(m.group(1)):
                chunk = conn.recv(4096)
                if not chunk:
                    break
                body += chunk
            self.received = head + b"\r\n\r\n" + body
            if self.head is not None:
                conn.sendall(self.head + b"\r\nContent-Length: 0\r\n\r\n")

    def close(self):
        self.listener.close()
        self.thread.join(timeout=10)


def _state_round(head):
    """One state exchange of the unchanged client against the double, as
    requestState's doer performs it after dispatch. Returns (result, the
    exchange, diagnostics, the request the double received)."""
    server = OneShot(head)
    key = (C, W, O)
    reports = []
    body = b'{"v":"KERI20JSON"}'
    request = (b"POST / HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nContent-Type: application/cesr\r\n"
               b"Content-Length: %d\r\n\r\n%s" % (server.port, len(body), body))
    doer = object.__new__(watchclient._StateDoer)          # the doer's state after _dispatch, minus a store
    doer.c, doer.w, doer.o = key
    doer.result, doer.addSaid, doer.query, doer.port = None, ADD, None, server.port
    doer.diagnostic = reports.append
    doer.deadline = time.monotonic() + watchclient.RoundTime
    doer.exchange = watchclient._Exchange(port=server.port, request=request, expect=200, deadline=doer.deadline)
    assert key not in watchclient._rounds
    watchclient._rounds[key] = doer
    try:
        limit = time.monotonic() + 10
        while doer.result is None and time.monotonic() < limit:
            doer.recur(0.0)
            time.sleep(0.002)
    finally:
        watchclient._rounds.pop(key, None)
        doer.close()
        server.close()
    assert doer.result is not None and key not in watchclient._rounds
    assert watchclient.consume(doer.result) is True           # issued once, then gone
    return doer.result, doer.exchange, reports, server.received


@pytest.mark.parametrize("head,status,code", [
    (b"HTTP/1.1 503 Service Unavailable", "unavailable", 503),   # no observation, W1 pause, hold or quarantine
    (b"HTTP/1.1 409 Conflict", "conflict", 409),                 # latched conflict:O
    (b"HTTP/1.1 403 Forbidden", "denied", 403),
    (None, "unavailable", None),                                 # closed without an answer
], ids=["503-hold", "409-conflict", "403-denied", "no-answer"])
def test_the_client_reads_503_as_unavailable_and_409_as_conflict(head, status, code):
    result, exchange, reports, received = _state_round(head)
    assert received.startswith(b"POST / HTTP/1.1\r\n") and received.endswith(b'{"v":"KERI20JSON"}')
    assert exchange.state == "failed" and exchange.code == code
    assert (result.controller, result.watcher, result.watched, result.add_said) == (C, W, O, ADD)
    assert result.status == status and result.frame == b""
    assert reports == [f"watcher.client.state.{status}"]


def test_the_client_status_vocabulary_is_unchanged():
    assert watchclient.StateResult._fields == ("controller", "watcher", "watched", "add_said", "query_said",
                                              "deadline", "frame", "status")
    assert watchclient.SetWatchResult._fields == ("controller", "watcher", "watched", "said", "enabled", "status")


# ---------------------------------------------------------------------------
# The guide names only real commands and flags
# ---------------------------------------------------------------------------

GLOBAL_FLAGS = {"--output", "--passcode-fd", "--passcode-file"}


def _guide_invocations():
    text = GUIDE.read_text(encoding="utf-8")
    found = []
    for block in re.findall(r"```sh\n(.*?)```", text, flags=re.S):
        joined = block.replace("\\\n", " ")
        found += [line.strip() for line in joined.splitlines() if line.strip().startswith("kli ")]
    found += re.findall(r"`(kli [^`]+)`", text)
    return found


def test_every_kli_invocation_in_the_watcher_guide_names_a_real_command_and_real_flags():
    paths = set(catalog.public_paths())
    invocations = _guide_invocations()
    assert len(invocations) >= 8
    for line in invocations:
        words = line.split()[1:]
        path = None
        for n in range(len(words), 0, -1):
            if " ".join(words[:n]) in paths:
                path = tuple(words[:n])
                break
        assert path is not None, line
        flags = {w for w in words[len(path):] if w.startswith("--")}
        assert flags <= set(catalog.public_flags(path)) | GLOBAL_FLAGS, (line, flags)


def test_the_watcher_guide_states_the_rotation_boundaries():
    text = GUIDE.read_text(encoding="utf-8")
    for phrase in ("prepareRotation(*, db, priorBinding, subjects, budget)", "hold:", "503", "409",
                   "no kli command", "never migrates", "`extra`", "recovery", "precedence", "incomplete",
                   "unavailable", "conflict"):
        assert phrase in text, phrase


# ---------------------------------------------------------------------------
# Real processes: a private HOME, one record, nothing written
# ---------------------------------------------------------------------------

_CHILD = "import sys\nfrom keri.cli.kli import main\nsys.exit(main(sys.argv[1:]))\n"


def _kli(tmp_path, *argv):
    home, tmp = tmp_path / "home", tmp_path / "tmp"
    home.mkdir(mode=0o700, exist_ok=True)
    tmp.mkdir(mode=0o700, exist_ok=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith("KLI_")}
    env.update({"HOME": str(home), "TMPDIR": str(tmp), "NO_COLOR": "1", "PYTHONNOUSERSITE": "1",
                # the keri under test, whichever interpreter runs this suite; -P keeps cwd off sys.path
                "PYTHONPATH": str(KERI_ROOT.parent)})
    res = subprocess.run([sys.executable, "-P", "-c", _CHILD, *argv], capture_output=True, text=True, env=env,
                         cwd=str(tmp_path), stdin=subprocess.DEVNULL, timeout=120)
    assert list(home.iterdir()) == [], "a refused command wrote under HOME"
    return res


@pytest.mark.parametrize("argv,code", [
    ((*WATCH_RUN, "--passcode-fd", "9", "--prepare-rotation"), "UNRECOGNIZED_ARGUMENT"),
    ((*WATCH_START, "--passcode-fd", "9", "--binding-version", "2"), "UNRECOGNIZED_ARGUMENT"),
    (("node", "rotate", "--head-dir", "/srv/nodes/watch"), "UNKNOWN_COMMAND"),
    (("node", "watcher", "rotate"), "UNKNOWN_COMMAND"),
    (("node", "run", "--role", "watcher-v2", *WATCH_ADDR, "--expected-aid", AID, "--yes", "--passcode-fd", "9"),
     "INVALID_ARGUMENT"),
], ids=["run-prepare-rotation", "start-binding-version", "node-rotate", "node-watcher-rotate", "role-v2"])
def test_a_real_kli_process_refuses_rotation_shapes_with_one_clean_record(tmp_path, argv, code):
    res = _kli(tmp_path, "--output", "json", *argv)
    [rec] = records(res.stdout)
    assert res.returncode == 2 and res.stderr == "" and rec["ok"] is False and rec["error"]["code"] == code


def test_a_real_kli_process_describes_run_and_start_unchanged(tmp_path):
    for verb in ("run", "start"):
        res = _kli(tmp_path, "schema", "node", verb, "--output", "json")
        assert res.returncode == 0 and res.stderr == "", res.stderr[-800:]
        data = json.loads(res.stdout)["data"]
        assert data["path"] == ["node", verb]
        assert sorted(data["input_schema"]["properties"]) == RUN_PROPERTIES
        assert data["input_schema"]["properties"]["role"]["enum"] == ROLES
    res = _kli(tmp_path, "capabilities", "--output", "json")
    assert res.returncode == 0 and res.stderr == ""
    caps = json.loads(res.stdout)["data"]
    assert caps["catalog_revision"] == PARENT_CATALOG_REVISION
    listed = {" ".join(d["path"]) for d in caps["commands"]}
    assert {p for p in listed if p.split()[0] == "node"} == NODE_PATHS
