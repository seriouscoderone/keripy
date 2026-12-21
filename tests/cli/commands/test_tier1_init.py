# -*- encoding: utf-8 -*-
"""
W-60 (W-58 D-INIT-FRESH-PATH, B2, B5, W-18 P2-D2): ``kli init`` on its
upgraded path, against real disposable stores and the real CLI.

Every store head is under pytest's tmp_path: in-process runs patch every
store class's HeadDirPath/AltHeadDirPath before the first construction;
subprocess runs redirect HOME before import (AltHeadDirPath binds at
import) and patch HeadDirPath in a two-line prelude. Network goals use a
local stdlib HTTP server on 127.0.0.1. Secrets are throwaway test values
and are never printed by the tests.
"""
import hashlib
import json
import os
import signal
import stat
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from keri.app import configing, keeping, notifying, storing
from keri.cli.services import lifecycle
from keri.db import basing
from keri.vdr import eventing as veventing

STORE_CLASSES = (keeping.Keeper, basing.Baser, veventing.Reger, configing.Configer, notifying.Noter,
                 storing.Mailboxer)
PATH = ("init",)
PASSCODE = "DoB26Fj4x9LboAFWJra17O"           # throwaway test value
WRONG = "XoB26Fj4x9LboAFWJra17O"              # differs inside the first 21 characters
CANARY = "CanaryCanaryCanaryCanary0123"       # never a valid credential; must never be echoed
ROLES = ("ks", "db", "reg")
DT = "2026-01-01T00:00:00.000000+00:00"


# ---------------------------------------------------------------------------
# Fixtures and helpers
# ---------------------------------------------------------------------------

class Heads:
    def __init__(self, root):
        self.root = os.path.realpath(str(root))
        self.primary = os.path.join(self.root, "primary")
        self.alt = os.path.join(self.root, "alt")
        self.home = os.path.join(self.root, "home")

    def store(self, role, name, *, alt=False, base=""):
        if alt:
            return os.path.join(self.alt, ".keri", role, *((base,) if base else ()), name)
        return os.path.join(self.primary, "keri", role, *((base,) if base else ()), name)

    def cf(self, name):
        return os.path.join(self.primary, "keri", "cf", name + ".json")

    def present(self, name, **kwa):
        return {role: os.path.isfile(os.path.join(self.store(role, name, **kwa), "data.mdb")) for role in ROLES}


@pytest.fixture
def heads(tmp_path, monkeypatch):
    for key in [k for k in os.environ if k.startswith("KLI_")] + ["DEBUG_KLI", "CLICOLOR_FORCE", "CLICOLOR"]:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("NO_COLOR", "1")
    h = Heads(tmp_path)
    os.makedirs(h.primary)                    # an installed store root: exact targets need their head
    os.makedirs(h.alt)
    for klas in STORE_CLASSES:
        monkeypatch.setattr(klas, "HeadDirPath", h.primary)
        monkeypatch.setattr(klas, "AltHeadDirPath", h.alt)
    return h


@pytest.fixture
def cli(heads, monkeypatch, capsys):
    """kli.main in-process under the patched heads with a non-TTY stdin."""
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)

    def run(*argv):
        from keri.cli import kli
        capsys.readouterr()
        rc = kli.main(list(argv))
        out, err = capsys.readouterr()
        return rc, out, err
    return run


def envelope(out):
    """The single terminal JSON record, checked against the frozen envelope
    schema and, on success, the init sidecar's closed result schema."""
    from jsonschema import Draft202012Validator
    from keri.cli.common import catalog
    lines = out.splitlines()
    assert len(lines) == 1, out
    rec = json.loads(lines[0])
    catalog.validate_against("urn:keri:kli:envelope:1", rec)
    if rec["ok"]:
        Draft202012Validator(catalog.describe(PATH)["result_schema"],
                             registry=catalog.registry()).validate(rec["data"])
    return rec


def secret_file(tmp_path, value, name="pc"):
    path = tmp_path / name
    path.write_text(value + "\n")
    os.chmod(path, 0o600)
    return str(path)


def digests(*dirs):
    """Every file below dirs with the sha256 of each data.mdb (lock.mdb is
    LMDB's reader table, so only its presence is kept)."""
    out = {}
    for top in dirs:
        for dirpath, _, filenames in os.walk(top):
            for fn in filenames:
                path = os.path.join(dirpath, fn)
                digest = None
                if fn != "lock.mdb":
                    with open(path, "rb") as f:
                        digest = hashlib.sha256(f.read()).hexdigest()
                out[path] = digest
    return out


def tree(top):
    return sorted(os.path.relpath(os.path.join(d, n), top) for d, ds, fs in os.walk(top) for n in ds + fs)


def write_config(heads, name, conf):
    path = heads.cf(name)
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    with open(path, "w") as f:
        json.dump(conf, f)
    os.chmod(path, 0o600)
    return path


def seed_pair(raw=b"0123456789abcdef", passcode=None):
    """A real matched (seed, aeid): from raw salt material, or Habery's own
    derivation of a passcode (Salt_128 + 'A' + first 21, tier None)."""
    from keri.core.coring import MtrDex
    from keri.core.signing import Salter
    salter = Salter(qb64=MtrDex.Salt_128 + "A" + passcode[:21]) if passcode else Salter(raw=raw)
    signer = salter.signer(transferable=False, tier=None, temp=False)
    return signer.qb64, signer.verfer.qb64


def open_habery(name, bran=None):
    from keri.app import habbing
    return habbing.Habery(name=name, base="", temp=False, bran=bran, free=True)


SUB_PRELUDE = (
    "import os, sys\n"
    "from keri.app import configing, keeping, notifying, storing\n"
    "from keri.db import basing\n"
    "from keri.vdr import eventing\n"
    "for k in (keeping.Keeper, basing.Baser, eventing.Reger, configing.Configer, notifying.Noter, storing.Mailboxer):\n"
    "    k.HeadDirPath = os.environ['W60_PRIMARY']\n"
    "from keri.cli import kli\n"
    "sys.exit(kli.main(sys.argv[1:]))\n"
)


def sub_env(heads, **extra):
    env = {k: v for k, v in os.environ.items() if not k.startswith("KLI_") and k not in ("DEBUG_KLI",)}
    env.update(HOME=heads.home, W60_PRIMARY=heads.primary, NO_COLOR="1")
    env.setdefault("DYLD_FALLBACK_LIBRARY_PATH", "/opt/homebrew/lib")
    env.update(extra)
    os.makedirs(heads.home, exist_ok=True)
    return env


def sub(heads, *argv, env=None, timeout=120):
    r = subprocess.run([sys.executable, "-c", SUB_PRELUDE, *argv], capture_output=True, text=True,
                       cwd=heads.root, env=env or sub_env(heads), stdin=subprocess.DEVNULL, timeout=timeout)
    return r.returncode, r.stdout, r.stderr


@pytest.fixture(scope="session")
def kel():
    """One real controller KEL (prefix, CESR bytes) for an OOBI server,
    built before any test patches a head."""
    from keri.app import habbing
    with habbing.openHby(name="w60-srv", temp=True) as hby:
        hab = hby.makeHab(name="w60-srv")
        return hab.pre, bytes(hab.replay())


@pytest.fixture
def server(kel):
    """127.0.0.1 OOBI server: /oobi/<pre>/controller serves the KEL;
    /.well-known/keri/oobi/<pre> answers 200; a path or query with zzfailzz answers 500;
    everything else 404. Records each path requested."""
    pre, body = kel
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.path.split("?")[0])
            if "zzfailzz" in self.path:
                self.send_response(500)
                self.send_header("Content-Length", "0")
                self.end_headers()
            elif self.path.startswith(f"/oobi/{pre}/controller"):
                self.send_response(200)
                self.send_header("Content-Type", "application/cesr")
                self.send_header("KERI-AID", pre)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path.startswith(f"/.well-known/keri/oobi/{pre}"):
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()
            else:
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    srv.urls = {
        "good": f"{base}/oobi/{pre}/controller",
        "fail": f"{base}/oobi/{pre}/agent/zzfailzz",
        "unprocessable": f"{base}/neither/{pre}",
        "missing": f"{base}/oobi/{pre}/witness",
        "wk": f"{base}/.well-known/keri/oobi/{pre}",
        "wkfail": f"{base}/.well-known/keri/oobi/{pre}?name=zzfailzz",
    }
    srv.pre = pre
    srv.seen = seen
    yield srv
    srv.shutdown()
    srv.server_close()


# ---------------------------------------------------------------------------
# T1: human script, direct handler, closed result schema, one terminal record
# ---------------------------------------------------------------------------

def test_human_fresh_unencrypted_prints_the_legacy_store_lines(cli, heads):
    rc, out, err = cli("init", "--name", "h1", "--nopasscode")
    assert rc == 0 and err == "", err
    assert out == (f"KERI Keystore created at: {heads.store('ks', 'h1')}\n"
                   f"KERI Database created at: {heads.store('db', 'h1')}\n"
                   f"KERI Credential Store created at: {heads.store('reg', 'h1')}\n")
    assert heads.present("h1") == {"ks": True, "db": True, "reg": True}
    rc, out, err = cli("init", "--name", "h1", "--nopasscode")     # existing unencrypted: opened, same lines
    assert rc == 0 and out.count("created at:") == 3 and err == ""


def test_json_success_is_one_record_with_the_closed_result_data(cli, heads, tmp_path):
    pc = secret_file(tmp_path, PASSCODE)
    rc, out, err = cli("--output", "json", "init", "--name", "j1", "--passcode-file", pc, "--yes")
    assert rc == 0, err
    rec = envelope(out)
    assert rec["data"] == {"name": "j1", "base": "", "temporary": False, "encrypted": True,
                           "stores": {"ks": "created", "db": "created", "reg": "created"},
                           "resolved": 0, "authenticated": 0}
    assert rec["meta"]["keystore"] == "j1" and PASSCODE not in out + err
    rc, out, err = cli("--output", "json", "init", "--name", "j1", "--passcode-file", pc, "--yes")
    assert rc == 0 and envelope(out)["data"]["stores"] == {"ks": "opened", "db": "opened", "reg": "opened"}


def test_ndjson_is_refused_before_any_effect(cli, heads):
    rc, out, err = cli("--output", "ndjson", "init", "--name", "nd", "--nopasscode", "--yes")
    assert rc == 2 and heads.present("nd") == {"ks": False, "db": False, "reg": False}


def test_refusal_is_one_terminal_record_with_no_data(cli, heads):
    rc, out, _ = cli("--output", "json", "init", "--name", "r1", "--nopasscode")
    rec = envelope(out)
    assert rc == 8 and rec["ok"] is False and rec["data"] is None
    assert rec["error"]["code"] == "CONFIRMATION_REQUIRED"
    assert rec["error"]["partial_state"]["local"] == "unchanged"
    assert heads.present("r1") == {"ks": False, "db": False, "reg": False}


def test_direct_parser_keeps_names_aliases_and_the_b2_boolean():
    import importlib
    mod = importlib.import_module("keri.cli.commands.init")
    args = mod.parser.parse_args(["--name", "x"])
    assert (args.temp, args.salt, args.configDir, args.configFile, args.nopasscode, args.aeid, args.seed,
            args.version) == (False, None, None, None, False, None, None, None)
    assert mod.parser.parse_args(["--name", "x", "-t", "TRUE"]).temp is True
    assert mod.parser.parse_args(["--name", "x", "--temp", "false"]).temp is False
    args = mod.parser.parse_args(["-n", "x", "-c", "d", "--config-file", "f", "-a", "A", "-e", "E", "-s", "S",
                                  "--version", "1.0"])
    assert (args.configDir, args.configFile, args.aeid, args.seed, args.salt) == ("d", "f", "A", "E", "S")
    assert (args.version.major, args.version.minor) == (1, 0)
    for bad in (["-t"], ["-t", "yes"], ["--temp", ""], ["-t", "1"]):
        with pytest.raises(SystemExit):
            mod.parser.parse_args(["--name", "x", *bad])
    from keri.cli.common import errors
    for control in (["--dry-run"], ["--yes"], ["--confirm-token", "v1.x"]):
        with pytest.raises(errors.KliError):
            mod.handler(mod.parser.parse_args(["--name", "x", *control]))
    assert isinstance(mod.handler(mod.parser.parse_args(["--name", "x"]))[0], mod.InitDoer)


def test_help_and_describe_are_inert(heads):
    code = ("import sys; from keri.cli import kli; rc = kli.main(['init', '--describe']);"
            "bad = [m for m in ('keri.cli.commands.init', 'keri.db.basing', 'keri.app.habbing', 'hio.base.doing')"
            " if m in sys.modules]; print('RC', rc, bad, file=sys.stderr)")
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=heads.root,
                       env=sub_env(heads), stdin=subprocess.DEVNULL, timeout=60)
    assert "RC 0 []" in r.stderr, r.stderr
    d = json.loads(r.stdout)
    assert d["path"] == ["init"] and d["status"] == "upgraded" and d["formats"] == ["human", "json"]
    assert d["item_schema"] is None and "OOBI queue" in d["summary"]
    rc, out, err = sub(heads, "init", "--help")
    assert rc == 0 and "--temp" in out and "--confirm-token" in out
    assert tree(heads.primary) == [] and not os.path.exists(os.path.join(heads.home, ".keri"))


def test_sidecar_and_parser_agree_on_flags_and_arity():
    import importlib
    from keri.cli.common import catalog
    mod = importlib.import_module("keri.cli.commands.init")
    spec = catalog.describe(PATH)
    actions = {opt: a for a in mod.parser._actions for opt in a.option_strings}
    for p in spec["parameters"]:
        if p["name"] in ("passcode",):
            continue                                       # the keystore parent's --passcode/-p
        for flag in p["flags"]:
            assert flag in actions, flag
            assert (actions[flag].nargs == 0) == (p["arity"] == "0"), flag
    assert set(spec["input_schema"]["properties"]) == {p["name"] for p in spec["parameters"]}
    for name in ("passcode", "salt", "seed"):
        assert spec["input_schema"]["properties"][name]["writeOnly"] is True
    assert spec["exit_codes"] == [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 130]


def test_service_has_no_reverse_imports_or_terminal_io():
    import ast
    import inspect
    tree_ = ast.parse(inspect.getsource(lifecycle))
    for node in ast.walk(tree_):
        if isinstance(node, ast.ImportFrom) and node.module:
            assert "commands" not in node.module and "argparse" not in node.module, node.module
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in ("print", "input"), node.lineno
    src = inspect.getsource(lifecycle)
    assert "getpass" not in src and "sys.exit" not in src


# ---------------------------------------------------------------------------
# T2: no unauthorized prompt or HIO; conflict precedence before effects
# ---------------------------------------------------------------------------

def test_closed_stdin_without_a_credential_is_input_required_before_any_store(cli, heads):
    rc, out, err = cli("init", "--name", "c1")
    assert rc == 8 and out == "" and "[INPUT_REQUIRED]" in err
    rc, out, _ = cli("--output", "json", "init", "--name", "c1", "--yes")
    assert rc == 8 and envelope(out)["error"]["code"] == "INPUT_REQUIRED"
    assert not any(heads.present("c1").values()) and not os.path.exists(heads.store("ks", "c1"))


@pytest.mark.parametrize("argv,argument", [
    (["--nopasscode", "--passcode", PASSCODE], "--nopasscode"),
    (["--seed", "SEED"], "--seed"),
    (["--nopasscode", "--aeid", "B" + "C" * 43], "--nopasscode"),
    (["--nopasscode", "--aeid", "B" + "C" * 43, "--seed", "A" + "B" * 43], "--nopasscode"),
    (["--aeid", "B" + "C" * 43, "--seed", "A" + "B" * 43, "--passcode", PASSCODE], "--seed"),
])
def test_credential_conflicts_precede_every_effect(cli, heads, argv, argument):
    rc, out, _ = cli("--output", "json", "init", "--name", "k1", *argv, "--yes")
    rec = envelope(out)
    assert rc == 2 and rec["error"]["details"]["argument"] == argument
    assert not any(heads.present("k1").values())


def test_matching_seed_pair_creates_without_any_prompt(cli, heads, monkeypatch):
    import importlib
    mod = importlib.import_module("keri.cli.commands.init")
    monkeypatch.setattr(mod, "_read_hidden", lambda *a, **k: (_ for _ in ()).throw(AssertionError("prompted")))
    seed, aeid = seed_pair()
    rc, out, err = cli("init", "--name", "s1", "--aeid", aeid, "--seed", seed)
    assert rc == 0 and out.count("created at:") == 3 and seed not in out + err
    from keri.cli.services import storage
    assert storage.read_aeid("s1") == aeid


# ---------------------------------------------------------------------------
# T3: deadline, cancel and injected failures
# ---------------------------------------------------------------------------

def test_pending_oobi_waits_for_the_deadline_with_stores_kept(cli, heads, server):
    write_config(heads, "d1", {"dt": DT, "iurls": [server.urls["missing"]]})
    rc, out, err = cli("--timeout", "2", "init", "--name", "d1", "--nopasscode")
    assert rc == 7 and "OPERATION_TIMEOUT" in err
    assert heads.present("d1") == {"ks": True, "db": True, "reg": True}
    assert server.urls["missing"] not in out + err


def test_sigint_during_the_network_phase_is_130_and_releases_the_lease(heads, server):
    write_config(heads, "i1", {"dt": DT, "iurls": [server.urls["missing"]]})
    proc = subprocess.Popen([sys.executable, "-c", SUB_PRELUDE, "--timeout", "60", "init", "--name", "i1",
                             "--nopasscode"], cwd=heads.root, env=sub_env(heads), stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        deadline = time.monotonic() + 60
        while not server.seen and time.monotonic() < deadline:
            time.sleep(0.1)
        assert server.seen, "the OOBI was never requested"
        proc.send_signal(signal.SIGINT)
        out, err = proc.communicate(timeout=60)
    finally:
        if proc.poll() is None:
            proc.kill()
    assert proc.returncode == 130, err
    assert heads.present("i1") == {"ks": True, "db": True, "reg": True}
    # the lease was released (not busy 6) and the interrupted key is still a selected pending goal (7)
    rc, out, err = sub(heads, "--lock-timeout", "2", "--timeout", "3", "init", "--name", "i1", "--nopasscode")
    assert rc == 7 and "OPERATION_TIMEOUT" in err, err


def test_injected_registry_open_failure_leaves_a_partial_store_that_is_not_repaired(cli, heads, monkeypatch):
    real = veventing.Reger.reopen

    def broken(self, *a, **kwa):
        if not kwa.get("readonly"):
            raise OSError("injected")
        return real(self, *a, **kwa)
    monkeypatch.setattr(veventing.Reger, "reopen", broken)
    rc, out, err = cli("--output", "json", "init", "--name", "p1", "--nopasscode", "--yes")
    rec = envelope(out)
    assert rc == 1 and rec["error"]["partial_state"]["local"] in ("unknown", "changed")
    monkeypatch.setattr(veventing.Reger, "reopen", real)
    assert heads.present("p1")["reg"] is False
    rc, out, _ = cli("--output", "json", "init", "--name", "p1", "--nopasscode", "--yes")
    assert rc == 5 and envelope(out)["error"]["category"] == "conflict"     # missing marker: no repair


def test_verification_failure_is_internal_and_the_lease_is_released(cli, heads, monkeypatch):
    def refuse(*a, **k):
        raise lifecycle._Refused("INIT_NOT_VERIFIED", local="changed")
    monkeypatch.setattr(lifecycle, "_verify_initialized", refuse)
    rc, out, _ = cli("--output", "json", "init", "--name", "v1", "--nopasscode", "--yes")
    assert rc == 1 and envelope(out)["error"]["code"] == "INIT_NOT_VERIFIED"
    monkeypatch.undo()
    for klas in STORE_CLASSES:
        monkeypatch.setattr(klas, "HeadDirPath", heads.primary)
        monkeypatch.setattr(klas, "AltHeadDirPath", heads.alt)
    rc, out, _ = cli("--output", "json", "--lock-timeout", "1", "init", "--name", "v1", "--nopasscode", "--yes")
    assert rc == 0 and envelope(out)["data"]["stores"]["ks"] == "opened"


# ---------------------------------------------------------------------------
# T4: preview immutability and stale confirmation
# ---------------------------------------------------------------------------

def test_fresh_preview_creates_no_target(cli, heads, tmp_path):
    pc = secret_file(tmp_path, PASSCODE)
    rc, out, err = cli("--output", "json", "init", "--name", "f1", "--passcode-file", pc, "--dry-run")
    assert rc == 10, err
    rec = envelope(out)
    plan = rec["data"]["plan"]
    assert plan["operation"] == "keystore.init" and rec["meta"]["dry_run"] is True
    assert plan["parameters"]["stores"] == {"ks": "create", "db": "create", "reg": "create"}
    assert plan["parameters"]["configuration"]["effect"] == "create"
    assert plan["prediction"]["precision"] == "intent-only"
    assert PASSCODE not in out + err
    for role in ROLES + ("cf",):
        assert not os.path.exists(os.path.join(heads.primary, "keri", role))
    rc, out, err = cli("init", "--name", "f1", "--passcode-file", pc, "--dry-run")
    assert rc == 10 and "confirm" in out.lower()


def test_existing_preview_changes_no_store_bytes(cli, heads, tmp_path):
    pc = secret_file(tmp_path, PASSCODE)
    assert cli("init", "--name", "e1", "--passcode-file", pc)[0] == 0
    before = digests(*(heads.store(r, "e1") for r in ROLES), os.path.dirname(heads.cf("e1")))
    rc, out, _ = cli("--output", "json", "init", "--name", "e1", "--passcode-file", pc, "--dry-run")
    assert rc == 10 and envelope(out)["data"]["plan"]["parameters"]["stores"] == \
        {"ks": "open", "db": "open", "reg": "open"}
    assert digests(*(heads.store(r, "e1") for r in ROLES), os.path.dirname(heads.cf("e1"))) == before


def test_token_approves_only_the_previewed_state(cli, heads, tmp_path):
    pc = secret_file(tmp_path, PASSCODE)
    rc, out, _ = cli("--output", "json", "init", "--name", "t1", "--passcode-file", pc, "--dry-run")
    token = envelope(out)["data"]["confirm_token"]
    write_config(heads, "t1", {})                           # the configuration target appeared
    rc, out, _ = cli("--output", "json", "init", "--name", "t1", "--passcode-file", pc, "--confirm-token", token)
    assert rc == 5 and envelope(out)["error"]["code"] == "STALE_CONFIRMATION"
    assert not any(heads.present("t1").values())
    rc, out, _ = cli("--output", "json", "init", "--name", "t1", "--passcode-file", pc, "--dry-run")
    token = envelope(out)["data"]["confirm_token"]
    rc, out, _ = cli("--output", "json", "init", "--name", "t1", "--passcode-file", pc, "--confirm-token", token)
    assert rc == 0 and envelope(out)["data"]["stores"]["ks"] == "created"


def test_token_is_stale_when_a_store_appears_after_preview(cli, heads, tmp_path):
    pc = secret_file(tmp_path, PASSCODE)
    rc, out, _ = cli("--output", "json", "init", "--name", "t2", "--passcode-file", pc, "--dry-run")
    token = envelope(out)["data"]["confirm_token"]
    assert cli("init", "--name", "t2", "--passcode-file", pc)[0] == 0
    rc, out, _ = cli("--output", "json", "init", "--name", "t2", "--passcode-file", pc, "--confirm-token", token)
    assert rc == 5 and envelope(out)["error"]["code"] == "STALE_CONFIRMATION"


def test_empty_or_conflicting_controls_are_usage_errors(cli, heads):
    assert cli("--output", "json", "init", "--name", "u1", "--nopasscode", "--confirm-token", "")[0] == 2
    assert cli("--output", "json", "init", "--name", "u1", "--nopasscode", "--dry-run", "--yes")[0] == 2
    assert not any(heads.present("u1").values())


# ---------------------------------------------------------------------------
# T5: secret canaries, H-10 and H-12
# ---------------------------------------------------------------------------

def test_passcode_sources_never_reach_any_output(cli, heads, tmp_path, monkeypatch):
    rc, out, err = cli("init", "--name", "s2", "--passcode", PASSCODE)
    assert rc == 0 and PASSCODE not in out + err and "warning" in err.lower()
    pc = secret_file(tmp_path, PASSCODE)
    rc, out, err = cli("--output", "json", "init", "--name", "s3", "--passcode-file", pc, "--yes")
    assert rc == 0 and PASSCODE not in out + err
    monkeypatch.setenv("KLI_KEYSTORE_PASSCODE", PASSCODE)
    rc, out, err = cli("--output", "json", "init", "--name", "s4", "--yes")
    assert rc == 0 and PASSCODE not in out + err
    monkeypatch.delenv("KLI_KEYSTORE_PASSCODE")
    r, w = os.pipe()
    os.write(w, (PASSCODE + "\n").encode())
    os.close(w)
    try:
        rc, out, err = cli("--output", "json", "init", "--name", "s5", "--passcode-fd", str(r), "--yes")
    finally:
        try:
            os.close(r)
        except OSError:
            pass
    assert rc == 0 and PASSCODE not in out + err


@pytest.mark.parametrize("flag", ["--seed", "--salt", "--aeid"])
def test_malformed_material_is_usage_two_without_echo(cli, heads, flag):
    extra = ["--aeid", seed_pair()[1]] if flag == "--seed" else []
    if flag == "--salt":
        extra = ["--nopasscode"]
    rc, out, err = cli("init", "--name", "m1", *extra, flag, CANARY)
    assert rc == 2 and CANARY not in out + err and flag in err
    assert not any(heads.present("m1").values())


def test_h10_inputs_are_human_only_even_with_yes(cli, heads):
    seed, aeid = seed_pair()
    for argv in (["--aeid", aeid, "--seed", seed], ["--nopasscode", "--salt", "0ACDEyMzQ1Njc4OWFiY2RlZg"]):
        for control in (["--yes"], ["--dry-run"]):
            rc, out, err = cli("--output", "json", "init", "--name", "h10", *argv, *control)
            rec = envelope(out)
            assert rc == 2 and rec["error"]["code"] == "UNSUPPORTED_CAPABILITY", argv
            assert seed not in out + err
        rc, out, err = cli("init", "--name", "h10", *argv, "--yes")
        assert rc == 2 and "[UNSUPPORTED_CAPABILITY]" in err
    assert not any(heads.present("h10").values())


def test_h12_residue_without_a_marker_is_refused_and_not_repaired(cli, heads):
    ks = keeping.Keeper(name="r2", base="", temp=False, reopen=True)
    db = basing.Baser(name="r2", base="", temp=False, reopen=True)
    ks.close()
    db.close()
    before = digests(heads.store("ks", "r2"), heads.store("db", "r2"))
    rc, out, _ = cli("--output", "json", "init", "--name", "r2", "--passcode", PASSCODE, "--yes")
    assert rc == 2 and envelope(out)["error"]["code"] == "PASSPHRASE_NOT_APPLICABLE"
    rc, out, _ = cli("--output", "json", "init", "--name", "r2", "--nopasscode", "--yes")
    assert rc == 5
    assert digests(heads.store("ks", "r2"), heads.store("db", "r2")) == before
    assert not heads.present("r2")["reg"]


def test_encrypted_store_verifies_the_credential_and_rejects_without_key_changes(cli, heads, tmp_path):
    pc = secret_file(tmp_path, PASSCODE)
    assert cli("init", "--name", "a1", "--passcode-file", pc)[0] == 0
    before = digests(*(heads.store(r, "a1") for r in ROLES))
    wrong = secret_file(tmp_path, WRONG, name="wrong")
    rc, out, err = cli("--output", "json", "init", "--name", "a1", "--passcode-file", wrong, "--yes")
    assert rc == 4 and envelope(out)["error"]["code"] == "KEYSTORE_AUTH_FAILED" and WRONG not in out + err
    stored_seed, stored_aeid = seed_pair(passcode=PASSCODE)
    other_seed, other_aeid = seed_pair(raw=b"fedcba9876543210")
    rc, out, err = cli("init", "--name", "a1", "--aeid", stored_aeid, "--seed", other_seed)
    assert rc == 4 and "[KEYSTORE_AUTH_FAILED]" in err
    rc, out, err = cli("init", "--name", "a1", "--aeid", other_aeid, "--seed", other_seed)
    assert rc == 4                                   # the stored marker wins over a supplied aeid
    assert digests(*(heads.store(r, "a1") for r in ROLES)) == before
    rc, out, err = cli("--output", "json", "init", "--name", "a1", "--nopasscode", "--yes")
    assert rc == 8 and envelope(out)["error"]["code"] == "INPUT_REQUIRED"
    rc, out, err = cli("init", "--name", "a1", "--aeid", stored_aeid, "--seed", stored_seed)
    assert rc == 0 and stored_seed not in out + err


def test_a_hyphen_in_the_first_21_characters_is_refused_before_creation(cli, heads):
    rc, out, err = cli("init", "--name", "y1", "--passcode", "DoB26Fj4x9Lbo-FWJra17O")
    assert rc == 2 and "--passcode" in err and not any(heads.present("y1").values())
    rc, _, _ = cli("init", "--name", "y1", "--passcode", "short")
    assert rc == 2 and not any(heads.present("y1").values())


# ---------------------------------------------------------------------------
# T6: one shared root, alternate root, concurrency, target safety
# ---------------------------------------------------------------------------

def test_mixed_roots_are_refused_with_zero_creation(cli, heads):
    blocked = heads.store("ks", "x1")
    os.makedirs(blocked)
    os.chmod(blocked, 0o500)                        # unwritable primary keystore leaf -> alternate for ks only
    try:
        rc, out, _ = cli("--output", "json", "init", "--name", "x1", "--nopasscode", "--yes")
        assert rc == 2 and envelope(out)["error"]["code"] == "STORE_ROOTS_MIXED"
        assert not os.path.exists(os.path.join(heads.alt, ".keri"))
        assert not os.path.exists(heads.store("db", "x1")) and not os.path.exists(heads.store("reg", "x1"))
        assert not os.path.exists(heads.cf("x1"))
    finally:
        os.chmod(blocked, 0o700)


def test_absent_registry_beside_an_intact_pair_is_created(cli, heads):
    assert cli("init", "--name", "g1", "--nopasscode")[0] == 0
    import shutil
    shutil.rmtree(heads.store("reg", "g1"))
    rc, out, _ = cli("--output", "json", "init", "--name", "g1", "--nopasscode", "--yes")
    assert rc == 0 and envelope(out)["data"]["stores"] == {"ks": "opened", "db": "opened", "reg": "created"}


def test_orphan_registry_or_partial_pair_is_invalid_state(cli, heads):
    assert cli("init", "--name", "o1", "--nopasscode")[0] == 0
    import shutil
    shutil.rmtree(heads.store("db", "o1"))
    before = digests(heads.store("ks", "o1"), heads.store("reg", "o1"))
    rc, out, _ = cli("--output", "json", "init", "--name", "o1", "--nopasscode", "--yes")
    assert rc == 5 and envelope(out)["error"]["category"] == "conflict"
    assert digests(heads.store("ks", "o1"), heads.store("reg", "o1")) == before
    assert not os.path.exists(heads.store("db", "o1"))


def test_unwritable_primary_uses_the_exact_alternate_for_all_three_roles(heads):
    os.makedirs(heads.home, exist_ok=True)
    os.chmod(heads.primary, 0o500)
    try:
        rc, out, err = sub(heads, "init", "--name", "alt1", "--nopasscode")
        assert rc == 0, err
        alt = {r: os.path.join(heads.home, ".keri", r, "alt1") for r in ROLES}
        assert out == (f"KERI Keystore created at: {alt['ks']}\nKERI Database created at: {alt['db']}\n"
                       f"KERI Credential Store created at: {alt['reg']}\n")
        rc, out, err = sub(heads, "--output", "json", "init", "--name", "alt1", "--nopasscode", "--yes")
        assert rc == 0 and json.loads(out)["data"]["stores"] == {"ks": "opened", "db": "opened", "reg": "opened"}
        assert tree(heads.primary) == []
    finally:
        os.chmod(heads.primary, 0o700)


def test_missing_store_root_is_missing_resource(cli, heads):
    os.rmdir(heads.primary)                         # creatable but absent: exact targets never create the head
    rc, out, _ = cli("--output", "json", "init", "--name", "mh", "--nopasscode", "--yes")
    assert rc == 3 and envelope(out)["error"]["code"] == "STORE_TARGET_MISSING"
    assert not os.path.exists(os.path.join(heads.primary, "keri", "ks"))


@pytest.mark.parametrize("kind,rc_,code", [("file", 2, "STORE_TARGET_UNSUPPORTED"),
                                          ("symlink", 2, "STORE_TARGET_UNSUPPORTED"),
                                          ("empty-dir", 5, "KEYSTORE_INCOMPLETE")])
def test_unsafe_or_occupied_leaf_targets_are_refused_without_repair(cli, heads, tmp_path, kind, rc_, code):
    leaf = heads.store("ks", "u2")
    os.makedirs(os.path.dirname(leaf))
    if kind == "file":
        with open(leaf, "w") as f:
            f.write("x")
    elif kind == "symlink":
        os.symlink(str(tmp_path), leaf)
    else:
        os.makedirs(leaf)
    rc, out, _ = cli("--output", "json", "init", "--name", "u2", "--nopasscode", "--yes")
    assert rc == rc_ and envelope(out)["error"]["code"] == code
    if kind == "file":
        assert open(leaf).read() == "x"
    elif kind == "symlink":
        assert os.path.islink(leaf)
    else:
        assert os.listdir(leaf) == []
    assert not os.path.exists(heads.store("db", "u2")) and not os.path.exists(heads.store("reg", "u2"))


def test_concurrent_initialization_is_serialized_on_stores_and_shared_config(heads, server):
    cfdir = os.path.join(heads.root, "shared")
    cfpath = os.path.join(cfdir, "keri", "cf", "common.json")       # Configer: <config-dir>/keri/cf/<file>.json
    os.makedirs(os.path.dirname(cfpath), mode=0o700)
    with open(cfpath, "w") as f:
        json.dump({"dt": DT, "iurls": [server.urls["missing"]]}, f)
    os.chmod(cfpath, 0o600)
    holder = subprocess.Popen([sys.executable, "-c", SUB_PRELUDE, "--timeout", "60", "init", "--name", "cc1",
                               "--nopasscode", "--config-dir", cfdir, "--config-file", "common"],
                              cwd=heads.root, env=sub_env(heads), stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        deadline = time.monotonic() + 60
        while not server.seen and time.monotonic() < deadline:
            time.sleep(0.1)
        assert server.seen
        rc, _, err = sub(heads, "--lock-timeout", "0.5", "init", "--name", "cc1", "--nopasscode")
        assert rc == 6, err                                   # same stores
        rc, _, err = sub(heads, "--lock-timeout", "0.5", "init", "--name", "cc2", "--nopasscode",
                         "--config-dir", cfdir, "--config-file", "common")
        assert rc == 6, err                                   # another keystore, the same config file
        assert not any(heads.present("cc2").values())
        rc, out, err = sub(heads, "--output", "json", "--lock-timeout", "0.5", "init", "--name", "cc1",
                           "--nopasscode", "--dry-run")
        assert rc == 6 and json.loads(out)["error"]["code"] == "KEYSTORE_BUSY", err   # a shared preview waits
    finally:
        holder.send_signal(signal.SIGINT)
        holder.communicate(timeout=60)


# ---------------------------------------------------------------------------
# T7: parser/sidecar parity, B2, temporary isolation, versions, custom config
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("value,ok", [("true", True), ("TRUE", True), ("false", True), ("False", True),
                                      ("", False), ("yes", False), ("1", False), ("t", False)])
def test_b2_temp_takes_one_explicit_boolean(cli, heads, value, ok):
    rc, out, err = cli("init", "--name", "b2", "--nopasscode", "--temp", value)
    assert (rc == 0) is ok, err
    if not ok:
        assert rc == 2 and "--temp" in err
    persistent = value.lower() == "false"
    assert heads.present("b2")["ks"] is (ok and persistent)


@pytest.mark.parametrize("argv", [["-t"], ["-t", "false", "-t", "false"], ["--temp", "false", "-t", "true"]])
def test_b2_bare_or_duplicate_temp_is_usage_two(cli, heads, argv):
    rc, _, err = cli("init", "--name", "b3", "--nopasscode", *argv)
    assert rc == 2 and not any(heads.present("b3").values())


def test_temporary_keystore_touches_no_persistent_target(cli, heads):
    rc, out, err = cli("init", "--name", "tmp1", "--nopasscode", "-t", "true")
    assert rc == 0, err
    assert heads.primary not in out and out.count("created at:") == 3
    for role in ROLES + ("cf",):
        assert not os.path.exists(os.path.join(heads.primary, "keri", role))
    for line in out.splitlines():
        assert not os.path.exists(line.split(": ", 1)[1])       # temporary stores were cleared on close


def test_temporary_keystore_keeps_a_named_custom_config_file(cli, heads, tmp_path):
    cfdir = str(tmp_path / "cfdir")
    rc, out, err = cli("init", "--name", "tmp2", "--nopasscode", "-t", "true", "--config-dir", cfdir,
                       "--config-file", "custom")
    assert rc == 0, err
    found = [os.path.join(d, f) for d, _, fs in os.walk(cfdir) for f in fs]
    assert len(found) == 1 and found[0].endswith("custom.json") and os.path.getsize(found[0]) == 0


def test_explicit_versions(cli, heads):
    rc, out, err = cli("init", "--name", "v10", "--nopasscode", "--version", "1.0")
    assert rc == 0, err
    rc, out, _ = cli("--output", "json", "init", "--name", "v10b", "--nopasscode", "--version", "1.0", "--yes")
    assert rc == 2 and envelope(out)["error"]["code"] == "UNSUPPORTED_CAPABILITY"
    rc, out, _ = cli("--output", "json", "init", "--name", "v20", "--nopasscode", "--version", "2.0", "--yes")
    assert rc == 0
    rc, _, err = cli("init", "--name", "v30", "--nopasscode", "--version", "3.0")
    assert rc == 2 and not any(heads.present("v30").values())


def test_passcode_derivation_matches_the_library_in_each_mode(cli, heads, tmp_path):
    pc = secret_file(tmp_path, PASSCODE)
    assert cli("init", "--name", "kdf", "--passcode-file", pc)[0] == 0
    _, aeid = seed_pair(passcode=PASSCODE)
    from keri.cli.services import storage
    assert storage.read_aeid("kdf") == aeid
    signer = lifecycle.init_passcode_signer(PASSCODE, temp=True)
    assert signer is not None and signer.verfer.qb64 != aeid               # temp uses the weaker test KDF


# ---------------------------------------------------------------------------
# T9: real creation, authenticated reopen, Signator, B5 goals
# ---------------------------------------------------------------------------

def test_real_encrypted_creation_reopens_only_with_its_passcode(cli, heads, tmp_path):
    pc = secret_file(tmp_path, PASSCODE)
    assert cli("init", "--name", "z1", "--passcode-file", pc)[0] == 0
    hby = open_habery("z1", bran=PASSCODE)
    try:
        assert hby.mgr.aeid == seed_pair(passcode=PASSCODE)[1]
        assert hby.signator is not None and hby.signator.pre in hby.db.kevers
        assert hby.db.version is not None and hby.ks.opened and hby.db.opened
    finally:
        hby.close()
    from keri import kering
    with pytest.raises((kering.AuthError, ValueError)):
        open_habery("z1", bran=WRONG)


def test_real_unencrypted_creation_has_a_signator_and_no_aeid(cli, heads):
    assert cli("init", "--name", "z2", "--nopasscode")[0] == 0
    hby = open_habery("z2")
    try:
        assert hby.mgr.aeid == "" and hby.signator is not None
    finally:
        hby.close()


def test_b5_goal_states_judge_each_selected_key_by_its_own_record(heads):
    from keri.app.oobiing import Result
    from keri.db.basing import OobiRecord
    db = basing.Baser(name="b5", base="", temp=True, reopen=True)
    try:
        cid = "E" + "Q" * 43
        db.oobis.put(keys=("http://h/oobi/Eq/controller",), val=OobiRecord(date=DT))
        db.coobi.put(keys=("u-inflight",), val=OobiRecord(date=DT))
        db.eoobi.put(keys=("u-retry",), val=OobiRecord(date=DT))
        db.roobi.put(keys=("u-failed",), val=OobiRecord(date=DT, state=Result.failed))
        db.roobi.put(keys=("u-ok",), val=OobiRecord(date=DT, state=Result.resolved))
        db.roobi.put(keys=("u-unknown-cid",), val=OobiRecord(date=DT, cid=cid, state=Result.resolved))
        db.roobi.put(keys=("u-retry",), val=OobiRecord(date=DT, state=Result.resolved))   # stale earlier answer
        db.oobis.put(keys=("http://h/neither/oobi",), val=OobiRecord(date=DT))          # Oobiery never requests it
        assert lifecycle.init_goals(db)[0] == ("http://h/neither/oobi", "http://h/oobi/Eq/controller", "u-inflight",
                                               "u-retry")                                # historic rows ignored
        assert lifecycle.oobi_goal_state(db, "http://h/neither/oobi") == "failed"
        states = {u: lifecycle.oobi_goal_state(db, u) for u in ("http://h/oobi/Eq/controller", "u-inflight", "u-retry",
                                                                "u-failed", "u-ok", "u-unknown-cid", "u-missing")}
        assert states == {"http://h/oobi/Eq/controller": "pending", "u-inflight": "pending", "u-retry": "pending",
                          "u-failed": "failed", "u-ok": "resolved", "u-unknown-cid": "failed",
                          "u-missing": "failed"}
        db.woobi.put(keys=("w-queued",), val=OobiRecord(date=DT))
        db.rmfa.put(keys=("w-ok",), val=OobiRecord(date=DT, cid=cid, state=Result.resolved))
        db.rmfa.put(keys=("w-nowkas",), val=OobiRecord(date=DT, cid=cid, state=Result.resolved))
        db.rmfa.put(keys=("w-failed",), val=OobiRecord(date=DT, cid=cid, state=Result.failed))
        from keri.db.basing import WellKnownAuthN
        db.wkas.add(keys=(cid,), val=WellKnownAuthN(url="w-ok", dt=DT))
        states = {u: lifecycle.well_known_goal_state(db, u) for u in ("w-queued", "w-ok", "w-nowkas", "w-failed",
                                                                      "w-dropped")}
        assert states == {"w-queued": "pending", "w-ok": "authenticated", "w-nowkas": "failed",
                          "w-failed": "failed", "w-dropped": "failed"}
    finally:
        db.close(clear=True)


def test_b5_resolved_oobi_and_well_known_are_reported_by_ordinal(cli, heads, server):
    write_config(heads, "n1", {"dt": DT, "iurls": [server.urls["good"]], "wurls": [server.urls["wk"]]})
    rc, out, err = cli("--timeout", "30", "init", "--name", "n1", "--nopasscode")
    assert rc == 0, err
    assert "Loading 1 OOBIs...\nOOBI 1 succeeded\n" in out
    assert "Authenticating Well-Knowns...\nwell-known 1 succeeded\n" in out
    assert "127.0.0.1" not in out + err
    hby = open_habery("n1")
    try:
        assert server.pre in hby.kevers
    finally:
        hby.close()


def test_b5_a_failed_oobi_is_nine_with_ordinal_outcomes_and_no_urls(cli, heads, server):
    urls = sorted([server.urls["good"], server.urls["fail"]])
    write_config(heads, "n2", {"dt": DT, "iurls": urls})
    rc, out, err = cli("--timeout", "30", "init", "--name", "n2", "--nopasscode")
    assert rc == 9 and "[OOBI_RESOLUTION_FAILED]" in err
    assert "127.0.0.1" not in out + err and "zzfailzz" not in out + err
    failed = urls.index(server.urls["fail"]) + 1
    assert f"OOBI {failed} failed" in err
    assert heads.present("n2") == {"ks": True, "db": True, "reg": True}     # stores complete, network failed


def test_b5_an_oobi_the_resolver_can_never_request_fails_at_once(cli, heads, server):
    write_config(heads, "n5", {"dt": DT, "iurls": [server.urls["unprocessable"]]})
    started = time.monotonic()
    rc, out, err = cli("--timeout", "60", "init", "--name", "n5", "--nopasscode")
    assert rc == 9 and "OOBI 1 failed" in err and time.monotonic() - started < 30
    assert "neither" not in out + err and server.seen == []


def test_b5_failed_well_known_is_nine(cli, heads, server):
    write_config(heads, "n3", {"dt": DT, "iurls": [server.urls["good"]], "wurls": [server.urls["wkfail"]]})
    rc, out, err = cli("--timeout", "30", "init", "--name", "n3", "--nopasscode")
    assert rc == 9 and "[WELL_KNOWN_AUTH_FAILED]" in err and "127.0.0.1" not in out + err


def test_b5_configured_network_work_is_human_only(cli, heads, server):
    write_config(heads, "n4", {"dt": DT, "iurls": [server.urls["good"]]})
    rc, out, _ = cli("--output", "json", "init", "--name", "n4", "--nopasscode", "--yes")
    assert rc == 2 and envelope(out)["error"]["code"] == "UNSUPPORTED_CAPABILITY"
    assert not any(heads.present("n4").values()) and server.seen == []


def test_an_existing_database_behind_its_version_is_refused_without_migration(cli, heads):
    import lmdb
    assert cli("init", "--name", "wv", "--nopasscode")[0] == 0
    path = heads.store("db", "wv")
    env = lmdb.open(path, create=False, max_dbs=1)
    with env.begin(write=True) as txn:
        txn.put(b"__version__", b"1.0.0")
    env.close()
    before = digests(*(heads.store(r, "wv") for r in ROLES))
    rc, out, _ = cli("--output", "json", "init", "--name", "wv", "--nopasscode", "--yes")
    assert rc == 2 and envelope(out)["error"]["code"] == "STORE_TARGET_UNSUPPORTED"
    assert digests(*(heads.store(r, "wv") for r in ROLES)) == before


def test_interactive_passcode_is_double_entry_bounded_and_hidden(cli, heads, monkeypatch):
    import importlib
    from keri.cli.common import secrets as csecrets
    mod = importlib.import_module("keri.cli.commands.init")
    monkeypatch.setattr(csecrets, "stdin_is_tty", lambda: True)
    entries = iter([PASSCODE, WRONG, PASSCODE, PASSCODE])
    prompts = []
    monkeypatch.setattr(mod, "_read_hidden", lambda prompt, budget: prompts.append(prompt) or next(entries))
    rc, out, err = cli("init", "--name", "ip1")
    assert rc == 0 and prompts == ["Passcode: ", "Re-enter passcode: "] * 2
    assert "Passcodes do not match" in err and PASSCODE not in out + err and WRONG not in out + err
    from keri.cli.services import storage
    assert storage.read_aeid("ip1") == seed_pair(passcode=PASSCODE)[1]
    entries = iter([PASSCODE, WRONG] * 3)
    rc, out, err = cli("init", "--name", "ip2")
    assert rc == 2 and err.count("Passcodes do not match") == 3 and not any(heads.present("ip2").values())
    rc, out, err = cli("--non-interactive", "init", "--name", "ip3")
    assert rc == 8 and not any(heads.present("ip3").values())
