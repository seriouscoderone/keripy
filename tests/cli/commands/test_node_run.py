# -*- encoding: utf-8 -*-
"""
W-87 (ADR-011 C, W-80 packet at keripy-wt-arch 22ba121a), gate T1: the
``kli node run`` adapter through the real entrypoint.

The service seam ``keri.cli.services.node_runtime.run_node`` belongs to the
parallel W-86. Here it is always a recording stand-in installed in
``sys.modules`` (the packet's "boundary unit tests can inject recording
callables"); the W-88 Join proves the real installed chain. No store, lock,
listener or service is opened. Profiles and passcode files live in private
pytest or per-test directories; the real ~/.keri is never named.

W-104 (M1 section N, P7-M1-mailbox.md at keripy-wt-arch dda20f22) adds the
mailbox role through the same entrypoint. The service is still the
recording stand-in: the S half (role-aware run_node) is the parallel Wave 2
item, so these tests pin only what crosses the frozen seam.

W-119 (W1 section N, P7-W1-watcher.md at keripy-wt-arch 18328b19) adds the
watcher role the same way, with the frozen v3 ready and stopped documents;
the watcher service is again the parallel Wave 2 item and stays doubled.

W-136 (P8-CHO section N, P8-CHO-hosted-bulk.md at keripy-wt-arch 8b64819a)
adds the registrar role with the frozen v4 ready and stopped documents; its
ready report carries no OOBI. The registrar runtime is the parallel Wave 1
item (W-135) and stays doubled.

W-139 (P8-CHO section N5, the same packet) adds the observer role with the
frozen v5 ready and stopped documents; its ready report carries no OOBI
either. The observer runtime is the parallel Wave 1 item (W-138) and stays
doubled.
"""
import json
import os
import signal
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
from types import MappingProxyType, ModuleType

import pytest

from keri.cli import kli
from keri.cli.common import node_options
from keri.cli.services.types import ExecutionBudget, Observation, ServiceFailure, ServiceOutcome

AID = "BKxy2sgzfplyr-tgwIxS19f2OchFHtLwPWD3v4oYimBx"
GEN = "0123456789abcdef0123456789abcdef"
SECRET = "W87SENTINELpasscodeVALUE"
SEAM = "keri.cli.services.node_runtime"
KEYWORDS = {"role", "expected_aid", "authorized", "budget", "lock_timeout_s", "duration_s", "ready_name",
            "passcode", "select_root", "publish", "observe"}
ADDR = ("--head-dir", "/srv/nodes/east", "--alias", "east")
RUN = ("node", "run", *ADDR, "--expected-aid", AID, "--yes")


def _obs(local="changed"):
    return Observation(local=local, network="complete", cleanup="complete", stage="drain", aid=None, sn=None,
                       said=None)


def ready_for(address, aid=AID):
    return MappingProxyType({"schema_version": "1", "kind": "keri.node.ready", "role": "witness", "pid": os.getpid(),
                             "generation": GEN, "aid": aid,
                             "ports": MappingProxyType({"http": address.http_port, "tcp": address.tcp_port}),
                             "oobis": (f"http://127.0.0.1:{address.http_port}/oobi/{aid}/controller",)})


STOPPED = MappingProxyType({"schema_version": "1", "kind": "keri.node.stopped", "role": "witness", "generation": GEN,
                            "aid": AID, "reason": "duration-expired"})


def duration_success(address, kw):
    kw["publish"](ready_for(address))
    return ServiceOutcome(value=STOPPED, failure=None, observation=_obs())


class Seam:
    """Recording stand-in for the frozen run_node seam."""

    def __init__(self, behaviour=duration_success):
        self.calls = []
        self.behaviour = behaviour
        self.module = ModuleType(SEAM)
        self.module.run_node = self.run_node

    def run_node(self, address, **kw):
        self.calls.append((address, kw, time.monotonic()))
        return self.behaviour(address, kw)


@pytest.fixture
def seam(monkeypatch):
    s = Seam()
    monkeypatch.setitem(sys.modules, SEAM, s.module)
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


def records(out):
    return [json.loads(line) for line in out.splitlines()]


def handlers():
    return {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM)}


def pipe_with(secret):
    r, w = os.pipe()
    os.write(w, (secret + "\n").encode())
    os.close(w)
    return r


# ---------------------------------------------------------------------------
# The frozen seam: exact keywords, values and the one budget
# ---------------------------------------------------------------------------

def test_the_seam_is_called_once_with_its_exact_keywords_and_admitted_values(seam, clean_env, capsys):
    from keri.app.keeping import Keeper
    from keri.cli.common.runtime import installation_lock_root
    from keri.cli.services.node_planning import NodeAddress
    r = pipe_with(SECRET)
    try:
        before = time.monotonic()
        code, out, err = main(capsys, *RUN, "--output", "json", "--http", "6101", "--tcp", "6102",
                              "--startup-timeout", "12", "--duration", "3.5", "--ready-file", "ready.json",
                              "--lock-timeout", "2", "--passcode-fd", str(r))
    finally:
        os.close(r)
    assert code == 0 and err == "", err
    assert len(seam.calls) == 1
    address, kw, called = seam.calls[0]
    assert set(kw) == KEYWORDS
    assert type(address) is NodeAddress
    assert (address.head_dir, address.name, address.base, address.alias, address.http_port, address.tcp_port) == \
        ("/srv/nodes/east", "witness", "", "east", 6101, 6102)
    assert kw["role"] == "witness" and kw["expected_aid"] == AID and kw["authorized"] is True
    budget = kw["budget"]
    assert type(budget) is ExecutionBudget and before <= budget.started <= called
    assert budget.deadline == budget.started + 12 and not budget.cancel.requested
    assert (kw["lock_timeout_s"], kw["duration_s"], kw["ready_name"]) == (2.0, 3.5, "ready.json")
    assert isinstance(kw["passcode"], node_options.Passcode) and kw["passcode"].consumed   # discarded after the call
    assert kw["select_root"]() == installation_lock_root(Keeper)
    assert kw["observe"]() is None and callable(kw["publish"])
    assert records(out)[0]["data"] == dict(STOPPED)


def test_optional_values_are_none_when_not_given(seam, clean_env, capsys):
    code, out, err = main(capsys, *RUN, "--output", "json")
    _, kw, _ = seam.calls[0]
    assert code == 0 and (kw["lock_timeout_s"], kw["duration_s"], kw["ready_name"], kw["passcode"]) == \
        (None, None, None, None)
    assert kw["budget"].deadline - kw["budget"].started == 30.0


def test_the_passcode_reaches_only_the_capability(seam, clean_env, capsys):
    got = []

    def consume(address, kw):
        got.append(kw["passcode"]())
        with pytest.raises(RuntimeError):
            kw["passcode"]()
        return duration_success(address, kw)
    seam.behaviour = consume
    r = pipe_with(SECRET)
    try:
        code, out, err = main(capsys, *RUN, "--output", "ndjson", "--passcode-fd", str(r))
    finally:
        os.close(r)
    assert code == 0 and got == [SECRET]
    assert SECRET not in out and SECRET not in err and SECRET not in repr(seam.calls)


# ---------------------------------------------------------------------------
# Output: NDJSON one item then a contiguous terminal, JSON final only, human
# ---------------------------------------------------------------------------

def test_ndjson_emits_one_ready_item_then_the_terminal_result(seam, clean_env, capsys):
    code, out, err = main(capsys, *RUN, "--output", "ndjson")
    recs = records(out)
    assert code == 0 and err == ""
    assert [(r["meta"]["record_type"], r["meta"]["sequence"]) for r in recs] == [("item", 0), ("result", 1)]
    assert recs[0]["data"]["kind"] == "keri.node.ready" and recs[0]["data"]["oobis"] == \
        [f"http://127.0.0.1:5631/oobi/{AID}/controller"]
    assert recs[1]["data"] == dict(STOPPED) and recs[1]["meta"]["exit_code"] == 0


def test_json_is_final_only(seam, clean_env, capsys):
    code, out, err = main(capsys, *RUN, "--output", "json")
    recs = records(out)
    assert code == 0 and err == "" and len(recs) == 1 and recs[0]["data"] == dict(STOPPED)


def test_human_writes_the_ready_line_then_the_stopped_line(seam, clean_env, capsys):
    code, out, err = main(capsys, *RUN)
    lines = out.splitlines()
    assert code == 0 and err == "" and len(lines) == 2
    assert lines[0].startswith("witness ready: aid " + AID) and lines[1].startswith("witness stopped:")


def test_a_late_failure_after_ready_has_null_data_and_its_own_exit(seam, clean_env, capsys):
    def late(address, kw):
        kw["publish"](ready_for(address))
        return ServiceOutcome(value=None, failure=ServiceFailure(kind="interrupted", code="INTERRUPTED"),
                              observation=_obs())
    seam.behaviour = late
    code, out, err = main(capsys, *RUN, "--output", "ndjson")
    recs = records(out)
    assert code == 130 and [r["meta"]["record_type"] for r in recs] == ["item", "result"]
    assert recs[1]["data"] is None and recs[1]["error"]["code"] == "INTERRUPTED" and recs[1]["ok"] is False


def test_a_refused_publication_writes_no_item_and_never_succeeds(seam, clean_env, capsys):
    raised = []

    def wrong(address, kw):
        try:
            kw["publish"](ready_for(address, aid="Bunrelated"))
        except Exception as exc:  # the runtime drains on a publish raise (W-86 seam answer #4095)
            raised.append(type(exc).__name__)
            return ServiceOutcome(value=None, failure=ServiceFailure(kind="internal", code="PUBLICATION_FAILED"),
                                  observation=_obs())
        return ServiceOutcome(value=STOPPED, failure=None, observation=_obs())
    seam.behaviour = wrong
    code, out, err = main(capsys, *RUN, "--output", "ndjson")
    recs = records(out)
    assert raised == ["KliError"] and code == 1 and len(recs) == 1 and recs[0]["ok"] is False


def test_success_without_publication_is_internal(seam, clean_env, capsys):
    seam.behaviour = lambda address, kw: ServiceOutcome(value=STOPPED, failure=None, observation=_obs())
    code, out, err = main(capsys, *RUN, "--output", "json")
    assert code == 1 and records(out)[0]["error"]["code"] == "INTERNAL_ERROR"


def test_an_escaping_exception_is_internal_with_one_terminal_record(seam, clean_env, capsys):
    def boom(address, kw):
        kw["publish"](ready_for(address))
        raise RuntimeError("secret " + SECRET)
    seam.behaviour = boom
    code, out, err = main(capsys, *RUN, "--output", "ndjson")
    recs = records(out)
    assert code == 1 and [r["meta"]["record_type"] for r in recs] == ["item", "result"]
    assert SECRET not in out and SECRET not in err


def test_handlers_are_restored_after_success_failure_and_escape(seam, clean_env, capsys):
    before = handlers()
    main(capsys, *RUN, "--output", "json")
    assert handlers() == before

    def boom(address, kw):
        raise RuntimeError("x")
    seam.behaviour = boom
    main(capsys, *RUN, "--output", "json")
    assert handlers() == before


def test_a_signal_is_observed_by_the_seam_and_marks_the_shared_cancel(seam, clean_env, capsys):
    seen = {}

    def signalled(address, kw):
        kw["publish"](ready_for(address))
        os.kill(os.getpid(), signal.SIGTERM)
        os.kill(os.getpid(), signal.SIGINT)
        deadline = time.monotonic() + 5
        while kw["observe"]() is None and time.monotonic() < deadline:
            time.sleep(0.01)
        seen.update(first=kw["observe"](), cancel=kw["budget"].cancel.requested)
        return ServiceOutcome(value=None, failure=ServiceFailure(kind="interrupted", code="INTERRUPTED"),
                              observation=_obs())
    seam.behaviour = signalled
    before = handlers()
    code, out, err = main(capsys, *RUN, "--output", "ndjson")
    assert seen == {"first": signal.SIGTERM, "cancel": True} and code == 130 and handlers() == before


# ---------------------------------------------------------------------------
# Refusals before any input or effect
# ---------------------------------------------------------------------------

REFUSALS = [
    (("node", "run", *ADDR, "--expected-aid", AID), {}, "CONFIRMATION_REQUIRED", 8),
    (("node", "run", *ADDR, "--yes"), {}, "INVALID_ARGUMENT", 2),
    ((*RUN, "--role", "backer"), {}, "UNSUPPORTED_CAPABILITY", 2),
    ((*RUN, "--role", "nosuch"), {}, "INVALID_ARGUMENT", 2),
    ((*RUN, "--timeout", "5"), {}, "UNSUPPORTED_CAPABILITY", 2),
    (RUN, {"KLI_TIMEOUT": "5"}, "UNSUPPORTED_CAPABILITY", 2),
    ((*RUN, "--once"), {}, "UNSUPPORTED_CAPABILITY", 2),
    ((*RUN, "--lock-timeout", "1", "--lock-timeout", "1"), {}, "INVALID_ARGUMENT", 2),
    ((*RUN, "--passcode", SECRET), {}, "UNRECOGNIZED_ARGUMENT", 2),
    (RUN, {"KLI_KEYSTORE_PASSCODE": SECRET}, "UNSUPPORTED_CAPABILITY", 2),
    ((*RUN, "--salt-file", "/x"), {}, "UNSUPPORTED_CAPABILITY", 2),
    ((*RUN, "--passcode-file", "/p", "--passcode-fd", "5"), {}, "SECRET_SOURCE_CONFLICT", 2),
    ((*RUN, "--dry-run"), {}, "UNRECOGNIZED_ARGUMENT", 2),
    ((*RUN, "--confirm-token", "t"), {}, "UNRECOGNIZED_ARGUMENT", 2),
    ((*RUN, "--duration", "0"), {}, "INVALID_ARGUMENT", 2),
    ((*RUN, "--startup-timeout", "nan"), {}, "INVALID_ARGUMENT", 2),
    ((*RUN, "--ready-file", "node.lock"), {}, "INVALID_ARGUMENT", 2),
    ((*RUN, "--yes"), {}, "INVALID_ARGUMENT", 2),
    ((*RUN, "--no-tcp", "--no-tcp"), {}, "INVALID_ARGUMENT", 2),
    ((*RUN, "--alias", "west"), {}, "INVALID_ARGUMENT", 2),
    ((*RUN, "positional"), {}, "INVALID_ARGUMENT", 2),
    ((*RUN, "--", "--yes"), {}, "UNRECOGNIZED_ARGUMENT", 2),
    ((*RUN, "--http", "65536x"), {}, "INVALID_ARGUMENT", 2),
]


@pytest.mark.parametrize("argv,env,code,exit_code", REFUSALS, ids=[str(i) for i in range(len(REFUSALS))])
@pytest.mark.parametrize("mode", ["json", "ndjson", "human"])
def test_refusals_happen_before_profile_secret_import_or_service(seam, clean_env, spies, monkeypatch, capsys,
                                                                 argv, env, code, exit_code, mode):
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    monkeypatch.delitem(sys.modules, "keri.cli.commands.node.run", raising=False)
    before = handlers()
    got, out, err = main(capsys, "--output", mode, *argv)        # a selector before the path survives a "--"
    assert got == exit_code and seam.calls == [] and spies == []
    assert "keri.cli.commands.node.run" not in sys.modules          # the adapter was never loaded
    assert handlers() == before and SECRET not in out + err
    if mode == "human":
        assert out == "" and f"[{code}]" in err
    else:
        recs = records(out)
        assert err == "" and len(recs) == 1 and recs[0]["error"]["code"] == code


def test_a_missing_service_module_is_internal_after_admission(clean_env, spies, monkeypatch, capsys):
    monkeypatch.setitem(sys.modules, SEAM, None)                    # import raises ImportError
    code, out, err = main(capsys, *RUN, "--output", "json")
    assert code == 1 and records(out)[0]["error"]["code"] == "INTERNAL_ERROR" and spies == ["resolve", "read"]


def test_a_signal_before_the_service_is_a_pristine_interruption(seam, clean_env, monkeypatch, capsys):
    real = node_options.resolve_address

    def resolve_then_signal(request):
        address = real(request)
        os.kill(os.getpid(), signal.SIGINT)
        time.sleep(0.05)
        return address
    monkeypatch.setattr(node_options, "resolve_address", resolve_then_signal)
    code, out, err = main(capsys, *RUN, "--output", "json")
    rec = records(out)[0]
    assert code == 130 and seam.calls == [] and rec["error"]["code"] == "INTERRUPTED"
    assert rec["error"]["partial_state"]["local"] == "unchanged"


def test_address_failures_from_the_unchanged_parser_stop_before_secrets(seam, clean_env, spies, capsys):
    code, out, err = main(capsys, "node", "run", "--alias", "east", "--expected-aid", AID, "--yes", "--output", "json")
    assert code == 2 and spies == ["resolve"] and seam.calls == []
    code, out, err = main(capsys, "node", "run", "--head-dir", "/srv/x", "--expected-aid", AID, "--yes",
                          "--output", "json")
    assert code == 8 and records(out)[0]["error"]["code"] == "INPUT_REQUIRED"


def test_secret_failures_stop_before_the_service(seam, clean_env, tmp_path, capsys):
    path = tmp_path / "pc"
    path.write_text(SECRET + "\n")
    os.chmod(path, 0o644)
    code, out, err = main(capsys, *RUN, "--output", "json", "--passcode-file", str(path))
    rec = records(out)[0]
    assert code == 4 and rec["error"]["code"] == "SECRET_FILE_UNSAFE" and seam.calls == []
    assert str(path) not in out and SECRET not in out


# ---------------------------------------------------------------------------
# Profile selection: the address is resolved and the profile read exactly once
# ---------------------------------------------------------------------------

def _private_dir():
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
            path = tempfile.mkdtemp(prefix="kli-w87-", dir=real)
            os.chmod(path, 0o700)
            return path
    pytest.fail("no canonical private test parent is available")


@pytest.fixture
def profile_dir():
    import shutil
    path = _private_dir()
    yield path
    shutil.rmtree(path, ignore_errors=True)


def test_a_selected_profile_is_read_once_and_frozen_into_the_one_address(seam, clean_env, profile_dir, monkeypatch,
                                                                       capsys):
    from keri.cli.common import node_addressing
    prof = os.path.join(profile_dir, "node.json")
    with open(prof, "w") as f:
        json.dump({"schema_version": "1", "kind": "keri.node.profile", "role": "witness",
                   "head_dir": "/srv/nodes/west", "name": "w2", "base": "b2", "alias": "west",
                   "http_port": 6201, "tcp_port": None}, f)
    os.chmod(prof, 0o600)
    reads = []
    real = node_addressing._read_profile
    monkeypatch.setattr(node_addressing, "_read_profile", lambda path: reads.append(1) or real(path))
    monkeypatch.setenv("KLI_NODE", "/virtual/" + SECRET + "/ignored.json")      # shadowed by --node
    code, out, err = main(capsys, "node", "run", "--node", prof, "--expected-aid", AID, "--yes", "--output", "json")
    assert code == 0 and reads == [1], (out, err)
    address = seam.calls[0][0]
    assert (address.head_dir, address.name, address.base, address.alias, address.http_port, address.tcp_port) == \
        ("/srv/nodes/west", "w2", "b2", "west", 6201, None)
    assert prof not in out and SECRET not in out + err


def test_the_selector_environment_applies_when_not_shadowed(seam, clean_env, monkeypatch, capsys):
    monkeypatch.setenv("KLI_HEAD_DIR", "/srv/nodes/envhead")
    code, out, err = main(capsys, "node", "run", "--alias", "east", "--expected-aid", AID, "--yes", "--output",
                          "json")
    assert code == 0 and seam.calls[0][0].head_dir == "/srv/nodes/envhead"


# ---------------------------------------------------------------------------
# Unchanged neighbours, reserved paths, no legacy fallthrough
# ---------------------------------------------------------------------------

def test_d_paths_take_the_node_branch_and_the_group_needs_a_known_leaf(clean_env, spies, monkeypatch, capsys):
    # W-91/Q2 (#4294, #4299): the D leaves ship, so each one routes into the node branch and refuses
    # its missing published input there, with no service, address or secret reached.
    poisoned = ModuleType("keri.cli.services.node_daemon")

    def __getattr__(name):
        raise AssertionError("a refused D request reached the service: " + name)
    poisoned.__getattr__ = __getattr__
    monkeypatch.setitem(sys.modules, poisoned.__name__, poisoned)
    routed = []
    real = kli._dispatch_node

    def dispatch(renderer, prepared, flags):
        routed.append(tuple(prepared.path))
        return real(renderer, prepared, flags)
    monkeypatch.setattr(kli, "_dispatch_node", dispatch)
    for argv, missing in ((("start",), "--expected-aid"), (("status",), "--head-dir"), (("stop",), "--head-dir"),
                          (("stop", "--head-dir", "/srv/nodes/east"), "--generation")):
        code, out, err = main(capsys, "node", *argv, "--output", "json")
        [rec] = records(out)
        assert code == 2 and rec["error"]["code"] == "INVALID_ARGUMENT" and rec["data"] is None
        assert rec["error"]["details"]["argument"] == missing and rec["error"]["partial_state"]["local"] == "unchanged"
    assert routed == [("node", "start"), ("node", "status"), ("node", "stop"), ("node", "stop")] and spies == []
    code, out, err = main(capsys, "node", "watch", "--output", "json")
    assert code == 2 and records(out)[0]["error"]["code"] == "UNKNOWN_COMMAND"
    code, out, err = main(capsys, "node", "--output", "json")
    assert code == 2 and records(out)[0]["error"]["code"] == "COMMAND_REQUIRED"
    assert routed == [("node", "start"), ("node", "status"), ("node", "stop"), ("node", "stop")]


def test_human_node_run_never_reaches_the_legacy_parser(seam, clean_env, monkeypatch, capsys):
    monkeypatch.setattr(kli, "_legacy_parser", lambda: pytest.fail("legacy parser built"))
    code, out, err = main(capsys, "node", "run", *ADDR, "--expected-aid", AID)
    assert code == 8 and "CONFIRMATION_REQUIRED" in err


def test_other_upgraded_leaves_keep_the_finite_branch(clean_env, monkeypatch, capsys):
    monkeypatch.setattr(kli, "_dispatch_node", lambda *a, **k: pytest.fail("node branch used"))
    code, out, err = main(capsys, "version", "--output", "json", "--timeout", "5", "--once")
    assert code == 0 and records(out)[0]["ok"] is True


# ---------------------------------------------------------------------------
# Discovery stays inert: poisoned implementation imports, secrets, HOME, selectors
# ---------------------------------------------------------------------------

_POISON = textwrap.dedent(r"""
    import importlib.abc, json, sys
    BLOCKED = ("keri.cli.commands.node.run", "keri.cli.common.node_options", "keri.cli.common.node_addressing",
               "keri.cli.services.node_planning", "keri.cli.services.node_runtime", "keri.cli.services.node_witness",
               "keri.cli.services.node_coordination", "keri.cli.services.node_admission", "keri.app", "keri.db",
               "keri.vdr", "hio.base", "hio.core", "lmdb", "multicommand")
    class Poison(importlib.abc.MetaPathFinder):
        def find_spec(self, name, path=None, target=None):
            if name in BLOCKED or name.startswith(tuple(b + "." for b in BLOCKED)):
                raise ImportError("poisoned import " + name)
    sys.meta_path.insert(0, Poison())
    from keri.cli.kli import main
    code = main(sys.argv[1:])
    sys.stderr.write("\nLOADED " + json.dumps(sorted(m for m in sys.modules if m.startswith(BLOCKED))) + "\n")
    sys.stderr.write("KERI " + sys.modules["keri"].__file__ + "\n")
    sys.exit(code)
""")


@pytest.mark.parametrize("argv", [("node", "run", "--help"), ("node", "run", "-h"),
                                  ("node", "run", "--describe", "--output", "json"),
                                  ("schema", "node", "run", "--output", "json"),
                                  ("schema", "node", "--output", "json"), ("capabilities", "--output", "json"),
                                  ("node", "run", "--describe")])
def test_help_describe_schema_and_capabilities_are_offline_and_inert(tmp_path, argv):
    poison_home = tmp_path / "home-is-a-file"
    poison_home.write_text("x")
    env = {k: v for k, v in os.environ.items() if not k.startswith("KLI_")}
    import keri
    env.update({"HOME": str(poison_home), "KLI_NODE": "/virtual/" + SECRET + "/p.json",
                "KLI_HEAD_DIR": "/virtual/" + SECRET, "KLI_KEYSTORE_PASSCODE": SECRET, "NO_COLOR": "1",
                # the keri under test, whichever interpreter runs this suite; -P keeps cwd off sys.path
                "PYTHONPATH": os.path.dirname(os.path.dirname(os.path.abspath(keri.__file__))),
                "PYTHONNOUSERSITE": "1"})
    res = subprocess.run([sys.executable, "-P", "-c", _POISON, *argv], capture_output=True, text=True, env=env,
                         cwd=str(tmp_path), stdin=subprocess.DEVNULL, timeout=120)
    assert res.returncode == 0, res.stderr[-800:]
    assert res.stderr.strip().splitlines()[-2:] == ["LOADED []", "KERI " + os.path.abspath(keri.__file__)]
    assert SECRET not in res.stdout and "/virtual" not in res.stdout
    if "json" in argv:
        doc = json.loads(res.stdout)
        assert doc["ok"] is True
        if argv[0] == "node" or argv[:3] == ("schema", "node", "run"):
            assert doc["data"]["path"] == ["node", "run"] and doc["data"]["status"] == "upgraded"
    elif "--describe" not in argv:
        assert "--expected-aid" in res.stdout and "--passcode-file" in res.stdout


def test_discovery_refuses_execution_controls_without_reading_them(capsys, clean_env):
    code, out, err = main(capsys, "node", "run", "--describe", "--output", "json", "--passcode-file", "/x")
    assert code == 2 and records(out)[0]["error"]["code"] == "INVALID_ARGUMENT"


def test_the_descriptor_declares_the_packet_effects_and_no_preview_or_token():
    from keri.cli.common import catalog
    d = catalog.describe(("node", "run"))
    assert d["mutability"] == "network-coord"
    assert set(d["effects"]) == {"read", "local-write", "kel-irreversible", "tel-irreversible", "network-coord"}
    flags = {f for p in d["parameters"] for f in p["flags"]}
    assert not flags & {"--dry-run", "--confirm-token", "--once", "--timeout", "--passcode"}
    assert not any(p["secret"] for p in d["parameters"]) and d["features"] == ["--yes"]
    assert d["formats"] == ["human", "json", "ndjson"] and 10 not in d["exit_codes"]
    for word in ("Process:", "IPC:", "Logs:", "--passcode-file", "--passcode-fd", "SIGTERM"):
        assert word in d["summary"], word


# ---------------------------------------------------------------------------
# A real process: a real signal after the ready item ends in one terminal record
# ---------------------------------------------------------------------------

_SIGNAL_CHILD = textwrap.dedent(r"""
    import os, sys, time, types
    from types import MappingProxyType
    from keri.cli.services.types import Observation, ServiceFailure, ServiceOutcome
    AID = sys.argv[1]
    def run_node(address, **kw):
        kw["publish"]({"schema_version": "1", "kind": "keri.node.ready", "role": "witness", "pid": os.getpid(),
                       "generation": "0" * 32, "aid": AID, "ports": {"http": address.http_port,
                                                                    "tcp": address.tcp_port},
                       "oobis": ["http://127.0.0.1:%d/oobi/%s/controller" % (address.http_port, AID)]})
        deadline = time.monotonic() + 60
        while kw["observe"]() is None and time.monotonic() < deadline:
            time.sleep(0.01)
        sys.stderr.write("OBSERVED %s CANCEL %s\n" % (kw["observe"](), kw["budget"].cancel.requested))
        return ServiceOutcome(value=None, failure=ServiceFailure(kind="interrupted", code="INTERRUPTED"),
                              observation=Observation(local="changed", network="complete", cleanup="complete",
                                                      stage="drain", aid=None, sn=None, said=None))
    module = types.ModuleType("keri.cli.services.node_runtime")
    module.run_node = run_node
    sys.modules[module.__name__] = module
    from keri.cli.kli import main
    sys.exit(main(sys.argv[2:]))
""")


@pytest.mark.parametrize("signum", [signal.SIGTERM, signal.SIGINT])
def test_a_real_signal_after_ready_drains_to_one_interrupted_record(tmp_path, signum):
    env = {k: v for k, v in os.environ.items() if not k.startswith("KLI_")}
    child = subprocess.Popen([sys.executable, "-c", _SIGNAL_CHILD, AID, "--output", "ndjson", *RUN[:-1], "--yes"],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, text=True,
                             env=env, cwd=str(tmp_path))
    try:
        first = json.loads(child.stdout.readline())
        assert first["meta"]["record_type"] == "item" and first["data"]["aid"] == AID
        child.send_signal(signum)
        rest, err = child.communicate(timeout=60)
    finally:
        if child.poll() is None:
            child.kill()
            child.communicate()
    recs = records(rest)
    assert child.returncode == 130 and len(recs) == 1, (rest, err)
    assert recs[0]["meta"]["sequence"] == 1 and recs[0]["error"]["code"] == "INTERRUPTED" and recs[0]["data"] is None
    assert err.strip() == f"OBSERVED {int(signum)} CANCEL True"


# ---------------------------------------------------------------------------
# W-104 (M1 N): --role mailbox through the real entrypoint, service doubled
# ---------------------------------------------------------------------------

MBX_ADDR = ("--head-dir", "/srv/nodes/post", "--name", "post", "--base", "east", "--alias", "box",
            "--http", "5641", "--no-tcp")
MBX_RUN = ("node", "run", "--role", "mailbox", *MBX_ADDR, "--expected-aid", AID, "--yes")


def ready2_for(address, aid=AID, pid=None):
    return MappingProxyType({"schema_version": "2", "kind": "keri.node.ready", "role": "mailbox",
                             "pid": os.getpid() if pid is None else pid, "generation": GEN, "aid": aid,
                             "ports": MappingProxyType({"http": address.http_port, "tcp": address.tcp_port}),
                             "oobis": (f"http://127.0.0.1:{address.http_port}/oobi/{aid}/controller",)})


STOPPED2 = MappingProxyType({"schema_version": "2", "kind": "keri.node.stopped", "role": "mailbox",
                             "generation": GEN, "aid": AID, "reason": "duration-expired"})


def mailbox_success(address, kw):
    kw["publish"](ready2_for(address))
    return ServiceOutcome(value=STOPPED2, failure=None, observation=_obs())


def _mbx(capsys, *extra, argv=MBX_RUN):
    r = pipe_with(SECRET)
    try:
        return main(capsys, *argv, *extra, "--passcode-fd", str(r))
    finally:
        os.close(r)


def test_mailbox_reaches_the_seam_with_the_explicit_address_role_and_capability(seam, clean_env, capsys):
    from keri.cli.services.node_planning import NodeAddress
    seam.behaviour = mailbox_success
    got = []

    def consume(address, kw):
        got.append(kw["passcode"]())
        return mailbox_success(address, kw)
    seam.behaviour = consume
    code, out, err = _mbx(capsys, "--output", "ndjson", "--duration", "30")
    assert code == 0 and err == "", err
    address, kw, _ = seam.calls[0]
    assert set(kw) == KEYWORDS and type(address) is NodeAddress
    assert (address.head_dir, address.name, address.base, address.alias, address.http_port, address.tcp_port) == \
        ("/srv/nodes/post", "post", "east", "box", 5641, None)
    assert kw["role"] == "mailbox" and kw["expected_aid"] == AID and kw["duration_s"] == 30.0 and got == [SECRET]
    recs = records(out)
    assert [(r["meta"]["record_type"], r["meta"]["sequence"]) for r in recs] == [("item", 0), ("result", 1)]
    assert recs[0]["data"] == {**ready2_for(address), "ports": {"http": 5641, "tcp": None},
                               "oobis": [f"http://127.0.0.1:5641/oobi/{AID}/controller"]}
    assert recs[1]["data"] == dict(STOPPED2) and SECRET not in out + err


@pytest.mark.parametrize("mode", ["json", "human"])
def test_mailbox_json_is_final_only_and_human_names_the_role(seam, clean_env, capsys, mode):
    seam.behaviour = mailbox_success
    code, out, err = _mbx(capsys, "--output", mode)
    assert code == 0 and err == ""
    if mode == "json":
        recs = records(out)
        assert len(recs) == 1 and recs[0]["data"] == dict(STOPPED2)
    else:
        first, last = out.splitlines()
        assert first.startswith(f"mailbox ready: aid {AID} http 5641 tcp disabled oobi ")
        assert last == f"mailbox stopped: duration expired, generation {GEN}"


MBX_REFUSALS = [
    (("node", "run", "--role", "mailbox", *MBX_ADDR, "--expected-aid", AID, "--yes"), "INPUT_REQUIRED", 8),
    ((*MBX_RUN[:-1], "--passcode-fd", "9"), "CONFIRMATION_REQUIRED", 8),
    (("node", "run", "--role", "mailbox", *MBX_ADDR, "--yes", "--passcode-fd", "9"), "INVALID_ARGUMENT", 2),
    (("node", "run", "--role", "mailbox", "--head-dir", "/srv/nodes/post", "--alias", "box", "--tcp", "5642",
      "--expected-aid", AID, "--yes", "--passcode-fd", "9"), "INVALID_ARGUMENT", 2),
    ((*MBX_RUN, "--passcode-fd", "9", "--role", "mailbox"), "INVALID_ARGUMENT", 2),
    ((*MBX_RUN, "--passcode-fd", "9", "--timeout", "5"), "UNSUPPORTED_CAPABILITY", 2),
    ((*MBX_RUN, "--passcode-fd", "9", "--dry-run"), "UNRECOGNIZED_ARGUMENT", 2),
    (("node", "run", "--role", "Mailbox", *MBX_ADDR, "--expected-aid", AID, "--yes", "--passcode-fd", "9"),
     "INVALID_ARGUMENT", 2),
]


@pytest.mark.parametrize("argv,code,exit_code", MBX_REFUSALS, ids=[str(i) for i in range(len(MBX_REFUSALS))])
@pytest.mark.parametrize("mode", ["json", "ndjson", "human"])
def test_mailbox_refusals_happen_before_profile_secret_import_or_service(seam, clean_env, spies, monkeypatch, capsys,
                                                                         argv, code, exit_code, mode):
    monkeypatch.delitem(sys.modules, "keri.cli.commands.node.run", raising=False)
    got, out, err = main(capsys, "--output", mode, *argv)
    assert got == exit_code and seam.calls == [] and spies == []
    assert "keri.cli.commands.node.run" not in sys.modules
    if mode == "human":
        assert out == "" and f"[{code}]" in err
    else:
        recs = records(out)
        assert err == "" and len(recs) == 1 and recs[0]["error"]["code"] == code


@pytest.mark.parametrize("missing", ["--head-dir", "--name", "--base", "--alias", "--http", "--no-tcp"])
def test_a_mailbox_address_missing_an_explicit_field_stops_before_secrets(seam, clean_env, spies, monkeypatch,
                                                                         capsys, missing):
    monkeypatch.setenv("KLI_HEAD_DIR", "/srv/nodes/post")
    address = list(MBX_ADDR)
    i = address.index(missing)
    del address[i:i + (1 if missing == "--no-tcp" else 2)]
    code, out, err = main(capsys, "node", "run", "--role", "mailbox", *address, "--expected-aid", AID, "--yes",
                          "--passcode-fd", "9", "--output", "json")
    assert code == 2 and spies == ["resolve"] and seam.calls == []
    assert records(out)[0]["error"]["code"] == "INVALID_ARGUMENT"


def _write_profile(profile_dir, doc, name="node.json"):
    prof = os.path.join(profile_dir, name)
    with open(prof, "w") as f:
        json.dump(doc, f)
    os.chmod(prof, 0o600)
    return prof


PROFILE_V2 = {"schema_version": "2", "kind": "keri.node.profile", "role": "mailbox", "head_dir": "/srv/nodes/post",
              "name": "post", "base": "east", "alias": "box", "http_port": 5641, "tcp_port": None}
PROFILE_V1 = {"schema_version": "1", "kind": "keri.node.profile", "role": "witness", "head_dir": "/srv/nodes/east",
              "name": "witness", "base": "", "alias": "east", "http_port": 5631, "tcp_port": None}


def test_a_mailbox_profile_is_read_once_and_the_child_never_needs_it(seam, clean_env, profile_dir, monkeypatch,
                                                                     capsys):
    from keri.cli.common import node_addressing
    prof = _write_profile(profile_dir, PROFILE_V2)
    reads = []
    real = node_addressing._read_profile
    monkeypatch.setattr(node_addressing, "_read_profile", lambda path: reads.append(1) or real(path))
    monkeypatch.setenv("KLI_NODE", "/virtual/" + SECRET + "/ignored.json")      # shadowed by --node
    seam.behaviour = mailbox_success
    code, out, err = _mbx(capsys, "--output", "json", argv=("node", "run", "--role", "mailbox", "--node", prof,
                                                            "--expected-aid", AID, "--yes"))
    assert code == 0 and reads == [1], (out, err)
    address = seam.calls[0][0]
    assert (address.head_dir, address.name, address.base, address.alias, address.http_port, address.tcp_port) == \
        ("/srv/nodes/post", "post", "east", "box", 5641, None)
    assert prof not in out and SECRET not in out + err


PROFILE_V3 = {"schema_version": "3", "kind": "keri.node.profile", "role": "watcher", "head_dir": "/srv/nodes/watch",
              "name": "watch", "base": "east", "alias": "eye", "http_port": 5651, "tcp_port": None}


@pytest.mark.parametrize("doc,role", [(PROFILE_V1, "mailbox"), (PROFILE_V2, "witness"),
                                      ({**PROFILE_V2, "tcp_port": 5642}, "mailbox"), (PROFILE_V3, "witness"),
                                      (PROFILE_V3, "mailbox"), (PROFILE_V2, "watcher"), (PROFILE_V1, "watcher"),
                                      ({**PROFILE_V3, "tcp_port": 5642}, "watcher"),
                                      ({**PROFILE_V3, "role": "mailbox"}, "watcher")])
def test_the_wrong_profile_for_the_role_stops_before_secrets(seam, clean_env, spies, profile_dir, capsys, doc, role):
    prof = _write_profile(profile_dir, doc)
    argv = ["node", "run", "--node", prof, "--expected-aid", AID, "--yes", "--output", "json"]
    if role != "witness":
        argv[2:2] = ["--role", role]
        argv += ["--passcode-fd", "9"]
    code, out, err = main(capsys, *argv)
    assert code == 2 and spies == ["resolve"] and seam.calls == []
    assert records(out)[0]["error"]["code"] == "INVALID_ARGUMENT" and prof not in out


@pytest.mark.parametrize("bad", ["v1-ready", "tcp", "float-pid", "other-pid", "aid"])
def test_a_mailbox_ready_of_the_wrong_branch_is_refused_before_any_item(seam, clean_env, capsys, bad):
    refused = []

    def publish_bad(address, kw):
        data = {"v1-ready": ready_for(address), "tcp": {**ready2_for(address), "ports": {"http": 5641, "tcp": 5642}},
                "float-pid": {**ready2_for(address), "pid": float(os.getpid())},
                "other-pid": ready2_for(address, pid=os.getpid() + 1), "aid": ready2_for(address, aid="Bother")}[bad]
        try:
            kw["publish"](data)
        except Exception as error:                      # noqa: BLE001 - the service sees the refusal
            refused.append(type(error).__name__)
        return ServiceOutcome(value=STOPPED2, failure=None, observation=_obs())
    seam.behaviour = publish_bad
    code, out, err = _mbx(capsys, "--output", "ndjson")
    recs = records(out)
    assert refused == ["KliError"] and code == 1
    assert len(recs) == 1 and recs[0]["meta"]["record_type"] == "result" and recs[0]["data"] is None
    assert recs[0]["error"]["code"] == "INTERNAL_ERROR"


@pytest.mark.parametrize("value", [STOPPED, {**STOPPED2, "role": "witness"}, {**STOPPED2, "generation": "f" * 32}])
def test_a_mailbox_success_of_the_wrong_branch_is_internal(seam, clean_env, capsys, value):
    def wrong(address, kw):
        kw["publish"](ready2_for(address))
        return ServiceOutcome(value=value, failure=None, observation=_obs())
    seam.behaviour = wrong
    code, out, err = _mbx(capsys, "--output", "ndjson")
    recs = records(out)
    assert code == 1 and [r["meta"]["record_type"] for r in recs] == ["item", "result"]
    assert recs[1]["data"] is None and recs[1]["error"]["code"] == "INTERNAL_ERROR"


@pytest.mark.parametrize("shape", ["v2", "v3"])
def test_a_witness_run_is_unchanged_and_refuses_the_mailbox_and_watcher_shapes(seam, clean_env, capsys, shape):
    code, out, err = main(capsys, *RUN, "--output", "json")
    assert code == 0 and records(out)[0]["data"] == dict(STOPPED) and seam.calls[0][1]["role"] == "witness"

    def publish_other(address, kw):
        with pytest.raises(Exception):
            kw["publish"]((ready2_for if shape == "v2" else ready3_for)(address))
        return ServiceOutcome(value=STOPPED, failure=None, observation=_obs())
    seam.behaviour = publish_other
    code, out, err = main(capsys, *RUN, "--output", "json")
    assert code == 1 and records(out)[0]["error"]["code"] == "INTERNAL_ERROR"


def test_the_run_descriptor_offers_five_roles_and_embeds_every_alternative_in_order():
    from keri.cli.common import catalog
    d = catalog.describe(("node", "run"))
    role = d["input_schema"]["properties"]["role"]
    assert role == {"type": "string", "enum": ["witness", "mailbox", "watcher", "registrar", "observer"],
                    "default": "witness"}
    assert d["item_schema"] == node_options.embedded("ready") and d["result_schema"] == node_options.embedded("stopped")
    assert [b["$id"] for b in d["item_schema"]["anyOf"]] == [f"urn:keri:kli:node-ready:{v}" for v in (1, 2, 3, 4, 5)]
    assert [b["$id"] for b in d["result_schema"]["anyOf"]] == [f"urn:keri:kli:node-run-result:{v}"
                                                               for v in (1, 2, 3, 4, 5)]
    assert list(d["item_schema"]) == ["anyOf"] and list(d["result_schema"]) == ["anyOf"]
    for word in ("witness (the default), mailbox, watcher, registrar or observer", "--no-tcp",
                 "four installation locks", "three installation locks", "v2", "v3 (role watcher, tcp null)",
                 "it never receipts", "v4 profile only a registrar", "v4 (role registrar, tcp null, no OOBIs)",
                 "v5 profile only an observer", "v5 (role observer, tcp null, no OOBIs)",
                 "authenticated status lookups of its provisioned readers", "every 300 seconds",
                 "it never issues, receipts or publishes an OOBI"):
        assert word in d["summary"], word
    assert d["summary"].count("it never issues, receipts or publishes an OOBI") == 2


# ---------------------------------------------------------------------------
# W-119 (W1 N): --role watcher through the real entrypoint, service doubled
# ---------------------------------------------------------------------------

WATCH_ADDR = ("--head-dir", "/srv/nodes/watch", "--name", "watch", "--base", "east", "--alias", "eye",
              "--http", "5651", "--no-tcp")
WATCH_RUN = ("node", "run", "--role", "watcher", *WATCH_ADDR, "--expected-aid", AID, "--yes")


def ready3_for(address, aid=AID, pid=None):
    return MappingProxyType({"schema_version": "3", "kind": "keri.node.ready", "role": "watcher",
                             "pid": os.getpid() if pid is None else pid, "generation": GEN, "aid": aid,
                             "ports": MappingProxyType({"http": address.http_port, "tcp": address.tcp_port}),
                             "oobis": (f"http://127.0.0.1:{address.http_port}/oobi/{aid}/controller",)})


STOPPED3 = MappingProxyType({"schema_version": "3", "kind": "keri.node.stopped", "role": "watcher",
                             "generation": GEN, "aid": AID, "reason": "duration-expired"})


def watcher_success(address, kw):
    kw["publish"](ready3_for(address))
    return ServiceOutcome(value=STOPPED3, failure=None, observation=_obs())


def test_watcher_reaches_the_seam_with_the_explicit_address_role_and_capability(seam, clean_env, capsys):
    from keri.cli.services.node_planning import NodeAddress
    got = []

    def consume(address, kw):
        got.append(kw["passcode"]())
        return watcher_success(address, kw)
    seam.behaviour = consume
    code, out, err = _mbx(capsys, "--output", "ndjson", "--duration", "30", argv=WATCH_RUN)
    assert code == 0 and err == "", err
    address, kw, _ = seam.calls[0]
    assert set(kw) == KEYWORDS and type(address) is NodeAddress
    assert (address.head_dir, address.name, address.base, address.alias, address.http_port, address.tcp_port) == \
        ("/srv/nodes/watch", "watch", "east", "eye", 5651, None)
    assert kw["role"] == "watcher" and kw["expected_aid"] == AID and kw["duration_s"] == 30.0 and got == [SECRET]
    recs = records(out)
    assert [(r["meta"]["record_type"], r["meta"]["sequence"]) for r in recs] == [("item", 0), ("result", 1)]
    assert recs[0]["data"] == {**ready3_for(address), "ports": {"http": 5651, "tcp": None},
                               "oobis": [f"http://127.0.0.1:5651/oobi/{AID}/controller"]}
    assert recs[1]["data"] == dict(STOPPED3) and SECRET not in out + err


@pytest.mark.parametrize("mode", ["json", "human"])
def test_watcher_json_is_final_only_and_human_names_the_role(seam, clean_env, capsys, mode):
    seam.behaviour = watcher_success
    code, out, err = _mbx(capsys, "--output", mode, argv=WATCH_RUN)
    assert code == 0 and err == ""
    if mode == "json":
        recs = records(out)
        assert len(recs) == 1 and recs[0]["data"] == dict(STOPPED3)
    else:
        first, last = out.splitlines()
        assert first.startswith(f"watcher ready: aid {AID} http 5651 tcp disabled oobi ")
        assert last == f"watcher stopped: duration expired, generation {GEN}"


WATCH_REFUSALS = [
    (("node", "run", "--role", "watcher", *WATCH_ADDR, "--expected-aid", AID, "--yes"), "INPUT_REQUIRED", 8),
    ((*WATCH_RUN[:-1], "--passcode-fd", "9"), "CONFIRMATION_REQUIRED", 8),
    (("node", "run", "--role", "watcher", *WATCH_ADDR, "--yes", "--passcode-fd", "9"), "INVALID_ARGUMENT", 2),
    (("node", "run", "--role", "watcher", "--head-dir", "/srv/nodes/watch", "--alias", "eye", "--tcp", "5642",
      "--expected-aid", AID, "--yes", "--passcode-fd", "9"), "INVALID_ARGUMENT", 2),
    ((*WATCH_RUN, "--passcode-fd", "9", "--role", "watcher"), "INVALID_ARGUMENT", 2),
    ((*WATCH_RUN, "--passcode-fd", "9", "--timeout", "5"), "UNSUPPORTED_CAPABILITY", 2),
    ((*WATCH_RUN, "--passcode-fd", "9", "--dry-run"), "UNRECOGNIZED_ARGUMENT", 2),
    ((*WATCH_RUN, "--passcode-fd", "9", "--once"), "UNSUPPORTED_CAPABILITY", 2),
    (("node", "run", "--role", "Watcher", *WATCH_ADDR, "--expected-aid", AID, "--yes", "--passcode-fd", "9"),
     "INVALID_ARGUMENT", 2),
]


@pytest.mark.parametrize("argv,code,exit_code", WATCH_REFUSALS, ids=[str(i) for i in range(len(WATCH_REFUSALS))])
@pytest.mark.parametrize("mode", ["json", "ndjson", "human"])
def test_watcher_refusals_happen_before_profile_secret_import_or_service(seam, clean_env, spies, monkeypatch, capsys,
                                                                         argv, code, exit_code, mode):
    monkeypatch.delitem(sys.modules, "keri.cli.commands.node.run", raising=False)
    got, out, err = main(capsys, "--output", mode, *argv)
    assert got == exit_code and seam.calls == [] and spies == []
    assert "keri.cli.commands.node.run" not in sys.modules
    if mode == "human":
        assert out == "" and f"[{code}]" in err
    else:
        recs = records(out)
        assert err == "" and len(recs) == 1 and recs[0]["error"]["code"] == code


@pytest.mark.parametrize("missing", ["--head-dir", "--name", "--base", "--alias", "--http", "--no-tcp"])
def test_a_watcher_address_missing_an_explicit_field_stops_before_secrets(seam, clean_env, spies, monkeypatch,
                                                                         capsys, missing):
    monkeypatch.setenv("KLI_HEAD_DIR", "/srv/nodes/watch")
    address = list(WATCH_ADDR)
    i = address.index(missing)
    del address[i:i + (1 if missing == "--no-tcp" else 2)]
    code, out, err = main(capsys, "node", "run", "--role", "watcher", *address, "--expected-aid", AID, "--yes",
                          "--passcode-fd", "9", "--output", "json")
    assert code == 2 and spies == ["resolve"] and seam.calls == []
    assert records(out)[0]["error"]["code"] == "INVALID_ARGUMENT"


def test_a_watcher_profile_is_read_once_and_the_child_never_needs_it(seam, clean_env, profile_dir, monkeypatch,
                                                                     capsys):
    from keri.cli.common import node_addressing
    prof = _write_profile(profile_dir, PROFILE_V3)
    reads = []
    real = node_addressing._read_profile
    monkeypatch.setattr(node_addressing, "_read_profile", lambda path: reads.append(1) or real(path))
    monkeypatch.setenv("KLI_NODE", "/virtual/" + SECRET + "/ignored.json")      # shadowed by --node
    seam.behaviour = watcher_success
    code, out, err = _mbx(capsys, "--output", "json", argv=("node", "run", "--role", "watcher", "--node", prof,
                                                            "--expected-aid", AID, "--yes"))
    assert code == 0 and reads == [1], (out, err)
    address = seam.calls[0][0]
    assert (address.head_dir, address.name, address.base, address.alias, address.http_port, address.tcp_port) == \
        ("/srv/nodes/watch", "watch", "east", "eye", 5651, None)
    assert prof not in out and SECRET not in out + err


@pytest.mark.parametrize("bad", ["v1-ready", "v2-ready", "tcp", "float-pid", "other-pid", "aid", "mailbox-role"])
def test_a_watcher_ready_of_the_wrong_branch_is_refused_before_any_item(seam, clean_env, capsys, bad):
    refused = []

    def publish_bad(address, kw):
        data = {"v1-ready": ready_for(address), "v2-ready": ready2_for(address),
                "tcp": {**ready3_for(address), "ports": {"http": 5651, "tcp": 5642}},
                "float-pid": {**ready3_for(address), "pid": float(os.getpid())},
                "other-pid": ready3_for(address, pid=os.getpid() + 1), "aid": ready3_for(address, aid="Bother"),
                "mailbox-role": {**ready3_for(address), "role": "mailbox"}}[bad]
        try:
            kw["publish"](data)
        except Exception as error:                      # noqa: BLE001 - the service sees the refusal
            refused.append(type(error).__name__)
        return ServiceOutcome(value=STOPPED3, failure=None, observation=_obs())
    seam.behaviour = publish_bad
    code, out, err = _mbx(capsys, "--output", "ndjson", argv=WATCH_RUN)
    recs = records(out)
    assert refused == ["KliError"] and code == 1
    assert len(recs) == 1 and recs[0]["meta"]["record_type"] == "result" and recs[0]["data"] is None
    assert recs[0]["error"]["code"] == "INTERNAL_ERROR"


@pytest.mark.parametrize("value", [STOPPED, STOPPED2, {**STOPPED3, "role": "mailbox"},
                                   {**STOPPED3, "schema_version": "2"}, {**STOPPED3, "generation": "f" * 32},
                                   {**STOPPED3, "reason": "signal"}])
def test_a_watcher_success_of_the_wrong_branch_is_internal(seam, clean_env, capsys, value):
    def wrong(address, kw):
        kw["publish"](ready3_for(address))
        return ServiceOutcome(value=value, failure=None, observation=_obs())
    seam.behaviour = wrong
    code, out, err = _mbx(capsys, "--output", "ndjson", argv=WATCH_RUN)
    recs = records(out)
    assert code == 1 and [r["meta"]["record_type"] for r in recs] == ["item", "result"]
    assert recs[1]["data"] is None and recs[1]["error"]["code"] == "INTERNAL_ERROR"


def test_a_mailbox_run_refuses_the_v3_watcher_ready_and_stopped(seam, clean_env, capsys):
    def publish_v3(address, kw):
        with pytest.raises(Exception):
            kw["publish"](ready3_for(address))
        return ServiceOutcome(value=STOPPED2, failure=None, observation=_obs())
    seam.behaviour = publish_v3
    code, out, err = _mbx(capsys, "--output", "json")
    assert code == 1 and records(out)[0]["error"]["code"] == "INTERNAL_ERROR"

    def stopped_v3(address, kw):
        kw["publish"](ready2_for(address))
        return ServiceOutcome(value=STOPPED3, failure=None, observation=_obs())
    seam.behaviour = stopped_v3
    code, out, err = _mbx(capsys, "--output", "ndjson")
    recs = records(out)
    assert code == 1 and recs[-1]["error"]["code"] == "INTERNAL_ERROR"


# ---------------------------------------------------------------------------
# W-136 (P8-CHO N): --role registrar through the real entrypoint, service doubled
# ---------------------------------------------------------------------------

REG_ADDR = ("--head-dir", "/srv/nodes/pub", "--name", "pub", "--base", "east", "--alias", "reg",
            "--http", "5661", "--no-tcp")
REG_RUN = ("node", "run", "--role", "registrar", *REG_ADDR, "--expected-aid", AID, "--yes")
PROFILE_V4 = {"schema_version": "4", "kind": "keri.node.profile", "role": "registrar", "head_dir": "/srv/nodes/pub",
              "name": "pub", "base": "east", "alias": "reg", "http_port": 5661, "tcp_port": None}


def ready4_for(address, aid=AID, pid=None, oobis=()):
    return MappingProxyType({"schema_version": "4", "kind": "keri.node.ready", "role": "registrar",
                             "pid": os.getpid() if pid is None else pid, "generation": GEN, "aid": aid,
                             "ports": MappingProxyType({"http": address.http_port, "tcp": address.tcp_port}),
                             "oobis": tuple(oobis)})


STOPPED4 = MappingProxyType({"schema_version": "4", "kind": "keri.node.stopped", "role": "registrar",
                             "generation": GEN, "aid": AID, "reason": "duration-expired"})


def registrar_success(address, kw):
    kw["publish"](ready4_for(address))
    return ServiceOutcome(value=STOPPED4, failure=None, observation=_obs())


def test_registrar_reaches_the_seam_with_the_explicit_address_role_and_capability(seam, clean_env, capsys):
    from keri.cli.services.node_planning import NodeAddress
    got = []

    def consume(address, kw):
        got.append(kw["passcode"]())
        return registrar_success(address, kw)
    seam.behaviour = consume
    code, out, err = _mbx(capsys, "--output", "ndjson", "--duration", "30", argv=REG_RUN)
    assert code == 0 and err == "", err
    address, kw, _ = seam.calls[0]
    assert set(kw) == KEYWORDS and type(address) is NodeAddress
    assert (address.head_dir, address.name, address.base, address.alias, address.http_port, address.tcp_port) == \
        ("/srv/nodes/pub", "pub", "east", "reg", 5661, None)
    assert kw["role"] == "registrar" and kw["expected_aid"] == AID and kw["duration_s"] == 30.0 and got == [SECRET]
    recs = records(out)
    assert [(r["meta"]["record_type"], r["meta"]["sequence"]) for r in recs] == [("item", 0), ("result", 1)]
    assert recs[0]["data"] == {**ready4_for(address), "ports": {"http": 5661, "tcp": None}, "oobis": []}
    assert recs[1]["data"] == dict(STOPPED4) and SECRET not in out + err


@pytest.mark.parametrize("mode", ["json", "human"])
def test_registrar_json_is_final_only_and_human_names_the_role_without_an_oobi(seam, clean_env, capsys, mode):
    seam.behaviour = registrar_success
    code, out, err = _mbx(capsys, "--output", mode, argv=REG_RUN)
    assert code == 0 and err == ""
    if mode == "json":
        recs = records(out)
        assert len(recs) == 1 and recs[0]["data"] == dict(STOPPED4)
    else:
        first, last = out.splitlines()
        assert first == f"registrar ready: aid {AID} http 5661 tcp disabled oobi none generation {GEN}"
        assert last == f"registrar stopped: duration expired, generation {GEN}"


def test_a_registrar_interrupt_after_ready_keeps_the_signal_exit(seam, clean_env, capsys):
    def interrupted(address, kw):
        kw["publish"](ready4_for(address))
        return ServiceOutcome(value=None, failure=ServiceFailure(kind="interrupted", code="INTERRUPTED"),
                              observation=_obs())
    seam.behaviour = interrupted
    code, out, err = _mbx(capsys, "--output", "ndjson", argv=REG_RUN)
    recs = records(out)
    assert code == 130 and [r["meta"]["record_type"] for r in recs] == ["item", "result"]
    assert recs[1]["data"] is None and recs[1]["error"]["code"] == "INTERRUPTED"


REG_REFUSALS = [
    (("node", "run", "--role", "registrar", *REG_ADDR, "--expected-aid", AID, "--yes"), "INPUT_REQUIRED", 8),
    ((*REG_RUN[:-1], "--passcode-fd", "9"), "CONFIRMATION_REQUIRED", 8),
    (("node", "run", "--role", "registrar", *REG_ADDR, "--yes", "--passcode-fd", "9"), "INVALID_ARGUMENT", 2),
    (("node", "run", "--role", "registrar", "--head-dir", "/srv/nodes/pub", "--alias", "reg", "--tcp", "5642",
      "--expected-aid", AID, "--yes", "--passcode-fd", "9"), "INVALID_ARGUMENT", 2),
    ((*REG_RUN, "--passcode-fd", "9", "--tcp", "5662"), "INVALID_ARGUMENT", 2),
    ((*REG_RUN, "--passcode-fd", "9", "--role", "registrar"), "INVALID_ARGUMENT", 2),
    ((*REG_RUN, "--passcode-fd", "9", "--timeout", "5"), "UNSUPPORTED_CAPABILITY", 2),
    ((*REG_RUN, "--passcode-fd", "9", "--dry-run"), "UNRECOGNIZED_ARGUMENT", 2),
    ((*REG_RUN, "--passcode-fd", "9", "--once"), "UNSUPPORTED_CAPABILITY", 2),
    ((*REG_RUN, "--passcode-fd", "9", "--capture-fd", "3"), "UNRECOGNIZED_ARGUMENT", 2),
    (("node", "run", "--role", "Registrar", *REG_ADDR, "--expected-aid", AID, "--yes", "--passcode-fd", "9"),
     "INVALID_ARGUMENT", 2),
    (("node", "run", "--role", "backer", *REG_ADDR, "--expected-aid", AID, "--yes", "--passcode-fd", "9"),
     "UNSUPPORTED_CAPABILITY", 2),
]


@pytest.mark.parametrize("argv,code,exit_code", REG_REFUSALS, ids=[str(i) for i in range(len(REG_REFUSALS))])
@pytest.mark.parametrize("mode", ["json", "ndjson", "human"])
def test_registrar_refusals_happen_before_profile_secret_import_or_service(seam, clean_env, spies, monkeypatch,
                                                                           capsys, argv, code, exit_code, mode):
    monkeypatch.delitem(sys.modules, "keri.cli.commands.node.run", raising=False)
    got, out, err = main(capsys, "--output", mode, *argv)
    assert got == exit_code and seam.calls == [] and spies == []
    assert "keri.cli.commands.node.run" not in sys.modules
    if mode == "human":
        assert out == "" and f"[{code}]" in err
    else:
        recs = records(out)
        assert err == "" and len(recs) == 1 and recs[0]["error"]["code"] == code


@pytest.mark.parametrize("missing", ["--head-dir", "--name", "--base", "--alias", "--http", "--no-tcp"])
def test_a_registrar_address_missing_an_explicit_field_stops_before_secrets(seam, clean_env, spies, monkeypatch,
                                                                           capsys, missing):
    monkeypatch.setenv("KLI_HEAD_DIR", "/srv/nodes/pub")
    address = list(REG_ADDR)
    i = address.index(missing)
    del address[i:i + (1 if missing == "--no-tcp" else 2)]
    code, out, err = main(capsys, "node", "run", "--role", "registrar", *address, "--expected-aid", AID, "--yes",
                          "--passcode-fd", "9", "--output", "json")
    assert code == 2 and spies == ["resolve"] and seam.calls == []
    assert records(out)[0]["error"]["code"] == "INVALID_ARGUMENT"


def test_a_registrar_profile_is_read_once_and_selects_the_address(seam, clean_env, profile_dir, monkeypatch, capsys):
    from keri.cli.common import node_addressing
    prof = _write_profile(profile_dir, PROFILE_V4)
    reads = []
    real = node_addressing._read_profile
    monkeypatch.setattr(node_addressing, "_read_profile", lambda path: reads.append(1) or real(path))
    monkeypatch.setenv("KLI_NODE", "/virtual/" + SECRET + "/ignored.json")      # shadowed by --node
    seam.behaviour = registrar_success
    code, out, err = _mbx(capsys, "--output", "json", argv=("node", "run", "--role", "registrar", "--node", prof,
                                                            "--expected-aid", AID, "--yes"))
    assert code == 0 and reads == [1], (out, err)
    address = seam.calls[0][0]
    assert (address.head_dir, address.name, address.base, address.alias, address.http_port, address.tcp_port) == \
        ("/srv/nodes/pub", "pub", "east", "reg", 5661, None)
    assert prof not in out and SECRET not in out + err


@pytest.mark.parametrize("doc,role", [(PROFILE_V4, "witness"), (PROFILE_V4, "mailbox"), (PROFILE_V4, "watcher"),
                                      (PROFILE_V3, "registrar"), (PROFILE_V2, "registrar"), (PROFILE_V1, "registrar"),
                                      ({**PROFILE_V4, "tcp_port": 5642}, "registrar"),
                                      ({**PROFILE_V4, "role": "watcher"}, "registrar"),
                                      ({**PROFILE_V4, "schema_version": "5", "role": "observer"}, "registrar")])
def test_the_wrong_profile_for_a_registrar_stops_before_secrets(seam, clean_env, spies, profile_dir, capsys, doc,
                                                                role):
    prof = _write_profile(profile_dir, doc)
    argv = ["node", "run", "--node", prof, "--expected-aid", AID, "--yes", "--output", "json"]
    if role != "witness":
        argv[2:2] = ["--role", role]
        argv += ["--passcode-fd", "9"]
    code, out, err = main(capsys, *argv)
    assert code == 2 and spies == ["resolve"] and seam.calls == []
    assert records(out)[0]["error"]["code"] == "INVALID_ARGUMENT" and prof not in out


@pytest.mark.parametrize("bad", ["v1-ready", "v2-ready", "v3-ready", "tcp", "float-pid", "other-pid", "aid",
                                 "watcher-role", "controller-oobi", "two-oobis", "version-5"])
def test_a_registrar_ready_of_the_wrong_branch_or_with_an_oobi_is_refused_before_any_item(seam, clean_env, capsys,
                                                                                          bad):
    refused = []

    def publish_bad(address, kw):
        url = f"http://127.0.0.1:{address.http_port}/oobi/{AID}/controller"
        data = {"v1-ready": ready_for(address), "v2-ready": ready2_for(address), "v3-ready": ready3_for(address),
                "tcp": {**ready4_for(address), "ports": {"http": 5661, "tcp": 5642}},
                "float-pid": {**ready4_for(address), "pid": float(os.getpid())},
                "other-pid": ready4_for(address, pid=os.getpid() + 1), "aid": ready4_for(address, aid="Bother"),
                "watcher-role": {**ready4_for(address), "role": "watcher"},
                "controller-oobi": ready4_for(address, oobis=(url,)),
                "two-oobis": ready4_for(address, oobis=(url, url)),
                "version-5": {**ready4_for(address), "schema_version": "5"}}[bad]
        try:
            kw["publish"](data)
        except Exception as error:                      # noqa: BLE001 - the service sees the refusal
            refused.append(type(error).__name__)
        return ServiceOutcome(value=STOPPED4, failure=None, observation=_obs())
    seam.behaviour = publish_bad
    code, out, err = _mbx(capsys, "--output", "ndjson", argv=REG_RUN)
    recs = records(out)
    assert refused == ["KliError"] and code == 1
    assert len(recs) == 1 and recs[0]["meta"]["record_type"] == "result" and recs[0]["data"] is None
    assert recs[0]["error"]["code"] == "INTERNAL_ERROR"


@pytest.mark.parametrize("value", [STOPPED, STOPPED2, STOPPED3, {**STOPPED4, "role": "watcher"},
                                   {**STOPPED4, "schema_version": "3"}, {**STOPPED4, "generation": "f" * 32},
                                   {**STOPPED4, "reason": "signal"}, {**STOPPED4, "extra": 1}])
def test_a_registrar_success_of_the_wrong_branch_is_internal(seam, clean_env, capsys, value):
    def wrong(address, kw):
        kw["publish"](ready4_for(address))
        return ServiceOutcome(value=value, failure=None, observation=_obs())
    seam.behaviour = wrong
    code, out, err = _mbx(capsys, "--output", "ndjson", argv=REG_RUN)
    recs = records(out)
    assert code == 1 and [r["meta"]["record_type"] for r in recs] == ["item", "result"]
    assert recs[1]["data"] is None and recs[1]["error"]["code"] == "INTERNAL_ERROR"


@pytest.mark.parametrize("argv,ready_of,stopped", [
    (MBX_RUN, ready2_for, STOPPED2), (WATCH_RUN, ready3_for, STOPPED3)])
def test_mailbox_and_watcher_runs_refuse_the_v4_registrar_ready_and_stopped(seam, clean_env, capsys, argv,
                                                                            ready_of, stopped):
    def publish_v4(address, kw):
        with pytest.raises(Exception):
            kw["publish"](ready4_for(address))
        return ServiceOutcome(value=stopped, failure=None, observation=_obs())
    seam.behaviour = publish_v4
    code, out, err = _mbx(capsys, "--output", "json", argv=argv)
    assert code == 1 and records(out)[0]["error"]["code"] == "INTERNAL_ERROR"

    def stopped_v4(address, kw):
        kw["publish"](ready_of(address))
        return ServiceOutcome(value=STOPPED4, failure=None, observation=_obs())
    seam.behaviour = stopped_v4
    code, out, err = _mbx(capsys, "--output", "ndjson", argv=argv)
    assert code == 1 and records(out)[-1]["error"]["code"] == "INTERNAL_ERROR"


def test_a_witness_run_refuses_the_v4_registrar_shape(seam, clean_env, capsys):
    def publish_v4(address, kw):
        with pytest.raises(Exception):
            kw["publish"](ready4_for(address))
        return ServiceOutcome(value=STOPPED, failure=None, observation=_obs())
    seam.behaviour = publish_v4
    code, out, err = main(capsys, *RUN, "--output", "json")
    assert code == 1 and records(out)[0]["error"]["code"] == "INTERNAL_ERROR"


# ---------------------------------------------------------------------------
# W-139 (P8-CHO N5): --role observer through the real entrypoint, service doubled
# ---------------------------------------------------------------------------

OBS_ADDR = ("--head-dir", "/srv/nodes/obs", "--name", "obs", "--base", "east", "--alias", "seer",
            "--http", "5671", "--no-tcp")
OBS_RUN = ("node", "run", "--role", "observer", *OBS_ADDR, "--expected-aid", AID, "--yes")
PROFILE_V5 = {"schema_version": "5", "kind": "keri.node.profile", "role": "observer", "head_dir": "/srv/nodes/obs",
              "name": "obs", "base": "east", "alias": "seer", "http_port": 5671, "tcp_port": None}


def ready5_for(address, aid=AID, pid=None, oobis=()):
    return MappingProxyType({"schema_version": "5", "kind": "keri.node.ready", "role": "observer",
                             "pid": os.getpid() if pid is None else pid, "generation": GEN, "aid": aid,
                             "ports": MappingProxyType({"http": address.http_port, "tcp": address.tcp_port}),
                             "oobis": tuple(oobis)})


STOPPED5 = MappingProxyType({"schema_version": "5", "kind": "keri.node.stopped", "role": "observer",
                             "generation": GEN, "aid": AID, "reason": "duration-expired"})


def observer_success(address, kw):
    kw["publish"](ready5_for(address))
    return ServiceOutcome(value=STOPPED5, failure=None, observation=_obs())


def test_observer_reaches_the_seam_with_the_explicit_address_role_and_capability(seam, clean_env, capsys):
    from keri.cli.services.node_planning import NodeAddress
    got = []

    def consume(address, kw):
        got.append(kw["passcode"]())
        return observer_success(address, kw)
    seam.behaviour = consume
    code, out, err = _mbx(capsys, "--output", "ndjson", "--duration", "30", argv=OBS_RUN)
    assert code == 0 and err == "", err
    address, kw, _ = seam.calls[0]
    assert set(kw) == KEYWORDS and type(address) is NodeAddress
    assert (address.head_dir, address.name, address.base, address.alias, address.http_port, address.tcp_port) == \
        ("/srv/nodes/obs", "obs", "east", "seer", 5671, None)
    assert kw["role"] == "observer" and kw["expected_aid"] == AID and kw["duration_s"] == 30.0 and got == [SECRET]
    recs = records(out)
    assert [(r["meta"]["record_type"], r["meta"]["sequence"]) for r in recs] == [("item", 0), ("result", 1)]
    assert recs[0]["data"] == {**ready5_for(address), "ports": {"http": 5671, "tcp": None}, "oobis": []}
    assert recs[1]["data"] == dict(STOPPED5) and SECRET not in out + err


@pytest.mark.parametrize("mode", ["json", "human"])
def test_observer_json_is_final_only_and_human_names_the_role_without_an_oobi(seam, clean_env, capsys, mode):
    seam.behaviour = observer_success
    code, out, err = _mbx(capsys, "--output", mode, argv=OBS_RUN)
    assert code == 0 and err == ""
    if mode == "json":
        recs = records(out)
        assert len(recs) == 1 and recs[0]["data"] == dict(STOPPED5)
    else:
        first, last = out.splitlines()
        assert first == f"observer ready: aid {AID} http 5671 tcp disabled oobi none generation {GEN}"
        assert last == f"observer stopped: duration expired, generation {GEN}"


def test_an_observer_interrupt_after_ready_keeps_the_signal_exit(seam, clean_env, capsys):
    def interrupted(address, kw):
        kw["publish"](ready5_for(address))
        return ServiceOutcome(value=None, failure=ServiceFailure(kind="interrupted", code="INTERRUPTED"),
                              observation=_obs())
    seam.behaviour = interrupted
    code, out, err = _mbx(capsys, "--output", "ndjson", argv=OBS_RUN)
    recs = records(out)
    assert code == 130 and [r["meta"]["record_type"] for r in recs] == ["item", "result"]
    assert recs[1]["data"] is None and recs[1]["error"]["code"] == "INTERRUPTED"


OBS_REFUSALS = [
    (("node", "run", "--role", "observer", *OBS_ADDR, "--expected-aid", AID, "--yes"), "INPUT_REQUIRED", 8),
    ((*OBS_RUN[:-1], "--passcode-fd", "9"), "CONFIRMATION_REQUIRED", 8),
    (("node", "run", "--role", "observer", *OBS_ADDR, "--yes", "--passcode-fd", "9"), "INVALID_ARGUMENT", 2),
    (("node", "run", "--role", "observer", "--head-dir", "/srv/nodes/obs", "--alias", "seer", "--tcp", "5642",
      "--expected-aid", AID, "--yes", "--passcode-fd", "9"), "INVALID_ARGUMENT", 2),
    ((*OBS_RUN, "--passcode-fd", "9", "--tcp", "5672"), "INVALID_ARGUMENT", 2),
    ((*OBS_RUN, "--passcode-fd", "9", "--tcp=5672"), "INVALID_ARGUMENT", 2),
    ((*OBS_RUN, "--passcode-fd", "9", "--role", "observer"), "INVALID_ARGUMENT", 2),
    ((*OBS_RUN, "--passcode-fd", "9", "--timeout", "5"), "UNSUPPORTED_CAPABILITY", 2),
    ((*OBS_RUN, "--passcode-fd", "9", "--dry-run"), "UNRECOGNIZED_ARGUMENT", 2),
    ((*OBS_RUN, "--passcode-fd", "9", "--once"), "UNSUPPORTED_CAPABILITY", 2),
    ((*OBS_RUN, "--passcode-fd", "9", "--capture-fd", "3"), "UNRECOGNIZED_ARGUMENT", 2),
    ((*OBS_RUN, "--passcode-fd", "9", "--manifest-fd", "3"), "UNRECOGNIZED_ARGUMENT", 2),
    (("node", "run", "--role", "Observer", *OBS_ADDR, "--expected-aid", AID, "--yes", "--passcode-fd", "9"),
     "INVALID_ARGUMENT", 2),
    (("node", "run", "--role", "backer", *OBS_ADDR, "--expected-aid", AID, "--yes", "--passcode-fd", "9"),
     "UNSUPPORTED_CAPABILITY", 2),
]


@pytest.mark.parametrize("argv,code,exit_code", OBS_REFUSALS, ids=[str(i) for i in range(len(OBS_REFUSALS))])
@pytest.mark.parametrize("mode", ["json", "ndjson", "human"])
def test_observer_refusals_happen_before_profile_secret_import_or_service(seam, clean_env, spies, monkeypatch,
                                                                          capsys, argv, code, exit_code, mode):
    monkeypatch.delitem(sys.modules, "keri.cli.commands.node.run", raising=False)
    got, out, err = main(capsys, "--output", mode, *argv)
    assert got == exit_code and seam.calls == [] and spies == []
    assert "keri.cli.commands.node.run" not in sys.modules
    if mode == "human":
        assert out == "" and f"[{code}]" in err
    else:
        recs = records(out)
        assert err == "" and len(recs) == 1 and recs[0]["error"]["code"] == code


@pytest.mark.parametrize("missing", ["--head-dir", "--name", "--base", "--alias", "--http", "--no-tcp"])
def test_an_observer_address_missing_an_explicit_field_stops_before_secrets(seam, clean_env, spies, monkeypatch,
                                                                           capsys, missing):
    monkeypatch.setenv("KLI_HEAD_DIR", "/srv/nodes/obs")
    address = list(OBS_ADDR)
    i = address.index(missing)
    del address[i:i + (1 if missing == "--no-tcp" else 2)]
    code, out, err = main(capsys, "node", "run", "--role", "observer", *address, "--expected-aid", AID, "--yes",
                          "--passcode-fd", "9", "--output", "json")
    assert code == 2 and spies == ["resolve"] and seam.calls == []
    assert records(out)[0]["error"]["code"] == "INVALID_ARGUMENT"


def test_an_observer_profile_is_read_once_and_selects_the_address(seam, clean_env, profile_dir, monkeypatch, capsys):
    from keri.cli.common import node_addressing
    prof = _write_profile(profile_dir, PROFILE_V5)
    reads = []
    real = node_addressing._read_profile
    monkeypatch.setattr(node_addressing, "_read_profile", lambda path: reads.append(1) or real(path))
    monkeypatch.setenv("KLI_NODE", "/virtual/" + SECRET + "/ignored.json")      # shadowed by --node
    seam.behaviour = observer_success
    code, out, err = _mbx(capsys, "--output", "json", argv=("node", "run", "--role", "observer", "--node", prof,
                                                            "--expected-aid", AID, "--yes"))
    assert code == 0 and reads == [1], (out, err)
    address = seam.calls[0][0]
    assert (address.head_dir, address.name, address.base, address.alias, address.http_port, address.tcp_port) == \
        ("/srv/nodes/obs", "obs", "east", "seer", 5671, None)
    assert prof not in out and SECRET not in out + err


@pytest.mark.parametrize("doc,role", [(PROFILE_V5, "witness"), (PROFILE_V5, "mailbox"), (PROFILE_V5, "watcher"),
                                      (PROFILE_V5, "registrar"), (PROFILE_V4, "observer"), (PROFILE_V3, "observer"),
                                      (PROFILE_V2, "observer"), (PROFILE_V1, "observer"),
                                      ({**PROFILE_V5, "tcp_port": 5642}, "observer"),
                                      ({**PROFILE_V5, "role": "registrar"}, "observer"),
                                      ({**PROFILE_V5, "schema_version": "4"}, "observer"),
                                      ({**PROFILE_V5, "schema_version": "6"}, "observer"),
                                      ({**PROFILE_V5, "schema_version": "6", "role": "backer"}, "observer")])
def test_the_wrong_profile_for_an_observer_stops_before_secrets(seam, clean_env, spies, profile_dir, capsys, doc,
                                                                role):
    prof = _write_profile(profile_dir, doc)
    argv = ["node", "run", "--node", prof, "--expected-aid", AID, "--yes", "--output", "json"]
    if role != "witness":
        argv[2:2] = ["--role", role]
        argv += ["--passcode-fd", "9"]
    code, out, err = main(capsys, *argv)
    assert code == 2 and spies == ["resolve"] and seam.calls == []
    assert records(out)[0]["error"]["code"] == "INVALID_ARGUMENT" and prof not in out


@pytest.mark.parametrize("bad", ["v1-ready", "v2-ready", "v3-ready", "v4-ready", "tcp", "float-pid", "other-pid",
                                 "aid", "registrar-role", "controller-oobi", "two-oobis", "empty-string-oobi",
                                 "version-4", "version-6", "http"])
def test_an_observer_ready_of_the_wrong_branch_or_with_an_oobi_is_refused_before_any_item(seam, clean_env, capsys,
                                                                                         bad):
    refused = []

    def publish_bad(address, kw):
        url = f"http://127.0.0.1:{address.http_port}/oobi/{AID}/controller"
        data = {"v1-ready": ready_for(address), "v2-ready": ready2_for(address), "v3-ready": ready3_for(address),
                "v4-ready": ready4_for(address),
                "tcp": {**ready5_for(address), "ports": {"http": 5671, "tcp": 5642}},
                "float-pid": {**ready5_for(address), "pid": float(os.getpid())},
                "other-pid": ready5_for(address, pid=os.getpid() + 1), "aid": ready5_for(address, aid="Bother"),
                "registrar-role": {**ready5_for(address), "role": "registrar"},
                "controller-oobi": ready5_for(address, oobis=(url,)),
                "two-oobis": ready5_for(address, oobis=(url, url)),
                "empty-string-oobi": ready5_for(address, oobis=("",)),
                "version-4": {**ready5_for(address), "schema_version": "4"},
                "version-6": {**ready5_for(address), "schema_version": "6"},
                "http": {**ready5_for(address), "ports": {"http": 5670, "tcp": None}}}[bad]
        try:
            kw["publish"](data)
        except Exception as error:                      # noqa: BLE001 - the service sees the refusal
            refused.append(type(error).__name__)
        return ServiceOutcome(value=STOPPED5, failure=None, observation=_obs())
    seam.behaviour = publish_bad
    code, out, err = _mbx(capsys, "--output", "ndjson", argv=OBS_RUN)
    recs = records(out)
    assert refused == ["KliError"] and code == 1
    assert len(recs) == 1 and recs[0]["meta"]["record_type"] == "result" and recs[0]["data"] is None
    assert recs[0]["error"]["code"] == "INTERNAL_ERROR"


@pytest.mark.parametrize("value", [STOPPED, STOPPED2, STOPPED3, STOPPED4, {**STOPPED5, "role": "registrar"},
                                   {**STOPPED5, "schema_version": "4"}, {**STOPPED5, "schema_version": "6"},
                                   {**STOPPED5, "generation": "f" * 32}, {**STOPPED5, "reason": "signal"},
                                   {**STOPPED5, "extra": 1}])
def test_an_observer_success_of_the_wrong_branch_is_internal(seam, clean_env, capsys, value):
    def wrong(address, kw):
        kw["publish"](ready5_for(address))
        return ServiceOutcome(value=value, failure=None, observation=_obs())
    seam.behaviour = wrong
    code, out, err = _mbx(capsys, "--output", "ndjson", argv=OBS_RUN)
    recs = records(out)
    assert code == 1 and [r["meta"]["record_type"] for r in recs] == ["item", "result"]
    assert recs[1]["data"] is None and recs[1]["error"]["code"] == "INTERNAL_ERROR"


@pytest.mark.parametrize("argv,ready_of,stopped", [
    (MBX_RUN, ready2_for, STOPPED2), (WATCH_RUN, ready3_for, STOPPED3), (REG_RUN, ready4_for, STOPPED4)])
def test_mailbox_watcher_and_registrar_runs_refuse_the_v5_observer_ready_and_stopped(seam, clean_env, capsys, argv,
                                                                                     ready_of, stopped):
    def publish_v5(address, kw):
        with pytest.raises(Exception):
            kw["publish"](ready5_for(address))
        return ServiceOutcome(value=stopped, failure=None, observation=_obs())
    seam.behaviour = publish_v5
    code, out, err = _mbx(capsys, "--output", "json", argv=argv)
    assert code == 1 and records(out)[0]["error"]["code"] == "INTERNAL_ERROR"

    def stopped_v5(address, kw):
        kw["publish"](ready_of(address))
        return ServiceOutcome(value=STOPPED5, failure=None, observation=_obs())
    seam.behaviour = stopped_v5
    code, out, err = _mbx(capsys, "--output", "ndjson", argv=argv)
    assert code == 1 and records(out)[-1]["error"]["code"] == "INTERNAL_ERROR"


def test_a_witness_run_refuses_the_v5_observer_shape(seam, clean_env, capsys):
    def publish_v5(address, kw):
        with pytest.raises(Exception):
            kw["publish"](ready5_for(address))
        return ServiceOutcome(value=STOPPED, failure=None, observation=_obs())
    seam.behaviour = publish_v5
    code, out, err = main(capsys, *RUN, "--output", "json")
    assert code == 1 and records(out)[0]["error"]["code"] == "INTERNAL_ERROR"
