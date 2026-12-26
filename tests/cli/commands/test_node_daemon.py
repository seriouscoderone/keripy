# -*- encoding: utf-8 -*-
"""
W-91 (ADR-011 D, W-80 packet at keripy-wt-arch 22ba121a; W-90/Q1 as amended
#4268–4271 and W-91/Q1 #4271): the ``kli node start``, ``kli node status``
and ``kli node stop`` adapters and the detached child's launcher in
``commands/node/run.py``, through the real entrypoint.

The service module ``keri.cli.services.node_daemon`` belongs to the parallel
W-90. Here it is always a recording stand-in installed in ``sys.modules``
(the packet's "boundary unit tests can inject recording callables"), as is
``node_runtime.run_node`` for the child dispatch. The W-92 Join proves the
real installed chain. No store, lock, listener, socket or child process of
a node is opened. Passcodes go through private pipes; the real ~/.keri is
never named.

W-104 (M1 section N, P7-M1-mailbox.md at keripy-wt-arch dda20f22): start
and the child dispatch for ``--role mailbox`` with both services doubled
(the role-aware S half is the parallel Wave 2 item); status and stop stay
role-free.

W-119 (W1 section N, P7-W1-watcher.md at keripy-wt-arch 18328b19): the
same for ``--role watcher`` with the frozen v3 ready document; the watcher
services stay doubled (parallel Wave 2), status and stop stay role-free.

W-136 (P8-CHO section N4) and W-139 (section N5, P8-CHO-hosted-bulk.md at
keripy-wt-arch 8b64819a): the same for ``--role registrar`` with the frozen
v4 ready document and ``--role observer`` with the frozen v5 one, neither
carrying an OOBI; their runtimes stay doubled, status and stop stay
role-free.
"""
import errno
import json
import os
import signal
import subprocess
import sys
import textwrap
import time
from types import MappingProxyType, ModuleType, SimpleNamespace

import pytest

from keri.cli import kli
from keri.cli.commands.node import run as run_module
from keri.cli.common import catalog, node_options
from keri.cli.common.errors import Category
from keri.cli.services.types import ExecutionBudget, Observation, ServiceFailure, ServiceOutcome

AID = "BKxy2sgzfplyr-tgwIxS19f2OchFHtLwPWD3v4oYimBx"
GEN = "0123456789abcdef0123456789abcdef"
OTHER_GEN = "fedcba9876543210fedcba9876543210"
SECRET = "W91SENTINELpasscodeVALUE"
DAEMON = "keri.cli.services.node_daemon"
RUNTIME = "keri.cli.services.node_runtime"
HEAD = "/srv/nodes/east"
ADDR = ("--head-dir", HEAD, "--alias", "east")
START = ("node", "start", *ADDR, "--expected-aid", AID, "--yes")
STATUS = ("node", "status", "--head-dir", HEAD)
STOP = ("node", "stop", "--head-dir", HEAD, "--generation", GEN, "--yes")
START_KEYWORDS = {"role", "expected_aid", "authorized", "budget", "lock_timeout_s", "duration_s", "ready_name",
                  "passcode", "observe"}
CHILD_PID = os.getpid() + 1000003


def _obs(local="changed", stage="handoff"):
    return Observation(local=local, network="complete", cleanup="complete", stage=stage, aid=None, sn=None,
                       said=None)


def ready_for(address, *, pid=CHILD_PID, aid=AID, generation=GEN):
    return MappingProxyType({"schema_version": "1", "kind": "keri.node.ready", "role": "witness", "pid": pid,
                             "generation": generation, "aid": aid,
                             "ports": MappingProxyType({"http": address.http_port, "tcp": address.tcp_port}),
                             "oobis": (f"http://127.0.0.1:{address.http_port}/oobi/{aid}/controller",)})


def status_value(state="ready", pid=CHILD_PID, generation=GEN):
    return MappingProxyType({"schema_version": "1", "kind": "keri.node.status", "state": state, "pid": pid,
                             "generation": generation})


def stop_value(generation=GEN):
    return MappingProxyType({"schema_version": "1", "kind": "keri.node.stop", "generation": generation,
                             "state": "stopped"})


def ok(value):
    return ServiceOutcome(value=value, failure=None, observation=_obs())


def failed(kind, code, local="unchanged"):
    return ServiceOutcome(value=None, failure=ServiceFailure(kind=kind, code=code),
                          observation=_obs(local=local))


class Daemon:
    """Recording stand-in for the frozen W-90 seams in services/node_daemon."""

    def __init__(self):
        self.calls = []
        self.start = lambda address, kw: ok(ready_for(address))
        self.status = lambda head_dir, kw: ok(status_value())
        self.stop = lambda head_dir, kw: ok(stop_value(kw["generation"]))
        self.module = ModuleType(DAEMON)
        self.module.start_node = self.start_node
        self.module.node_status = self.node_status
        self.module.stop_node = self.stop_node

    def start_node(self, address, **kw):
        self.calls.append(("start", address, kw, time.monotonic()))
        passcode = kw["passcode"]
        kw["secret_seen"] = None if passcode is None else passcode()        # the service consumes it once
        return self.start(address, kw)

    def node_status(self, head_dir, **kw):
        self.calls.append(("status", head_dir, kw, time.monotonic()))
        return self.status(head_dir, kw)

    def stop_node(self, head_dir, **kw):
        self.calls.append(("stop", head_dir, kw, time.monotonic()))
        return self.stop(head_dir, kw)


@pytest.fixture
def daemon(monkeypatch):
    d = Daemon()
    monkeypatch.setitem(sys.modules, DAEMON, d.module)
    return d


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


def one_error(out, code):
    recs = records(out)
    assert len(recs) == 1 and recs[0]["ok"] is False and recs[0]["data"] is None, recs
    assert recs[0]["error"]["code"] == code, recs
    return recs[0]


def handlers():
    return {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM)}


def pipe_with(secret):
    r, w = os.pipe()
    os.write(w, (secret + "\n").encode())
    os.close(w)
    return r


def is_closed(fd):
    try:
        os.fstat(fd)
    except OSError as e:
        return e.errno == errno.EBADF
    return False


# ---------------------------------------------------------------------------
# The three descriptors: exact effects, inputs, closed D2 results
# ---------------------------------------------------------------------------

def _flags(d):
    return {f for p in d["parameters"] for f in p["flags"]}


def test_start_takes_exactly_the_run_inputs_with_the_same_effects():
    run, start = catalog.describe(("node", "run")), catalog.describe(("node", "start"))
    assert start["parameters"] == run["parameters"] and start["input_schema"] == run["input_schema"]
    assert start["mutability"] == run["mutability"] == "network-coord"
    assert start["effects"] == run["effects"] and start["features"] == ["--yes"]
    assert start["formats"] == ["human", "json"] and start["item_schema"] is None
    assert start["protocol_versions"] == run["protocol_versions"]
    assert start["exit_codes"] == run["exit_codes"]
    schemas = os.path.join(os.path.dirname(node_options.__file__), "schemas")
    v1, v2, v3, v4, v5 = (json.loads(open(os.path.join(schemas, f"node-ready-v{n}.schema.json"), "rb").read())
                          for n in (1, 2, 3, 4, 5))
    assert start["result_schema"] == {"anyOf": [v1, v2, v3, v4, v5]}   # exactly the packaged ready documents, in order
    assert start["input_schema"]["properties"]["role"]["enum"] == ["witness", "mailbox", "watcher", "registrar",
                                                                   "observer"]
    for word in ("v4 profile only a registrar", "v4 (role registrar, tcp null, no OOBIs)",
                 "v5 profile only an observer", "v5 (role observer, tcp null, no OOBIs)",
                 "authenticated status lookups of its provisioned readers",
                 "it never issues, receipts or publishes an OOBI"):
        assert word in start["summary"], word
    for word in ("Process:", "IPC:", "Logs:", "detached", "new session", "0600", "node.log", "1 MiB",
                 "--passcode-file", "--passcode-fd", "kli node status", "kli node stop"):
        assert word in start["summary"], word


@pytest.mark.parametrize("path,mutability,effects,flags,required,features", [
    (("node", "status"), "read", ["read"], {"--head-dir", "--startup-timeout"}, ["head_dir"], []),
    (("node", "stop"), "local-write", ["read", "local-write"],
     {"--head-dir", "--generation", "--yes", "--startup-timeout"}, ["head_dir", "generation"], ["--yes"]),
])
def test_control_leaves_take_an_explicit_head_dir_only(path, mutability, effects, flags, required, features):
    d = catalog.describe(path)
    assert d["status"] == "upgraded" and d["mutability"] == mutability and d["effects"] == effects
    assert _flags(d) == flags and d["input_schema"]["required"] == required and d["features"] == features
    assert all(p["env"] == [] and p["secret"] is False for p in d["parameters"])      # no ambient selection
    assert d["formats"] == ["human", "json"] and d["item_schema"] is None
    assert d["result_schema"] == node_options.CONTROL_RESULTS[path]
    assert d["protocol_versions"] == {"reads": [], "emits": []}
    assert d["input_schema"]["properties"]["head_dir"] == \
        catalog.describe(("node", "run"))["input_schema"]["properties"]["head_dir"]
    for word in ("--head-dir", "Effects:", "Process:", "Logs:", "0600 Unix socket"):
        assert word in d["summary"], word
    assert "kill" in d["summary"] or path == ("node", "status")


def test_the_d2_result_shapes_are_closed_and_tied_to_state():
    from jsonschema import Draft202012Validator
    status = Draft202012Validator(node_options.CONTROL_RESULTS[("node", "status")])
    stop = Draft202012Validator(node_options.CONTROL_RESULTS[("node", "stop")])
    for state in ("absent", "unknown"):
        assert status.is_valid(dict(status_value(state, None, None)))
        assert not status.is_valid(dict(status_value(state, 7, GEN)))
        assert not status.is_valid(dict(status_value(state, 7, None)))
    for state in ("starting", "ready", "draining"):
        assert status.is_valid(dict(status_value(state)))
        assert not status.is_valid(dict(status_value(state, None, None)))
        assert not status.is_valid(dict(status_value(state, CHILD_PID, None)))
    for bad in ({"state": "stopped"}, {"pid": 0}, {"pid": True}, {"generation": GEN.upper()},
                {"generation": GEN + "0"}, {"extra": 1}):
        assert not status.is_valid({**status_value(), **bad}), bad
    assert stop.is_valid(dict(stop_value()))
    for bad in ({"state": "draining"}, {"generation": None}, {"kind": "keri.node.stopped"}, {"extra": 1}):
        assert not stop.is_valid({**stop_value(), **bad}), bad
    assert not stop.is_valid({k: v for k, v in stop_value().items() if k != "state"})


# ---------------------------------------------------------------------------
# start: refusals before any input or effect
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("extra,code,argument", [
    (("--once",), "UNSUPPORTED_CAPABILITY", "--once"),
    (("--timeout", "5"), "UNSUPPORTED_CAPABILITY", "--timeout"),
    (("--dry-run",), "UNRECOGNIZED_ARGUMENT", None),
    (("--confirm-token", "x"), "UNRECOGNIZED_ARGUMENT", None),
    (("--role", "backer"), "UNSUPPORTED_CAPABILITY", "--role"),
    (("--role", "Witness"), "INVALID_ARGUMENT", "--role"),
    (("--startup-timeout", "0"), "INVALID_ARGUMENT", "--startup-timeout"),
    (("--duration", "nan"), "INVALID_ARGUMENT", "--duration"),
    (("--ready-file", "node.log"), "INVALID_ARGUMENT", "--ready-file"),
    (("--alias", "west"), "INVALID_ARGUMENT", "--alias"),
    (("--lock-timeout", "1", "--lock-timeout", "2"), "INVALID_ARGUMENT", "--lock-timeout"),
    (("--salt-file", "/x"), "UNSUPPORTED_CAPABILITY", "--salt-file"),
    (("--passcode-file", "/x", "--passcode-fd", "9"), "SECRET_SOURCE_CONFLICT", "--passcode-fd"),
])
def test_start_refuses_before_any_input_or_effect(daemon, clean_env, spies, capsys, extra, code, argument):
    code_, out, err = main(capsys, *START, "--output", "json", *extra)
    rec = one_error(out, code)
    assert code_ == 2 and rec["error"]["details"]["argument"] == argument
    assert daemon.calls == [] and spies == [] and err == ""


def test_start_without_consent_is_confirmation_required_in_every_format(daemon, clean_env, spies, capsys):
    code, out, err = main(capsys, *START[:-1], "--output", "json")
    rec = one_error(out, "CONFIRMATION_REQUIRED")
    assert code == 8 and rec["error"]["details"]["argument"] == "--yes" and "starting a node" in rec["error"]["message"]
    code, out, err = main(capsys, *START[:-1])
    assert code == 8 and out == "" and "CONFIRMATION_REQUIRED" in err
    assert daemon.calls == [] and spies == []


def test_start_without_the_expected_aid_names_the_flag(daemon, clean_env, spies, capsys):
    code, out, err = main(capsys, "node", "start", *ADDR, "--yes", "--output", "json")
    assert code == 2 and one_error(out, "INVALID_ARGUMENT")["error"]["details"]["argument"] == "--expected-aid"
    assert daemon.calls == [] and spies == []


@pytest.mark.parametrize("env", [{"KLI_TIMEOUT": "5"}, {"KLI_KEYSTORE_PASSCODE": SECRET}])
def test_start_refuses_ambient_timeout_and_passcode(daemon, clean_env, spies, monkeypatch, capsys, env):
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    code, out, err = main(capsys, *START, "--output", "json")
    assert code == 2 and one_error(out, "UNSUPPORTED_CAPABILITY")["error"]["details"]["argument"] == next(iter(env))
    assert SECRET not in out + err and daemon.calls == [] and spies == []


def test_start_has_no_item_stream(daemon, clean_env, spies, capsys):
    code, out, err = main(capsys, *START, "--output", "ndjson")
    assert code == 2 and one_error(out, "UNSUPPORTED_CAPABILITY")
    assert daemon.calls == [] and spies == []


# ---------------------------------------------------------------------------
# start: the frozen seam, exact keywords, one budget, one secret read
# ---------------------------------------------------------------------------

def test_start_calls_the_seam_once_with_its_exact_keywords(daemon, clean_env, capsys):
    from keri.cli.services.node_planning import NodeAddress
    r = pipe_with(SECRET)
    try:
        before_handlers = handlers()
        before = time.monotonic()
        code, out, err = main(capsys, *START, "--output", "json", "--http", "6101", "--tcp", "6102",
                              "--startup-timeout", "12", "--duration", "3.5", "--ready-file", "ready.json",
                              "--lock-timeout", "2", "--passcode-fd", str(r))
    finally:
        os.close(r)
    assert code == 0 and err == "", (out, err)
    [(kind, address, kw, called)] = daemon.calls
    assert kind == "start" and type(address) is NodeAddress
    assert (address.head_dir, address.alias, address.http_port, address.tcp_port) == (HEAD, "east", 6101, 6102)
    assert set(kw) == START_KEYWORDS | {"secret_seen"}
    assert kw["role"] == "witness" and kw["expected_aid"] == AID and kw["authorized"] is True
    assert (kw["lock_timeout_s"], kw["duration_s"], kw["ready_name"]) == (2.0, 3.5, "ready.json")
    assert kw["secret_seen"] == SECRET and kw["passcode"].consumed
    assert SECRET not in repr({k: v for k, v in kw.items() if k != "secret_seen"})
    budget = kw["budget"]
    assert type(budget) is ExecutionBudget and before - 1 <= budget.started <= called
    assert budget.deadline == budget.started + 12 and not budget.cancel.requested
    assert kw["observe"]() is None and handlers() == before_handlers
    [rec] = records(out)
    assert rec["ok"] is True and rec["data"] == {**ready_for(address), "ports": {"http": 6101, "tcp": 6102},
                                                 "oobis": [f"http://127.0.0.1:6101/oobi/{AID}/controller"]}
    assert SECRET not in out


def test_start_human_output_is_one_started_line(daemon, clean_env, capsys):
    code, out, err = main(capsys, *START, "--no-tcp")
    assert code == 0 and err == ""
    assert out == (f"witness started: aid {AID} pid {CHILD_PID} http 5631 tcp disabled "
                   f"oobi http://127.0.0.1:5631/oobi/{AID}/controller generation {GEN}\n")


def test_start_without_a_passcode_source_passes_none(daemon, clean_env, capsys):
    code, out, err = main(capsys, *START, "--output", "json")
    assert code == 0 and daemon.calls[0][2]["passcode"] is None


@pytest.mark.parametrize("damage", [
    {"pid": os.getpid()}, {"aid": "Bother"}, {"generation": "x" * 32}, {"role": "watcher"},
    {"ports": {"http": 5631, "tcp": 9}}, {"oobis": ["http://127.0.0.1:5631/oobi/Bother/controller"]},
    {"extra": True}, {"pid": 0},
])
def test_start_success_that_is_not_this_requests_child_report_is_internal(daemon, clean_env, capsys, damage):
    daemon.start = lambda address, kw: ok({**ready_for(address), **damage})
    code, out, err = main(capsys, *START, "--output", "json")
    assert code == 1 and one_error(out, "INTERNAL_ERROR")


@pytest.mark.parametrize("kind,code,exit_code", [
    ("busy", "KEYSTORE_BUSY", 6), ("deadline", "TIMEOUT", 7), ("interrupted", "INTERRUPTED", 130),
    ("authentication", "KEYSTORE_AUTH_FAILED", 4), ("invalid_state", "INVALID_STATE", 5),
    ("missing_resource", "KEYSTORE_NOT_FOUND", 3), ("internal", "INTERNAL_ERROR", 1),
])
def test_start_failures_keep_the_frozen_public_mapping(daemon, clean_env, capsys, kind, code, exit_code):
    daemon.start = lambda address, kw: failed(kind, code, local="changed")
    code_, out, err = main(capsys, *START, "--output", "json")
    rec = one_error(out, code)
    assert code_ == exit_code and rec["error"]["retryable"] is False


def test_start_before_the_seam_a_cancel_is_interrupted_and_nothing_starts(daemon, clean_env, monkeypatch, capsys):
    real = node_options.resolve_address

    def resolve(request):
        os.kill(os.getpid(), signal.SIGTERM)       # the flag-only observer marks the token, nothing raises
        return real(request)
    monkeypatch.setattr(node_options, "resolve_address", resolve)
    code, out, err = main(capsys, *START, "--output", "json")
    assert code == 130 and one_error(out, "INTERRUPTED") and daemon.calls == []


def test_a_missing_service_module_is_internal(clean_env, monkeypatch, capsys):
    monkeypatch.setitem(sys.modules, DAEMON, None)            # import raises ImportError
    for argv in (START, STATUS, STOP):
        code, out, err = main(capsys, *argv, "--output", "json")
        assert code == 1 and one_error(out, "INTERNAL_ERROR")


# ---------------------------------------------------------------------------
# status
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("value", [status_value(), status_value("starting"), status_value("draining"),
                                   status_value("absent", None, None), status_value("unknown", None, None)])
def test_status_calls_the_seam_with_the_head_dir_and_the_budget_only(daemon, clean_env, capsys, value):
    daemon.status = lambda head_dir, kw: ok(value)
    before = time.monotonic()
    code, out, err = main(capsys, *STATUS, "--output", "json", "--startup-timeout", "4")
    assert code == 0 and err == ""
    [(kind, head_dir, kw, called)] = daemon.calls
    assert kind == "status" and head_dir == HEAD and set(kw) == {"budget"}
    assert before - 1 <= kw["budget"].started <= called and kw["budget"].deadline == kw["budget"].started + 4
    assert records(out)[0]["data"] == dict(value)


def test_status_human_lines_and_default_bound(daemon, clean_env, capsys):
    code, out, err = main(capsys, *STATUS)
    assert code == 0 and out == f"node status: ready, pid {CHILD_PID}, generation {GEN}\n"
    assert daemon.calls[0][2]["budget"].deadline - daemon.calls[0][2]["budget"].started == 30.0
    daemon.status = lambda head_dir, kw: ok(status_value("absent", None, None))
    code, out, err = main(capsys, *STATUS)
    assert code == 0 and out == "node status: absent\n"


@pytest.mark.parametrize("value", [status_value("absent"), status_value("ready", None, None),
                                   {**status_value(), "state": "stopped"}, {**status_value(), "extra": 1},
                                   {**status_value(), "generation": GEN.upper()}])
def test_a_status_value_outside_the_closed_shape_is_internal(daemon, clean_env, capsys, value):
    daemon.status = lambda head_dir, kw: ok(value)
    code, out, err = main(capsys, *STATUS, "--output", "json")
    assert code == 1 and one_error(out, "INTERNAL_ERROR")


@pytest.mark.parametrize("extra,code,argument", [
    (("--node", "/srv/p.json"), "UNRECOGNIZED_ARGUMENT", None),
    (("--alias", "east"), "UNRECOGNIZED_ARGUMENT", None),
    (("--http", "5631"), "UNRECOGNIZED_ARGUMENT", None),
    (("--no-tcp",), "UNRECOGNIZED_ARGUMENT", None),
    (("--expected-aid", AID), "UNRECOGNIZED_ARGUMENT", None),
    (("--yes",), "UNRECOGNIZED_ARGUMENT", None),
    (("--generation", GEN), "UNRECOGNIZED_ARGUMENT", None),
    (("--lock-timeout", "1"), "UNSUPPORTED_CAPABILITY", "--lock-timeout"),
    (("--passcode-fd", "9"), "UNSUPPORTED_CAPABILITY", "--passcode-fd"),
    (("--passcode-file", "/x"), "UNSUPPORTED_CAPABILITY", "--passcode-file"),
    (("--timeout", "3"), "UNSUPPORTED_CAPABILITY", "--timeout"),
    (("--once",), "UNSUPPORTED_CAPABILITY", "--once"),
    (("--startup-timeout", "-1"), "INVALID_ARGUMENT", "--startup-timeout"),
    (("--startup-timeout", "1", "--startup-timeout", "2"), "INVALID_ARGUMENT", "--startup-timeout"),
    (("--head-dir", "/srv/other"), "INVALID_ARGUMENT", "--head-dir"),
])
def test_status_refuses_everything_but_its_own_options(daemon, clean_env, capsys, extra, code, argument):
    code_, out, err = main(capsys, *STATUS, "--output", "json", *extra)
    rec = one_error(out, code)
    assert code_ == 2 and rec["error"]["details"]["argument"] == argument and daemon.calls == []


@pytest.mark.parametrize("head", ["srv/nodes", "/", "/srv/../etc", "/srv/./x", "/srv//x", "/srv/x/", "~/x",
                                  "/srv/x\\y", "/srv/x\ny", "/srv/\u2028"])
def test_control_head_dirs_follow_the_run_path_rule(daemon, clean_env, capsys, head):
    for argv in (("node", "status", "--head-dir", head),
                 ("node", "stop", "--head-dir", head, "--generation", GEN, "--yes")):
        code, out, err = main(capsys, *argv, "--output", "json")
        assert code == 2 and one_error(out, "INVALID_ARGUMENT")["error"]["details"]["argument"] == "--head-dir"
    assert daemon.calls == []


def test_the_control_head_dir_rule_agrees_with_the_private_address_parser():
    from keri.cli.common import node_addressing
    corpus = ["/srv/nodes/east", "/a", "/", "", "a", "/a/", "//a", "/a//b", "/a/./b", "/a/../b", "/a/.", "/~a",
              "/a\\b", "/a\x00b", "/a\x7fb", "/a\u2028b", "/a\ud800b", "/" + "x" * 4095, "/" + "x" * 4096,
              "/é/ü", "/a b", "/.hidden", "/a/..b", 7, None]
    for value in corpus:
        assert node_options.safe_head_dir(value) == node_addressing._is_safe_path(value), repr(value)


@pytest.mark.parametrize("env", [{"KLI_HEAD_DIR": HEAD}, {"KLI_NODE": "/srv/p.json"}])
def test_ambient_selectors_never_select_a_control_target(daemon, clean_env, monkeypatch, capsys, env):
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    code, out, err = main(capsys, "node", "status", "--output", "json")
    assert code == 2 and one_error(out, "INVALID_ARGUMENT")["error"]["details"]["argument"] == "--head-dir"
    code, out, err = main(capsys, "node", "stop", "--generation", GEN, "--yes", "--output", "json")
    assert code == 2 and one_error(out, "INVALID_ARGUMENT")["error"]["details"]["argument"] == "--head-dir"
    assert daemon.calls == []


@pytest.mark.parametrize("env", [{"KLI_TIMEOUT": "5"}, {"KLI_KEYSTORE_PASSCODE": SECRET}])
def test_control_leaves_refuse_ambient_timeout_and_passcode(daemon, clean_env, monkeypatch, capsys, env):
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    for argv in (STATUS, STOP):
        code, out, err = main(capsys, *argv, "--output", "json")
        assert code == 2 and one_error(out, "UNSUPPORTED_CAPABILITY")["error"]["details"]["argument"] == next(iter(env))
    assert daemon.calls == []


# ---------------------------------------------------------------------------
# stop
# ---------------------------------------------------------------------------

def test_stop_calls_the_seam_with_its_exact_keywords(daemon, clean_env, capsys):
    before_handlers = handlers()
    code, out, err = main(capsys, *STOP, "--output", "json", "--non-interactive")
    assert code == 0 and err == ""
    [(kind, head_dir, kw, called)] = daemon.calls
    assert kind == "stop" and head_dir == HEAD
    assert set(kw) == {"generation", "authorized", "budget", "observe"}
    assert kw["generation"] == GEN and kw["authorized"] is True and kw["observe"]() is None
    assert kw["budget"].deadline - kw["budget"].started == 30.0 and handlers() == before_handlers
    assert records(out)[0]["data"] == dict(stop_value())
    code, out, err = main(capsys, *STOP)
    assert code == 0 and out == f"node stopped: generation {GEN}\n"


def test_stop_without_consent_is_confirmation_required_before_the_seam(daemon, clean_env, capsys):
    code, out, err = main(capsys, *STOP[:-1], "--output", "json")
    rec = one_error(out, "CONFIRMATION_REQUIRED")
    assert code == 8 and rec["error"]["details"]["argument"] == "--yes" and "stopping a node" in rec["error"]["message"]
    code, out, err = main(capsys, *STOP[:-1])
    assert code == 8 and "CONFIRMATION_REQUIRED" in err and out == ""
    assert daemon.calls == []


@pytest.mark.parametrize("generation", [GEN.upper(), GEN[:-1], GEN + "0", "g" * 32, "", " " + GEN[1:]])
def test_stop_needs_a_lowercase_hex32_generation(daemon, clean_env, capsys, generation):
    code, out, err = main(capsys, "node", "stop", "--head-dir", HEAD, "--generation", generation, "--yes",
                          "--output", "json")
    assert code == 2 and one_error(out, "INVALID_ARGUMENT")["error"]["details"]["argument"] == "--generation"
    assert daemon.calls == []


def test_stop_without_a_generation_names_the_flag(daemon, clean_env, capsys):
    code, out, err = main(capsys, "node", "stop", "--head-dir", HEAD, "--yes", "--output", "json")
    assert code == 2 and one_error(out, "INVALID_ARGUMENT")["error"]["details"]["argument"] == "--generation"
    assert daemon.calls == []


@pytest.mark.parametrize("value", [stop_value(OTHER_GEN), {**stop_value(), "state": "draining"},
                                   {**stop_value(), "extra": 1}, status_value()])
def test_a_stop_success_for_anything_but_the_targeted_generation_is_internal(daemon, clean_env, capsys, value):
    daemon.stop = lambda head_dir, kw: ok(value)
    code, out, err = main(capsys, *STOP, "--output", "json")
    assert code == 1 and one_error(out, "INTERNAL_ERROR")


@pytest.mark.parametrize("kind,code,exit_code", [
    # W-90/Q2 (#4284, #4287): a proven missing stop target is NODE_NOT_RUNNING (its text arrives in W-92)
    ("missing_resource", "NODE_NOT_RUNNING", 3), ("invalid_state", "INVALID_STATE", 5),
    ("authentication", "INVALID_PERMISSIONS", 4), ("deadline", "TIMEOUT", 7),
    ("interrupted", "INTERRUPTED", 130), ("internal", "CLEANUP_FAILED", 1),
])
def test_stop_failures_keep_the_frozen_public_mapping(daemon, clean_env, capsys, kind, code, exit_code):
    daemon.stop = lambda head_dir, kw: failed(kind, code, local="changed")
    code_, out, err = main(capsys, *STOP, "--output", "json")
    rec = one_error(out, code)
    assert code_ == exit_code and rec["error"]["retryable"] is False


@pytest.mark.parametrize("argv", [STATUS, STOP])
@pytest.mark.parametrize("extra", [("--lock-timeout", "1"), ("--passcode-fd", "9"), ("--http", "1")])
def test_control_refusals_happen_before_the_service_module_loads(clean_env, monkeypatch, capsys, argv, extra):
    monkeypatch.setitem(sys.modules, DAEMON, None)
    code, out, err = main(capsys, *argv, "--output", "json", *extra)
    assert code == 2 and records(out)[0]["error"]["code"] != "INTERNAL_ERROR"


# ---------------------------------------------------------------------------
# Real signals: flag-only observers around start and stop, one record
# ---------------------------------------------------------------------------

_SIGNAL_CHILD = textwrap.dedent(r"""
    import sys, time, types
    from keri.cli.services.types import Observation, ServiceFailure, ServiceOutcome
    def wait(kw):
        sys.stdout.write("WAITING\n"); sys.stdout.flush()
        deadline = time.monotonic() + 60
        while kw["observe"]() is None and time.monotonic() < deadline:
            time.sleep(0.01)
        sys.stderr.write("OBSERVED %s CANCEL %s\n" % (kw["observe"](), kw["budget"].cancel.requested))
        return ServiceOutcome(value=None, failure=ServiceFailure(kind="interrupted", code="INTERRUPTED"),
                              observation=Observation(local="unknown", network="unknown", cleanup="complete",
                                                      stage="handoff", aid=None, sn=None, said=None))
    module = types.ModuleType("keri.cli.services.node_daemon")
    module.start_node = lambda address, **kw: wait(kw)
    module.stop_node = lambda head_dir, **kw: wait(kw)
    sys.modules[module.__name__] = module
    from keri.cli.kli import main
    sys.exit(main(sys.argv[1:]))
""")


@pytest.mark.parametrize("argv", [START, STOP])
@pytest.mark.parametrize("signum", [signal.SIGTERM, signal.SIGINT])
def test_a_real_signal_during_start_or_stop_is_one_interrupted_record(tmp_path, argv, signum):
    env = {k: v for k, v in os.environ.items() if not k.startswith("KLI_")}
    child = subprocess.Popen([sys.executable, "-c", _SIGNAL_CHILD, *argv, "--output", "json"],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, text=True,
                             env=env, cwd=str(tmp_path))
    try:
        assert child.stdout.readline() == "WAITING\n"
        child.send_signal(signum)
        rest, err = child.communicate(timeout=60)
    finally:
        if child.poll() is None:
            child.kill()
            child.communicate()
    recs = records(rest)
    assert child.returncode == 130 and len(recs) == 1, (rest, err)
    assert recs[0]["error"]["code"] == "INTERRUPTED" and recs[0]["data"] is None
    assert err.strip() == f"OBSERVED {int(signum)} CANCEL True"


# ---------------------------------------------------------------------------
# The detached child's launcher (run.py child_main) and dispatch context
# ---------------------------------------------------------------------------

def test_the_launcher_literal_is_fixed():
    assert run_module.LAUNCH == ("import sys; from keri.cli.commands.node.run import child_main; "
                                 "sys.exit(child_main())")


RUN_ARGV = ["node", "run", "--head-dir", HEAD, "--name", "witness", "--base", "", "--alias", "east",
            "--http", "5631", "--no-tcp", "--role", "witness", "--expected-aid", AID, "--yes",
            "--startup-timeout", "9.5", "--non-interactive", "--output", "ndjson"]


@pytest.fixture
def launcher(monkeypatch):
    monkeypatch.setattr(run_module, "_launched", False)
    poisoned = ModuleType(DAEMON)                 # any use of the service on a refused launch fails the test

    def __getattr__(name):
        raise AssertionError("the service was reached on a refused launch: " + name)
    poisoned.__getattr__ = __getattr__
    monkeypatch.setitem(sys.modules, DAEMON, poisoned)
    return run_module


@pytest.mark.parametrize("argv", [
    [], ["7", "8"], ["7", "8", "9"], ["7", "8", "9", "node", "run"], ["7", "8", "9", "-", *RUN_ARGV],
    ["7", "7", "9", "--", *RUN_ARGV], ["2", "8", "9", "--", *RUN_ARGV], ["07", "8", "9", "--", *RUN_ARGV],
    ["+7", "8", "9", "--", *RUN_ARGV], ["7", "8", "x", "--", *RUN_ARGV], ["٧", "8", "9", "--", *RUN_ARGV],
    ["7", "8", "12345678", "--", *RUN_ARGV],
    ["7", "8", "9", "--", "node", "start", *RUN_ARGV[2:]],
    ["7", "8", "9", "--", *RUN_ARGV, "--passcode-fd", "8"],
    ["7", "8", "9", "--", *RUN_ARGV, "--passcode-fd=8"],
    ["7", "8", "9", "--", *RUN_ARGV, "--passcode-file", "/x"],
    ["7", "8", "9", "--", *RUN_ARGV, "--salt-fd", "8"],
    # W-91 review M1: the literal value spellings of every secret slot, each form
    ["7", "8", "9", "--", *RUN_ARGV, "--passcode", "secret"],
    ["7", "8", "9", "--", *RUN_ARGV, "--passcode=secret"],
    ["7", "8", "9", "--", *RUN_ARGV, "--salt", "0AAA"],
    ["7", "8", "9", "--", *RUN_ARGV, "--salt=0AAA"],
    ["7", "8", "9", "--", *RUN_ARGV, "--seed", "x"],
    ["7", "8", "9", "--", *RUN_ARGV, "--new", "x"],
    ["7", "8", "9", "--", *RUN_ARGV, "--new-file", "/x"],
    ["7", "8", "9", "--", *RUN_ARGV, "--seed-fd=8"],
    ["7", "8", "9", "--", *RUN_ARGV, "--node", "/srv/p.json"],
    ["7", "8", "9", "--", *RUN_ARGV, "--help"],
    ["7", "8", "9", "--", *RUN_ARGV, "--describe"],
    ["7", "8", "9", "--", *RUN_ARGV, "--"],
    ["7", "8", "9", "--", *[t for t in RUN_ARGV if t != "--non-interactive"]],
    ["7", "8", "9", "--", *[t for t in RUN_ARGV if t != "--yes"]],
    ["7", "8", "9", "--", *RUN_ARGV, "--yes"],
])
def test_a_malformed_launch_returns_2_writes_nothing_and_never_reaches_the_service(launcher, capsys, argv):
    assert launcher.child_main(argv) == 2
    assert capsys.readouterr() == ("", "")


def test_the_launcher_refuses_every_secret_slot_spelling(launcher, capsys):
    from keri.cli.common import secrets
    flags = sorted(flag for slot in secrets.SLOTS.values() for flag in slot["flags"])
    assert {"--passcode", "--salt", "--seed", "--new", "--passcode-fd", "--new-file"} <= set(flags)
    for flag in flags:
        for tail in ([flag, "x"], [flag + "=x"]):
            launcher._launched = False
            assert launcher.child_main(["7", "8", "9", "--", *RUN_ARGV, *tail]) == 2, tail
    assert capsys.readouterr() == ("", "")


def test_the_launcher_runs_once_per_process(launcher):
    assert launcher.child_main(["x"]) == 2
    assert launcher.child_main(["7", "8", "9", "--", *RUN_ARGV]) == 2          # even a well-formed second call


class ChildDaemon:
    """Stand-in for run_child/child_context: begin is already received, and the
    context is set only inside invoke()."""

    def __init__(self, secret_fd, *, started=None, deadline=None, cancel_after=None):
        self.secret_fd = secret_fd
        self.started = time.monotonic() - 2.0 if started is None else started
        self.deadline = self.started + 30.0 if deadline is None else deadline
        self.published = []
        self.observed = 0
        self.cancel_after = cancel_after
        self.active = False
        self.taken = 0
        self.calls = []
        self.module = ModuleType(DAEMON)
        self.module.run_child = self.run_child
        self.module.child_context = self.child_context

    def publish(self, ready):
        self.published.append(ready)

    def observe(self):
        self.observed += 1
        return self.cancel_after is not None and self.observed > self.cancel_after

    def child_context(self):
        if not self.active or self.taken:
            raise RuntimeError("child_context outside invoke or twice")
        self.taken += 1
        return SimpleNamespace(started=self.started, deadline=self.deadline, nonce="n" * 32,
                               secret_fd=self.secret_fd, publish=self.publish, observe=self.observe)

    def run_child(self, channel, secret_fd, log_read_fd, *, invoke):
        self.calls.append((channel, secret_fd, log_read_fd))
        self.active = True
        try:
            return invoke()
        finally:
            self.active = False


class ChildRuntime:
    """Stand-in for node_runtime.run_node inside the child dispatch."""

    def __init__(self, behaviour=None):
        self.calls = []
        self.behaviour = behaviour
        self.module = ModuleType(RUNTIME)
        self.module.run_node = self.run_node

    def run_node(self, address, **kw):
        self.calls.append((address, kw))
        if self.behaviour is not None:
            return self.behaviour(address, kw)
        kw["secret_seen"] = kw["passcode"]()
        kw["publish"]({**ready_for(address, pid=os.getpid())})
        return ServiceOutcome(value={"schema_version": "1", "kind": "keri.node.stopped", "role": "witness",
                                     "generation": GEN, "aid": AID, "reason": "duration-expired"},
                              failure=None, observation=_obs(stage="drain"))


@pytest.fixture
def child_env(monkeypatch, clean_env):
    monkeypatch.setattr(run_module, "_launched", False)
    r = pipe_with(SECRET)
    daemon = ChildDaemon(r)
    runtime = ChildRuntime()
    monkeypatch.setitem(sys.modules, DAEMON, daemon.module)
    monkeypatch.setitem(sys.modules, RUNTIME, runtime.module)
    yield SimpleNamespace(daemon=daemon, runtime=runtime, secret_fd=r)
    if not is_closed(r):
        os.close(r)


def test_the_child_dispatches_node_run_once_under_the_parent_budget(child_env, capsys):
    d, rt = child_env.daemon, child_env.runtime
    before_handlers = handlers()
    code = run_module.child_main(["101", "102", "103", "--", *RUN_ARGV])
    out, err = capsys.readouterr()
    assert code == 0, (out, err)
    assert d.calls == [(101, 102, 103)] and d.taken == 1
    [(address, kw)] = rt.calls
    assert kw["secret_seen"] == SECRET and is_closed(child_env.secret_fd)      # closed once, after the read
    budget = kw["budget"]
    assert (budget.started, budget.deadline) == (d.started, d.deadline)        # begin is authoritative
    assert not budget.cancel.requested and handlers() == before_handlers
    # the ready report went only to the parent, never to the child's stdout (the log pipe)
    assert len(d.published) == 1 and d.published[0]["pid"] == os.getpid() and d.published[0]["aid"] == AID
    recs = records(out)
    assert len(recs) == 1 and recs[0]["meta"]["record_type"] == "result" and recs[0]["meta"]["sequence"] == 0
    assert err == "" and SECRET not in out
    assert node_options.active_child() is None


def test_a_parent_cancel_marks_the_fresh_token_without_inventing_a_signal(child_env, capsys):
    d, rt = child_env.daemon, child_env.runtime
    d.cancel_after = 0
    seen = {}

    def behaviour(address, kw):
        kw["passcode"]()
        seen["first"] = kw["observe"]()
        seen["cancel"] = kw["budget"].cancel.requested
        return ServiceOutcome(value=None, failure=ServiceFailure(kind="interrupted", code="INTERRUPTED"),
                              observation=_obs(stage="drain"))
    rt.behaviour = behaviour
    code = run_module.child_main(["101", "102", "103", "--", *RUN_ARGV])
    capsys.readouterr()
    assert code == 130 and seen == {"first": None, "cancel": True}


def test_an_unreadable_parent_channel_means_drain(child_env, capsys):
    d, rt = child_env.daemon, child_env.runtime
    d.observe = lambda: (_ for _ in ()).throw(OSError("broken"))
    seen = {}

    def behaviour(address, kw):
        kw["passcode"]()
        seen["first"], seen["cancel"] = kw["observe"](), kw["budget"].cancel.requested
        return ServiceOutcome(value=None, failure=ServiceFailure(kind="interrupted", code="INTERRUPTED"),
                              observation=_obs(stage="drain"))
    rt.behaviour = behaviour
    assert run_module.child_main(["101", "102", "103", "--", *RUN_ARGV]) == 130
    capsys.readouterr()
    assert seen == {"first": None, "cancel": True}


def test_a_failed_send_of_the_ready_report_is_never_success(child_env, capsys):
    d = child_env.daemon

    def publish(ready):
        raise OSError("channel lost")
    d.publish = publish
    code = run_module.child_main(["101", "102", "103", "--", *RUN_ARGV])
    out, err = capsys.readouterr()
    assert code == 1 and records(out)[-1]["ok"] is False


def test_a_refusal_before_the_read_still_closes_the_secret_pipe(child_env, capsys):
    argv = [t if t != "9.5" else "0" for t in RUN_ARGV]                        # --startup-timeout 0 is usage 2
    assert run_module.child_main(["101", "102", "103", "--", *argv]) == 2
    capsys.readouterr()
    assert is_closed(child_env.secret_fd) and child_env.runtime.calls == []


@pytest.mark.parametrize("field,value", [
    ("secret_fd", 2), ("secret_fd", "7"), ("started", float("nan")), ("started", True),
    ("deadline", "later"), ("publish", None), ("observe", 5),
])
def test_an_invalid_child_context_is_internal_and_closes_the_pipe(child_env, capsys, field, value):
    d = child_env.daemon
    real = d.child_context

    def damaged():
        ctx = real()
        setattr(ctx, field, value)
        return ctx
    d.module.child_context = damaged
    with pytest.raises(Exception):
        run_module.child_main(["101", "102", "103", "--", *RUN_ARGV])
    capsys.readouterr()
    assert child_env.runtime.calls == [] and node_options.active_child() is None
    if field != "secret_fd":
        assert is_closed(child_env.secret_fd)


@pytest.mark.parametrize("started_offset,deadline_offset", [(+5.0, +10.0), (-2.0, -2.0), (-2.0, -3.0)])
def test_a_begin_window_that_is_not_past_to_future_is_refused(child_env, capsys, started_offset, deadline_offset):
    now = time.monotonic()
    child_env.daemon.started, child_env.daemon.deadline = now + started_offset, now + deadline_offset
    with pytest.raises(Exception):
        run_module.child_main(["101", "102", "103", "--", *RUN_ARGV])
    assert child_env.runtime.calls == [] and is_closed(child_env.secret_fd)


def _context(secret_fd, **over):
    base = dict(started=time.monotonic() - 1, deadline=time.monotonic() + 30, nonce="n" * 32, secret_fd=secret_fd,
                publish=lambda ready: None, observe=lambda: False)
    base.update(over)
    return SimpleNamespace(**base)


def test_the_child_context_is_reentry_proof_and_reset(clean_env):
    r1, r2 = pipe_with("a"), pipe_with("b")
    with node_options.child(_context(r1)) as binding:
        assert node_options.active_child() is binding and "secret" not in repr(binding).lower()
        with pytest.raises(node_options.KliError):
            with node_options.child(_context(r2)):
                pass
    assert node_options.active_child() is None and is_closed(r1)
    os.close(r2)


@pytest.mark.parametrize("argv", [
    ["node", "start", *RUN_ARGV[2:]],
    ["node", "status", "--head-dir", HEAD, "--non-interactive"],
    ["node", "stop", "--head-dir", HEAD, "--generation", GEN, "--yes", "--non-interactive"],
])
def test_a_child_dispatch_of_any_other_leaf_is_internal(child_env, monkeypatch, capsys, argv):
    daemon = Daemon()
    monkeypatch.setitem(sys.modules, DAEMON, daemon.module)
    r = child_env.secret_fd
    with node_options.child(_context(r)):
        code = kli.main([*[a for a in argv if a != "--output" and a != "ndjson"], "--passcode-fd", str(r),
                         "--output", "json"])
    out, err = capsys.readouterr()
    assert code == 1 and one_error(out, "INTERNAL_ERROR") and daemon.calls == []
    assert is_closed(r)


@pytest.mark.parametrize("extra", [[], ["--passcode-fd", "99"], ["--passcode-file", "/x"]])
def test_a_child_run_without_exactly_the_secret_pipe_is_internal(child_env, capsys, extra):
    r = child_env.secret_fd
    argv = [*RUN_ARGV, *extra]
    if extra != ["--passcode-fd", "99"]:
        argv += ["--passcode-fd", str(r)] if extra else []
    with node_options.child(_context(r)):
        code = kli.main(argv)
    out, err = capsys.readouterr()
    assert code in (1, 2) and records(out)[-1]["ok"] is False and child_env.runtime.calls == []
    assert is_closed(r)


def test_a_child_run_that_is_interactive_is_internal(child_env, capsys):
    r = child_env.secret_fd
    with node_options.child(_context(r)):
        code = kli.main([t for t in RUN_ARGV if t != "--non-interactive"] + ["--passcode-fd", str(r)])
    out, err = capsys.readouterr()
    assert code == 1 and one_error(out, "INTERNAL_ERROR") and child_env.runtime.calls == []


def test_the_foreground_run_never_looks_up_a_child_context(clean_env, monkeypatch, capsys):
    poisoned = ModuleType(DAEMON)

    def __getattr__(name):
        raise AssertionError("the foreground run reached the daemon module: " + name)
    poisoned.__getattr__ = __getattr__
    monkeypatch.setitem(sys.modules, DAEMON, poisoned)
    runtime = ChildRuntime(lambda address, kw: (kw["publish"](ready_for(address, pid=os.getpid())),
                                                ServiceOutcome(value={"schema_version": "1",
                                                                      "kind": "keri.node.stopped",
                                                                      "role": "witness", "generation": GEN,
                                                                      "aid": AID, "reason": "duration-expired"},
                                                               failure=None, observation=_obs()))[1])
    monkeypatch.setitem(sys.modules, RUNTIME, runtime.module)
    code, out, err = main(capsys, "node", "run", *ADDR, "--expected-aid", AID, "--yes", "--output", "ndjson")
    recs = records(out)
    assert code == 0 and [r["meta"]["record_type"] for r in recs] == ["item", "result"], (out, err)


@pytest.mark.parametrize("flag", ["--channel", "--secret-fd", "--log-fd", "--child", "--bootstrap", "--nonce"])
def test_no_public_path_accepts_a_private_transport_option(daemon, clean_env, capsys, flag):
    for argv in (("node", "run", *ADDR, "--expected-aid", AID, "--yes"), START, STATUS, STOP):
        code, out, err = main(capsys, *argv, flag, "7", "--output", "json")
        assert code == 2 and one_error(out, "UNRECOGNIZED_ARGUMENT")
    assert daemon.calls == []


# ---------------------------------------------------------------------------
# Discovery stays inert; importing a D leaf loads no service
# ---------------------------------------------------------------------------

_POISON = textwrap.dedent(r"""
    import importlib.abc, json, sys
    BLOCKED = ("keri.cli.commands.node.run", "keri.cli.commands.node.start", "keri.cli.commands.node.status",
               "keri.cli.commands.node.stop", "keri.cli.common.node_options", "keri.cli.common.node_addressing",
               "keri.cli.services.node_planning", "keri.cli.services.node_runtime", "keri.cli.services.node_witness",
               "keri.cli.services.node_coordination", "keri.cli.services.node_admission",
               "keri.cli.services.node_daemon", "keri.cli.services.node_control", "keri.app", "keri.db",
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


def _inert_env(tmp_path):
    import keri
    poison_home = tmp_path / "home-is-a-file"
    poison_home.write_text("x")
    env = {k: v for k, v in os.environ.items() if not k.startswith("KLI_")}
    env.update({"HOME": str(poison_home), "KLI_NODE": "/virtual/" + SECRET + "/p.json",
                "KLI_HEAD_DIR": "/virtual/" + SECRET, "KLI_KEYSTORE_PASSCODE": SECRET, "NO_COLOR": "1",
                "PYTHONPATH": os.path.dirname(os.path.dirname(os.path.abspath(keri.__file__))),
                "PYTHONNOUSERSITE": "1"})
    return env, os.path.abspath(keri.__file__)


@pytest.mark.parametrize("leaf", ["start", "status", "stop"])
@pytest.mark.parametrize("form", ["help", "h", "describe-json", "describe", "schema-json"])
def test_d_help_describe_and_schema_are_offline_and_inert(tmp_path, leaf, form):
    argv = {"help": ("node", leaf, "--help"), "h": ("node", leaf, "-h"),
            "describe-json": ("node", leaf, "--describe", "--output", "json"),
            "describe": ("node", leaf, "--describe"),
            "schema-json": ("schema", "node", leaf, "--output", "json")}[form]
    env, keri_file = _inert_env(tmp_path)
    res = subprocess.run([sys.executable, "-P", "-c", _POISON, *argv], capture_output=True, text=True, env=env,
                         cwd=str(tmp_path), stdin=subprocess.DEVNULL, timeout=120)
    assert res.returncode == 0, res.stderr[-800:]
    assert res.stderr.strip().splitlines()[-2:] == ["LOADED []", "KERI " + keri_file]
    assert SECRET not in res.stdout and "/virtual" not in res.stdout
    if form.endswith("json"):
        doc = json.loads(res.stdout)
        assert doc["ok"] is True and doc["data"]["path"] == ["node", leaf] and doc["data"]["status"] == "upgraded"
    elif form != "describe":
        assert "--head-dir" in res.stdout


@pytest.mark.parametrize("argv", [("schema", "node", "--output", "json"), ("capabilities", "--output", "json")])
def test_group_schema_and_capabilities_list_the_four_node_leaves_inertly(tmp_path, argv):
    env, keri_file = _inert_env(tmp_path)
    res = subprocess.run([sys.executable, "-P", "-c", _POISON, *argv], capture_output=True, text=True, env=env,
                         cwd=str(tmp_path), stdin=subprocess.DEVNULL, timeout=120)
    assert res.returncode == 0, res.stderr[-800:]
    assert res.stderr.strip().splitlines()[-2:] == ["LOADED []", "KERI " + keri_file]
    assert all(f'"{leaf}"' in res.stdout for leaf in ("run", "start", "status", "stop"))


_IMPORT_ONLY = textwrap.dedent(r"""
    import importlib, json, sys
    import keri.cli.common.catalog                       # the inert discovery baseline every leaf imports
    before = set(sys.modules)
    for leaf in ("run", "start", "status", "stop"):
        module = importlib.import_module("keri.cli.commands.node." + leaf)
        assert callable(module.run_cli) and module.parser is not None
    added = set(sys.modules) - before
    heavy = sorted(m for m in added if m.startswith(("keri.cli.services", "keri.app", "keri.db", "keri.vdr",
                                                     "hio", "lmdb", "keri.cli.common"))
                   and m != "keri.cli.common.schemas")      # the resource package the catalog reads
    print(json.dumps({"heavy": heavy, "baseline_services": sorted(m for m in before
                                                                  if m.startswith("keri.cli.services"))}))
""")


def test_importing_the_node_leaves_loads_no_service_store_scheduler_or_validator(tmp_path):
    env, keri_file = _inert_env(tmp_path)
    res = subprocess.run([sys.executable, "-P", "-c", _IMPORT_ONLY], capture_output=True, text=True, env=env,
                         cwd=str(tmp_path), stdin=subprocess.DEVNULL, timeout=120)
    assert res.returncode == 0, res.stderr[-800:]
    # the catalog's own baseline holds only the plain service value types, never a service
    assert json.loads(res.stdout) == {"heavy": [], "baseline_services": ["keri.cli.services",
                                                                         "keri.cli.services.types"]}


def test_the_help_tree_marks_each_leafs_published_requirement():
    from keri.cli.commands.node import start, status, stop
    for module, required in ((start, {"expected_aid"}), (status, {"head_dir"}), (stop, {"head_dir", "generation"})):
        assert {a.dest for a in module.parser._actions if a.required} == required


# ---------------------------------------------------------------------------
# W-104 (M1 N): start and the child dispatch for --role mailbox
# ---------------------------------------------------------------------------

MBX_ADDR = ("--head-dir", "/srv/nodes/post", "--name", "post", "--base", "east", "--alias", "box",
            "--http", "5641", "--no-tcp")
MBX_START = ("node", "start", "--role", "mailbox", *MBX_ADDR, "--expected-aid", AID, "--yes")


def ready2_for(address, *, pid=CHILD_PID, aid=AID, generation=GEN):
    return MappingProxyType({"schema_version": "2", "kind": "keri.node.ready", "role": "mailbox", "pid": pid,
                             "generation": generation, "aid": aid,
                             "ports": MappingProxyType({"http": address.http_port, "tcp": address.tcp_port}),
                             "oobis": (f"http://127.0.0.1:{address.http_port}/oobi/{aid}/controller",)})


STOPPED2 = {"schema_version": "2", "kind": "keri.node.stopped", "role": "mailbox", "generation": GEN, "aid": AID,
            "reason": "duration-expired"}


def _start_mbx(capsys, *extra, argv=MBX_START):
    r = pipe_with(SECRET)
    try:
        return main(capsys, *argv, *extra, "--passcode-fd", str(r))
    finally:
        os.close(r)


def test_mailbox_start_calls_the_seam_with_the_role_and_returns_the_v2_report(daemon, clean_env, capsys):
    from keri.cli.services.node_planning import NodeAddress
    daemon.start = lambda address, kw: ok(ready2_for(address))
    code, out, err = _start_mbx(capsys, "--output", "json", "--duration", "30")
    assert code == 0 and err == "", (out, err)
    [(kind, address, kw, _)] = daemon.calls
    assert kind == "start" and type(address) is NodeAddress and set(kw) == START_KEYWORDS | {"secret_seen"}
    assert (address.head_dir, address.name, address.base, address.alias, address.http_port, address.tcp_port) == \
        ("/srv/nodes/post", "post", "east", "box", 5641, None)
    assert kw["role"] == "mailbox" and kw["duration_s"] == 30.0 and kw["secret_seen"] == SECRET
    [rec] = records(out)
    assert rec["ok"] is True and rec["data"] == {**ready2_for(address), "ports": {"http": 5641, "tcp": None},
                                                 "oobis": [f"http://127.0.0.1:5641/oobi/{AID}/controller"]}
    assert SECRET not in out


def test_mailbox_start_human_output_is_one_started_line(daemon, clean_env, capsys):
    daemon.start = lambda address, kw: ok(ready2_for(address))
    code, out, err = _start_mbx(capsys)
    assert code == 0 and err == ""
    assert out == (f"mailbox started: aid {AID} pid {CHILD_PID} http 5641 tcp disabled "
                   f"oobi http://127.0.0.1:5641/oobi/{AID}/controller generation {GEN}\n")


@pytest.mark.parametrize("extra,code,exit_code", [
    ((), "INPUT_REQUIRED", 8),                                                   # no explicit passcode source
    (("--tcp", "5642", "--passcode-fd", "9"), "INVALID_ARGUMENT", 2),
    (("--passcode-fd", "9", "--timeout", "5"), "UNSUPPORTED_CAPABILITY", 2),
])
def test_mailbox_start_refusals_happen_before_any_input_or_effect(daemon, clean_env, spies, capsys, extra, code,
                                                                  exit_code):
    argv = MBX_START if extra[:1] != ("--tcp",) else \
        ("node", "start", "--role", "mailbox", "--head-dir", "/srv/nodes/post", "--alias", "box", "--expected-aid",
         AID, "--yes")
    got, out, err = main(capsys, *argv, *extra, "--output", "json")
    assert got == exit_code and one_error(out, code) and daemon.calls == [] and spies == []


def test_mailbox_start_with_a_missing_explicit_field_stops_before_secrets(daemon, clean_env, spies, capsys):
    argv = tuple(a for a in MBX_START if a != "--no-tcp")
    got, out, err = main(capsys, *argv, "--passcode-fd", "9", "--output", "json")
    assert got == 2 and one_error(out, "INVALID_ARGUMENT") and daemon.calls == [] and spies == ["resolve"]


@pytest.mark.parametrize("damage", ["v1", "tcp", "own-pid", "float-pid", "bool-http", "aid", "role", "oobi"])
def test_mailbox_start_success_that_is_not_this_requests_v2_report_is_internal(daemon, clean_env, capsys, damage):
    def value(address):
        good = ready2_for(address)
        return {"v1": ready_for(address), "tcp": {**good, "ports": {"http": 5641, "tcp": 5642}},
                "own-pid": {**good, "pid": os.getpid()}, "float-pid": {**good, "pid": float(CHILD_PID)},
                "bool-http": {**good, "ports": {"http": True, "tcp": None}},
                "aid": ready2_for(address, aid="Bother"), "role": {**good, "role": "witness"},
                "oobi": {**good, "oobis": ["http://127.0.0.1:5641/oobi/Bother/controller"]}}[damage]
    daemon.start = lambda address, kw: ok(value(address))
    code, out, err = _start_mbx(capsys, "--output", "json")
    assert code == 1 and one_error(out, "INTERNAL_ERROR")


@pytest.mark.parametrize("shape", ["v2", "v3"])
def test_a_witness_start_refuses_a_v2_or_v3_report(daemon, clean_env, capsys, shape):
    daemon.start = lambda address, kw: ok((ready2_for if shape == "v2" else ready3_for)(address))
    code, out, err = main(capsys, *START, "--no-tcp", "--output", "json")
    assert code == 1 and one_error(out, "INTERNAL_ERROR")
    daemon.start = lambda address, kw: ok(ready_for(address))
    code, out, err = main(capsys, *START, "--output", "json")
    assert code == 0 and daemon.calls[-1][2]["role"] == "witness"


@pytest.mark.parametrize("role", ["mailbox", "watcher", "registrar", "observer"])
@pytest.mark.parametrize("argv", [STATUS, STOP])
def test_status_and_stop_stay_role_free_for_a_mailbox_watcher_registrar_or_observer_node(daemon, clean_env, capsys,
                                                                                         argv, role):
    code, out, err = main(capsys, *argv, "--role", role, "--output", "json")
    assert code == 2 and one_error(out, "UNRECOGNIZED_ARGUMENT") and daemon.calls == []
    code, out, err = main(capsys, *argv, "--output", "json")
    assert code == 0 and "role" not in daemon.calls[-1][2]


# The ordinary node run argv S's node_daemon._run_argv builds for a mailbox:
# the resolved explicit fields, --no-tcp and the explicit role; no profile.
MBX_RUN_ARGV = ["node", "run", "--head-dir", "/srv/nodes/post", "--name", "post", "--base", "east", "--alias", "box",
                "--http", "5641", "--no-tcp", "--role", "mailbox", "--expected-aid", AID, "--yes",
                "--startup-timeout", "9.5", "--non-interactive", "--output", "ndjson"]


def test_the_child_dispatches_a_mailbox_run_and_forwards_only_the_v2_report(child_env, capsys):
    d, rt = child_env.daemon, child_env.runtime

    def behaviour(address, kw):
        kw["secret_seen"] = kw["passcode"]()
        kw["publish"](ready2_for(address, pid=os.getpid()))
        return ServiceOutcome(value=dict(STOPPED2), failure=None, observation=_obs(stage="drain"))
    rt.behaviour = behaviour
    code = run_module.child_main(["101", "102", "103", "--", *MBX_RUN_ARGV])
    out, err = capsys.readouterr()
    assert code == 0, (out, err)
    [(address, kw)] = rt.calls
    assert kw["role"] == "mailbox" and kw["secret_seen"] == SECRET and is_closed(child_env.secret_fd)
    assert (address.head_dir, address.name, address.base, address.alias, address.http_port, address.tcp_port) == \
        ("/srv/nodes/post", "post", "east", "box", 5641, None)
    assert len(d.published) == 1 and d.published[0]["schema_version"] == "2"
    assert d.published[0]["ports"] == {"http": 5641, "tcp": None} and d.published[0]["pid"] == os.getpid()
    recs = records(out)
    assert len(recs) == 1 and recs[0]["data"] == STOPPED2 and SECRET not in out + err


@pytest.mark.parametrize("damage", ["v1", "tcp"])
def test_the_child_never_forwards_a_mailbox_report_of_the_wrong_branch(child_env, capsys, damage):
    d, rt = child_env.daemon, child_env.runtime

    def behaviour(address, kw):
        kw["passcode"]()
        good = ready2_for(address, pid=os.getpid())
        bad = ready_for(address, pid=os.getpid()) if damage == "v1" else \
            {**good, "ports": {"http": 5641, "tcp": 5642}}
        with pytest.raises(Exception):
            kw["publish"](bad)
        return ServiceOutcome(value=dict(STOPPED2), failure=None, observation=_obs(stage="drain"))
    rt.behaviour = behaviour
    code = run_module.child_main(["101", "102", "103", "--", *MBX_RUN_ARGV])
    out, err = capsys.readouterr()
    assert code == 1 and d.published == [] and records(out)[-1]["error"]["code"] == "INTERNAL_ERROR"


def test_a_mailbox_child_launch_with_a_profile_is_refused(launcher, capsys):
    assert launcher.child_main(["7", "8", "9", "--", *MBX_RUN_ARGV, "--node", "/srv/p.json"]) == 2
    assert capsys.readouterr() == ("", "")


# ---------------------------------------------------------------------------
# W-119 (W1 N): start and the child dispatch for --role watcher
# ---------------------------------------------------------------------------

WATCH_ADDR = ("--head-dir", "/srv/nodes/watch", "--name", "watch", "--base", "east", "--alias", "eye",
              "--http", "5651", "--no-tcp")
WATCH_START = ("node", "start", "--role", "watcher", *WATCH_ADDR, "--expected-aid", AID, "--yes")


def ready3_for(address, *, pid=CHILD_PID, aid=AID, generation=GEN):
    return MappingProxyType({"schema_version": "3", "kind": "keri.node.ready", "role": "watcher", "pid": pid,
                             "generation": generation, "aid": aid,
                             "ports": MappingProxyType({"http": address.http_port, "tcp": address.tcp_port}),
                             "oobis": (f"http://127.0.0.1:{address.http_port}/oobi/{aid}/controller",)})


STOPPED3 = {"schema_version": "3", "kind": "keri.node.stopped", "role": "watcher", "generation": GEN, "aid": AID,
            "reason": "duration-expired"}


def test_watcher_start_calls_the_seam_with_the_role_and_returns_the_v3_report(daemon, clean_env, capsys):
    from keri.cli.services.node_planning import NodeAddress
    daemon.start = lambda address, kw: ok(ready3_for(address))
    code, out, err = _start_mbx(capsys, "--output", "json", "--duration", "30", argv=WATCH_START)
    assert code == 0 and err == "", (out, err)
    [(kind, address, kw, _)] = daemon.calls
    assert kind == "start" and type(address) is NodeAddress and set(kw) == START_KEYWORDS | {"secret_seen"}
    assert (address.head_dir, address.name, address.base, address.alias, address.http_port, address.tcp_port) == \
        ("/srv/nodes/watch", "watch", "east", "eye", 5651, None)
    assert kw["role"] == "watcher" and kw["duration_s"] == 30.0 and kw["secret_seen"] == SECRET
    [rec] = records(out)
    assert rec["ok"] is True and rec["data"] == {**ready3_for(address), "ports": {"http": 5651, "tcp": None},
                                                 "oobis": [f"http://127.0.0.1:5651/oobi/{AID}/controller"]}
    assert SECRET not in out


def test_watcher_start_human_output_is_one_started_line(daemon, clean_env, capsys):
    daemon.start = lambda address, kw: ok(ready3_for(address))
    code, out, err = _start_mbx(capsys, argv=WATCH_START)
    assert code == 0 and err == ""
    assert out == (f"watcher started: aid {AID} pid {CHILD_PID} http 5651 tcp disabled "
                   f"oobi http://127.0.0.1:5651/oobi/{AID}/controller generation {GEN}\n")


@pytest.mark.parametrize("extra,code,exit_code", [
    ((), "INPUT_REQUIRED", 8),                                                   # no explicit passcode source
    (("--tcp", "5642", "--passcode-fd", "9"), "INVALID_ARGUMENT", 2),
    (("--passcode-fd", "9", "--timeout", "5"), "UNSUPPORTED_CAPABILITY", 2),
    (("--passcode-fd", "9", "--once"), "UNSUPPORTED_CAPABILITY", 2),
])
def test_watcher_start_refusals_happen_before_any_input_or_effect(daemon, clean_env, spies, capsys, extra, code,
                                                                  exit_code):
    argv = WATCH_START if extra[:1] != ("--tcp",) else \
        ("node", "start", "--role", "watcher", "--head-dir", "/srv/nodes/watch", "--alias", "eye", "--expected-aid",
         AID, "--yes")
    got, out, err = main(capsys, *argv, *extra, "--output", "json")
    assert got == exit_code and one_error(out, code) and daemon.calls == [] and spies == []


def test_watcher_start_without_consent_needs_confirmation_before_the_secret(daemon, clean_env, spies, capsys):
    argv = tuple(a for a in WATCH_START if a != "--yes")
    got, out, err = main(capsys, *argv, "--output", "json")
    assert got == 8 and one_error(out, "CONFIRMATION_REQUIRED") and daemon.calls == [] and spies == []


def test_watcher_start_with_a_missing_explicit_field_stops_before_secrets(daemon, clean_env, spies, capsys):
    argv = tuple(a for a in WATCH_START if a != "--no-tcp")
    got, out, err = main(capsys, *argv, "--passcode-fd", "9", "--output", "json")
    assert got == 2 and one_error(out, "INVALID_ARGUMENT") and daemon.calls == [] and spies == ["resolve"]


@pytest.mark.parametrize("damage", ["v1", "v2", "tcp", "own-pid", "float-pid", "bool-http", "aid", "role", "oobi",
                                    "version"])
def test_watcher_start_success_that_is_not_this_requests_v3_report_is_internal(daemon, clean_env, capsys, damage):
    def value(address):
        good = ready3_for(address)
        return {"v1": ready_for(address), "v2": ready2_for(address),
                "tcp": {**good, "ports": {"http": 5651, "tcp": 5642}},
                "own-pid": {**good, "pid": os.getpid()}, "float-pid": {**good, "pid": float(CHILD_PID)},
                "bool-http": {**good, "ports": {"http": True, "tcp": None}},
                "aid": ready3_for(address, aid="Bother"), "role": {**good, "role": "mailbox"},
                "oobi": {**good, "oobis": ["http://127.0.0.1:5651/oobi/Bother/controller"]},
                "version": {**good, "schema_version": "2"}}[damage]
    daemon.start = lambda address, kw: ok(value(address))
    code, out, err = _start_mbx(capsys, "--output", "json", argv=WATCH_START)
    assert code == 1 and one_error(out, "INTERNAL_ERROR")


def test_a_mailbox_start_refuses_a_v3_report(daemon, clean_env, capsys):
    daemon.start = lambda address, kw: ok(ready3_for(address))
    code, out, err = _start_mbx(capsys, "--output", "json")
    assert code == 1 and one_error(out, "INTERNAL_ERROR")


# The ordinary node run argv S's node_daemon._run_argv builds for a watcher:
# the resolved explicit fields, --no-tcp and the explicit role; no profile.
WATCH_RUN_ARGV = ["node", "run", "--head-dir", "/srv/nodes/watch", "--name", "watch", "--base", "east", "--alias",
                  "eye", "--http", "5651", "--no-tcp", "--role", "watcher", "--expected-aid", AID, "--yes",
                  "--startup-timeout", "9.5", "--non-interactive", "--output", "ndjson"]


def test_the_child_dispatches_a_watcher_run_and_forwards_only_the_v3_report(child_env, capsys):
    d, rt = child_env.daemon, child_env.runtime

    def behaviour(address, kw):
        kw["secret_seen"] = kw["passcode"]()
        kw["publish"](ready3_for(address, pid=os.getpid()))
        return ServiceOutcome(value=dict(STOPPED3), failure=None, observation=_obs(stage="drain"))
    rt.behaviour = behaviour
    code = run_module.child_main(["101", "102", "103", "--", *WATCH_RUN_ARGV])
    out, err = capsys.readouterr()
    assert code == 0, (out, err)
    [(address, kw)] = rt.calls
    assert kw["role"] == "watcher" and kw["secret_seen"] == SECRET and is_closed(child_env.secret_fd)
    assert (address.head_dir, address.name, address.base, address.alias, address.http_port, address.tcp_port) == \
        ("/srv/nodes/watch", "watch", "east", "eye", 5651, None)
    assert len(d.published) == 1 and d.published[0]["schema_version"] == "3"
    assert d.published[0]["ports"] == {"http": 5651, "tcp": None} and d.published[0]["pid"] == os.getpid()
    recs = records(out)
    assert len(recs) == 1 and recs[0]["data"] == STOPPED3 and SECRET not in out + err


@pytest.mark.parametrize("damage", ["v1", "v2", "tcp"])
def test_the_child_never_forwards_a_watcher_report_of_the_wrong_branch(child_env, capsys, damage):
    d, rt = child_env.daemon, child_env.runtime

    def behaviour(address, kw):
        kw["passcode"]()
        good = ready3_for(address, pid=os.getpid())
        bad = {"v1": ready_for(address, pid=os.getpid()), "v2": ready2_for(address, pid=os.getpid()),
               "tcp": {**good, "ports": {"http": 5651, "tcp": 5642}}}[damage]
        with pytest.raises(Exception):
            kw["publish"](bad)
        return ServiceOutcome(value=dict(STOPPED3), failure=None, observation=_obs(stage="drain"))
    rt.behaviour = behaviour
    code = run_module.child_main(["101", "102", "103", "--", *WATCH_RUN_ARGV])
    out, err = capsys.readouterr()
    assert code == 1 and d.published == [] and records(out)[-1]["error"]["code"] == "INTERNAL_ERROR"


def test_a_watcher_child_launch_with_a_profile_is_refused(launcher, capsys):
    assert launcher.child_main(["7", "8", "9", "--", *WATCH_RUN_ARGV, "--node", "/srv/p.json"]) == 2
    assert capsys.readouterr() == ("", "")


# ---------------------------------------------------------------------------
# W-136 (P8-CHO N): start and the child dispatch for --role registrar
# ---------------------------------------------------------------------------

REG_ADDR = ("--head-dir", "/srv/nodes/pub", "--name", "pub", "--base", "east", "--alias", "reg",
            "--http", "5661", "--no-tcp")
REG_START = ("node", "start", "--role", "registrar", *REG_ADDR, "--expected-aid", AID, "--yes")


def ready4_for(address, *, pid=CHILD_PID, aid=AID, generation=GEN, oobis=()):
    return MappingProxyType({"schema_version": "4", "kind": "keri.node.ready", "role": "registrar", "pid": pid,
                             "generation": generation, "aid": aid,
                             "ports": MappingProxyType({"http": address.http_port, "tcp": address.tcp_port}),
                             "oobis": tuple(oobis)})


STOPPED4 = {"schema_version": "4", "kind": "keri.node.stopped", "role": "registrar", "generation": GEN, "aid": AID,
            "reason": "duration-expired"}


def test_registrar_start_calls_the_seam_with_the_role_and_returns_the_v4_report(daemon, clean_env, capsys):
    from keri.cli.services.node_planning import NodeAddress
    daemon.start = lambda address, kw: ok(ready4_for(address))
    code, out, err = _start_mbx(capsys, "--output", "json", "--duration", "30", argv=REG_START)
    assert code == 0 and err == "", (out, err)
    [(kind, address, kw, _)] = daemon.calls
    assert kind == "start" and type(address) is NodeAddress and set(kw) == START_KEYWORDS | {"secret_seen"}
    assert (address.head_dir, address.name, address.base, address.alias, address.http_port, address.tcp_port) == \
        ("/srv/nodes/pub", "pub", "east", "reg", 5661, None)
    assert kw["role"] == "registrar" and kw["duration_s"] == 30.0 and kw["secret_seen"] == SECRET
    [rec] = records(out)
    assert rec["ok"] is True and rec["data"] == {**ready4_for(address), "ports": {"http": 5661, "tcp": None},
                                                 "oobis": []}
    assert SECRET not in out


def test_registrar_start_human_output_is_one_started_line_without_an_oobi(daemon, clean_env, capsys):
    daemon.start = lambda address, kw: ok(ready4_for(address))
    code, out, err = _start_mbx(capsys, argv=REG_START)
    assert code == 0 and err == ""
    assert out == f"registrar started: aid {AID} pid {CHILD_PID} http 5661 tcp disabled oobi none generation {GEN}\n"


@pytest.mark.parametrize("extra,code,exit_code", [
    ((), "INPUT_REQUIRED", 8),                                                   # no explicit passcode source
    (("--tcp", "5642", "--passcode-fd", "9"), "INVALID_ARGUMENT", 2),
    (("--passcode-fd", "9", "--timeout", "5"), "UNSUPPORTED_CAPABILITY", 2),
    (("--passcode-fd", "9", "--once"), "UNSUPPORTED_CAPABILITY", 2),
    (("--passcode-fd", "9", "--dry-run"), "UNRECOGNIZED_ARGUMENT", 2),
])
def test_registrar_start_refusals_happen_before_any_input_or_effect(daemon, clean_env, spies, capsys, extra, code,
                                                                    exit_code):
    argv = REG_START if extra[:1] != ("--tcp",) else \
        ("node", "start", "--role", "registrar", "--head-dir", "/srv/nodes/pub", "--alias", "reg", "--expected-aid",
         AID, "--yes")
    got, out, err = main(capsys, *argv, *extra, "--output", "json")
    assert got == exit_code and one_error(out, code) and daemon.calls == [] and spies == []


def test_registrar_start_without_consent_needs_confirmation_before_the_secret(daemon, clean_env, spies, capsys):
    argv = tuple(a for a in REG_START if a != "--yes")
    got, out, err = main(capsys, *argv, "--output", "json")
    assert got == 8 and one_error(out, "CONFIRMATION_REQUIRED") and daemon.calls == [] and spies == []


@pytest.mark.parametrize("missing", ["--head-dir", "--name", "--base", "--alias", "--http", "--no-tcp"])
def test_registrar_start_with_a_missing_explicit_field_stops_before_secrets(daemon, clean_env, spies, capsys,
                                                                            missing):
    argv = list(REG_START)
    i = argv.index(missing)
    del argv[i:i + (1 if missing == "--no-tcp" else 2)]
    got, out, err = main(capsys, *argv, "--passcode-fd", "9", "--output", "json")
    assert got == 2 and one_error(out, "INVALID_ARGUMENT") and daemon.calls == [] and spies == ["resolve"]


@pytest.mark.parametrize("damage", ["v1", "v2", "v3", "tcp", "own-pid", "float-pid", "bool-http", "aid", "role",
                                    "controller-oobi", "two-oobis", "version", "version-5"])
def test_registrar_start_success_that_is_not_this_requests_v4_report_is_internal(daemon, clean_env, capsys, damage):
    def value(address):
        good = ready4_for(address)
        url = f"http://127.0.0.1:5661/oobi/{AID}/controller"
        return {"v1": ready_for(address), "v2": ready2_for(address), "v3": ready3_for(address),
                "tcp": {**good, "ports": {"http": 5661, "tcp": 5642}},
                "own-pid": {**good, "pid": os.getpid()}, "float-pid": {**good, "pid": float(CHILD_PID)},
                "bool-http": {**good, "ports": {"http": True, "tcp": None}},
                "aid": ready4_for(address, aid="Bother"), "role": {**good, "role": "watcher"},
                "controller-oobi": ready4_for(address, oobis=(url,)), "two-oobis": ready4_for(address, oobis=(url, url)),
                "version": {**good, "schema_version": "3"}, "version-5": {**good, "schema_version": "5"}}[damage]
    daemon.start = lambda address, kw: ok(value(address))
    code, out, err = _start_mbx(capsys, "--output", "json", argv=REG_START)
    assert code == 1 and one_error(out, "INTERNAL_ERROR")


@pytest.mark.parametrize("argv", [MBX_START, WATCH_START])
def test_mailbox_and_watcher_starts_refuse_a_v4_report(daemon, clean_env, capsys, argv):
    daemon.start = lambda address, kw: ok(ready4_for(address))
    code, out, err = _start_mbx(capsys, "--output", "json", argv=argv)
    assert code == 1 and one_error(out, "INTERNAL_ERROR")


# The ordinary node run argv S's node_daemon._run_argv builds for a registrar:
# the resolved explicit fields, --no-tcp and the explicit role; no profile.
REG_RUN_ARGV = ["node", "run", "--head-dir", "/srv/nodes/pub", "--name", "pub", "--base", "east", "--alias",
                "reg", "--http", "5661", "--no-tcp", "--role", "registrar", "--expected-aid", AID, "--yes",
                "--startup-timeout", "9.5", "--non-interactive", "--output", "ndjson"]


def test_the_child_dispatches_a_registrar_run_and_forwards_only_the_v4_report(child_env, capsys):
    d, rt = child_env.daemon, child_env.runtime

    def behaviour(address, kw):
        kw["secret_seen"] = kw["passcode"]()
        kw["publish"](ready4_for(address, pid=os.getpid()))
        return ServiceOutcome(value=dict(STOPPED4), failure=None, observation=_obs(stage="drain"))
    rt.behaviour = behaviour
    code = run_module.child_main(["101", "102", "103", "--", *REG_RUN_ARGV])
    out, err = capsys.readouterr()
    assert code == 0, (out, err)
    [(address, kw)] = rt.calls
    assert kw["role"] == "registrar" and kw["secret_seen"] == SECRET and is_closed(child_env.secret_fd)
    assert (address.head_dir, address.name, address.base, address.alias, address.http_port, address.tcp_port) == \
        ("/srv/nodes/pub", "pub", "east", "reg", 5661, None)
    assert len(d.published) == 1 and d.published[0]["schema_version"] == "4" and d.published[0]["oobis"] == []
    assert d.published[0]["ports"] == {"http": 5661, "tcp": None} and d.published[0]["pid"] == os.getpid()
    recs = records(out)
    assert len(recs) == 1 and recs[0]["data"] == STOPPED4 and SECRET not in out + err


@pytest.mark.parametrize("damage", ["v1", "v2", "v3", "tcp", "controller-oobi"])
def test_the_child_never_forwards_a_registrar_report_of_the_wrong_branch(child_env, capsys, damage):
    d, rt = child_env.daemon, child_env.runtime

    def behaviour(address, kw):
        kw["passcode"]()
        good = ready4_for(address, pid=os.getpid())
        url = f"http://127.0.0.1:5661/oobi/{AID}/controller"
        bad = {"v1": ready_for(address, pid=os.getpid()), "v2": ready2_for(address, pid=os.getpid()),
               "v3": ready3_for(address, pid=os.getpid()),
               "tcp": {**good, "ports": {"http": 5661, "tcp": 5642}},
               "controller-oobi": ready4_for(address, pid=os.getpid(), oobis=(url,))}[damage]
        with pytest.raises(Exception):
            kw["publish"](bad)
        return ServiceOutcome(value=dict(STOPPED4), failure=None, observation=_obs(stage="drain"))
    rt.behaviour = behaviour
    code = run_module.child_main(["101", "102", "103", "--", *REG_RUN_ARGV])
    out, err = capsys.readouterr()
    assert code == 1 and d.published == [] and records(out)[-1]["error"]["code"] == "INTERNAL_ERROR"


def test_a_registrar_child_launch_with_a_profile_is_refused(launcher, capsys):
    assert launcher.child_main(["7", "8", "9", "--", *REG_RUN_ARGV, "--node", "/srv/p.json"]) == 2
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize("inject", ["tcp", "tcp-and-no-tcp", "no-explicit-field"])
def test_a_registrar_child_with_tcp_injected_or_a_field_missing_is_refused_before_the_read(child_env, capsys, inject):
    """The child re-admits the ordinary run: TCP injection or a missing
    explicit field is usage 2 before the passcode is read, the runtime is
    never reached, nothing is forwarded and the secret pipe is closed."""
    argv = {"tcp": [a for a in REG_RUN_ARGV if a != "--no-tcp"] + ["--tcp", "5662"],
            "tcp-and-no-tcp": REG_RUN_ARGV + ["--tcp", "5662"],
            "no-explicit-field": [a for a in REG_RUN_ARGV if a not in ("--name", "pub")]}[inject]
    assert run_module.child_main(["101", "102", "103", "--", *argv]) == 2
    out, err = capsys.readouterr()
    assert is_closed(child_env.secret_fd) and child_env.runtime.calls == [] and child_env.daemon.published == []
    assert records(out)[-1]["error"]["code"] == "INVALID_ARGUMENT" and SECRET not in out + err


# ---------------------------------------------------------------------------
# W-139 (P8-CHO N5): start and the child dispatch for --role observer
# ---------------------------------------------------------------------------

OBS_ADDR = ("--head-dir", "/srv/nodes/obs", "--name", "obs", "--base", "east", "--alias", "seer",
            "--http", "5671", "--no-tcp")
OBS_START = ("node", "start", "--role", "observer", *OBS_ADDR, "--expected-aid", AID, "--yes")


def ready5_for(address, *, pid=CHILD_PID, aid=AID, generation=GEN, oobis=()):
    return MappingProxyType({"schema_version": "5", "kind": "keri.node.ready", "role": "observer", "pid": pid,
                             "generation": generation, "aid": aid,
                             "ports": MappingProxyType({"http": address.http_port, "tcp": address.tcp_port}),
                             "oobis": tuple(oobis)})


STOPPED5 = {"schema_version": "5", "kind": "keri.node.stopped", "role": "observer", "generation": GEN, "aid": AID,
            "reason": "duration-expired"}


def test_observer_start_calls_the_seam_with_the_role_and_returns_the_v5_report(daemon, clean_env, capsys):
    from keri.cli.services.node_planning import NodeAddress
    daemon.start = lambda address, kw: ok(ready5_for(address))
    code, out, err = _start_mbx(capsys, "--output", "json", "--duration", "30", argv=OBS_START)
    assert code == 0 and err == "", (out, err)
    [(kind, address, kw, _)] = daemon.calls
    assert kind == "start" and type(address) is NodeAddress and set(kw) == START_KEYWORDS | {"secret_seen"}
    assert (address.head_dir, address.name, address.base, address.alias, address.http_port, address.tcp_port) == \
        ("/srv/nodes/obs", "obs", "east", "seer", 5671, None)
    assert kw["role"] == "observer" and kw["duration_s"] == 30.0 and kw["secret_seen"] == SECRET
    [rec] = records(out)
    assert rec["ok"] is True and rec["data"] == {**ready5_for(address), "ports": {"http": 5671, "tcp": None},
                                                 "oobis": []}
    assert SECRET not in out


def test_observer_start_human_output_is_one_started_line_without_an_oobi(daemon, clean_env, capsys):
    daemon.start = lambda address, kw: ok(ready5_for(address))
    code, out, err = _start_mbx(capsys, argv=OBS_START)
    assert code == 0 and err == ""
    assert out == f"observer started: aid {AID} pid {CHILD_PID} http 5671 tcp disabled oobi none generation {GEN}\n"


@pytest.mark.parametrize("extra,code,exit_code", [
    ((), "INPUT_REQUIRED", 8),                                                   # no explicit passcode source
    (("--tcp", "5642", "--passcode-fd", "9"), "INVALID_ARGUMENT", 2),
    (("--tcp=5642", "--passcode-fd", "9"), "INVALID_ARGUMENT", 2),
    (("--passcode-fd", "9", "--timeout", "5"), "UNSUPPORTED_CAPABILITY", 2),
    (("--passcode-fd", "9", "--once"), "UNSUPPORTED_CAPABILITY", 2),
    (("--passcode-fd", "9", "--dry-run"), "UNRECOGNIZED_ARGUMENT", 2),
    (("--passcode-fd", "9", "--manifest-fd", "3"), "UNRECOGNIZED_ARGUMENT", 2),
])
def test_observer_start_refusals_happen_before_any_input_or_effect(daemon, clean_env, spies, capsys, extra, code,
                                                                   exit_code):
    argv = OBS_START if not (extra and extra[0].startswith("--tcp")) else \
        ("node", "start", "--role", "observer", "--head-dir", "/srv/nodes/obs", "--alias", "seer", "--expected-aid",
         AID, "--yes")
    got, out, err = main(capsys, *argv, *extra, "--output", "json")
    assert got == exit_code and one_error(out, code) and daemon.calls == [] and spies == []


@pytest.mark.parametrize("role", ["backer", "Observer", "observer "])
def test_a_start_role_other_than_the_five_is_refused_before_any_input(daemon, clean_env, spies, capsys, role):
    argv = ("node", "start", "--role", role, *OBS_ADDR, "--expected-aid", AID, "--yes", "--passcode-fd", "9")
    got, out, err = main(capsys, *argv, "--output", "json")
    assert got == 2 and daemon.calls == [] and spies == []
    assert one_error(out, "UNSUPPORTED_CAPABILITY" if role == "backer" else "INVALID_ARGUMENT")


def test_observer_start_without_consent_needs_confirmation_before_the_secret(daemon, clean_env, spies, capsys):
    argv = tuple(a for a in OBS_START if a != "--yes")
    got, out, err = main(capsys, *argv, "--output", "json")
    assert got == 8 and one_error(out, "CONFIRMATION_REQUIRED") and daemon.calls == [] and spies == []


@pytest.mark.parametrize("missing", ["--head-dir", "--name", "--base", "--alias", "--http", "--no-tcp"])
def test_observer_start_with_a_missing_explicit_field_stops_before_secrets(daemon, clean_env, spies, capsys,
                                                                           missing):
    argv = list(OBS_START)
    i = argv.index(missing)
    del argv[i:i + (1 if missing == "--no-tcp" else 2)]
    got, out, err = main(capsys, *argv, "--passcode-fd", "9", "--output", "json")
    assert got == 2 and one_error(out, "INVALID_ARGUMENT") and daemon.calls == [] and spies == ["resolve"]


@pytest.mark.parametrize("damage", ["v1", "v2", "v3", "v4", "tcp", "own-pid", "float-pid", "bool-http", "aid",
                                    "role", "controller-oobi", "two-oobis", "empty-string-oobi", "version",
                                    "version-6"])
def test_observer_start_success_that_is_not_this_requests_v5_report_is_internal(daemon, clean_env, capsys, damage):
    def value(address):
        good = ready5_for(address)
        url = f"http://127.0.0.1:5671/oobi/{AID}/controller"
        return {"v1": ready_for(address), "v2": ready2_for(address), "v3": ready3_for(address),
                "v4": ready4_for(address), "tcp": {**good, "ports": {"http": 5671, "tcp": 5642}},
                "own-pid": {**good, "pid": os.getpid()}, "float-pid": {**good, "pid": float(CHILD_PID)},
                "bool-http": {**good, "ports": {"http": True, "tcp": None}},
                "aid": ready5_for(address, aid="Bother"), "role": {**good, "role": "registrar"},
                "controller-oobi": ready5_for(address, oobis=(url,)),
                "two-oobis": ready5_for(address, oobis=(url, url)),
                "empty-string-oobi": ready5_for(address, oobis=("",)),
                "version": {**good, "schema_version": "4"}, "version-6": {**good, "schema_version": "6"}}[damage]
    daemon.start = lambda address, kw: ok(value(address))
    code, out, err = _start_mbx(capsys, "--output", "json", argv=OBS_START)
    assert code == 1 and one_error(out, "INTERNAL_ERROR")


@pytest.mark.parametrize("argv", [MBX_START, WATCH_START, REG_START])
def test_mailbox_watcher_and_registrar_starts_refuse_a_v5_report(daemon, clean_env, capsys, argv):
    daemon.start = lambda address, kw: ok(ready5_for(address))
    code, out, err = _start_mbx(capsys, "--output", "json", argv=argv)
    assert code == 1 and one_error(out, "INTERNAL_ERROR")


# The ordinary node run argv S's node_daemon._run_argv builds for an observer:
# the resolved explicit fields, --no-tcp and the explicit role; no profile.
OBS_RUN_ARGV = ["node", "run", "--head-dir", "/srv/nodes/obs", "--name", "obs", "--base", "east", "--alias",
                "seer", "--http", "5671", "--no-tcp", "--role", "observer", "--expected-aid", AID, "--yes",
                "--startup-timeout", "9.5", "--non-interactive", "--output", "ndjson"]


def test_the_child_dispatches_an_observer_run_and_forwards_only_the_v5_report(child_env, capsys):
    d, rt = child_env.daemon, child_env.runtime

    def behaviour(address, kw):
        kw["secret_seen"] = kw["passcode"]()
        kw["publish"](ready5_for(address, pid=os.getpid()))
        return ServiceOutcome(value=dict(STOPPED5), failure=None, observation=_obs(stage="drain"))
    rt.behaviour = behaviour
    code = run_module.child_main(["101", "102", "103", "--", *OBS_RUN_ARGV])
    out, err = capsys.readouterr()
    assert code == 0, (out, err)
    [(address, kw)] = rt.calls
    assert kw["role"] == "observer" and kw["secret_seen"] == SECRET and is_closed(child_env.secret_fd)
    assert (address.head_dir, address.name, address.base, address.alias, address.http_port, address.tcp_port) == \
        ("/srv/nodes/obs", "obs", "east", "seer", 5671, None)
    assert len(d.published) == 1 and d.published[0]["schema_version"] == "5" and d.published[0]["oobis"] == []
    assert d.published[0]["role"] == "observer"
    assert d.published[0]["ports"] == {"http": 5671, "tcp": None} and d.published[0]["pid"] == os.getpid()
    recs = records(out)
    assert len(recs) == 1 and recs[0]["data"] == STOPPED5 and SECRET not in out + err


@pytest.mark.parametrize("damage", ["v1", "v2", "v3", "v4", "tcp", "controller-oobi", "version-6"])
def test_the_child_never_forwards_an_observer_report_of_the_wrong_branch(child_env, capsys, damage):
    d, rt = child_env.daemon, child_env.runtime

    def behaviour(address, kw):
        kw["passcode"]()
        good = ready5_for(address, pid=os.getpid())
        url = f"http://127.0.0.1:5671/oobi/{AID}/controller"
        bad = {"v1": ready_for(address, pid=os.getpid()), "v2": ready2_for(address, pid=os.getpid()),
               "v3": ready3_for(address, pid=os.getpid()), "v4": ready4_for(address, pid=os.getpid()),
               "tcp": {**good, "ports": {"http": 5671, "tcp": 5642}},
               "controller-oobi": ready5_for(address, pid=os.getpid(), oobis=(url,)),
               "version-6": {**good, "schema_version": "6"}}[damage]
        with pytest.raises(Exception):
            kw["publish"](bad)
        return ServiceOutcome(value=dict(STOPPED5), failure=None, observation=_obs(stage="drain"))
    rt.behaviour = behaviour
    code = run_module.child_main(["101", "102", "103", "--", *OBS_RUN_ARGV])
    out, err = capsys.readouterr()
    assert code == 1 and d.published == [] and records(out)[-1]["error"]["code"] == "INTERNAL_ERROR"


def test_an_observer_child_launch_with_a_profile_is_refused(launcher, capsys):
    assert launcher.child_main(["7", "8", "9", "--", *OBS_RUN_ARGV, "--node", "/srv/p.json"]) == 2
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize("inject", ["tcp", "tcp-equals", "tcp-and-no-tcp", "no-explicit-field"])
def test_an_observer_child_with_tcp_injected_or_a_field_missing_is_refused_before_the_read(child_env, capsys,
                                                                                          inject):
    """The child re-admits the ordinary run: TCP injection or a missing
    explicit field is usage 2 before the passcode is read, the runtime is
    never reached, nothing is forwarded and the secret pipe is closed."""
    argv = {"tcp": [a for a in OBS_RUN_ARGV if a != "--no-tcp"] + ["--tcp", "5672"],
            "tcp-equals": [a for a in OBS_RUN_ARGV if a != "--no-tcp"] + ["--tcp=5672"],
            "tcp-and-no-tcp": OBS_RUN_ARGV + ["--tcp", "5672"],
            "no-explicit-field": [a for a in OBS_RUN_ARGV if a not in ("--name", "obs")]}[inject]
    assert run_module.child_main(["101", "102", "103", "--", *argv]) == 2
    out, err = capsys.readouterr()
    assert is_closed(child_env.secret_fd) and child_env.runtime.calls == [] and child_env.daemon.published == []
    assert records(out)[-1]["error"]["code"] == "INVALID_ARGUMENT" and SECRET not in out + err
