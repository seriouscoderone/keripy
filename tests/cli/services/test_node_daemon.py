# -*- encoding: utf-8 -*-
"""
tests.cli.services.test_node_daemon module

W-90 (ADR-011 Wave D, P6-ADR011-step-c-and-daemon.md at 22ba121a, rulings
W-90/Q1a-Q1d and #4221): the detached lifecycle services start_node,
node_status, stop_node and run_child, and the Wave D hooks they need in
node_coordination and node_runtime.

N's installed launcher (W-91, N/run.py child_main) is not in this tree. The
end-to-end tests replace node_daemon.LAUNCH with EMULATED_N, a test-only
launcher with the agreed W-90/Q1 shape: it takes CH SEC LOG -- RUN_ARGV,
calls run_child, takes child_context() once inside invoke, reads the secret
from ctx.secret_fd exactly once and closes it, and calls the unchanged
run_node with ctx.publish as the sink output and ctx.observe in its latch.
The real launcher is pinned at the Join (W-92).
"""
import json
import os
import signal
import socket
import stat
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

from keri.cli.services import node_control, node_coordination, node_daemon, node_runtime
from keri.cli.services.types import Cancellation, ExecutionBudget
from keri.db.dbing import LMDBer
from keri.app.configing import Configer

from tests.cli.services.test_node_admission import sandbox  # noqa: F401  (fixture)
from tests.cli.services.test_node_witness import (ALIAS, BASE, NAME, PASSCODE, WRONG, make,  # noqa: F401
                                                  templates)

HEX = "0123456789abcdef" * 2


# ---------------------------------------------------------------- harness

EMULATED_N = r'''
import os, signal, sys
from keri.db.dbing import LMDBer
from keri.app.configing import Configer
for klas in (LMDBer, Configer):
    klas.HeadDirPath = {primary!r}
    klas.AltHeadDirPath = {alt!r}
LMDBer.TempHeadDir = {temp!r}

def child_main():
    if sys.argv[4:5] != ["--"]:
        return 2
    ch, sec, log = (int(x) for x in sys.argv[1:4])
    run_argv = sys.argv[5:]
    from keri.cli.services import node_daemon

    def invoke():
        ctx = node_daemon.child_context()
        return _invoke(ctx, run_argv)
    return node_daemon.run_child(ch, sec, log, invoke=invoke)

def _invoke(ctx, run_argv):
    import argparse
    from keri.app.keeping import Keeper
    from keri.cli.common.runtime import installation_lock_root
    from keri.cli.services import secrets as ss
    from keri.cli.services.node_planning import NodeAddress
    from keri.cli.services.node_runtime import run_node
    from keri.cli.services.types import Cancellation, ExecutionBudget
    p = argparse.ArgumentParser()
    for flag in ("--head-dir", "--name", "--base", "--alias", "--role", "--expected-aid", "--ready-file",
                 "--output"):
        p.add_argument(flag)
    for flag in ("--http", "--tcp"):
        p.add_argument(flag, type=int)
    for flag in ("--startup-timeout", "--lock-timeout", "--duration"):
        p.add_argument(flag, type=float)
    for flag in ("--no-tcp", "--yes", "--non-interactive"):
        p.add_argument(flag, action="store_true")
    a = p.parse_args(run_argv[2:])
    if run_argv[:2] != ["node", "run"] or not (a.yes and a.non_interactive) or a.output != "ndjson":
        return 2
    address = NodeAddress(head_dir=a.head_dir, name=a.name, base=a.base, alias=a.alias, http_port=a.http,
                          tcp_port=None if a.no_tcp else a.tcp)
    cancel = Cancellation()
    budget = ExecutionBudget(started=ctx.started, deadline=ctx.deadline, cancel=cancel)
    fd = ctx.secret_fd
    _st = os.fstat(fd)
    global SECRET_KEY
    SECRET_KEY = (_st.st_dev, _st.st_ino)
    try:
        value = ss.frame_scalar(ss.read_bounded(fd, deadline=ctx.deadline))
    finally:
        os.close(fd)
    latch = []
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda n, f: latch.append(n))

    def observe():
        if ctx.observe():
            cancel.mark()
        return latch[0] if latch else None
    held = [value]

    def passcode():
        return held.pop()
{fault}
    outcome = run_node(address, role=a.role, expected_aid=a.expected_aid, authorized=True, budget=budget,
                       lock_timeout_s=a.lock_timeout, duration_s=a.duration, ready_name=a.ready_file,
                       passcode=passcode, select_root=lambda: installation_lock_root(Keeper),
                       publish=ctx.publish, observe=observe)
    if outcome.failure is None:
        return 0
    return 130 if outcome.failure.kind == "interrupted" else 1

sys.exit(child_main())
'''


def launcher(sandbox, fault=""):
    return EMULATED_N.format(primary=sandbox.primary, alt=sandbox.alt, temp=sandbox.temp,
                             fault="\n".join("    " + line for line in fault.splitlines()))


def budget(timeout=30.0):
    now = time.monotonic()
    return ExecutionBudget(started=now, deadline=now + timeout, cancel=Cancellation())


class Once:
    """A single-use passcode capability, counted."""

    def __init__(self, value=PASSCODE):
        self.value, self.calls = value, 0

    def __call__(self):
        self.calls += 1
        if self.calls != 1:
            raise RuntimeError("consumed")
        return self.value


def quiet():
    return None


@pytest.fixture
def detached(monkeypatch):
    """Every detached child a test starts is reaped by the end of the test.
    A child still running after its test is a failure (and is stopped by a
    test-only signal so the next test starts clean)."""
    before = list(node_daemon._DETACHED)
    yield
    leftover = []
    for proc in node_daemon._DETACHED[len(before):]:
        try:
            proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            leftover.append(proc.pid)
            os.kill(proc.pid, signal.SIGKILL)          # test hygiene only; the product never signals
            proc.wait(timeout=10)
    del node_daemon._DETACHED[len(before):]
    assert leftover == []


def start(fx, sandbox, monkeypatch, *, fault="", passcode=None, timeout=30.0, observe=quiet, **kw):
    monkeypatch.setattr(node_daemon, "LAUNCH", launcher(sandbox, fault))
    kwa = dict(role="witness", expected_aid=fx.aid, authorized=True, budget=budget(timeout), lock_timeout_s=None,
               duration_s=None, ready_name=None, passcode=passcode or Once(), observe=observe)
    kwa.update(kw)
    return node_daemon.start_node(fx.address, **kwa)


def status(fx, timeout=10.0):
    return node_daemon.node_status(fx.head, budget=budget(timeout))


def stop(fx, generation, *, authorized=True, timeout=30.0, observe=quiet):
    return node_daemon.stop_node(fx.head, generation=generation, authorized=authorized, budget=budget(timeout),
                                 observe=observe)


def failure(outcome):
    return None if outcome.failure is None else (outcome.failure.kind, outcome.failure.code)


def run_dir(fx):
    return os.path.join(fx.head, "run")


def entries(fx):
    return sorted(os.listdir(run_dir(fx)))


def child(outcome):
    """The detached Popen whose pid the ready object reports."""
    return next(p for p in node_daemon._DETACHED if p.pid == outcome.value["pid"])


def log_records(fx):
    with open(os.path.join(run_dir(fx), "node.log"), "rb") as f:
        data = f.read()
    return data, [json.loads(line) for line in data.splitlines()]


def assert_fixed_log(fx):
    data, records = log_records(fx)
    st = os.stat(os.path.join(run_dir(fx), "node.log"))
    assert stat.S_IMODE(st.st_mode) == 0o600 and st.st_nlink == 1 and st.st_size <= node_control.LOG_MAX
    assert PASSCODE.encode() not in data and WRONG.encode() not in data
    for record in records:
        assert record["v"] == 1 and record["event"] in ("open", "output", "saturated", "eof")
        assert set(record) <= {"v", "t", "event", "bytes", "lines", "dropped"}
    return records


def bindable(port):
    sock = socket.socket()
    try:
        sock.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def wait_for(predicate, timeout=15.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if predicate():
            return True
        time.sleep(0.05)
    return predicate()


# ---------------------------------------------------------------- end to end

def test_start_reports_a_committed_verified_ready_generation_then_status_and_stop(sandbox, templates, monkeypatch,
                                                                                detached):
    fx = make(sandbox, templates)
    once = Once()
    out = start(fx, sandbox, monkeypatch, passcode=once)
    assert failure(out) is None, out
    ready = out.value
    gen = ready["generation"]
    assert ready["aid"] == fx.aid and ready["role"] == "witness" and once.calls == 1
    proc = child(out)
    assert proc.poll() is None                                   # still running after start returned
    with open(os.path.join(run_dir(fx), "node.json"), "rb") as f:
        record = json.loads(f.read())
    assert set(record) == {"schema_version", "pid", "generation", "state", "start_time", "boot_id"}
    assert record["schema_version"] == "2" and record["pid"] == proc.pid and record["generation"] == gen
    assert (record["start_time"], record["boot_id"]) == node_control.process_tokens(
        proc.pid, deadline=time.monotonic() + 5)
    ctl = os.stat(os.path.join(run_dir(fx), "ctl-" + gen), follow_symlinks=False)
    assert stat.S_ISSOCK(ctl.st_mode) and stat.S_IMODE(ctl.st_mode) == 0o600
    cmd = subprocess.run(["/bin/ps", "-p", str(proc.pid), "-o", "command="], capture_output=True).stdout
    assert PASSCODE.encode() not in cmd and b"--passcode" not in cmd   # never in argv
    st = status(fx)
    assert failure(st) is None
    assert st.value == {"schema_version": "1", "kind": "keri.node.status", "state": "ready", "pid": proc.pid,
                        "generation": gen}
    res = stop(fx, gen)
    assert failure(res) is None, res
    assert res.value == {"schema_version": "1", "kind": "keri.node.stop", "generation": gen, "state": "stopped"}
    assert proc.wait(timeout=20) == 130                          # the requested stop is interrupted/130
    assert entries(fx) == ["node.lock", "node.log"]               # no record, socket or temporaries left
    assert status(fx).value["state"] == "absent"
    assert bindable(fx.http) and (fx.tcp is None or bindable(fx.tcp))
    records = assert_fixed_log(fx)
    assert records[0]["event"] == "open" and records[-1]["event"] == "eof"


def assert_no_live_residue(fx):
    """Only the stable lock and the log may remain: no record, socket,
    ready file or temporary, and the lock is free."""
    names = entries(fx)
    assert set(names) <= {"node.lock", "node.log"}, names
    view = node_coordination.inspect_run(fx.head)
    try:
        assert view.lock in ("free", "missing")
    finally:
        view.close()


def test_a_wrong_passcode_fails_before_commit_with_the_childs_own_refusal(sandbox, templates, monkeypatch,
                                                                       detached):
    fx = make(sandbox, templates)
    out = start(fx, sandbox, monkeypatch, passcode=Once(WRONG))
    assert failure(out) == ("authentication", "KEYSTORE_AUTH_FAILED") and out.value is None
    assert out.observation.cleanup == "complete"                  # the child drained and was reaped
    assert_no_live_residue(fx)
    assert status(fx).value["state"] == "absent"
    assert failure(stop(fx, HEX)) == ("missing_resource", "NODE_NOT_RUNNING")
    assert WRONG.encode() not in log_records(fx)[0]


def test_a_second_start_loses_the_node_lock_and_never_touches_the_winners_log(sandbox, templates, monkeypatch,
                                                                            detached):
    fx = make(sandbox, templates)
    first = start(fx, sandbox, monkeypatch)
    assert failure(first) is None
    path = os.path.join(run_dir(fx), "node.log")
    before = os.stat(path)
    second = start(fx, sandbox, monkeypatch, lock_timeout_s=0)
    assert failure(second) == ("busy", "KEYSTORE_BUSY")
    after = os.stat(path)
    assert (after.st_ino, after.st_size) == (before.st_ino, before.st_size)
    st = status(fx).value
    assert st["state"] == "ready" and st["generation"] == first.value["generation"]
    assert failure(stop(fx, first.value["generation"])) is None
    assert child(first).wait(timeout=20) == 130
    assert_no_live_residue(fx)


def test_startup_expiry_before_ready_drains_without_a_start_success(sandbox, templates, monkeypatch, detached):
    fx = make(sandbox, templates)
    out = start(fx, sandbox, monkeypatch, timeout=0.6)
    assert failure(out) == ("deadline", "OPERATION_TIMEOUT") and out.value is None
    assert wait_for(lambda: all(p.poll() is not None for p in node_daemon._DETACHED))
    assert_no_live_residue(fx)
    assert status(fx).value["state"] == "absent"


def test_a_parent_signal_before_commit_cancels_the_child_privately(sandbox, templates, monkeypatch, detached):
    fx = make(sandbox, templates)
    calls = []

    def observe():
        calls.append(1)
        return signal.SIGINT if len(calls) > 3 else None
    begun = time.monotonic()
    out = start(fx, sandbox, monkeypatch, observe=observe, timeout=40.0)
    assert failure(out) == ("interrupted", "INTERRUPTED") and out.value is None
    assert time.monotonic() - begun < 12.0              # the private cancel drains it now, not at its deadline
    assert wait_for(lambda: all(p.poll() is not None for p in node_daemon._DETACHED))
    assert_no_live_residue(fx)


def test_stop_refuses_without_consent_or_with_another_generation_and_the_node_keeps_running(sandbox, templates,
                                                                                         monkeypatch, detached):
    fx = make(sandbox, templates)
    out = start(fx, sandbox, monkeypatch)
    gen = out.value["generation"]
    assert failure(stop(fx, gen, authorized=False)) == ("needs_input", "CONFIRMATION_REQUIRED")
    other = "f" * 32 if gen != "f" * 32 else "e" * 32
    assert failure(stop(fx, other)) == ("invalid_state", "INVALID_STATE")
    assert failure(stop(fx, gen.upper())) == ("invalid_input", "INVALID_ARGUMENT")
    assert status(fx).value["state"] == "ready" and child(out).poll() is None
    assert failure(stop(fx, gen)) is None
    assert failure(stop(fx, gen)) == ("missing_resource", "NODE_NOT_RUNNING")
    assert child(out).wait(timeout=20) == 130


def test_h26_a_pending_oobi_graph_failure_is_never_a_lasting_ready_or_a_false_stop(sandbox, templates, monkeypatch,
                                                                                 detached):
    """#4221 with the real Darwin EPIPE (W-86/F1, test_node_witness.py:983):
    whether the graph fails before or after commit, start success is only
    historical, status is never ready afterwards, stop finds no running node
    and nothing restarts it."""
    fx = make(sandbox, templates, key="pending", pending=True)
    out = start(fx, sandbox, monkeypatch, ready_name="ready.json")
    procs = [p for p in node_daemon._DETACHED]
    assert wait_for(lambda: all(p.poll() is not None for p in procs), timeout=30)
    if failure(out) is None:                                     # failed after commit: ready was historical
        assert child(out).returncode == 1
    elif sys.platform == "darwin":
        assert failure(out) == ("internal", "INTERNAL_ERROR")
    assert_no_live_residue(fx)                                    # the ready file was invalidated too
    assert status(fx).value["state"] == "absent"
    assert failure(stop(fx, out.value["generation"] if out.value else HEX)) == ("missing_resource",
                                                                               "NODE_NOT_RUNNING")
    assert len(node_daemon._DETACHED) == len(procs)              # no restart
    assert assert_fixed_log(fx)[-1]["event"] == "eof"


POST_COMMIT_CRASH = '''
from hio.base import doing as _doing
from keri.cli.services import node_control as _nc
_real_recur = _doing.Doist.recur
def _recur(self, *a, **k):
    state = _nc.active()
    if state is not None and state.committed:
        raise RuntimeError("injected graph failure after commit")
    return _real_recur(self, *a, **k)
_doing.Doist.recur = _recur
'''

PRE_COMMIT_CRASH = '''
from hio.base import doing as _doing
from keri.cli.services import node_control as _nc
_real_recur = _doing.Doist.recur
def _recur(self, *a, **k):
    state = _nc.active()
    if state is not None and state.ready_sent and not state.committed:
        raise RuntimeError("injected graph failure before commit")
    return _real_recur(self, *a, **k)
_doing.Doist.recur = _recur
'''


def test_h26_a_graph_failure_after_commit_drains_and_leaves_no_positive_status(sandbox, templates, monkeypatch,
                                                                              detached):
    fx = make(sandbox, templates)
    out = start(fx, sandbox, monkeypatch, fault=POST_COMMIT_CRASH)
    assert failure(out) is None                                  # committed before the failure
    assert child(out).wait(timeout=30) == 1
    assert_no_live_residue(fx)
    assert status(fx).value["state"] == "absent"
    assert failure(stop(fx, out.value["generation"])) == ("missing_resource", "NODE_NOT_RUNNING")
    assert assert_fixed_log(fx)[-1]["event"] == "eof"            # the sink saw EOF and exited cleanly


def test_h26_a_graph_failure_before_commit_is_a_start_failure(sandbox, templates, monkeypatch, detached):
    fx = make(sandbox, templates)
    out = start(fx, sandbox, monkeypatch, fault=PRE_COMMIT_CRASH)
    assert failure(out) == ("internal", "INTERNAL_ERROR") and out.value is None
    assert out.observation.network == "complete" and out.observation.cleanup == "complete"
    assert_no_live_residue(fx)
    assert status(fx).value["state"] == "absent"


SILENT_CONTROL = '''
from keri.cli.services import node_control as _nc
_nc.ControlServer.service = lambda self: None
'''


def test_a_child_whose_control_socket_never_answers_is_never_started(sandbox, templates, monkeypatch, detached):
    fx = make(sandbox, templates)
    out = start(fx, sandbox, monkeypatch, fault=SILENT_CONTROL, timeout=6)
    assert failure(out) == ("deadline", "OPERATION_TIMEOUT") and out.value is None
    assert wait_for(lambda: all(p.poll() is not None for p in node_daemon._DETACHED))
    assert_no_live_residue(fx)


def test_a_killed_child_leaves_only_stale_custody_that_grants_nothing(sandbox, templates, monkeypatch, detached):
    fx = make(sandbox, templates)
    out = start(fx, sandbox, monkeypatch)
    gen = out.value["generation"]
    os.kill(out.value["pid"], signal.SIGKILL)                     # test-only crash
    assert child(out).wait(timeout=20) == -signal.SIGKILL
    with open(os.path.join(run_dir(fx), "node.json"), "rb") as f:
        assert json.loads(f.read())["generation"] == gen          # stale v2 metadata stays
    assert status(fx).value == {"schema_version": "1", "kind": "keri.node.status", "state": "absent",
                                "pid": None, "generation": None}
    assert failure(stop(fx, gen)) == ("missing_resource", "NODE_NOT_RUNNING")
    assert wait_for(lambda: assert_fixed_log(fx)[-1]["event"] == "eof")     # the sink drained to EOF
    again = start(fx, sandbox, monkeypatch)                      # the next run replaces the stale record
    assert failure(again) is None and again.value["generation"] != gen
    assert failure(stop(fx, again.value["generation"])) is None


def test_losing_the_sink_is_uncertain_output_custody_and_drains_the_child(sandbox, templates, monkeypatch,
                                                                          detached):
    fx = make(sandbox, templates)
    out = start(fx, sandbox, monkeypatch)
    pid = out.value["pid"]
    found = subprocess.run(["/usr/bin/pgrep", "-P", str(pid)], capture_output=True).stdout.split()
    assert len(found) == 1
    os.kill(int(found[0]), signal.SIGKILL)                        # test-only: the sink disappears
    assert child(out).wait(timeout=20) == 1                       # internal, drained
    assert_no_live_residue(fx)
    assert status(fx).value["state"] == "absent"


def test_a_replaced_log_is_uncertain_custody_so_stop_is_never_reported_as_success(sandbox, templates, monkeypatch,
                                                                                  detached):
    fx = make(sandbox, templates)
    out = start(fx, sandbox, monkeypatch)
    path = os.path.join(run_dir(fx), "node.log")
    os.rename(path, path + ".moved")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(fd)
    res = stop(fx, out.value["generation"])
    assert failure(res) == ("internal", "INTERNAL_ERROR") and res.value is None
    assert res.observation.network == "unknown" and res.observation.cleanup == "unknown"
    assert child(out).wait(timeout=20) == 130
    assert os.path.getsize(path) == 0                             # the replacement was never written


def test_the_log_is_capped_at_one_mebibyte_and_reports_saturation(sandbox, templates, monkeypatch, detached):
    fx = make(sandbox, templates)
    path = os.path.join(run_dir(fx), "node.log")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.write(fd, (json.dumps({"v": 1, "t": 0, "event": "output", "bytes": 1, "lines": 1}) + "\n").encode()
             * ((node_control.LOG_MAX - 300) // 60))
    os.close(fd)
    out = start(fx, sandbox, monkeypatch)
    assert failure(stop(fx, out.value["generation"])) is None
    data, records = log_records(fx)
    assert len(data) <= node_control.LOG_MAX
    assert any(r["event"] == "saturated" for r in records)


def test_an_unsafe_existing_log_refuses_before_any_store_opens(sandbox, templates, monkeypatch, detached):
    fx = make(sandbox, templates)
    path = os.path.join(run_dir(fx), "node.log")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    os.close(fd)
    os.chmod(path, 0o644)
    out = start(fx, sandbox, monkeypatch)
    assert failure(out) == ("authentication", "INVALID_PERMISSIONS")
    assert out.observation.network == "not-started"
    assert os.path.getsize(path) == 0
    assert_no_live_residue(fx)


FD_PROBE = '''
import json as _json
from keri.cli.services import node_control as _nc
_st0, _null = os.fstat(0), os.stat(os.devnull)
_real_attach = _nc.ChildState.attach
def _attach(self, *a, **k):
    with open({path!r}, "w") as f:
        _json.dump({{"fd0_is_null": (_st0.st_rdev, _st0.st_ino) == (_null.st_rdev, _null.st_ino),
                     "secret_copies": _copies(SECRET_KEY)}}, f)
    return _real_attach(self, *a, **k)
def _copies(key):
    found = 0
    for name in os.listdir("/dev/fd"):
        try:
            st = os.fstat(int(name))
        except (ValueError, OSError):
            continue
        found += (st.st_dev, st.st_ino) == key
    return found
_nc.ChildState.attach = _attach
'''


def test_the_child_has_dev_null_input_and_the_secret_descriptor_is_closed_before_the_graph(sandbox, templates,
                                                                                          monkeypatch, detached):
    fx = make(sandbox, templates)
    probe = os.path.join(sandbox.root, "probe.json")
    out = start(fx, sandbox, monkeypatch, fault=FD_PROBE.format(path=probe))
    assert failure(out) is None
    with open(probe) as f:
        assert json.load(f) == {"fd0_is_null": True, "secret_copies": 0}   # no copy of the secret pipe left
    assert failure(stop(fx, out.value["generation"])) is None


# ---------------------------------------------------------------- status and stop against a fake node

FAKE_NODE = r'''
import fcntl, json, os, secrets, sys, time
from keri.cli.services import node_control as nc
run, mode = sys.argv[1], sys.argv[2]
run_fd = os.open(run, os.O_RDONLY | os.O_DIRECTORY)
lock = os.open(os.path.join(run, "node.lock"), os.O_RDWR | os.O_CREAT, 0o600)
fcntl.flock(lock, fcntl.LOCK_EX)
gen = secrets.token_hex(16)
tokens = nc.process_tokens(os.getpid(), deadline=time.monotonic() + 5)
rec = {"schema_version": "2", "pid": os.getpid(), "generation": gen, "state": "ready",
       "start_time": tokens[0], "boot_id": tokens[1]}
meta = os.path.join(run, "node.json")
fd = os.open(meta, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
os.write(fd, json.dumps(rec).encode())
os.close(fd)
stopping = []
srv = nc.ControlServer(run_fd, gen, {k: rec[k] for k in ("pid", "start_time", "boot_id", "generation")},
                       state=lambda: "draining" if mode == "draining" else "ready",
                       on_stop=lambda: stopping.append(1))
srv.open()
print(gen, flush=True)
end = time.monotonic() + 40
while time.monotonic() < end and not stopping:
    srv.service()
    time.sleep(0.01)
srv.close_intake()
if mode == "abandon":
    srv.abandon()
elif mode == "holds":
    srv.stopped()
    time.sleep(5)
else:
    os.unlink(meta)
    fcntl.flock(lock, fcntl.LOCK_UN)
    srv.stopped()
srv.close()
'''


@pytest.fixture
def fake(sandbox):
    """Start a fake cooperating node in its own process (mode, then gen)."""
    procs = []

    def launch(mode="clean"):
        head = os.path.join(sandbox.root, "F%d" % len(procs))
        os.mkdir(head, 0o700)
        os.mkdir(os.path.join(head, "run"), 0o700)
        proc = subprocess.Popen([sys.executable, "-I", "-c", FAKE_NODE, os.path.join(head, "run"), mode],
                                stdout=subprocess.PIPE, stdin=subprocess.DEVNULL, env=node_control.trusted_env(),
                                cwd="/")
        procs.append(proc)
        gen = proc.stdout.readline().decode().strip()
        assert len(gen) == 32
        return head, gen, proc

    yield launch
    for proc in procs:
        try:
            proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise AssertionError("fake node still running")


def test_status_reports_the_verified_state_pid_and_generation_of_a_cooperating_node(fake):
    head, gen, proc = fake("draining")
    st = node_daemon.node_status(head, budget=budget())
    assert st.value == {"schema_version": "1", "kind": "keri.node.status", "state": "draining", "pid": proc.pid,
                        "generation": gen}
    assert failure(stop_head(head, gen)) is None


def stop_head(head, gen, **kw):
    return node_daemon.stop_node(head, generation=gen, authorized=True, budget=budget(kw.pop("timeout", 15)),
                                 observe=quiet, **kw)


def test_stop_succeeds_only_after_the_final_frame_and_the_old_holder_is_gone(fake):
    head, gen, proc = fake("clean")
    res = stop_head(head, gen)
    assert failure(res) is None and res.value["state"] == "stopped"
    assert proc.wait(timeout=10) == 0
    assert sorted(os.listdir(os.path.join(head, "run"))) == ["node.lock"]


def test_an_accepted_stop_without_its_final_frame_is_never_success(fake):
    head, gen, _proc = fake("abandon")
    res = stop_head(head, gen)
    assert failure(res) == ("internal", "INTERNAL_ERROR") and res.value is None
    assert (res.observation.local, res.observation.network, res.observation.cleanup) == ("changed", "unknown",
                                                                                         "unknown")


def test_a_final_frame_while_the_old_holder_still_holds_the_lock_is_never_success(fake):
    head, gen, _proc = fake("holds")
    res = stop_head(head, gen)
    assert failure(res) == ("invalid_state", "INVALID_STATE") and res.value is None


def test_a_stop_that_outlives_its_budget_times_out_without_success(fake, monkeypatch):
    head, gen, _proc = fake("abandon")
    monkeypatch.setattr(node_control, "await_final",
                        lambda *a, **k: (_ for _ in ()).throw(node_control.ControlError(node_control.DEADLINE)))
    res = stop_head(head, gen)
    assert failure(res) == ("deadline", "OPERATION_TIMEOUT") and res.value is None


# ---------------------------------------------------------------- status and stop without a node

def head_with_run(sandbox, label="H"):
    head = os.path.join(sandbox.root, label)
    os.mkdir(head, 0o700)
    os.mkdir(os.path.join(head, "run"), 0o700)
    return head


def put(head, name, data, mode=0o600):
    path = os.path.join(head, "run", name)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    os.write(fd, data)
    os.close(fd)
    os.chmod(path, mode)
    return path


def v1(pid=None, gen=HEX, state="ready"):
    return json.dumps({"schema_version": "1", "pid": pid or os.getpid(), "generation": gen,
                       "state": state}).encode()


def v2(pid=None, gen=HEX, tokens=None, state="ready"):
    tokens = tokens or node_control.process_tokens(os.getpid(), deadline=time.monotonic() + 5)
    return json.dumps({"schema_version": "2", "pid": pid or os.getpid(), "generation": gen, "state": state,
                       "start_time": tokens[0], "boot_id": tokens[1]}).encode()


class Held:
    """The test holds node.lock exclusively through its own descriptor."""

    def __init__(self, head):
        import fcntl
        self.fd = os.open(os.path.join(head, "run", "node.lock"), os.O_RDWR | os.O_CREAT, 0o600)
        fcntl.flock(self.fd, fcntl.LOCK_EX)

    def release(self):
        os.close(self.fd)


def observe_head(head, gen=HEX):
    before = sorted(os.listdir(os.path.join(head, "run")))
    st = node_daemon.node_status(head, budget=budget())
    sp = stop_head(head, gen)
    assert sorted(os.listdir(os.path.join(head, "run"))) == before      # nothing created or removed
    return st, sp


def test_status_and_stop_of_a_verified_empty_run_directory(sandbox):
    st, sp = observe_head(head_with_run(sandbox))
    assert st.value == {"schema_version": "1", "kind": "keri.node.status", "state": "absent", "pid": None,
                        "generation": None}
    assert failure(sp) == ("missing_resource", "NODE_NOT_RUNNING")


def test_conflicting_residue_without_the_lock_is_unknown(sandbox):
    head = head_with_run(sandbox)
    put(head, "node.json", v2())
    st, sp = observe_head(head)
    assert st.value["state"] == "unknown" and st.value["pid"] is None and st.value["generation"] is None
    assert failure(sp) == ("missing_resource", "NODE_NOT_RUNNING")


def test_a_free_lock_with_a_stale_record_is_absent(sandbox):
    head = head_with_run(sandbox)
    put(head, "node.lock", b"")
    put(head, "node.json", v2())
    st, sp = observe_head(head)
    assert st.value["state"] == "absent"
    assert failure(sp) == ("missing_resource", "NODE_NOT_RUNNING")


@pytest.mark.parametrize("record", ["none", "v1", "malformed"])
def test_a_busy_lock_without_a_verifiable_v2_record_is_unknown_and_unstoppable(sandbox, record):
    head = head_with_run(sandbox)
    held = Held(head)
    try:
        if record == "v1":
            put(head, "node.json", v1())
        elif record == "malformed":
            put(head, "node.json", b'{"schema_version": "2"}')
        st, sp = observe_head(head)
    finally:
        held.release()
    assert st.value["state"] == "unknown"
    assert failure(sp) == ("invalid_state", "INVALID_STATE")


def test_stale_v2_tokens_are_unknown_and_stop_refuses_them(sandbox):
    head = head_with_run(sandbox)
    held = Held(head)
    try:
        put(head, "node.json", v2(tokens=("Thu Jan  1 00:00:00 1970", "stale-boot")))
        st, sp = observe_head(head)
    finally:
        held.release()
    assert st.value["state"] == "unknown" and failure(sp) == ("invalid_state", "INVALID_STATE")


def test_a_verified_v2_holder_without_its_control_socket_has_no_control_target(sandbox):
    head = head_with_run(sandbox)
    held = Held(head)
    try:
        put(head, "node.json", v2())
        st, sp = observe_head(head)
    finally:
        held.release()
    assert st.value["state"] == "unknown"
    assert failure(sp) == ("missing_resource", "NODE_NOT_RUNNING")


@pytest.mark.parametrize("name, code", [("node.json", "INVALID_PERMISSIONS"), ("node.lock", "LOCK_UNSAFE")])
def test_unsafe_coordination_files_fail_closed(sandbox, name, code):
    head = head_with_run(sandbox)
    put(head, "node.lock" if name == "node.json" else "node.json", b"" if name == "node.json" else v2())
    put(head, name, v2() if name == "node.json" else b"", mode=0o644)
    st, sp = observe_head(head)
    assert failure(st) == ("authentication", code) and failure(sp) == ("authentication", code)


def test_a_missing_head_and_invalid_inputs(sandbox):
    missing = os.path.join(sandbox.root, "nope")
    assert failure(node_daemon.node_status(missing, budget=budget())) == ("missing_resource", "KEYSTORE_NOT_FOUND")
    assert failure(stop_head(missing, HEX)) == ("missing_resource", "NODE_NOT_RUNNING")
    for bad in ("relative/head", "/", sandbox.root + "/", sandbox.root + "/x/../x", 7):
        assert failure(node_daemon.node_status(bad, budget=budget())) == ("invalid_input", "INVALID_ARGUMENT")
        assert failure(stop_head(bad, HEX)) == ("invalid_input", "INVALID_ARGUMENT")
    assert failure(node_daemon.node_status(sandbox.root, budget=None)) == ("invalid_input", "INVALID_ARGUMENT")
    expired = ExecutionBudget(started=time.monotonic() - 2, deadline=time.monotonic() - 1, cancel=Cancellation())
    assert failure(node_daemon.node_status(sandbox.root, budget=expired)) == ("deadline", "OPERATION_TIMEOUT")
    cancelled = budget()
    cancelled.cancel.mark()
    assert failure(stop_head(sandbox.root, HEX, timeout=5) if False else node_daemon.stop_node(
        sandbox.root, generation=HEX, authorized=True, budget=cancelled, observe=quiet)) == ("interrupted",
                                                                                           "INTERRUPTED")


# ---------------------------------------------------------------- start refusals have no effect

def test_start_refuses_before_any_process_or_secret_read(sandbox, templates, monkeypatch, detached):
    fx = make(sandbox, templates)

    def poisoned(*a, **k):
        raise AssertionError("no process may start")
    monkeypatch.setattr(subprocess, "Popen", poisoned)
    cases = [
        (dict(role="backer"), ("invalid_input", "UNSUPPORTED_CAPABILITY")),
        (dict(role="observer"), ("invalid_input", "INVALID_ARGUMENT")),          # this address has TCP
        (dict(role="mailbox"), ("invalid_input", "INVALID_ARGUMENT")),           # this address has TCP
        (dict(role="watcher"), ("invalid_input", "INVALID_ARGUMENT")),           # this address has TCP
        (dict(role="bogus"), ("invalid_input", "INVALID_ARGUMENT")),
        (dict(expected_aid="not an aid"), ("invalid_input", "INVALID_ARGUMENT")),
        (dict(ready_name="node.log"), ("invalid_input", "INVALID_ARGUMENT")),
        (dict(duration_s=0), ("invalid_input", "INVALID_ARGUMENT")),
        (dict(lock_timeout_s=-1), ("invalid_input", "INVALID_ARGUMENT")),
        (dict(authorized=False), ("needs_input", "CONFIRMATION_REQUIRED")),
        (dict(observe=lambda: signal.SIGTERM), ("interrupted", "INTERRUPTED")),
    ]
    for kw, pair in cases:
        once = Once()
        assert failure(start(fx, sandbox, monkeypatch, passcode=once, **kw)) == pair, kw
        assert once.calls == 0
    now = time.monotonic()
    expired = ExecutionBudget(started=now - 1, deadline=now, cancel=Cancellation())
    once = Once()
    assert failure(start(fx, sandbox, monkeypatch, passcode=once, budget=expired)) == ("deadline",
                                                                                       "OPERATION_TIMEOUT")
    assert once.calls == 0
    assert failure(node_daemon.start_node(fx.address, role="witness", expected_aid=fx.aid, authorized=True,
                                          budget=budget(), lock_timeout_s=None, duration_s=None, ready_name=None,
                                          passcode=None, observe=quiet)) == ("needs_input", "INPUT_REQUIRED")
    assert entries(fx) == []


def test_the_child_argv_is_the_public_node_run_with_no_secret_and_an_empty_base(sandbox, templates):
    fx = make(sandbox, templates)
    argv = node_daemon._run_argv(fx.address, "witness", fx.aid, 0.5, 2.0, "ready.json", 12.25)
    assert argv[:2] == ["node", "run"] and argv[-2:] == ["--output", "ndjson"]
    assert "--yes" in argv and "--non-interactive" in argv and "--node" not in argv
    assert not any("passcode" in a for a in argv)
    assert argv[argv.index("--startup-timeout") + 1] == "12.25"
    empty = node_daemon._run_argv(type(fx.address)(head_dir=fx.head, name=NAME, base="", alias=ALIAS,
                                                   http_port=fx.http, tcp_port=None), "witness", fx.aid,
                                  None, None, None, 3)
    assert empty[empty.index("--base") + 1] == "" and "--no-tcp" in empty and "--tcp" not in empty
    assert node_daemon.LAUNCH == ("import sys; from keri.cli.commands.node.run import child_main; "
                                  "sys.exit(child_main())")


# ---------------------------------------------------------------- run_child custody

def test_run_child_refuses_bad_private_descriptors_and_reentry_before_any_effect(tmp_path):
    a, b = socket.socketpair()
    r1, w1 = os.pipe()
    r2, w2 = os.pipe()
    reg = os.open(str(tmp_path / "f"), os.O_RDWR | os.O_CREAT, 0o600)
    called = []
    try:
        for args in [(1, r1, r2), (a.fileno(), r1, r1), (reg, r1, r2), (a.fileno(), reg, r2), (a.fileno(), r1, reg),
                     (a.fileno(), r1, "3"), (a.fileno(), r1, -1)]:
            assert node_daemon.run_child(*args, invoke=lambda: called.append(1)) == 2
        token = node_control.enter(object())
        try:
            assert node_daemon.run_child(a.fileno(), r1, r2, invoke=lambda: called.append(1)) == 1
        finally:
            node_control.leave(token)
        assert called == []
        for fd in (r1, r2, reg):
            os.fstat(fd)                                           # nothing closed
    finally:
        for fd in (r1, w1, r2, w2, reg):
            os.close(fd)
        a.close()
        b.close()
    with pytest.raises(RuntimeError):
        node_daemon.child_context()


RUN_CHILD = r'''
import json, os, socket, sys, time
from keri.cli.services import node_control as nc, node_daemon as nd
mode = sys.argv[1]
parent, child = socket.socketpair()
r0, w0 = os.pipe()
os.dup2(r0, 0)                                           # an inherited pipe on fd 0
sec_r, sec_w = os.pipe()
log_r, log_w = os.pipe()
os.dup2(log_w, 1)
os.dup2(log_w, 2)
os.close(log_w)
now = time.monotonic()
parent.sendall(nc.encode({"v": 1, "op": "begin", "nonce": "a" * 32, "started": now, "deadline": now + 20}))
seen = {}
def invoke():
    if mode == "take":
        ctx = nd.child_context()
        seen["fields"] = sorted(n for n in ("started", "deadline", "nonce", "secret_fd") if getattr(ctx, n) is not None)
        try:
            nd.child_context()
        except RuntimeError:
            seen["second"] = "refused"
        try:
            ctx.started = 1
        except AttributeError:
            seen["readonly"] = True
        os.close(ctx.secret_fd)
    return 0
try:
    code = nd.run_child(child.fileno(), sec_r, log_r, invoke=invoke)
except BaseException:
    import traceback
    with open(sys.argv[2], "w") as f:
        json.dump({"error": traceback.format_exc()}, f)
    raise SystemExit(0)
def closed(fd):
    try:
        os.fstat(fd)
        return False
    except OSError:
        return True
parent.setblocking(False)
frames = []
try:
    data = parent.recv(65536)
    frames = [json.loads(x)["op"] for x in data.splitlines()]
except OSError:
    pass
st0, null = os.fstat(0), os.stat(os.devnull)
out = {"code": code, "secret_closed": closed(sec_r), "frames": frames,
       "fd0_null": (st0.st_rdev, st0.st_ino) == (null.st_rdev, null.st_ino), **seen}
with open(sys.argv[2], "w") as f:
    json.dump(out, f)
'''


@pytest.mark.parametrize("mode", ["skip", "take"])
def test_run_child_owns_the_secret_descriptor_until_n_takes_the_context_once(tmp_path, mode):
    result = tmp_path / "out.json"
    proc = subprocess.run([sys.executable, "-I", "-c", RUN_CHILD, mode, str(result)], stdin=subprocess.DEVNULL,
                          capture_output=True, env=node_control.trusted_env(), cwd="/", timeout=60)
    assert proc.returncode == 0, proc.stderr[-2000:]
    out = json.loads(result.read_text())
    assert "error" not in out, out.get("error")
    assert out["code"] == 0 and out["secret_closed"] is True       # S closed it, or N did after taking it
    assert out["fd0_null"] is True                                 # fd 0 is /dev/null throughout
    assert out["frames"] == ["failure"]                           # no run: a fixed failure, never success
    if mode == "take":
        assert out["fields"] == ["deadline", "nonce", "secret_fd", "started"]
        assert out["second"] == "refused" and out["readonly"] is True


# ---------------------------------------------------------------- coordination: PID v2 and the stale reader

def test_the_stale_reader_accepts_exactly_the_two_closed_record_shapes():
    tokens = ("Wed Dec 23 20:00:43 2026", "boot")
    good1 = v1()
    good2 = v2(tokens=tokens)
    assert node_coordination._parse(good1)["schema_version"] == "1"
    assert node_coordination._parse(good2)["schema_version"] == "2"
    bad = [
        json.dumps({**json.loads(good1), "schema_version": "2"}).encode(),
        json.dumps({**json.loads(good2), "schema_version": "1"}).encode(),
        json.dumps({**json.loads(good2), "extra": 1}).encode(),
        json.dumps({**json.loads(good2), "start_time": " padded"}).encode(),
        json.dumps({**json.loads(good2), "boot_id": ""}).encode(),
        json.dumps({**json.loads(good2), "boot_id": "x" * 129}).encode(),
        json.dumps({**json.loads(good2), "boot_id": 7}).encode(),
    ]
    for data in bad:
        with pytest.raises(node_coordination._Stop):
            node_coordination._parse(data)


def test_run_session_refuses_a_malformed_identity_before_any_effect(sandbox):
    for identity in (("a",), ("a", ""), ["a", "b"], ("a", 7)):
        out = node_coordination.run_session("poison", authorized=True, budget=budget(), select_root=lambda: 1 / 0,
                                            preflight=lambda *a, **k: 1 / 0, work=lambda s: None,
                                            identity=identity)
        assert failure(out) == ("invalid_input", "INVALID_ARGUMENT")


def test_a_foreground_run_still_publishes_v1_and_binds_no_control_socket_or_log(sandbox, templates):
    from keri.app.keeping import Keeper
    from keri.cli.common.runtime import installation_lock_root
    fx = make(sandbox, templates)
    seen = {}

    def sink(ready):
        with open(os.path.join(run_dir(fx), "node.json"), "rb") as f:
            seen["record"] = json.loads(f.read())
        seen["entries"] = entries(fx)
    held = [PASSCODE]
    out = node_runtime.run_node(fx.address, role="witness", expected_aid=fx.aid, authorized=True, budget=budget(),
                                lock_timeout_s=None, duration_s=0.5, ready_name=None, passcode=held.pop,
                                select_root=lambda: installation_lock_root(Keeper), publish=sink, observe=quiet)
    assert failure(out) is None
    assert seen["record"]["schema_version"] == "1" and set(seen["record"]) == {"schema_version", "pid",
                                                                              "generation", "state"}
    assert seen["entries"] == ["node.json", "node.lock"]
    assert entries(fx) == ["node.lock"]


# ---------------------------------------------------------------- W-105 (P7-M1 S.6): the mailbox role


def test_a_mailbox_start_commits_a_verified_ready_v2_then_status_and_stop(sandbox, monkeypatch, detached):
    from tests.cli.services.test_node_mailbox import provision
    fx = provision(sandbox)
    fx.tcp = None
    argv = node_daemon._run_argv(fx.address, "mailbox", fx.aid, None, None, None, 30)
    assert argv[argv.index("--role") + 1] == "mailbox" and "--no-tcp" in argv and "--tcp" not in argv
    once = Once()
    out = start(fx, sandbox, monkeypatch, passcode=once, role="mailbox")
    assert failure(out) is None, out
    ready = json.loads(json.dumps({k: (dict(v) if k == "ports" else list(v) if k == "oobis" else v)
                                   for k, v in out.value.items()}))
    gen = ready["generation"]
    proc = child(out)
    assert ready == {"schema_version": "2", "kind": "keri.node.ready", "role": "mailbox", "pid": proc.pid,
                     "generation": gen, "aid": fx.aid, "ports": {"http": fx.http, "tcp": None},
                     "oobis": [f"http://127.0.0.1:{fx.http}/oobi/{fx.aid}/controller"]}
    assert once.calls == 1 and proc.poll() is None
    assert status(fx).value == {"schema_version": "1", "kind": "keri.node.status", "state": "ready",
                                "pid": proc.pid, "generation": gen}
    res = stop(fx, gen)
    assert failure(res) is None, res
    assert proc.wait(timeout=20) == 130
    assert entries(fx) == ["node.lock", "node.log"] and status(fx).value["state"] == "absent"
    assert bindable(fx.http)
    assert not os.path.exists(os.path.join(fx.head, "keri", "reg"))


def test_a_watcher_start_commits_a_verified_ready_v3_then_status_and_stop(sandbox, monkeypatch, detached):
    from tests.cli.services.test_node_watcher import provision
    fx = provision(sandbox)
    fx.tcp = None
    argv = node_daemon._run_argv(fx.address, "watcher", fx.aid, None, None, None, 30)
    assert argv[argv.index("--role") + 1] == "watcher" and "--no-tcp" in argv and "--tcp" not in argv
    once = Once()
    out = start(fx, sandbox, monkeypatch, passcode=once, role="watcher")
    assert failure(out) is None, out
    ready = json.loads(json.dumps({k: (dict(v) if k == "ports" else list(v) if k == "oobis" else v)
                                   for k, v in out.value.items()}))
    gen = ready["generation"]
    proc = child(out)
    assert ready == {"schema_version": "3", "kind": "keri.node.ready", "role": "watcher", "pid": proc.pid,
                     "generation": gen, "aid": fx.aid, "ports": {"http": fx.http, "tcp": None},
                     "oobis": [f"http://127.0.0.1:{fx.http}/oobi/{fx.aid}/controller"]}
    assert once.calls == 1 and proc.poll() is None
    assert status(fx).value == {"schema_version": "1", "kind": "keri.node.status", "state": "ready",
                                "pid": proc.pid, "generation": gen}
    res = stop(fx, gen)
    assert failure(res) is None, res
    assert proc.wait(timeout=20) == 130
    assert entries(fx) == ["node.lock", "node.log"] and status(fx).value["state"] == "absent"
    assert bindable(fx.http)
    for kind in ("reg", "mbx"):
        assert not os.path.exists(os.path.join(fx.head, "keri", kind))


def _starter(role, address, aid, pid=4242):
    st = node_daemon._Start(address, role, aid, budget(), quiet)
    st.proc = type("P", (), {"pid": pid})()
    return st


def _ready(kind_, address, who, pid=4242, **over):
    port = address.http_port
    ready = {"schema_version": {"witness": "1", "mailbox": "2", "watcher": "3", "registrar": "4",
                                "observer": "5"}[kind_],
             "kind": "keri.node.ready", "role": kind_,
             "pid": pid, "generation": "0123456789abcdef0123456789abcdef", "aid": who,
             "ports": {"http": port, "tcp": address.tcp_port},
             "oobis": [] if kind_ in ("registrar", "observer") else [f"http://127.0.0.1:{port}/oobi/{who}/controller"]}
    ready.update(over)
    return ready


SHAPES = {
    "extra key": dict(extra=1),
    "missing kind": dict(kind=None),
    "wrong kind": dict(kind="keri.node.stopped"),
    "v1 for mailbox": dict(schema_version="1"),
    "int version": dict(schema_version=2),
    "witness role": dict(role="witness"),
    "other aid": dict(aid="BOther"),
    "other pid": dict(pid=1),
    "bool pid": dict(pid=True),
    "upper generation": dict(generation="0123456789ABCDEF0123456789ABCDEF"),
    "tcp port": dict(ports={"http": 5631, "tcp": 5632}),
    "bool port": dict(ports={"http": True, "tcp": None}),
    "two oobis": dict(oobis=["http://127.0.0.1:5631/oobi/BAid/controller"] * 2),
    "oobi host": dict(oobis=["http://localhost:5631/oobi/BAid/controller"]),
    "oobi aid": dict(oobis=["http://127.0.0.1:5631/oobi/BOther/controller"]),
}


@pytest.mark.parametrize("case", sorted(SHAPES))
def test_verify_refuses_any_ready_that_is_not_the_exact_closed_shape_before_any_io(case, monkeypatch):
    from keri.cli.services.node_planning import NodeAddress
    address = NodeAddress(head_dir="/virtual/w105", name="post", base="east", alias="box", http_port=5631,
                          tcp_port=None)
    ready = _ready("mailbox", address, "BAid", **SHAPES[case])
    if SHAPES[case].get("kind", 0) is None:
        del ready["kind"]
    monkeypatch.setattr(node_coordination, "inspect_run", lambda *a: (_ for _ in ()).throw(AssertionError("io")))
    with pytest.raises(node_control.ControlError) as info:
        _starter("mailbox", address, "BAid").verify(ready)
    assert info.value.pair == ("invalid_state", "INVALID_STATE")


WATCHER_SHAPES = {
    "v1": dict(schema_version="1"),
    "v2": dict(schema_version="2"),
    "int version": dict(schema_version=3),
    "v4": dict(schema_version="4"),
    "extra key": dict(extra=1),
    "mailbox role": dict(role="mailbox"),
    "witness role": dict(role="witness"),
    "stopped kind": dict(kind="keri.node.stopped"),
    "other aid": dict(aid="BOther"),
    "other pid": dict(pid=1),
    "bool pid": dict(pid=True),
    "short generation": dict(generation="0123456789abcdef"),
    "tcp port": dict(ports={"http": 5631, "tcp": 5632}),
    "other http port": dict(ports={"http": 5632, "tcp": None}),
    "bool port": dict(ports={"http": True, "tcp": None}),
    "no oobi": dict(oobis=[]),
    "two oobis": dict(oobis=["http://127.0.0.1:5631/oobi/BAid/controller"] * 2),
    "oobi role": dict(oobis=["http://127.0.0.1:5631/oobi/BAid/watcher"]),
    "oobi port": dict(oobis=["http://127.0.0.1:5632/oobi/BAid/controller"]),
}


def _watcher_address():
    from keri.cli.services.node_planning import NodeAddress
    return NodeAddress(head_dir="/virtual/w118", name="watch", base="east", alias="eye", http_port=5631,
                       tcp_port=None)


@pytest.mark.parametrize("case", sorted(WATCHER_SHAPES))
def test_verify_refuses_any_watcher_ready_that_is_not_the_exact_closed_v3_shape_before_any_io(case, monkeypatch):
    address = _watcher_address()
    monkeypatch.setattr(node_coordination, "inspect_run", lambda *a: (_ for _ in ()).throw(AssertionError("io")))
    with pytest.raises(node_control.ControlError) as info:
        _starter("watcher", address, "BAid").verify(_ready("watcher", address, "BAid", **WATCHER_SHAPES[case]))
    assert info.value.pair == ("invalid_state", "INVALID_STATE")


def test_verify_accepts_the_exact_watcher_v3_shape_up_to_the_live_checks(monkeypatch):
    address = _watcher_address()
    seen = []

    def inspect(head):
        seen.append(head)
        raise node_coordination.RunRefused(("missing_resource", "KEYSTORE_NOT_FOUND"))
    monkeypatch.setattr(node_coordination, "inspect_run", inspect)
    with pytest.raises(node_coordination.RunRefused):
        _starter("watcher", address, "BAid").verify(_ready("watcher", address, "BAid"))
    assert seen == ["/virtual/w118"]


@pytest.mark.parametrize("role", ["witness", "mailbox"])
def test_a_v3_ready_is_refused_for_the_older_roles(role, monkeypatch):
    from keri.cli.services.node_planning import NodeAddress
    address = NodeAddress(head_dir="/virtual/w118", name="n", base="", alias="a", http_port=5631,
                          tcp_port=5632 if role == "witness" else None)
    monkeypatch.setattr(node_coordination, "inspect_run", lambda *a: (_ for _ in ()).throw(AssertionError("io")))
    with pytest.raises(node_control.ControlError):
        _starter(role, address, "BAid").verify(_ready(role, address, "BAid", schema_version="3"))


def test_verify_accepts_the_exact_witness_v1_shape_up_to_the_live_checks(monkeypatch):
    from keri.cli.services.node_planning import NodeAddress
    address = NodeAddress(head_dir="/virtual/w105", name="wit", base="", alias="wit", http_port=5631,
                          tcp_port=5632)
    seen = []

    def inspect(head):
        seen.append(head)
        raise node_coordination.RunRefused(("missing_resource", "KEYSTORE_NOT_FOUND"))
    monkeypatch.setattr(node_coordination, "inspect_run", inspect)
    with pytest.raises(node_coordination.RunRefused):
        _starter("witness", address, "BAid").verify(_ready("witness", address, "BAid"))
    assert seen == ["/virtual/w105"]
    for bad in (dict(schema_version="2"), dict(ports={"http": 5631, "tcp": None})):
        with pytest.raises(node_control.ControlError):
            _starter("witness", address, "BAid").verify(_ready("witness", address, "BAid", **bad))


# ---------------------------------------------------------------------------
# W-127 · P8-P §B: a custody fence refuses start before any process exists,
# and the parent's verification refuses a fence that appears after ready
# ---------------------------------------------------------------------------

def _fence_in(fx, name=".custody-v1"):
    fd = os.open(os.path.join(run_dir(fx), name), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)


@pytest.mark.parametrize("name", [".custody-v1", ".custody-v1.tmp"])
def test_p8_start_on_a_fenced_root_spawns_nothing_and_reads_no_passcode(sandbox, templates, monkeypatch,
                                                                       detached, name):
    fx = make(sandbox, templates)
    _fence_in(fx, name)
    before = list(node_daemon._DETACHED)
    once = Once()
    out = start(fx, sandbox, monkeypatch, passcode=once)
    assert failure(out) == ("invalid_state", "INVALID_STATE")
    assert node_daemon._DETACHED == before and once.calls == 0
    assert entries(fx) == [name]                                  # nothing created, fence kept


def test_p8_a_fence_seen_while_verifying_ready_is_never_committed(sandbox, templates, monkeypatch, detached):
    fx = make(sandbox, templates)
    real = node_daemon._Start.verify

    def verify(self, ready):
        _fence_in(fx)
        return real(self, ready)
    monkeypatch.setattr(node_daemon._Start, "verify", verify)
    out = start(fx, sandbox, monkeypatch)
    assert failure(out) == ("invalid_state", "INVALID_STATE") and out.value is None
    assert ".custody-v1" in entries(fx)


def test_p8_a_custody_init_root_refuses_start_until_provision_then_starts_and_stops(sandbox, monkeypatch,
                                                                                    detached):
    from tests.cli.services import test_node_custody as tc
    R = tc.head(sandbox)
    req = tc.request(R, role="witness", http=tc.free_port(), tcp=tc.free_port())
    res = tc.execute(req)
    assert tc.pair(res) is None, res.outcome
    aid = res.outcome.value["aid"]
    fx = SimpleNamespace(address=tc.address(R, req), aid=aid, head=R, http=req.http, tcp=req.tcp)
    once = Once(tc.PASS)
    out = start(fx, sandbox, monkeypatch, passcode=once)
    assert failure(out) == ("invalid_state", "INVALID_STATE") and once.calls == 0
    doc = dict(schema_version="1", operation="provision", role="witness", aid=aid)
    prov = tc.execute(tc.request(R, "provision", expected_aid=aid, manifest=tc.canonical(doc)))
    assert tc.pair(prov) is None, prov.outcome
    out = start(fx, sandbox, monkeypatch, passcode=Once(tc.PASS))
    assert failure(out) is None, out
    gen = out.value["generation"]
    assert out.value["aid"] == aid and status(fx).value["state"] == "ready"
    res = stop(fx, gen)
    assert failure(res) is None, res
    assert child(out).wait(timeout=20) == 130
    assert ".custody-v1" not in entries(fx)


REGISTRAR_SHAPES = {
    "v3": dict(schema_version="3"),
    "v5": dict(schema_version="5"),
    "int version": dict(schema_version=4),
    "extra key": dict(extra=1),
    "watcher role": dict(role="watcher"),
    "observer role": dict(role="observer"),
    "tcp port": dict(ports={"http": 5641, "tcp": 5642}),
    "other http port": dict(ports={"http": 5642, "tcp": None}),
    "controller oobi": dict(oobis=["http://127.0.0.1:5641/oobi/BAid/controller"]),
    "oobis tuple": dict(oobis=("http://127.0.0.1:5641/oobi/BAid/controller",)),
    "oobis none": dict(oobis=None),
}


def _registrar_address():
    from keri.cli.services.node_planning import NodeAddress
    return NodeAddress(head_dir="/virtual/w135", name="svc", base="", alias="node", http_port=5641, tcp_port=None)


@pytest.mark.parametrize("case", sorted(REGISTRAR_SHAPES))
def test_verify_refuses_any_registrar_ready_that_is_not_the_exact_closed_v4_shape_before_any_io(case, monkeypatch):
    address = _registrar_address()
    monkeypatch.setattr(node_coordination, "inspect_run", lambda *a: (_ for _ in ()).throw(AssertionError("io")))
    with pytest.raises(node_control.ControlError) as info:
        _starter("registrar", address, "BAid").verify(_ready("registrar", address, "BAid", **REGISTRAR_SHAPES[case]))
    assert info.value.pair == ("invalid_state", "INVALID_STATE")


def test_verify_accepts_the_exact_registrar_v4_shape_with_no_oobi_up_to_the_live_checks(monkeypatch):
    address = _registrar_address()
    seen = []

    def inspect(head):
        seen.append(head)
        raise node_coordination.RunRefused(("missing_resource", "KEYSTORE_NOT_FOUND"))
    monkeypatch.setattr(node_coordination, "inspect_run", inspect)
    with pytest.raises(node_coordination.RunRefused):
        _starter("registrar", address, "BAid").verify(_ready("registrar", address, "BAid"))
    assert seen == ["/virtual/w135"]


OBSERVER_SHAPES = {
    "v4": dict(schema_version="4"),
    "int version": dict(schema_version=5),
    "extra key": dict(extra=1),
    "registrar role": dict(role="registrar"),
    "tcp port": dict(ports={"http": 5641, "tcp": 5642}),
    "other http port": dict(ports={"http": 5642, "tcp": None}),
    "controller oobi": dict(oobis=["http://127.0.0.1:5641/oobi/BAid/controller"]),
    "oobis tuple": dict(oobis=()),
    "oobis none": dict(oobis=None),
}


@pytest.mark.parametrize("case", sorted(OBSERVER_SHAPES))
def test_verify_refuses_any_observer_ready_that_is_not_the_exact_closed_v5_shape_before_any_io(case, monkeypatch):
    address = _registrar_address()
    monkeypatch.setattr(node_coordination, "inspect_run", lambda *a: (_ for _ in ()).throw(AssertionError("io")))
    with pytest.raises(node_control.ControlError) as info:
        _starter("observer", address, "BAid").verify(_ready("observer", address, "BAid", **OBSERVER_SHAPES[case]))
    assert info.value.pair == ("invalid_state", "INVALID_STATE")


def test_verify_accepts_the_exact_observer_v5_shape_with_no_oobi_up_to_the_live_checks(monkeypatch):
    address = _registrar_address()
    seen = []

    def inspect(head):
        seen.append(head)
        raise node_coordination.RunRefused(("missing_resource", "KEYSTORE_NOT_FOUND"))
    monkeypatch.setattr(node_coordination, "inspect_run", inspect)
    with pytest.raises(node_coordination.RunRefused):
        _starter("observer", address, "BAid").verify(_ready("observer", address, "BAid"))
    assert seen == ["/virtual/w135"]
