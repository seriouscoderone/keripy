# -*- encoding: utf-8 -*-
"""
tests.cli.test_node_daemon_contract module

Wave D Join (W-92; P6 ADR-011 step d, keripy-wt-arch 22ba121a, W-80): the
real installed detached chain. ``kli node start`` is the venv's console
script in a child process; it launches the real launcher literal, whose
``child_main`` (W-91) calls ``run_child`` (W-90), which runs the foreground
``run_node`` with its R9 drain; ``kli node status`` and ``kli node stop``
reach that node only through its private control socket.

Nothing is injected into any of these processes. Every installation is a
W-86 witness template copied into a private sandbox under a canonical
private parent, every kli process gets a private HOME and TMPDIR inside
that sandbox, and the detached nodes inherit only those (trusted_env).
Test-only crashes (SIGKILL of an owned disposable node or its sink) are
marked; a node a test leaves running is stopped through kli, then killed
and the test fails.
"""
import json
import os
import signal
import socket
import subprocess
import sys
import time

import pytest
from jsonschema import Draft202012Validator
from referencing import Registry

from keri.cli.services import node_control
from tests.cli.services.test_node_admission import sandbox  # noqa: F401  (fixture)
from tests.cli.services.test_node_witness import ALIAS, BASE, NAME, PASSCODE, WRONG, make, templates  # noqa: F401

KLI = os.path.join(os.path.dirname(sys.executable), "kli")
HEX = "0123456789abcdef" * 2
READY_KEYS = {"schema_version", "kind", "role", "pid", "generation", "aid", "ports", "oobis"}
LAUNCH = "import sys; from keri.cli.commands.node.run import child_main; sys.exit(child_main())"
SINK = "import sys; from keri.cli.services.node_control import sink_main; sys.exit(sink_main(sys.argv[1:]))"


# ---------------------------------------------------------------------------
# The kli processes
# ---------------------------------------------------------------------------

def child_env(fx):
    """Only what the console script needs: a private HOME and TMPDIR inside
    the sandbox, no KLI_* selectors, no colour."""
    home = os.path.join(os.path.dirname(fx.head), "home-" + os.path.basename(fx.head))
    tmp = os.path.join(home, "tmp")
    os.makedirs(tmp, mode=0o700, exist_ok=True)
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": home, "TMPDIR": tmp, "NO_COLOR": "1",
           "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"}
    for key in ("DYLD_FALLBACK_LIBRARY_PATH", "LD_LIBRARY_PATH", "PYTHONPATH"):
        if key in os.environ:
            env[key] = os.environ[key]
    return env


def passcode_file(fx, value=PASSCODE):
    path = os.path.join(os.path.dirname(fx.head), "pc-" + os.path.basename(fx.head))
    fd = os.open(path, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
    os.write(fd, value.encode())
    os.close(fd)
    return path


class Res:
    def __init__(self, proc, out, err):
        self.rc, self.out, self.err = proc.returncode, out, err

    @property
    def records(self):
        return [json.loads(line) for line in self.out.splitlines() if line]

    @property
    def env(self):
        records = self.records
        assert len(records) == 1, self.out
        return records[0]


def kli(fx, *argv, timeout=90.0):
    proc = subprocess.Popen([KLI, *argv], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            env=child_env(fx), cwd=os.path.dirname(fx.head))
    out, err = proc.communicate(timeout=timeout)
    return Res(proc, out.decode("utf-8"), err.decode("utf-8"))


def start_argv(fx, *extra, passcode=PASSCODE, yes=True, output="json"):
    args = ["node", "start", "--head-dir", fx.head, "--name", NAME, "--base", BASE, "--alias", ALIAS,
            "--http", str(fx.http)]
    args += ["--tcp", str(fx.tcp)] if fx.tcp is not None else ["--no-tcp"]
    args += ["--expected-aid", fx.aid]
    if yes:
        args.append("--yes")
    if passcode is not None:
        args += ["--passcode-file", passcode_file(fx, passcode)]
    return args + ["--output", output, *extra]


def start(fx, *extra, timeout=90.0, **kwa):
    res = kli(fx, *start_argv(fx, *extra, **kwa), timeout=timeout)
    if res.rc == 0:
        NODES.append((fx, res.env["data"]["pid"], res.env["data"]["generation"]))
    return res


def status(fx, output="json"):
    return kli(fx, "node", "status", "--head-dir", fx.head, "--output", output)


def stop(fx, generation, *, yes=True, output="json"):
    return kli(fx, "node", "stop", "--head-dir", fx.head, *(["--yes"] if yes else []), "--generation", generation,
               "--output", output)


NODES = []


@pytest.fixture
def nodes():
    """Every node a test started: afterwards it must be gone. A survivor is
    stopped through kli; if that fails it is killed (test-only) and the test
    fails."""
    NODES.clear()
    yield NODES
    leftover = []
    for fx, pid, generation in NODES:
        if alive(pid):
            leftover.append(pid)
            stop(fx, generation)
            if not wait_for(lambda: not alive(pid), 20):
                os.killpg(pid, signal.SIGKILL)               # test-only: an owned disposable node
    NODES.clear()
    assert leftover == []


# ---------------------------------------------------------------------------
# Observation helpers
# ---------------------------------------------------------------------------

def alive(pid):
    """The pid names a live, non-zombie process (no signal is sent)."""
    return node_control.process_tokens(pid, deadline=time.monotonic() + 10) is not None


def wait_for(predicate, timeout=30.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if predicate():
            return True
        time.sleep(0.1)
    return predicate()


def ps(pid, fields):
    out = subprocess.run(["/bin/ps", "-ww", "-p", str(pid), "-o", fields + "="], capture_output=True, text=True,
                         env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"})
    return out.stdout.strip()


def children(pid):
    out = subprocess.run(["/usr/bin/pgrep", "-P", str(pid)], capture_output=True, text=True)
    return [int(p) for p in out.stdout.split()]


def lsof(pid):
    """fd name -> (type, name) for every numbered descriptor of pid."""
    out = subprocess.run(["/usr/sbin/lsof", "-n", "-P", "-p", str(pid), "-F", "ftn"], capture_output=True,
                         text=True)
    fds, current = {}, None
    for line in out.stdout.splitlines():
        tag, value = line[:1], line[1:]
        if tag == "f":
            current = value if value.isdigit() else None
            if current is not None:
                fds[current] = ["", ""]
        elif current is not None and tag == "t":
            fds[current][0] = value
        elif current is not None and tag == "n":
            fds[current][1] = value
    return {int(k): tuple(v) for k, v in fds.items()}


def run_dir(fx):
    return os.path.join(fx.head, "run")


def entries(fx):
    return sorted(os.listdir(run_dir(fx)))


def log_records(fx):
    with open(os.path.join(run_dir(fx), "node.log"), "rb") as f:
        data = f.read()
    return data, [json.loads(line) for line in data.splitlines()]


def bindable(port):
    s = socket.socket()
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def spec(path):
    from keri.cli.common import catalog
    return catalog.describe(path)


def valid(path, data):
    validator = Draft202012Validator(spec(path)["result_schema"], registry=Registry())
    return sorted(e.message for e in validator.iter_errors(data))


def check_ready(res, fx):
    assert res.rc == 0 and res.err == "", res.err[-800:]
    env = res.env
    assert env["ok"] is True and env["command"] == "kli node start" and env["meta"]["exit_code"] == 0
    data = env["data"]
    assert valid(("node", "start"), data) == []
    assert set(data) == READY_KEYS and data["kind"] == "keri.node.ready" and data["role"] == "witness"
    assert data["aid"] == fx.aid and data["ports"] == {"http": fx.http, "tcp": fx.tcp}
    return data


def check_status(res, state, pid=None, generation=None):
    assert res.rc == 0 and res.err == "", (res.out, res.err[-800:])
    data = res.env["data"]
    assert valid(("node", "status"), data) == []
    assert data == {"schema_version": "1", "kind": "keri.node.status", "state": state, "pid": pid,
                    "generation": generation}, data


def check_failure(res, code, kind, exit_code):
    """A failure envelope: kind is the service failure kind; the envelope
    carries its public category."""
    from keri.cli.common.errors import KIND_TO_CATEGORY
    assert res.rc == exit_code, (res.out, res.err[-800:])
    env = res.env
    assert env["ok"] is False and env["data"] is None, env
    category = KIND_TO_CATEGORY[kind]
    category = getattr(category, "value", category)
    assert (env["error"]["code"], env["error"]["category"]) == (code, category), env["error"]
    assert env["meta"]["exit_code"] == exit_code
    return env


def check_gone(fx, ready):
    """No live node, no positive status, no residue but the stable lock and
    the log, every port free, and only fixed log records."""
    assert wait_for(lambda: not alive(ready["pid"]), 30)
    check_status(status(fx), "absent")
    assert set(entries(fx)) <= {"node.lock", "node.log"}, entries(fx)
    assert bindable(fx.http) and (fx.tcp is None or bindable(fx.tcp))
    _, records = log_records(fx)
    assert all(set(r) <= {"v", "t", "event", "bytes", "lines", "dropped"} for r in records)


# ---------------------------------------------------------------------------
# D4 · start -> live status -> targeted stop -> absent, through the real chain
# ---------------------------------------------------------------------------

def test_d4_start_live_status_targeted_stop_absent(sandbox, templates, nodes):
    fx = make(sandbox, templates)
    res = start(fx)
    ready = check_ready(res, fx)
    pid, gen = ready["pid"], ready["generation"]
    assert alive(pid)                                          # the kli start process has exited; the node runs on
    with open(os.path.join(run_dir(fx), "node.json"), "rb") as f:
        record = json.loads(f.read())
    tokens = node_control.process_tokens(pid, deadline=time.monotonic() + 10)
    assert record == {"schema_version": "2", "pid": pid, "generation": gen, "state": "ready",
                      "start_time": tokens[0], "boot_id": tokens[1]}
    assert entries(fx) == sorted(["ctl-" + gen, "node.json", "node.lock", "node.log"])
    check_status(status(fx), "ready", pid, gen)
    conn = socket.create_connection(("127.0.0.1", fx.http), timeout=10)
    conn.close()
    res = stop(fx, gen)
    assert res.rc == 0 and res.err == "", res.err[-800:]
    data = res.env["data"]
    assert valid(("node", "stop"), data) == []
    assert data == {"schema_version": "1", "kind": "keri.node.stop", "generation": gen, "state": "stopped"}
    check_gone(fx, ready)
    assert [r["event"] for r in log_records(fx)[1]][-1] == "eof"


def test_d4_a_head_longer_than_sun_path_still_binds_by_the_relative_name(sandbox, templates, nodes):
    fx = make(sandbox, templates, label="L" * 120)
    assert len(os.path.join(run_dir(fx), "ctl-" + HEX).encode()) > 104
    ready = check_ready(start(fx), fx)
    check_status(status(fx), "ready", ready["pid"], ready["generation"])
    assert stop(fx, ready["generation"]).rc == 0
    check_gone(fx, ready)


# The detached duration starts at the first complete ready predicate, and the
# child drains with OPERATION_TIMEOUT if it lapses before the parent's commit
# (W-90/Q1c, node_runtime._Node.handoff). A one-second duration raced that
# commit and failed most runs (W-118 evidence: 13 of 18); five seconds leaves
# the commit a margin while the node still ends by itself.
D4_DURATION = "5"


def test_d4_a_duration_ends_the_detached_node_by_itself(sandbox, templates, nodes):
    fx = make(sandbox, templates)
    ready = check_ready(start(fx, "--duration", D4_DURATION, "--ready-file", "ready.json"), fx)
    with open(os.path.join(run_dir(fx), "ready.json"), "rb") as f:
        assert json.loads(f.read()) == ready                     # the private ready file is the committed object
    check_gone(fx, ready)                                        # exits, invalidates the ready file, releases
    check_failure(stop(fx, ready["generation"]), "NODE_NOT_RUNNING", "missing_resource", 3)


# ---------------------------------------------------------------------------
# D3 · launch: new session, exec identity, descriptor allowlist, no secret
# ---------------------------------------------------------------------------

def test_d3_the_node_is_an_exec_of_the_launcher_in_its_own_session_with_no_tty_or_secret(sandbox, templates,
                                                                                        nodes):
    fx = make(sandbox, templates)
    res = start(fx, "--ready-file", "ready.json")
    ready = check_ready(res, fx)
    pid = ready["pid"]
    assert os.getsid(pid) == pid and ps(pid, "ppid") == "1" and ps(pid, "tty") == "??"
    command = ps(pid, "command")
    assert command.startswith(sys.executable + " -I -c " + LAUNCH) and " -- node run " in command
    assert "--passcode" not in command and "--salt" not in command and "--seed" not in command
    fds = lsof(pid)
    assert fds[0][1] == "/dev/null"
    assert not [n for _, n in fds.values() if "/dev/tty" in n or "pc-" in n]
    [sink] = children(pid)                                        # exactly one sink, nothing else
    sink_command = ps(sink, "command")
    prefix = " ".join([sys.executable, "-I", "-c", SINK]) + " "
    assert sink_command.startswith(prefix) and ps(sink, "ppid") == str(pid)
    assert [a.isdigit() for a in sink_command[len(prefix):].split()] == [True, True]   # two private fd numbers only
    sink_fds = lsof(sink)
    assert not [n for _, n in sink_fds.values() if n.endswith(".mdb") or "ctl-" in n or "/dev/tty" in n]
    assert {sink_fds[0][1], sink_fds[1][1], sink_fds[2][1]} == {"/dev/null"}   # detached stdio
    # the passcode is absent from every process listing, output and file of the run
    listing = subprocess.run(["/bin/ps", "-wwwE", "-o", "command=", "-p", f"{pid},{sink}"], capture_output=True,
                             text=True).stdout
    texts = [listing, res.out, res.err, status(fx).out]
    for name in ("node.json", "ready.json", "node.log"):
        with open(os.path.join(run_dir(fx), name), "rb") as f:
            texts.append(f.read().decode("utf-8", "replace"))
    last = stop(fx, ready["generation"])
    texts += [last.out, last.err, log_records(fx)[0].decode()]
    assert not [t for t in texts if PASSCODE in t]
    check_gone(fx, ready)


def test_d3_a_wrong_passcode_fails_start_with_the_childs_refusal_and_leaves_nothing(sandbox, templates, nodes):
    fx = make(sandbox, templates)
    env = check_failure(start(fx, passcode=WRONG), "KEYSTORE_AUTH_FAILED", "authentication", 4)
    assert env["error"]["partial_state"]["cleanup"] == "complete"
    assert set(entries(fx)) <= {"node.lock", "node.log"}
    check_status(status(fx), "absent")
    assert WRONG not in log_records(fx)[0].decode()


def test_d3_without_consent_or_passcode_nothing_starts(sandbox, templates, nodes):
    fx = make(sandbox, templates)
    check_failure(start(fx, yes=False), "CONFIRMATION_REQUIRED", "needs_input", 8)
    check_failure(start(fx, passcode=None), "INPUT_REQUIRED", "needs_input", 8)
    assert not os.path.exists(run_dir(fx)) or entries(fx) == []


def test_d3_simultaneous_starts_yield_one_node_and_one_busy_refusal(sandbox, templates, nodes):
    fx = make(sandbox, templates)
    argv = start_argv(fx, "--lock-timeout", "0")
    procs = [subprocess.Popen([KLI, *argv], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, env=child_env(fx), cwd=os.path.dirname(fx.head))
             for _ in range(2)]
    results = [Res(p, *(x.decode() for x in p.communicate(timeout=90))) for p in procs]
    won = [r for r in results if r.rc == 0]
    assert len(won) == 1, [(r.rc, r.out[-300:]) for r in results]
    ready = check_ready(won[0], fx)
    NODES.append((fx, ready["pid"], ready["generation"]))
    [lost] = [r for r in results if r.rc != 0]
    check_failure(lost, "KEYSTORE_BUSY", "busy", 6)
    check_status(status(fx), "ready", ready["pid"], ready["generation"])
    assert stop(fx, ready["generation"]).rc == 0
    check_gone(fx, ready)


def test_d3_contention_a_second_start_or_a_foreground_run_is_busy_and_never_touches_the_log(sandbox, templates,
                                                                                          nodes):
    fx = make(sandbox, templates)
    ready = check_ready(start(fx), fx)
    path = os.path.join(run_dir(fx), "node.log")
    before = os.stat(path)
    check_failure(start(fx, "--lock-timeout", "0"), "KEYSTORE_BUSY", "busy", 6)
    run = kli(fx, "node", "run", "--head-dir", fx.head, "--name", NAME, "--base", BASE, "--alias", ALIAS,
              "--http", str(fx.http), "--tcp", str(fx.tcp), "--expected-aid", fx.aid, "--yes", "--lock-timeout",
              "0", "--passcode-file", passcode_file(fx), "--output", "json")
    check_failure(run, "KEYSTORE_BUSY", "busy", 6)
    after = os.stat(path)
    assert (after.st_ino, after.st_size) == (before.st_ino, before.st_size)
    check_status(status(fx), "ready", ready["pid"], ready["generation"])
    assert stop(fx, ready["generation"]).rc == 0
    check_gone(fx, ready)


def test_d3_sink_death_is_uncertain_output_custody_and_drains_the_node(sandbox, templates, nodes):
    fx = make(sandbox, templates)
    ready = check_ready(start(fx), fx)
    [sink] = children(ready["pid"])
    os.kill(sink, signal.SIGKILL)                                # test-only: the sink of an owned node
    check_gone(fx, ready)
    check_failure(stop(fx, ready["generation"]), "NODE_NOT_RUNNING", "missing_resource", 3)


def test_d3_log_saturation_caps_node_log_at_one_mebibyte(sandbox, templates, nodes):
    fx = make(sandbox, templates)
    os.makedirs(run_dir(fx), mode=0o700, exist_ok=True)
    os.chmod(run_dir(fx), 0o700)
    path = os.path.join(run_dir(fx), "node.log")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.write(fd, b'{"v":1,"t":0,"event":"open"}\n' * ((node_control.LOG_MAX - 200) // 29))
    os.close(fd)
    ready = check_ready(start(fx), fx)
    assert stop(fx, ready["generation"]).rc == 0
    check_gone(fx, ready)
    data, records = log_records(fx)
    assert len(data) <= node_control.LOG_MAX and records[-1]["event"] in ("saturated", "eof")
    assert any(r["event"] == "saturated" for r in records)


# ---------------------------------------------------------------------------
# D4 · control: stop refusals, stale sockets, PID reuse, foreground-only
# ---------------------------------------------------------------------------

def test_d4_stop_refusals_leave_the_node_running(sandbox, templates, nodes):
    fx = make(sandbox, templates)
    ready = check_ready(start(fx), fx)
    gen = ready["generation"]
    check_failure(stop(fx, gen, yes=False), "CONFIRMATION_REQUIRED", "needs_input", 8)
    check_failure(stop(fx, "f" * 32 if gen != "f" * 32 else "e" * 32), "INVALID_STATE", "invalid_state", 5)
    assert stop(fx, gen.upper()).rc == 2
    check_status(status(fx), "ready", ready["pid"], gen)
    assert stop(fx, gen).rc == 0
    check_gone(fx, ready)
    human = stop(fx, gen, output="human")
    assert human.rc == 3 and "no running node was found for this installation" in human.err, human.err


def test_t6_a_crashed_node_leaves_stale_custody_that_grants_nothing_and_a_new_start_replaces_it(sandbox,
                                                                                              templates, nodes):
    fx = make(sandbox, templates)
    ready = check_ready(start(fx), fx)
    gen, pid = ready["generation"], ready["pid"]
    [sink] = children(pid)
    os.kill(pid, signal.SIGKILL)                                  # test-only crash of an owned node
    assert wait_for(lambda: not alive(pid))
    assert wait_for(lambda: not alive(sink))                      # no orphan sink: it drains to EOF and exits
    assert {"node.json", "ctl-" + gen} <= set(entries(fx))        # stale metadata and a stale socket remain
    check_status(status(fx), "absent")
    check_failure(stop(fx, gen), "NODE_NOT_RUNNING", "missing_resource", 3)
    stale = os.lstat(os.path.join(run_dir(fx), "ctl-" + gen))
    again = check_ready(start(fx), fx)
    assert again["generation"] != gen
    check_status(status(fx), "ready", again["pid"], again["generation"])
    assert stop(fx, again["generation"]).rc == 0
    # the crashed generation's socket is a retained foreign artifact: the
    # successor never unlinks or reuses what it did not bind (W-92 finding)
    assert wait_for(lambda: not alive(again["pid"]), 30)
    assert set(entries(fx)) == {"node.lock", "node.log", "ctl-" + gen}
    assert os.lstat(os.path.join(run_dir(fx), "ctl-" + gen)).st_ino == stale.st_ino
    check_status(status(fx), "absent")
    check_failure(stop(fx, gen), "NODE_NOT_RUNNING", "missing_resource", 3)


HOLDER = r'''
import fcntl, json, os, sys, time
run, start_time, boot_id = sys.argv[1], sys.argv[2], sys.argv[3]
lock = os.open(os.path.join(run, "node.lock"), os.O_RDWR | os.O_CREAT, 0o600)
fcntl.flock(lock, fcntl.LOCK_EX)
fd = os.open(os.path.join(run, "node.json"), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
os.write(fd, json.dumps({"schema_version": "2", "pid": os.getpid(), "generation": "%s", "state": "ready",
                         "start_time": start_time, "boot_id": boot_id}).encode())
os.close(fd)
print("held", flush=True)
sys.stdin.read()
''' % HEX


@pytest.mark.parametrize("change", ["start_time", "boot_id"])
def test_d4_pid_reuse_or_a_changed_boot_is_unknown_and_stop_never_touches_the_holder(sandbox, templates, change):
    """The live lock holder's pid matches the record but one identity token
    does not (a reused pid, or a pid from another boot): status cannot be
    ready, stop refuses, and the unrelated holder is neither signalled nor
    disturbed."""
    fx = make(sandbox, templates)
    os.makedirs(run_dir(fx), mode=0o700, exist_ok=True)
    os.chmod(run_dir(fx), 0o700)
    mine = node_control.process_tokens(os.getpid(), deadline=time.monotonic() + 10)
    tokens = {"start_time": "Thu Jan  1 00:00:00 1970", "boot_id": mine[1]} if change == "start_time" else \
        {"start_time": None, "boot_id": "another-boot"}
    holder = subprocess.Popen([sys.executable, "-I", "-c", HOLDER, run_dir(fx), tokens["start_time"] or "x",
                               tokens["boot_id"]], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              env=node_control.trusted_env())
    try:
        assert holder.stdout.readline() == b"held\n"
        if change == "boot_id":                                   # the holder's real start time, another boot id
            real = node_control.process_tokens(holder.pid, deadline=time.monotonic() + 10)
            path = os.path.join(run_dir(fx), "node.json")
            with open(path, "rb") as f:
                record = json.loads(f.read())
            record["start_time"] = real[0]
            os.unlink(path)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.write(fd, json.dumps(record).encode())
            os.close(fd)
        before = entries(fx)
        check_status(status(fx), "unknown")
        check_failure(stop(fx, HEX), "INVALID_STATE", "invalid_state", 5)
        assert holder.poll() is None and entries(fx) == before    # no signal, no successor mutation
    finally:
        holder.stdin.close()
        assert holder.wait(timeout=20) == 0


def test_d4_a_foreground_node_is_unknown_to_status_and_stop_refuses_it(sandbox, templates):
    fx = make(sandbox, templates)
    proc = subprocess.Popen([KLI, "node", "run", "--head-dir", fx.head, "--name", NAME, "--base", BASE, "--alias",
                             ALIAS, "--http", str(fx.http), "--tcp", str(fx.tcp), "--expected-aid", fx.aid, "--yes",
                             "--passcode-file", passcode_file(fx), "--output", "ndjson"],
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            env=child_env(fx), cwd=os.path.dirname(fx.head), start_new_session=True)
    try:
        first = json.loads(proc.stdout.readline())
        assert first["data"]["kind"] == "keri.node.ready"
        assert "ctl-" + first["data"]["generation"] not in entries(fx)      # foreground: no control socket
        check_status(status(fx), "unknown")
        check_failure(stop(fx, first["data"]["generation"]), "INVALID_STATE", "invalid_state", 5)
        assert proc.poll() is None
    finally:
        proc.send_signal(signal.SIGINT)                          # our own foreground child
        proc.communicate(timeout=60)
    assert proc.returncode == 130


# ---------------------------------------------------------------------------
# D5 · two independent installed nodes
# ---------------------------------------------------------------------------

def test_d5_two_independent_nodes_have_separate_services_logs_and_control(sandbox, templates, nodes):
    one, two = make(sandbox, templates, "A"), make(sandbox, templates, "B", key="second")
    assert one.http != two.http and child_env(one)["HOME"] != child_env(two)["HOME"]
    r1, r2 = check_ready(start(one), one), check_ready(start(two), two)
    for fx, ready in ((one, r1), (two, r2)):
        check_status(status(fx), "ready", ready["pid"], ready["generation"])
        assert len(children(ready["pid"])) == 1 and ps(ready["pid"], "ppid") == "1"
    check_failure(stop(one, r2["generation"]), "INVALID_STATE", "invalid_state", 5)   # no cross-node control
    check_status(status(two), "ready", r2["pid"], r2["generation"])
    assert stop(one, r1["generation"]).rc == 0
    check_gone(one, r1)
    check_status(status(two), "ready", r2["pid"], r2["generation"])                 # the other is untouched
    assert stop(two, r2["generation"]).rc == 0
    check_gone(two, r2)


# ---------------------------------------------------------------------------
# H-26 (#4221) through the real chain: the W-86/F1 pending-OOBI profile
# ---------------------------------------------------------------------------

def test_h26_a_failing_graph_never_leaves_a_positive_status_a_false_stop_or_a_restart(sandbox, templates, nodes):
    fx = make(sandbox, templates, key="pending", pending=True)
    res = start(fx)
    gen = res.env["data"]["generation"] if res.rc == 0 else HEX
    if res.rc == 0:                                              # the failure came after commit: ready is history
        pid = res.env["data"]["pid"]
        assert wait_for(lambda: not alive(pid), 60)
    else:                                                        # before commit (observed on Darwin): no success
        env = check_failure(res, "INTERNAL_ERROR", "internal", 1)
        assert env["error"]["partial_state"]["network"] == "complete"
        assert env["error"]["partial_state"]["cleanup"] == "complete"
    assert wait_for(lambda: set(entries(fx)) <= {"node.lock", "node.log"}, 60), entries(fx)
    check_status(status(fx), "absent")
    check_failure(stop(fx, gen), "NODE_NOT_RUNNING", "missing_resource", 3)
    time.sleep(1.0)
    check_status(status(fx), "absent")                           # nothing restarted it


# ---------------------------------------------------------------------------
# T7 · output modes and boundaries
# ---------------------------------------------------------------------------

def test_t7_finite_commands_have_no_item_stream_and_one_human_line(sandbox, templates, nodes):
    """D2: no item streams for these finite commands. ndjson is refused as
    usage before any effect; json is final-only; human is one line."""
    fx = make(sandbox, templates)
    before = sorted(os.listdir(run_dir(fx))) if os.path.exists(run_dir(fx)) else None
    for res in (start(fx, output="ndjson"), status(fx, output="ndjson"), stop(fx, HEX, output="ndjson")):
        check_failure(res, "UNSUPPORTED_CAPABILITY", "invalid_input", 2)
    after = sorted(os.listdir(run_dir(fx))) if os.path.exists(run_dir(fx)) else None
    assert after == before and not (after or [])                 # nothing started, created or probed into being
    for path in (("node", "start"), ("node", "status"), ("node", "stop")):
        assert spec(path)["formats"] == ["human", "json"]
    ready = check_ready(start(fx), fx)
    human = status(fx, output="human")
    assert human.rc == 0 and human.out.strip() and "{" not in human.out and human.err == ""
    assert stop(fx, ready["generation"], output="human").rc == 0
    check_gone(fx, ready)


def test_t7_the_services_import_no_adapter_and_the_sink_module_no_store():
    code = ("import sys; import keri.cli.services.node_control, keri.cli.services.node_daemon; "
            "print(sorted(k for k in sys.modules if k.split('.')[0] == 'lmdb' or k.startswith("
            "('keri.db', 'keri.app', 'keri.core', 'keri.vdr', 'keri.cli.common', 'keri.cli.commands', "
            "'keri.cli.services.node_runtime', 'keri.cli.services.node_witness', "
            "'keri.cli.services.node_admission'))))")
    out = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True,
                         env=node_control.trusted_env(), cwd="/", timeout=60)
    assert out.returncode == 0 and out.stdout.strip() == "[]", (out.stdout, out.stderr[-600:])
    code = "import sys; import keri.cli.services.node_control; print('lmdb' in sys.modules)"
    out = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True,
                         env=node_control.trusted_env(), cwd="/", timeout=60)
    assert out.stdout.strip() == "False"
