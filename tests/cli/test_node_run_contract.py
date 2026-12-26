# -*- encoding: utf-8 -*-
"""
tests.cli.test_node_run_contract module

Wave C Join (W-88; P6 ADR-011 step c, keripy-wt-arch 22ba121a): the real
installed ``kli node run`` chain over a real provisioned witness profile.

Every run here is the venv's console script ``kli`` in a child process with
a private HOME and TMPDIR inside the test sandbox, so the installation lock
root, the stores and the listeners are all real and all disposable. Nothing
is injected into the child: the adapter, node_options, run_session,
admission, the witness driver, hio and LMDB run as installed. The profile
templates are the W-86 core fixtures (tests/cli/services/test_node_witness).
"""
import hashlib
import http.client
import json
import os
import select
import signal
import socket
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest
from jsonschema import Draft202012Validator
from referencing import Registry

from tests.cli.services.test_node_admission import sandbox  # noqa: F401  (fixture)
from tests.cli.services.test_node_witness import (ALIAS, BASE, CF_BAD, LOC_REFUSED, NAME, PASSCODE,  # noqa: F401
                                                  WRONG, make, stores, target, templates)

KLI = os.path.join(os.path.dirname(sys.executable), "kli")
STORE_KINDS = ("ks", "db", "reg", "mbx")
READY_KEYS = {"schema_version", "kind", "role", "pid", "generation", "aid", "ports", "oobis"}


# ---------------------------------------------------------------------------
# The child process
# ---------------------------------------------------------------------------

def child_env(fx):
    """Only what the console script needs: no inherited KLI_* selectors, a
    private HOME and TMPDIR inside the sandbox, no colour. PYTHONPATH passes
    through so the child imports exactly the tree the runner imports."""
    home = os.path.join(os.path.dirname(fx.head), "home-" + os.path.basename(fx.head))
    tmp = os.path.join(home, "tmp")
    os.makedirs(tmp, mode=0o700, exist_ok=True)
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": home, "TMPDIR": tmp, "NO_COLOR": "1",
           "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"}
    for key in ("DYLD_FALLBACK_LIBRARY_PATH", "LD_LIBRARY_PATH", "PYTHONPATH"):   # the runner's own import path
        if key in os.environ:
            env[key] = os.environ[key]
    return env


def passcode_file(fx, value=PASSCODE):
    path = os.path.join(os.path.dirname(fx.head), "pc-" + os.path.basename(fx.head))
    fd = os.open(path, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
    os.write(fd, value.encode())
    os.close(fd)
    return path


def argv(fx, *extra, output="ndjson", duration="1", passcode=PASSCODE, yes=True, tcp=True, expected=None):
    args = [KLI, "node", "run", "--head-dir", fx.head, "--name", NAME, "--base", BASE, "--alias", ALIAS,
            "--http", str(fx.http)]
    args += ["--tcp", str(fx.tcp)] if tcp and fx.tcp is not None else ["--no-tcp"]
    args += ["--expected-aid", expected or fx.aid]
    if yes:
        args.append("--yes")
    if duration is not None:
        args += ["--duration", duration]
    if passcode is not None:
        args += ["--passcode-file", passcode_file(fx, passcode)]
    return args + ["--output", output, *extra]


class Child:
    """One live ``kli node run``."""

    def __init__(self, fx, *extra, stdout=subprocess.PIPE, **kwa):
        self.fx = fx
        self.proc = subprocess.Popen(argv(fx, *extra, **kwa), stdin=subprocess.DEVNULL, stdout=stdout,
                                     stderr=subprocess.PIPE, env=child_env(fx), cwd=os.path.dirname(fx.head),
                                     start_new_session=True)
        self.buffer = b""

    def line(self, timeout=30.0):
        """The next stdout line, or None at EOF."""
        end = time.monotonic() + timeout
        while b"\n" not in self.buffer:
            left = end - time.monotonic()
            assert left > 0, "no stdout line in time"
            ready, _, _ = select.select([self.proc.stdout], [], [], left)
            if not ready:
                continue
            chunk = os.read(self.proc.stdout.fileno(), 65536)
            if not chunk:
                return None
            self.buffer += chunk
        line, self.buffer = self.buffer.split(b"\n", 1)
        return line.decode("utf-8")

    def signal(self, signum):
        self.proc.send_signal(signum)

    def finish(self, timeout=60.0):
        out, err = self.proc.communicate(timeout=timeout)
        out = self.buffer + (out or b"")
        return self.proc.returncode, out.decode("utf-8"), err.decode("utf-8")


def run(fx, *extra, timeout=90.0, **kwa):
    child = Child(fx, *extra, **kwa)
    return child.finish(timeout)


def records(out):
    return [json.loads(line) for line in out.splitlines() if line]


def data_hashes(fx):
    return {k: hashlib.sha256(open(os.path.join(target(fx.plan, k), "data.mdb"), "rb").read()).hexdigest()
            for k in STORE_KINDS}


def tree(fx):
    """Every path under the head except the run directory's lock and the
    LMDB lock files (reader slots), with the bytes of every other file."""
    seen = {}
    for root, dirs, files in os.walk(fx.head):
        for name in files:
            path = os.path.join(root, name)
            rel = os.path.relpath(path, fx.head)
            if rel == os.path.join("run", "node.lock"):
                continue                       # the node lock itself (created on first run, never removed)
            if name == "lock.mdb":
                seen[rel] = None               # reader slots: present, contents not compared
                continue
            with open(path, "rb") as f:
                seen[rel] = hashlib.sha256(f.read()).hexdigest()
        for name in dirs:
            seen[os.path.relpath(os.path.join(root, name), fx.head) + "/"] = None
    return seen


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


def released(fx):
    run_dir = os.path.join(fx.head, "run")
    assert set(os.listdir(run_dir)) <= {"node.lock"}, os.listdir(run_dir)      # absent if never acquired
    assert bindable(fx.http) and (fx.tcp is None or bindable(fx.tcp))


# ---------------------------------------------------------------------------
# Schemas: the packaged files and the descriptor's embedded copies
# ---------------------------------------------------------------------------

SCHEMA_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                          "src", "keri", "cli", "common", "schemas")


def _validators():
    from keri.cli.common import catalog
    spec = catalog.describe(("node", "run"))
    out = {}
    for kind, stem, embedded in (("ready", "node-ready", spec["item_schema"]),
                                 ("stopped", "node-run-result", spec["result_schema"])):
        packaged = []
        for version in ("1", "2", "3", "4", "5"):
            with open(os.path.join(SCHEMA_DIR, f"{stem}-v{version}.schema.json"), "rb") as f:
                packaged.append(json.loads(f.read()))
            Draft202012Validator.check_schema(packaged[-1])
        # M1 (W-97 N, W-104/Q1 erratum), W1 (W-119, #4928 erratum), P8-CHO §N (W-137) and §N5 (W-140): the
        # descriptor embeds exactly the five packaged files, in version order, under anyOf
        assert embedded == {"anyOf": packaged}, kind
        out[kind] = Draft202012Validator(packaged[0], registry=Registry())     # witness output stays v1
        out[kind + "-v2"] = Draft202012Validator(packaged[1], registry=Registry())
        out[kind + "-v3"] = Draft202012Validator(packaged[2], registry=Registry())
        out[kind + "-v4"] = Draft202012Validator(packaged[3], registry=Registry())
        out[kind + "-v5"] = Draft202012Validator(packaged[4], registry=Registry())
    return out


VALID = _validators()


def check_ready(item, fx, *, tcp=True):
    data = item["data"]
    VALID["ready"].validate(data)
    assert set(data) == READY_KEYS and data["kind"] == "keri.node.ready" and data["role"] == "witness"
    assert data["aid"] == fx.aid and data["ports"] == {"http": fx.http, "tcp": fx.tcp if tcp else None}
    assert data["oobis"] == [f"http://127.0.0.1:{fx.http}/oobi/{fx.aid}/controller"]
    return data


def check_stopped(final, ready):
    data = final["data"]
    VALID["stopped"].validate(data)
    assert data == {"schema_version": "1", "kind": "keri.node.stopped", "role": "witness",
                    "generation": ready["generation"], "aid": ready["aid"], "reason": "duration-expired"}


def check_failure(final, code, category, exit_code, *, sequence=None):
    assert final["ok"] is False and final["data"] is None, final
    assert (final["error"]["code"], final["error"]["category"]) == (code, category), final["error"]
    assert final["meta"]["exit_code"] == exit_code and final["meta"]["record_type"] == "result"
    if sequence is not None:
        assert final["meta"]["sequence"] == sequence


def clean(err, *secrets):
    assert "Traceback" not in err and "Exception" not in err, err[-800:]
    for secret in (PASSCODE, WRONG, *secrets):
        assert secret not in err


# ---------------------------------------------------------------------------
# T5 · output modes: one ready item, contiguous terminal, final-only JSON, human
# ---------------------------------------------------------------------------

def test_ndjson_success_is_one_ready_item_then_the_terminal_record(sandbox, templates):
    fx = make(sandbox, templates)
    child = Child(fx, duration="0.5")
    first = json.loads(child.line())
    assert child.proc.poll() is None                       # the item is flushed while the node runs
    code, out, err = child.finish()
    rest = records(out)
    assert code == 0 and len(rest) == 1 and err == "", (code, out, err)
    final = rest[0]
    assert first["ok"] is True and first["command"] == "kli node run" and first["error"] is None
    assert (first["meta"]["record_type"], first["meta"]["sequence"], first["meta"]["exit_code"]) == ("item", 0, None)
    ready = check_ready(first, fx)
    assert ready["pid"] == child.proc.pid
    assert (final["meta"]["record_type"], final["meta"]["sequence"], final["meta"]["exit_code"]) == ("result", 1, 0)
    check_stopped(final, ready)
    released(fx)


def test_json_is_final_only(sandbox, templates):
    fx = make(sandbox, templates)
    code, out, err = run(fx, output="json", duration="0.3")
    assert code == 0 and err == "", (code, err)
    final = json.loads(out)                                  # exactly one document
    assert final["ok"] is True and final["meta"]["exit_code"] == 0 and final["data"]["kind"] == "keri.node.stopped"
    VALID["stopped"].validate(final["data"])
    assert "keri.node.ready" not in out
    released(fx)


def test_human_is_one_ready_line_then_one_stopped_line(sandbox, templates):
    fx = make(sandbox, templates)
    code, out, err = run(fx, output="human", duration="0.3")
    lines = out.splitlines()
    assert code == 0 and err == "" and len(lines) == 2, (code, out, err)
    generation = lines[0].rsplit(" ", 1)[1]
    assert lines[0] == (f"witness ready: aid {fx.aid} http {fx.http} tcp {fx.tcp} oobi "
                        f"http://127.0.0.1:{fx.http}/oobi/{fx.aid}/controller generation {generation}")
    assert lines[1] == f"witness stopped: duration expired, generation {generation}"
    released(fx)


@pytest.mark.parametrize("tcp", [True, False], ids=["http+tcp", "http-only"])
def test_actual_listeners_and_routes_answer_until_a_signal(sandbox, templates, tcp):
    fx = make(sandbox, templates, tcp=tcp)
    child = Child(fx, duration=None, tcp=tcp)
    ready = check_ready(json.loads(child.line()), fx, tcp=tcp)
    conn = http.client.HTTPConnection("127.0.0.1", fx.http, timeout=10)
    conn.request("GET", f"/oobi/{fx.aid}/controller")
    resp = conn.getresponse()
    body = resp.read()
    conn.close()
    assert resp.status == 200 and fx.aid.encode() in body           # the controller OOBI route, served
    if tcp:
        with socket.create_connection(("127.0.0.1", fx.tcp), timeout=10):
            pass                                                    # the TCP listener accepts
    else:
        assert bindable(templates.built["plain"].tcp)              # nothing listens on the profile's TCP port
    child.signal(signal.SIGTERM)
    code, out, err = child.finish()
    final, = records(out)
    assert code == 130 and err == ""
    check_failure(final, "INTERRUPTED", "interrupted", 130, sequence=1)
    assert ready["generation"] not in json.dumps(final["error"])
    released(fx)


@pytest.mark.parametrize("case", ["https trap", "bad key arity", "wrong port", "controller disabled"])
def test_a_location_or_controller_refusal_reaches_the_cli_as_state_without_ready(sandbox, templates, case):
    fx = make(sandbox, templates)
    with stores(fx) as s:
        LOC_REFUSED[case](fx, s)
    code, out, err = run(fx)
    final, = records(out)
    assert code == 5 and err == ""
    check_failure(final, "INVALID_STATE", "conflict", 5, sequence=0)
    released(fx)


def test_a_port_other_than_the_recorded_location_is_refused(sandbox, templates):
    fx = make(sandbox, templates)
    other = socket.socket()
    other.bind(("127.0.0.1", 0))
    port = other.getsockname()[1]
    other.close()
    moved = SimpleNamespace(**{**vars(fx), "http": port})
    code, out, err = run(moved)
    final, = records(out)
    assert code == 5 and err == ""
    check_failure(final, "INVALID_STATE", "conflict", 5, sequence=0)
    released(moved)


def test_an_unrelated_expected_aid_is_refused_before_any_writable_open(sandbox, templates):
    fx = make(sandbox, templates)
    before = tree(fx)
    code, out, err = run(fx, expected=fx.spre)                 # a real, accepted, but different prefix
    final, = records(out)
    assert code == 5 and err == ""
    check_failure(final, "INVALID_STATE", "conflict", 5)
    assert tree(fx) == before
    released(fx)


def test_a_broken_stdout_before_the_ready_item_drains_and_releases(sandbox, templates):
    fx = make(sandbox, templates)
    r, w = os.pipe()
    os.close(r)                                                # the reader is gone before the first write
    try:
        child = Child(fx, stdout=w, duration="5")
    finally:
        os.close(w)
    _, err = child.proc.communicate(timeout=60)
    assert child.proc.returncode == 1, (child.proc.returncode, err[-400:])
    clean(err.decode())
    released(fx)


def test_a_late_failure_after_ready_is_one_contiguous_terminal_error(sandbox, templates):
    """W-86/F1: a pending OOBI to a refused loopback port makes the graph
    raise after ready on Darwin (hio 0.7.21 EPIPE)."""
    fx = make(sandbox, templates, key="pending", pending=True)
    code, out, err = run(fx, "--ready-file", "ready.json", duration="3")
    lines = records(out)
    assert lines[0]["meta"]["record_type"] == "item"
    check_ready(lines[0], fx)
    if sys.platform == "darwin" or code != 0:
        assert code == 1 and len(lines) == 2
        check_failure(lines[1], "INTERNAL_ERROR", "internal", 1, sequence=1)
    clean(err)
    released(fx)                                               # the ready file is gone too


# ---------------------------------------------------------------------------
# T4 · signals, one budget, lock waits, startup deadline
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("signum", [signal.SIGINT, signal.SIGTERM], ids=["SIGINT", "SIGTERM"])
def test_a_signal_after_ready_is_130_with_one_terminal_record(sandbox, templates, signum):
    fx = make(sandbox, templates)
    child = Child(fx, duration=None)
    check_ready(json.loads(child.line()), fx)
    child.signal(signum)
    code, out, err = child.finish()
    final, = records(out)
    assert code == 130 and err == ""
    check_failure(final, "INTERRUPTED", "interrupted", 130, sequence=1)
    released(fx)


def test_repeated_signals_still_end_in_exactly_one_terminal_record(sandbox, templates):
    fx = make(sandbox, templates)
    child = Child(fx, duration=None)
    check_ready(json.loads(child.line()), fx)
    for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGTERM, signal.SIGINT):
        child.signal(signum)
    code, out, err = child.finish()
    final, = records(out)
    assert code == 130 and err == ""
    check_failure(final, "INTERRUPTED", "interrupted", 130, sequence=1)
    released(fx)


def test_a_second_run_on_the_same_node_waits_and_a_signal_ends_the_wait(sandbox, templates):
    fx = make(sandbox, templates)
    first = Child(fx, duration=None)
    check_ready(json.loads(first.line()), fx)
    busy = run(fx, "--lock-timeout", "0")                     # zero lock pass: no wait at all
    final, = records(busy[1])
    assert busy[0] == 6 and final["error"]["category"] == "lock" and busy[2] == ""
    waiter = Child(fx, "--lock-timeout", "30", duration=None)
    time.sleep(1.0)                                           # well inside the wait
    assert waiter.proc.poll() is None
    waiter.signal(signal.SIGINT)
    code, out, err = waiter.finish()
    final, = records(out)
    assert code == 130 and err == ""
    check_failure(final, "INTERRUPTED", "interrupted", 130, sequence=0)     # no ready item: never started
    assert first.proc.poll() is None                          # the holder is untouched
    first.signal(signal.SIGTERM)
    assert first.finish()[0] == 130
    released(fx)


def test_an_expired_startup_budget_stops_at_the_first_bounded_step(sandbox, templates):
    """One budget from the original start: a budget already spent ends the
    passcode read, the first bounded step, and nothing is opened."""
    fx = make(sandbox, templates)
    before = tree(fx)
    code, out, err = run(fx, "--startup-timeout", "0.000001")
    final, = records(out)
    assert code == 7 and err == ""
    check_failure(final, "SECRET_READ_TIMEOUT", "timeout", 7, sequence=0)
    assert tree(fx) == before
    released(fx)


def test_the_startup_budget_bounds_a_lock_wait_longer_than_itself(sandbox, templates):
    """--lock-timeout 30 under --startup-timeout 1: the one startup budget
    ends the node-lock wait near one second, not the lock timeout, and the
    wait reports busy (pinned in test_node_coordination's one-deadline
    test); the holder runs on."""
    fx = make(sandbox, templates)
    holder = Child(fx, duration=None)
    check_ready(json.loads(holder.line()), fx)
    start = time.monotonic()
    code, out, err = run(fx, "--lock-timeout", "30", "--startup-timeout", "1")
    took = time.monotonic() - start
    final, = records(out)
    assert code == 6 and err == ""
    check_failure(final, "KEYSTORE_BUSY", "lock", 6, sequence=0)
    assert 1.0 <= took < 10.0, took
    assert holder.proc.poll() is None
    holder.signal(signal.SIGTERM)
    assert holder.finish()[0] == 130
    released(fx)


@pytest.mark.parametrize("how", ["flag", "env"])
def test_the_generic_timeout_is_refused_as_usage(sandbox, templates, how):
    fx = make(sandbox, templates)
    child_argv = argv(fx, *(("--timeout", "5") if how == "flag" else ()))
    env = child_env(fx)
    if how == "env":
        env["KLI_TIMEOUT"] = "5"
    before = tree(fx)
    r = subprocess.run(child_argv, stdin=subprocess.DEVNULL, capture_output=True, env=env, timeout=60)
    final, = records(r.stdout.decode())
    assert r.returncode == 2 and final["error"]["category"] == "usage"
    assert tree(fx) == before and not os.path.exists(os.path.join(fx.head, "run", "node.lock"))


def test_without_consent_nothing_is_read_or_opened(sandbox, templates):
    fx = make(sandbox, templates)
    before = tree(fx)
    code, out, err = run(fx, yes=False)
    final, = records(out)
    assert code == 8 and final["error"]["code"] == "CONFIRMATION_REQUIRED" and final["data"] is None
    assert tree(fx) == before and not os.path.exists(os.path.join(fx.head, "run", "node.lock"))


# ---------------------------------------------------------------------------
# P1–P6 through the installed chain
# ---------------------------------------------------------------------------

def test_p1_p2_p4_a_quiet_run_writes_no_store_and_creates_no_default_store(sandbox, templates):
    fx = make(sandbox, templates)
    before, hashes = tree(fx), data_hashes(fx)
    home = os.path.join(os.path.dirname(fx.head), "home-" + os.path.basename(fx.head))
    code, out, err = run(fx, duration="0.5")
    assert code == 0 and err == ""
    assert data_hashes(fx) == hashes                           # no write reached any data.mdb
    assert tree(fx) == before                                  # no new store, file or directory under the head
    made = sorted(os.path.relpath(os.path.join(r, n), home) for r, ds, fs in os.walk(home) for n in ds + fs)
    assert all(m == "tmp" or m == ".keri" or m.startswith(os.path.join(".keri", "locks")) for m in made), made


def test_p3_a_wrong_passcode_is_authentication_with_no_write(sandbox, templates):
    fx = make(sandbox, templates)
    before = tree(fx)
    code, out, err = run(fx, passcode=WRONG)
    final, = records(out)
    assert code == 4 and err == ""
    check_failure(final, "KEYSTORE_AUTH_FAILED", "auth", 4, sequence=0)
    assert tree(fx) == before
    assert PASSCODE not in out and WRONG not in out
    released(fx)


@pytest.mark.parametrize("case", ["nonempty", "duplicate", "bom", "overflow"])
def test_p5_a_configuration_file_that_is_not_an_empty_object_is_refused(sandbox, templates, case):
    fx = make(sandbox, templates)
    path = target(fx.plan, "cf")
    fd = os.open(path, os.O_WRONLY | os.O_TRUNC)
    os.write(fd, CF_BAD[case])
    os.close(fd)
    before = tree(fx)
    code, out, err = run(fx)
    final, = records(out)
    assert code == 5 and err == ""
    check_failure(final, "INVALID_STATE", "conflict", 5, sequence=0)
    assert tree(fx) == before
    released(fx)


def test_p6_open_peer_connections_see_eof_and_every_port_is_released(sandbox, templates):
    fx = make(sandbox, templates)
    child = Child(fx, duration=None)
    check_ready(json.loads(child.line()), fx)
    peers = [socket.create_connection(("127.0.0.1", fx.tcp), timeout=10),
             socket.create_connection(("127.0.0.1", fx.http), timeout=10)]
    peers[1].sendall(b"GET /oobi/" + fx.aid.encode() + b"/controller HTTP/1.1\r\nHost: x\r\n")   # unfinished
    time.sleep(0.3)
    child.signal(signal.SIGTERM)
    code, out, err = child.finish()
    assert code == 130 and err == ""
    for peer in peers:
        peer.settimeout(10)
        try:
            while peer.recv(65536):
                pass                                           # reaches EOF: the node closed its side
        except ConnectionResetError:
            pass                                               # or reset: closed either way
        peer.close()
    released(fx)


# ---------------------------------------------------------------------------
# T6 / T7 · ready file, no secrets, no stray output
# ---------------------------------------------------------------------------

def test_the_ready_file_is_private_equal_to_the_item_and_removed_at_the_end(sandbox, templates):
    fx = make(sandbox, templates)
    child = Child(fx, "--ready-file", "node-ready.json", duration=None)
    item = json.loads(child.line())
    path = os.path.join(fx.head, "run", "node-ready.json")
    st = os.stat(path)
    assert st.st_mode & 0o777 == 0o600
    with open(path, "rb") as f:
        assert json.loads(f.read()) == item["data"]
    child.signal(signal.SIGTERM)
    code, out, err = child.finish()
    assert code == 130 and not os.path.exists(path)
    released(fx)


def test_no_passcode_reaches_any_output_or_file(sandbox, templates):
    fx = make(sandbox, templates)
    code, out, err = run(fx, "--ready-file", "r.json", duration="0.3")
    assert code == 0 and err == ""
    assert PASSCODE not in out
    for root, _, files in os.walk(fx.head):
        for name in files:
            if name.endswith(".mdb"):
                continue
            with open(os.path.join(root, name), "rb") as f:
                assert PASSCODE.encode() not in f.read(), name
