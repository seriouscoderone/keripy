# -*- encoding: utf-8 -*-
"""
tests.cli.services.test_node_control module

W-90 (ADR-011 Wave D): the store-free pieces in node_control. OS identity
tokens, the strict private frames, the scoped working directory for the
relative control socket name (W-90/Q1d: long heads, cwd identity on success
and errors, collision, replacement, interrupted connect and restore faults
in an isolated subprocess), the control server, and the bounded log sink.
"""
import json
import os
import resource
import secrets
import socket
import stat
import struct
import subprocess
import sys
import threading
import time

import pytest

from keri.cli.services import node_control as nc

HEX = "0123456789abcdef" * 2


def deadline(seconds=5.0):
    return time.monotonic() + seconds


# ---------------------------------------------------------------- identity tokens

def test_a_live_process_has_stable_bounded_tokens():
    first = nc.process_tokens(os.getpid(), deadline=deadline())
    assert first == nc.process_tokens(os.getpid(), deadline=deadline())
    assert all(nc.check_token(t) for t in first)


def test_a_zombie_or_absent_process_has_no_identity():
    proc = subprocess.Popen(["/usr/bin/true"])
    end = deadline()
    while time.monotonic() < end:                         # exited but not yet reaped: a zombie
        if nc.process_tokens(proc.pid, deadline=deadline()) is None:
            break
        time.sleep(0.02)
    assert nc.process_tokens(proc.pid, deadline=deadline()) is None
    proc.wait()
    assert nc.process_tokens(proc.pid, deadline=deadline()) is None
    with pytest.raises(nc.ControlError):
        nc.process_tokens(0, deadline=deadline())
    with pytest.raises(nc.ControlError) as err:
        nc.process_tokens(os.getpid(), deadline=time.monotonic() - 1)
    assert err.value.pair == nc.DEADLINE


@pytest.mark.parametrize("value, ok", [("a", True), ("a b", True), ("x" * 128, True), ("", False), (" a", False),
                                       ("a ", False), ("x" * 129, False), ("a\nb", False), ("é", False), (7, False)])
def test_token_shape(value, ok):
    assert nc.check_token(value) is ok


@pytest.mark.skipif(sys.platform != "darwin", reason="Darwin helpers")
def test_darwin_helper_answers_are_strict(monkeypatch):
    answers = {}

    def helper(argv, _deadline):
        return answers[argv[0]]
    monkeypatch.setattr(nc, "_helper", helper)
    answers.update({nc._PS: "Ss   Wed Dec 23 20:00:43 2026\n", nc._SYSCTL: "{ sec = 1 }  x\n"})
    assert nc.process_tokens(5, deadline=deadline()) == ("Wed Dec 23 20:00:43 2026", "{ sec = 1 } x")
    answers[nc._PS] = "Z  Wed Dec 23 20:00:43 2026\n"
    assert nc.process_tokens(5, deadline=deadline()) is None
    answers[nc._PS] = None
    assert nc.process_tokens(5, deadline=deadline()) is None
    for bad in ("Ss a\nSs b\n", "Ss\n"):
        answers[nc._PS] = bad
        with pytest.raises(nc.ControlError):
            nc.process_tokens(5, deadline=deadline())
    answers.update({nc._PS: "Ss x\n", nc._SYSCTL: None})
    with pytest.raises(nc.ControlError):
        nc.process_tokens(5, deadline=deadline())


# ---------------------------------------------------------------- frames

@pytest.mark.parametrize("line", [b'{"a":1}', b'{"a":1}\n\n', b'{"a":1,"a":2}\n', b'[1]\n', b'{"a":NaN}\n',
                                  b'{"a":Infinity}\n', b'\xff\n', b'{"a":1}\n' + b" " * 4096, b"x" * 4097])
def test_parse_refuses_anything_but_one_strict_object_line(line):
    with pytest.raises(nc.ControlError):
        nc.parse(line)


def test_encode_is_canonical_bounded_ascii():
    assert nc.encode({"b": 1, "a": "é"}) == b'{"a":"\\u00e9","b":1}\n'
    with pytest.raises(nc.ControlError):
        nc.encode({"a": "x" * 5000})
    with pytest.raises(nc.ControlError):
        nc.encode({"a": float("nan")})


def boot(op, **kw):
    return {"v": 1, "op": op, "nonce": HEX, **kw}


def test_bootstrap_frames_are_closed_per_op():
    ok = [boot("begin", started=1.0, deadline=2.0), boot("ready", ready={}), boot("commit", generation=HEX),
          boot("committed", generation=HEX), boot("cancel"),
          boot("failure", kind="busy", code="KEYSTORE_BUSY", local="changed", network="not-started",
               cleanup="complete")]
    for frame in ok:
        assert nc.boot_frame(frame, nonce=HEX, expect=(frame["op"],)) is frame
    bad = [
        ({**ok[0], "extra": 1}, ("begin",)),
        (boot("begin", started=2.0, deadline=1.0), ("begin",)),
        (boot("begin", started=True, deadline=2.0), ("begin",)),
        ({**ok[2], "nonce": "f" * 32}, ("commit",)),
        ({**ok[2], "v": 2}, ("commit",)),
        ({**ok[2], "v": True}, ("commit",)),
        (boot("commit", generation=HEX.upper()), ("commit",)),
        (ok[4], ("commit",)),
        ({**ok[5], "code": "lower"}, ("failure",)),
        ({**ok[5], "local": "gone"}, ("failure",)),
        (boot("ready", ready=[]), ("ready",)),
        ({"op": "cancel", "nonce": HEX}, ("cancel",)),
    ]
    for frame, expect in bad:
        with pytest.raises(nc.ControlError):
            nc.boot_frame(frame, nonce=HEX, expect=expect)


def control(op="status", **kw):
    return {"op": op, "nonce": HEX, "pid": 5, "start_time": "s", "boot_id": "b", "generation": HEX, **kw}


def test_control_requests_and_replies_echo_every_field():
    req = nc.control_request(control())
    assert nc.control_reply({**req, "state": "ready"}, req)
    assert nc.control_reply({**control("stop"), "state": "stopped"}, control("stop"))
    for bad in (control(op="kill"), control(pid=True), control(pid=0), control(generation="x"), {**control(), "x": 1}):
        with pytest.raises(nc.ControlError):
            nc.control_request(bad)
    for reply in ({**req, "state": "stopped"}, {**req, "state": "ready", "pid": 6}, {**req, "nonce": "f" * 32,
                  "state": "ready"}, {**req, "state": "absent"}, dict(req)):
        with pytest.raises(nc.ControlError):
            nc.control_reply(reply, req)


def test_line_reader_queues_frames_and_refuses_overlong_partials():
    a, b = socket.socketpair()
    a.setblocking(False)
    reader = nc.LineReader(a.fileno())
    b.sendall(b'{"x":1}\n{"y":2}\n{"z"')
    assert reader.line(deadline()) == b'{"x":1}\n' and reader.take() == b'{"y":2}\n' and reader.take() is None
    b.sendall(b"x" * nc.FRAME_MAX)
    with pytest.raises(nc.ControlError):
        reader.poll()
    b.close()
    other = nc.LineReader(a.fileno())
    other.poll()
    assert other.eof
    with pytest.raises(nc.ControlError):
        other.line(deadline())
    a.close()


# ---------------------------------------------------------------- the scoped working directory

@pytest.fixture
def run(tmp_path):
    """A private 0700 run directory under a head too long for an absolute
    sun_path, and its descriptor."""
    head = tmp_path / ("h" * 140)
    path = head / "run"
    path.mkdir(parents=True)
    os.chmod(head, 0o700)
    os.chmod(path, 0o700)
    assert len(str(path / ("ctl-" + HEX)).encode()) > 104
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    yield path, fd
    os.close(fd)


def test_at_dir_restores_the_working_directory_after_success_and_errors(run):
    path, fd = run
    here = os.stat(".")
    seen = []
    assert nc.at_dir(fd, lambda: seen.append(os.stat(".").st_ino) or 7) == 7
    assert seen == [os.fstat(fd).st_ino]
    with pytest.raises(ZeroDivisionError):
        nc.at_dir(fd, lambda: 1 / 0)
    assert (os.stat(".").st_dev, os.stat(".").st_ino) == (here.st_dev, here.st_ino)


def test_at_dir_refuses_off_the_main_thread_or_with_other_threads(run):
    _path, fd = run
    caught = []
    t = threading.Thread(target=lambda: caught.append(_raises(lambda: nc.at_dir(fd, lambda: None))))
    t.start()
    t.join()
    assert caught == [nc.INTERNAL]
    stop = threading.Event()
    other = threading.Thread(target=stop.wait)
    other.start()
    try:
        assert _raises(lambda: nc.at_dir(fd, lambda: None)) == nc.INTERNAL
    finally:
        stop.set()
        other.join()


def _raises(call):
    try:
        call()
    except nc.ControlError as err:
        return err.pair
    return None


ISOLATED = r'''
import errno, json, os, socket, sys
from keri.cli.services import node_control as nc
case, path = sys.argv[1], sys.argv[2]
fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
home = os.stat(".")
out = {}
if case == "restore":
    real = os.fchdir
    calls = []
    def flaky(target):
        calls.append(target)
        if len(calls) == 2:
            raise OSError(errno.EIO, "injected")
        return real(target)
    os.fchdir = flaky
    try:
        nc.at_dir(fd, lambda: None)
    except nc.CwdFault as err:
        out["fault"] = list(err.pair)
elif case == "moved":
    real = os.fchdir
    calls = []
    def wrong(target):
        calls.append(target)
        return real(fd if len(calls) == 2 else target)
    os.fchdir = wrong
    try:
        nc.at_dir(fd, lambda: None)
    except nc.CwdFault as err:
        out["fault"] = list(err.pair)
elif case == "interrupted":
    def connect_ex(self, name):
        raise KeyboardInterrupt
    socket.socket.connect_ex = connect_ex
    sock, key = nc.bind_control(fd, "a" * 32)
    try:
        nc.connect(fd, "a" * 32, deadline=__import__("time").monotonic() + 2)
    except KeyboardInterrupt:
        out["interrupted"] = True
    sock.close()
now = os.stat(".")
out["cwd_same"] = (now.st_dev, now.st_ino) == (home.st_dev, home.st_ino)
print(json.dumps(out))
'''


@pytest.mark.parametrize("case, expect", [("restore", {"fault": ["internal", "INTERNAL_ERROR"]}),
                                          ("moved", {"fault": ["internal", "INTERNAL_ERROR"]}),
                                          ("interrupted", {"interrupted": True, "cwd_same": True})])
def test_scoped_cwd_faults_in_an_isolated_process(run, case, expect):
    path, _fd = run
    proc = subprocess.run([sys.executable, "-I", "-c", ISOLATED, case, str(path)], capture_output=True,
                          env=nc.trusted_env(), cwd="/", timeout=60)
    assert proc.returncode == 0, proc.stderr[-1500:]
    out = json.loads(proc.stdout)
    for key, value in expect.items():
        assert out[key] == value


# ---------------------------------------------------------------- the control socket

def test_bind_uses_the_relative_name_under_a_long_head_with_a_private_socket(run):
    path, fd = run
    here = os.getcwd()
    sock, key = nc.bind_control(fd, HEX)
    try:
        st = os.stat(path / ("ctl-" + HEX), follow_symlinks=False)
        assert stat.S_ISSOCK(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o600 and (st.st_dev, st.st_ino) == key
        assert os.getcwd() == here
        client = nc.connect(fd, HEX, deadline=deadline(), pid=os.getpid())
        assert client is not None and os.getcwd() == here
        client.close()
    finally:
        sock.close()
        assert nc._unlink_own(fd, "ctl-" + HEX, key)


@pytest.mark.parametrize("kind", ["file", "symlink", "socket"])
def test_bind_never_reuses_or_removes_a_present_entry(run, kind):
    path, fd = run
    target = path / ("ctl-" + HEX)
    if kind == "file":
        target.write_bytes(b"")
    elif kind == "symlink":
        os.symlink("/tmp", target)
    else:
        sock, _ = nc.bind_control(fd, HEX)
        sock.close()
    before = os.lstat(target)
    assert _raises(lambda: nc.bind_control(fd, HEX)) == nc.STATE
    assert os.lstat(target).st_ino == before.st_ino


def test_bind_refuses_a_run_directory_that_is_not_private(run):
    path, fd = run
    os.chmod(path, 0o750)
    assert _raises(lambda: nc.bind_control(fd, HEX)) == nc.UNSAFE
    assert not os.path.lexists(path / ("ctl-" + HEX))


def test_connect_without_a_socket_or_listener_has_no_target(run):
    path, fd = run
    assert nc.connect(fd, HEX, deadline=deadline()) is None
    sock, _key = nc.bind_control(fd, HEX)
    sock.close()                                              # a stale socket entry with no listener
    assert nc.connect(fd, HEX, deadline=deadline()) is None
    (path / ("ctl-" + HEX)).chmod(0o644)
    assert _raises(lambda: nc.connect(fd, HEX, deadline=deadline())) == nc.UNSAFE


def test_a_socket_replaced_across_connect_is_refused(run, monkeypatch):
    path, fd = run
    sock, key = nc.bind_control(fd, HEX)
    real = nc._socket_identity
    calls = []

    def identity(dir_fd, name):
        calls.append(1)
        return real(dir_fd, name) if len(calls) == 1 else (key[0], key[1] + 1)
    monkeypatch.setattr(nc, "_socket_identity", identity)
    assert _raises(lambda: nc.connect(fd, HEX, deadline=deadline())) == nc.STATE
    sock.close()


def test_connect_checks_the_server_pid(run):
    _path, fd = run
    sock, _key = nc.bind_control(fd, HEX)
    try:
        assert _raises(lambda: nc.connect(fd, HEX, deadline=deadline(), pid=os.getpid() + 100000)) == nc.STATE
    finally:
        sock.close()


IDENT = {"pid": 5, "start_time": "s", "boot_id": "b", "generation": HEX}


@pytest.fixture
def server(run):
    _path, fd = run
    stops = []
    srv = nc.ControlServer(fd, HEX, IDENT, state=lambda: "ready", on_stop=lambda: stops.append(1))
    srv.open()
    yield srv, fd, stops
    srv.close()


def serve(srv, rounds=20):
    for _ in range(rounds):
        srv.service()
        time.sleep(0.005)


def ask(srv, fd, request, client=None):
    client = client or nc.connect(fd, HEX, deadline=deadline())
    nc.send_all(client.fileno(), nc.encode(request), deadline())
    serve(srv)
    return client


def test_server_answers_status_then_one_stop_on_the_same_connection(server):
    srv, fd, stops = server
    status = control(**IDENT)
    client = ask(srv, fd, status)
    assert nc.control_reply(nc.parse(nc._reader(client).line(deadline())), status)["state"] == "ready"
    stop = {**status, "op": "stop", "nonce": "f" * 32}
    ask(srv, fd, stop, client)
    assert nc.control_reply(nc.parse(nc._reader(client).line(deadline())), stop)["state"] == "draining"
    assert stops == [1] and len(srv.stoppers) == 1 and client.fileno() != -1
    srv.close_intake()
    srv.stopped()
    assert nc.await_final(client, stop, deadline=deadline())["state"] == "stopped"
    client.close()


def test_server_drops_mismatched_or_malformed_requests_without_a_reply(server):
    srv, fd, stops = server
    for request in (control(**{**IDENT, "pid": 6}), control(**{**IDENT, "generation": "f" * 32}),
                    control(**{**IDENT, "start_time": "other"})):
        client = ask(srv, fd, request)
        with pytest.raises(nc.ControlError):
            nc._reader(client).line(deadline(0.3))
        client.close()
    client = nc.connect(fd, HEX, deadline=deadline())
    client.sendall(b'{"op":"stop"}\n')
    serve(srv)
    with pytest.raises(nc.ControlError):
        nc._reader(client).line(deadline(0.3))
    assert stops == [] and srv.clients == {}


def test_abandoned_stoppers_see_eof_never_stopped(server):
    srv, fd, _stops = server
    stop = control("stop", **IDENT)
    client = ask(srv, fd, stop)
    nc._reader(client).line(deadline())
    srv.close_intake()
    srv.abandon()
    with pytest.raises(nc.ControlError):
        nc.await_final(client, stop, deadline=deadline(1))
    client.close()


def test_server_bounds_clients_and_expires_idle_ones(server, monkeypatch):
    srv, fd, _stops = server
    clients = [nc.connect(fd, HEX, deadline=deadline()) for _ in range(nc.MAX_CLIENTS + 2)]
    clients = [c for c in clients if c is not None]              # beyond the backlog: refused, no target
    assert len(clients) >= nc.MAX_CLIENTS
    serve(srv, 3)
    assert len(srv.clients) == nc.MAX_CLIENTS
    monkeypatch.setattr(nc, "_IDLE", 0.0)
    serve(srv, 3)
    assert len(srv.clients) <= nc.MAX_CLIENTS
    for client in clients:
        client.close()


def test_close_intake_unlinks_only_its_own_inode(server):
    srv, fd, _stops = server
    name = "ctl-" + HEX
    os.unlink(name, dir_fd=fd)
    other, _ = nc.bind_control(fd, HEX)                       # replaced by someone else's socket
    try:
        assert _raises(srv.close_intake) == nc.STATE
        assert os.path.lexists(os.path.join("/dev/fd", str(fd)))
        assert stat.S_ISSOCK(os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode)
    finally:
        other.close()
        os.unlink(name, dir_fd=fd)


def test_control_fds_cover_the_listener_and_every_client(server):
    srv, fd, _stops = server
    client = nc.connect(fd, HEX, deadline=deadline())
    serve(srv, 3)
    fds = srv.fds()
    assert srv.sock.fileno() in fds and srv.dir_fd in fds and len(fds) == 3
    client.close()


# ---------------------------------------------------------------- node.log and the sink

def test_open_log_creates_private_or_accepts_only_a_private_existing_file(run):
    path, fd = run
    log, key = nc.open_log(fd)
    os.close(log)
    st = os.stat(path / "node.log")
    assert stat.S_IMODE(st.st_mode) == 0o600 and (st.st_dev, st.st_ino) == key and nc.log_still(fd, key)
    log, again = nc.open_log(fd)
    os.close(log)
    assert again == key
    os.chmod(path / "node.log", 0o644)
    assert _raises(lambda: nc.open_log(fd)) == nc.UNSAFE
    os.chmod(path / "node.log", 0o600)
    os.link(path / "node.log", path / "alias")
    assert _raises(lambda: nc.open_log(fd)) == nc.UNSAFE
    os.unlink(path / "alias")
    os.unlink(path / "node.log")
    os.symlink(path / "elsewhere", path / "node.log")
    assert _raises(lambda: nc.open_log(fd)) == nc.UNSAFE
    assert not os.path.exists(path / "elsewhere")
    assert not nc.log_still(fd, key)


def sink_run(fd, *, bind=True, chunks=(b"one\n", b"two\n"), env=None):
    r, w = os.pipe()
    sink = nc.launch_sink(r, env or nc.trusted_env())
    os.close(r)
    if bind:
        log, key = nc.open_log(fd)
        sink.bind(log)
        os.close(log)
    for chunk in chunks:
        os.write(w, chunk)
    os.close(w)
    return sink


def records(path):
    with open(path / "node.log", "rb") as f:
        data = f.read()
    return data, [json.loads(line) for line in data.splitlines()]


def test_the_sink_logs_only_fixed_classes_and_counts(run):
    path, fd = run
    sink = sink_run(fd, chunks=(b"PASSCODE=hunter2 line\n", b"x" * 70000, b"\nlast\n"))
    sink.finish()
    data, recs = records(path)
    assert b"hunter2" not in data and b"PASSCODE" not in data and b"xxxx" not in data
    assert [r["event"] for r in recs][0] == "open" and recs[-1]["event"] == "eof"
    assert recs[-1]["bytes"] == 22 + 70000 + 6 and recs[-1]["lines"] == 3 and recs[-1]["dropped"] == 0
    assert all(set(r) <= {"v", "t", "event", "bytes", "lines", "dropped"} for r in recs)


def test_an_unbound_sink_drains_to_eof_and_writes_nothing(run):
    path, fd = run
    sink = sink_run(fd, bind=False)
    sink.finish()
    assert not os.path.exists(path / "node.log")


def test_the_sink_saturates_at_the_cap_and_keeps_draining(run):
    path, fd = run
    with open(path / "node.log", "wb") as f:
        f.write(b"#" * (nc.LOG_MAX - 200) + b"\n")
    os.chmod(path / "node.log", 0o600)
    sink = sink_run(fd, chunks=[b"y\n" * 40000] * 4)
    sink.finish()
    data = (path / "node.log").read_bytes()
    assert len(data) <= nc.LOG_MAX and b'"event":"saturated"' in data


def test_the_sink_refuses_a_second_descriptor_or_a_non_append_one(run):
    path, fd = run
    r, w = os.pipe()
    sink = nc.launch_sink(r, nc.trusted_env())
    os.close(r)
    log, _ = nc.open_log(fd)
    sink.channel.sendmsg([b"L"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", log))])
    sink.channel.sendmsg([b"L"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", log))])
    os.close(log)
    os.close(w)
    assert sink.proc.wait(timeout=10) == 4
    sink.channel.close()
    r, w = os.pipe()
    sink = nc.launch_sink(r, nc.trusted_env())
    os.close(r)
    plain = os.open(path / "node.log", os.O_WRONLY)
    sink.bind(plain)
    os.close(plain)
    os.close(w)
    with pytest.raises(nc.ControlError):
        sink.finish()


FULL_DISK = r'''
import os, resource, sys
from keri.cli.services import node_control as nc
fd = os.open(sys.argv[1], os.O_RDONLY | os.O_DIRECTORY)
resource.setrlimit(resource.RLIMIT_FSIZE, (64, resource.RLIM_INFINITY))   # inherited by the sink
r, w = os.pipe()
sink = nc.launch_sink(r, nc.trusted_env())
os.close(r)
log, _ = nc.open_log(fd)
sink.bind(log)
os.close(log)
os.write(w, b"z\n" * 10000)
os.close(w)
try:
    sink.finish()
    print("clean")
except nc.ControlError:
    print("failed", sink.proc.returncode)
'''


def test_a_log_write_failure_is_uncertain_custody(run):
    path, _fd = run
    proc = subprocess.run([sys.executable, "-I", "-c", FULL_DISK, str(path)], capture_output=True,
                          env=nc.trusted_env(), cwd="/", timeout=60)
    assert proc.stdout.split() == [b"failed", b"3"], proc.stderr[-1500:]
    assert (path / "node.log").stat().st_size <= 64


def test_the_sink_exits_at_eof_when_its_writer_dies(run):
    path, fd = run
    r, w = os.pipe()
    sink = nc.launch_sink(r, nc.trusted_env())
    os.close(r)
    writer = subprocess.Popen([sys.executable, "-I", "-c", "import os,sys; os.write(1, b'a\\n'); os._exit(9)"],
                              stdout=w, env=nc.trusted_env())
    os.close(w)
    assert writer.wait(timeout=10) == 9
    sink.finish()                                              # EOF and a clean exit


def test_trusted_env_carries_only_the_installation_selection_and_libsodium(monkeypatch):
    monkeypatch.setenv("KLI_PASSCODE", "nope")
    monkeypatch.setenv("PYTHONPATH", "/evil")
    monkeypatch.setenv("LD_PRELOAD", "/evil.so")
    monkeypatch.setenv("DYLD_INSERT_LIBRARIES", "/evil.dylib")
    env = nc.trusted_env()
    assert set(env) <= {"PATH", "LANG", "HOME", "TMPDIR", "DYLD_FALLBACK_LIBRARY_PATH", "LD_LIBRARY_PATH"}
    assert env["PATH"] == "/usr/bin:/bin" and env.get("HOME") == os.environ.get("HOME")
    folder = env.get("DYLD_FALLBACK_LIBRARY_PATH") or env.get("LD_LIBRARY_PATH")
    if folder is not None:
        st = os.stat(folder)
        assert not st.st_mode & (stat.S_IWGRP | stat.S_IWOTH) and st.st_uid in (0, os.geteuid())
        assert folder != os.environ.get("DYLD_FALLBACK_LIBRARY_PATH")    # reconstructed, not copied
    assert nc.trusted_env({"HOME": "relative", "TMPDIR": "/t"}).get("HOME") is None


def test_the_child_view_is_read_only_and_taken_once():
    a, b = socket.socketpair()
    state = nc.ChildState(a, nonce=HEX, started=1.0, deadline=2.0, secret_fd=9, tokens=("s", "b"), sink=None)
    view = state.view()
    assert (view.started, view.deadline, view.nonce, view.secret_fd) == (1.0, 2.0, HEX, 9)
    with pytest.raises(AttributeError):
        view.started = 3
    with pytest.raises(RuntimeError):
        state.view()
    assert view.observe() is False
    state.stop()
    assert view.observe() is True
    a.close()
    b.close()


def test_before_commit_the_bootstrap_channel_cancels_on_a_cancel_frame_or_on_losing_the_parent():
    for how in ("cancel", "eof", "garbage"):
        a, b = socket.socketpair()
        a.setblocking(False)
        state = nc.ChildState(a, nonce=HEX, started=1.0, deadline=2.0, secret_fd=9, tokens=("s", "b"), sink=None)
        view = state.view()
        assert state.serve() is True and state.cancelled is False and view.observe() is False
        b.sendall(nc.encode({"v": 1, "op": "commit", "nonce": HEX, "generation": HEX}))
        assert state.serve() is True and state.commit_requested() == HEX and state.cancelled is False
        if how == "cancel":
            b.sendall(nc.encode({"v": 1, "op": "cancel", "nonce": HEX}))
        elif how == "eof":
            b.close()                                        # the parent is gone before commit
        else:
            b.sendall(b'{"v":1,"op":"stop"}\n')
        state.serve()
        assert state.cancelled is True and view.observe() is True, how
        a.close()
        if how != "eof":
            b.close()


def test_after_commit_the_bootstrap_channel_is_no_longer_read():
    a, b = socket.socketpair()
    a.setblocking(False)
    state = nc.ChildState(a, nonce=HEX, started=1.0, deadline=2.0, secret_fd=9, tokens=("s", "b"), sink=None)
    state.committed = True
    b.close()                                                # the parent exiting after commit is normal
    state.serve()
    assert state.cancelled is False
    a.close()
