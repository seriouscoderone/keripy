# -*- encoding: utf-8 -*-
"""
keri.cli.services.node_daemon module

ADR-011 Wave D (P6-ADR011-step-c-and-daemon.md at 22ba121a, "D seam and
process boundary" and "Identity, metadata and cooperative control"; rulings
W-90/Q1a-Q1d): the frozen detached lifecycle seams.

- start_node launches one detached ``kli node run`` from this trusted
  installation with subprocess.Popen(start_new_session=True, close_fds=True)
  and a minimal pass_fds allowlist: the private bootstrap channel, the
  secret pipe and the log pipe's read end. It never forks with live stores,
  never opens a store itself and never retries. The passcode is resolved
  once, written once to the dedicated pipe and never put in argv, the
  environment, a file or the log. Success is an observed, verified and
  committed ready generation, never eventual duration completion.
- node_status and stop_node take only an explicit absolute head directory.
  They create nothing, acquire no installation claim, probe the existing
  node lock shared and nonblocking, verify PID v2 identity tokens and talk
  only to the generation's private control socket. Nothing is ever
  signalled: there is no kill(pid) of any kind.
- run_child is the detached child's side, called only by the installed
  launcher in N/run.py with already-open descriptor numbers. It owns the
  private descriptors, starts the store-free log sink before any store
  opens, reads the parent's begin frame, freezes this process's identity
  tokens, and sets the execution-local child state for one invoke().
- child_context hands N the six read-only fields once (W-90/Q1b).

Private internal module. Every result is a ServiceOutcome with a fixed
(kind, code) pair and observation states only.
"""
import os
import secrets
import socket
import stat
import subprocess
import sys
import threading
import time

from . import node_control, node_coordination, node_custody
from .node_control import ControlError
from .types import ExecutionBudget, Observation, ServiceFailure, ServiceOutcome

# The fixed installed launcher (W-90/Q1a, #4268/#4271), run by the trusted
# interpreter in isolated mode with CH SEC LOG -- and the ordinary run argv.
LAUNCH = "import sys; from keri.cli.commands.node.run import child_main; sys.exit(child_main())"

_BEGIN_WAIT = 10.0           # seconds the child waits for the parent's begin frame
_REAP = 15.0                 # seconds the parent waits for a refused or cancelled child to exit
_CANCEL_WAIT = 1.0           # seconds to deliver the private cancel

_INVALID = ("invalid_input", "INVALID_ARGUMENT")
_NO_CONSENT = ("needs_input", "CONFIRMATION_REQUIRED")
_NO_PASSCODE = ("needs_input", "INPUT_REQUIRED")
_MISSING = ("missing_resource", "KEYSTORE_NOT_FOUND")
# W-90/Q2 (architect #4284, supervisor #4287): a stop whose graph or control
# target is proven missing. Its public template lands with the Join (W-92).
_NOT_RUNNING = ("missing_resource", "NODE_NOT_RUNNING")
_STATE = ("invalid_state", "INVALID_STATE")
_DEADLINE = ("deadline", "OPERATION_TIMEOUT")
_INTERRUPTED = ("interrupted", "INTERRUPTED")
_INTERNAL = ("internal", "INTERNAL_ERROR")

_DETACHED = []               # started children: never collected (and never waited) in this process
_READY_KEYS = frozenset({"schema_version", "kind", "role", "pid", "generation", "aid", "ports", "oobis"})


def _observation(local="unchanged", network="not-started", cleanup="complete", aid=None):
    return Observation(local=local, network=network, cleanup=cleanup, stage="bootstrap", aid=aid, sn=None,
                       said=None)


def _refused(pair, local="unchanged", network="not-started", cleanup="complete"):
    return ServiceOutcome(value=None, failure=ServiceFailure(kind=pair[0], code=pair[1]),
                          observation=_observation(local, network, cleanup))


def _single_thread():
    return threading.current_thread() is threading.main_thread() and threading.active_count() == 1


def _num(value):
    return repr(float(value)) if type(value) is float else str(value)


def _run_argv(address, role, expected_aid, lock_timeout_s, duration_s, ready_name, remaining):
    """The ordinary public ``node run`` argv for the resolved inputs: explicit
    non-secret address options, role, expected AID, consent, noninteractive,
    timing and NDJSON output. No profile, no secret option."""
    args = ["node", "run", "--head-dir", address.head_dir, "--name", address.name, "--base", address.base,
            "--alias", address.alias, "--http", str(address.http_port)]
    args += ["--tcp", str(address.tcp_port)] if address.tcp_port is not None else ["--no-tcp"]
    args += ["--role", role, "--expected-aid", expected_aid, "--yes", "--non-interactive",
             "--startup-timeout", _num(remaining)]
    if lock_timeout_s is not None:
        args += ["--lock-timeout", _num(lock_timeout_s)]
    if duration_s is not None:
        args += ["--duration", _num(duration_s)]
    if ready_name is not None:
        args += ["--ready-file", ready_name]
    return args + ["--output", "ndjson"]


# ---------------------------------------------------------------------------
# start
# ---------------------------------------------------------------------------

def start_node(address, *, role, expected_aid, authorized, budget, lock_timeout_s,
               duration_s, ready_name, passcode, observe):
    """Start one detached node with the same inputs, authority, addressing
    and effects as ``kli node run``, plus process creation, private IPC and
    logging. Returns once a verified ready generation is committed (value:
    the exact ready object) or with the single failure."""
    from . import node_runtime                 # request checks only; this process opens no store
    from .node_planning import NodeAddress
    pair = node_runtime.screen(role, expected_aid, duration_s, ready_name)
    if pair is None and (type(address) is not NodeAddress or type(budget) is not ExecutionBudget
                         or not callable(observe) or not (passcode is None or callable(passcode))
                         or not node_coordination._valid_timeout(lock_timeout_s)
                         or not node_runtime.compatible(address, role)):
        pair = _INVALID
    if pair is not None:
        return _refused(pair)
    if authorized is not True:
        return _refused(_NO_CONSENT)
    if passcode is None:
        return _refused(_NO_PASSCODE)
    if not node_control.fits() or not _single_thread():
        return _refused(_INTERNAL)
    if budget.cancel.requested or observe() is not None:
        return _refused(_INTERRUPTED)
    remaining = budget.deadline - time.monotonic()
    if remaining <= 0:
        return _refused(_DEADLINE)
    if _fenced_root(address.head_dir):
        return _refused(_STATE)                # P8-P §B: no process for a fenced installation
    start = _Start(address, role, expected_aid, budget, observe)
    return start.run(passcode, _run_argv(address, role, expected_aid, lock_timeout_s, duration_s, ready_name,
                                         remaining))


def _fenced_root(head_dir):
    """W-127 · P8-P §B preliminary check, before any passcode read or
    process: True when R/run holds a custody fence (either name, any kind).
    A missing or unsafe R/run is left to the child's own locked refusal.
    The child checks again under rank zero; this check alone never admits."""
    try:
        view = node_coordination.inspect_run(head_dir)
    except node_coordination.RunRefused:
        return False
    try:
        return node_custody.fenced(view.run_fd)
    finally:
        view.close()


class _Start:
    """One start_node invocation after validation and consent."""

    def __init__(self, address, role, expected_aid, budget, observe):
        self.address, self.role, self.expected_aid = address, role, expected_aid
        self.budget, self.observe = budget, observe
        self.nonce = secrets.token_hex(16)
        self.proc = None
        self.channel = None
        self.reader = None

    def interrupted(self):
        return self.budget.cancel.requested or self.observe() is not None

    def run(self, passcode, argv):
        env = node_control.trusted_env()
        value = passcode()                                   # the operator source, resolved exactly once
        secret = bytearray(value.encode("utf-8"))
        del value
        parent = child = None
        sec_r = sec_w = log_r = log_w = None
        failure = None
        try:
            parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
            sec_r, sec_w = os.pipe()
            log_r, log_w = os.pipe()
            ch = child.fileno()
            try:
                self.proc = subprocess.Popen(
                    [sys.executable, "-I", "-c", LAUNCH, str(ch), str(sec_r), str(log_r), "--", *argv],
                    stdin=subprocess.DEVNULL, stdout=log_w, stderr=log_w, pass_fds=(ch, sec_r, log_r),
                    close_fds=True, start_new_session=True, env=env, cwd="/")
            except OSError:
                return _refused(_INTERNAL)
            _DETACHED.append(self.proc)
            child.close()
            child = None
            for fd in (sec_r, log_r, log_w):
                os.close(fd)
            sec_r = log_r = log_w = None
            self.channel, parent = parent, None
            self.channel.setblocking(False)
            self.reader = node_control.LineReader(self.channel.fileno())
            os.set_blocking(sec_w, False)
            try:
                node_control.send_all(self.channel.fileno(), node_control.encode(
                    {"v": 1, "op": "begin", "nonce": self.nonce, "started": self.budget.started,
                     "deadline": self.budget.deadline}), self.budget.deadline, interrupted=self.interrupted)
                node_control.send_all(sec_w, bytes(secret), self.budget.deadline, interrupted=self.interrupted)
            except ControlError as err:
                failure = err.pair
        finally:
            for i in range(len(secret)):
                secret[i] = 0
            for fd in (sec_r, sec_w, log_r, log_w):
                if fd is not None:
                    os.close(fd)
            for sock in (parent, child):
                if sock is not None:
                    sock.close()
        if failure is not None:                              # the secret pipe is closed by now
            return self.abort(failure)
        return self.handoff()

    def frame(self, expect):
        line = self.reader.line(self.budget.deadline, interrupted=self.interrupted)
        return node_control.boot_frame(node_control.parse(line), nonce=self.nonce, expect=expect + ("failure",))

    def handoff(self):
        try:
            frame = self.frame(("ready",))
        except ControlError as err:
            return self.abort(err.pair)
        if frame["op"] == "failure":
            return self.failed(frame)
        ready = frame["ready"]
        try:
            generation = self.verify(ready)
        except ControlError as err:
            return self.abort(err.pair)
        except node_coordination.RunRefused as err:
            return self.abort(err.pair)
        try:
            node_control.send_all(self.channel.fileno(), node_control.encode(
                {"v": 1, "op": "commit", "nonce": self.nonce, "generation": generation}), self.budget.deadline)
        except ControlError as err:
            return self.abort(err.pair)
        try:
            frame = self.frame(("committed",))
        except ControlError:
            self.close()                                    # acknowledged: unknown effects, no kill, no replay
            return _refused(_INTERNAL, "unknown", "unknown", "unknown")
        if frame["op"] == "failure":
            return self.failed(frame)
        if frame["generation"] != generation:
            self.close()
            return _refused(_INTERNAL, "unknown", "unknown", "unknown")
        self.close()
        return ServiceOutcome(value=ready, failure=None,
                              observation=_observation("changed", "started", "complete", aid=self.expected_aid))

    def shape(self, ready):
        """The closed ready shape for the requested role, independent of any
        renderer validation (W-97 P7-M1 S.6, W-118 P7-W1 N.5): exact keys,
        native types, the role's own schema version (witness 1, mailbox 2,
        watcher 3, registrar 4, observer 5), kind, PID, role, AID, ports and
        the one controller URL (none for the registrar or the observer,
        W-135 and W-138 P8-CHO §N)."""
        from .node_runtime import _RESULT_VERSION   # the request's role was screened before launch
        addr, aid = self.address, self.expected_aid
        ports = ready.get("ports")
        oobis = ready.get("oobis")
        http = None if not hasattr(ports, "get") else ports.get("http")
        return (set(ready) == _READY_KEYS
                and type(ready["schema_version"]) is str and ready["schema_version"] == _RESULT_VERSION.get(self.role)
                and ready["kind"] == "keri.node.ready" and ready["role"] == self.role
                and type(ready["pid"]) is int and ready["pid"] == self.proc.pid
                and node_control._hex32(ready["generation"])
                and type(ready["aid"]) is str and ready["aid"] == aid
                and hasattr(ports, "keys") and set(ports.keys()) == {"http", "tcp"}
                and type(http) is int and http == addr.http_port
                and (ports["tcp"] is None if addr.tcp_port is None
                     else type(ports["tcp"]) is int and ports["tcp"] == addr.tcp_port)
                and (type(oobis) is list and oobis == [] if self.role in ("registrar", "observer")  # v4, v5
                     else isinstance(oobis, (list, tuple)) and len(oobis) == 1
                     and oobis[0] == f"http://127.0.0.1:{addr.http_port}/oobi/{aid}/controller"))

    def verify(self, ready):
        """The exact ready object from the same child, matching PID v2
        metadata and OS identity, and a live control answer from the same
        generation. Returns the generation."""
        addr = self.address
        if not hasattr(ready, "keys") or not self.shape(ready):
            raise ControlError(_STATE)
        generation = ready["generation"]
        view = node_coordination.inspect_run(addr.head_dir)
        try:
            if node_custody.fenced(view.run_fd):
                raise ControlError(_STATE)          # P8-P §B: never commit a fenced installation
            record = _v2(view)
            if record is None or record["pid"] != self.proc.pid or record["generation"] != generation \
                    or record["state"] != "ready":
                raise ControlError(_STATE)
            try:
                sock, reply, _status = _live(view, record, self.budget.deadline, self.interrupted)
            except node_control.CwdFault:
                raise
            except ControlError as err:
                raise ControlError(err.pair if err.pair in (_DEADLINE, _INTERRUPTED, node_control.UNSAFE)
                                   else _STATE) from None
            sock.close()
            if reply["state"] != "ready":
                raise ControlError(_STATE)
        finally:
            view.close()
        return generation

    def failed(self, frame):
        """The child's own refusal before commit: its pair and observations."""
        pair = (frame["kind"], frame["code"])
        if pair not in node_coordination._RUN_PAIRS:
            pair = _INTERNAL
        cleanup = frame["cleanup"] if self.reap() else "unknown"
        self.close()
        return _refused(pair, frame["local"], frame["network"], cleanup)

    def abort(self, pair):
        """Before commit: the private cancel, then a bounded wait for the
        child's failure frame and exit. Never a signal, never a retry."""
        obs = None
        if self.channel is not None:
            try:
                node_control.send_all(self.channel.fileno(), node_control.encode(
                    {"v": 1, "op": "cancel", "nonce": self.nonce}), time.monotonic() + _CANCEL_WAIT)
            except ControlError:
                pass
            end = time.monotonic() + _REAP
            while time.monotonic() < end:
                try:
                    line = self.reader.line(end)
                except ControlError:
                    break
                try:
                    frame = node_control.boot_frame(node_control.parse(line), nonce=self.nonce,
                                                    expect=("ready", "committed", "failure"))
                except ControlError:
                    break
                if frame["op"] == "failure":
                    obs = frame
                    break
        reaped = self.reap()
        self.close()
        if obs is None:
            return _refused(pair, "unknown", "unknown", "unknown")
        own = (obs["kind"], obs["code"])
        if pair == _STATE and own in node_coordination._RUN_PAIRS:
            pair = own                       # the child failed on its own while it was being verified
        return _refused(pair, obs["local"], obs["network"], obs["cleanup"] if reaped else "unknown")

    def reap(self):
        if self.proc is None:
            return True
        end = time.monotonic() + _REAP
        while time.monotonic() < end:
            if self.proc.poll() is not None:
                return True
            time.sleep(0.05)
        return False

    def close(self):
        if self.channel is not None:
            self.channel.close()
            self.channel = None


# ---------------------------------------------------------------------------
# status and stop
# ---------------------------------------------------------------------------

def _v2(view):
    """The PID v2 record of a busy node lock, or None."""
    if view.lock != "busy" or not isinstance(view.meta, tuple):
        return None
    record = view.meta[1]
    return record if record["schema_version"] == "2" else None


def _request(op, record):
    return {"op": op, "nonce": secrets.token_hex(16), "pid": record["pid"], "start_time": record["start_time"],
            "boot_id": record["boot_id"], "generation": record["generation"]}


def _live(view, record, deadline, interrupted):
    """Identity tokens equal to the record's, then one status exchange on the
    generation's control socket, then the same record and lock again.
    Returns (connected socket, reply, request); raises ControlError."""
    tokens = node_control.process_tokens(record["pid"], deadline=deadline)
    if tokens != (record["start_time"], record["boot_id"]):
        raise ControlError(_STATE)                        # stale: the recorded process is gone or another
    key = view.meta[0]
    sock = node_control.connect(view.run_fd, record["generation"], deadline=deadline, pid=record["pid"])
    if sock is None:
        raise ControlError(_NOT_RUNNING)
    try:
        request = _request("status", record)
        reply = node_control.exchange(sock, request, deadline=deadline, interrupted=interrupted)
        view.refresh()
        if (view.lock != "busy" or not isinstance(view.meta, tuple) or view.meta[0] != key
                or view.meta[1] != record or not view.unchanged()):
            raise ControlError(_STATE)
        return sock, reply, request
    except BaseException:
        sock.close()
        raise


def _status_value(state, pid=None, generation=None):
    return {"schema_version": "1", "kind": "keri.node.status", "state": state, "pid": pid,
            "generation": generation}


def _prelude(budget, interrupted=None):
    if type(budget) is not ExecutionBudget:
        return _INVALID
    if budget.cancel.requested or (interrupted is not None and interrupted()):
        return _INTERRUPTED
    if time.monotonic() >= budget.deadline:
        return _DEADLINE
    if not node_control.fits() or not _single_thread():
        return _INTERNAL
    return None


def node_status(head_dir, *, budget):
    """The observed state of the node under an explicit absolute head: absent,
    unknown, starting, ready or draining, with a verified PID and generation
    only for the last three. Creates nothing, claims nothing, signals
    nothing."""
    pair = _prelude(budget)
    if pair is not None:
        return _refused(pair)
    try:
        view = node_coordination.inspect_run(head_dir)
    except node_coordination.RunRefused as err:
        return _refused(err.pair)
    try:
        if view.lock == "missing":
            return _quiet(_status_value("absent" if not view.entries else "unknown"))
        if view.lock == "free":
            return _quiet(_status_value("absent"))
        record = _v2(view)
        if record is None:
            return _quiet(_status_value("unknown"))       # busy alone, or a foreground v1 record
        try:
            sock, reply, _status = _live(view, record, budget.deadline, lambda: budget.cancel.requested)
            sock.close()
        except node_control.CwdFault:
            return _refused(_INTERNAL)
        except ControlError as err:
            if err.pair in (_DEADLINE, _INTERRUPTED, node_control.UNSAFE):
                return _refused(err.pair)
            return _quiet(_status_value("unknown"))
        except node_coordination.RunRefused as err:
            return _refused(err.pair)
        return _quiet(_status_value(reply["state"], record["pid"], record["generation"]))
    finally:
        view.close()


def _quiet(value):
    return ServiceOutcome(value=value, failure=None, observation=_observation())


def stop_node(head_dir, *, generation, authorized, budget, observe):
    """Cooperatively stop the running detached node of exactly this
    generation: status, then stop on the same verified channel, then its
    final stopped frame after clean drain and release, then the old holder
    gone or replaced. Never a signal, a forced kill or a restart."""
    if not callable(observe) or not node_control._hex32(generation):
        return _refused(_INVALID)
    pair = _prelude(budget, observe if callable(observe) else None)
    if pair is None and authorized is not True:
        pair = _NO_CONSENT
    if pair is not None:
        return _refused(pair)
    try:
        view = node_coordination.inspect_run(head_dir)
    except node_coordination.RunRefused as err:
        return _refused(_NOT_RUNNING if err.pair == _MISSING else err.pair)

    def interrupted():
        return budget.cancel.requested or observe() is not None

    accepted = False
    try:
        if view.lock in ("missing", "free"):
            return _refused(_NOT_RUNNING)                 # no running graph to stop
        record = _v2(view)
        if record is None or record["generation"] != generation:
            return _refused(_STATE)                       # foreground-only, unverifiable or mismatched
        sock, _reply, _status = _live(view, record, budget.deadline, interrupted)
        try:
            request = _request("stop", record)
            node_control.exchange(sock, request, deadline=budget.deadline, interrupted=interrupted)
            accepted = True
            node_control.await_final(sock, request, deadline=budget.deadline, interrupted=interrupted)
        finally:
            sock.close()
        view.refresh()
        replaced = (view.lock == "busy" and isinstance(view.meta, tuple)
                    and view.meta[1]["generation"] != generation)
        if not (view.lock == "free" or replaced) or not view.unchanged():
            return _refused(_STATE, "changed", "unknown", "unknown")
        return ServiceOutcome(value={"schema_version": "1", "kind": "keri.node.stop", "generation": generation,
                                     "state": "stopped"}, failure=None,
                              observation=_observation("changed", "complete", "complete"))
    except node_control.CwdFault:
        return _refused(_INTERNAL, *(("changed", "unknown", "unknown") if accepted else ()))
    except ControlError as err:
        if accepted:
            pair = err.pair if err.pair in (_DEADLINE, _INTERRUPTED) else _INTERNAL
            return _refused(pair, "changed", "unknown", "unknown")
        return _refused(err.pair)
    except node_coordination.RunRefused as err:
        if accepted:
            return _refused(_INTERNAL, "changed", "unknown", "unknown")
        return _refused(err.pair)
    finally:
        view.close()


# ---------------------------------------------------------------------------
# the detached child
# ---------------------------------------------------------------------------

def child_context():
    """The six read-only fields for N, exactly once inside invoke(): started,
    deadline, nonce, secret_fd (custody passes to N here), publish(ready)
    and observe(). A second call, or a call outside run_child, raises."""
    state = node_control.active()
    if state is None:
        raise RuntimeError("no detached child context")
    return state.view()


def _descriptors(channel, secret_fd, log_read_fd):
    fds = (channel, secret_fd, log_read_fd)
    if any(type(fd) is not int or fd <= 2 for fd in fds) or len(set(fds)) != 3:
        return None
    try:
        sts = [os.fstat(fd) for fd in fds]
    except OSError:
        return None
    if not (stat.S_ISSOCK(sts[0].st_mode) and stat.S_ISFIFO(sts[1].st_mode) and stat.S_ISFIFO(sts[2].st_mode)):
        return None
    if (sts[1].st_dev, sts[1].st_ino) == (sts[2].st_dev, sts[2].st_ino):
        return None                                       # the secret and log pipes may not alias
    return sts


def run_child(channel, secret_fd, log_read_fd, *, invoke):
    """The detached child's bootstrap, called only by the installed launcher.
    Returns invoke()'s exit code, or 1 or 2 when the private transport is
    refused before it."""
    if node_control.active() is not None or not callable(invoke):
        return 1                                          # no reentry
    if _descriptors(channel, secret_fd, log_read_fd) is None:
        return 2
    if not _single_thread():
        return 1
    null = os.open(os.devnull, os.O_RDONLY | os.O_CLOEXEC)
    try:
        os.dup2(null, 0)                                  # fd 0 is /dev/null throughout
    finally:
        os.close(null)
    try:
        sock = socket.socket(fileno=channel)
    except OSError:
        return 2
    if sock.family != socket.AF_UNIX or sock.type != socket.SOCK_STREAM:
        sock.detach()
        return 2
    sock.setblocking(False)
    try:
        sink = node_control.launch_sink(log_read_fd, node_control.trusted_env())
    except OSError:
        sock.close()
        os.close(secret_fd)
        return 1
    finally:
        os.close(log_read_fd)                             # only the sink reads the log pipe now
    try:
        reader = node_control.LineReader(sock.fileno())
        begin = node_control.boot_frame(node_control.parse(reader.line(time.monotonic() + _BEGIN_WAIT)),
                                        nonce=None, expect=("begin",))
        now = time.monotonic()
        if not begin["started"] <= now < begin["deadline"]:
            raise ControlError(_DEADLINE)
        tokens = node_control.process_tokens(os.getpid(), deadline=begin["deadline"])   # before any store
        if tokens is None:
            raise ControlError(_INTERNAL)
    except ControlError:
        sock.close()
        os.close(secret_fd)
        _end(None, sink)
        return 1
    state = node_control.ChildState(sock, nonce=begin["nonce"], started=float(begin["started"]),
                                    deadline=float(begin["deadline"]), secret_fd=secret_fd, tokens=tokens,
                                    sink=sink, reader=reader)
    code = 1
    token = node_control.enter(state)
    try:
        code = invoke()
    except Exception:  # noqa: BLE001 - the child reports a fixed failure, never text
        code = 1
    finally:
        node_control.leave(token)
        if not state.transferred:
            os.close(secret_fd)
        if not state.finished:
            state.fail(None)                              # N refused before or without run_node
        state.close_channel()
        if not _end(state, None):
            code = code or 1
    return code if type(code) is int and 0 <= code <= 255 else 1


def _end(state, sink):
    """End output and observe the sink; False when its custody is uncertain."""
    try:
        if state is not None:
            state.end_output()
        else:
            for stream in (sys.stdout, sys.stderr):
                try:
                    stream.flush()
                except (OSError, ValueError):
                    pass
            null = os.open(os.devnull, os.O_WRONLY | os.O_CLOEXEC)
            try:
                os.dup2(null, 1)
                os.dup2(null, 2)
            finally:
                os.close(null)
            sink.finish()
        return True
    except ControlError:
        return False
