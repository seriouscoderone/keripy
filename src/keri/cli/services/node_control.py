# -*- encoding: utf-8 -*-
"""
keri.cli.services.node_control module

ADR-011 Wave D (P6-ADR011-step-c-and-daemon.md at 22ba121a, "D seam and
process boundary", "Identity, metadata and cooperative control" and "Log and
output proposals"; rulings W-90/Q1a-Q1d): the store-free pieces a detached
node and its controllers share.

- OS identity tokens for PID v2 (start_time, boot_id): a bounded /proc read
  on Linux, fixed absolute /bin/ps and /usr/sbin/sysctl in the C locale and
  UTC on Darwin. Never an elapsed-time token, a PID-only check or a signal.
- The private frame codec: one UTF-8 JSON object per line, 4096 bytes with
  the newline, closed key sets, no duplicates and no nonfinite numbers, for
  the version-1 bootstrap exchange and for control.
- The private control socket R/run/ctl-<generation>, bound and connected by
  its relative 36-byte name after a scoped fchdir to the verified run
  directory descriptor (Darwin's sun_path cannot hold most absolute heads).
  The working directory is restored from a saved descriptor before any
  polling or callback; a failed restore is fatal.
- The bounded store-free log sink: a separate process from this
  installation that drains the detached child's stdout/stderr pipe into
  counters and appends only fixed event classes and counts, at most 1 MiB
  in total, to the checked R/run/node.log descriptor it receives over a
  private descriptor channel.
- The child state: the one execution-local context run_child sets for the
  detached child's runtime hooks.

Private internal module. Importing it opens nothing and starts nothing. It
never signals a process, never opens a store, and never writes raw child
bytes, peer content, tracebacks or secrets anywhere.
"""
import contextvars
import errno
import fcntl
import json
import math
import os
import re
import select
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
import weakref
from collections import deque

FRAME_MAX = 4096
TOKEN_MAX = 128
LOG_MAX = 1 << 20                     # node.log total, under the single writer
_LOG_RESERVE = 256                    # kept for the saturation record
_LOG_EVERY = 1.0                      # seconds between output count records
_LOG = "node.log"
HEX32 = re.compile(r"[0-9a-f]{32}")
_TOKEN = re.compile(r"[\x21-\x7e](?:[\x20-\x7e]{0,126}[\x21-\x7e])?")
_HELPER_OUT_MAX = 4096
_PS = "/bin/ps"
_SYSCTL = "/usr/sbin/sysctl"
_PROC = "/proc"
_SUN_PATH = 104 if sys.platform == "darwin" else 108      # bytes, with the terminating NUL
CONTROL_NAME_LEN = 36                 # "ctl-" + 32 lowercase hex digits
MAX_CLIENTS = 4
_IDLE = 5.0                           # seconds a control client may stay silent
_PER_CONNECTION = 2                   # a status, then at most one stop
_SINK_WAIT = 10.0                     # seconds to observe the sink's exit after output ends

SINK_LAUNCH = ("import sys; from keri.cli.services.node_control import sink_main; "
               "sys.exit(sink_main(sys.argv[1:]))")

STATES = ("starting", "ready", "draining")

STATE = ("invalid_state", "INVALID_STATE")
INTERNAL = ("internal", "INTERNAL_ERROR")
DEADLINE = ("deadline", "OPERATION_TIMEOUT")
UNSAFE = ("authentication", "INVALID_PERMISSIONS")
INTERRUPTED = ("interrupted", "INTERRUPTED")

_FAILURE_LOCAL = ("unchanged", "changed", "unknown")
_FAILURE_NETWORK = ("not-started", "started", "complete", "unknown")
_FAILURE_CLEANUP = ("complete", "failed", "unknown")
_PAIR = re.compile(r"[a-z_]{1,32}")
_CODE = re.compile(r"[A-Z][A-Z0-9_]{0,63}")


class ControlError(Exception):
    """A typed, sanitized refusal: .pair is a fixed (kind, code) pair."""

    def __init__(self, pair):
        super().__init__(pair[1])
        self.pair = pair


class CwdFault(ControlError):
    """The working directory could not be restored: fatal, never success."""

    def __init__(self):
        super().__init__(INTERNAL)


# ---------------------------------------------------------------------------
# OS identity tokens
# ---------------------------------------------------------------------------

def check_token(value):
    """A nonempty bounded opaque ASCII token: 1-128 printable characters with
    no surrounding whitespace."""
    return isinstance(value, str) and len(value) <= TOKEN_MAX and _TOKEN.fullmatch(value) is not None


def _remaining(deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise ControlError(DEADLINE)
    return left


def _helper(argv, deadline):
    """One fixed absolute helper in the C locale and UTC with bounded output
    and the remaining deadline; None when it exits nonzero."""
    env = {"LC_ALL": "C", "LANG": "C", "TZ": "UTC", "PATH": "/usr/bin:/bin"}
    try:
        proc = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              env=env, close_fds=True, timeout=_remaining(deadline), cwd="/", check=False)
    except subprocess.TimeoutExpired:
        raise ControlError(DEADLINE) from None
    except OSError:
        raise ControlError(INTERNAL) from None
    if proc.returncode != 0:
        return None
    if len(proc.stdout) > _HELPER_OUT_MAX:
        raise ControlError(INTERNAL)
    try:
        return proc.stdout.decode("ascii")
    except UnicodeDecodeError:
        raise ControlError(INTERNAL) from None


def _read_bounded(path, limit=_HELPER_OUT_MAX):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    except OSError:
        raise ControlError(INTERNAL) from None
    try:
        data = os.read(fd, limit + 1)
    finally:
        os.close(fd)
    if len(data) > limit:
        raise ControlError(INTERNAL)
    return data


def _linux_tokens(pid):
    raw = _read_bounded(f"{_PROC}/{pid}/stat")
    if raw is None:
        return None
    text = raw.decode("ascii", "replace")
    end = text.rfind(")")
    fields = text[end + 2:].split() if end >= 0 else []
    if len(fields) < 20:
        raise ControlError(INTERNAL)                 # malformed record
    if fields[0] in ("Z", "X", "x"):
        return None                                  # dead or zombie
    boot = _read_bounded(f"{_PROC}/sys/kernel/random/boot_id")
    if boot is None:
        raise ControlError(INTERNAL)
    return fields[19], boot.decode("ascii", "replace").strip()     # field 22 counted from the pid


def _darwin_tokens(pid, deadline):
    out = _helper([_PS, "-p", str(pid), "-o", "stat=,lstart="], deadline)
    if out is None:
        return None
    lines = [line for line in out.splitlines() if line.strip()]
    if len(lines) != 1:
        raise ControlError(INTERNAL)                 # ambiguous
    parts = lines[0].strip().split(None, 1)
    if len(parts) != 2:
        raise ControlError(INTERNAL)
    if parts[0].startswith("Z"):
        return None                                  # a zombie has no live identity
    boot = _helper([_SYSCTL, "-n", "kern.boottime"], deadline)
    if boot is None:
        raise ControlError(INTERNAL)
    return " ".join(parts[1].split()), " ".join(boot.split())


def process_tokens(pid, *, deadline):
    """(start_time, boot_id) of a live process, or None when it is absent,
    dead or a zombie. Ambiguous or malformed answers raise ControlError."""
    if type(pid) is not int or pid <= 0:
        raise ControlError(STATE)
    _remaining(deadline)
    if sys.platform.startswith("linux"):
        tokens = _linux_tokens(pid)
    elif sys.platform == "darwin":
        tokens = _darwin_tokens(pid, deadline)
    else:
        raise ControlError(("invalid_input", "UNSUPPORTED_CAPABILITY"))
    if tokens is None:
        return None
    if not (check_token(tokens[0]) and check_token(tokens[1])):
        raise ControlError(INTERNAL)
    return tokens


# ---------------------------------------------------------------------------
# Frames
# ---------------------------------------------------------------------------

_BOOT = {
    "begin": ("started", "deadline"),
    "ready": ("ready",),
    "commit": ("generation",),
    "committed": ("generation",),
    "cancel": (),
    "failure": ("kind", "code", "local", "network", "cleanup"),
}
_CONTROL = ("nonce", "pid", "start_time", "boot_id", "generation")


def _no_duplicates(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate")
        out[key] = value
    return out


def _no_constant(name):
    raise ValueError(name)


def encode(frame):
    """One frame line: canonical ASCII JSON plus the newline, at most 4096 bytes."""
    try:
        data = (json.dumps(frame, separators=(",", ":"), sort_keys=True, allow_nan=False,
                           ensure_ascii=True) + "\n").encode("ascii")
    except (TypeError, ValueError):
        raise ControlError(INTERNAL) from None
    if len(data) > FRAME_MAX:
        raise ControlError(INTERNAL)
    return data


def parse(line):
    """One strict JSON object from one complete frame line (with its newline)."""
    if not isinstance(line, bytes) or len(line) > FRAME_MAX or not line.endswith(b"\n") or b"\n" in line[:-1]:
        raise ControlError(STATE)
    try:
        value = json.loads(line[:-1].decode("utf-8"), object_pairs_hook=_no_duplicates,
                           parse_constant=_no_constant)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise ControlError(STATE) from None
    if not isinstance(value, dict):
        raise ControlError(STATE)
    return value


def _finite(value):
    return (type(value) is float and math.isfinite(value)) or type(value) is int


def _hex32(value):
    return isinstance(value, str) and HEX32.fullmatch(value) is not None


def boot_frame(frame, *, nonce, expect):
    """Validate a parsed bootstrap frame: v=1, an expected op, the same
    nonce (any hex32 for begin when nonce is None) and exactly that op's
    fields."""
    op = frame.get("op")
    if op not in expect or op not in _BOOT or set(frame) != {"v", "op", "nonce", *_BOOT[op]}:
        raise ControlError(STATE)
    if type(frame["v"]) is not int or frame["v"] != 1 or not _hex32(frame["nonce"]):
        raise ControlError(STATE)
    if nonce is not None and frame["nonce"] != nonce:
        raise ControlError(STATE)
    if op == "begin" and not (_finite(frame["started"]) and _finite(frame["deadline"])
                              and frame["started"] < frame["deadline"]):
        raise ControlError(STATE)
    if op in ("commit", "committed") and not _hex32(frame["generation"]):
        raise ControlError(STATE)
    if op == "ready" and not isinstance(frame["ready"], dict):
        raise ControlError(STATE)
    if op == "failure":
        if not (isinstance(frame["kind"], str) and _PAIR.fullmatch(frame["kind"])
                and isinstance(frame["code"], str) and _CODE.fullmatch(frame["code"])
                and frame["local"] in _FAILURE_LOCAL and frame["network"] in _FAILURE_NETWORK
                and frame["cleanup"] in _FAILURE_CLEANUP):
            raise ControlError(STATE)
    return frame


def control_request(frame):
    if set(frame) != {"op", *_CONTROL} or frame["op"] not in ("status", "stop"):
        raise ControlError(STATE)
    if not (_hex32(frame["nonce"]) and type(frame["pid"]) is int and frame["pid"] > 0
            and check_token(frame["start_time"]) and check_token(frame["boot_id"])
            and _hex32(frame["generation"])):
        raise ControlError(STATE)
    return frame


def control_reply(frame, request):
    """A reply echoes all six request fields plus a state."""
    if set(frame) != {"op", *_CONTROL, "state"}:
        raise ControlError(STATE)
    if any(frame[key] != request[key] or type(frame[key]) is not type(request[key])
           for key in ("op", *_CONTROL)):
        raise ControlError(STATE)
    states = STATES + (("stopped",) if request["op"] == "stop" else ())
    if frame["state"] not in states:
        raise ControlError(STATE)
    return frame


class LineReader:
    """Bounded frame lines from one nonblocking descriptor or socket. Complete
    lines queue in order; a partial line longer than a frame is refused."""

    def __init__(self, fd):
        self.fd = fd
        self.buffer = b""
        self.lines = deque()
        self.eof = False

    def poll(self):
        """Read what is available now; return True when a line is queued."""
        while not self.eof:
            try:
                chunk = os.read(self.fd, FRAME_MAX)
            except (BlockingIOError, InterruptedError):
                break
            except OSError as ex:
                if ex.errno in (errno.ECONNRESET, errno.EPIPE, errno.ENOTCONN):
                    self.eof = True
                    break
                raise ControlError(STATE) from None
            if not chunk:
                self.eof = True
                break
            self.buffer += chunk
            while b"\n" in self.buffer:
                line, self.buffer = self.buffer.split(b"\n", 1)
                self.lines.append(line + b"\n")
            if len(self.buffer) >= FRAME_MAX or len(self.lines) > 8:
                raise ControlError(STATE)
        return bool(self.lines)

    def take(self):
        """The next complete line, or None."""
        return self.lines.popleft() if self.lines or self.poll() else None

    def line(self, deadline, *, interrupted=None):
        """Wait in bounded slices for one complete line before deadline."""
        while True:
            got = self.take()
            if got is not None:
                return got
            if self.eof:
                raise ControlError(STATE)
            if interrupted is not None and interrupted():
                raise ControlError(INTERRUPTED)
            left = _remaining(deadline)
            select.select([self.fd], [], [], min(left, 0.05))


def send_all(fd, data, deadline, *, interrupted=None):
    """Write data fully to a nonblocking descriptor before deadline."""
    view = memoryview(data)
    while view:
        if interrupted is not None and interrupted():
            raise ControlError(INTERRUPTED)
        try:
            n = os.write(fd, view)
        except (BlockingIOError, InterruptedError):
            n = 0
        except OSError as ex:
            if ex.errno in (errno.EPIPE, errno.ECONNRESET, errno.ENOTCONN):
                raise ControlError(STATE) from None
            raise ControlError(INTERNAL) from None
        view = view[n:]
        if view:
            left = _remaining(deadline)
            select.select([], [fd], [], min(left, 0.05))


# ---------------------------------------------------------------------------
# The control socket R/run/ctl-<generation>
# ---------------------------------------------------------------------------

def control_name(generation):
    if not _hex32(generation):
        raise ControlError(STATE)
    name = "ctl-" + generation
    if len(name.encode("ascii")) != CONTROL_NAME_LEN or CONTROL_NAME_LEN >= _SUN_PATH:
        raise ControlError(INTERNAL)
    return name


def fits():
    """The relative control name fits sun_path on this platform (W-80 fit)."""
    return CONTROL_NAME_LEN < _SUN_PATH


def _single_thread():
    return threading.current_thread() is threading.main_thread() and threading.active_count() == 1


def at_dir(dir_fd, op):
    """Run op(), one nonblocking bind or connect, with the working directory
    at dir_fd; restore it from a saved descriptor before returning or
    raising, and verify the restored identity. Only on the main thread of a
    single-threaded process. A restore failure raises CwdFault."""
    if not _single_thread():
        raise ControlError(INTERNAL)
    try:
        saved = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except OSError:
        raise ControlError(INTERNAL) from None
    try:
        before = os.fstat(saved)
        try:
            os.fchdir(dir_fd)
        except OSError:
            raise ControlError(STATE) from None
        try:
            return op()
        finally:
            try:
                os.fchdir(saved)
                now = os.stat(".")
            except OSError:
                raise CwdFault() from None
            if (now.st_dev, now.st_ino) != (before.st_dev, before.st_ino):
                raise CwdFault()
    finally:
        os.close(saved)


def _socket_identity(dir_fd, name):
    """(dev, ino) of our private socket entry, None when absent. Anything
    else under the name is unsafe."""
    try:
        st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    except OSError:
        raise ControlError(UNSAFE) from None
    if (not stat.S_ISSOCK(st.st_mode) or st.st_nlink != 1 or st.st_uid != os.geteuid()
            or stat.S_IMODE(st.st_mode) != 0o600):
        raise ControlError(UNSAFE)
    return st.st_dev, st.st_ino


def _private_dir(fd):
    st = os.fstat(fd)
    return stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o700


def peer(sock):
    """(pid, uid) of the connected peer where the platform reports them,
    otherwise (None, None)."""
    try:
        if sys.platform == "darwin":
            sol_local, local_peercred, local_peerpid = 0, 0x001, 0x002          # <sys/un.h>
            pid = struct.unpack("i", sock.getsockopt(sol_local, local_peerpid, 4))[0]
            raw = sock.getsockopt(sol_local, local_peercred, 76)                # struct xucred
            version, uid = struct.unpack_from("II", raw)
            return (pid, uid) if version == 0 else (pid, None)
        if hasattr(socket, "SO_PEERCRED"):
            pid, uid, _gid = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                                                                 struct.calcsize("3i")))
            return pid, uid
    except OSError:
        raise ControlError(STATE) from None
    return None, None


def bind_control(run_fd, generation):
    """Bind and listen on R/run/ctl-<generation> by its relative name under a
    restricted creation mask. Returns (socket, (dev, ino)). A present entry
    is a collision; nothing is reused or removed."""
    name = control_name(generation)
    if not _private_dir(run_fd):
        raise ControlError(UNSAFE)
    try:
        os.stat(name, dir_fd=run_fd, follow_symlinks=False)
        raise ControlError(STATE)                    # collision
    except FileNotFoundError:
        pass
    except OSError:
        raise ControlError(UNSAFE) from None
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    bound = None
    try:
        sock.setblocking(False)
        old = os.umask(0o177)
        try:
            at_dir(run_fd, lambda: sock.bind(name))
        finally:
            os.umask(old)
        try:
            st = os.stat(name, dir_fd=run_fd, follow_symlinks=False)
        except OSError:
            raise ControlError(STATE) from None
        if stat.S_ISSOCK(st.st_mode) and st.st_uid == os.geteuid():
            bound = (st.st_dev, st.st_ino)
        if _socket_identity(run_fd, name) != bound or bound is None:
            raise ControlError(UNSAFE)
        sock.listen(MAX_CLIENTS)
        return sock, bound
    except BaseException:
        sock.close()
        if bound is not None:
            _unlink_own(run_fd, name, bound)
        raise


def _unlink_own(dir_fd, name, key):
    """Remove name only while it is still the inode we bound."""
    try:
        st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except OSError:
        return False
    if (st.st_dev, st.st_ino) != key:
        return False
    os.unlink(name, dir_fd=dir_fd)
    return True


def connect(run_fd, generation, *, deadline, pid=None):
    """A connected nonblocking client to R/run/ctl-<generation>, the socket
    inode verified on both sides of connect and the server PID checked where
    the platform reports it. None when there is no socket or no listener."""
    name = control_name(generation)
    before = _socket_identity(run_fd, name)
    if before is None:
        return None
    _remaining(deadline)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.setblocking(False)
        err = at_dir(run_fd, lambda: sock.connect_ex(name))
        if err in (errno.ECONNREFUSED, errno.ENOENT):
            sock.close()
            return None
        if err in (errno.EINPROGRESS, errno.EALREADY):
            while True:
                left = _remaining(deadline)
                _, writable, _ = select.select([], [sock], [], min(left, 0.05))
                if writable:
                    break
            err = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
        if err not in (0, errno.EISCONN):
            raise ControlError(STATE)
        if _socket_identity(run_fd, name) != before:
            raise ControlError(STATE)                # replaced across connect
        peer_pid, peer_uid = peer(sock)
        if peer_uid is not None and peer_uid != os.geteuid():
            raise ControlError(UNSAFE)
        if pid is not None and peer_pid is not None and peer_pid != pid:
            raise ControlError(STATE)
        return sock
    except BaseException:
        sock.close()
        raise


_READERS = weakref.WeakKeyDictionary()      # one buffered reader per client socket


def _reader(sock):
    reader = _READERS.get(sock)
    if reader is None:
        reader = _READERS[sock] = LineReader(sock.fileno())
    return reader


def exchange(sock, request, *, deadline, interrupted=None):
    """Send one request on a connected client and read its matching reply."""
    request = control_request(request)
    send_all(sock.fileno(), encode(request), deadline, interrupted=interrupted)
    reader = _reader(sock)
    return control_reply(parse(reader.line(deadline, interrupted=interrupted)), request)


def await_final(sock, request, *, deadline, interrupted=None):
    """The final stopped frame owed after an accepted stop."""
    reader = _reader(sock)
    reply = control_reply(parse(reader.line(deadline, interrupted=interrupted)), request)
    if reply["state"] != "stopped":
        raise ControlError(STATE)
    return reply


class _Client:
    __slots__ = ("sock", "reader", "seen", "served")

    def __init__(self, sock, now):
        self.sock = sock
        self.reader = LineReader(sock.fileno())
        self.seen = now
        self.served = 0


class ControlServer:
    """The detached child's private control listener. The caller registers
    close_intake before open binds; service does finite nonblocking work per
    tick; replies never block; only its own inode is ever unlinked."""

    def __init__(self, run_fd, generation, identity, *, state, on_stop):
        self.name = control_name(generation)
        self.identity = dict(identity)               # pid, start_time, boot_id, generation
        self.state = state                           # () -> one of STATES
        self.on_stop = on_stop                       # () -> None: cooperative stop
        self.dir_fd = os.dup(run_fd)
        self.sock = None
        self.key = None
        self.clients = {}
        self.stoppers = []                           # (sock, request) owed a final frame

    def open(self):
        self.sock, self.key = bind_control(self.dir_fd, self.identity["generation"])

    def fds(self):
        """Descriptors the control plane holds now (excluded from graph evidence)."""
        out = {self.dir_fd}
        if self.sock is not None:
            out.add(self.sock.fileno())
        out.update(client.sock.fileno() for client in self.clients.values())
        out.update(sock.fileno() for sock, _ in self.stoppers)
        out.discard(-1)
        return out

    def service(self):
        """Accept and answer within fixed bounds; never blocks."""
        if self.sock is None:
            return
        now = time.monotonic()
        while len(self.clients) < MAX_CLIENTS:
            try:
                conn, _ = self.sock.accept()
            except (BlockingIOError, InterruptedError):
                break
            except OSError:
                break
            conn.setblocking(False)
            try:
                _pid, uid = peer(conn)
            except ControlError:
                uid = -1
            if uid is not None and uid != os.geteuid():
                conn.close()                         # unverifiable or foreign peer
                continue
            self.clients[conn.fileno()] = _Client(conn, now)
        for fd, client in list(self.clients.items()):
            try:
                line = client.reader.take()
                if line is not None:
                    client.seen = now
                    self._answer(fd, client, control_request(parse(line)))
                elif client.reader.eof or now - client.seen > _IDLE:
                    raise ControlError(STATE)
            except ControlError:
                self._drop(fd)

    def _drop(self, fd):
        client = self.clients.pop(fd, None)
        if client is not None:
            client.sock.close()

    def _answer(self, fd, client, request):
        mine = self.identity
        if any(request[key] != mine[key] for key in ("pid", "start_time", "boot_id", "generation")):
            raise ControlError(STATE)                # mismatched target: no reply
        client.served += 1
        if request["op"] == "stop":
            self.on_stop()
            reply = {**request, "state": "draining"}
        else:
            reply = {**request, "state": self.state()}
        data = encode(reply)
        try:
            sent = client.sock.send(data)
        except OSError:
            sent = -1
        if sent != len(data):
            raise ControlError(STATE)
        if request["op"] == "stop":
            del self.clients[fd]
            self.stoppers.append((client.sock, request))
        elif client.served >= _PER_CONNECTION:
            self._drop(fd)

    def close_intake(self):
        """Close the listener and every unanswered client; unlink only our
        own inode. Accepted stoppers stay for their final frame."""
        for fd in list(self.clients):
            self._drop(fd)
        if self.sock is not None:
            self.sock.close()
            self.sock = None
        if self.key is not None:
            key, self.key = self.key, None
            if not _unlink_own(self.dir_fd, self.name, key):
                raise ControlError(STATE)            # replaced or gone: preserved, not ours
        return None

    def stopped(self):
        """After clean drain and release: each accepted stopper gets its final
        stopped frame (best effort, nonblocking), then is closed."""
        for sock, request in self.stoppers:
            try:
                sock.send(encode({**request, "state": "stopped"}))
            except (OSError, ControlError):
                pass
            finally:
                sock.close()
        self.stoppers = []

    def abandon(self):
        for sock, _request in self.stoppers:
            sock.close()
        self.stoppers = []

    def close(self):
        try:
            if self.sock is not None or self.key is not None:
                self.close_intake()
        finally:
            self.abandon()
            if self.dir_fd is not None:
                os.close(self.dir_fd)
                self.dir_fd = None


# ---------------------------------------------------------------------------
# The bounded log sink
# ---------------------------------------------------------------------------

def _private_file(st):
    return (stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and st.st_nlink == 1
            and stat.S_IMODE(st.st_mode) == 0o600)


def open_log(run_fd):
    """The checked append descriptor for R/run/node.log and its (dev, ino):
    exclusive creation when absent, otherwise a verified 0600 single-link
    euid regular file; no-follow, nonblocking, close-on-exec, rechecked by
    descriptor and by name after opening."""
    flags = os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        fd = os.open(_LOG, flags | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=run_fd)
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            os.close(fd)
            raise ControlError(UNSAFE) from None
    except FileExistsError:
        try:
            st = os.stat(_LOG, dir_fd=run_fd, follow_symlinks=False)
        except OSError:
            raise ControlError(UNSAFE) from None
        if not _private_file(st):
            raise ControlError(UNSAFE)
        try:
            fd = os.open(_LOG, flags, dir_fd=run_fd)
        except OSError:
            raise ControlError(UNSAFE) from None
    except OSError:
        raise ControlError(UNSAFE) from None
    try:
        st = os.fstat(fd)
        entry = os.stat(_LOG, dir_fd=run_fd, follow_symlinks=False)
    except OSError:
        os.close(fd)
        raise ControlError(UNSAFE) from None
    if not _private_file(st) or (st.st_dev, st.st_ino) != (entry.st_dev, entry.st_ino):
        os.close(fd)
        raise ControlError(UNSAFE)
    return fd, (st.st_dev, st.st_ino)


def log_still(run_fd, key):
    """R/run/node.log still names the inode the sink appends to."""
    try:
        st = os.stat(_LOG, dir_fd=run_fd, follow_symlinks=False)
    except OSError:
        return False
    return (st.st_dev, st.st_ino) == key and _private_file(st)


def _sodium_dir():
    """The trusted directory holding the libsodium this interpreter would
    load, reconstructed from the loader search rather than copied from the
    ambient environment; None when the platform loader needs no help."""
    import ctypes.util
    found = ctypes.util.find_library("sodium") or ctypes.util.find_library("libsodium")
    if not found or not os.path.isabs(found):
        return None
    name = os.path.basename(found)
    for folder in (os.path.dirname(found), os.path.dirname(os.path.realpath(found))):
        try:
            st = os.stat(folder)
            entry = os.stat(os.path.join(folder, name))
        except OSError:
            continue
        if (stat.S_ISDIR(st.st_mode) and st.st_uid in (0, os.geteuid())
                and not st.st_mode & (stat.S_IWGRP | stat.S_IWOTH) and stat.S_ISREG(entry.st_mode)):
            return folder
    return None


def trusted_env(environ=None):
    """The minimal environment for the detached child and its sink: the same
    installation selection (HOME and TMPDIR), a fixed PATH and locale, and
    only a reconstructed libsodium directory. No KLI_*, no code paths."""
    environ = os.environ if environ is None else environ
    env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
    for key in ("HOME", "TMPDIR"):
        value = environ.get(key)
        if isinstance(value, str) and value.startswith("/") and "\x00" not in value:
            env[key] = value
    folder = _sodium_dir()
    if folder is not None:
        env["DYLD_FALLBACK_LIBRARY_PATH" if sys.platform == "darwin" else "LD_LIBRARY_PATH"] = folder
    return env


class Sink:
    """The detached child's handle on its log sink process."""

    def __init__(self, proc, channel):
        self.proc = proc
        self.channel = channel
        self.bound = False

    def bind(self, log_fd):
        """Hand the checked node.log descriptor over the private channel."""
        if self.bound or self.channel is None:
            raise ControlError(INTERNAL)
        try:
            self.channel.sendmsg([b"L"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", log_fd))])
            self.channel.shutdown(socket.SHUT_WR)
        except OSError:
            raise ControlError(INTERNAL) from None
        self.bound = True

    def alive(self):
        return self.proc.poll() is None

    def finish(self, timeout=_SINK_WAIT):
        """Close the channel and observe the sink's successful exit."""
        if self.channel is not None:
            self.channel.close()
            self.channel = None
        try:
            code = self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            raise ControlError(INTERNAL) from None
        if code != 0:
            raise ControlError(INTERNAL)


def launch_sink(log_read_fd, env):
    """Start the store-free sink from this installation. It receives only the
    pipe's read end and one end of a private descriptor channel; its own
    stdio is /dev/null and it holds no pipe write end, secret or control fd."""
    parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        proc = subprocess.Popen([sys.executable, "-I", "-c", SINK_LAUNCH, str(log_read_fd), str(child.fileno())],
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                pass_fds=(log_read_fd, child.fileno()), close_fds=True, env=env, cwd="/")
    except BaseException:
        parent.close()
        raise
    finally:
        child.close()
    return Sink(proc, parent)


def _receive_fd(chan):
    """One descriptor and its marker from the channel; None at EOF."""
    space = socket.CMSG_SPACE(struct.calcsize("i"))
    msg, ancillary, flags, _ = chan.recvmsg(1, space)
    if not msg and not ancillary:
        return None
    if msg != b"L" or flags & socket.MSG_CTRUNC or len(ancillary) != 1:
        raise ValueError("protocol")
    level, kind, data = ancillary[0]
    if level != socket.SOL_SOCKET or kind != socket.SCM_RIGHTS or len(data) != struct.calcsize("i"):
        raise ValueError("protocol")
    return struct.unpack("i", data)[0]


class _Log:
    """Fixed event records appended to the bound node.log, capped in total."""

    def __init__(self, fd):
        self.fd = fd
        self.failed = False
        self.saturated = False
        self.dropped = 0

    def write(self, record):
        if self.failed:
            return
        data = (json.dumps({"v": 1, "t": int(time.time()), **record}, separators=(",", ":"),
                           sort_keys=True) + "\n").encode("ascii")
        try:
            size = os.fstat(self.fd).st_size
            if self.saturated or size + len(data) > LOG_MAX - _LOG_RESERVE:
                self.dropped += 1
                if not self.saturated:
                    self.saturated = True
                    mark = (json.dumps({"v": 1, "t": int(time.time()), "event": "saturated"},
                                       separators=(",", ":"), sort_keys=True) + "\n").encode("ascii")
                    if size + len(mark) <= LOG_MAX:
                        self._append(mark)
                return
            self._append(data)
        except OSError:
            self.failed = True

    def _append(self, data):
        written = os.write(self.fd, data)
        if written != len(data):
            raise OSError(errno.EIO, "short append")


def sink_main(argv):
    """The sink process: drain the child's output pipe into counters until
    EOF; after it receives the node.log descriptor, append only fixed event
    classes and counts. Exit 0 clean, 3 a log write failed, 4 protocol."""
    try:
        pipe_fd, chan_fd = (int(a, 10) for a in argv)
        if not (stat.S_ISFIFO(os.fstat(pipe_fd).st_mode) and stat.S_ISSOCK(os.fstat(chan_fd).st_mode)):
            return 4
        chan = socket.socket(fileno=chan_fd)
        if chan.family != socket.AF_UNIX:
            return 4
    except (ValueError, OSError):
        return 4
    os.set_blocking(pipe_fd, False)
    chan.setblocking(False)
    log = None
    counts = {"bytes": 0, "lines": 0}
    pending = {"bytes": 0, "lines": 0}
    last = time.monotonic()
    chan_open = True
    eof = False
    while not eof:
        watch = [pipe_fd] + ([chan] if chan_open else [])
        readable, _, _ = select.select(watch, [], [], _LOG_EVERY)
        if chan_open and chan in readable:
            try:
                got = _receive_fd(chan)
            except (BlockingIOError, InterruptedError):
                got = False
            except (ValueError, OSError):
                return 4
            if got is None:
                chan_open = False
                chan.close()
            elif got is not False:
                st = os.fstat(got)
                if (log is not None or not _private_file(st)
                        or not fcntl.fcntl(got, fcntl.F_GETFL) & os.O_APPEND):
                    os.close(got)
                    return 4
                log = _Log(got)
                log.write({"event": "open", **counts})
                pending = {"bytes": 0, "lines": 0}
                last = time.monotonic()
        if pipe_fd in readable:
            for _ in range(64):                      # finite work per wakeup
                try:
                    data = os.read(pipe_fd, 65536)
                except (BlockingIOError, InterruptedError):
                    break
                if not data:
                    eof = True
                    break
                lines = data.count(b"\n")
                for key, value in (("bytes", len(data)), ("lines", lines)):
                    counts[key] += value
                    pending[key] += value
                del data                             # raw bytes are never kept or written
        now = time.monotonic()
        if log is not None and pending["bytes"] and (now - last >= _LOG_EVERY or pending["bytes"] >= 65536):
            log.write({"event": "output", **pending})
            pending = {"bytes": 0, "lines": 0}
            last = now
    if chan_open:                                    # nothing more may follow the one descriptor
        try:
            extra = _receive_fd(chan)
        except (BlockingIOError, InterruptedError):
            extra = None
        except (ValueError, OSError):
            return 4
        if extra is not None:
            os.close(extra)
            return 4
    if log is None:
        return 0
    if pending["bytes"]:
        log.write({"event": "output", **pending})
    log.write({"event": "eof", **counts, "dropped": log.dropped})
    failed = log.failed
    try:
        os.close(log.fd)
    except OSError:
        failed = True
    return 3 if failed else 0


# ---------------------------------------------------------------------------
# The detached child's execution-local state
# ---------------------------------------------------------------------------

_ACTIVE = contextvars.ContextVar("keri_cli_node_child", default=None)


def active():
    """The detached child's state while run_child runs invoke, else None."""
    return _ACTIVE.get()


def enter(state):
    return _ACTIVE.set(state)


def leave(token):
    _ACTIVE.reset(token)


class ChildView:
    """The six fields run_child hands to N, read-only (W-90/Q1b)."""

    __slots__ = ("_state",)

    def __init__(self, state):
        object.__setattr__(self, "_state", state)

    def __setattr__(self, name, value):
        raise AttributeError("read-only")

    started = property(lambda self: self._state.started)
    deadline = property(lambda self: self._state.deadline)
    nonce = property(lambda self: self._state.nonce)
    secret_fd = property(lambda self: self._state.secret_fd)

    def publish(self, ready):
        self._state.publish(ready)

    def observe(self):
        return self._state.observe()

    def __repr__(self):
        return "ChildView(<private>)"


class ChildState:
    """Everything the detached child's runtime hooks share: the retained
    bootstrap channel, the frozen identity tokens, the sink, the control
    server and the stop and cancel flags."""

    def __init__(self, channel, *, nonce, started, deadline, secret_fd, tokens, sink, reader=None):
        self.channel = channel
        self.reader = reader if reader is not None else LineReader(channel.fileno())
        self.nonce, self.started, self.deadline = nonce, started, deadline
        self.secret_fd = secret_fd
        self.tokens = tokens
        self.sink = sink
        self.transferred = False
        self.entered = False         # run_node was reached
        self.cancelled = False       # the parent's private cancel, or its loss, before commit
        self.stopping = False        # a cooperative stop was accepted on the control socket
        self.ready_sent = False
        self.committed = False
        self.finished = False
        self.commit = None           # the generation in the parent's commit frame
        self.control = None
        self.log_key = None
        self.output_ended = False

    # -- N's surface -------------------------------------------------------

    def view(self):
        if self.transferred:
            raise RuntimeError("the child context was already taken")
        self.transferred = True
        return ChildView(self)

    def observe(self):
        return self.cancelled or self.stopping

    def publish(self, ready):
        """Send the single ready frame; raises on any failure. Never waits."""
        if self.ready_sent or self.committed or self.channel is None or self.cancelled:
            raise ControlError(INTERNAL)
        self.ready_sent = True
        data = encode({"v": 1, "op": "ready", "nonce": self.nonce, "ready": json.loads(json.dumps(ready))})
        send_all(self.channel.fileno(), data, min(self.deadline, time.monotonic() + 5.0))

    # -- runtime hooks -------------------------------------------------------

    def attach(self, run_fd, generation, *, register, state):
        """Under every lock, before any store opens: open the checked node.log
        for the sink, then register and bind the control socket."""
        register(self.end_output_closer(run_fd))
        fd, key = open_log(run_fd)
        try:
            self.sink.bind(fd)
        finally:
            os.close(fd)
        self.log_key = key
        identity = {"pid": os.getpid(), "start_time": self.tokens[0], "boot_id": self.tokens[1],
                    "generation": generation}
        self.control = ControlServer(run_fd, generation, identity, state=state, on_stop=self.stop)
        register(self.control.close_intake)
        self.control.open()

    def stop(self):
        self.stopping = True

    def control_fds(self):
        return set() if self.control is None else self.control.fds()

    def serve(self):
        """One bounded service step: control, then the bootstrap channel
        before commit. False when the sink is gone (custody uncertain)."""
        if self.control is not None:
            self.control.service()
        if not self.committed and self.channel is not None:
            try:
                while True:
                    line = self.reader.take()
                    if line is None:
                        break
                    frame = boot_frame(parse(line), nonce=self.nonce, expect=("cancel", "commit"))
                    if frame["op"] == "cancel":
                        self.cancelled = True
                    else:
                        self.commit = frame["generation"]
                if self.reader.eof:
                    self.cancelled = True            # parent lost before commit: drain
            except ControlError:
                self.cancelled = True
        return self.sink is None or self.sink.alive()

    def commit_requested(self):
        return self.commit

    def confirm(self, generation):
        """Reply committed, then close the launch channel."""
        data = encode({"v": 1, "op": "committed", "nonce": self.nonce, "generation": generation})
        send_all(self.channel.fileno(), data, time.monotonic() + 5.0)
        self.committed = True
        self.close_channel()

    def close_channel(self):
        if self.channel is not None:
            self.channel.close()
            self.channel = None

    def end_output_closer(self, run_fd):
        def end_output():
            self.end_output(run_fd)
        return end_output

    def end_output(self, run_fd=None):
        """End this process's output (fd 1 and 2 to /dev/null), observe the
        sink's EOF and successful exit, and check node.log is still the
        inode it appended to. Raises when custody is uncertain."""
        if self.output_ended:
            return None
        self.output_ended = True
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
        if self.sink is not None:
            sink, self.sink = self.sink, None
            sink.finish()
        if run_fd is not None and self.log_key is not None and not log_still(run_fd, self.log_key):
            raise ControlError(STATE)
        return None

    def finish(self, outcome):
        """After run_session returned: before commit report the failure on the
        channel; after it, final stopped frames only after a clean release."""
        if self.finished:
            return
        self.finished = True
        if not self.committed:
            self.fail(outcome)
        if self.control is not None:
            control, self.control = self.control, None
            clean = outcome.observation.cleanup == "complete"
            try:
                if clean:
                    control.stopped()
                else:
                    control.abandon()
            finally:
                control.close()

    def fail(self, outcome=None):
        if self.channel is None or self.committed:
            return
        if outcome is not None and outcome.failure is not None:
            obs = outcome.observation
            frame = {"kind": outcome.failure.kind, "code": outcome.failure.code, "local": obs.local,
                     "network": obs.network, "cleanup": obs.cleanup}
        elif self.entered:
            frame = {"kind": INTERNAL[0], "code": INTERNAL[1], "local": "unknown", "network": "unknown",
                     "cleanup": "unknown"}
        else:
            frame = {"kind": INTERNAL[0], "code": INTERNAL[1], "local": "unchanged", "network": "not-started",
                     "cleanup": "complete"}
        try:
            send_all(self.channel.fileno(), encode({"v": 1, "op": "failure", "nonce": self.nonce, **frame}),
                     time.monotonic() + 2.0)
        except ControlError:
            pass
        self.close_channel()
