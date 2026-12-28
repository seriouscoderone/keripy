# -*- encoding: utf-8 -*-
"""
tests.cli.test_p9_clients module

W-152 / P9-E (ADR-015 at 8a907763, "Two adapters, independent lifetimes";
P9-staged-plan section E and gates G1-G7): the shell observation module
``python -m keri.cli.observe`` and the line-oriented terminal
``python -m keri.cli.terminal``, run as real, independent OS processes over
real keystores written by ``tests.cli.p9_fixture``.

Every client is a child process started with ``python -B -m`` from outside
the source tree, with a scratch HOME and TMPDIR, so its stores resolve under
the test's scratch root exactly as they do in this process (store heads are
patched to the same scratch HOME here). A ``sitecustomize`` guard on the
child's path runs before the module: it refuses to start unless HOME and
TMPDIR lie under the scratch root and ``keri`` resolves to this checkout,
aborts on any filesystem access under the real home's ``.keri`` or
``/usr/local/var/keri``, and records every network, subprocess or fork event
and the modules loaded at exit. The terminal runs in its own pseudo-terminal.
Synchronization is always on a parsed shell line or an observed terminal
line, never on a sleep.
"""
import ast
import codecs
import fcntl
import hashlib
import json
import os
import pty
import re
import select
import shutil
import signal
import statistics
import struct
import subprocess
import sys
import termios
import threading
import time
import types
from pathlib import Path

import pytest

from keri.cli import gateway
from keri.cli.services import group_observation as go
from keri.cli.services import identifiers as ids
from keri.cli.services import runtime
from keri.cli.services.types import RunPolicy, ServiceFailure
from keri.kering import Vrsn_2_0
from tests.cli import p9_fixture as fx

REPO = Path(__file__).resolve().parents[2]
SRC = REPO / "src"
BASELINE = "e613f0328276932ce896f02cddc9f5a8de32472d"
PARENT = "3e622e9e9d57d387dfdff2e74a98a12c3820ab74"            # approved P9-D (W-151)
OBSERVE, TERMINAL = "keri.cli.observe", "keri.cli.terminal"
PROMPT = "kli> "
PASSCODE = "DoB26Fj4x9LboAFWJra17O"            # throwaway test value
WRONG = "W152WrongPasscodeSentinel00"          # throwaway value that opens nothing
GROUP = "groups.inception"
DEADLINE = 90.0                                 # generous per-step bound for a loaded machine

# hostile labels: ANSI, bidi override, tab, line separator, backslash, zero width
HOSTILE = ("\x1b[31mred", "rtl\u202eevil", "tab\tx", "ls\u2028x", "back\\slash", "zero\u200bwidth")


# ---------------------------------------------------------------------------
# The child guard (sitecustomize) and the scratch world
# ---------------------------------------------------------------------------

GUARD = r'''
import os, sys
if os.environ.get("P9_ROOT"):
    import atexit, json, pwd
    from importlib.util import find_spec

    def _die(code, why):
        os.write(2, ("P9 guard: " + why + "\n").encode())
        os._exit(code)

    _root = os.path.realpath(os.environ["P9_ROOT"])
    for _var in ("HOME", "TMPDIR"):
        if not os.path.realpath(os.environ.get(_var, "/")).startswith(_root + os.sep):
            _die(96, _var + " is not under the scratch root")
    _spec = find_spec("keri")
    if _spec is None or not os.path.realpath(_spec.origin).startswith(
            os.path.realpath(os.environ["P9_SRC"]) + os.sep):
        _die(97, "wrong source tree")
    for _name in filter(None, os.environ.get("P9_ABSENT", "").split(",")):
        sys.modules[_name] = None                       # simulated absence: the import system's own marker
    _real = os.path.realpath(pwd.getpwuid(os.getuid()).pw_dir)
    _forbidden = (os.path.join(_real, ".keri"), "/usr/local/var/keri", "/private/var/keri")
    _log = os.path.join(os.environ["P9_EVENTS"], "%d.jsonl" % os.getpid())
    _busy = [False]

    def _note(kind, detail):
        _busy[0] = True
        try:
            fd = os.open(_log, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.write(fd, (json.dumps([kind, detail]) + "\n").encode())
            finally:
                os.close(fd)
        finally:
            _busy[0] = False

    _FS = {"open", "os.mkdir", "os.remove", "os.rmdir", "os.rename", "os.replace", "os.unlink", "os.chmod",
           "os.utime", "os.truncate", "os.symlink", "os.link", "os.listdir", "os.scandir", "os.chdir"}

    def _hook(event, args):
        if _busy[0]:
            return
        if event == "socket.__new__":
            if len(args) > 1 and args[1] != 1:          # anything but AF_UNIX
                _note("net", event)
        elif event in ("socket.connect", "socket.bind", "socket.listen", "socket.sendto"):
            if not (event == "socket.connect" and args[1] in ("/var/run/syslog", "/dev/log")):
                _note("net", event)
        elif event.startswith(("subprocess.", "os.exec", "os.posix_spawn", "os.fork", "pty.")) \
                or event in ("os.system", "os.startfile"):
            _note("proc", event)
        elif event in _FS and args:
            path = args[0]
            if event == "open" and isinstance(path, str) and path.endswith(".lock"):
                _note("lock", os.path.basename(path))    # one lease claim attempted: counts samples exactly
            if isinstance(path, bytes):
                path = os.fsdecode(path)
            if isinstance(path, (str, os.PathLike)):
                path = os.path.abspath(os.fspath(path))
                if any(path == f or path.startswith(f + os.sep) for f in _forbidden):
                    _note("real-home", event)
                    _die(98, "access outside the scratch root")

    sys.addaudithook(_hook)
    _WATCH = ("lmdb", "hio", "keri", "readline", "curses", "tty", "termios", "socket", "threading", "asyncio",
              "multiprocessing", "subprocess", "http", "urllib", "falcon")

    def _modules():
        _note("modules", sorted(m for m in sys.modules if m.split(".")[0] in _WATCH))
    atexit.register(_modules)
'''


class World:
    """One scratch root: HOME, TMPDIR, the child guard and its event logs.
    Store heads in this process resolve under the same HOME."""

    def __init__(self, root):
        self.root = os.path.realpath(root)
        self.home = os.path.join(self.root, "home")
        self.tmp = os.path.join(self.root, "tmp")
        self.guard = os.path.join(self.root, "guard")
        self.events = os.path.join(self.root, "events")
        for path in (self.home, self.tmp, self.guard, self.events):
            os.makedirs(path, exist_ok=True)
        with open(os.path.join(self.guard, "sitecustomize.py"), "w") as f:
            f.write(GUARD)

    def env(self, **extra):
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": self.home, "TMPDIR": self.tmp,
               "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": self.guard,
               "P9_ROOT": self.root, "P9_SRC": str(SRC), "P9_EVENTS": self.events,
               "DYLD_FALLBACK_LIBRARY_PATH": os.environ.get("DYLD_FALLBACK_LIBRARY_PATH", "/opt/homebrew/lib")}
        env.update(extra)
        return env

    def logged(self, pid=None):
        """The guard's records: {pid: [[kind, detail], ...]}."""
        out = {}
        for name in sorted(os.listdir(self.events)):
            with open(os.path.join(self.events, name)) as f:
                out[int(name.split(".")[0])] = [json.loads(line) for line in f if line.strip()]
        return out if pid is None else out.get(pid, [])

    def assert_quiet(self):
        """No child made a network, subprocess or real-home access."""
        bad = {pid: [e for e in events if e[0] not in ("modules", "lock")] for pid, events in self.logged().items()}
        assert all(not events for events in bad.values()), bad


@pytest.fixture
def world(tmp_path, monkeypatch):
    for key in [k for k in os.environ if k.startswith("KLI_")]:
        monkeypatch.delenv(key)
    w = World(tmp_path / "w")
    for klas in fx.STORE_CLASSES:
        monkeypatch.setattr(klas, "AltHeadDirPath", w.home)
    fx.require_isolation(w.root)                # the lock root and every store resolve under scratch
    yield w
    w.assert_quiet()


@pytest.fixture
def pending(world):
    group = fx.GroupFixture(world.root, "p")
    group.propose()
    return group


# ---------------------------------------------------------------------------
# The shell client
# ---------------------------------------------------------------------------

class Shell:
    """``python -m keri.cli.observe`` as a child: stdin is a pipe holding
    bytes it must never read; optional passcode pipe at a fixed FD."""

    def __init__(self, world, *args, secret=None, hold_open=False, env=None):
        self.stdin_r, stdin_w = os.pipe()
        os.write(stdin_w, b"STDIN-MUST-STAY-UNREAD\n")
        os.close(stdin_w)
        fds, self.secret_w = [], None
        if secret is not None or hold_open:
            r, w = os.pipe()
            if secret is not None:
                os.write(w, secret.encode() + b"\n")
            if hold_open:
                self.secret_w = w
            else:
                os.close(w)
            self.fd = r
            fds.append(r)
            args = (*args, "--passcode-fd", str(r))
        self.started = time.monotonic()
        self.proc = subprocess.Popen([sys.executable, "-B", "-m", OBSERVE, *args], cwd=world.root,
                                     env=world.env(**(env or {})), stdin=self.stdin_r, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, pass_fds=fds, start_new_session=True,
                                     bufsize=0)       # unbuffered: select never misses a line held in a buffer
        for fd in fds:
            os.close(fd)
        self.lines, self.times = [], []

    @property
    def pid(self):
        return self.proc.pid

    def line(self, timeout=DEADLINE):
        """The next parsed JSON line (bytes kept), or None at end of output."""
        ready, _, _ = select.select([self.proc.stdout], [], [], timeout)
        assert ready, "the shell client produced no line in time"
        raw = self.proc.stdout.readline()
        if not raw:
            return None
        self.lines.append(raw)
        self.times.append(time.monotonic())
        return json.loads(raw)

    def finish(self, timeout=DEADLINE):
        out, err = self.proc.communicate(timeout=timeout)
        self.lines.extend(line + b"\n" for line in out.splitlines())
        self.err = err.decode()
        os.set_blocking(self.stdin_r, False)
        try:
            self.unread = os.read(self.stdin_r, 100)
        except BlockingIOError:
            self.unread = b""
        os.close(self.stdin_r)
        if self.secret_w is not None:
            os.close(self.secret_w)
        return self.proc.returncode

    def kill(self):
        if self.proc.poll() is None:
            os.kill(self.proc.pid, signal.SIGCONT)
            self.proc.kill()
        return self.finish()


def shell(world, *args, **kw):
    s = Shell(world, *args, **kw)
    rc = s.finish()
    return types.SimpleNamespace(rc=rc, out=b"".join(s.lines).decode(), err=s.err, values=[
        json.loads(line) for line in s.lines], unread=s.unread, pid=s.pid)


def target_args(target):
    return ("--name", target.name, "--pre", target.pre, "--said", target.said)


def record(target, state, reason):
    return {"pre": target.pre, "sn": 0, "said": target.said, "state": state, "reason": reason}


# ---------------------------------------------------------------------------
# The terminal client in its own pseudo-terminal
# ---------------------------------------------------------------------------

class Tty:
    """``python -m keri.cli.terminal`` on the slave side of a new PTY,
    driven line by line from the master side."""

    def __init__(self, world, *args, cols=100, rows=40, secret=None, hold_open=False, env=None):
        master, slave = pty.openpty()
        attrs = termios.tcgetattr(slave)
        attrs[3] |= getattr(termios, "ECHOCTL", 0)      # typed control characters echo as ^X
        termios.tcsetattr(slave, termios.TCSANOW, attrs)
        self.master = master
        self.resize(cols, rows)
        fds, self.secret_r, self.secret_w = [], None, None
        if secret is not None or hold_open:
            r, w = os.pipe()
            if secret is not None:
                os.write(w, secret.encode() + b"\n")
            self.secret_r, self.secret_w = r, w
            fds.append(r)
            args = (*args, "--passcode-fd", str(r))
        self.started = time.monotonic()
        self.proc = subprocess.Popen([sys.executable, "-B", "-m", TERMINAL, *args], cwd=world.root,
                                     env=world.env(**(env or {})), stdin=slave, stdout=slave, stderr=slave,
                                     pass_fds=fds, start_new_session=True)
        os.close(slave)
        if self.secret_w is not None and not hold_open:
            os.close(self.secret_w)
            self.secret_w = None
        self.decoder = codecs.getincrementaldecoder("utf-8")("replace")
        self.text, self.pos, self.closed = "", 0, False

    @property
    def pid(self):
        return self.proc.pid

    def resize(self, cols, rows):
        fcntl.ioctl(self.master, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

    def _pump(self, timeout):
        ready, _, _ = select.select([self.master], [], [], max(timeout, 0))
        if not ready:
            return False
        try:
            chunk = os.read(self.master, 65536)
        except OSError:
            chunk = b""
        if not chunk:
            self.closed = True
            return False
        self.text += self.decoder.decode(chunk).replace("\r", "")
        return True

    def expect(self, pattern, timeout=DEADLINE):
        """Wait for pattern in the output after the last match; returns the
        text from the last match to the end of this one."""
        regex = re.compile(pattern, re.S)
        end = time.monotonic() + timeout
        while True:
            m = regex.search(self.text, self.pos)
            if m:
                seen, self.pos = self.text[self.pos:m.end()], m.end()
                return seen
            if self.closed or time.monotonic() >= end:
                pytest.fail(f"terminal never showed {pattern!r}; tail: {self.text[-1500:]!r}")
            self._pump(end - time.monotonic())

    def command(self, line, until=PROMPT):
        self.send(line)
        return self.expect(re.escape(until) if until == PROMPT else until)

    def send(self, line):
        os.write(self.master, line.encode() + b"\n")

    def eof(self):
        os.write(self.master, b"\x04")

    def wait(self, timeout=DEADLINE):
        end = time.monotonic() + timeout
        while self.proc.poll() is None and time.monotonic() < end:
            self._pump(0.05)
        while self._pump(0.05):
            pass
        rc = self.proc.wait(timeout=max(end - time.monotonic(), 1))
        self.close()
        return rc

    def kill(self):
        if self.proc.poll() is None:
            self.proc.kill()
        return self.wait()

    def close(self):
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait()
        for fd in ("master", "secret_r", "secret_w"):
            if getattr(self, fd) is not None:
                try:
                    os.close(getattr(self, fd))
                except OSError:
                    pass
                setattr(self, fd, None)


@pytest.fixture
def ttys():
    opened = []

    def start(*args, **kw):
        t = Tty(*args, **kw)
        opened.append(t)
        return t
    yield start
    for t in opened:
        t.close()


def attach(ttys, world, *args, **kw):
    t = ttys(world, *args, **kw)
    t.expect(re.escape(PROMPT))
    return t


def data_digests(name, base=""):
    """sha256, mode and inode of each data.mdb of keystore name (lock.mdb
    is LMDB's reader table, which any reader may touch)."""
    from keri.app.keeping import Keeper
    from keri.cli.services.storage import resolve_store_path
    from keri.db.basing import Baser
    out = {}
    for klas in (Keeper, Baser):
        path = os.path.join(resolve_store_path(klas, name=name, base=base).path, "data.mdb")
        with open(path, "rb") as f:
            out[klas.__name__] = hashlib.sha256(f.read()).hexdigest()
        st = os.stat(path)
        out[klas.__name__ + ".stat"] = (st.st_mode, st.st_ino, st.st_uid)
    return out


def tree(root, skip=("lock.mdb",)):
    """Every file under root except LMDB reader tables and the guard's logs."""
    out = {}
    for dirpath, _, files in os.walk(root):
        if os.path.join(root, "events") in (dirpath, os.path.dirname(dirpath)):
            continue
        for name in files:
            if name in skip:
                continue
            path = os.path.join(dirpath, name)
            out[os.path.relpath(path, root)] = hashlib.sha256(Path(path).read_bytes()).hexdigest()
    return out


def baseline_side(world, side):
    """A copy of the world's stores in the layout the e613f032 kli runner
    resolves (its primary head under the side root): the clients' stores
    are reopened from a copy, never from the live scratch directories."""
    shutil.copytree(os.path.join(world.home, ".keri"), os.path.join(side, "primary", "keri"), symlinks=True,
                    ignore=shutil.ignore_patterns("locks"))
    return side


def lease_is_free(group, target=None):
    """True when nothing holds the observed keystore's claims: the writer's
    exclusive lease is granted within a short bound (a zero bound always
    refuses, by the lease's own deadline check)."""
    from keri.cli.services.locking import LeaseBusy
    try:
        with group.hold(target, timeout_s=2.0):
            return True
    except LeaseBusy:
        return False


# ---------------------------------------------------------------------------
# G1 · boundaries
# ---------------------------------------------------------------------------

HEAVY = ("lmdb", "hio.base", "hio.core", "keri.app", "keri.db", "keri.core", "keri.vdr", "keri.peer",
         "keri.cli.services.identifiers", "keri.cli.services.group_observation", "keri.cli.services.runtime",
         "keri.cli.services.storage", "keri.cli.services.secrets", "keri.cli.kli", "keri.cli.commands",
         "keri.cli.common")
UI = ("readline", "curses", "tty", "termios")


def _loaded(world, pid, prefixes):
    modules = [e[1] for e in world.logged(pid) if e[0] == "modules"]
    assert len(modules) == 1, world.logged(pid)
    return sorted(m for m in modules[0] if any(m == p or m.startswith(p + ".") for p in prefixes))


@pytest.mark.parametrize("module", [OBSERVE, TERMINAL])
def test_g1_help_needs_no_terminal_and_loads_no_store_service_or_ui(world, module):
    proc = subprocess.run([sys.executable, "-B", "-m", module, "--help"], cwd=world.root, env=world.env(),
                          stdin=subprocess.DEVNULL, capture_output=True, timeout=DEADLINE)
    assert (proc.returncode, proc.stderr) == (0, b"")
    text = proc.stdout.decode()
    assert text.startswith(f"usage: python -m {module} ")
    for flag in ("--name", "--base", "--passcode-fd"):
        assert flag in text
    if module == OBSERVE:
        assert "--pre" in text and "--said" in text and "--samples" in text
    assert "\x1b" not in text
    assert _loaded(world, _only_pid(world), HEAVY + UI) == []
    assert not os.path.exists(os.path.join(world.home, ".keri"))       # nothing created, nothing opened


@pytest.mark.parametrize("sides", ["pipes", "stdout-redirected", "stdin-redirected"])
def test_g1_the_terminal_refuses_without_a_terminal_on_both_sides_before_any_store(world, sides):
    master, slave = pty.openpty()
    try:
        stdin = slave if sides == "stdout-redirected" else subprocess.PIPE
        stdout = slave if sides == "stdin-redirected" else subprocess.PIPE
        proc = subprocess.Popen([sys.executable, "-B", "-m", TERMINAL, "--name", "anything"], cwd=world.root,
                                env=world.env(), stdin=stdin, stdout=stdout, stderr=subprocess.PIPE,
                                start_new_session=True)
        _, err = proc.communicate(timeout=DEADLINE)
    finally:
        os.close(slave)
        os.close(master)
    assert proc.returncode == 2
    assert err.decode().startswith("keri.cli.terminal: TERMINAL_REQUIRED: ")
    assert _loaded(world, _only_pid(world), HEAVY + UI) == []           # refused before the gateway or a store
    assert not os.path.exists(os.path.join(world.home, ".keri"))


def _only_pid(world):
    pids = list(world.logged())
    assert len(pids) == 1, pids
    return pids[0]


def _is_module(name):
    path = SRC.joinpath(*name.split("."))
    return path.with_suffix(".py").exists() or (path / "__init__.py").exists()


def _imports(path):
    """Absolute names of the modules a source file imports: ``from X import
    y`` counts as X.y when that is a module of this tree, otherwise as X."""
    rel = Path(path).relative_to(SRC)
    package = ".".join(rel.parts[:-1])
    out = []
    for node in ast.walk(ast.parse(Path(path).read_text())):
        if isinstance(node, ast.Import):
            out.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                parts = package.split(".")
                parts = parts[: len(parts) - node.level + 1]
                base = ".".join(parts + ([node.module] if node.module else []))
            else:
                base = node.module
            for alias in node.names:
                candidate = f"{base}.{alias.name}"
                out.append(candidate if _is_module(candidate) else base)
    return out


ALLOWED = {
    "observe": {"argparse", "json", "os", "sys", "time", "keri.cli.gateway", "keri.cli.services.types",
                "keri.cli.services.identifiers", "keri.cli.services.secrets", "keri.cli.services.runtime",
                "keri.cli.services.group_observation", "keri.cli.common.errors"},
    "terminal": {"argparse", "os", "sys", "time", "shutil", "unicodedata", "keri.cli.gateway",
                 "keri.cli.observe", "keri.cli.services.types", "keri.cli.services.identifiers",
                 "keri.cli.services.group_observation", "keri.cli.services.runtime"},
}


@pytest.mark.parametrize("name", sorted(ALLOWED))
def test_g1_the_adapters_import_only_the_gateway_services_and_the_standard_library_they_name(name):
    path = SRC / "keri" / "cli" / f"{name}.py"
    found = set(_imports(path))
    assert found <= ALLOWED[name], found - ALLOWED[name]
    text = path.read_text()
    for banned in ("Thread(", "Timer(", "os.fork", "Popen", "signal.signal(", "curses", "termios", "input(",
                   "getpass", "\\x1b[", "\\033["):
        assert banned not in text, banned


def test_g1_no_library_service_or_gateway_module_imports_an_adapter():
    adapters = ("keri.cli.observe", "keri.cli.terminal")
    offenders = []
    for path in (SRC / "keri").rglob("*.py"):
        module = ".".join(path.relative_to(SRC).with_suffix("").parts)
        if module in adapters:
            continue
        if [m for m in _imports(path) if m.startswith(adapters)]:
            offenders.append(module)
    assert offenders == []
    for path in (SRC / "keri" / "cli" / "services").rglob("*.py"):
        assert not [m for m in _imports(path) if m.startswith(("keri.cli.gateway", "keri.cli.common.catalog",
                                                               "keri.cli.common.output", "keri.cli.kli",
                                                               "keri.cli.group_capability"))], path


def test_g1_the_kli_tree_and_entry_points_are_unchanged():
    from keri.cli.common import catalog
    paths = [" ".join(p) if isinstance(p, tuple) else p for p in catalog.public_paths()]
    assert len(paths) == 110
    assert not [p for p in paths if {"observe", "terminal"} & set(p.split())]      # no new leaf
    frozen = ["setup.py", "pyproject.toml", "src/keri/cli/kli.py", "src/keri/cli/commands", "src/keri/cli/common",
              "src/keri/cli/services", "src/keri/cli/gateway.py", "src/keri/cli/group_capability.py",
              "src/keri/core", "src/keri/db", "src/keri/app", "tests/cli/p9_fixture.py"]
    diff = subprocess.run(["git", "-C", str(REPO), "diff", "--stat", PARENT, "--", *frozen], capture_output=True,
                          timeout=60)                    # working tree against the approved P9-D parent
    assert (diff.returncode, diff.stdout) == (0, b"")


@pytest.fixture
def counted(monkeypatch):
    """Every group/list operation built and every factory entered."""
    seen = types.SimpleNamespace(builds=0, factories=0)
    import dataclasses

    def wrap(real):
        def build(request, **kw):
            seen.builds += 1
            operation = real(request, **kw)

            def factory(scope):
                seen.factories += 1
                return operation.factory(scope)
            return dataclasses.replace(operation, factory=factory)
        return build
    monkeypatch.setattr(go, "group_operation", wrap(go.group_operation))
    monkeypatch.setattr(ids, "list_operation", wrap(ids.list_operation))
    return seen


class _NoStdin:
    def __getattr__(self, name):
        raise AssertionError("stdin touched")


def test_g1_one_admitted_shell_sample_runs_one_factory_and_a_refused_one_none(pending, counted, capsysbinary,
                                                                              monkeypatch):
    from keri.cli import observe
    monkeypatch.setattr(sys, "stdin", _NoStdin())
    target = pending.target
    assert observe.main(list(target_args(target))) == 0
    out, err = capsysbinary.readouterr()
    assert err == b"" and json.loads(out)["value"] == record(target, "pending", "partial_signatures")
    assert (counted.builds, counted.factories) == (1, 1)
    bad = fx.Target(target.name, "", target.pre, 0, "E" + target.said[1:-1] + ("A" if target.said[-1] != "A" else "B"))
    assert observe.main(list(target_args(bad))) == 2
    out, err = capsysbinary.readouterr()
    assert out == b"" and err.startswith(b"keri.cli.observe: INVALID_ARGUMENT: ")
    assert (counted.builds, counted.factories) == (1, 1)          # refused before the gateway


# ---------------------------------------------------------------------------
# G2 · contracts
# ---------------------------------------------------------------------------

LINE = re.compile(rb'^\{"version":1,"sample":[1-9][0-9]*,"value":\{[^\n]*\}\}\n$')
ERR = re.compile(r"^keri\.cli\.observe: ([A-Z][A-Z0-9_]*): [^\n]+\n$")


def test_g2_each_shell_sample_is_one_compact_flushed_utf8_json_line_a_second_apart(world, pending):
    target = pending.target
    s = Shell(world, *target_args(target), "--samples", "3")
    values = [s.line() for _ in range(3)]
    assert s.finish() == 0 and s.err == "" and s.unread == b"STDIN-MUST-STAY-UNREAD\n"
    for k, (raw, value) in enumerate(zip(s.lines, values), start=1):
        assert LINE.match(raw), raw
        assert list(value) == ["version", "sample", "value"]
        assert value == {"version": 1, "sample": k, "value": record(target, "pending", "partial_signatures")}
        assert raw == json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode() + b"\n"
    gaps = [b - a for a, b in zip(s.times, s.times[1:])]
    assert all(gap >= 0.95 for gap in gaps), gaps        # at least one second after each read (pipe jitter)
    direct = gateway.invoke(version=1, capability=GROUP, request=go.GroupRequest(
        keystore=ids.KeystoreSelector(name=target.name), pre=target.pre, sn=0, said=target.said),
        credential=None, policy=RunPolicy(timeout_s=30.0, lock_timeout_s=0.0),
        budget=runtime.begin_budget(RunPolicy()))
    assert dict(direct.value) == values[0]["value"]       # the adapter adds nothing to the record


USAGE = [
    ("no-name", ["--pre", "P", "--said", "P"], "MISSING_ARGUMENT"),
    ("no-pre", ["--name", "n", "--said", "P"], "MISSING_ARGUMENT"),
    ("no-said", ["--name", "n", "--pre", "P"], "MISSING_ARGUMENT"),
    ("bad-pre", ["--name", "n", "--pre", "not-a-digest", "--said", "P"], "INVALID_ARGUMENT"),
    ("said-differs", ["--name", "n", "--pre", "P", "--said", "Q"], "INVALID_ARGUMENT"),
    ("samples-0", ["--name", "n", "--pre", "P", "--said", "P", "--samples", "0"], "INVALID_ARGUMENT"),
    ("samples-61", ["--name", "n", "--pre", "P", "--said", "P", "--samples", "61"], "INVALID_ARGUMENT"),
    ("samples-sign", ["--name", "n", "--pre", "P", "--said", "P", "--samples", "+2"], "INVALID_ARGUMENT"),
    ("samples-lead", ["--name", "n", "--pre", "P", "--said", "P", "--samples", "02"], "INVALID_ARGUMENT"),
    ("samples-frac", ["--name", "n", "--pre", "P", "--said", "P", "--samples", "1.5"], "INVALID_ARGUMENT"),
    ("fd-0", ["--name", "n", "--pre", "P", "--said", "P", "--passcode-fd", "0"], "INVALID_ARGUMENT"),
    ("fd-2", ["--name", "n", "--pre", "P", "--said", "P", "--passcode-fd", "2"], "INVALID_ARGUMENT"),
    ("fd-neg", ["--name", "n", "--pre", "P", "--said", "P", "--passcode-fd", "-3"], "INVALID_ARGUMENT"),
    ("fd-text", ["--name", "n", "--pre", "P", "--said", "P", "--passcode-fd", "x"], "INVALID_ARGUMENT"),
    ("fd-repeat", ["--name", "n", "--pre", "P", "--said", "P", "--passcode-fd", "5", "--samples", "2"],
     "INVALID_ARGUMENT"),
    ("twice", ["--name", "n", "--name", "m", "--pre", "P", "--said", "P"], "INVALID_ARGUMENT"),
    ("unknown", ["--name", "n", "--pre", "P", "--said", "P", "--passcode", WRONG], "UNRECOGNIZED_ARGUMENT"),
    ("positional", ["--name", "n", "--pre", "P", "--said", "P", WRONG], "UNRECOGNIZED_ARGUMENT"),
    ("abbrev", ["--nam", "n", "--pre", "P", "--said", "P"], "UNRECOGNIZED_ARGUMENT"),
    ("sn", ["--name", "n", "--pre", "P", "--said", "P", "--sn", "1"], "UNRECOGNIZED_ARGUMENT"),
    ("node", ["--name", "n", "--pre", "P", "--said", "P", "--node", "/x.json"], "UNRECOGNIZED_ARGUMENT"),
    ("head-dir", ["--name", "n", "--pre", "P", "--said", "P", "--head-dir", "/x"], "UNRECOGNIZED_ARGUMENT"),
    ("traversal", ["--name", "..", "--pre", "P", "--said", "P"], "INVALID_ARGUMENT"),
    ("separator", ["--name", "a/b", "--pre", "P", "--said", "P"], "INVALID_ARGUMENT"),
    ("absolute", ["--name", "/abs", "--pre", "P", "--said", "P"], "INVALID_ARGUMENT"),
    ("base-up", ["--name", "n", "--base", "..", "--pre", "P", "--said", "P"], "INVALID_ARGUMENT"),
    ("control", ["--name", "n\x1b[2J", "--pre", "P", "--said", "P"], "INVALID_ARGUMENT"),
    ("missing-value", ["--name", "n", "--pre", "P", "--said"], "INVALID_ARGUMENT"),
    ("samples-huge", ["--name", "n", "--pre", "P", "--said", "P", "--samples", "9" * 5000], "INVALID_ARGUMENT"),
    ("fd-huge", ["--name", "n", "--pre", "P", "--said", "P", "--passcode-fd", "9" * 5000], "INVALID_ARGUMENT"),
]
PRE = "EKYLUMmNPZeEs77Zvclf0bSN5IN-mLfLpx2ySb-HDlk4"     # a well-formed digest; no store is ever reached


@pytest.mark.parametrize("label,argv,code", USAGE, ids=[u[0] for u in USAGE])
def test_g2_malformed_shell_input_is_usage_2_with_a_fixed_line_and_nothing_echoed(label, argv, code, world,
                                                                                  capsysbinary, counted):
    from keri.cli import observe
    argv = [{"P": PRE, "Q": "E" + PRE[1:-1] + "A"}.get(a, a) for a in argv]
    assert observe.main(argv) == 2
    out, err = capsysbinary.readouterr()
    assert out == b""
    m = ERR.match(err.decode())
    assert m and m.group(1) == code, err
    for value in (WRONG, "not-a-digest", "\x1b", "/abs", "/x", "99999"):
        assert value not in err.decode()
    assert (counted.builds, counted.factories) == (0, 0)
    assert not os.path.exists(os.path.join(world.home, ".keri", "ks"))


@pytest.mark.parametrize("value", ["9" * 5000, "0" * 5000, "1" + "0" * 4300])
def test_g2_the_terminal_refuses_an_overlong_descriptor_number_as_usage_without_echo(value, world, capsysbinary,
                                                                                     counted):
    from keri.cli import terminal
    assert terminal.main(["--name", "n", "--passcode-fd", value]) == 2
    out, err = capsysbinary.readouterr()
    assert out == b""
    assert re.fullmatch(r"keri\.cli\.terminal: INVALID_ARGUMENT: [^\n]+\n", err.decode())
    assert "0000" not in err.decode() and "9999" not in err.decode()
    assert (counted.builds, counted.factories) == (0, 0)


def test_g2_failure_kinds_map_to_the_frozen_exit_table():
    from keri.cli import observe
    from keri.cli.common.errors import EXIT_CODES, KIND_TO_CATEGORY
    from keri.cli.services.types import FAILURE_KINDS
    for kind in FAILURE_KINDS:
        assert observe.exit_code(ServiceFailure(kind=kind, code="X")) == EXIT_CODES[KIND_TO_CATEGORY[kind]]
    assert {kind: observe.exit_code(ServiceFailure(kind=kind, code="X")) for kind in
            ("invalid_input", "missing_resource", "authentication", "invalid_state", "busy", "deadline",
             "needs_input", "interrupted")} == {"invalid_input": 2, "missing_resource": 3, "authentication": 4,
                                                "invalid_state": 5, "busy": 6, "deadline": 7, "needs_input": 8,
                                                "interrupted": 130}
    for code in ("GROUP_NOT_FOUND", "GROUP_UNSUPPORTED", "STATE_INVALID", "KEYSTORE_BUSY", "KEYSTORE_NOT_FOUND",
                 "INPUT_REQUIRED", "KEYSTORE_AUTH_FAILED", "SECRET_READ_TIMEOUT", "INTERRUPTED", "NOT_A_CODE"):
        message = observe.message(code)
        assert message and "\n" not in message and "{" not in message
    assert observe.message("NOT_A_CODE") == observe.message("ANOTHER_UNKNOWN_CODE")


def test_g2_refusals_from_the_store_reach_the_shell_as_fixed_codes_and_exits(world, pending):
    target = pending.target
    third = pending.names[2]                       # a member keystore without the group
    with fx.writable(world.root, target.name, version=Vrsn_2_0) as hby:
        member = hby.habByName("member").pre
    cases = {
        "missing-keystore": (("--name", "nope", "--pre", target.pre, "--said", target.said), 3, "KEYSTORE_NOT_FOUND"),
        "unauthorized-target": (("--name", third, "--pre", target.pre, "--said", target.said), 3, "GROUP_NOT_FOUND"),
        "not-a-group": (("--name", target.name, "--pre", member, "--said", member), 2, "GROUP_UNSUPPORTED"),
    }
    for label, (argv, rc, code) in cases.items():
        res = shell(world, *argv)
        assert (res.rc, res.out) == (rc, ""), (label, res.rc, res.err)
        assert ERR.match(res.err).group(1) == code, (label, res.err)


# ---------------------------------------------------------------------------
# Terminal views
# ---------------------------------------------------------------------------

STAMP = r"view (?P<view>\d+), sample (?P<sample>\d+), at \d\d:\d\d:\d\d"
GROUP_VIEW = (r"group observation, " + STAMP + r"\n  pre: +(?P<pre>\S+)\n  sn: +0\n  said: +(?P<said>\S+)\n"
              r"  state: +(?P<state>\S+)\n  reason: +(?P<reason>\S+)\n")


def observed(t, line=None):
    """Send line (if any) and return the fields of the group view it shows."""
    if line is not None:
        t.send(line)
    seen = t.expect(GROUP_VIEW + r".*?" + re.escape(PROMPT))
    return re.search(GROUP_VIEW, seen).groupdict()


def group_cmd(target):
    return f"group {target.pre} {target.said}"


def quit_(t):
    t.send("quit")
    t.expect(r"detached")
    return t.wait()


def barrier(s, group, target, tries=5):
    """Suspend the shell client at its output barrier: just after it
    flushed a sample, while it waits for the next one, at a moment when
    nothing holds the keystore's claims (so it holds none)."""
    for _ in range(tries):
        line = s.line()
        os.kill(s.pid, signal.SIGSTOP)
        if lease_is_free(group, target):
            return line
        os.kill(s.pid, signal.SIGCONT)          # it was inside a sample: let it finish and retry
    pytest.fail("the shell client was never stopped between samples")


# ---------------------------------------------------------------------------
# G4 · real clients
# ---------------------------------------------------------------------------

ROLES = [("shell", "kill"), ("shell", "detach"), ("terminal", "kill"), ("terminal", "detach")]


@pytest.mark.parametrize("first,how", ROLES, ids=[f"{a}-first-{b}" for a, b in ROLES])
def test_g4_two_independent_clients_follow_one_group_from_pending_to_complete(world, ttys, first, how):
    """Both presentations attach to the same pending group; one detaches
    (killed, or cleanly) while the other stays alive across the writer's
    completion; the survivor observes completion; the first reattaches in
    a new process with no cached state. Reversed on fresh fixtures."""
    group = fx.GroupFixture(world.root, "g4")
    target = group.propose()
    pending_rec, complete_rec = record(target, "pending", "partial_signatures"), \
        record(target, "complete", "local_completion")
    assert group.evidence(target)["gpse"] == [(0, target.said)]
    quiet = data_digests(target.name)

    t = attach(ttys, world, "--name", target.name)
    shown = observed(t, group_cmd(target))
    assert (shown["pre"], shown["said"], shown["state"], shown["reason"], shown["sample"]) == \
        (target.pre, target.said, "pending", "partial_signatures", "1")
    s = Shell(world, *target_args(target), "--samples", "1" if (first, how) == ("shell", "detach") else "60")
    assert s.line() == {"version": 1, "sample": 1, "value": pending_rec}
    assert t.pid != s.pid and t.proc.poll() is None                     # matching pending in both, two PIDs

    if first == "shell":
        assert (s.kill() if how == "kill" else s.finish()) == (-signal.SIGKILL if how == "kill" else 0)
    elif how == "kill":
        assert t.kill() == -signal.SIGKILL
    else:
        t.eof()
        t.expect("detached")
        assert t.wait() == 0
    assert data_digests(target.name) == quiet                          # the readers wrote nothing

    signed = group.cosign(target)
    if first == "shell":                        # the terminal survives, idle at its prompt, holding nothing
        assert lease_is_free(group, target)
        group.accept(target, signed)
        shown = observed(t, "refresh")
        assert (shown["state"], shown["reason"], shown["view"], shown["sample"]) == \
            ("complete", "local_completion", "1", "2")
        done = data_digests(target.name)
        assert quit_(t) == 0
    else:                                       # the shell survives, suspended between samples under the writer
        last = barrier(s, group, target)
        assert last["value"] == pending_rec
        group.accept(target, signed)
        os.kill(s.pid, signal.SIGCONT)
        nxt = s.line()                                            # the same process emits the next sample
        assert nxt == {"version": 1, "sample": last["sample"] + 1, "value": complete_rec}
        done = data_digests(target.name)
        os.kill(s.pid, signal.SIGINT)
        assert s.finish() == 130 and ERR.match(s.err).group(1) == "INTERRUPTED"
        states = [json.loads(line)["value"]["state"] for line in s.lines]
        assert states[0] == "pending" and states[-1] == "complete" and \
            states == sorted(states, key=["pending", "complete"].index)

    if first == "shell":                        # cold reattach in a new process
        res = shell(world, *target_args(target))
        assert (res.rc, res.err, res.values) == (0, "", [{"version": 1, "sample": 1, "value": complete_rec}])
    else:
        again = attach(ttys, world, "--name", target.name)
        shown = observed(again, group_cmd(target))
        assert (shown["state"], shown["reason"], shown["view"], shown["sample"]) == \
            ("complete", "local_completion", "1", "1")
        assert quit_(again) == 0
    assert data_digests(target.name) == done
    evidence = group.evidence(target)
    assert evidence["body"] == target.said and evidence["cgms"] == target.said
    assert len(evidence["kel"]) == 1 and evidence["fon"] is not None              # one accepted inception
    assert evidence["signers"] == [0, 1] and evidence["gpse"] == evidence["gpwe"] == []
    assert lease_is_free(group, target)


# ---------------------------------------------------------------------------
# G5 · concurrency and recovery
# ---------------------------------------------------------------------------

FAST = 10.0          # far below the 30 s sample deadline a waiting lease would use up


def locks(world, pid):
    """How many lease claim attempts process pid has made so far."""
    return sum(1 for e in world.logged(pid) if e[0] == "lock")


def test_g5_a_writer_barrier_is_busy_in_both_clients_and_a_fresh_sample_recovers(world, pending, ttys):
    target = pending.target
    t = attach(ttys, world, "--name", target.name)
    first = observed(t, group_cmd(target))
    with pending.hold():
        start = time.monotonic()
        res = shell(world, *target_args(target))
        assert time.monotonic() - start < FAST                 # refused at once: lock timeout zero, no wait
        assert (res.rc, res.out) == (6, "") and ERR.match(res.err).group(1) == "KEYSTORE_BUSY"
        per_sample = locks(world, res.pid)                     # the lease claims one busy sample attempts
        assert per_sample >= 1
        before, start = locks(world, t.pid), time.monotonic()
        seen = t.command("refresh")
        assert time.monotonic() - start < FAST
        assert locks(world, t.pid) - before == per_sample      # exactly one attempt: no implicit retry
        assert seen.count("busy:") == 1 and "[KEYSTORE_BUSY]" in seen
        assert f"stale: view {first['view']}, sample 1, at " in seen and "type refresh" in seen
    res = shell(world, *target_args(target))
    assert (res.rc, res.values[0]["value"]["state"]) == (0, "pending")
    again = observed(t, "refresh")
    assert (again["view"], again["sample"], again["state"]) == (first["view"], "3", "pending")
    assert quit_(t) == 0
    assert lease_is_free(pending)


def test_g5_simultaneous_readers_and_duplicate_refreshes_are_independent_fresh_samples(world, pending, ttys):
    target = pending.target
    a, b = Shell(world, *target_args(target), "--samples", "3"), Shell(world, *target_args(target), "--samples", "3")
    t = attach(ttys, world, "--name", target.name)
    views = [observed(t, group_cmd(target)), observed(t, "refresh"), observed(t, "refresh")]
    assert [(v["view"], v["sample"], v["state"]) for v in views] == [("1", str(k), "pending") for k in (1, 2, 3)]
    for s in (a, b):
        assert s.finish() == 0 and s.err == ""
        assert [json.loads(line)["sample"] for line in s.lines] == [1, 2, 3]
        assert {json.loads(line)["value"]["state"] for line in s.lines} == {"pending"}
    assert quit_(t) == 0


def test_g5_a_passcode_that_never_arrives_times_out_with_7_in_both_clients(world, pending, ttys):
    target = pending.target
    s = Shell(world, *target_args(target), hold_open=True)
    t = attach(ttys, world, "--name", target.name, hold_open=True)
    t.send(group_cmd(target))
    t.expect("reading the passcode")
    assert s.finish() == 7 and s.lines == [] and ERR.match(s.err).group(1) == "SECRET_READ_TIMEOUT"
    seen = t.expect("protected sample complete")
    assert "timed out:" in seen and "[SECRET_READ_TIMEOUT]" in seen
    assert t.wait() == 7
    assert lease_is_free(pending)


def test_g5_interrupts_end_each_client_with_130_and_keep_what_was_already_shown(world, pending, ttys):
    target = pending.target
    s = Shell(world, *target_args(target), "--samples", "5")
    assert s.line()["value"]["state"] == "pending"
    os.kill(s.pid, signal.SIGINT)                                  # between samples
    assert s.finish() == 130 and ERR.match(s.err).group(1) == "INTERRUPTED"
    assert 1 <= len(s.lines) <= 2 and json.loads(s.lines[0])["sample"] == 1
    t = attach(ttys, world, "--name", target.name, hold_open=True)
    t.send(group_cmd(target))
    t.expect("reading the passcode")
    os.kill(t.pid, signal.SIGINT)                                  # during the protected sample's intake
    assert "[INTERRUPTED]" in t.expect("protected sample complete")
    assert t.wait() == 130
    idle = attach(ttys, world, "--name", target.name)
    os.kill(idle.pid, signal.SIGINT)                               # idle at its prompt
    idle.expect("interrupted")
    assert idle.wait() == 130
    assert lease_is_free(pending)


@pytest.mark.parametrize("samples", ["1", "3"])       # on the last sample, and with samples still to come
def test_g5_a_shell_success_that_won_a_cancellation_race_is_kept_then_ends_130(pending, monkeypatch, capsysbinary,
                                                                               samples):
    from keri.cli import observe
    real = gateway.invoke

    def racing(**kw):
        outcome = real(**kw)
        kw["budget"].cancel.mark()                  # the interrupt lands after the read completed
        return outcome
    monkeypatch.setattr(gateway, "invoke", racing)
    assert observe.main([*target_args(pending.target), "--samples", samples]) == 130
    out, err = capsysbinary.readouterr()
    assert [json.loads(line)["sample"] for line in out.splitlines()] == [1]
    assert ERR.match(err.decode()).group(1) == "INTERRUPTED"


def test_g5_an_interrupted_shell_sample_prints_nothing_and_ends_130(pending, monkeypatch, capsysbinary):
    from keri.cli import observe
    real = gateway.invoke

    def interrupted(**kw):
        kw["budget"].cancel.mark()                  # the interrupt lands before the runner's entry
        return real(**kw)
    monkeypatch.setattr(gateway, "invoke", interrupted)
    assert observe.main(list(target_args(pending.target))) == 130
    out, err = capsysbinary.readouterr()
    assert out == b"" and ERR.match(err.decode()).group(1) == "INTERRUPTED"


@pytest.fixture
def crowded(world):
    """A pending group whose proposer keystore holds 25 identifiers, hostile
    labels among them: two pages of the terminal's list."""
    group = fx.GroupFixture(world.root, "c")
    with fx.writable(world.root, group.names[group.proposer], version=Vrsn_2_0) as hby:
        for i in range(17):
            hby.makeHab(name=f"extra{i:02d}", transferable=True, version=Vrsn_2_0)
        for alias in HOSTILE:
            hby.makeHab(name=alias, transferable=True, version=Vrsn_2_0)
    group.propose()
    return group


STALE_CURSOR = "the listing is stale: type refresh to start again from page one"


def test_g5_a_transient_failure_discards_the_list_cursor_until_a_fresh_first_page(world, crowded, ttys):
    target = crowded.target
    t = attach(ttys, world, "--name", target.name)
    first = t.command("list")
    assert "more: type next for the following page" in first
    with crowded.hold():                                       # a failed refresh of page one
        seen = t.command("refresh")
        assert "busy:" in seen and "stale: view 1, sample 1, at " in seen
    assert STALE_CURSOR in t.command("next")                   # the cursor from before the gap is gone
    again = t.command("refresh")                               # a manual refresh takes page one again
    assert "view 1, sample 3, at " in again and "more: type next for the following page" in again
    assert "end of list" in t.command("next")                  # and only then the next page
    second = t.command("list")
    assert "view 2, sample 1" in second and "more: type next" in second
    with crowded.hold():                                       # a failed next
        seen = t.command("next")
        assert "busy:" in seen and "stale: view 2, sample 1, at " in seen
    assert STALE_CURSOR in t.command("next")
    page = t.command("refresh")
    assert "view 2, sample 3, at " in page and "more: type next for the following page" in page
    assert "end of list" in t.command("next")                  # page two, then a failed refresh of it
    with crowded.hold():
        assert "busy:" in t.command("refresh")
    page = t.command("refresh")
    assert "view 2, sample 6, at " in page and "more: type next for the following page" in page   # page one
    assert quit_(t) == 0


def test_g5_a_new_view_whose_first_sample_fails_marks_the_previous_good_view_stale(world, crowded, ttys):
    target = crowded.target
    t = attach(ttys, world, "--name", target.name)
    assert observed(t, group_cmd(target))["view"] == "1"
    with crowded.hold():
        seen = t.command("list")                               # a new view, busy before its first sample
        assert "busy:" in seen
        assert "stale: view 1, sample 1, at " in seen          # what is still on screen is marked stale
        assert "no sample of this view has succeeded yet" in seen
    page = t.command("refresh")                                # the refresh is of the new request
    assert "identifiers of " in page and "view 2, sample 2, at " in page
    with crowded.hold():
        seen = t.command(group_cmd(target))
        assert "stale: view 2, sample 2, at " in seen
    assert quit_(t) == 0


def test_g5_a_changed_target_starts_a_new_view_and_discards_the_old_cursor_and_eof_detaches(world, crowded, ttys):
    target = crowded.target
    t = attach(ttys, world, "--name", target.name)
    page = t.command("list")
    assert re.search(r"identifiers of " + re.escape(target.name) + ", view 1, sample 1, at ", page)
    assert "more: type next for the following page" in page
    shown = observed(t, group_cmd(target))
    assert (shown["view"], shown["sample"]) == ("2", "1")
    assert "no further page" in t.command("next")                 # the list cursor went with its view
    assert observed(t, "refresh")["sample"] == "2"
    page = t.command("list")
    assert "view 3, sample 1, at " in page
    page = t.command("next")
    assert "view 3, sample 2, at " in page and "end of list" in page
    t.eof()
    t.expect("detached")
    assert t.wait() == 0
    assert lease_is_free(crowded)


def test_g5_missing_escrow_is_never_completion_and_post_acceptance_escrow_is_accepted(world, ttys):
    gone = fx.GroupFixture(world.root, "e1")
    target = gone.propose()
    gone.tamper(lambda db: db.gpse.rem(keys=(target.pre,)))        # the pending row alone disappears
    res = shell(world, *target_args(target))
    assert (res.rc, res.values[0]["value"]) == (0, record(target, "unknown", "insufficient_evidence"))
    t = attach(ttys, world, "--name", target.name)
    shown = observed(t, group_cmd(target))
    assert (shown["state"], shown["reason"]) == ("unknown", "insufficient_evidence")
    assert quit_(t) == 0
    held = fx.GroupFixture(world.root, "e2")
    target = held.propose()
    held.accept(target, held.cosign(target), stop=fx.WITNESS_ESCROW)
    res = shell(world, *target_args(target))
    assert (res.rc, res.values[0]["value"]) == (0, record(target, "accepted", "local_kel"))
    t = attach(ttys, world, "--name", target.name)
    shown = observed(t, group_cmd(target))
    assert (shown["state"], shown["reason"]) == ("accepted", "local_kel")
    assert quit_(t) == 0


def test_g5_no_interaction_answer_or_effect_is_offered_anywhere(world, pending, ttys):
    manifest = gateway.discover(versions=(1,))
    assert [(d.id, d.effect, d.interactions, d.events) for d in manifest.descriptors] == \
        [("identifiers.list", "read", (), ()), (GROUP, "read", (), ())]
    t = attach(ttys, world, "--name", pending.target.name)
    assert "no answers, approvals, signing or other effects" in t.command("help")
    for word in ("answer", "approve", "sign", "cancel", "send", "rotate", "resume"):
        assert f"unknown command: {word}; type help" in t.command(f"{word} 1")
    assert quit_(t) == 0


def test_g5_malformed_terminal_input_is_answered_and_the_session_carries_on(world, pending, ttys):
    t = attach(ttys, world, "--name", pending.target.name)
    word = "x" * 1000                                     # below the PTY's own canonical line limit (MAX_CANON)
    assert f"unknown command: {word}; type help" in t.command(word)          # answered whole, never cut
    os.write(t.master, b"\xff\xfe list\n")
    assert "unknown command: \ufffd\ufffd; type help" in t.expect(re.escape(PROMPT))
    assert "list takes no arguments" in t.command("list everything")
    assert "usage: group PRE SAID" in t.command("group onlyone")
    assert "nothing to refresh" in t.command("refresh")
    assert t.command("") == "\n" + PROMPT                     # an empty line just prompts again
    assert "identifiers of " in t.command("list")              # and the session still works
    assert quit_(t) == 0


def test_g5_an_over_long_input_line_is_discarded_whole_and_reading_carries_on(monkeypatch):
    """A canonical-mode terminal never delivers a line this long (macOS
    stops at MAX_CANON), so the reader is fed directly: the line is
    dropped whole, never split into commands, and the next line is read."""
    import io
    from keri.cli import terminal
    stdin = io.BytesIO(b"x" * 5000 + b" quit\nlist\n")
    out = io.BytesIO()
    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(buffer=stdin))
    monkeypatch.setattr(sys, "stdout", types.SimpleNamespace(buffer=out))
    session = terminal.Session(ids.KeystoreSelector(name="n"), gateway.discover(versions=(1,)), None)
    assert session.read() == ""
    assert out.getvalue() == b"input line too long (at most 4096 bytes); ignored\n"
    assert session.read() == "list"
    assert session.read() is None


def test_g2_a_capability_the_installation_does_not_offer_is_refused_by_both_clients(world, pending, ttys):
    absent = {"P9_ABSENT": "keri.cli.group_capability"}
    target = pending.target
    res = shell(world, *target_args(target), env=absent)
    assert (res.rc, res.out, ERR.match(res.err).group(1)) == (2, "", "UNSUPPORTED_CAPABILITY")
    t = attach(ttys, world, "--name", target.name, env=absent)
    help_ = t.command("help")
    assert "offered by this installation: identifiers.list (interface v1)" in help_
    assert "this installation does not offer groups.inception" in t.command(group_cmd(target))
    assert "identifiers of " in t.command("list")              # the list capability is unaffected
    assert quit_(t) == 0


@pytest.mark.parametrize("supply", ["a-line", "an-empty-open-pipe"])
def test_g7_a_capability_not_offered_never_touches_the_borrowed_descriptor(world, pending, ttys, supply):
    absent = {"P9_ABSENT": "keri.cli.group_capability"}
    target = pending.target
    line = b"disposable-line-that-must-stay-unread\n"
    r, w = os.pipe()
    if supply == "a-line":
        os.write(w, line)
        os.close(w)
        w = None
    try:
        start = time.monotonic()
        proc = subprocess.Popen([sys.executable, "-B", "-m", OBSERVE, *target_args(target), "--passcode-fd", str(r)],
                                cwd=world.root, env=world.env(**absent), stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, pass_fds=[r],
                                start_new_session=True)
        out, err = proc.communicate(timeout=DEADLINE)
        assert time.monotonic() - start < FAST                 # refused at once: no wait on an empty pipe
        assert (proc.returncode, out) == (2, b"")
        assert ERR.match(err.decode()).group(1) == "UNSUPPORTED_CAPABILITY"
        if w is None:
            assert os.read(r, 4096) == line                    # the parent still holds the whole line
    finally:
        os.close(r)
        if w is not None:
            os.close(w)
    t = attach(ttys, world, "--name", target.name, secret="disposable", env=absent)
    assert "this installation does not offer groups.inception" in t.command(group_cmd(target))
    os.set_blocking(t.secret_r, False)
    assert os.read(t.secret_r, 4096) == b"disposable\n"       # the terminal did not read it either
    assert quit_(t) == 0


# ---------------------------------------------------------------------------
# G6 · UX and performance
# ---------------------------------------------------------------------------

ESCAPED = {"\x1b[31mred": "\\x1b[31mred", "rtl\u202eevil": "rtl\\u202eevil", "tab\tx": "tab\\x09x",
           "ls\u2028x": "ls\\u2028x", "back\\slash": "back\\\\slash", "zero\u200bwidth": "zero\\u200bwidth"}


def _evidence(name, data):
    """Keep a JSON or text record next to the test, and in P9_EVIDENCE when set."""
    out = os.environ.get("P9_EVIDENCE")
    if out:
        os.makedirs(out, exist_ok=True)
        Path(out, name).write_text(data)


def _listing(target):
    policy = RunPolicy(timeout_s=30.0, lock_timeout_s=0.0)
    outcome = gateway.invoke(version=1, capability="identifiers.list", request=ids.ListRequest(
        keystore=ids.KeystoreSelector(name=target.name)), credential=None, policy=policy,
        budget=runtime.begin_budget(policy))
    return [dict(item) for item in outcome.value["identifiers"]]


def test_g6_a_keyboard_only_walkthrough_on_a_narrow_then_resized_terminal(world, crowded, ttys):
    target = crowded.target
    items = _listing(target)
    assert len(items) == 25
    t = attach(ttys, world, "--name", target.name, cols=40, rows=24)
    help_ = t.command("help")
    for needle in ("list", "next", "group PRE SAID", "refresh", "help", "quit", "20 rows", "30 s",
                   "identifiers.list", GROUP, "nothing is retried automatically"):
        assert needle in help_, needle
    narrow = t.command("list") + t.command("next")
    assert "  1  alias:" in narrow and "     prefix: " in narrow           # one field per line when narrow
    for item in items:
        assert re.search(r"(?m)^ +prefix: " + item["prefix"] + "$", narrow), item["prefix"]
    for raw, shown in ESCAPED.items():
        assert shown in narrow and raw not in narrow
    for line in narrow.splitlines():                     # only an unbreakable identity may exceed the width
        if len(line) > 40:
            assert re.fullmatch(r" +(prefix|alias): +\S+", line), line
    t.resize(120, 40)
    wide = t.command("list")
    assert re.search(r"(?m)^ +# +alias +prefix +kind$", wide)            # a table once there is room
    for item in items[:20]:
        assert item["prefix"] in wide
    shown = observed(t, group_cmd(target))
    assert (shown["pre"], shown["said"], shown["state"]) == (target.pre, target.said, "pending")
    assert observed(t, "refresh")["sample"] == "2"
    assert quit_(t) == 0
    transcript = t.text
    assert "\x1b" not in transcript and "\u202e" not in transcript and "\u2028" not in transcript
    _evidence("W-152-terminal-walkthrough.txt", transcript)


def _fds(pid):
    out = subprocess.run(["lsof", "-n", "-P", "-p", str(pid), "-F", "f"], capture_output=True, timeout=60).stdout
    return sorted(line[1:] for line in out.decode().splitlines() if re.fullmatch(r"f\d+", line))


def _rss_kib(pid):
    return int(subprocess.run(["ps", "-o", "rss=", "-p", str(pid)], capture_output=True, timeout=60).stdout)


def _stats(values):
    return {"count": len(values), "median_s": round(statistics.median(values), 4), "max_s": round(max(values), 4)}


def test_g6_latency_over_ten_runs_and_bounds_over_sixty_samples(world, crowded, ttys, baseline_src, tmp_path):
    """Recorded, not judged: no latency threshold is invented (P9 plan G6).
    Enforced: sixty shell samples a second apart with one read at a time
    and no accumulating descriptors; sixty terminal samples likewise."""
    target = crowded.target
    long = Shell(world, *target_args(target), "--samples", "60")
    values, probes = [], {}

    def drain():                               # arrival times of the long shell's lines, as they are written
        while (value := long.line()) is not None:
            values.append(value)
            if value["sample"] in (1, 59):
                probes[value["sample"]] = (_fds(long.pid), _rss_kib(long.pid))
    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    times = {k: [] for k in ("startup", "first_list", "group", "refresh", "render", "reconnect", "shell")}
    for _ in range(10):
        start = time.monotonic()
        t = attach(ttys, world, "--name", target.name)
        times["startup"].append(time.monotonic() - start)
        for key, line in (("first_list", "list"), ("group", group_cmd(target)), ("refresh", "refresh"),
                          ("render", "help")):
            start = time.monotonic()
            t.command(line)
            times[key].append(time.monotonic() - start)
        assert quit_(t) == 0
        start = time.monotonic()
        again = attach(ttys, world, "--name", target.name)
        observed(again, group_cmd(target))
        times["reconnect"].append(time.monotonic() - start)
        assert quit_(again) == 0
        start = time.monotonic()
        assert shell(world, *target_args(target)).rc == 0
        times["shell"].append(time.monotonic() - start)

    from tests.cli.test_p9_gateway import _child
    side = baseline_side(world, tmp_path / "list-side")
    kli = {"baseline": [], "candidate": []}
    for _ in range(10):
        for label, src in (("baseline", baseline_src), ("candidate", SRC)):
            start = time.monotonic()
            assert _child(side, "list", "--name", target.name, src=src).rc == 0
            kli[label].append(time.monotonic() - start)

    t = attach(ttys, world, "--name", target.name)
    observed(t, group_cmd(target))
    tty_early = (_fds(t.pid), _rss_kib(t.pid))
    for k in range(2, 61):
        assert observed(t, "refresh")["sample"] == str(k)
    tty_late = (_fds(t.pid), _rss_kib(t.pid))
    assert quit_(t) == 0

    reader.join(timeout=2 * DEADLINE)
    assert not reader.is_alive()
    assert long.finish() == 0 and long.err == ""
    early, late = probes[1], probes[59]
    assert [v["sample"] for v in values] == list(range(1, 61))
    assert {v["value"]["state"] for v in values} == {"pending"}
    gaps = [b - a for a, b in zip(long.times, long.times[1:])]
    assert min(gaps) >= 0.95, min(gaps)                   # one read at a time, at least a second apart
    assert late[0] == early[0] and tty_late[0] == tty_early[0]     # no accumulating descriptors
    report = {"environment": {"python": sys.version.split()[0], "platform": sys.platform,
                              "identifiers": len(_listing(target))},
              "terminal": {k: _stats(v) for k, v in times.items() if k != "shell"},
              "shell_one_sample_process": _stats(times["shell"]),
              "kli_list_process": {k: _stats(v) for k, v in kli.items()},
              "shell_60": {"gap_min_s": round(min(gaps), 4), "gap_max_s": round(max(gaps), 4),
                           "fds": [len(early[0]), len(late[0])], "rss_kib": [early[1], late[1]]},
              "terminal_60": {"fds": [len(tty_early[0]), len(tty_late[0])], "rss_kib": [tty_early[1], tty_late[1]]}}
    _evidence("W-152-metrics.json", json.dumps(report, indent=1))


# ---------------------------------------------------------------------------
# G7 · security and data
# ---------------------------------------------------------------------------

def test_g7_wrong_and_missing_credentials_are_refused_and_the_secret_never_appears(world, ttys):
    group = fx.GroupFixture(world.root, "s", bran=PASSCODE)
    target = group.propose()
    with fx.writable(world.root, "plain", version=Vrsn_2_0) as hby:
        hby.makeHab(name="x", transferable=True, version=Vrsn_2_0)
    seen = []
    cases = [
        ("no-fd", {}, 8, "INPUT_REQUIRED"),
        ("env-is-ignored", {"env": {"KLI_KEYSTORE_PASSCODE": PASSCODE}}, 8, "INPUT_REQUIRED"),
        ("wrong", {"secret": WRONG}, 4, "KEYSTORE_AUTH_FAILED"),
        ("not-applicable", {"secret": PASSCODE, "name": "plain"}, 2, "PASSPHRASE_NOT_APPLICABLE"),
    ]
    for label, kw, rc, code in cases:
        name = kw.pop("name", target.name)
        res = shell(world, "--name", name, "--pre", target.pre, "--said", target.said, **kw)
        assert (res.rc, res.out) == (rc, ""), (label, res.err)
        assert ERR.match(res.err).group(1) == code, (label, res.err)
        seen.append(res.out + res.err)
    res = shell(world, *target_args(target), secret=PASSCODE)
    assert (res.rc, res.values[0]["value"]["state"]) == (0, "pending")
    seen.append(res.out + res.err)
    proc = subprocess.run([sys.executable, "-B", "-m", OBSERVE, *target_args(target), "--passcode-fd", "9"],
                          cwd=world.root, env=world.env(), stdin=subprocess.DEVNULL, capture_output=True,
                          timeout=DEADLINE)                 # descriptor 9 is not open in the child
    assert (proc.returncode, proc.stdout) == (4, b"") and ERR.match(proc.stderr.decode()).group(1) == \
        "SECRET_FD_UNSAFE"

    t = attach(ttys, world, "--name", target.name, secret=WRONG)
    assert "protected" in t.command("help")
    t.send("quit")
    t.expect("detached")
    assert t.proc.wait(timeout=DEADLINE) == 0
    assert os.read(t.secret_r, 100) == WRONG.encode() + b"\n"     # never read before a valid operation
    t.close()
    t = attach(ttys, world, "--name", target.name, secret=WRONG)
    assert "unknown command" in t.command("bogus")
    t.send(group_cmd(target))
    shown = t.expect("protected sample complete")
    assert "refused:" in shown and "[KEYSTORE_AUTH_FAILED]" in shown and "view was cleared" in shown
    assert t.wait() == 4
    seen.append(t.text)
    t = attach(ttys, world, "--name", target.name)
    assert "[INPUT_REQUIRED]" in t.command(group_cmd(target))
    assert quit_(t) == 0
    seen.append(t.text)
    t = attach(ttys, world, "--name", target.name, secret=PASSCODE)
    t.send(group_cmd(target))
    shown = t.expect("protected sample complete")
    assert re.search(r"state: +pending", shown)
    assert t.wait() == 0
    seen.append(t.text)
    logs = json.dumps(world.logged())
    for text in seen + [logs]:
        assert PASSCODE not in text and WRONG not in text


def test_g7_an_untrusted_display_prefix_is_escaped_in_both_layouts(world, pending, ttys):
    import dataclasses
    target = pending.target
    hostile = "malformed\x1b[31mPREFIX\u202eevil\x07"

    def pin(db):
        db.habs.pin(keys=target.pre, val=dataclasses.replace(db.habs.get(keys=target.pre), hid=hostile))
    pending.tamper(pin)
    t = attach(ttys, world, "--name", target.name, cols=120)
    escaped = "malformed\\x1b[31mPREFIX\\u202eevil\\x07"
    wide = t.command("list")
    assert "  #  alias" in wide and escaped in wide
    t.resize(40, 40)
    narrow = t.command("list")
    assert "prefix: " + escaped in narrow
    for page in (wide, narrow):
        assert not set(page) & {"\x1b", "\u202e", "\x07"}
    assert quit_(t) == 0


def test_g7_paths_node_roots_aliases_injected_controls_and_damaged_records(world, ttys):
    from keri.app.keeping import Keeper
    from keri.cli.services.storage import resolve_store_path
    from keri.db.basing import Baser
    from keri.core import Diger, Number
    group = fx.GroupFixture(world.root, "v")
    target = group.propose()
    quiet = data_digests(target.name)

    node = os.path.join(world.root, "node")                   # a node root holding a copy, never consulted
    for klas, tail in ((Keeper, "ks"), (Baser, "db")):
        shutil.copytree(resolve_store_path(klas, name=target.name).path, os.path.join(node, "keri", tail, "nodeonly"))
    res = shell(world, "--name", "nodeonly", "--pre", target.pre, "--said", target.said,
                env={"KLI_NODE": os.path.join(node, "profile.json"), "KLI_HEAD_DIR": node})
    assert (res.rc, ERR.match(res.err).group(1)) == (3, "KEYSTORE_NOT_FOUND")

    for klas in (Keeper, Baser):                              # a symlinked alias of the observed keystore
        real = resolve_store_path(klas, name=target.name).path
        os.symlink(real, os.path.join(os.path.dirname(real), "alias"))
    with group.hold(target):
        res = shell(world, "--name", "alias", "--pre", target.pre, "--said", target.said)
        assert (res.rc, ERR.match(res.err).group(1)) == (6, "KEYSTORE_BUSY")    # the alias cannot pass the writer
    res = shell(world, "--name", "alias", "--pre", target.pre, "--said", target.said)
    assert (res.rc, res.values[0]["value"]["state"]) == (0, "pending")

    t = attach(ttys, world, "--name", target.name)
    seen = t.command("group \x1b[2J\x07 \u202eX")
    assert "the prefix and SAID must be the same qualified self-addressing digest" in seen
    seen = t.command("bogus\u202eword")
    assert "unknown command: bogus\\u202eword; type help" in seen
    assert observed(t, group_cmd(target))["state"] == "pending"
    assert data_digests(target.name) == quiet

    group.tamper(lambda db: db.cgms.put(keys=(target.pre, Number(sn=0).qb64), val=Diger(qb64=target.said)))
    damaged = data_digests(target.name)
    res = shell(world, *target_args(target))
    assert (res.rc, res.out, ERR.match(res.err).group(1)) == (5, "", "STATE_INVALID")
    seen = t.command("refresh")
    assert "refused:" in seen and "[STATE_INVALID]" in seen and "view was cleared" in seen
    assert "nothing to refresh" in t.command("refresh")
    assert quit_(t) == 0
    assert data_digests(target.name) == damaged
    assert "\x1b" not in t.text.replace("^[", "")


def test_g7_client_reads_change_no_store_file_and_the_baseline_reopens_the_stores(world, pending, ttys,
                                                                                  baseline_src, tmp_path):
    target = pending.target
    before, digests = tree(world.home), data_digests(target.name)
    assert shell(world, *target_args(target), "--samples", "2").rc == 0
    t = attach(ttys, world, "--name", target.name)
    t.command("list")
    observed(t, group_cmd(target))
    observed(t, "refresh")
    assert quit_(t) == 0
    killed = Shell(world, *target_args(target), "--samples", "10")
    killed.line()
    assert killed.kill() == -signal.SIGKILL
    assert tree(world.home) == before                    # no journal, session file, cache or new store file
    assert data_digests(target.name) == digests
    from keri.cli.services.locking import lock_identity
    from keri.app.keeping import Keeper
    from keri.cli.services.storage import resolve_store_path
    from tests.cli.test_p9_gateway import _child
    assert lease_is_free(pending)
    side = baseline_side(world, tmp_path / "baseline-side")
    res = _child(side, "list", "--name", target.name, src=baseline_src)
    assert res.rc == 0, res.err
    assert f"member (" in res.out and f"group ({target.pre})" in res.out
    assert lock_identity(path=resolve_store_path(Keeper, name=target.name).path)   # identity still derivable


from tests.cli.test_p9_gateway import baseline_src  # noqa: E402,F401  (module-scoped e613f032 archive)
