# -*- encoding: utf-8 -*-
"""
tests.cli.services.test_node_coordination module

W-77 · ADR-011 Step (b2) Part 1 (P6-ADR011-step-b2.md at e09c8ea3): one owner
and one deadline. probe_existing takes R/run/node.lock (rank zero) and one
installation Lease over the plan's claims (rank one), publishes a bounded
R/run/node.json, lets a preflight inspection open each target once, and
unwinds in reverse into one terminal ServiceOutcome.

Part 2 is absent here. Its preflight is played by recording callbacks with a
no-store inspection object, which the packet allows for Part 1 unit tests.
Every tree lives in a private sandbox below a parent whose whole ancestor
chain is root/euid owned with no group or other write. HOME and TMPDIR must
be a scratch folder outside the real home, or the module fails to import.
"""
import ast
import contextlib
import errno
import fcntl
import inspect
import json
import logging
import os
import pwd
import select
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time

import pytest

from keri.cli.services import locking
from keri.cli.services import node_coordination as nc
from keri.cli.services import node_planning as np_
from keri.cli.services.locking import Lease, LeaseBusy
from keri.cli.services.types import (Cancellation, ExecutionBudget, Observation, ServiceFailure,
                                     ServiceOutcome)

# ---------------------------------------------------------------------------
# Isolation: scratch HOME/TMPDIR and a sandbox parent with a safe chain
# ---------------------------------------------------------------------------

REAL_HOME = os.path.realpath(pwd.getpwuid(os.geteuid()).pw_dir)


def _under(path, top):
    path = os.path.realpath(path)
    return path == top or path.startswith(top + os.sep)


def _require_scratch():
    for var in ("HOME", "TMPDIR"):
        value = os.environ.get(var, "")
        if not value or _under(value, REAL_HOME):
            raise RuntimeError(f"{var} must be a scratch folder outside the real home")
    if _under(os.path.expanduser("~"), REAL_HOME):
        raise RuntimeError("expanduser('~') resolves into the real home")


_require_scratch()


def _safe_chain(path):
    """Every directory from / to path exists, is a directory, is owned by
    root or the euid and has no group/other write (the packet's rule)."""
    if not path.startswith("/") or os.path.realpath(path) != path:
        return False
    probe = "/"
    for part in [p for p in path.split("/") if p] + [None]:
        try:
            st = os.lstat(probe)
        except OSError:
            return False
        if not stat.S_ISDIR(st.st_mode) or st.st_uid not in (0, os.geteuid()) or st.st_mode & 0o022:
            return False
        if part is None:
            return True
        probe = os.path.join(probe, part)


def _safe_parent():
    candidates = []
    if os.environ.get("KLI_TEST_SAFE_PARENT"):
        candidates.append(os.environ["KLI_TEST_SAFE_PARENT"])
    try:
        out = subprocess.run(["getconf", "DARWIN_USER_TEMP_DIR"], capture_output=True, text=True,
                             stdin=subprocess.DEVNULL, timeout=10).stdout.strip()
        if out:
            candidates.append(out)
    except (OSError, subprocess.SubprocessError):
        pass
    if os.environ.get("XDG_RUNTIME_DIR"):
        candidates.append(os.environ["XDG_RUNTIME_DIR"])
    for candidate in candidates:
        real = os.path.realpath(candidate)
        if _safe_chain(real) and not _under(real, REAL_HOME):
            return real
    raise RuntimeError("no sandbox parent with a safe ancestor chain")


SAFE_PARENT = _safe_parent()


class Box:
    """One private sandbox: R = <base>/node with R/run, lock root
    <base>/inst/keri/locks (created by the Lease)."""

    def __init__(self, base, head="node"):
        self.base = base
        self.head = os.path.join(base, head)
        self.run = os.path.join(self.head, "run")
        self.root = os.path.join(base, "inst", "keri", "locks")
        os.mkdir(self.head, 0o700)
        os.mkdir(self.run, 0o700)
        os.makedirs(os.path.dirname(self.root), 0o700, exist_ok=True)
        os.chmod(os.path.join(base, "inst"), 0o700)

    def address(self, **over):
        fields = dict(head_dir=self.head, name="witness", base="", alias="east", http_port=5631, tcp_port=5632)
        fields.update(over)
        return np_.NodeAddress(**fields)

    @property
    def lock(self):
        return os.path.join(self.run, "node.lock")

    @property
    def meta(self):
        return os.path.join(self.run, "node.json")


def _make_box(head="node"):
    base = os.path.realpath(tempfile.mkdtemp(prefix="w77-", dir=SAFE_PARENT))
    return Box(base, head)


def _rmtree(base):
    for dirpath, dirnames, _ in os.walk(base):
        for d in dirnames:
            with contextlib.suppress(OSError):
                os.chmod(os.path.join(dirpath, d), 0o700, follow_symlinks=False)
    with contextlib.suppress(OSError):
        os.chmod(base, 0o700)
    shutil.rmtree(base, ignore_errors=True)


@pytest.fixture
def box():
    b = _make_box()
    try:
        yield b
    finally:
        _rmtree(b.base)


@pytest.fixture
def box2():
    b = _make_box()
    try:
        yield b
    finally:
        _rmtree(b.base)


# ---------------------------------------------------------------------------
# Spies: audit-hook path/kill recorder with a positive control
# ---------------------------------------------------------------------------

_SPY = {"armed": False, "events": []}


def _hook(event, args):
    if _SPY["armed"] and (event == "open" or event.startswith(("os.", "signal.", "socket."))):
        _SPY["events"].append((event, args))


sys.addaudithook(_hook)   # inert unless spying() is active


@contextlib.contextmanager
def spying():
    events = []
    _SPY["events"] = events
    _SPY["armed"] = True
    try:
        yield events
    finally:
        _SPY["armed"] = False


def outside(events, base):
    """Absolute string paths touched outside the sandbox ("/" is the walk start)."""
    bad = []
    for _event, args in events:
        for a in args if isinstance(args, tuple) else (args,):
            if isinstance(a, str) and a.startswith("/") and not (a == "/" or a == base or a.startswith(base + "/")):
                bad.append(a)
    return bad


def kills(events):
    return [e for e, _ in events if e in ("os.kill", "os.killpg") or e.startswith("signal.")]


def test_spy_positive_controls(box):
    """The recorder sees an out-of-sandbox absolute path and a kill call."""
    with spying() as events:
        os.listdir(SAFE_PARENT)
        os.kill(os.getpid(), 0)
    assert SAFE_PARENT in outside(events, box.base)
    assert kills(events) == ["os.kill"]


# ---------------------------------------------------------------------------
# Recording preflight (Part 2 stand-in) and the probe helper
# ---------------------------------------------------------------------------

KINDS = ("ks", "db", "cf", "reg", "mbx")


class Rec:
    """Recording preflight. actions maps an event name to a callable(rec):
    "preflight", "open:<kind>", "recheck:<n>" (1-based), "close:<kind>"."""

    def __init__(self, actions=None, *, close_results=None):
        self.calls = []
        self.closed = []
        self.actions = dict(actions or {})
        self.close_results = dict(close_results or {})
        self.plan = None
        self.register = None
        self.refuse = None
        self.rechecks = 0
        self.meta_seen = {}

    def _act(self, name):
        action = self.actions.get(name)
        if action is not None:
            return action(self)
        return None

    def preflight(self, plan, *, register, refuse):
        self.calls.append("preflight")
        self.plan, self.register, self.refuse = plan, register, refuse
        self._act("preflight")
        return self

    def recheck(self):
        self.rechecks += 1
        self.calls.append("recheck")
        self._act(f"recheck:{self.rechecks}")
        return None

    def open_one(self, kind):
        self.calls.append(f"open:{kind}")

        def closer(kind=kind):
            self.closed.append(kind)
            self._act(f"close:{kind}")
            return self.close_results.get(kind)

        assert self.register(closer) is None
        self._act(f"open:{kind}")
        return None

    @property
    def opens(self):
        return [c.split(":", 1)[1] for c in self.calls if c.startswith("open:")]


def budget(seconds=30.0, *, start=None):
    start = time.monotonic() if start is None else start
    return ExecutionBudget(started=start, deadline=start + seconds, cancel=Cancellation())


def probe(box, rec=None, *, address=None, bud=None, lock_timeout_s=None, select_root=None, authorized=True,
          spy=True):
    rec = rec if rec is not None else Rec()
    kwargs = dict(authorized=authorized, budget=bud if bud is not None else budget(),
                  select_root=select_root if select_root is not None else (lambda: box.root),
                  preflight=rec.preflight, lock_timeout_s=lock_timeout_s)
    target = address if address is not None else box.address()
    if not spy:
        return nc.probe_existing(target, **kwargs), rec
    with spying() as events:
        outcome = nc.probe_existing(target, **kwargs)
    assert kills(events) == []
    assert outside(events, box.base) == []
    return outcome, rec


def failure(outcome):
    assert isinstance(outcome, ServiceOutcome)
    assert outcome.value is None and isinstance(outcome.failure, ServiceFailure)
    assert dict(outcome.failure.public_details) == {}
    return outcome.failure.kind, outcome.failure.code


def ident(path):
    st = os.lstat(path)
    return st.st_dev, st.st_ino


def can_flock(path):
    fd = os.open(path, os.O_RDWR | os.O_CLOEXEC)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(fd, fcntl.LOCK_UN)
        return True
    except OSError as ex:
        assert ex.errno in (errno.EWOULDBLOCK, errno.EAGAIN)
        return False
    finally:
        os.close(fd)


def claims_free(box, address=None):
    plan = np_.plan(address or box.address())
    for claim in plan.claims:
        lease = Lease(box.root, [claim])
        try:
            lease.acquire(deadline=time.monotonic(), once=True)
        except LeaseBusy:
            return False
        lease.release()
    return True


def assert_unwound(box, address=None):
    """After any terminal outcome: no metadata, no temporaries, every lock free."""
    names = os.listdir(box.run)
    assert "node.json" not in names
    assert [n for n in names if n.endswith(".tmp")] == []
    if "node.lock" in names:
        assert can_flock(box.lock)
    if os.path.isdir(box.root):
        assert claims_free(box, address)


def write_meta(box, data, mode=0o600):
    fd = os.open(box.meta, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    os.chmod(box.meta, mode)


def meta_bytes(pid=999_999, generation="0123456789abcdef0123456789abcdef", state="ready", pad=0):
    body = json.dumps({"schema_version": "1", "pid": pid, "generation": generation, "state": state},
                      separators=(",", ":"))
    return (body + " " * pad).encode("utf-8")


def read_meta_in(rec, box):
    """Action: record node.json as seen while the probe is inside a callback."""
    with open(box.meta, "rb") as fh:
        data = fh.read()
    st = os.lstat(box.meta)
    rec.meta_seen = dict(data=data, record=json.loads(data), mode=stat.S_IMODE(st.st_mode),
                         nlink=st.st_nlink, uid=st.st_uid)


# ---------------------------------------------------------------------------
# Call shape, validation and consent: no callback, no I/O
# ---------------------------------------------------------------------------

def test_signature_is_the_frozen_seam():
    sig = inspect.signature(nc.probe_existing)
    params = list(sig.parameters.values())
    assert [p.name for p in params] == ["address", "authorized", "budget", "select_root", "preflight",
                                        "lock_timeout_s", "role"]
    assert params[0].kind is inspect.Parameter.POSITIONAL_OR_KEYWORD
    assert all(p.kind is inspect.Parameter.KEYWORD_ONLY for p in params[1:])
    assert all(p.default is inspect.Parameter.empty for p in params[:5])
    assert params[5].default is None and params[6].default == "witness"


@pytest.mark.parametrize("authorized", [False, None, 1, "yes", "true", [True]])
def test_consent_is_required_before_any_callback_or_io(box, authorized):
    called = []
    with spying() as events:
        outcome = nc.probe_existing(box.address(), authorized=authorized, budget=budget(),
                                    select_root=lambda: called.append("root"),
                                    preflight=lambda *a, **k: called.append("pre"))
    assert failure(outcome) == ("needs_input", "CONFIRMATION_REQUIRED")
    assert called == [] and events == []
    assert outcome.observation == Observation(local="unchanged", network="not-started", cleanup="complete",
                                              stage="bootstrap", aid=None, sn=None, said=None)


@pytest.mark.parametrize("bad", [True, False, "1", -1, -0.5, float("nan"), float("inf"), [1], object()])
def test_invalid_lock_timeout_is_invalid_input(box, bad):
    called = []
    with spying() as events:
        outcome = nc.probe_existing(box.address(), authorized=True, budget=budget(),
                                    select_root=lambda: called.append("root"),
                                    preflight=lambda *a, **k: called.append("pre"), lock_timeout_s=bad)
    assert failure(outcome) == ("invalid_input", "INVALID_ARGUMENT")
    assert called == [] and events == []


@pytest.mark.parametrize("field", ["address", "budget", "select_root", "preflight"])
def test_invalid_inputs_are_invalid_input(box, field):
    called = []
    kwargs = dict(authorized=True, budget=budget(), select_root=lambda: called.append("root"),
                  preflight=lambda *a, **k: called.append("pre"))
    address = box.address()
    if field == "address":
        address = dict(head_dir=box.head, name="witness", base="", alias="east", http_port=1, tcp_port=None)
    elif field == "budget":
        kwargs["budget"] = 30.0
    else:
        kwargs[field] = "not callable"
    with spying() as events:
        outcome = nc.probe_existing(address, **kwargs)
    assert failure(outcome) == ("invalid_input", "INVALID_ARGUMENT")
    assert called == [] and events == []


def test_invalid_address_wins_over_missing_consent(box):
    outcome = nc.probe_existing("not an address", authorized=False, budget=budget(),
                                select_root=lambda: box.root, preflight=Rec().preflight)
    assert failure(outcome) == ("invalid_input", "INVALID_ARGUMENT")


def test_plan_is_recomputed_once_and_handed_to_preflight(box, monkeypatch):
    seen = []
    real = nc._plan

    def counting(address, *, role):
        seen.append((address, role))
        return real(address, role=role)

    monkeypatch.setattr(nc, "_plan", counting)
    address = box.address()
    outcome, rec = probe(box, address=address)
    assert outcome.value is not None
    # computed once at admission, then recomputed for the requested role just before preflight and lease
    assert seen == [(address, "witness"), (address, "witness")]
    assert type(rec.plan) is np_.NodePlan and rec.plan == np_.plan(address)


@pytest.mark.parametrize("when", ["cancelled", "expired"])
def test_stop_before_entry_calls_nothing(box, when):
    bud = budget(0.0 if when == "expired" else 30.0)
    if when == "cancelled":
        bud.cancel.mark()
    called = []
    with spying() as events:
        outcome = nc.probe_existing(box.address(), authorized=True, budget=bud,
                                    select_root=lambda: called.append("root"),
                                    preflight=lambda *a, **k: called.append("pre"))
    expect = ("interrupted", "INTERRUPTED") if when == "cancelled" else ("deadline", "OPERATION_TIMEOUT")
    assert failure(outcome) == expect
    assert called == [] and events == []


# ---------------------------------------------------------------------------
# Success path, order, publication and custody
# ---------------------------------------------------------------------------

def test_success_value_observation_and_order(box):
    rec = Rec({"open:cf": lambda r: read_meta_in(r, box)})
    outcome, rec = probe(box, rec)
    assert outcome.failure is None
    assert dict(outcome.value) == {"checked": True}
    assert outcome.public_warnings == ()
    assert outcome.observation == Observation(local="changed", network="not-started", cleanup="complete",
                                              stage="bootstrap", aid=None, sn=None, said=None)
    assert rec.opens == list(KINDS) == [k for k, _ in rec.plan.targets]
    assert rec.calls[0] == "preflight"
    # recheck before publication, before and after each open, and before success
    assert rec.calls.count("recheck") >= 2 * len(KINDS) + 2
    for i, call in enumerate(rec.calls):
        if call.startswith("open:"):
            assert rec.calls[i - 1] == "recheck" and rec.calls[i + 1] == "recheck"
    assert rec.closed == ["mbx", "reg", "cf", "db", "ks"]
    seen = rec.meta_seen
    assert set(seen["record"]) == {"schema_version", "pid", "generation", "state"}
    assert seen["record"]["schema_version"] == "1"
    assert seen["record"]["pid"] == os.getpid() and type(seen["record"]["pid"]) is int
    assert seen["record"]["state"] == "starting"
    assert len(seen["record"]["generation"]) == 32 and set(seen["record"]["generation"]) <= set("0123456789abcdef")
    assert seen["mode"] == 0o600 and seen["nlink"] == 1 and seen["uid"] == os.geteuid()
    assert len(seen["data"]) <= 4096
    assert_unwound(box)
    st = os.lstat(box.lock)
    assert stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o600 and st.st_nlink == 1
    assert stat.S_IMODE(os.lstat(box.root).st_mode) == 0o700
    for claim in rec.plan.claims:
        lst = os.lstat(os.path.join(box.root, claim.identity + ".lock"))
        assert stat.S_IMODE(lst.st_mode) == 0o600 and lst.st_nlink == 1


def test_locks_and_metadata_are_held_while_opening(box):
    held = {}

    def check(rec):
        held["node"] = can_flock(box.lock)
        held["claims"] = []
        for claim in rec.plan.claims:
            lease = Lease(box.root, [claim])
            try:
                lease.acquire(deadline=time.monotonic(), once=True)
                lease.release()
                held["claims"].append(False)
            except LeaseBusy:
                held["claims"].append(True)

    outcome, _ = probe(box, Rec({"open:reg": check}))
    assert outcome.value is not None
    assert held == {"node": False, "claims": [True] * 5}


def test_closers_run_while_draining_is_published_and_locks_held(box):
    seen = {}

    def at_close(rec):
        with open(box.meta, "rb") as fh:
            seen["state"] = json.loads(fh.read())["state"]
        seen["node_free"] = can_flock(box.lock)

    outcome, _ = probe(box, Rec({"close:ks": at_close}))
    assert outcome.value is not None
    assert seen == {"state": "draining", "node_free": False}


def test_second_probe_keeps_lock_inode_and_reports_unknown_local(box):
    first, _ = probe(box)
    before = ident(box.lock)
    lockfiles = sorted(os.listdir(box.root))
    gens = []
    second, _ = probe(box, Rec({"open:ks": lambda r: gens.append(json.loads(open(box.meta, "rb").read()))}))
    third, _ = probe(box, Rec({"open:ks": lambda r: gens.append(json.loads(open(box.meta, "rb").read()))}))
    assert first.observation.local == "changed"
    assert second.value is not None and third.value is not None
    assert second.observation.local == "unknown"     # native opens may create lock.mdb
    assert ident(box.lock) == before
    assert sorted(os.listdir(box.root)) == lockfiles
    assert gens[0]["generation"] != gens[1]["generation"]


def test_register_returns_none_and_refuse_never_returns(box):
    seen = {}

    def pre(rec):
        assert rec.register(lambda: None) is None
        try:
            rec.refuse("invalid_state", "INVALID_STATE")
        except BaseException as exc:   # noqa: BLE001 - inspect the private stop
            seen["type"] = type(exc)
            seen["builtin"] = type(exc).__module__ == "builtins"
            raise
        seen["returned"] = True

    outcome, rec = probe(box, Rec({"preflight": pre}))
    assert failure(outcome) == ("invalid_state", "INVALID_STATE")
    assert "returned" not in seen and seen["builtin"] is False
    assert issubclass(seen["type"], Exception)


def test_open_one_returning_a_value_is_internal(box):
    class Odd(Rec):
        def open_one(self, kind):
            super().open_one(kind)
            return False

    outcome, rec = probe(box, Odd())
    assert failure(outcome) == ("internal", "INTERNAL_ERROR")
    assert rec.opens == ["ks"] and rec.closed == ["ks"]
    assert_unwound(box)


def test_preflight_returning_a_non_inspection_is_internal(box):
    outcome, _ = nc.probe_existing(box.address(), authorized=True, budget=budget(), select_root=lambda: box.root,
                                   preflight=lambda plan, *, register, refuse: object()), None
    assert failure(outcome) == ("internal", "INTERNAL_ERROR")


# ---------------------------------------------------------------------------
# Refusals and exception mapping (the packet's table)
# ---------------------------------------------------------------------------

PAIRS = [
    ("invalid_input", "INVALID_ARGUMENT"),
    ("missing_resource", "INPUT_FILE_NOT_FOUND"),
    ("missing_resource", "KEYSTORE_NOT_FOUND"),
    ("authentication", "LOCK_UNSAFE"),
    ("authentication", "INVALID_PERMISSIONS"),
    ("invalid_state", "INVALID_STATE"),
    ("busy", "KEYSTORE_BUSY"),
    ("deadline", "OPERATION_TIMEOUT"),
    ("needs_input", "INPUT_REQUIRED"),
    ("needs_input", "CONFIRMATION_REQUIRED"),
    ("interrupted", "INTERRUPTED"),
    ("internal", "INTERNAL_ERROR"),
    ("internal", "CLEANUP_FAILED"),
]


@pytest.mark.parametrize("pair", PAIRS)
def test_preflight_refusal_maps_each_table_pair(box, pair):
    def pre(rec):
        rec.register(lambda: rec.closed.append("pre"))
        rec.refuse(*pair)

    outcome, rec = probe(box, Rec({"preflight": pre}))
    assert failure(outcome) == pair
    assert rec.closed == ["pre"] and rec.opens == []
    assert outcome.observation.local == "unchanged" and outcome.observation.cleanup == "complete"
    assert not os.path.lexists(box.lock) and not os.path.lexists(box.root)


@pytest.mark.parametrize("pair", [("invalid_state", "LOCK_UNSAFE"), ("busy", "INVALID_STATE"),
                                  ("verification", "INVALID_STATE"), ("invalid_state", "Invalid"),
                                  ("invalid_state", "INVALID_STATE\n")])
def test_refusal_outside_the_table_is_internal(box, pair):
    outcome, _ = probe(box, Rec({"open:db": lambda r: r.refuse(*pair)}))
    assert failure(outcome) == ("internal", "INTERNAL_ERROR")
    assert_unwound(box)


def test_refusal_while_opening_closes_in_reverse_and_unwinds(box):
    outcome, rec = probe(box, Rec({"open:reg": lambda r: r.refuse("invalid_state", "INVALID_STATE")}))
    assert failure(outcome) == ("invalid_state", "INVALID_STATE")
    assert rec.opens == ["ks", "db", "cf", "reg"]
    assert rec.closed == ["reg", "cf", "db", "ks"]
    assert outcome.observation.cleanup == "complete"
    assert outcome.observation.local in ("changed", "unknown")
    assert_unwound(box)


def test_refusal_cleanup_failed_flag_is_honoured(box):
    outcome, _ = probe(box, Rec({"open:db": lambda r: r.refuse("invalid_state", "INVALID_STATE",
                                                                cleanup_failed=True)}))
    assert failure(outcome) == ("invalid_state", "INVALID_STATE")
    assert outcome.observation.cleanup == "failed"
    assert_unwound(box)


def _raise(exc):
    def action(rec):
        raise exc
    return action


def _exact(cls, cleanup=False):
    exc = cls()
    exc.cleanupFailed = cleanup
    return exc


@pytest.mark.parametrize("cls,expect", [
    ("ExactTargetMissingError", ("missing_resource", "KEYSTORE_NOT_FOUND")),
    ("ExactTargetUnsafeError", ("authentication", "INVALID_PERMISSIONS")),
    ("ExactTargetChangedError", ("invalid_state", "INVALID_STATE")),
    ("ExactTargetVersionError", ("invalid_state", "INVALID_STATE")),
    ("ExactTargetExistsError", ("internal", "INTERNAL_ERROR")),
])
def test_exact_target_errors_map_by_type(box, cls, expect):
    from keri import kering
    outcome, rec = probe(box, Rec({"open:db": _raise(_exact(getattr(kering, cls)))}))
    assert failure(outcome) == expect
    assert outcome.observation.cleanup == "complete"
    assert rec.closed == ["db", "ks"]
    assert_unwound(box)


def test_exact_target_cleanup_failed_is_recorded(box):
    from keri.kering import ExactTargetVersionError
    outcome, _ = probe(box, Rec({"open:db": _raise(_exact(ExactTargetVersionError, cleanup=True))}))
    assert failure(outcome) == ("invalid_state", "INVALID_STATE")
    assert outcome.observation.cleanup == "failed"


def _swap_run(box):
    def action(rec):
        os.rename(box.run, box.run + ".old")
        os.mkdir(box.run, 0o700)
    return action


@pytest.mark.parametrize("how", ["exception", "refusal"])
def test_missing_after_admission_change_is_invalid_state(box, how):
    from keri.kering import ExactTargetMissingError

    def act(rec):
        _swap_run(box)(rec)
        if how == "exception":
            raise ExactTargetMissingError()
        rec.refuse("missing_resource", "KEYSTORE_NOT_FOUND")

    outcome, _ = probe(box, Rec({"open:db": act}))
    assert failure(outcome) == ("invalid_state", "INVALID_STATE")
    assert "node.json" not in os.listdir(box.run + ".old")
    assert can_flock(os.path.join(box.run + ".old", "node.lock"))


def test_unsafe_after_admission_change_is_invalid_state(box):
    from keri.kering import ExactTargetUnsafeError

    def act(rec):
        _swap_run(box)(rec)
        raise ExactTargetUnsafeError()

    outcome, _ = probe(box, Rec({"open:cf": act}))
    assert failure(outcome) == ("invalid_state", "INVALID_STATE")


def test_unexpected_exception_is_internal_without_text(box):
    outcome, _ = probe(box, Rec({"open:mbx": _raise(RuntimeError("zzSecretW77 " + box.head))}))
    assert failure(outcome) == ("internal", "INTERNAL_ERROR")
    text = repr(outcome) + json.dumps(dict(outcome.failure.public_details))
    assert "zzSecretW77" not in text and box.base not in text
    assert_unwound(box)


def test_lease_unsafe_from_a_callback_is_lock_unsafe(box):
    outcome, _ = probe(box, Rec({"open:ks": _raise(locking.LeaseUnsafe("x"))}))
    assert failure(outcome) == ("authentication", "LOCK_UNSAFE")


# ---------------------------------------------------------------------------
# Directory pinning, overlap and lock namespace safety
# ---------------------------------------------------------------------------

def test_unsafe_ancestor_is_invalid_permissions(box):
    os.chmod(box.base, 0o770)
    try:
        outcome, rec = probe(box)
    finally:
        os.chmod(box.base, 0o700)
    assert failure(outcome) == ("authentication", "INVALID_PERMISSIONS")
    assert rec.opens == [] and not os.path.lexists(box.lock)


@pytest.mark.parametrize("target,mode", [("head", 0o755), ("head", 0o750), ("run", 0o711), ("run", 0o600)])
def test_node_directories_must_be_private(box, target, mode):
    path = box.head if target == "head" else box.run
    os.chmod(path, mode)
    try:
        outcome, rec = probe(box)
    finally:
        os.chmod(path, 0o700)
    assert failure(outcome) == ("authentication", "INVALID_PERMISSIONS")
    assert rec.opens == [] and not os.path.lexists(box.lock)


def test_symlinked_head_is_refused(box):
    real = os.path.join(box.base, "real")
    os.rename(box.head, real)
    os.symlink(real, box.head)
    outcome, rec = probe(box)
    assert failure(outcome) == ("authentication", "INVALID_PERMISSIONS")
    assert rec.opens == [] and not os.path.lexists(os.path.join(real, "run", "node.lock"))


def test_run_that_is_a_file_is_refused(box):
    os.rmdir(box.run)
    with open(box.run, "w"):
        pass
    outcome, _ = probe(box)
    assert failure(outcome) == ("authentication", "INVALID_PERMISSIONS")


def test_missing_run_is_missing_resource(box):
    os.rmdir(box.run)
    outcome, _ = probe(box)
    assert failure(outcome) == ("missing_resource", "KEYSTORE_NOT_FOUND")
    assert not os.path.lexists(box.run)


def test_case_alias_of_head_is_never_accepted(box):
    alias = os.path.join(box.base, "NODE")
    folding = os.path.exists(alias)
    outcome, rec = probe(box, address=box.address(head_dir=alias))
    expect = ("authentication", "INVALID_PERMISSIONS") if folding else ("missing_resource", "KEYSTORE_NOT_FOUND")
    assert failure(outcome) == expect
    assert rec.opens == [] and not os.path.lexists(box.lock)


@pytest.mark.parametrize("where", ["equal", "inside", "contains"])
def test_lock_namespace_overlapping_the_node_is_lock_unsafe(box, where):
    root = {"equal": box.head, "inside": os.path.join(box.head, "locks"), "contains": box.base}[where]
    outcome, rec = probe(box, select_root=lambda: root)
    assert failure(outcome) == ("authentication", "LOCK_UNSAFE")
    assert rec.opens == [] and not os.path.lexists(box.lock)
    assert not os.path.lexists(os.path.join(box.head, "locks"))


def test_unsafe_lock_parent_is_lock_unsafe(box):
    parent = os.path.join(box.base, "inst")
    os.chmod(parent, 0o777)
    try:
        outcome, rec = probe(box)
    finally:
        os.chmod(parent, 0o700)
    assert failure(outcome) == ("authentication", "LOCK_UNSAFE")
    assert rec.opens == [] and not os.path.lexists(box.lock) and not os.path.lexists(box.root)


@pytest.mark.parametrize("bad", [None, 7, "relative/locks", "/", "/a/../b"])
def test_bad_selected_root_is_refused_before_locks(box, bad):
    outcome, rec = probe(box, select_root=lambda: bad)
    assert failure(outcome)[0] in ("internal", "authentication")
    assert rec.calls == [] or rec.opens == []
    assert not os.path.lexists(box.lock)


def test_symlinked_lock_root_ancestor_is_refused(box):
    real = os.path.join(box.base, "real-inst")
    os.rename(os.path.join(box.base, "inst"), real)
    os.symlink(real, os.path.join(box.base, "inst"))
    outcome, rec = probe(box)
    assert failure(outcome) == ("authentication", "LOCK_UNSAFE")
    assert not os.path.lexists(box.lock)


def test_hard_linked_lockfile_is_lock_unsafe(box):
    claim = np_.plan(box.address()).claims[0]
    os.makedirs(box.root, 0o700)
    os.chmod(box.root, 0o700)
    other = os.path.join(box.root, "elsewhere")
    fd = os.open(other, os.O_RDWR | os.O_CREAT, 0o600)
    os.close(fd)
    os.link(other, os.path.join(box.root, claim.identity + ".lock"))
    outcome, rec = probe(box)
    assert failure(outcome) == ("authentication", "LOCK_UNSAFE")
    assert rec.opens == []
    assert_unwound(box)
    assert os.lstat(other).st_nlink == 2


def test_select_root_change_at_a_checkpoint_is_invalid_state(box):
    roots = iter([box.root, box.root] + [os.path.join(box.base, "other")] * 50)
    outcome, rec = probe(box, select_root=lambda: next(roots))
    assert failure(outcome) == ("invalid_state", "INVALID_STATE")
    assert rec.opens == []
    assert_unwound(box)


def test_recheck_refusal_is_preserved(box):
    outcome, rec = probe(box, Rec({"recheck:3": lambda r: r.refuse("invalid_state", "INVALID_STATE")}))
    assert failure(outcome) == ("invalid_state", "INVALID_STATE")
    assert_unwound(box)


@pytest.mark.parametrize("change", ["run-mode", "head-mode", "lock-root-mode", "lockfile-swap", "node-lock-swap",
                                    "run-swap"])
def test_drift_after_admission_is_invalid_state(box, change):
    def act(rec):
        if change == "run-mode":
            os.chmod(box.run, 0o750)
        elif change == "head-mode":
            os.chmod(box.head, 0o755)
        elif change == "lock-root-mode":
            os.chmod(box.root, 0o750)
        elif change == "lockfile-swap":
            name = os.path.join(box.root, rec.plan.claims[2].identity + ".lock")
            os.unlink(name)
            os.close(os.open(name, os.O_RDWR | os.O_CREAT, 0o600))
        elif change == "node-lock-swap":
            os.unlink(box.lock)
            os.close(os.open(box.lock, os.O_RDWR | os.O_CREAT, 0o600))
            rec.new_lock = ident(box.lock)
        else:
            _swap_run(box)(rec)

    outcome, rec = probe(box, Rec({"open:cf": act}))
    for path in (box.run, box.head, box.root):
        if os.path.isdir(path):
            os.chmod(path, 0o700)
    assert failure(outcome) == ("invalid_state", "INVALID_STATE")
    assert rec.opens == ["ks", "db", "cf"]
    assert rec.closed == ["cf", "db", "ks"]
    if change == "node-lock-swap":
        assert ident(box.lock) == rec.new_lock      # the replacement is preserved, never unlinked


# ---------------------------------------------------------------------------
# T3 custody and leases: real processes
# ---------------------------------------------------------------------------

CHILD = r'''
import fcntl, json, os, sys, time
args = json.loads(sys.argv[1])
mode = args["mode"]

def out(text):
    sys.stdout.write(text + "\n")
    sys.stdout.flush()

def wait():
    sys.stdin.readline()

if mode == "hold_node":
    fd = os.open(args["path"], os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    out("READY")
    wait()
    sys.exit(0)

from keri.cli.services import node_coordination as nc
from keri.cli.services import node_planning as np_
from keri.cli.services.locking import Lease, LeaseBusy
from keri.cli.services.types import Cancellation, ExecutionBudget

address = np_.NodeAddress(**args["address"])
plan = np_.plan(address)

if mode == "hold_lease":
    lease = Lease(args["root"], [plan.claims[args["index"]]])
    lease.acquire(deadline=time.monotonic(), once=True)
    out("READY")
    wait()
    lease.release()
    sys.exit(0)

pause = args.get("pause")

class Insp:
    def recheck(self):
        return None
    def open_one(self, kind):
        if pause == "open:" + kind:
            out("PAUSED")
            wait()
        return None

def preflight(plan, *, register, refuse):
    out("PREFLIGHT")
    return Insp()

if pause == "lease":
    original = nc._ObservedLease.acquire
    def acquire(self, **kw):
        out("PAUSED")
        wait()
        return original(self, **kw)
    nc._ObservedLease.acquire = acquire

now = time.monotonic()
bud = ExecutionBudget(started=now, deadline=now + args.get("seconds", 30), cancel=Cancellation())
outcome = nc.probe_existing(address, authorized=True, budget=bud, select_root=lambda: args["root"],
                            preflight=preflight, lock_timeout_s=args.get("lock_timeout_s"))
f = outcome.failure
out("RESULT " + json.dumps({"kind": f.kind if f else None, "code": f.code if f else None,
                            "value": dict(outcome.value) if outcome.value is not None else None,
                            "cleanup": outcome.observation.cleanup}))
'''


class Child:
    """Harness-owned helper process. Only its Popen handle is ever killed."""

    def __init__(self, **args):
        if "address" in args and isinstance(args["address"], np_.NodeAddress):
            a = args["address"]
            args["address"] = dict(head_dir=a.head_dir, name=a.name, base=a.base, alias=a.alias,
                                   http_port=a.http_port, tcp_port=a.tcp_port)
        self.p = subprocess.Popen([sys.executable, "-c", CHILD, json.dumps(args)], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.buf = b""

    def line(self, timeout=30.0):
        end = time.monotonic() + timeout
        while b"\n" not in self.buf:
            left = end - time.monotonic()
            if left <= 0:
                raise AssertionError("child did not answer: " + self.p.stderr.read1(4096).decode(errors="replace")
                                     if self.p.poll() is not None else "child did not answer")
            ready, _, _ = select.select([self.p.stdout], [], [], left)
            if ready:
                chunk = os.read(self.p.stdout.fileno(), 4096)
                if not chunk:
                    raise AssertionError("child exited: " + self.p.stderr.read().decode(errors="replace"))
                self.buf += chunk
        text, self.buf = self.buf.split(b"\n", 1)
        return text.decode()

    def expect(self, word):
        got = self.line()
        while got != word and not got.startswith("RESULT"):
            got = self.line()
        assert got == word, got

    def go(self):
        self.p.stdin.write(b"\n")
        self.p.stdin.flush()

    def result(self):
        got = self.line()
        while not got.startswith("RESULT "):
            got = self.line()
        self.p.wait(timeout=30)
        return json.loads(got[len("RESULT "):])

    def close(self):
        if self.p.poll() is None:
            self.p.kill()
        self.p.wait(timeout=30)
        for stream in (self.p.stdin, self.p.stdout, self.p.stderr):
            with contextlib.suppress(OSError):
                stream.close()


@pytest.fixture
def children():
    made = []

    def spawn(**args):
        child = Child(**args)
        made.append(child)
        return child

    try:
        yield spawn
    finally:
        for child in made:
            child.close()


def test_node_lock_holder_makes_probe_busy_before_the_lease(box, children):
    holder = children(mode="hold_node", path=box.lock)
    holder.expect("READY")
    start = time.monotonic()
    outcome, rec = probe(box, lock_timeout_s=0.3)
    elapsed = time.monotonic() - start
    assert failure(outcome) == ("busy", "KEYSTORE_BUSY")
    assert 0.3 <= elapsed < 5
    assert rec.calls == ["preflight"] and rec.opens == []
    assert not os.path.lexists(box.root)          # rank one never started
    assert "node.json" not in os.listdir(box.run)
    holder.go()


def test_release_during_wait_lets_the_probe_proceed(box, children):
    holder = children(mode="hold_node", path=box.lock)
    holder.expect("READY")
    timer = threading.Timer(0.3, holder.go)
    timer.start()
    try:
        outcome, rec = probe(box, lock_timeout_s=10)
    finally:
        timer.cancel()
    assert outcome.value is not None and rec.opens == list(KINDS)


def test_same_head_with_different_labels_contends_before_stores(box, children):
    a = children(mode="probe", pause="open:ks", root=box.root, address=box.address(name="alpha", alias="one"))
    a.expect("PREFLIGHT")
    a.expect("PAUSED")
    outcome, rec = probe(box, address=box.address(name="beta", alias="two"), lock_timeout_s=0)
    assert failure(outcome) == ("busy", "KEYSTORE_BUSY")
    assert rec.opens == []
    a.go()
    assert a.result()["value"] == {"checked": True}


def test_distinct_heads_proceed_concurrently(box, box2, children):
    a = children(mode="probe", pause="open:mbx", root=box.root, address=box.address())
    a.expect("PREFLIGHT")
    a.expect("PAUSED")
    outcome, rec = probe(box2, lock_timeout_s=0)
    assert outcome.value is not None and rec.opens == list(KINDS)
    a.go()
    assert a.result()["value"] == {"checked": True}


@pytest.mark.parametrize("index", range(5))
def test_each_claim_holder_makes_probe_busy(box, children, index):
    os.makedirs(box.root, 0o700, exist_ok=True)
    holder = children(mode="hold_lease", root=box.root, index=index, address=box.address())
    holder.expect("READY")
    outcome, rec = probe(box, lock_timeout_s=0.2)
    assert failure(outcome) == ("busy", "KEYSTORE_BUSY")
    assert rec.opens == []
    assert can_flock(box.lock)                     # rank zero released again
    assert "node.json" not in os.listdir(box.run)
    holder.go()


def test_probe_holds_every_identity_reciprocally(box, children):
    a = children(mode="probe", pause="open:mbx", root=box.root, address=box.address())
    a.expect("PREFLIGHT")
    a.expect("PAUSED")
    assert not can_flock(box.lock)
    plan = np_.plan(box.address())
    for claim in plan.claims:
        lease = Lease(box.root, [claim])
        with pytest.raises(LeaseBusy):
            lease.acquire(deadline=time.monotonic(), once=True)
    a.go()
    assert a.result() == {"kind": None, "code": None, "value": {"checked": True}, "cleanup": "complete"}
    assert can_flock(box.lock) and claims_free(box)


def test_node_lock_is_taken_before_one_lease(box, monkeypatch):
    order = []
    real_flock = nc._flock
    real_acquire = nc._ObservedLease.acquire

    def flock(fd, op):
        if op & fcntl.LOCK_EX:
            order.append("node")
        return real_flock(fd, op)

    def acquire(self, **kw):
        order.append("lease")
        return real_acquire(self, **kw)

    monkeypatch.setattr(nc, "_flock", flock)
    monkeypatch.setattr(nc._ObservedLease, "acquire", acquire)
    outcome, _ = probe(box)
    assert outcome.value is not None
    assert order == ["node", "lease"]


def test_node_flock_fault_is_lock_unsafe(box, monkeypatch):
    def flock(fd, op):
        if op & fcntl.LOCK_EX:
            raise OSError(errno.EIO, "io")
        return fcntl.flock(fd, op)

    monkeypatch.setattr(nc, "_flock", flock)
    outcome, rec = probe(box)
    assert failure(outcome) == ("authentication", "LOCK_UNSAFE")
    assert rec.opens == [] and not os.path.lexists(box.root)
    assert can_flock(box.lock)


def test_partial_lease_acquire_is_unwound(box):
    claims = np_.plan(box.address()).claims
    os.makedirs(box.root, 0o700)
    os.chmod(box.root, 0o700)
    bad = os.path.join(box.root, claims[1].identity + ".lock")
    os.close(os.open(bad, os.O_RDWR | os.O_CREAT, 0o644))
    os.chmod(bad, 0o644)
    outcome, rec = probe(box)
    assert failure(outcome) == ("authentication", "LOCK_UNSAFE")
    assert rec.opens == [] and outcome.observation.cleanup == "complete"
    os.chmod(bad, 0o600)
    assert_unwound(box)


def test_partial_acquire_release_evidence_is_kept(box, monkeypatch):
    claims = np_.plan(box.address()).claims
    os.makedirs(box.root, 0o700)
    os.chmod(box.root, 0o700)
    bad = os.path.join(box.root, claims[1].identity + ".lock")
    os.close(os.open(bad, os.O_RDWR | os.O_CREAT, 0o644))
    os.chmod(bad, 0o644)
    real = locking.Lease.release
    calls = []

    def release(self):
        result = real(self)
        calls.append(result)
        return ("zz",) if len(calls) == 1 else result

    monkeypatch.setattr(locking.Lease, "release", release)
    outcome, _ = probe(box)
    assert failure(outcome) == ("authentication", "LOCK_UNSAFE")
    assert len(calls) >= 2                          # the internal unwind and the owner's release
    assert outcome.observation.cleanup == "failed"  # a later empty release cannot erase it


@pytest.mark.parametrize("how", ["identities", "raises"])
def test_observed_release_failure_blocks_success(box, monkeypatch, how):
    real = locking.Lease.release

    def release(self):
        result = real(self)
        if how == "raises":
            raise OSError(errno.EIO, "io")
        return ("zz",)

    monkeypatch.setattr(locking.Lease, "release", release)
    outcome, rec = probe(box)
    assert failure(outcome) == ("internal", "CLEANUP_FAILED")
    assert outcome.observation.cleanup == "failed"
    assert rec.closed == ["mbx", "reg", "cf", "db", "ks"]
    assert can_flock(box.lock) and "node.json" not in os.listdir(box.run)


def test_release_interrupt_unwinds_the_rest_and_propagates(box, monkeypatch):
    real = locking.Lease.release

    def release(self):
        real(self)
        raise KeyboardInterrupt

    monkeypatch.setattr(locking.Lease, "release", release)
    with pytest.raises(KeyboardInterrupt):
        probe(box, spy=False)
    assert can_flock(box.lock) and "node.json" not in os.listdir(box.run)


@pytest.mark.parametrize("failing", ["ks", "cf", "mbx"])
def test_closer_failure_keeps_closing_siblings(box, failing):
    outcome, rec = probe(box, Rec({f"close:{failing}": _raise(OSError(errno.EIO, "io"))}))
    assert failure(outcome) == ("internal", "CLEANUP_FAILED")
    assert outcome.observation.cleanup == "failed"
    assert rec.closed == ["mbx", "reg", "cf", "db", "ks"]
    assert_unwound(box)


def test_closer_returning_a_value_is_unknown_custody(box):
    outcome, rec = probe(box, Rec(close_results={"reg": False}))
    assert failure(outcome) == ("internal", "CLEANUP_FAILED")
    assert outcome.observation.cleanup == "unknown"
    assert rec.closed == ["mbx", "reg", "cf", "db", "ks"]


def test_primary_failure_survives_cleanup_failure(box):
    rec = Rec({"open:reg": lambda r: r.refuse("invalid_state", "INVALID_STATE"),
               "close:db": _raise(OSError(errno.EIO, "io"))})
    outcome, rec = probe(box, rec)
    assert failure(outcome) == ("invalid_state", "INVALID_STATE")
    assert outcome.observation.cleanup == "failed"
    assert rec.closed == ["reg", "cf", "db", "ks"]
    assert_unwound(box)


def test_closer_interrupt_finishes_custody_then_propagates(box):
    rec = Rec({"close:cf": _raise(KeyboardInterrupt())})
    with pytest.raises(KeyboardInterrupt):
        probe(box, rec, spy=False)
    assert rec.closed == ["mbx", "reg", "cf", "db", "ks"]
    assert_unwound(box)


def test_register_after_return_is_refused(box):
    outcome, rec = probe(box)
    assert outcome.value is not None
    with pytest.raises(Exception):
        rec.register(lambda: None)


# ---------------------------------------------------------------------------
# T4 time and stop: injected clock and cancellation
# ---------------------------------------------------------------------------

class Clock:
    def __init__(self, t=1000.0):
        self.t = t
        self.sleeps = []
        self.on_sleep = None

    def now(self):
        return self.t

    def sleep(self, seconds):
        assert 0 <= seconds <= 0.05 + 1e-9
        self.sleeps.append(seconds)
        self.t += seconds
        if self.on_sleep is not None:
            self.on_sleep(self)


@pytest.fixture
def clock(monkeypatch):
    c = Clock()
    monkeypatch.setattr(nc, "_now", c.now)
    monkeypatch.setattr(nc, "_sleep", c.sleep)
    return c


def fbudget(clock, seconds=5.0):
    return ExecutionBudget(started=clock.t, deadline=clock.t + seconds, cancel=Cancellation())


def test_cancel_during_preflight_stops_before_locks(box, clock):
    bud = fbudget(clock)
    outcome, rec = probe(box, Rec({"preflight": lambda r: bud.cancel.mark()}), bud=bud)
    assert failure(outcome) == ("interrupted", "INTERRUPTED")
    assert rec.opens == [] and not os.path.lexists(box.lock)


def test_expiry_during_preflight_is_deadline(box, clock):
    bud = fbudget(clock)

    def jump(rec):
        clock.t += 10

    outcome, rec = probe(box, Rec({"preflight": jump}), bud=bud)
    assert failure(outcome) == ("deadline", "OPERATION_TIMEOUT")
    assert rec.opens == [] and not os.path.lexists(box.lock)


@pytest.mark.parametrize("timeout,seconds,expect", [(None, 5.0, 5.0), (1.0, 5.0, 1.0), (100.0, 5.0, 5.0)])
def test_one_absolute_deadline_bounds_the_node_wait(box, clock, children, timeout, seconds, expect):
    holder = children(mode="hold_node", path=box.lock)
    holder.expect("READY")
    bud = fbudget(clock, seconds)
    start = clock.t
    outcome, rec = probe(box, bud=bud, lock_timeout_s=timeout)
    assert failure(outcome) == ("busy", "KEYSTORE_BUSY")
    assert expect <= clock.t - start < expect + 0.06
    assert clock.sleeps and max(clock.sleeps) <= 0.05
    assert rec.opens == []
    holder.go()


def test_zero_lock_timeout_is_one_attempt(box, clock, children, monkeypatch):
    holder = children(mode="hold_node", path=box.lock)
    holder.expect("READY")
    attempts = []
    real = nc._flock

    def flock(fd, op):
        if op & fcntl.LOCK_EX:
            attempts.append(op)
        return real(fd, op)

    monkeypatch.setattr(nc, "_flock", flock)
    outcome, _ = probe(box, bud=fbudget(clock), lock_timeout_s=0)
    assert failure(outcome) == ("busy", "KEYSTORE_BUSY")
    assert attempts == [fcntl.LOCK_EX | fcntl.LOCK_NB] and clock.sleeps == []
    holder.go()


@pytest.mark.parametrize("index", [0, 4])
def test_lease_wait_uses_the_same_clock_and_deadline(box, clock, children, index):
    os.makedirs(box.root, 0o700, exist_ok=True)
    holder = children(mode="hold_lease", root=box.root, index=index, address=box.address())
    holder.expect("READY")
    start = clock.t
    outcome, rec = probe(box, bud=fbudget(clock, 3.0), lock_timeout_s=2.0)
    assert failure(outcome) == ("busy", "KEYSTORE_BUSY")
    assert 2.0 <= clock.t - start < 2.06 and max(clock.sleeps) <= 0.05
    assert can_flock(box.lock) and rec.opens == []
    holder.go()


def test_cancel_while_waiting_is_interrupted(box, clock, children):
    holder = children(mode="hold_node", path=box.lock)
    holder.expect("READY")
    bud = fbudget(clock)

    def mark(c):
        if len(c.sleeps) == 3:
            bud.cancel.mark()

    clock.on_sleep = mark
    outcome, _ = probe(box, bud=bud)
    assert failure(outcome) == ("interrupted", "INTERRUPTED")
    assert len(clock.sleeps) == 3
    holder.go()


def test_cancel_between_locks_is_interrupted(box, clock, monkeypatch):
    bud = fbudget(clock)
    real = nc._ObservedLease.acquire

    def acquire(self, **kw):
        bud.cancel.mark()
        return real(self, **kw)

    monkeypatch.setattr(nc._ObservedLease, "acquire", acquire)
    outcome, rec = probe(box, bud=bud)
    assert failure(outcome) == ("interrupted", "INTERRUPTED")
    assert rec.opens == [] and can_flock(box.lock) and claims_free(box)


@pytest.mark.parametrize("event", ["cancel", "late"])
def test_after_node_grant_cancel_or_late_grant_stops(box, clock, monkeypatch, event):
    bud = fbudget(clock)
    real = nc._flock

    def flock(fd, op):
        result = real(fd, op)
        if op & fcntl.LOCK_EX:
            if event == "cancel":
                bud.cancel.mark()
            else:
                clock.t += 10
        return result

    monkeypatch.setattr(nc, "_flock", flock)
    outcome, rec = probe(box, bud=bud)
    expect = ("interrupted", "INTERRUPTED") if event == "cancel" else ("busy", "KEYSTORE_BUSY")
    assert failure(outcome) == expect
    assert rec.opens == [] and not os.path.lexists(box.root)
    assert can_flock(box.lock)


def test_late_lease_grant_is_busy(box, clock, monkeypatch):
    real = nc._ObservedLease.acquire

    def acquire(self, **kw):
        result = real(self, **kw)
        clock.t += 10
        return result

    monkeypatch.setattr(nc._ObservedLease, "acquire", acquire)
    outcome, rec = probe(box, bud=fbudget(clock))
    assert failure(outcome) == ("busy", "KEYSTORE_BUSY")
    assert rec.opens == [] and claims_free(box)


@pytest.mark.parametrize("where", ["open:ks", "open:reg", "recheck:2"])
def test_cancel_after_blocking_opens_unwinds_everything(box, clock, where):
    bud = fbudget(clock)
    outcome, rec = probe(box, Rec({where: lambda r: bud.cancel.mark()}), bud=bud)
    assert failure(outcome) == ("interrupted", "INTERRUPTED")
    assert rec.closed == list(reversed(rec.opens))
    assert outcome.observation.cleanup == "complete"
    assert_unwound(box)


def test_expiry_inside_an_open_is_deadline_and_cleanup_still_runs(box, clock):
    bud = fbudget(clock)

    def jump(rec):
        clock.t += 10

    outcome, rec = probe(box, Rec({"open:db": jump}), bud=bud)
    assert failure(outcome) == ("deadline", "OPERATION_TIMEOUT")
    assert rec.closed == ["db", "ks"] and outcome.observation.cleanup == "complete"
    assert_unwound(box)


def test_cancel_at_publication_stops_before_any_open(box, clock, monkeypatch):
    bud = fbudget(clock)
    real = nc._write

    def write(fd, data):
        bud.cancel.mark()
        return real(fd, data)

    monkeypatch.setattr(nc, "_write", write)
    outcome, rec = probe(box, bud=bud)
    assert failure(outcome) == ("interrupted", "INTERRUPTED")
    assert rec.opens == []
    assert_unwound(box)


def test_no_handlers_threads_or_streams(box, capsys, caplog):
    caplog.set_level(logging.DEBUG)
    handlers = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGALRM)}
    threads = threading.active_count()
    ok, _ = probe(box)
    bad, _ = probe(box, Rec({"open:db": _raise(RuntimeError("zzSecretW77"))}))
    assert ok.value is not None and failure(bad) == ("internal", "INTERNAL_ERROR")
    assert {s: signal.getsignal(s) for s in handlers} == handlers
    assert threading.active_count() == threads
    out, err = capsys.readouterr()
    assert out == "" and err == ""
    assert caplog.records == []


@pytest.mark.parametrize("exc", [KeyboardInterrupt, SystemExit])
def test_base_exception_unwinds_and_propagates(box, exc):
    rec = Rec({"open:cf": _raise(exc())})
    with pytest.raises(exc):
        probe(box, rec, spy=False)
    assert rec.closed == ["cf", "db", "ks"]
    assert_unwound(box)


# ---------------------------------------------------------------------------
# T6 metadata and crash discipline
# ---------------------------------------------------------------------------

def test_stale_record_is_replaced_and_removed(box):
    write_meta(box, meta_bytes(state="ready"))
    rec = Rec({"open:ks": lambda r: read_meta_in(r, box)})
    outcome, rec = probe(box, rec)
    assert outcome.value is not None
    assert rec.meta_seen["record"]["state"] == "starting"
    assert rec.meta_seen["record"]["generation"] != "0123456789abcdef0123456789abcdef"
    assert_unwound(box)


def test_reused_pid_with_new_generation_is_never_trusted(box):
    write_meta(box, meta_bytes(pid=os.getpid(), state="ready"))
    rec = Rec({"open:ks": lambda r: read_meta_in(r, box)})
    outcome, rec = probe(box, rec)
    assert outcome.value is not None
    assert rec.meta_seen["record"]["pid"] == os.getpid()
    assert rec.meta_seen["record"]["generation"] != "0123456789abcdef0123456789abcdef"


def test_exactly_4096_bytes_is_accepted(box):
    data = meta_bytes()
    data += b" " * (4096 - len(data))
    assert len(data) == 4096
    write_meta(box, data)
    outcome, _ = probe(box)
    assert outcome.value is not None
    assert_unwound(box)


MALFORMED = {
    "4097": meta_bytes(pad=4097 - len(meta_bytes())),
    "duplicate": b'{"schema_version":"1","pid":5,"pid":6,"generation":"0123456789abcdef0123456789abcdef","state":"ready"}',
    "bool-pid": meta_bytes(pid=True),
    "zero-pid": meta_bytes(pid=0),
    "negative-pid": meta_bytes(pid=-4),
    "float-pid": b'{"schema_version":"1","pid":5.0,"generation":"0123456789abcdef0123456789abcdef","state":"ready"}',
    "string-pid": meta_bytes(pid="5"),
    "upper-generation": meta_bytes(generation="0123456789ABCDEF0123456789ABCDEF"),
    "short-generation": meta_bytes(generation="0123456789abcdef0123456789abcde"),
    "long-generation": meta_bytes(generation="0123456789abcdef0123456789abcdef0"),
    "bad-state": meta_bytes(state="running"),
    "version-int": b'{"schema_version":1,"pid":5,"generation":"0123456789abcdef0123456789abcdef","state":"ready"}',
    "version-2": b'{"schema_version":"2","pid":5,"generation":"0123456789abcdef0123456789abcdef","state":"ready"}',
    "extra": b'{"schema_version":"1","pid":5,"generation":"0123456789abcdef0123456789abcdef","state":"ready","x":1}',
    "missing": b'{"schema_version":"1","pid":5,"state":"ready"}',
    "partial": meta_bytes()[:40],
    "empty": b"",
    "array": b"[1,2,3]",
    "nan": b'{"schema_version":"1","pid":NaN,"generation":"0123456789abcdef0123456789abcdef","state":"ready"}',
    "not-utf8": b'{"schema_version":"1","pid":5,"generation":"\xff","state":"ready"}',
}


@pytest.mark.parametrize("name", sorted(MALFORMED))
def test_malformed_metadata_is_refused_and_preserved(box, name):
    data = MALFORMED[name]
    write_meta(box, data)
    before = ident(box.meta)
    outcome, rec = probe(box)
    assert failure(outcome) == ("invalid_state", "INVALID_STATE")
    assert rec.opens == []
    with open(box.meta, "rb") as fh:
        assert fh.read() == data
    assert ident(box.meta) == before
    assert can_flock(box.lock) and claims_free(box)


@pytest.mark.parametrize("kind", ["mode", "symlink", "hardlink", "fifo", "directory"])
def test_unsafe_metadata_is_refused_and_preserved(box, kind):
    if kind == "mode":
        write_meta(box, meta_bytes(), mode=0o644)
    elif kind == "symlink":
        target = os.path.join(box.base, "elsewhere.json")
        with open(target, "wb") as fh:
            fh.write(meta_bytes())
        os.chmod(target, 0o600)
        os.symlink(target, box.meta)
    elif kind == "hardlink":
        write_meta(box, meta_bytes())
        os.link(box.meta, os.path.join(box.base, "second"))
    elif kind == "fifo":
        os.mkfifo(box.meta, 0o600)
    else:
        os.mkdir(box.meta, 0o700)
    before = ident(box.meta)
    outcome, rec = probe(box)
    assert failure(outcome) == ("authentication", "INVALID_PERMISSIONS")
    assert rec.opens == []
    assert ident(box.meta) == before
    assert can_flock(box.lock)


def test_foreign_temporaries_are_preserved(box):
    foreign = os.path.join(box.run, ".node.json.0123456789abcdef0123456789abcdef.0.tmp")
    with open(foreign, "wb") as fh:
        fh.write(b"foreign")
    outcome, _ = probe(box)
    assert outcome.value is not None
    with open(foreign, "rb") as fh:
        assert fh.read() == b"foreign"


def test_short_writes_are_completed(box, monkeypatch):
    real = nc._write
    sizes = []

    def write(fd, data):
        sizes.append(len(data))
        return real(fd, bytes(data[:7]))

    monkeypatch.setattr(nc, "_write", write)
    rec = Rec({"open:ks": lambda r: read_meta_in(r, box)})
    outcome, rec = probe(box, rec)
    assert outcome.value is not None
    assert len(sizes) > 3 and rec.meta_seen["record"]["state"] == "starting"


@pytest.mark.parametrize("fault", ["zero-write", "file-fsync", "rename"])
def test_publication_fault_before_rename_leaves_nothing(box, monkeypatch, fault):
    if fault == "zero-write":
        monkeypatch.setattr(nc, "_write", lambda fd, data: 0)
    elif fault == "file-fsync":
        calls = []

        def fsync(fd):
            calls.append(fd)
            if len(calls) == 1:
                raise OSError(errno.EIO, "io")
            return os.fsync(fd)

        monkeypatch.setattr(nc, "_fsync", fsync)
    else:
        def rename(*a, **k):
            raise OSError(errno.EIO, "io")

        monkeypatch.setattr(nc, "_rename", rename)
    outcome, rec = probe(box)
    assert failure(outcome) == ("internal", "INTERNAL_ERROR")
    assert rec.opens == []
    assert outcome.observation.local in ("unknown", "changed")
    assert outcome.observation.cleanup == "complete"
    assert_unwound(box)


def test_directory_sync_fault_after_rename_is_tracked_and_removed(box, monkeypatch):
    calls = []

    def fsync(fd):
        calls.append(fd)
        if len(calls) == 2:          # file sync succeeded, directory sync fails
            raise OSError(errno.EIO, "io")
        return os.fsync(fd)

    monkeypatch.setattr(nc, "_fsync", fsync)
    outcome, rec = probe(box)
    assert failure(outcome) == ("internal", "INTERNAL_ERROR")
    assert rec.opens == [] and outcome.observation.local == "changed"    # node.lock was created
    assert_unwound(box)


def test_foreign_record_with_the_same_generation_is_preserved(box):
    def swap(rec):
        with open(box.meta, "rb") as fh:
            data = fh.read()
        os.unlink(box.meta)
        write_meta(box, data)
        rec.foreign = (ident(box.meta), data)

    outcome, rec = probe(box, Rec({"open:reg": swap}))
    assert failure(outcome) == ("invalid_state", "INVALID_STATE")
    assert outcome.observation.cleanup == "failed"
    assert ident(box.meta) == rec.foreign[0]
    with open(box.meta, "rb") as fh:
        assert fh.read() == rec.foreign[1]
    assert rec.closed == ["reg", "cf", "db", "ks"]
    assert can_flock(box.lock) and claims_free(box)


def test_record_removed_by_someone_else_is_a_cleanup_failure(box):
    outcome, _ = probe(box, Rec({"close:ks": lambda r: os.unlink(box.meta)}))
    assert failure(outcome) == ("internal", "CLEANUP_FAILED")
    assert outcome.observation.cleanup == "failed"
    assert can_flock(box.lock)


def test_crash_after_publication_then_restart(box, children):
    lock_before = None
    a = children(mode="probe", pause="open:db", root=box.root, address=box.address())
    a.expect("PREFLIGHT")
    a.expect("PAUSED")
    lock_before = ident(box.lock)
    with open(box.meta, "rb") as fh:
        stale = json.loads(fh.read())
    assert stale["pid"] == a.p.pid and stale["state"] == "starting"
    a.p.kill()                                    # harness-owned child, never a PID read from metadata
    a.p.wait(timeout=30)
    assert os.path.exists(box.meta)
    with spying() as events:
        outcome, rec = probe(box)
    assert kills(events) == []
    assert outcome.value is not None and rec.opens == list(KINDS)
    assert ident(box.lock) == lock_before
    assert_unwound(box)


def test_pause_after_flock_with_old_record_shows_only_busy(box, children):
    a = children(mode="probe", pause="open:db", root=box.root, address=box.address())
    a.expect("PREFLIGHT")
    a.expect("PAUSED")
    a.p.kill()
    a.p.wait(timeout=30)
    with open(box.meta, "rb") as fh:
        old = fh.read()
    b = children(mode="probe", pause="lease", root=box.root, address=box.address())
    b.expect("PREFLIGHT")
    b.expect("PAUSED")                            # b holds node.lock, old record still in place
    outcome, rec = probe(box, lock_timeout_s=0)
    assert failure(outcome) == ("busy", "KEYSTORE_BUSY")
    assert rec.opens == []
    with open(box.meta, "rb") as fh:
        assert fh.read() == old
    b.go()
    assert b.result()["value"] == {"checked": True}
    assert_unwound(box)


# ---------------------------------------------------------------------------
# Boundary: imports and privacy
# ---------------------------------------------------------------------------

def test_module_imports_stay_inside_the_boundary():
    tree = ast.parse(inspect.getsource(nc))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add("." * node.level + (node.module or ""))
    allowed = {"errno", "fcntl", "json", "math", "os", "re", "secrets", "stat", "time",
               "...kering", ".locking", ".node_planning", ".types",
               ".node_custody"}                     # W-127: the fence predicate only
    assert imported <= allowed, imported - allowed


def test_outcomes_never_carry_paths_or_handles(box):
    ok, _ = probe(box)
    bad, _ = probe(box, Rec({"open:cf": lambda r: r.refuse("invalid_state", "INVALID_STATE")}))
    for outcome in (ok, bad):
        text = repr(outcome)
        assert box.base not in text and "node.json" not in text and "node.lock" not in text


# ---------------------------------------------------------------------------
# W-77/Q1 follow-ups: architect #3831 and #3839, temporary custody
# ---------------------------------------------------------------------------

def test_replacing_a_verified_stale_record_is_a_lasting_change(box):
    first, _ = probe(box)                          # every lock entry now preexists
    assert first.value is not None
    write_meta(box, meta_bytes(state="ready"))
    outcome, _ = probe(box)
    assert outcome.value is not None
    assert outcome.observation.local == "changed"   # the prior record is gone for good
    assert_unwound(box)


def test_swapped_temporary_is_preserved_and_reported(box, monkeypatch):
    seen = {}

    def fsync(fd):
        if not seen:
            name = [n for n in os.listdir(box.run) if n.endswith(".tmp")][0]
            path = os.path.join(box.run, name)
            os.unlink(path)
            with open(path, "wb") as fh:
                fh.write(b"foreign")
            os.chmod(path, 0o600)
            seen["path"] = path
            raise OSError(errno.EIO, "io")
        return os.fsync(fd)

    monkeypatch.setattr(nc, "_fsync", fsync)
    outcome, rec = probe(box)
    assert failure(outcome) == ("internal", "INTERNAL_ERROR")
    assert outcome.observation.cleanup == "failed" and outcome.observation.local == "changed"
    with open(seen["path"], "rb") as fh:
        assert fh.read() == b"foreign"
    assert rec.opens == [] and can_flock(box.lock)


@pytest.mark.parametrize("when,err,expect", [
    ("initial", errno.EIO, ("internal", "INTERNAL_ERROR")),
    ("initial", errno.EACCES, ("authentication", "INVALID_PERMISSIONS")),
    ("checkpoint", errno.EIO, ("internal", "INTERNAL_ERROR")),
    ("checkpoint", errno.EACCES, ("invalid_state", "INVALID_STATE")),
])
def test_unrelated_io_errors_are_internal_not_permission_or_drift(box, monkeypatch, when, err, expect):
    armed = []
    real = nc._listdir

    def listdir(fd):
        if armed:
            raise OSError(err, "injected")
        return real(fd)

    monkeypatch.setattr(nc, "_listdir", listdir)
    where = "preflight" if when == "initial" else "open:db"
    outcome, rec = probe(box, Rec({where: lambda r: armed.append(True)}))
    armed.clear()
    assert failure(outcome) == expect
    assert rec.opens == ([] if when == "initial" else ["ks", "db"])
    assert_unwound(box)


@pytest.mark.parametrize("err,expect", [(errno.EIO, ("internal", "INTERNAL_ERROR")),
                                        (errno.EACCES, ("invalid_state", "INVALID_STATE"))])
def test_lock_root_walk_error_at_a_checkpoint(box, monkeypatch, err, expect):
    armed = []
    real = nc._listdir
    keri_dir = os.path.dirname(box.root)

    def listdir(fd):
        if armed and ident_fd(fd) == ident(keri_dir):     # only the lock root's own walk
            raise OSError(err, "injected")
        return real(fd)

    monkeypatch.setattr(nc, "_listdir", listdir)
    outcome, rec = probe(box, Rec({"open:db": lambda r: armed.append(True)}))
    armed.clear()
    assert failure(outcome) == expect
    assert rec.opens == ["ks", "db"]
    assert_unwound(box)


def ident_fd(fd):
    st = os.fstat(fd)
    return st.st_dev, st.st_ino


# ---------------------------------------------------------------------------
# W-105 (P7-M1 S.2): the requested role selects and pins the plan
# ---------------------------------------------------------------------------

def test_run_session_takes_role_keyword_only_after_identity():
    params = list(inspect.signature(nc.run_session).parameters.values())
    assert [p.name for p in params][-2:] == ["identity", "role"]
    assert params[-1].kind is inspect.Parameter.KEYWORD_ONLY and params[-1].default == "witness"


@pytest.mark.parametrize("role", ["backer", "Observer", "Watcher", "Mailbox", "", None, 1, b"watcher"])
def test_an_unknown_role_is_invalid_input_before_any_callback_or_io(box, role):
    called = []
    with spying() as events:
        outcome = nc.probe_existing(box.address(tcp_port=None), authorized=True, budget=budget(),
                                    select_root=lambda: called.append("root"),
                                    preflight=lambda *a, **k: called.append("pre"), role=role)
    assert failure(outcome) == ("invalid_input", "INVALID_ARGUMENT")
    assert called == [] and events == []


def test_a_mailbox_with_tcp_is_invalid_input_before_any_callback_or_io(box):
    called = []
    with spying() as events:
        outcome = nc.probe_existing(box.address(), authorized=True, budget=budget(),
                                    select_root=lambda: called.append("root"),
                                    preflight=lambda *a, **k: called.append("pre"), role="mailbox")
    assert failure(outcome) == ("invalid_input", "INVALID_ARGUMENT")
    assert called == [] and events == []


def test_a_mailbox_probe_hands_the_four_kind_plan_and_leases_four_claims(box):
    address = box.address(tcp_port=None)
    held = []

    def look(rec):
        held.append(sorted(n for n in os.listdir(box.root) if n.endswith(".lock")))

    rec = Rec({"open:mbx": look})
    with spying() as events:
        outcome = nc.probe_existing(address, authorized=True, budget=budget(), select_root=lambda: box.root,
                                    preflight=rec.preflight, role="mailbox")
    assert outcome.value == {"checked": True}
    assert outside(events, box.base) == []
    mplan = np_.plan(address, role="mailbox")
    assert rec.plan == mplan and rec.plan.role == "mailbox" and rec.opens == ["ks", "db", "cf", "mbx"]
    assert held == [sorted(c.identity + ".lock" for c in mplan.claims)]
    witness_reg = next(c for c in np_.plan(address).claims if c.kind == "reg")
    assert not os.path.exists(os.path.join(box.root, witness_reg.identity + ".lock"))
    assert_unwound(box, address)


@pytest.mark.parametrize("forge", ["other-role", "other-plan"])
def test_a_plan_differing_from_the_requested_role_is_internal_before_preflight_and_lease(box, monkeypatch, forge):
    real = nc._plan
    calls = []

    def forged(address, *, role):
        calls.append(role)
        if forge == "other-role":
            return real(address, role="witness")          # a witness plan for a mailbox request
        if len(calls) == 1:
            return real(address, role=role)
        return real(np_.NodeAddress(head_dir=address.head_dir, name="other", base="", alias="east",
                                    http_port=5631, tcp_port=None), role=role)

    monkeypatch.setattr(nc, "_plan", forged)
    rec = Rec()
    outcome = nc.probe_existing(box.address(tcp_port=None), authorized=True, budget=budget(),
                                select_root=lambda: box.root, preflight=rec.preflight, role="mailbox")
    assert failure(outcome) == ("internal", "INTERNAL_ERROR")
    assert rec.calls == [] and not os.path.exists(box.root)


def test_m1_role_fits_refuses_only_a_named_role_the_address_cannot_serve():
    from keri.cli.services.node_planning import NodeAddress
    tcp = NodeAddress(head_dir="/virtual/w105", name="post", base="east", alias="box", http_port=5631,
                      tcp_port=5632)
    http = NodeAddress(head_dir="/virtual/w105", name="post", base="east", alias="box", http_port=5631,
                       tcp_port=None)
    assert nc.role_fits(tcp, "mailbox") is False
    assert nc.role_fits(http, "mailbox") is True and nc.role_fits(tcp, "witness") is True
    assert nc.role_fits(http, "witness") is True
    # not this check's business: other types are left to the session's own validation
    assert nc.role_fits("not an address", "mailbox") is True and nc.role_fits(tcp, 5) is True
    assert nc.role_fits(tcp, "watcher") is False and nc.role_fits(http, "watcher") is True     # W-118 N.2


# ---------------------------------------------------------------------------
# W-118 (P7-W1 N.2-3): the watcher role plans, leases and probes exactly ks, db, cf
# ---------------------------------------------------------------------------

def test_a_watcher_with_tcp_is_invalid_input_before_any_callback_or_io(box):
    called = []
    with spying() as events:
        outcome = nc.probe_existing(box.address(), authorized=True, budget=budget(),
                                    select_root=lambda: called.append("root"),
                                    preflight=lambda *a, **k: called.append("pre"), role="watcher")
    assert failure(outcome) == ("invalid_input", "INVALID_ARGUMENT")
    assert called == [] and events == []


def test_a_watcher_probe_hands_the_three_kind_plan_and_leases_three_claims(box):
    address = box.address(tcp_port=None)
    held = []

    def look(rec):
        held.append(sorted(n for n in os.listdir(box.root) if n.endswith(".lock")))

    rec = Rec({"open:cf": look})
    with spying() as events:
        outcome = nc.probe_existing(address, authorized=True, budget=budget(), select_root=lambda: box.root,
                                    preflight=rec.preflight, role="watcher")
    assert outcome.value == {"checked": True}
    assert outside(events, box.base) == []
    wplan = np_.plan(address, role="watcher")
    assert rec.plan == wplan and rec.plan.role == "watcher" and rec.opens == ["ks", "db", "cf"]
    assert sorted(c.kind for c in wplan.claims) == ["cf", "db", "ks"]
    assert held == [sorted(c.identity + ".lock" for c in wplan.claims)]
    for kind in ("reg", "mbx"):
        other = next(c for c in np_.plan(address).claims if c.kind == kind)
        assert not os.path.exists(os.path.join(box.root, other.identity + ".lock"))
    assert_unwound(box, address)


def test_a_watcher_session_runs_work_under_the_three_claims(box):
    address = box.address(tcp_port=None)
    seen = []

    def work(session):
        seen.append(sorted(n for n in os.listdir(box.root) if n.endswith(".lock")))
        return {"worked": True}
    rec = Rec()
    outcome = nc.run_session(address, authorized=True, budget=budget(), select_root=lambda: box.root,
                             preflight=rec.preflight, work=work, role="watcher")
    assert outcome.value == {"worked": True} and rec.opens == ["ks", "db", "cf"]
    assert seen == [sorted(c.identity + ".lock" for c in np_.plan(address, role="watcher").claims)]
    assert_unwound(box, address)


def test_a_mailbox_plan_forged_for_a_watcher_request_is_internal_before_preflight_and_lease(box, monkeypatch):
    real = nc._plan
    monkeypatch.setattr(nc, "_plan", lambda address, *, role: real(address, role="mailbox"))
    rec = Rec()
    outcome = nc.probe_existing(box.address(tcp_port=None), authorized=True, budget=budget(),
                                select_root=lambda: box.root, preflight=rec.preflight, role="watcher")
    assert failure(outcome) == ("internal", "INTERNAL_ERROR")
    assert rec.calls == [] and not os.path.exists(box.root)


# ---------------------------------------------------------------------------
# W-127 · P8-P §B: the durable custody fence blocks every session, checked
# under rank zero before PID publication and again at every checkpoint
# ---------------------------------------------------------------------------

def _fence(box, name=".custody-v1", data=b""):
    fd = os.open(os.path.join(box.run, name), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.write(fd, data)
    os.close(fd)


@pytest.mark.parametrize("name", [".custody-v1", ".custody-v1.tmp"])
def test_p8_a_fence_refuses_before_publication_and_any_store(box, name):
    _fence(box, name)
    outcome, rec = probe(box)
    assert failure(outcome) == ("invalid_state", "INVALID_STATE")
    assert rec.opens == []
    assert not os.path.lexists(box.meta)
    assert sorted(os.listdir(box.run)) == sorted([name, "node.lock"])     # the fence is never removed
    assert can_flock(box.lock) and claims_free(box)


def test_p8_a_fence_is_checked_under_rank_zero_not_before(box):
    seen = {}

    def at_preflight(rec):
        _fence(box)                                  # appears after the pre-lock walk, before the locks
        seen["preflight"] = True

    outcome, rec = probe(box, Rec({"preflight": at_preflight}))
    assert seen == {"preflight": True}
    assert failure(outcome) == ("invalid_state", "INVALID_STATE")
    assert rec.opens == [] and not os.path.lexists(box.meta)


def test_p8_a_fence_appearing_mid_session_is_refused_at_the_next_checkpoint(box):
    outcome, rec = probe(box, Rec({"open:db": lambda r: _fence(box, ".custody-v1.tmp")}))
    assert failure(outcome) == ("invalid_state", "INVALID_STATE")
    assert rec.opens == ["ks", "db"]
    assert os.path.lexists(os.path.join(box.run, ".custody-v1.tmp"))


def test_p8_marker_free_roots_are_unchanged(box):
    outcome, rec = probe(box)
    assert outcome.failure is None and rec.opens == list(KINDS)
