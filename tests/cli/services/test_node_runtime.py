# -*- encoding: utf-8 -*-
"""
tests.cli.services.test_node_runtime module

ADR-011 Wave C core (P6-ADR011-step-c-and-daemon.md at 22ba121a): the frozen
run_node seam and closed role registry, effect-free input refusals, the ready
file, publication and signal semantics, one startup budget, the explicit
real-time Doist, and the R9 drain with its resource evidence (P6), including
non-quiescence keeping custody until process teardown (in an owned child).

Profiles, sandboxes and the run helper come from test_node_witness: each test
copies an encrypted, already provisioned witness profile into its own
sandbox, whose LMDBer and Configer roots and installation lock root are
redirected before anything runs.
"""
import ast
import errno
import fcntl
import gc
import inspect
import json
import math
import os
import signal
import socket
import stat
import subprocess
import sys
import textwrap
import threading
import time
from types import MappingProxyType, SimpleNamespace

import pytest

from keri.app import agenting, directing, habbing, indirecting
from keri.app.httping import Clienter
from keri.app.keeping import Keeper
from keri.cli.common.runtime import installation_lock_root
from keri.cli.services import node_coordination as nc
from keri.cli.services import node_mailbox as nm
from keri.cli.services import node_runtime as nr
from keri.cli.services import node_watcher as nwa
from keri.cli.services import node_witness as nw
from keri.cli.services.types import Cancellation, ExecutionBudget
from tests.cli.services.test_node_admission import sandbox  # noqa: F401
from tests.cli.services.test_node_witness import (PASSCODE, STATE, Spies, _template, assert_released, failure,  # noqa: F401
                                                  hashes, make, run, target, templates)

FROZEN = ["address", "role", "expected_aid", "authorized", "budget", "lock_timeout_s", "duration_s", "ready_name",
          "passcode", "select_root", "publish", "observe"]


def _poisoned(*pa, **kw):
    raise AssertionError("must not be called")


def call(address="poison", **over):
    start = time.monotonic()
    kw = dict(role="witness", expected_aid="BAAA", authorized=True,
              budget=ExecutionBudget(started=start, deadline=start + 30, cancel=Cancellation()),
              lock_timeout_s=None, duration_s=None, ready_name=None, passcode=_poisoned, select_root=_poisoned,
              publish=_poisoned, observe=_poisoned)
    kw.update(over)
    return nr.run_node(address, **kw)


def pair(outcome):
    return (outcome.failure.kind, outcome.failure.code)


# ---------------------------------------------------------------------------
# The frozen seam and the closed registry
# ---------------------------------------------------------------------------

def test_the_run_node_signature_is_frozen():
    params = list(inspect.signature(nr.run_node).parameters.values())
    assert [p.name for p in params] == FROZEN
    assert params[0].kind is inspect.Parameter.POSITIONAL_OR_KEYWORD
    assert all(p.kind is inspect.Parameter.KEYWORD_ONLY and p.default is inspect.Parameter.empty
               for p in params[1:])


def test_the_registry_is_closed_immutable_and_maps_witness_mailbox_watcher_and_registrar():
    from keri.cli.services import node_registrar as nrg
    from keri.cli.services import node_observer as nob
    assert isinstance(nr._DRIVERS, MappingProxyType)
    assert dict(nr._DRIVERS) == {"witness": nw, "mailbox": nm, "watcher": nwa, "registrar": nrg, "observer": nob}
    assert isinstance(nr._RESULT_VERSION, MappingProxyType)
    assert dict(nr._RESULT_VERSION) == {"witness": "1", "mailbox": "2", "watcher": "3", "registrar": "4",
                                        "observer": "5"}
    with pytest.raises(TypeError):
        nr._DRIVERS["backer"] = nw
    with pytest.raises(TypeError):
        nr._DRIVERS["watcher"] = nw
    with pytest.raises(TypeError):
        nr._RESULT_VERSION["watcher"] = "1"


def test_no_dynamic_import_by_role_token():
    tree = ast.parse(inspect.getsource(nr))
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    attrs = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    assert "importlib" not in names and "__import__" not in names and "import_module" not in attrs


@pytest.mark.parametrize("role, expected", [
    ("Observer", ("invalid_input", "INVALID_ARGUMENT")), ("Watcher", ("invalid_input", "INVALID_ARGUMENT")),
    ("Registrar", ("invalid_input", "INVALID_ARGUMENT")), ("backer", ("invalid_input", "UNSUPPORTED_CAPABILITY")),
    ("Witness", ("invalid_input", "INVALID_ARGUMENT")), ("Mailbox", ("invalid_input", "INVALID_ARGUMENT")),
    ("nope", ("invalid_input", "INVALID_ARGUMENT")),
    (5, ("invalid_input", "INVALID_ARGUMENT")), (None, ("invalid_input", "INVALID_ARGUMENT")),
])
def test_roles_outside_the_registry_are_refused_before_any_effect(role, expected):
    out = call(role=role)
    assert pair(out) == expected and out.value is None
    assert out.observation.local == "unchanged" and out.observation.network == "not-started"


BAD_INPUTS = {
    "aid empty": dict(expected_aid=""), "aid space": dict(expected_aid="B AAA"), "aid long": dict(expected_aid="B" * 257),
    "aid bytes": dict(expected_aid=b"BAAA"), "duration zero": dict(duration_s=0), "duration negative": dict(duration_s=-1.0),
    "duration nan": dict(duration_s=math.nan), "duration inf": dict(duration_s=math.inf), "duration bool": dict(duration_s=True),
    "duration text": dict(duration_s="1"), "ready slash": dict(ready_name="a/b"), "ready dotdot": dict(ready_name=".."),
    "ready hidden": dict(ready_name=".r"), "ready lock": dict(ready_name="node.lock"), "ready json": dict(ready_name="node.json"),
    "ready log": dict(ready_name="node.log"), "ready control": dict(ready_name="control"), "ready tmp": dict(ready_name="r.tmp"),
    "ready empty": dict(ready_name=""), "ready long": dict(ready_name="r" * 129), "ready nul": dict(ready_name="r\x00"),
    "publish": dict(publish=None), "observe": dict(observe="x"), "passcode": dict(passcode="secret"),
}


@pytest.mark.parametrize("case", sorted(BAD_INPUTS))
def test_bad_inputs_are_invalid_arguments_before_any_effect(case):
    out = call(**BAD_INPUTS[case])
    assert pair(out) == ("invalid_input", "INVALID_ARGUMENT")
    assert out.observation.local == "unchanged" and out.observation.network == "not-started"


def test_consent_then_passcode_are_required_before_any_effect():
    assert pair(call(authorized=False, passcode=None)) == ("needs_input", "CONFIRMATION_REQUIRED")
    assert pair(call(authorized=1)) == ("needs_input", "CONFIRMATION_REQUIRED")
    assert pair(call(passcode=None)) == ("needs_input", "INPUT_REQUIRED")


def test_a_bad_address_or_budget_is_refused_by_the_session_without_effects():
    assert pair(call(passcode=lambda: PASSCODE)) == ("invalid_input", "INVALID_ARGUMENT")
    assert pair(call(passcode=lambda: PASSCODE, budget=None)) == ("invalid_input", "INVALID_ARGUMENT")


def test_run_session_validates_its_callables():
    start = time.monotonic()
    budget = ExecutionBudget(started=start, deadline=start + 5, cancel=Cancellation())
    for kw in (dict(work=None), dict(work=lambda s: None, guard="x")):
        out = nc.run_session("poison", authorized=True, budget=budget, select_root=_poisoned, preflight=_poisoned, **kw)
        assert pair(out) == ("invalid_input", "INVALID_ARGUMENT")


# ---------------------------------------------------------------------------
# Ready file (T6 core)
# ---------------------------------------------------------------------------

def test_the_ready_file_is_a_private_atomic_copy_and_is_invalidated_at_drain(sandbox, templates):
    fx = make(sandbox, templates)
    seen = {}

    def sink(ready):
        path = os.path.join(fx.head, "run", "ready.json")
        st = os.lstat(path)
        with open(path, "rb") as f:
            seen.update(ready=ready, data=f.read(), mode=stat.S_IMODE(st.st_mode), links=st.st_nlink,
                        names=sorted(os.listdir(os.path.join(fx.head, "run"))))

    res = run(fx, ready_name="ready.json", publish=sink)
    assert failure(res) is None
    assert json.loads(seen["data"]) == seen["ready"] and seen["data"].endswith(b"\n")
    assert seen["mode"] == 0o600 and seen["links"] == 1
    assert seen["names"] == ["node.json", "node.lock", "ready.json"]            # no temporary left
    assert_released(fx)


@pytest.mark.parametrize("shape", ["file", "symlink", "directory", "fifo"])
def test_an_existing_ready_destination_is_refused_before_any_store_opens(sandbox, templates, monkeypatch, shape):
    fx = make(sandbox, templates)
    path = os.path.join(fx.head, "run", "ready.json")
    if shape == "file":
        with open(path, "wb") as f:
            f.write(b"foreign")
    elif shape == "symlink":
        os.symlink("/nonexistent", path)
    elif shape == "directory":
        os.mkdir(path, 0o700)
    else:
        os.mkfifo(path, 0o600)
    before = os.lstat(path)
    spies = Spies(monkeypatch)
    res = run(fx, ready_name="ready.json")
    assert failure(res) == ("invalid_state", "DESTINATION_EXISTS")
    assert spies.reopens == [] and res.uses["passcode"] == 0 and res.published == []
    after = os.lstat(path)
    assert (after.st_ino, after.st_mode, after.st_mtime_ns) == (before.st_ino, before.st_mode, before.st_mtime_ns)
    names = sorted(os.listdir(os.path.join(fx.head, "run")))
    assert names == ["node.lock", "ready.json"]


def test_a_destination_appearing_after_the_guard_is_never_clobbered(sandbox, templates, monkeypatch):
    fx = make(sandbox, templates)
    path = os.path.join(fx.head, "run", "ready.json")
    real = nr._Node.write_ready

    def late(node, session, ready):
        with open(path, "wb") as f:
            f.write(b"late")
        return real(node, session, ready)
    monkeypatch.setattr(nr._Node, "write_ready", late)
    res = run(fx, ready_name="ready.json")
    assert failure(res) == ("invalid_state", "DESTINATION_EXISTS") and res.published == []
    with open(path, "rb") as f:
        assert f.read() == b"late"
    assert sorted(os.listdir(os.path.join(fx.head, "run"))) == ["node.lock", "ready.json"]


def test_a_ready_file_replaced_during_the_run_is_preserved_and_cleanup_is_not_clean(sandbox, templates):
    fx = make(sandbox, templates)
    path = os.path.join(fx.head, "run", "ready.json")

    def sink(ready):
        os.unlink(path)
        with open(path, "wb") as f:
            f.write(b"someone else")
    res = run(fx, ready_name="ready.json", publish=sink)
    assert failure(res) == ("internal", "CLEANUP_FAILED") and res.outcome.value is None
    with open(path, "rb") as f:
        assert f.read() == b"someone else"


def test_a_failing_ready_file_write_is_a_publication_failure(sandbox, templates, monkeypatch):
    fx = make(sandbox, templates)
    real_fsync = os.fsync
    state = {"armed": False}

    def fsync(fd):
        if state["armed"]:
            state["armed"] = False
            raise OSError(errno.EIO, "injected")
        return real_fsync(fd)
    real = nr._Node.write_ready

    def arm(node, session, ready):
        state["armed"] = True
        return real(node, session, ready)
    monkeypatch.setattr(nr._Node, "write_ready", arm)
    monkeypatch.setattr(os, "fsync", fsync)
    res = run(fx, ready_name="ready.json")
    assert failure(res) == ("internal", "PUBLICATION_FAILED") and res.published == []
    assert_released(fx)


# ---------------------------------------------------------------------------
# Publication, signals and the one startup budget
# ---------------------------------------------------------------------------

def test_a_broken_sink_forces_drain_and_never_success(sandbox, templates):
    fx = make(sandbox, templates)

    def sink(ready):
        raise BrokenPipeError(errno.EPIPE, "gone")
    res = run(fx, ready_name="ready.json", publish=sink)
    assert failure(res) == ("internal", "PUBLICATION_FAILED") and res.outcome.value is None
    assert res.outcome.observation.network == "complete"
    assert_released(fx)


def test_the_sink_receives_a_fresh_copy(sandbox, templates):
    fx = make(sandbox, templates)
    got = []

    def sink(ready):
        got.append(ready)
        ready["aid"] = "mutated"
        ready["ports"]["http"] = 1
    res = run(fx, publish=sink)
    assert failure(res) is None and res.outcome.value["aid"] == fx.aid


@pytest.mark.parametrize("signum", [signal.SIGINT, signal.SIGTERM])
def test_a_signal_after_ready_drains_and_is_interrupted(sandbox, templates, signum):
    fx = make(sandbox, templates)
    seen = {"signal": None}

    def sink(ready):
        seen["signal"] = signum
    res = run(fx, duration=None, publish=sink, observe=lambda: seen["signal"])
    assert failure(res) == ("interrupted", "INTERRUPTED") and res.outcome.value is None
    assert res.outcome.observation.cleanup == "complete" and res.outcome.observation.network == "complete"
    assert_released(fx)


def test_a_signal_is_seen_promptly_even_when_every_tick_overruns(sandbox, templates, monkeypatch):
    """With the Doist timer always expired no tick sleeps, so the loop's own
    check must see the signal before the next one-second checkpoint."""
    fx = make(sandbox, templates)
    real_run = nr._Node.run

    class Expired:                     # a Doist timer that is always already past its tock
        expired, remaining = True, 0.0

        def start(self):
            pass

        def restart(self):
            pass

    def run_(node, session, graph, doist):
        doist.timer = Expired()
        return real_run(node, session, graph, doist)
    monkeypatch.setattr(nr._Node, "run", run_)
    marks = {"signal": None}
    real_drain = nr._Node.drain

    def drain(node, *pa, **kw):
        marks.setdefault("drain", time.monotonic())
        return real_drain(node, *pa, **kw)
    monkeypatch.setattr(nr._Node, "drain", drain)

    def sink(ready):
        marks["at"] = time.monotonic() + 0.2         # arrives inside the running loop, not at startup

    def observe():
        at = marks.get("at")
        return signal.SIGTERM if at is not None and time.monotonic() >= at else None
    res = run(fx, duration=None, publish=sink, observe=observe)
    assert failure(res) == ("interrupted", "INTERRUPTED")
    assert marks["drain"] - marks["at"] < 0.5


def test_cancellation_after_ready_drains_and_is_interrupted(sandbox, templates):
    fx = make(sandbox, templates)
    cancel = Cancellation()
    res = run(fx, duration=None, publish=lambda ready: cancel.mark(), cancel=cancel)
    assert failure(res) == ("interrupted", "INTERRUPTED")
    assert_released(fx)


def test_a_signal_observed_only_after_cleanup_defeats_duration_success(sandbox, templates, monkeypatch):
    fx = make(sandbox, templates)
    seen = {"signal": None}
    real = nc._Run.cleanup

    def cleanup(session):
        result = real(session)
        seen["signal"] = signal.SIGTERM
        return result
    monkeypatch.setattr(nc._Run, "cleanup", cleanup)
    res = run(fx, observe=lambda: seen["signal"])
    assert failure(res) == ("interrupted", "INTERRUPTED") and res.outcome.value is None
    assert res.outcome.observation.cleanup == "complete"


def test_the_startup_deadline_applies_until_publication(sandbox, templates, monkeypatch):
    fx = make(sandbox, templates)
    real = nw.prepare

    def slow(address, **kw):
        graph = real(address, **kw)
        time.sleep(max(0.0, deadline["at"] - time.monotonic()) + 0.05)
        return graph
    deadline = {}
    monkeypatch.setattr(nw, "prepare", slow)
    start = time.monotonic()
    budget = ExecutionBudget(started=start, deadline=start + 4.0, cancel=Cancellation())
    deadline["at"] = budget.deadline
    published = []
    out = nr.run_node(fx.address, role="witness", expected_aid=fx.aid, authorized=True, budget=budget,
                      lock_timeout_s=None, duration_s=0.2, ready_name=None, passcode=lambda: PASSCODE,
                      select_root=lambda: installation_lock_root(Keeper), publish=published.append,
                      observe=lambda: None)
    assert pair(out) == ("deadline", "OPERATION_TIMEOUT") and published == []
    assert out.observation.local in ("changed", "unknown")
    assert_released(fx)


def test_startup_retires_after_publication(sandbox, templates, monkeypatch):
    """The deadline is checked around the flush; once the post-flush check
    passed, a startup deadline long gone no longer matters."""
    fx = make(sandbox, templates)
    shift = {"by": 0.0, "after": None}
    real_now = nc._now
    monkeypatch.setattr(nc, "_now", lambda: real_now() + shift["by"])

    def observe():
        if shift["after"] is not None:
            shift["after"] += 1
            if shift["after"] == 2:             # the post-flush check has passed
                shift["by"] = 10_000.0
        return None
    res = run(fx, duration=0.3, publish=lambda ready: shift.update(after=0), observe=observe)
    assert failure(res) is None and shift["by"] == 10_000.0


def test_a_deadline_passing_during_the_flush_is_a_timeout(sandbox, templates, monkeypatch):
    fx = make(sandbox, templates)
    shift = {"by": 0.0}
    real_now = nc._now
    monkeypatch.setattr(nc, "_now", lambda: real_now() + shift["by"])
    res = run(fx, duration=0.3, publish=lambda ready: shift.update(by=10_000.0))
    assert failure(res) == ("deadline", "OPERATION_TIMEOUT") and res.outcome.value is None
    assert_released(fx)


def test_the_duration_is_measured_from_the_ready_predicate(sandbox, templates, monkeypatch):
    fx = make(sandbox, templates)
    marks = {"predicate": []}
    real = nw.check_ready

    def check_ready(graph, **kw):
        ready = real(graph, **kw)
        marks["predicate"].append(time.monotonic())
        return ready
    monkeypatch.setattr(nw, "check_ready", check_ready)
    real_drain = nr._Node.drain

    def drain(node, *pa, **kw):
        marks.setdefault("drain", time.monotonic())
        return real_drain(node, *pa, **kw)
    monkeypatch.setattr(nr._Node, "drain", drain)
    res = run(fx, duration=0.5, publish=lambda ready: marks.setdefault("sink", time.monotonic()))
    assert failure(res) is None and len(marks["predicate"]) == 2      # after entry, and after one recurrence
    assert marks["predicate"][1] <= marks["sink"]
    assert 0.5 <= marks["drain"] - marks["predicate"][1] < 0.5 + 0.5


def test_unexpected_graph_exhaustion_is_internal(sandbox, templates, monkeypatch):
    fx = make(sandbox, templates)
    monkeypatch.setattr(habbing.HaberyDoer, "recur", lambda self, tyme: True)
    res = run(fx)
    assert failure(res) == ("internal", "INTERNAL_ERROR") and res.published == []
    assert_released(fx)


# ---------------------------------------------------------------------------
# Exclusion and concurrency (T3 core)
# ---------------------------------------------------------------------------

def test_a_second_run_on_the_same_root_is_busy_and_a_distinct_root_runs_concurrently(sandbox, templates):
    fx = make(sandbox, templates, "A")
    same = make(sandbox, templates, "B")
    other = make(sandbox, templates, "C", key="second")
    nested = {}

    def sink(ready):
        clone = SimpleNamespace(**vars(fx))
        nested["same"] = run(clone, lock_timeout=0)
        nested["other"] = run(other, duration=0.2)
    res = run(fx, publish=sink)
    assert failure(res) is None
    assert failure(nested["same"]) == ("busy", "KEYSTORE_BUSY")
    assert failure(nested["other"]) is None
    assert nested["other"].outcome.value["aid"] == other.aid
    assert_released(fx)
    assert_released(other)
    assert same.head != fx.head


# ---------------------------------------------------------------------------
# R9 drain and P6 dynamic owners
# ---------------------------------------------------------------------------

PEER = r"""
import socket, sys, threading
listeners = [socket.socket(), socket.socket()]
for l in listeners:
    l.bind(("127.0.0.1", 0)); l.listen(8)
accepted, outbound = [], []
def accept(l):
    while True:
        try:
            c, _ = l.accept()
        except OSError:
            return
        accepted.append(c)
for l in listeners:
    threading.Thread(target=accept, args=(l,), daemon=True).start()
print(" ".join(str(l.getsockname()[1]) for l in listeners), flush=True)
def eof(c):
    c.settimeout(5)
    try:
        while c.recv(65536):
            pass
        return True
    except OSError:
        return False
for line in sys.stdin:
    cmd, *rest = line.split()
    if cmd == "connect":
        c = socket.create_connection(("127.0.0.1", int(rest[0])))
        if len(rest) > 1:
            c.sendall(bytes.fromhex(rest[1]))
        outbound.append(c)
        print("ok", flush=True)
    elif cmd == "count":
        print(len(accepted), flush=True)
    elif cmd == "eof":
        print(" ".join("1" if eof(c) else "0" for c in accepted + outbound), flush=True)
    elif cmd == "quit":
        break
"""


class Peers:
    """Loopback endpoints in an owned helper process, so this process holds
    only the node's sockets."""

    def __init__(self):
        self.proc = subprocess.Popen([sys.executable, "-I", "-c", PEER], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, text=True)
        self.tcp, self.http = (int(p) for p in self.proc.stdout.readline().split())

    def ask(self, line):
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()
        return self.proc.stdout.readline().split()

    def close(self):
        try:
            self.ask("quit")
        except (BrokenPipeError, ValueError):
            pass
        self.proc.wait(timeout=10)


class Tracker:
    """Every socket constructed in this process while armed, by identity."""

    def __init__(self, monkeypatch):
        self.made = []
        init = socket.socket.__init__
        made = self.made

        def traced(this, *pa, **kw):
            init(this, *pa, **kw)
            made.append(this)
        monkeypatch.setattr(socket.socket, "__init__", traced)

    def open(self):
        return [s for s in self.made if s.fileno() != -1]


def test_p6_dynamic_owners_are_drained_and_the_lease_outlives_quiescence(sandbox, templates, monkeypatch):
    fx = make(sandbox, templates)
    peers = Peers()
    tracker = Tracker(monkeypatch)
    spies = Spies(monkeypatch)
    at_release = []
    real_release = nc._ObservedLease.release

    def release(lease, *pa, **kw):
        at_release.append(len(tracker.open()))
        return real_release(lease, *pa, **kw)
    monkeypatch.setattr(nc._ObservedLease, "release", release)
    seen = {}
    real_run = nr._Node.run

    def run_(node, session, graph, doist):
        seen["doist"] = doist
        return real_run(node, session, graph, doist)
    monkeypatch.setattr(nr._Node, "run", run_)

    def sink(ready):
        graph = spies.graph
        assert peers.ask(f"connect {fx.tcp}") == ["ok"]                         # inbound: a Reactant
        partial = b"GET /oobi HTTP/1.1\r\nHost: x\r\n".hex()
        assert peers.ask(f"connect {fx.http} {partial}") == ["ok"]              # inbound HTTP, left open
        messenger = agenting.TCPMessenger(hab=graph.hab, wit=graph.aid, url=f"tcp://127.0.0.1:{peers.tcp}")
        graph.postman.extend([messenger])                                       # a newly discovered messenger
        graph.clienter.request("GET", f"http://127.0.0.1:{peers.http}/x")       # an outbound client
        seen.update(messenger=messenger)

    def observe():
        graph = spies.graph
        if graph is not None and "messenger" in seen and "live" not in seen:
            clients = [d.client for d in seen["messenger"].doers if hasattr(d, "client")]
            if graph.directant.rants and graph.clienter.clients and clients and clients[0].cs is not None:
                seen["messenger_socket"] = clients[0].cs
                walk = nr._owned_sockets(graph, nr._owners(seen["doist"], graph))
                seen["walked"] = any(sock is clients[0].cs for sock in walk)
                seen["live"] = (len(graph.directant.rants), len(graph.clienter.clients),
                                len(tracker.open()))
        return None

    try:
        res = run(fx, duration=1.5, publish=sink, observe=observe)
        assert failure(res) is None, res.outcome
        assert seen["live"][0] == 1 and seen["live"][1] == 1 and seen["live"][2] >= 6
        assert seen["messenger"] in spies.graph.postman.doers
        assert seen["walked"] is True                     # the drain's own walk reached the live messenger socket
        assert seen["messenger_socket"].fileno() == -1
        assert tracker.open() == []                       # every socket the node made is closed
        assert at_release == [0]                          # quiescent before the lease went
        assert int(peers.ask("count")[0]) == 2            # the messenger and the client reached the peers
        assert peers.ask("eof") == ["1", "1", "1", "1"]   # every peer, inbound and outbound, saw EOF
        assert res.outcome.observation.network == "complete"
    finally:
        peers.close()
    assert_released(fx)


def test_a_failing_nested_exit_does_not_stop_its_siblings(sandbox, templates, monkeypatch):
    fx = make(sandbox, templates)
    tracker = Tracker(monkeypatch)
    calls = []
    real = indirecting.WitnessStart.exit

    def exit_(doer, *pa, **kw):
        calls.append(len(calls))
        if len(calls) == 1:
            raise RuntimeError("exit fault")
        return real(doer, *pa, **kw)
    monkeypatch.setattr(indirecting.WitnessStart, "exit", exit_)
    res = run(fx)
    assert failure(res) == ("internal", "CLEANUP_FAILED") and res.outcome.value is None
    assert res.outcome.observation.cleanup == "failed"
    assert tracker.open() == []
    assert_released(fx)


def test_a_failing_owner_closer_is_recorded_and_the_others_still_run(sandbox, templates, monkeypatch):
    fx = make(sandbox, templates)
    tracker = Tracker(monkeypatch)

    def broken(self):
        raise RuntimeError("close fault")
    monkeypatch.setattr(Clienter, "closeClients", broken)
    res = run(fx)
    assert failure(res) == ("internal", "CLEANUP_FAILED")
    assert tracker.open() == []
    assert_released(fx)


def test_the_primary_failure_wins_over_a_secondary_cleanup_failure(sandbox, templates, monkeypatch):
    fx = make(sandbox, templates)

    def broken(self):
        raise RuntimeError("close fault")
    monkeypatch.setattr(Clienter, "closeClients", broken)
    res = run(fx, publish=lambda ready: (_ for _ in ()).throw(BrokenPipeError()))
    assert failure(res) == ("internal", "PUBLICATION_FAILED")
    assert res.outcome.observation.cleanup == "failed"


def test_no_descriptor_or_socket_outlives_a_clean_run(sandbox, templates):
    fx = make(sandbox, templates)
    gc.collect()
    before_fds = sorted(os.listdir("/dev/fd"))
    before_socks = nr._socket_census()
    res = run(fx)
    gc.collect()
    assert failure(res) is None
    assert nr._socket_census() == before_socks
    assert len(os.listdir("/dev/fd")) == len(before_fds)


def test_outcomes_carry_no_exception_text_or_secret(sandbox, templates, monkeypatch):
    fx = make(sandbox, templates)

    def broken(*pa, **kw):
        raise RuntimeError(PASSCODE)
    monkeypatch.setattr(indirecting, "Oobiery", broken)
    res = run(fx)
    assert failure(res) == ("internal", "INTERNAL_ERROR")
    assert PASSCODE not in repr(res.outcome) and "RuntimeError" not in repr(res.outcome)
    assert res.outcome.failure.public_details == {}


CHILD = r'''
import fcntl, json, os, shutil, sys, time
args = json.loads(sys.argv[1])
assert os.environ["HOME"] == args["home"] and os.environ["TMPDIR"] == args["tmpdir"], "isolation"
import pytest
from keri.app import indirecting
from keri.cli.services import node_coordination as nc
from tests.cli.services import test_node_witness as tw
from types import SimpleNamespace

mp = pytest.MonkeyPatch()
tw._redirect(mp, args["root"])
fx = SimpleNamespace(**args["fx"])
from keri.cli.services.node_planning import NodeAddress, plan as make_plan
fx.address = NodeAddress(**args["address"])
fx.plan = make_plan(fx.address)

armed = {"on": False}
leaked = []
if args["mode"] == "stuck":            # an owned listener that cannot be closed
    real_close = indirecting._TrackingServer.close
    def stuck(server):
        if armed["on"] and server.ha[1] == fx.tcp:
            raise RuntimeError("cannot close")
        return real_close(server)
    mp.setattr(indirecting._TrackingServer, "close", stuck)
    sink = lambda ready: armed.update(on=True)
else:                                  # a socket no owner can reach: only the census sees it
    import socket
    def sink(ready):
        armed.update(on=True)
        leaked.append(socket.socket())
res = tw.run(fx, publish=sink)
lock = os.path.join(fx.head, "run", "node.lock")
fd = os.open(lock, os.O_RDWR)
try:
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    held = False
except BlockingIOError:
    held = True
os.close(fd)
print(json.dumps({"failure": [res.outcome.failure.kind, res.outcome.failure.code],
                  "cleanup": res.outcome.observation.cleanup, "network": res.outcome.observation.network,
                  "held": held, "names": sorted(os.listdir(os.path.join(fx.head, "run"))),
                  "published": int(armed["on"])}))
sys.stdout.flush()
os._exit(0)
'''


@pytest.mark.parametrize("mode", ["stuck", "leak"])
def test_non_quiescence_keeps_custody_until_process_teardown(sandbox, templates, mode):
    fx = make(sandbox, templates)
    repo = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
    args = {"home": os.environ["HOME"], "tmpdir": os.environ["TMPDIR"], "root": sandbox.root, "mode": mode,
            "fx": {"aid": fx.aid, "spre": fx.spre, "head": fx.head, "http": fx.http, "tcp": fx.tcp},
            "address": {"head_dir": fx.head, "name": fx.address.name, "base": fx.address.base,
                        "alias": fx.address.alias, "http_port": fx.http, "tcp_port": fx.tcp}}
    env = dict(os.environ, PYTHONPATH=repo + os.pathsep + os.environ.get("PYTHONPATH", ""))
    proc = subprocess.run([sys.executable, "-c", CHILD, json.dumps(args)], capture_output=True, text=True,
                          cwd=repo, env=env, timeout=120)
    assert proc.returncode == 0, proc.stderr[-2000:]
    got = json.loads(proc.stdout.strip().splitlines()[-1])
    assert got["failure"] == ["internal", "CLEANUP_FAILED"] and got["cleanup"] == "failed"
    assert got["network"] == "unknown" and got["held"] is True and got["published"] == 1
    assert "node.json" in got["names"]                          # the record stays with the custody
    assert PASSCODE not in proc.stdout + proc.stderr
    fd = os.open(os.path.join(fx.head, "run", "node.lock"), os.O_RDWR)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)            # released by process teardown only
        fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


# ---------------------------------------------------------------------------
# T6 and T7 core additions
# ---------------------------------------------------------------------------

def test_a_same_bytes_ready_file_with_another_inode_is_preserved(sandbox, templates):
    fx = make(sandbox, templates)
    path = os.path.join(fx.head, "run", "ready.json")
    seen = {}

    def sink(ready):
        with open(path, "rb") as f:
            data = f.read()
        os.unlink(path)
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.write(fd, data)                       # identical generation and bytes, substituted inode
        os.close(fd)
        seen["ino"] = os.lstat(path).st_ino
    res = run(fx, ready_name="ready.json", publish=sink)
    assert failure(res) == ("internal", "CLEANUP_FAILED")
    assert os.lstat(path).st_ino == seen["ino"]


def test_the_node_lock_inode_is_stable_across_a_run(sandbox, templates):
    fx = make(sandbox, templates)
    lock = os.path.join(fx.head, "run", "node.lock")
    seen = {}
    res = run(fx, publish=lambda ready: seen.setdefault("ino", os.lstat(lock).st_ino))
    assert failure(res) is None and os.lstat(lock).st_ino == seen["ino"]


@pytest.mark.parametrize("kind", ["Keeper", "Baser", "Reger", "Mailboxer"])
def test_a_failing_writable_open_is_refused_and_everything_is_released(sandbox, templates, monkeypatch, kind):
    from keri.db.dbing import LMDBer
    import lmdb
    fx = make(sandbox, templates)
    real = LMDBer.reopen

    def reopen(store, readonly=False, *, exact=None, **kw):
        if type(store).__name__ == kind and readonly is False:
            raise lmdb.ReadonlyError("injected")
        return real(store, readonly=readonly, exact=exact, **kw)
    monkeypatch.setattr(LMDBer, "reopen", reopen)
    res = run(fx)
    assert failure(res) == STATE and res.uses["passcode"] == 0 and res.published == []
    assert res.outcome.observation.cleanup == "complete"
    assert_released(fx)


def test_t7_no_output_or_log_record_on_success_or_failure(sandbox, templates, monkeypatch, capfd):
    import logging
    records = []

    class Probe(logging.Handler):
        def emit(self, record):
            records.append((record.name, record.levelno))
    probe = Probe(level=logging.DEBUG)
    root = logging.getLogger()
    root.addHandler(probe)
    try:
        fx = make(sandbox, templates)
        capfd.readouterr()
        ok = run(fx)
        bad = run(make(sandbox, templates, "bad"), passcode="w86-NotThePasscode-987654")
        out, err = capfd.readouterr()
    finally:
        root.removeHandler(probe)
    assert failure(ok) is None and failure(bad) == ("authentication", "KEYSTORE_AUTH_FAILED")
    assert (out, err) == ("", "")
    assert [r for r in records if r[1] >= logging.WARNING] == []


def test_t7_the_new_services_import_no_adapter_layer():
    for module in (nr, nw):
        tree = ast.parse(inspect.getsource(module))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                mod = "." * node.level + (node.module or "")
                assert not mod.startswith(("..common", "..commands", "...cli")), (module.__name__, mod)
                assert "presentation" not in mod and "outputting" not in mod
            if isinstance(node, ast.Import):
                assert not any(a.name.startswith("keri.cli") for a in node.names)


def test_t7_diagnostics_stay_inside_the_service(sandbox, templates, monkeypatch):
    fx = make(sandbox, templates)
    nodes = []
    real = nr._Node.__init__

    def init(node, *pa, **kw):
        real(node, *pa, **kw)
        nodes.append(node)
    monkeypatch.setattr(nr._Node, "__init__", init)

    def sink(ready):
        nodes[0].diagnostic("witness.http.unhandled")
    res = run(fx, publish=sink)
    assert failure(res) is None
    assert nodes[0].diagnostics == ["witness.start.initialized", "witness.http.unhandled"]   # the graph's own, then ours
    assert "witness." not in repr(res.outcome)


@pytest.mark.parametrize("role", ["witness", "mailbox", "watcher"])
def test_every_registered_role_passes_the_request_screen(role):
    assert nr.screen(role, "BAAA", None, None) is None


def test_a_mailbox_address_with_tcp_is_invalid_before_any_effect():
    from keri.cli.services.node_planning import NodeAddress
    tcp = NodeAddress(head_dir="/virtual/w105", name="post", base="", alias="box", http_port=5631, tcp_port=5632)
    out = call(tcp, role="mailbox", passcode=lambda: PASSCODE)
    assert pair(out) == ("invalid_input", "INVALID_ARGUMENT")
    assert out.observation.local == "unchanged" and out.observation.network == "not-started"
    assert nr.compatible(tcp, "witness") is True and nr.compatible(tcp, "mailbox") is False


def test_a_watcher_address_with_tcp_is_invalid_before_any_effect():
    from keri.cli.services.node_planning import NodeAddress
    tcp = NodeAddress(head_dir="/virtual/w118", name="watch", base="", alias="eye", http_port=5631, tcp_port=5632)
    http = NodeAddress(head_dir="/virtual/w118", name="watch", base="", alias="eye", http_port=5631, tcp_port=None)
    out = call(tcp, role="watcher")
    assert pair(out) == ("invalid_input", "INVALID_ARGUMENT")
    assert out.observation.local == "unchanged" and out.observation.network == "not-started"
    assert nr.compatible(tcp, "watcher") is False and nr.compatible(http, "watcher") is True


# ---------------------------------------------------------------------------
# W-127 · P8-P §B: the custody fence is checked explicitly before writable
# access and before readiness; the fence itself is never removed
# ---------------------------------------------------------------------------

def _fence_at(fx, name=".custody-v1"):
    fd = os.open(os.path.join(fx.head, "run", name), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)


def test_p8_a_fenced_root_never_opens_a_store_or_consumes_the_passcode(sandbox, templates, monkeypatch):
    fx = make(sandbox, templates)
    _fence_at(fx)
    spies = Spies(monkeypatch)
    res = run(fx)
    assert failure(res) == STATE and spies.reopens == [] and res.uses["passcode"] == 0
    assert sorted(os.listdir(os.path.join(fx.head, "run"))) == [".custody-v1", "node.lock"]


def test_p8_a_fence_after_the_probes_close_refuses_before_writable_access(sandbox, templates, monkeypatch):
    from keri.cli.services import node_admission as na
    fx = make(sandbox, templates)
    real_close, writable = na._Inspection.close_probes, []

    def close_probes(insp):
        real_close(insp)
        _fence_at(fx, ".custody-v1.tmp")
    monkeypatch.setattr(na._Inspection, "close_probes", close_probes)
    monkeypatch.setattr(nr._Node, "check", lambda node, session, *, startup: None)   # only the explicit hook
    real_open = na._Inspection.open_writable
    monkeypatch.setattr(na._Inspection, "open_writable", lambda insp: writable.append(1) or real_open(insp))
    res = run(fx)
    assert failure(res) == STATE and writable == [] and res.uses["passcode"] == 0 and res.published == []


def test_p8_a_fence_before_readiness_refuses_and_never_publishes(sandbox, templates, monkeypatch):
    fx = make(sandbox, templates)
    real_ready = nr._Node.ready

    def ready(node, session, graph):
        if not os.path.lexists(os.path.join(fx.head, "run", ".custody-v1")):
            _fence_at(fx)
        return real_ready(node, session, graph)
    monkeypatch.setattr(nr._Node, "ready", ready)
    monkeypatch.setattr(nr._Node, "check", lambda node, session, *, startup: None)   # only the explicit hook
    res = run(fx)
    assert failure(res) == STATE and res.published == []


def test_a_registrar_address_with_tcp_is_invalid_before_any_effect():
    from keri.cli.services.node_planning import NodeAddress
    tcp = NodeAddress(head_dir="/virtual/w135", name="svc", base="", alias="node", http_port=5701, tcp_port=5702)
    http = NodeAddress(head_dir="/virtual/w135", name="svc", base="", alias="node", http_port=5701, tcp_port=None)
    assert nr.screen("registrar", "BAid", None, None) is None
    assert nr.compatible(tcp, "registrar") is False and nr.compatible(http, "registrar") is True
