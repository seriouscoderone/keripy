# -*- encoding: utf-8 -*-
"""
keri.cli.services.node_runtime module

The role-pluggable foreground node (ADR-011 Wave C, P6-ADR011-step-c-and-daemon.md
at 22ba121a, "Frozen C seam and registry", "Continuous admission and setup"
and "R9, clocks and wire").

run_node validates its inputs without effects, then runs one private
coordinator session (node_coordination.run_session): one node.lock, the
role's ordered installation claims (five for a witness, four for a mailbox,
three for a watcher) and one generation from the starting record through
drain. Under those locks it refuses a colliding ready destination
before any store opens, checks the readonly profile, reads the checked empty
configuration once, checks the role's binding (W-97 P7-M1 S.3-4), closes every
readonly probe, reopens the role's stores
writable under H1, and hands them to the role driver. It then drives one
real-time HIO Doist with explicit enter, recur and exit, publishes the ready
observation once the driver's predicate holds, runs until the duration ends,
a signal or cancellation is observed, or the graph fails, and drains.

Drain (R9): stop recurrence, mark draining, retire the graph (W-138: the
observer's challenge and worker first), invalidate the owned ready file and
any owned sidecar, snapshot every reachable owner, retry Doist.exit and each nested DoDoer.exit
on the remaining deeds within a fixed bound, then run the independent owner
closers in reverse. Clean release needs separate resource evidence: every
snapshotted socket closed and no socket descriptor beyond the pre-graph
census, and no owner closer reporting unproven quiescence (W-138: a closer
returning False, such as the observer's settle when its worker did not join,
even when prepare refused and the graph never reached run_node).
Otherwise custody (stores, record, claims and node lock) is retained until
process teardown and the result is never a clean success.

W-138 (P8-CHO §O, §N5): a driver may name SIDECARS, run-directory files a
start must never find (any entry refuses invalid_state before any store
opens, and is preserved) and publishes through sidecar(graph, generation)
after the ready predicate and before ready, with the ready file's 0600
atomic no-clobber discipline; drain removes only the inode it linked.

Outcomes keep only fixed (kind, code) pairs and observation states: no
exception text, traceback, secret, configuration or stored URL.

Wave D (W-90, P6 "D seam and process boundary", rulings W-90/Q1b-Q1d): only
inside the detached child, while run_child's execution-local state is set
(node_control.active()), the same run also publishes PID v2, hands the
checked node.log to the store-free sink, binds and services the private
control socket, sends the ready frame through the adapter's sink and keeps
ticking the graph and control until the parent's matching commit before
startup retires. A foreground run never sees that state and is unchanged.

Private internal module.
"""
import json
import math
import os
import re
import socket
import stat
import time
from types import MappingProxyType

from hio.base import doing

from . import (node_admission, node_control, node_coordination, node_mailbox, node_observer, node_registrar,
               node_watcher, node_witness)
from .types import Observation, ServiceFailure, ServiceOutcome

TOCK = 0.03125                       # directing.py:620-625 cadence
_CHECK_EVERY = 1.0                   # seconds between namespace checkpoints while running
_DIAGNOSTICS_KEPT = 64

# Closed immutable registry: role token -> driver module. Nothing else is loaded.
_DRIVERS = MappingProxyType({"witness": node_witness, "mailbox": node_mailbox, "watcher": node_watcher,
                             "registrar": node_registrar, "observer": node_observer})
# The result documents' schema version follows the admitted role (W-97 P7-M1 S.5, W-118 P7-W1 N.5).
_RESULT_VERSION = MappingProxyType({"witness": "1", "mailbox": "2", "watcher": "3", "registrar": "4",
                                   "observer": "5"})
# Role tokens a client might name that this command knows and does not run.
_KNOWN_ROLES = frozenset({"witness", "watcher", "observer", "mailbox", "backer", "registrar",
                          "registry", "oobi", "query"})

_AID = re.compile(r"[A-Za-z0-9_-]{1,256}")
_READY_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
_RESERVED = frozenset({"node.lock", "node.json", "node.log", "control"})
_FILE_MODE = 0o600

_INVALID = ("invalid_input", "INVALID_ARGUMENT")
_UNSUPPORTED = ("invalid_input", "UNSUPPORTED_CAPABILITY")
_NO_CONSENT = ("needs_input", "CONFIRMATION_REQUIRED")
_NO_PASSCODE = ("needs_input", "INPUT_REQUIRED")
_EXISTS = ("invalid_state", "DESTINATION_EXISTS")
_STATE = ("invalid_state", "INVALID_STATE")
_INTERRUPTED = ("interrupted", "INTERRUPTED")
_INTERNAL = ("internal", "INTERNAL_ERROR")
_PUBLICATION = ("internal", "PUBLICATION_FAILED")
_DEADLINE = ("deadline", "OPERATION_TIMEOUT")

_now = time.monotonic
_sleep = time.sleep


def _refused(pair):
    return ServiceOutcome(value=None, failure=ServiceFailure(kind=pair[0], code=pair[1]),
                          observation=Observation(local="unchanged", network="not-started", cleanup="complete",
                                                  stage="bootstrap", aid=None, sn=None, said=None))


def _duration_ok(value):
    return value is None or (type(value) in (int, float) and math.isfinite(value) and value > 0)


def _ready_name_ok(name):
    if name is None:
        return True
    return (type(name) is str and _READY_NAME.fullmatch(name) is not None and name not in _RESERVED
            and not name.endswith(".tmp"))


def screen(role, expected_aid, duration_s, ready_name):
    """The pure request checks every node run makes first (also start_node's,
    before any effect): None, or the refusal pair."""
    if type(role) is not str:
        return _INVALID
    if _DRIVERS.get(role) is None:
        return _UNSUPPORTED if role in _KNOWN_ROLES else _INVALID
    if (type(expected_aid) is not str or _AID.fullmatch(expected_aid) is None or not _duration_ok(duration_s)
            or not _ready_name_ok(ready_name)):
        return _INVALID
    return None


def compatible(address, role):
    """False when a NodeAddress cannot serve a registered role (a mailbox
    with TCP). Anything else is left to the session's own validation."""
    return type(role) is not str or _DRIVERS.get(role) is None or node_coordination.role_fits(address, role)


def run_node(address, *, role, expected_aid, authorized, budget, lock_timeout_s,
             duration_s, ready_name, passcode, select_root, publish, observe):
    """Run one foreground node until its duration ends, a signal or
    cancellation is observed, or it fails. Returns the single terminal
    ServiceOutcome, only after drain. Success data is the stopped object."""
    daemon = node_control.active()
    if daemon is not None:
        daemon.entered = True
    outcome = _run_node(daemon, address, role=role, expected_aid=expected_aid, authorized=authorized,
                        budget=budget, lock_timeout_s=lock_timeout_s, duration_s=duration_s,
                        ready_name=ready_name, passcode=passcode, select_root=select_root, publish=publish,
                        observe=observe)
    if daemon is not None:
        daemon.finish(outcome)        # failure frame before commit; stopped frames only after clean release
    return outcome


def _run_node(daemon, address, *, role, expected_aid, authorized, budget, lock_timeout_s,
              duration_s, ready_name, passcode, select_root, publish, observe):
    pair = screen(role, expected_aid, duration_s, ready_name)
    if pair is not None:
        return _refused(pair)
    if (not callable(publish) or not callable(observe) or not (passcode is None or callable(passcode))
            or not compatible(address, role)):
        return _refused(_INVALID)
    if authorized is not True:
        return _refused(_NO_CONSENT)
    if passcode is None:
        return _refused(_NO_PASSCODE)
    node = _Node(_DRIVERS[role], role, address, expected_aid, budget, duration_s, ready_name, passcode, publish,
                 observe, daemon)
    outcome = node_coordination.run_session(address, authorized=authorized, budget=budget,
                                            select_root=select_root, preflight=node_admission.preflight,
                                            work=node.work, guard=node.guard, lock_timeout_s=lock_timeout_s,
                                            identity=None if daemon is None else daemon.tokens, role=role)
    return node.freeze(outcome)


# ---------------------------------------------------------------- evidence


def _socket_census():
    """(fd, dev, ino) of every socket descriptor this process holds now."""
    found = set()
    for name in os.listdir("/dev/fd"):
        try:
            fd = int(name)
            st = os.fstat(fd)
        except (ValueError, OSError):
            continue
        if stat.S_ISSOCK(st.st_mode):
            found.add((fd, st.st_dev, st.st_ino))
    return found


def _owned_sockets(graph, owners=()):
    """Every open socket object reachable now from the owned resources, the
    dynamic owners and the client doers inside every known owner's doers and
    deeds, by identity."""
    out = []

    def add(sock):
        if isinstance(sock, socket.socket) and sock.fileno() != -1 and all(sock is not s for s in out):
            out.append(sock)

    if graph is None:
        return out
    for resource, _close in graph.owned:
        add(getattr(resource, "ss", None))
        for sock in list(getattr(resource, "_tracked", {}).values()):
            add(sock)
        for ix in list(getattr(resource, "ixes", {}).values()):
            add(getattr(ix, "cs", None))
        for entry in list(getattr(resource, "clients", ())):
            add(getattr(getattr(entry[0], "connector", None), "cs", None))
    holders = list(graph.dynamic())
    for owner in list(owners) + holders:
        holders.extend(list(getattr(owner, "doers", ())))
        holders.extend(entry[2] for entry in list(getattr(owner, "deeds", ())))
    for holder in holders:
        client = getattr(holder, "client", None)
        add(getattr(client, "cs", None))
        add(getattr(getattr(client, "connector", None), "cs", None))
        add(getattr(getattr(holder, "remoter", None), "cs", None))
    return out


def _live(deeds):
    return [entry for entry in list(deeds) if entry[0]]


def _owners(doist, graph, known=None):
    """DoDoers reachable from the Doist and the driver's dynamic owners,
    deepest first, deduplicated by identity; known ones keep their place."""
    order = list(known or ())
    seen = {id(d) for d in order}

    def visit(doer):
        if id(doer) in seen:
            return
        seen.add(id(doer))
        if isinstance(doer, doing.DoDoer):
            for child in list(doer.doers) + [entry[2] for entry in list(doer.deeds)]:
                visit(child)
            order.append(doer)

    for doer in list(doist.doers) + [entry[2] for entry in list(doist.deeds)]:
        visit(doer)
    if graph is not None:
        for doer in graph.dynamic():
            visit(doer)
    return order


def _remaining(doist, owners):
    return len(_live(doist.deeds)) + sum(len(_live(o.deeds)) for o in owners)


# ---------------------------------------------------------------- the node


class _Node:
    """One run_node invocation: the work and guard the session calls."""

    def __init__(self, driver, role, address, expected_aid, budget, duration_s, ready_name, passcode,
                 publish, observe, daemon=None):
        self.daemon = daemon         # the detached child's state (Wave D), None in the foreground
        self.driver, self.role, self.address = driver, role, address
        self.expected_aid, self.budget, self.duration_s = expected_aid, budget, duration_s
        self.ready_name, self.passcode = ready_name, passcode
        self.sink, self.observe = publish, observe
        self.diagnostics = []
        self.ready_file = None       # (name, dev, ino, bytes) of the published ready file
        self.ready_temp = None       # (name, dev, ino) of its temporary
        self.sidecar_file = None     # W-138: (name, dev, ino, bytes) of the published sidecar
        self.sidecar_temp = None
        self.started = False

    # -- inputs ---------------------------------------------------------------

    def consume(self):
        """The passcode capability, once."""
        passcode, self.passcode = self.passcode, None
        if passcode is None:
            raise RuntimeError("passcode already consumed")
        return passcode()

    def diagnostic(self, code):
        if len(self.diagnostics) < _DIAGNOSTICS_KEPT and type(code) is str:
            self.diagnostics.append(code)

    def signalled(self):
        return (self.observe() is not None or self.budget.cancel.requested
                or (self.daemon is not None and self.daemon.observe()))

    def freeze(self, outcome):
        """After cleanup and before serialization: a signal defeats a
        provisional duration success."""
        if outcome.failure is None and self.signalled():
            return ServiceOutcome(value=None, failure=ServiceFailure(kind=_INTERRUPTED[0], code=_INTERRUPTED[1]),
                                  observation=outcome.observation)
        return outcome

    # -- session callbacks ----------------------------------------------------

    def guard(self, session):
        """Under every lock, before any store opens: no ready destination,
        then (detached child only) the log sink and control socket."""
        if self.ready_name is not None:
            pair = None
            try:
                os.stat(self.ready_name, dir_fd=session.run_fd, follow_symlinks=False)
                pair = _EXISTS
            except FileNotFoundError:
                pass
            except OSError:
                pair = _STATE
            if pair is not None:
                session.refuse(*pair)
        for name in getattr(self.driver, "SIDECARS", ()):      # W-138: a stale or unsafe sidecar refuses
            try:
                os.stat(name, dir_fd=session.run_fd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            except OSError:
                pass
            session.refuse(*_STATE)
        if self.daemon is not None:
            self.attach(session)

    def attach(self, session):
        """Detached child only, under every lock and before any store opens:
        the checked node.log goes to the sink, then the control socket is
        registered and bound."""
        def state():
            if self.daemon.stopping or session.state == "draining":
                return "draining"
            return "ready" if session.state == "ready" else "starting"

        pair = None
        try:
            self.daemon.attach(session.run_fd, session.generation, register=session.register, state=state)
        except node_control.ControlError as err:
            pair = err.pair
        except OSError:
            pair = _INTERNAL
        if pair is not None:
            session.refuse(*pair)

    def work(self, session):
        insp = session.inspection
        insp.check_profile(self.expected_aid, self.address.alias)
        insp.check_binding(self.role, self.expected_aid)      # readonly, under both locks
        self.check(session, startup=True)
        view = insp.config_view()
        insp.close_probes()
        self.check(session, startup=True)
        session.check_fence()                # W-127 · P8-P §B: again before writable access
        session.uncertain = True             # writable opens and the graph may change stores
        stores = insp.open_writable()
        self.check(session, startup=True)
        census = _socket_census()
        stack = []
        graph = doist = None
        try:
            pair = None
            try:
                graph = self.driver.prepare(self.address, expected_aid=self.expected_aid, stores=stores,
                                            config=view, passcode=self.consume, register=stack.append,
                                            diagnostic=self.diagnostic)
            except self.driver.Refusal as refusal:
                pair = refusal.pair
            if pair is not None:
                session.refuse(*pair)
            self.check(session, startup=True)
            doist = doing.Doist(tock=TOCK, real=True, doers=graph.doers)
            value = self.run(session, graph, doist)
        except BaseException:
            self.drain(session, graph, doist, stack, census)       # the primary failure wins
            raise
        pending = self.drain(session, graph, doist, stack, census)
        if pending:
            raise pending[0]
        return value

    # -- time and stop ----------------------------------------------------------

    def check(self, session, *, startup):
        """Cancellation or an observed signal, then (only before publication)
        the startup deadline, then the namespace."""
        if self.signalled():
            session.refuse(*_INTERRUPTED)
        if startup:
            session.check()
        session.checkpoint()

    def alive(self, session, graph, doist):
        """Unexpected graph exhaustion is internal."""
        live = {id(entry[2]) for entry in _live(doist.deeds)}
        if live != {id(doer) for doer in graph.doers}:
            session.refuse(*_INTERNAL)

    def serve(self, session):
        """Detached child only: one bounded control and channel step; a lost
        sink leaves output custody uncertain, which is internal."""
        if self.daemon is None:
            return
        alive = True
        try:
            alive = self.daemon.serve()
        except node_control.ControlError:
            alive = False
        if not alive:
            session.refuse(*_INTERNAL)

    def tick(self, session, graph, doist):
        doist.recur()
        self.alive(session, graph, doist)
        self.serve(session)                  # once per tick, even when a recurrence overran the tock
        while not doist.timer.expired:
            if self.signalled():
                session.refuse(*_INTERRUPTED)
            _sleep(max(0.0, min(doist.timer.remaining, TOCK)))
        doist.timer.restart()

    # -- running ----------------------------------------------------------------

    def run(self, session, graph, doist):
        self.started = True
        session.network = "started"
        doist.enter()
        doist.timer.start()
        self.alive(session, graph, doist)
        self.check(session, startup=True)
        self.ready(session, graph)           # post-entry listeners before any recurrence
        self.tick(session, graph, doist)     # every component survives one recurrence
        ready = self.ready(session, graph)
        session.check_fence()                # W-127 · P8-P §B: and before readiness
        origin = _now()                      # the duration starts at the first complete predicate
        if (ready.get("aid") != self.expected_aid or ready.get("generation") != session.generation
                or ready.get("role") != self.role):
            session.refuse(*_INTERNAL)
        self.check(session, startup=True)
        sidecar = getattr(self.driver, "sidecar", None)
        if sidecar is not None:
            pair = None
            try:
                name, doc = sidecar(graph, generation=session.generation)
            except self.driver.Refusal as refusal:
                pair = refusal.pair
            if pair is not None:
                session.refuse(*pair)
            self.write_sidecar(session, name, doc)
            self.check(session, startup=True)
        if self.ready_name is not None:
            self.write_ready(session, ready)
            self.check(session, startup=True)
        session.publish("ready")
        self.check(session, startup=True)
        failed = False
        try:
            self.sink(json.loads(json.dumps(ready)))       # a fresh copy: the sink cannot reach ours
        except Exception:  # noqa: BLE001 - a broken sink forces drain, never success
            failed = True
        if failed:
            session.refuse(*_PUBLICATION)
        self.check(session, startup=True)    # startup retires only after publication
        if self.daemon is not None:
            self.handoff(session, graph, doist, origin)
        due = _now() + _CHECK_EVERY
        while self.duration_s is None or _now() - origin < self.duration_s:
            self.tick(session, graph, doist)
            if _now() >= due:
                self.check(session, startup=False)
                due = _now() + _CHECK_EVERY
            elif self.signalled():
                session.refuse(*_INTERRUPTED)
        return {"schema_version": _RESULT_VERSION[self.role], "kind": "keri.node.stopped", "role": self.role,
                "generation": session.generation, "aid": graph.aid, "reason": "duration-expired"}

    def handoff(self, session, graph, doist, origin):
        """Detached child only (W-90/Q1c): keep ticking the graph and the
        bounded control socket until the parent's matching commit, then
        recheck liveness, cancellation, the startup deadline and the duration
        before confirming. Expiry, cancellation or a lost parent drains."""
        while True:
            self.tick(session, graph, doist)
            self.check(session, startup=True)
            if self.duration_s is not None and _now() - origin >= self.duration_s:
                session.refuse(*_DEADLINE)
            generation = self.daemon.commit_requested()
            if generation is None:
                continue
            if generation != session.generation:
                session.refuse(*_STATE)
            self.alive(session, graph, doist)
            self.check(session, startup=True)
            session.check_fence()            # W-127: the detached child, before confirming readiness
            if self.duration_s is not None and _now() - origin >= self.duration_s:
                session.refuse(*_DEADLINE)
            failed = False
            try:
                self.daemon.confirm(generation)
            except node_control.ControlError:
                failed = True
            if failed:
                session.refuse(*_INTERNAL)
            return

    def ready(self, session, graph):
        pair = None
        try:
            ready = self.driver.check_ready(graph, address=self.address, generation=session.generation)
        except self.driver.Refusal as refusal:
            pair = refusal.pair
        if pair is not None:
            session.refuse(*pair)
        return ready

    # -- ready file -------------------------------------------------------------

    def write_ready(self, session, ready):
        """Descriptor-relative 0600 atomic no-clobber publication: a fresh
        exclusive temporary, synced, linked to the name, then removed."""
        self.publish_file(session, "ready", self.ready_name, ready, _EXISTS)

    def write_sidecar(self, session, name, doc):
        """W-138: the driver's sidecar, with the ready file's discipline; a
        colliding name is invalid_state."""
        if name not in getattr(self.driver, "SIDECARS", ()):
            session.refuse(*_INTERNAL)
        self.publish_file(session, "sidecar", name, doc, _STATE)

    def publish_file(self, session, slot, name, doc, exists):
        data = (json.dumps(doc, separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")
        temp = f".{name}.{session.generation}.tmp"
        pair = None
        fd = None
        try:
            fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                         _FILE_MODE, dir_fd=session.run_fd)
            st = os.fstat(fd)
            setattr(self, slot + "_temp", (temp, st.st_dev, st.st_ino))
            view = memoryview(data)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("write made no progress")
                view = view[written:]
            os.fsync(fd)
            try:
                os.link(temp, name, src_dir_fd=session.run_fd, dst_dir_fd=session.run_fd)
            except FileExistsError:
                pair = exists
            else:
                setattr(self, slot + "_file", (name, st.st_dev, st.st_ino, data))
            self.remove_temp(session, slot)
            os.fsync(session.run_fd)
        except OSError:
            pair = pair or _PUBLICATION
        finally:
            if fd is not None:
                os.close(fd)
        if pair is not None:
            session.refuse(*pair)

    def remove_temp(self, session, slot="ready"):
        record = getattr(self, slot + "_temp")
        if record is None:
            return
        name, dev, ino = record
        try:
            st = os.stat(name, dir_fd=session.run_fd, follow_symlinks=False)
        except FileNotFoundError:
            setattr(self, slot + "_temp", None)
            return
        if (st.st_dev, st.st_ino) == (dev, ino):
            os.unlink(name, dir_fd=session.run_fd)
        setattr(self, slot + "_temp", None)

    def invalidate_ready(self, session):
        """Remove only the inode this run linked, still holding exactly this
        generation's bytes; anything else is preserved."""
        self.invalidate_file(session, "ready")

    def invalidate_sidecar(self, session):
        self.invalidate_file(session, "sidecar")

    def invalidate_file(self, session, slot):
        self.remove_temp(session, slot)
        record = getattr(self, slot + "_file")
        if record is None:
            return
        name, dev, ino, data = record
        setattr(self, slot + "_file", None)
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=session.run_fd)
        try:
            st = os.fstat(fd)
            same = (st.st_dev, st.st_ino) == (dev, ino) and os.read(fd, len(data) + 1) == data
        finally:
            os.close(fd)
        if not same:
            raise OSError("ready file is not ours")
        os.unlink(name, dir_fd=session.run_fd)
        os.fsync(session.run_fd)

    # -- R9 drain -----------------------------------------------------------------

    def drain(self, session, graph, doist, stack, census):
        """Never raises: returns termination exceptions to re-raise after a
        clean primary path. Sets session.hold when quiescence is unproven and
        session.cleanup_failed for any secondary cleanup failure."""
        pending = []

        def attempt(step):
            try:
                step()
                return True
            except Exception:  # noqa: BLE001 - recorded, siblings continue
                session.cleanup_failed = True
            except BaseException as exc:  # noqa: BLE001 - finish custody first
                session.cleanup_failed = True
                pending.append(exc)
            return False

        if session.published is not None and session.state != "draining":
            attempt(lambda: session.publish("draining"))
        retire = None if graph is None else getattr(graph, "retire", None)
        if retire is not None:
            attempt(retire)                  # W-138: the observer's challenge and worker, first
        attempt(lambda: self.invalidate_sidecar(session))
        attempt(lambda: self.invalidate_ready(session))
        owners = [] if doist is None else _owners(doist, graph)
        sockets = _owned_sockets(graph, owners)
        quiet = True
        if doist is not None:
            bound = _remaining(doist, owners) + len(owners)     # initial live deeds plus one per owner
            for _ in range(bound):
                before = _remaining(doist, owners)
                if before == 0:
                    break
                attempt(doist.exit)
                for owner in owners:
                    if _live(owner.deeds):
                        attempt(owner.exit)
                owners = _owners(doist, graph, owners)          # newly discovered owners too
                for sock in _owned_sockets(graph, owners):
                    if all(sock is not s for s in sockets):
                        sockets.append(sock)
                if _remaining(doist, owners) >= before:
                    break                                         # no progress
            quiet = _remaining(doist, owners) == 0
        for close in reversed(stack):
            results = []
            if attempt(lambda: results.append(close())) and results[0] is False:
                session.cleanup_failed = True
                quiet = False                # W-138: quiescence unproven by its owner retains custody
        extra = _socket_census() - census
        if self.daemon is not None:
            mine = self.daemon.control_fds()             # control clients outlive the graph by design
            extra = {entry for entry in extra if entry[0] not in mine}
        evidence = quiet and all(sock.fileno() == -1 for sock in sockets) and not extra
        if evidence:
            if self.started:
                session.network = "complete"
        else:
            session.hold = True
            session.network = "unknown"
        return pending
