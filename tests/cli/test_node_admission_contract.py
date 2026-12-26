# -*- encoding: utf-8 -*-
"""
tests.cli.test_node_admission_contract module

W-79 · ADR-011 Step (b2) Join (P6-ADR011-step-b2.md at e09c8ea3). This test is
the host of the frozen private seam. It creates one ExecutionBudget before any
implementation import or input, resolves the address once through the real
parser (common/node_addressing.resolve_address), builds the NodeAddress, and
after explicit consent hands the real installation-root selector and Part 2's
real preflight to Part 1's probe_existing:

    outcome = node_coordination.probe_existing(
        address, authorized=True, budget=budget, select_root=select_root,
        preflight=node_admission.preflight, lock_timeout_s=None)

Positive paths use both actual parts, the selector, the parser, the planner,
the Lease and real stores, with no substitutes. Fault and drift cases may wrap
Part 2's inspection to reach a point in time; they still use the real stores.

Every graph is disposable and built with W-49 exact fresh only, in a 0700
sandbox below a parent whose ancestor chain is root/euid owned with no group or
other write. The LMDBer, Filer and Configer primary, alternate and temporary
roots, and with them the installation lock root, point into the sandbox in
this process and in every child before anything is constructed. HOME and
TMPDIR must be a scratch folder outside the real home.
"""
import ast
import contextlib
import fcntl
import hashlib
import json
import logging
import os
import pathlib
import pwd
import select
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import textwrap
import time

# T4: the host's one budget exists before any implementation import or input.
from keri.cli.services.types import Cancellation, ExecutionBudget   # noqa: E402  (stdlib-only module)

REAL_HOME = os.path.realpath(pwd.getpwuid(os.geteuid()).pw_dir)


def _under(path, top):
    path = os.path.realpath(path)
    return path == top or path.startswith(top + os.sep)


for _var in ("HOME", "TMPDIR"):
    if not os.environ.get(_var) or _under(os.environ[_var], REAL_HOME):
        raise RuntimeError(f"{_var} must be a scratch folder outside the real home")

import lmdb  # noqa: E402
import pytest  # noqa: E402
from hio.base import filing  # noqa: E402

from keri import kering  # noqa: E402
from keri.acdc.regbasing import RegBaser  # noqa: E402
from keri.app import habbing, indirecting  # noqa: E402
from keri.app.configing import Configer  # noqa: E402
from keri.app.keeping import Keeper  # noqa: E402
from keri.app.notifying import Noter  # noqa: E402
from keri.app.storing import Mailboxer  # noqa: E402
from keri.cli.common import catalog, dispatching, outputting  # noqa: E402
from keri.cli.common import node_addressing  # noqa: E402
from keri.cli.common.errors import KliError  # noqa: E402
from keri.cli.common.runtime import installation_lock_root  # noqa: E402
from keri.cli.services import node_admission, node_coordination, node_planning  # noqa: E402
# P8-P Wave 3 (W-129): node_coordination.check_fence imports the fence predicate lazily on its first
# probe; loading that code here keeps the spied chain below about store and data access, not code loading
from keri.cli.services import node_custody  # noqa: E402,F401
from keri.cli.services.locking import Lease, LeaseBusy  # noqa: E402
from keri.cli.services.types import ServiceOutcome  # noqa: E402
from keri.db.basing import Baser  # noqa: E402
from keri.db.dbing import LMDBer  # noqa: E402
from keri.vdr import eventing as vdr_eventing  # noqa: E402
from keri.vdr.eventing import Reger  # noqa: E402

KINDS = ("ks", "db", "cf", "reg", "mbx")
STORE_KINDS = ("ks", "db", "reg", "mbx")
CLASSES = {"ks": Keeper, "db": Baser, "reg": Reger, "mbx": Mailboxer}
SENTINEL = "zzJoinSentinelW79"
# P8-O and N5 join (W-140): run and start offer the observer with ready v5 (W-139 reviewed digest
# 65eac370 in tests/cli/common/test_node_addressing.py); was the P8-CHO C and B join (W-134) digest
# 1a771738, the registrar and observer roles and their two revise leaves; the W-133 reviewed digest at 6c34e6ef (tests/cli/common/test_node_addressing.py), was the P8-P Wave 3
# W-129 digest 800c165d (the five custody leaves; W-128 at cab2c0ad), and before it the W1 join W-119
# 0840c7db digest ac09b47b
PARENT_CATALOG_REVISION = "65eac37058818b4297ca554c56ecdeccb8d08565cbfd8faabf7a882977eebfaa"
# reviewed digest (tests/cli/common/test_node_addressing.py), was the M1 join W-104 f28b36e4 digest 4910cb62,
# and before it the Wave D Join W-91 e9567bb2 digest 0b0e34a8
NODE_LEAVES = {("node", "run"), ("node", "start"), ("node", "status"), ("node", "stop")}   # Wave D Join (W-92)
CUSTODY_LEAVES = {("node", "init"), ("node", "provision"), ("node", "client", "provision"),   # P8-P Wave 3 (W-129)
                  ("node", "mailbox", "revise"), ("node", "mailbox", "deny"),
                  ("node", "registrar", "revise"), ("node", "observer", "revise")}       # P8-CHO join (W-134)
SRC = pathlib.Path(node_planning.__file__).resolve().parents[3]           # .../src


# ---------------------------------------------------------------------------
# Sandbox: a safe-chain parent, redirected roots, W-49 exact fresh graphs
# ---------------------------------------------------------------------------

def _safe_chain(path):
    probe = "/"
    for part in [p for p in path.split("/") if p] + [None]:
        st = os.lstat(probe)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid not in (0, os.geteuid()) or st.st_mode & 0o022:
            return False
        if part is None:
            return True
        probe = os.path.join(probe, part)


def _safe_parent():
    candidates = []
    if sys.platform == "darwin":
        out = subprocess.run(["/usr/bin/getconf", "DARWIN_USER_TEMP_DIR"], capture_output=True, text=True,
                             stdin=subprocess.DEVNULL)
        candidates.append(out.stdout.strip())
    candidates.append(os.environ.get("XDG_RUNTIME_DIR", ""))
    for candidate in filter(None, candidates):
        real = os.path.realpath(candidate)
        if real == candidate.rstrip("/") or os.path.realpath(real) == real:
            if _safe_chain(real) and not _under(real, REAL_HOME):
                return real
    raise RuntimeError("no sandbox parent with a safe ancestor chain")


SAFE_PARENT = _safe_parent()


class World:
    """One sandbox: redirected primary/alternate/temp roots and graph heads."""

    def __init__(self, base):
        self.base = base
        self.primary = os.path.join(base, "primary")
        self.alt = os.path.join(base, "alt")
        self.temp = os.path.join(base, "temp")
        for path in (self.primary, self.alt, self.temp):
            os.mkdir(path, 0o700)

    @property
    def lock_root(self):
        return os.path.join(self.primary, "keri", "locks")

    def roots(self):
        return dict(primary=self.primary, alt=self.alt, temp=self.temp)


def _pin(mp, primary, alt, temp):
    for klas in (filing.Filer, LMDBer, Configer):
        mp.setattr(klas, "HeadDirPath", primary)
        mp.setattr(klas, "AltHeadDirPath", alt)
        mp.setattr(klas, "TempHeadDir", temp)


def _remove(base):
    os.chmod(base, 0o700)
    for dirpath, dirnames, _ in os.walk(base, followlinks=False):
        for nm in dirnames:
            full = os.path.join(dirpath, nm)
            if not os.path.islink(full):
                with contextlib.suppress(OSError):
                    os.chmod(full, 0o700)
    shutil.rmtree(base)
    assert not os.path.lexists(base)


@pytest.fixture
def world(monkeypatch):
    base = os.path.realpath(tempfile.mkdtemp(prefix="w79-", dir=SAFE_PARENT))
    os.chmod(base, 0o700)
    w = World(base)
    _pin(monkeypatch, w.primary, w.alt, w.temp)
    assert installation_lock_root(Keeper) == w.lock_root           # namespace pinned to the sandbox
    try:
        yield w
    finally:
        _remove(base)


CF_BYTES = b'{"dt": "2026-12-23T00:00:00+00:00", "w79": "config"}\n'


def _populate(kind, store):
    """Accepted keys, KEL, TEL and mailbox bytes the probe must preserve."""
    if kind == "ks":
        store.gbls.pin(keys="w79", val="keys")
    elif kind == "db":
        store.names.pin(keys=("w79", "kel"), val="E" + "B" * 43)
    elif kind == "reg":
        store.tvts.pin(keys="w79", val="tel")
    else:
        store.tpcs.append(keys="w79", val="mailbox")


def build(world, label="R", *, name="east.1", base="b", alias="east", populate=True):
    head = os.path.join(world.base, label)
    if not os.path.isdir(head):                     # a second label may share one head
        os.mkdir(head, 0o700)
        os.mkdir(os.path.join(head, "run"), 0o700)
    address = node_planning.NodeAddress(head_dir=head, name=name, base=base, alias=alias, http_port=5631,
                                        tcp_port=5632)
    plan = node_planning.plan(address)
    leaves = {"ks": name, "db": name, "reg": alias, "mbx": alias}
    for kind in STORE_KINDS:
        store = CLASSES[kind](name=leaves[kind], base=base, headDirPath=head, temp=False, reopen=False)
        store.reopen(exact="fresh")
        if populate:
            _populate(kind, store)
        assert store.close() is True
    cf = dict(plan.targets)["cf"]
    os.makedirs(os.path.dirname(cf), mode=0o700, exist_ok=True)
    fd = os.open(cf, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.write(fd, CF_BYTES)
    os.close(fd)
    return plan


def argv_for(plan, *extra):
    a = plan.address
    argv = ["--head-dir", a.head_dir, "--name", a.name, "--base", a.base, "--alias", a.alias,
            "--http", str(a.http_port)]
    argv += ["--no-tcp"] if a.tcp_port is None else ["--tcp", str(a.tcp_port)]
    return tuple(argv) + tuple(extra)


def target(plan, kind):
    return dict(plan.targets)[kind]


def content(plan):
    """sha256 of every store's data.mdb and the CF bytes: what the probe must preserve."""
    out = {}
    for kind in STORE_KINDS:
        with open(os.path.join(target(plan, kind), "data.mdb"), "rb") as fh:
            out[kind] = hashlib.sha256(fh.read()).hexdigest()
    with open(target(plan, "cf"), "rb") as fh:
        out["cf"] = fh.read()
    return out


def tree(root):
    """Inode, mode, size, mtime and content of every entry under the graph's
    keri/ tree. lock.mdb content and directory mtimes may legitimately change."""
    out = []
    for dirpath, dirnames, filenames in os.walk(os.path.join(root, "keri"), followlinks=False):
        for nm in sorted(dirnames + filenames):
            full = os.path.join(dirpath, nm)
            st = os.lstat(full)
            rel = os.path.relpath(full, root)
            if stat.S_ISREG(st.st_mode) and nm != "lock.mdb":
                with open(full, "rb") as fh:
                    digest = hashlib.sha256(fh.read()).hexdigest()
                out.append((rel, st.st_mode, st.st_ino, st.st_nlink, st.st_size, st.st_mtime_ns, digest))
            else:
                out.append((rel, st.st_mode, st.st_ino))
    return sorted(out)


# ---------------------------------------------------------------------------
# Spy, poison and the host
# ---------------------------------------------------------------------------

_SPY = {"on": False, "events": []}


def _hook(event, args):
    if _SPY["on"] and (event == "open" or event.startswith(("os.", "socket.", "signal.", "shutil."))):
        _SPY["events"].append((event, args))


sys.addaudithook(_hook)


@contextlib.contextmanager
def spying():
    events = []
    _SPY["events"], _SPY["on"] = events, True
    try:
        yield events
    finally:
        _SPY["on"] = False


def outside(events, base):
    bad = []
    for _event, args in events:
        for a in args if isinstance(args, tuple) else (args,):
            if isinstance(a, str) and a.startswith("/") and not (a == "/" or a == base or a.startswith(base + "/")):
                bad.append(a)
    return bad


def forbidden(events):
    return [e for e, _ in events if e in ("os.kill", "os.killpg") or e.startswith(("socket.", "signal."))]


def poison(mp, calls):
    """Legacy, default-root, repair, business, network and presentation paths
    raise if reached."""
    def poisoned(label):
        def raiser(*pa, **kwa):
            calls.append(label)
            raise AssertionError(f"poisoned: {label}")
        return raiser
    for attr in ("reopen", "remake", "exists", "_clearPath"):
        mp.setattr(filing.Filer, attr, poisoned(f"Filer.{attr}"))
    for klas, label in ((Noter, "Noter"), (RegBaser, "RegBaser"), (Configer, "Configer"),
                        (habbing.Habery, "Habery"), (vdr_eventing.Tever, "Tever"),
                        (vdr_eventing.Tevery, "Tevery"), (outputting.Renderer, "Renderer")):
        mp.setattr(klas, "__init__", poisoned(label))
    mp.setattr(Baser, "migrate", poisoned("Baser.migrate"))
    mp.setattr(LMDBer, "setVer", poisoned("LMDBer.setVer"))
    mp.setattr(LMDBer, "_exactStamp", poisoned("LMDBer._exactStamp"))
    mp.setattr(indirecting, "setupWitness", poisoned("setupWitness"))
    for name in ("prepare", "invoke", "resolve_adapter", "resolve_legacy_hook"):
        mp.setattr(dispatching, name, poisoned(f"dispatching.{name}"))
    mp.setattr(signal, "signal", poisoned("signal.signal"))


class Host:
    """The Join host: one budget first, then input, address, consent, the
    trusted selector and the two parts. Records every stage reached."""

    def __init__(self, *, seconds=30.0, budget=None):
        self.budget = budget if budget is not None else ExecutionBudget(
            started=time.monotonic(), deadline=time.monotonic() + seconds, cancel=Cancellation())
        self.stages = []
        self.selections = []

    def select_root(self):
        root = installation_lock_root(Keeper)
        self.selections.append(root)
        return root

    def stop(self):
        if self.budget.cancel.requested:
            return "interrupted"
        if self.budget.expired():
            return "deadline"
        return None

    def run(self, argv, environ=None, *, consent=True, lock_timeout_s=None, preflight=None):
        """Returns a ServiceOutcome, a KliError from the parser, or the host's
        own stop word ("interrupted"/"deadline") around input."""
        stopped = self.stop()
        if stopped:
            self.stages.append("stopped-before-input")
            return stopped
        self.stages.append("resolve")
        try:
            fields = node_addressing.resolve_address(tuple(argv), environ={} if environ is None else environ)
        except KliError as err:
            self.stages.append("kli-error")
            return err
        stopped = self.stop()
        if stopped:
            self.stages.append("stopped-after-input")
            return stopped
        self.stages.append("address")
        address = node_planning.NodeAddress(**fields)
        self.stages.append("probe")
        return node_coordination.probe_existing(
            address, authorized=consent, budget=self.budget, select_root=self.select_root,
            preflight=node_admission.preflight if preflight is None else preflight, lock_timeout_s=lock_timeout_s)


def run_host(argv, environ=None, *, monkeypatch, host=None, **kwa):
    """Poisoned, spied host run. Returns (outcome, host, events, poisoned calls)."""
    host = host if host is not None else Host()
    calls = []
    with monkeypatch.context() as mp:
        poison(mp, calls)
        with spying() as events:
            outcome = host.run(argv, environ, **kwa)
    return outcome, host, list(events), calls


def failure(outcome):
    assert isinstance(outcome, ServiceOutcome), outcome
    assert outcome.value is None
    assert dict(outcome.failure.public_details) == {}
    return outcome.failure.kind, outcome.failure.code


def assert_success(outcome):
    assert isinstance(outcome, ServiceOutcome), outcome
    assert outcome.failure is None and dict(outcome.value) == {"checked": True}
    assert outcome.observation.network == "not-started" and outcome.observation.cleanup == "complete"
    assert outcome.observation.stage == "bootstrap"
    assert (outcome.observation.aid, outcome.observation.sn, outcome.observation.said) == (None, None, None)


def can_flock(path):
    fd = os.open(path, os.O_RDWR | os.O_CLOEXEC)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(fd, fcntl.LOCK_UN)
        return True
    except BlockingIOError:
        return False
    finally:
        os.close(fd)


def claims_free(world, plan):
    for claim in plan.claims:
        lease = Lease(world.lock_root, [claim])
        try:
            lease.acquire(deadline=time.monotonic(), once=True)
        except LeaseBusy:
            return False
        lease.release()
    return True


def assert_unwound(world, plan):
    run = plan.run_dir
    names = os.listdir(run)
    assert "node.json" not in names and [n for n in names if n.endswith(".tmp")] == []
    if "node.lock" in names:
        assert can_flock(plan.node_lock)
    if os.path.isdir(world.lock_root):
        assert claims_free(world, plan)


class Hooked:
    """Part 2's real inspection with hooks around open_one/recheck. Used only
    on fault, drift and timing paths; positive paths call the real preflight."""

    def __init__(self, hooks):
        self.hooks = hooks
        self.opened = []

    def preflight(self, plan, *, register, refuse):
        self.inner = node_admission.preflight(plan, register=register, refuse=refuse)
        return self

    def recheck(self):
        return self.inner.recheck()

    def open_one(self, kind):
        before = self.hooks.get(f"before:{kind}")
        if before:
            before()
        result = self.inner.open_one(kind)
        self.opened.append(kind)
        after = self.hooks.get(f"after:{kind}")
        if after:
            after()
        return result


def record_closes(mp, log):
    for kind, klas in CLASSES.items():
        original = klas.close

        def close(self, *pa, _orig=original, _kind=kind, **kwa):
            log.append(_kind)
            return _orig(self, *pa, **kwa)
        mp.setattr(klas, "close", close)


def record_opens(mp, log):
    """Every store reopen reached, by kind: proof of whether a store was opened."""
    for kind, klas in CLASSES.items():
        original = klas.reopen

        def reopen(self, *pa, _orig=original, _kind=kind, **kwa):
            log.append(_kind)
            return _orig(self, *pa, **kwa)
        mp.setattr(klas, "reopen", reopen)


def set_version(path, value):
    env = lmdb.open(path, create=False, max_dbs=1)
    with env.begin(write=True) as txn:
        txn.put(b"__version__", value)
    env.close()


# ---------------------------------------------------------------------------
# T7: the real call chain from both inputs
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("name,base,alias", [("east.1", "b", "east"), ("witness", "", "east"),
                                             ("n", "prod_2", "a.b-c_d")])
def test_t7_the_real_chain_checks_a_complete_graph_and_preserves_every_byte(world, monkeypatch, name, base, alias):
    plan = build(world, name=name, base=base, alias=alias)
    before, data = tree(plan.address.head_dir), content(plan)
    outcome, host, events, calls = run_host(argv_for(plan), monkeypatch=monkeypatch)
    assert_success(outcome)
    assert host.stages == ["resolve", "address", "probe"]
    assert host.selections and set(host.selections) == {world.lock_root}
    assert calls == [] and forbidden(events) == [] and outside(events, world.base) == []
    assert tree(plan.address.head_dir) == before and content(plan) == data
    assert_unwound(world, plan)


def test_t7_profile_and_environment_inputs_reach_the_same_outcome(world, monkeypatch):
    plan = build(world, name="witness", base="", alias="east")
    pdir = os.path.join(world.base, "profiles")
    os.mkdir(pdir, 0o700)
    prof = os.path.join(pdir, "node.json")
    doc = {"schema_version": "1", "kind": "keri.node.profile", "role": "witness",
           "head_dir": plan.address.head_dir, "name": "witness", "base": "", "alias": "east",
           "http_port": 5631, "tcp_port": 5632}
    fd = os.open(prof, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.write(fd, json.dumps(doc).encode())
    os.close(fd)
    sources = [
        (argv_for(plan), {}),
        (("--alias", "east"), {"KLI_HEAD_DIR": plan.address.head_dir}),
        (("--node", prof), {}),
        ((), {"KLI_NODE": prof}),
    ]
    for argv, environ in sources:
        outcome, host, events, calls = run_host(argv, environ, monkeypatch=monkeypatch)
        assert_success(outcome)
        assert calls == [] and forbidden(events) == []
        assert_unwound(world, plan)


def test_t7_consent_denial_stops_before_any_coordination(world, monkeypatch):
    plan = build(world)
    seen = []
    monkeypatch.setattr(node_admission, "preflight", lambda *a, **k: seen.append("preflight"))
    host = Host()
    outcome, host, events, calls = run_host(argv_for(plan), monkeypatch=monkeypatch, host=host, consent=False)
    assert failure(outcome) == ("needs_input", "CONFIRMATION_REQUIRED")
    assert host.selections == [] and seen == []
    assert not os.path.lexists(plan.node_lock) and not os.path.lexists(world.lock_root)
    assert [e for e, a in events if e == "open" or e.startswith("os.")] == []


@pytest.mark.parametrize("argv,environ,code,exit_code", [
    (("--alias", "east"), {}, "INVALID_ARGUMENT", 2),
    (("--head-dir", "/virtual/" + SENTINEL), {}, "INPUT_REQUIRED", 8),
    (("--alias", "east"), {"KLI_HEAD_DIR": "not/absolute"}, "INVALID_ARGUMENT", 2),
    (("--alias", "east", "--head-dir", "/virtual/x", "--name", "../up"), {}, "INVALID_ARGUMENT", 2),
    (("--node", "/virtual/" + SENTINEL + "/missing.json"), {}, "INPUT_FILE_NOT_FOUND", 3),
])
def test_t7_invalid_input_stops_at_the_parser_with_its_sanitized_error(world, monkeypatch, argv, environ, code,
                                                                       exit_code):
    called = []
    monkeypatch.setattr(node_coordination, "probe_existing", lambda *a, **k: called.append("probe"))
    outcome, host, events, calls = run_host(argv, environ, monkeypatch=monkeypatch)
    assert isinstance(outcome, KliError) and outcome.code == code and outcome.exit_code == exit_code
    assert SENTINEL not in str(outcome) and SENTINEL not in repr(outcome)
    assert outcome.__cause__ is None and outcome.__context__ is None
    assert host.stages == ["resolve", "kli-error"] and called == []


def test_t7_simultaneous_distinct_nodes_and_contention_on_one_node(world, monkeypatch, children):
    a = build(world, "A")
    b = build(world, "B")
    child = children(argv=list(argv_for(a)), pause="after:mbx", world=world.roots())
    child.expect("PAUSED")
    assert not can_flock(a.node_lock)
    outcome, *_ = run_host(argv_for(b), monkeypatch=monkeypatch, lock_timeout_s=0)
    assert_success(outcome)                                     # a distinct root proceeds
    same, host, _, _ = run_host(argv_for(a), monkeypatch=monkeypatch, lock_timeout_s=0)
    assert failure(same) == ("busy", "KEYSTORE_BUSY")            # the same root contends before stores
    for claim in a.claims:                                      # reciprocal: every actual identity is held
        with pytest.raises(LeaseBusy):
            Lease(world.lock_root, [claim]).acquire(deadline=time.monotonic(), once=True)
    child.go()
    assert child.result() == {"kind": None, "code": None, "value": {"checked": True}, "cleanup": "complete"}
    assert_unwound(world, a)


def test_t7_same_head_with_different_labels_contends_before_any_store(world, monkeypatch, children):
    a = build(world, "A", name="alpha", alias="one")
    other = build(world, "A", name="beta", alias="two")         # a second complete graph in the same head
    data = content(other)
    child = children(argv=list(argv_for(a)), pause="after:ks", world=world.roots())
    child.expect("PAUSED")
    opens = []
    with monkeypatch.context() as mp:
        record_opens(mp, opens)
        outcome, *_ = run_host(argv_for(other), monkeypatch=monkeypatch, lock_timeout_s=0)
    assert failure(outcome) == ("busy", "KEYSTORE_BUSY")
    assert opens == [] and content(other) == data               # contention came before any store
    child.go()
    assert child.result()["value"] == {"checked": True}


@pytest.mark.parametrize("index", range(5))
def test_t3_an_existing_lease_on_each_actual_path_makes_the_probe_busy(world, monkeypatch, children, index):
    plan = build(world)
    data = content(plan)
    holder = children(hold=index, argv=list(argv_for(plan)), world=world.roots())
    holder.expect("READY")
    opens = []
    with monkeypatch.context() as mp:
        record_opens(mp, opens)
        outcome, *_ = run_host(argv_for(plan), monkeypatch=monkeypatch, lock_timeout_s=0.2)
    assert failure(outcome) == ("busy", "KEYSTORE_BUSY")
    assert opens == []                                          # no store was opened
    assert content(plan) == data and can_flock(plan.node_lock)
    holder.go()


def test_t7_successful_run_closes_every_store_in_reverse(world, monkeypatch):
    plan = build(world)
    log = []
    with monkeypatch.context() as mp:
        record_closes(mp, log)
        outcome, *_ = run_host(argv_for(plan), monkeypatch=monkeypatch)
    assert_success(outcome)
    assert log == ["mbx", "reg", "db", "ks"]


def test_t7_stale_selection_is_invalid_state(world, monkeypatch):
    plan = build(world)
    moved = os.path.join(world.base, "moved")
    os.mkdir(moved, 0o700)
    hooked = Hooked({"after:db": lambda: monkeypatch.setattr(Keeper, "HeadDirPath", moved)})
    outcome, host, _, _ = run_host(argv_for(plan), monkeypatch=monkeypatch, preflight=hooked.preflight)
    assert failure(outcome) == ("invalid_state", "INVALID_STATE")
    assert host.selections[0] == world.lock_root
    assert host.selections[-1] == os.path.join(moved, "keri", "locks")   # the trusted selector really moved
    assert not os.path.lexists(os.path.join(moved, "keri"))           # never switched or created there
    assert hooked.opened == ["ks", "db"]
    assert_unwound(world, plan)


# ---------------------------------------------------------------------------
# T2 through the Join: migration refusal, reverse close, primary + cleanup failure
# ---------------------------------------------------------------------------

def test_t2_migration_refusal_through_the_join(world, monkeypatch):
    """tests/db/test_exact_stores.py:222-236 through the whole seam (W-69/Q1 #3562)."""
    plan = build(world, populate=False)
    set_version(target(plan, "db"), b"1.0.0")
    with open(os.path.join(target(plan, "db"), "data.mdb"), "rb") as fh:
        data = fh.read()
    seen = {"calls": []}
    original = Baser.reopen

    def spy(self, **kwa):
        seen["calls"].append(dict(kwa))
        seen["store"] = self
        try:
            return original(self, **kwa)
        except kering.DatabaseError:
            seen["at_raise"] = (self.opened, self.env is not None)
            raise

    log = []
    with monkeypatch.context() as mp:
        mp.setattr(Baser, "reopen", spy)
        record_closes(mp, log)
        outcome, *_ = run_host(argv_for(plan), monkeypatch=monkeypatch)
    assert failure(outcome) == ("invalid_state", "INVALID_STATE")
    assert outcome.observation.cleanup == "complete"
    assert seen["at_raise"] == (True, True)                    # base open succeeded, reload refused
    assert seen["calls"] == [{"exact": "existing", "readonly": True}]   # no writable retry
    store = seen["store"]
    assert store.env is None and store.opened is False
    assert log == ["db", "ks"]                                  # reverse close of what was opened
    with open(os.path.join(target(plan, "db"), "data.mdb"), "rb") as fh:
        assert fh.read() == data
    assert_unwound(world, plan)


def test_t2_primary_failure_survives_a_store_close_failure(world, monkeypatch):
    plan = build(world, populate=False)
    set_version(target(plan, "db"), b"1.0.0")
    original = Keeper.close

    def bad_close(self, *pa, **kwa):
        original(self, *pa, **kwa)
        return False                                            # an unverified close

    with monkeypatch.context() as mp:
        mp.setattr(Keeper, "close", bad_close)
        outcome, *_ = run_host(argv_for(plan), monkeypatch=monkeypatch)
    assert failure(outcome) == ("invalid_state", "INVALID_STATE")
    assert outcome.observation.cleanup == "failed"
    assert "node.json" not in os.listdir(plan.run_dir) and can_flock(plan.node_lock) and claims_free(world, plan)


def test_t2_cleanup_failure_after_a_clean_check_is_never_success(world, monkeypatch):
    plan = build(world)
    data = content(plan)
    original = Keeper.close

    def bad_close(self, *pa, **kwa):
        original(self, *pa, **kwa)
        return False                                            # an unverified close

    with monkeypatch.context() as mp:
        mp.setattr(Keeper, "close", bad_close)
        outcome, *_ = run_host(argv_for(plan), monkeypatch=monkeypatch)
    assert failure(outcome) == ("internal", "CLEANUP_FAILED")
    assert outcome.observation.cleanup == "failed"
    assert content(plan) == data
    assert "node.json" not in os.listdir(plan.run_dir) and can_flock(plan.node_lock) and claims_free(world, plan)


def test_t2_missing_member_is_missing_resource(world, monkeypatch):
    plan = build(world)
    shutil.rmtree(target(plan, "mbx"))
    outcome, *_ = run_host(argv_for(plan), monkeypatch=monkeypatch)
    assert failure(outcome) == ("missing_resource", "KEYSTORE_NOT_FOUND")
    assert not os.path.lexists(target(plan, "mbx"))
    assert not os.path.lexists(plan.node_lock)                  # refused at preflight, before any lock


def test_t2_unsafe_node_directory_is_invalid_permissions(world, monkeypatch):
    plan = build(world)
    os.chmod(plan.address.head_dir, 0o755)
    outcome, *_ = run_host(argv_for(plan), monkeypatch=monkeypatch)
    os.chmod(plan.address.head_dir, 0o700)
    assert failure(outcome) == ("authentication", "INVALID_PERMISSIONS")
    assert not os.path.lexists(plan.node_lock)


def test_t3_unsafe_lockfile_is_lock_unsafe(world, monkeypatch):
    plan = build(world)
    os.makedirs(world.lock_root, 0o700)
    other = os.path.join(world.lock_root, "other")
    os.close(os.open(other, os.O_CREAT | os.O_RDWR, 0o600))
    os.link(other, os.path.join(world.lock_root, plan.claims[0].identity + ".lock"))
    opens = []
    with monkeypatch.context() as mp:
        record_opens(mp, opens)
        outcome, *_ = run_host(argv_for(plan), monkeypatch=monkeypatch)
    assert failure(outcome) == ("authentication", "LOCK_UNSAFE")
    assert opens == [] and os.lstat(other).st_nlink == 2


def test_t2_drift_after_an_open_is_invalid_state_and_reverse_closed(world, monkeypatch):
    plan = build(world)
    victim = os.path.join(target(plan, "mbx"), "data.mdb")
    replacement = victim + ".new"

    def swap():
        shutil.copyfile(victim, replacement)
        os.chmod(replacement, 0o600)
        os.replace(replacement, victim)

    log = []
    hooked = Hooked({"after:cf": swap})
    with monkeypatch.context() as mp:
        record_closes(mp, log)
        outcome, *_ = run_host(argv_for(plan), monkeypatch=monkeypatch, preflight=hooked.preflight)
    assert failure(outcome) == ("invalid_state", "INVALID_STATE")
    assert hooked.opened == ["ks", "db", "cf"] and log == ["db", "ks"]
    assert_unwound(world, plan)


# ---------------------------------------------------------------------------
# T4: one budget, injected clock and cancellation through the Join
# ---------------------------------------------------------------------------

def test_t4_the_budget_exists_before_any_implementation_import_in_a_fresh_process(world):
    code = textwrap.dedent("""
        import sys, time
        from keri.cli.services.types import Cancellation, ExecutionBudget
        budget = ExecutionBudget(started=time.monotonic(), deadline=time.monotonic() + 30, cancel=Cancellation())
        loaded = sorted(n for n in sys.modules if n.startswith("keri.cli.") and n.rsplit(".", 1)[-1] in
                        ("node_addressing", "node_planning", "node_coordination", "node_admission"))
        assert loaded == [], loaded
        from keri.cli.common import node_addressing
        from keri.cli.services import node_admission, node_coordination, node_planning
        print("ok")
    """)
    res = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, stdin=subprocess.DEVNULL,
                         cwd=os.environ["TMPDIR"])
    assert res.returncode == 0 and res.stdout.strip() == "ok", res.stderr


@pytest.mark.parametrize("when", ["before-input", "after-input"])
def test_t4_host_stops_around_input(world, monkeypatch, when):
    plan = build(world)
    host = Host()
    if when == "before-input":
        host.budget.cancel.mark()
    else:
        original = node_addressing.resolve_address

        def resolve(*a, **k):
            fields = original(*a, **k)
            host.budget.cancel.mark()
            return fields
        monkeypatch.setattr(node_addressing, "resolve_address", resolve)
    outcome, host, _, _ = run_host(argv_for(plan), monkeypatch=monkeypatch, host=host)
    assert outcome == "interrupted"
    assert host.stages[-1] == ("stopped-before-input" if when == "before-input" else "stopped-after-input")
    assert not os.path.lexists(plan.node_lock)


@pytest.mark.parametrize("where", ["between-locks", "after:db", "publication"])
def test_t4_cancellation_through_the_join_unwinds_in_reverse(world, monkeypatch, where):
    plan = build(world)
    data = content(plan)
    host = Host()
    hooked = Hooked({})
    log = []
    with monkeypatch.context() as mp:
        record_closes(mp, log)
        if where == "between-locks":
            original = node_coordination._ObservedLease.acquire

            def acquire(self, **kw):
                host.budget.cancel.mark()
                return original(self, **kw)
            mp.setattr(node_coordination._ObservedLease, "acquire", acquire)
        elif where == "publication":
            original_write = node_coordination._write

            def write(fd, data_):
                host.budget.cancel.mark()
                return original_write(fd, data_)
            mp.setattr(node_coordination, "_write", write)
        else:
            hooked.hooks[where] = host.budget.cancel.mark
        outcome, *_ = run_host(argv_for(plan), monkeypatch=monkeypatch, host=host, preflight=hooked.preflight)
    assert failure(outcome) == ("interrupted", "INTERRUPTED")
    assert outcome.observation.cleanup == "complete"
    expected = {"between-locks": [], "publication": [], "after:db": ["ks", "db"]}[where]
    assert hooked.opened == expected and log == list(reversed(expected))
    assert content(plan) == data
    assert_unwound(world, plan)


def test_t4_cancellation_between_address_and_service_stops_before_any_selection_or_io(world, monkeypatch):
    plan = build(world)
    host = Host()
    original = node_planning.NodeAddress.__init__

    def construct(self, *pa, **kwa):
        original(self, *pa, **kwa)
        host.budget.cancel.mark()                                # after the host's own post-input check
    monkeypatch.setattr(node_planning.NodeAddress, "__init__", construct)
    seen = []
    with monkeypatch.context() as mp:
        mp.setattr(node_admission, "preflight", lambda *a, **k: seen.append("preflight"))
        outcome, host, events, _ = run_host(argv_for(plan), monkeypatch=monkeypatch, host=host)
    assert failure(outcome) == ("interrupted", "INTERRUPTED")
    assert host.stages == ["resolve", "address", "probe"]
    assert host.selections == [] and seen == []
    assert not os.path.lexists(plan.node_lock) and not os.path.lexists(world.lock_root)


def test_t4_expiry_inside_an_open_is_deadline_and_cleanup_still_runs(world, monkeypatch):
    plan = build(world)
    clock = {"t": 1000.0}
    monkeypatch.setattr(node_coordination, "_now", lambda: clock["t"])
    budget = ExecutionBudget(started=1000.0, deadline=1030.0, cancel=Cancellation())
    host = Host(budget=budget)
    monkeypatch.setattr(host, "stop", lambda: None)            # the host's own checks use the real clock
    log = []
    hooked = Hooked({"after:reg": lambda: clock.__setitem__("t", 2000.0)})
    with monkeypatch.context() as mp:
        record_closes(mp, log)
        outcome, *_ = run_host(argv_for(plan), monkeypatch=monkeypatch, host=host, preflight=hooked.preflight)
    assert failure(outcome) == ("deadline", "OPERATION_TIMEOUT")
    assert log == ["reg", "db", "ks"] and outcome.observation.cleanup == "complete"
    assert_unwound(world, plan)


def test_t4_zero_lock_wait_is_one_pass_against_a_real_holder(world, monkeypatch, children):
    plan = build(world)
    child = children(argv=list(argv_for(plan)), pause="after:ks", world=world.roots())
    child.expect("PAUSED")
    attempts = []
    original = node_coordination._flock

    def flock(fd, op):
        if op & fcntl.LOCK_EX:
            attempts.append(op)
        return original(fd, op)

    monkeypatch.setattr(node_coordination, "_flock", flock)
    start = time.monotonic()
    outcome, *_ = run_host(argv_for(plan), monkeypatch=monkeypatch, lock_timeout_s=0)
    assert failure(outcome) == ("busy", "KEYSTORE_BUSY")
    assert attempts == [fcntl.LOCK_EX | fcntl.LOCK_NB] and time.monotonic() - start < 2
    child.go()
    assert child.result()["value"] == {"checked": True}


# ---------------------------------------------------------------------------
# T6: crash recovery through the Join
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("pause", ["after:ks", "after:db", "after:mbx"])
def test_t6_a_killed_probe_leaves_a_graph_the_next_run_recovers_without_repair(world, monkeypatch, children, pause):
    plan = build(world)
    data = content(plan)
    child = children(argv=list(argv_for(plan)), pause=pause, world=world.roots())
    child.expect("PAUSED")
    with open(os.path.join(plan.run_dir, "node.json"), "rb") as fh:
        assert json.loads(fh.read())["state"] == "starting"     # the crashed run's record remains
    assert not can_flock(plan.node_lock)
    child.p.kill()                                             # SIGKILL: no cleanup ran
    child.p.wait(timeout=60)
    assert os.path.lexists(os.path.join(plan.run_dir, "node.json"))
    assert can_flock(plan.node_lock) and claims_free(world, plan)   # the kernel released every lock
    outcome, host, events, calls = run_host(argv_for(plan), monkeypatch=monkeypatch, lock_timeout_s=0)
    assert_success(outcome)
    assert outcome.observation.local == "changed"               # the verified stale record was replaced
    assert calls == [] and forbidden(events) == [] and outside(events, world.base) == []
    assert content(plan) == data                                # no store repaired, migrated or rewritten
    assert_unwound(world, plan)


# ---------------------------------------------------------------------------
# T5: wire boundary
# ---------------------------------------------------------------------------

def test_t5_no_listener_ready_state_stream_log_or_result_beyond_the_outcome(world, monkeypatch, capsys, caplog):
    caplog.set_level(logging.DEBUG)
    plan = build(world)
    states = []

    def peek():
        with open(os.path.join(plan.run_dir, "node.json"), "rb") as fh:
            states.append(json.loads(fh.read())["state"])

    hooked = Hooked({f"after:{k}": peek for k in KINDS})
    ok, _, events, calls = run_host(argv_for(plan), monkeypatch=monkeypatch, preflight=hooked.preflight)
    set_version(target(plan, "db"), b"1.0.0")
    bad, _, bad_events, bad_calls = run_host(argv_for(plan), monkeypatch=monkeypatch)
    assert_success(ok) and failure(bad) == ("invalid_state", "INVALID_STATE")
    assert states == ["starting"] * 5                         # never ready, never a ready file
    assert not [n for n in os.listdir(plan.run_dir) if "ready" in n]
    assert forbidden(events + bad_events) == []               # no socket bind/listen, no signal, no kill
    assert calls == [] and bad_calls == []                     # setupWitness, renderer, dispatch untouched
    out, err = capsys.readouterr()
    assert out == "" and err == ""                             # no human, JSON or NDJSON item
    assert caplog.records == []
    for outcome in (ok, bad):
        text = repr(outcome)
        assert world.base not in text and "node.json" not in text


def test_t5_catalog_and_routes_are_unchanged_with_poisoned_node_selectors(monkeypatch):
    poison_path = "/virtual/" + SENTINEL
    monkeypatch.setenv("KLI_NODE", poison_path + "/profile.json")
    monkeypatch.setenv("KLI_HEAD_DIR", poison_path)
    caps = catalog.capabilities()
    assert caps["catalog_revision"] == catalog.catalog_revision() == PARENT_CATALOG_REVISION
    held = {}
    for d in caps["commands"]:
        flags = {f for p in d["parameters"] for f in p["flags"]}
        if tuple(d["path"]) in CUSTODY_LEAVES:                          # W-129: an explicit head, no selector
            assert "--head-dir" in flags and "--node" not in flags
        elif tuple(d["path"]) not in NODE_LEAVES:                       # Wave D: the four online node leaves
            assert "node" not in d["path"]
            assert not {"--node", "--head-dir", "--no-tcp"} & flags
        if {"--http", "--tcp"} & flags:
            held[tuple(d["path"])] = d["status"]
    assert held == {("witness", "start"): "legacy", ("node", "run"): "upgraded", ("node", "start"): "upgraded",
                    ("node", "init"): "upgraded"}                       # W-129: init chooses the new ports


def test_t5_cli_entry_points_never_load_the_b2_modules():
    code = textwrap.dedent("""
        import sys
        from keri.cli.common import catalog, dispatching
        from keri.cli import kli
        catalog.capabilities()
        catalog.describe(("witness", "start"))
        loaded = [n for n in sys.modules if n.endswith(("node_coordination", "node_admission",
                                                        "node_addressing", "node_planning"))]
        assert loaded == [], loaded
        print("ok")
    """)
    env = dict(os.environ, KLI_NODE="/virtual/poison.json", KLI_HEAD_DIR="/virtual/poison")
    res = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env,
                         cwd=os.environ["TMPDIR"], stdin=subprocess.DEVNULL)
    assert res.returncode == 0 and res.stdout.strip() == "ok", res.stderr


# ---------------------------------------------------------------------------
# T7: direct service entry with everything around it poisoned; boundaries
# ---------------------------------------------------------------------------

def test_t7_direct_service_entry_works_with_adapters_selectors_handlers_and_presentation_poisoned(world,
                                                                                                    monkeypatch,
                                                                                                    capsys):
    plan = build(world)
    data = content(plan)
    monkeypatch.setenv("KLI_NODE", "/virtual/" + SENTINEL + "/profile.json")
    monkeypatch.setenv("KLI_HEAD_DIR", "/virtual/" + SENTINEL)
    calls = []
    with monkeypatch.context() as mp:
        poison(mp, calls)
        mp.setattr(node_addressing, "resolve_address", lambda *a, **k: calls.append("resolve") or 1 / 0)
        budget = ExecutionBudget(started=time.monotonic(), deadline=time.monotonic() + 30, cancel=Cancellation())
        with spying() as events:
            outcome = node_coordination.probe_existing(
                plan.address, authorized=True, budget=budget, select_root=lambda: installation_lock_root(Keeper),
                preflight=node_admission.preflight)
    assert_success(outcome)
    assert calls == [] and forbidden(events) == [] and outside(events, world.base) == []
    assert content(plan) == data
    assert capsys.readouterr() == ("", "")


def _importers():
    edges = {}
    for path in (SRC / "keri").rglob("*.py"):
        tree_ = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree_):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""] + [a.name for a in node.names]
            for target_ in ("node_addressing", "node_planning", "node_coordination", "node_admission"):
                if any(target_ in n for n in names):
                    edges.setdefault(path.relative_to(SRC).as_posix(), set()).add(target_)
    return edges


def test_t7_exact_production_import_edges_after_the_merge():
    assert _importers() == {                                         # Wave C Join (W-88)
        "keri/cli/services/node_coordination.py": {"node_planning"},
        "keri/cli/services/node_admission.py": {"node_planning"},
        "keri/cli/common/node_options.py": {"node_addressing", "node_planning"},
        "keri/cli/services/node_runtime.py": {"node_admission", "node_coordination"},
        # Wave D Join (W-92): this scanner's targets omit node_runtime, so the
        # daemon's lazy node_runtime import is pinned only by the planning map
        "keri/cli/services/node_daemon.py": {"node_coordination", "node_planning"},
        # P8-P Wave 3 (W-129): the custody session (lazily for node_admission)
        "keri/cli/services/node_custody.py": {"node_admission", "node_coordination", "node_planning"},
    }


def test_t7_neither_service_imports_common_commands_or_presentation():
    for module in (node_coordination, node_admission):
        source = pathlib.Path(module.__file__).read_text(encoding="utf-8")
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.ImportFrom):
                mod = "." * node.level + (node.module or "")
                assert not mod.startswith(("..common", "..commands", "...cli")), (module.__name__, mod)
                assert "presentation" not in mod and "outputting" not in mod


# ---------------------------------------------------------------------------
# Child processes: pinned roots, the real host, a pause point
# ---------------------------------------------------------------------------

CHILD = r'''
import json, sys, time
args = json.loads(sys.argv[1])
from hio.base import filing
from keri.app.configing import Configer
from keri.db.dbing import LMDBer
roots = args["world"]
for klas in (filing.Filer, LMDBer, Configer):
    klas.HeadDirPath, klas.AltHeadDirPath, klas.TempHeadDir = roots["primary"], roots["alt"], roots["temp"]
from keri.app.keeping import Keeper
from keri.cli.common import node_addressing
from keri.cli.common.runtime import installation_lock_root
from keri.cli.services import node_admission, node_coordination, node_planning
from keri.cli.services.locking import Lease
from keri.cli.services.types import Cancellation, ExecutionBudget

def out(text):
    sys.stdout.write(text + "\n")
    sys.stdout.flush()

fields = node_addressing.resolve_address(tuple(args["argv"]), environ={})
address = node_planning.NodeAddress(**fields)
plan = node_planning.plan(address)
assert installation_lock_root(Keeper).startswith(roots["primary"] + "/")

if "hold" in args:
    lease = Lease(installation_lock_root(Keeper), [plan.claims[args["hold"]]])
    lease.acquire(deadline=time.monotonic(), once=True)
    out("READY")
    sys.stdin.readline()
    lease.release()
    sys.exit(0)

pause = args.get("pause")

class Hooked:
    def preflight(self, plan, *, register, refuse):
        self.inner = node_admission.preflight(plan, register=register, refuse=refuse)
        return self
    def recheck(self):
        return self.inner.recheck()
    def open_one(self, kind):
        result = self.inner.open_one(kind)
        if pause == "after:" + kind:
            out("PAUSED")
            sys.stdin.readline()
        return result

budget = ExecutionBudget(started=time.monotonic(), deadline=time.monotonic() + 60, cancel=Cancellation())
outcome = node_coordination.probe_existing(address, authorized=True, budget=budget,
                                           select_root=lambda: installation_lock_root(Keeper),
                                           preflight=Hooked().preflight)
f = outcome.failure
out("RESULT " + json.dumps({"kind": f.kind if f else None, "code": f.code if f else None,
                            "value": dict(outcome.value) if outcome.value is not None else None,
                            "cleanup": outcome.observation.cleanup}))
'''


class Child:
    def __init__(self, **args):
        self.p = subprocess.Popen([sys.executable, "-c", CHILD, json.dumps(args)], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=os.environ["TMPDIR"])
        self.buf = b""

    def line(self, timeout=60.0):
        end = time.monotonic() + timeout
        while b"\n" not in self.buf:
            left = end - time.monotonic()
            if left <= 0:
                raise AssertionError("child did not answer")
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
        assert got == word, got

    def go(self):
        self.p.stdin.write(b"\n")
        self.p.stdin.flush()

    def result(self):
        got = self.line()
        while not got.startswith("RESULT "):
            got = self.line()
        self.p.wait(timeout=60)
        return json.loads(got[len("RESULT "):])

    def close(self):
        if self.p.poll() is None:
            self.p.kill()
        self.p.wait(timeout=60)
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
