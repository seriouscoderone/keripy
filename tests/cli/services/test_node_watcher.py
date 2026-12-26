# -*- encoding: utf-8 -*-
"""
tests.cli.services.test_node_watcher module

W-118 (P7-W1 Section N): the watcher driver of the foreground node, its
readonly binding admission under both locks, the cross-role exclusion of the
w1. and m1policy. reservations, and complete watcher runs.

Every root is provisioned inside the test's own sandbox (its LMDBer and
Configer roots and the installation lock root redirected first): an encrypted
Keeper and a V2 Baser populated through an injected Habery, one
nontransferable local W with its controller endpoint record and exact HTTP
location, remote C, witnesses B1 and B2 and one transferable subject O
witnessed by both, C's signed watcher grant to W, an empty checked
configuration file and a completed offline provisioning (w1.). The binding
pins R's device and inode, so a root is never copied. No reg or mbx directory
exists. No watch is enrolled: readiness holds with no subscriptions.
"""
import contextlib
import dataclasses
import hashlib
import inspect
import os
import socket
import subprocess
import sys
import time
from types import SimpleNamespace

import lmdb
import pytest

from keri.app import habbing, indirecting, mailboxing, watchserving
from keri.app.configing import Configer
from keri.app.keeping import Keeper
from keri.app.storing import Mailboxer
from keri.cli.common.runtime import installation_lock_root
from keri.cli.services import node_mailbox as nm
from keri.cli.services import node_runtime as nr
from keri.cli.services import node_watcher as nwa
from keri.cli.services import node_witness as nw
from keri.cli.services.node_planning import NodeAddress, plan as make_plan
from keri.cli.services.types import Cancellation, ExecutionBudget
from keri.core import Kevery, Parser, Revery, Router, eventing
from keri.core.signing import Salter
from keri.db.basing import Baser
from keri.db.dbing import LMDBer
from keri.kering import Roles, Vrsn_2_0
from keri.vdr import eventing as veventing
from tests.cli.services.test_node_admission import sandbox, target  # noqa: F401
from tests.cli.services.test_node_mailbox import provision as provision_mailbox
from tests.cli.services.test_node_witness import (PASSCODE, STATE, _ProvisionCf, _free_port, assert_released,
                                                  make, templates)  # noqa: F401

NAME, BASE, ALIAS = "watch", "east", "eye"
KINDS = ("ks", "db")
CLASSES = {"ks": Keeper, "db": Baser}
INVALID = ("invalid_input", "INVALID_ARGUMENT")
EPOCH = "0123456789abcdef0123456789abcdef"


def _ingest(db, msgs, local=False):
    rvy = Revery(db=db, rtr=Router())
    kvy = Kevery(db=db, lax=False, local=local, rvy=rvy)
    kvy.registerReplyRoutes(router=rvy.rtr)
    Parser(framed=True, kvy=kvy, rvy=rvy, version=Vrsn_2_0).parse(ims=bytearray(msgs))


def _dom(msg):
    return Parser(version=Vrsn_2_0).parseOneBare(ims=bytearray(msg), framed=True, processive=False)


def _witnessed(o, witnesses):
    """o's inception with its controller signature and every witness signature."""
    icp = bytes(o.msgOwnInception(framed=True))
    wigers = []
    for witness in witnesses:
        witness.psr.parse(ims=bytearray(icp))
        wigers.extend(_dom(witness.witness(o.kever.serder)).wigers)
    return eventing.messagize(o.kever.serder, sigers=_dom(icp).sigers, wigers=wigers)


def provision(sandbox, label="R", *, provisioned=True, mailbox_marker=False):
    """One complete watcher root under sandbox/label. Returns its facts."""
    http = _free_port()
    head = os.path.join(sandbox.root, label)
    os.mkdir(head, 0o700)
    os.mkdir(os.path.join(head, "run"), 0o700)
    address = NodeAddress(head_dir=head, name=NAME, base=BASE, alias=ALIAS, http_port=http, tcp_port=None)
    plan = make_plan(address, role="watcher")
    opened = {}
    for kind in KINDS:
        store = CLASSES[kind](name=NAME, base=BASE, headDirPath=head, temp=False, reopen=False)
        store.reopen(exact="fresh")
        opened[kind] = store
    hby = habbing.Habery(name=NAME, base=BASE, ks=opened["ks"], db=opened["db"], cf=_ProvisionCf(),
                         bran=PASSCODE, temp=False, version=Vrsn_2_0)
    hab = hby.makeHab(name=ALIAS, transferable=False)
    _ingest(hby.db, hab.makeEndRole(eid=hab.pre, role=Roles.controller), local=True)
    _ingest(hby.db, hab.makeLocScheme(url=f"http://127.0.0.1:{http}/", scheme="http"), local=True)
    ports = dict(B1=_free_port(), B2=_free_port())
    remotes = habbing.Habery(name="w118-remotes", temp=True, salt=Salter().qb64, version=Vrsn_2_0)
    try:
        c = remotes.makeHab(name="c", transferable=False)
        b1 = remotes.makeHab(name="b1", transferable=False)
        b2 = remotes.makeHab(name="b2", transferable=False)
        o = remotes.makeHab(name="o", isith="1", icount=1, wits=[b1.pre, b2.pre], toad=2)
        for r in (c, b1, b2):
            _ingest(hby.db, r.msgOwnInception(framed=True))
        for tag, r in (("B1", b1), ("B2", b2)):
            _ingest(hby.db, r.makeLocScheme(url=f"http://127.0.0.1:{ports[tag]}/"))
        _ingest(hby.db, _witnessed(o, (b1, b2)))
        _ingest(hby.db, c.makeEndRole(eid=hab.pre, role=Roles.watcher))
        C, O = c.pre, o.pre
        cut = bytes(c.makeEndRole(eid=hab.pre, role=Roles.watcher, allow=False))
        subject = dict(oid=O, inception_said=o.kever.serder.said,
                       oobi=f"http://127.0.0.1:{ports['B1']}/oobi/{O}/witness/{b1.pre}",
                       witnesses=[dict(aid=b1.pre, port=ports["B1"]), dict(aid=b2.pre, port=ports["B2"])])
    finally:
        remotes.close(clear=True)
    binding = None
    if provisioned:
        st = os.stat(head)
        binding = dict(v=1, role="watcher", root=head, root_dev=st.st_dev, root_ino=st.st_ino, name=NAME,
                       base=BASE, alias=ALIAS, aid=hab.pre, http_port=http, controller=C,
                       grant_said=hby.db.eans.get(keys=(C, Roles.watcher, hab.pre)).qb64, epoch=EPOCH,
                       subjects=[subject])
        watchserving.provisionWatcher(db=hby.db, binding=binding)
    aid = hab.pre
    hby.close()
    cf = target(plan, "cf")
    os.makedirs(os.path.dirname(cf), mode=0o700, exist_ok=True)
    fd = os.open(cf, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.write(fd, b"{}\n")
    os.close(fd)
    if mailbox_marker:
        add_named(target(plan, "db"), b"m1policy.")
    for kind in ("reg", "mbx"):
        assert not os.path.exists(os.path.join(head, "keri", kind))
    return SimpleNamespace(address=address, plan=plan, aid=aid, head=head, http=http, C=C, O=O, cut=cut,
                           binding=binding, ports=ports)


def add_named(path, name):
    env = lmdb.open(path, create=False, max_dbs=128)
    with env.begin(write=True) as txn:
        env.open_db(name, txn=txn, create=True)       # present, even empty
    env.close()


@contextlib.contextmanager
def stores(fx):
    opened = {}
    try:
        for kind in KINDS:
            store = CLASSES[kind](name=NAME, base=BASE, headDirPath=fx.head, temp=False, reopen=False)
            store.reopen(exact="existing", readonly=False)
            opened[kind] = store
        yield opened
    finally:
        for store in reversed(list(opened.values())):
            assert store.close() is True


def hashes(fx):
    out = {}
    for kind in KINDS:
        with open(os.path.join(target(fx.plan, kind), "data.mdb"), "rb") as f:
            out[kind] = hashlib.sha256(f.read()).hexdigest()
    return out


class Reopens:
    def __init__(self, mp):
        self.seen = []
        real = LMDBer.reopen

        def reopen(store, readonly=False, *, exact=None, **kw):
            self.seen.append((type(store).__name__, readonly))
            return real(store, readonly=readonly, exact=exact, **kw)
        mp.setattr(LMDBer, "reopen", reopen)

    def writable(self):
        return [n for n, ro in self.seen if ro is False]


def poison(mp):
    """Everything a watcher must never construct or call."""
    calls = []

    def poisoned(label):
        def raiser(*pa, **kw):
            calls.append(label)
            raise AssertionError("poisoned: " + label)
        return raiser
    for klas, label in ((veventing.Reger, "Reger"), (veventing.Tevery, "Tevery"), (Mailboxer, "Mailboxer"),
                        (Configer, "Configer")):
        mp.setattr(klas, "__init__", poisoned(label))
    mp.setattr(habbing.Hab, "receipt", poisoned("Hab.receipt"))
    for label in ("setupWitness", "setupMailbox", "Directant", "Respondant", "Clienter"):
        if hasattr(indirecting, label):
            mp.setattr(indirecting, label, poisoned(label))
    return calls


def run(fx, *, role="watcher", duration=0.3, passcode=PASSCODE, observe=None, publish=None, startup=30.0,
        expected=None, address=None):
    published = []
    uses = {"passcode": 0}

    def capability():
        uses["passcode"] += 1
        if uses["passcode"] > 1:
            raise RuntimeError("consumed")
        return passcode

    start = time.monotonic()
    budget = ExecutionBudget(started=start, deadline=start + startup, cancel=Cancellation())
    outcome = nr.run_node(address or fx.address, role=role, expected_aid=expected or fx.aid, authorized=True,
                          budget=budget, lock_timeout_s=None, duration_s=duration, ready_name=None,
                          passcode=capability, select_root=lambda: installation_lock_root(Keeper),
                          publish=publish or published.append, observe=observe or (lambda: None))
    return SimpleNamespace(outcome=outcome, published=published, uses=uses)


def failure(res):
    f = res.outcome.failure
    return None if f is None else (f.kind, f.code)


class Get:
    """A single-threaded HTTP GET driven from the node's observe callback."""

    def __init__(self, port, path):
        self.port, self.path = port, path
        self.sock = None
        self.data = b""
        self.done = False

    def __call__(self):
        if self.done:
            return None
        try:
            if self.sock is None:
                self.sock = socket.create_connection(("127.0.0.1", self.port), timeout=1.0)
                self.sock.setblocking(False)
                self.sock.sendall(f"GET {self.path} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
            with contextlib.suppress(BlockingIOError):
                chunk = self.sock.recv(65536)
                if chunk:
                    self.data += chunk
                else:
                    self.done = True
            if b"\r\n\r\n" in self.data:
                head, _, body = self.data.partition(b"\r\n\r\n")
                length = [int(line.split(b":")[1]) for line in head.split(b"\r\n")
                          if line.lower().startswith(b"content-length:")]
                if length and len(body) >= length[0]:
                    self.done = True
            if self.done:
                self.sock.close()
        except OSError:
            pass
        return None

    @property
    def status(self):
        return int(self.data.split(b" ", 2)[1]) if self.data.startswith(b"HTTP/1.1 ") else None


def _ready_v3(fx, generation):
    return {"schema_version": "3", "kind": "keri.node.ready", "role": "watcher", "pid": os.getpid(),
            "generation": generation, "aid": fx.aid, "ports": {"http": fx.http, "tcp": None},
            "oobis": [f"http://127.0.0.1:{fx.http}/oobi/{fx.aid}/controller"]}


# ---------------------------------------------------------------------------
# The driver surface and the closed registry
# ---------------------------------------------------------------------------

def test_the_driver_surface_matches_the_witness_and_mailbox_drivers():
    for name in ("prepare", "check_ready"):
        assert inspect.signature(getattr(nwa, name)) == inspect.signature(getattr(nw, name))
        assert inspect.signature(getattr(nwa, name)) == inspect.signature(getattr(nm, name))
    assert issubclass(nwa.Refusal, Exception) and nwa.HOST == "127.0.0.1"


def test_the_registry_maps_witness_mailbox_and_watcher_with_result_versions():
    assert dict(nr._DRIVERS) == {"witness": nw, "mailbox": nm, "watcher": nwa, "registrar": nr.node_registrar,
                                 "observer": nr.node_observer}
    assert dict(nr._RESULT_VERSION) == {"witness": "1", "mailbox": "2", "watcher": "3", "registrar": "4",
                                        "observer": "5"}


def test_the_driver_builds_no_witness_mailbox_tel_tcp_or_cli_component():
    body = inspect.getsource(nwa).split('"""', 2)[2]
    for banned in ("setupWitness", "setupMailbox", "Directant", "Respondant", "Clienter", "Reger", "Tevery",
                   "Mailboxer", "mailboxing", "Noter", "tcpPort", "Configer(", "keri.cli.common",
                   "keri.cli.commands", "from ...cli", "from ..common", "from ..commands", "environ",
                   "node_planning", "node_admission", "node_coordination", "node_runtime", "node_mailbox",
                   "node_witness", "node_control", "node_daemon"):
        assert banned not in body, banned


def test_module_imports_no_cli_layer_in_a_fresh_process():
    """keri.app.habbing itself imports keri.vdr and keri.acdc, so only the CLI
    layer is excluded here; that no TEL component is ever built is pinned by
    the poisoned Reger and Tevery constructors in the complete runs."""
    code = ("import sys\n"
            "import keri.cli.services.node_watcher\n"
            "bad = [m for m in sys.modules if m.startswith(('keri.cli.common', 'keri.cli.commands',"
            " 'keri.cli.presentation'))]\n"
            "print(bad)\n")
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=120, env=env,
                       stdin=subprocess.DEVNULL)
    assert r.returncode == 0, r.stderr[-400:]
    assert r.stdout.strip() == "[]", r.stdout


# ---------------------------------------------------------------------------
# Complete runs
# ---------------------------------------------------------------------------

def test_a_watcher_node_publishes_ready_v3_serves_its_oobi_and_stops_v3(sandbox, monkeypatch):
    fx = provision(sandbox)
    calls = poison(monkeypatch)
    probe = Get(fx.http, f"/oobi/{fx.aid}/controller")
    missing = Get(fx.http, "/receipts")
    state = {"ready": False}

    def publish(ready):
        res.published.append(ready)
        state["ready"] = True

    def observe():
        if state["ready"]:
            probe()
            if probe.done:
                missing()
        return None

    res = SimpleNamespace(published=[])
    out = run(fx, duration=1.5, publish=publish, observe=observe)
    res.outcome, res.uses = out.outcome, out.uses
    assert failure(res) is None, failure(res)
    (ready,) = res.published
    assert ready == _ready_v3(fx, ready["generation"])
    assert res.outcome.value == {"schema_version": "3", "kind": "keri.node.stopped", "role": "watcher",
                                 "generation": ready["generation"], "aid": fx.aid, "reason": "duration-expired"}
    assert probe.status == 200 and missing.status == 404
    assert res.uses["passcode"] == 1 and calls == []
    assert res.outcome.observation.network == "complete" and res.outcome.observation.cleanup == "complete"
    assert_released(fx)
    for kind in ("reg", "mbx", "acdc", "not"):
        assert not os.path.exists(os.path.join(fx.head, "keri", kind))
    assert sorted(os.listdir(installation_lock_root(Keeper))) == sorted(c.identity + ".lock"
                                                                        for c in fx.plan.claims)
    assert len(fx.plan.claims) == 3


def test_the_watcher_graph_borrows_the_writable_stores_and_the_cf_snapshot(sandbox, monkeypatch):
    fx = provision(sandbox)
    reopens = Reopens(monkeypatch)
    seen = {}
    real = nwa.prepare

    def prepare(address, **kw):
        seen["stores"] = dict(kw["stores"])
        seen["config"] = kw["config"]
        graph = real(address, **kw)
        seen["graph"] = graph
        return graph
    monkeypatch.setattr(nwa, "prepare", prepare)
    res = run(fx)
    assert failure(res) is None, failure(res)
    assert reopens.seen == [("Keeper", True), ("Baser", True), ("Keeper", False), ("Baser", False)]
    graph, stores_ = seen["graph"], seen["stores"]
    assert set(stores_) == {"ks", "db"}
    assert graph.hby.ks is stores_["ks"] and graph.hby.db is stores_["db"]
    assert graph.hby.cf is seen["config"]                        # the admitted snapshot itself, unwrapped
    assert graph.hby.cf.path == target(fx.plan, "cf") and "get" in seen["config"].uses
    assert graph.aid == fx.aid and graph.hab.pre == fx.aid and graph.service.binding.aid == fx.aid
    assert graph.tcp is None and graph.dynamic() == []           # no round is active after drain
    assert [type(d).__name__ for d in graph.doers] == ["HaberyDoer", "_ContainedServerDoer", "EvidenceDoer",
                                                       "ReplyDoer"]
    assert [type(r).__name__ for r, _close in graph.owned] == ["_M1Servant", "Server"]


def test_role_and_address_must_be_compatible_before_any_effect(sandbox):
    fx = provision(sandbox)
    tcp = NodeAddress(head_dir=fx.head, name=NAME, base=BASE, alias=ALIAS, http_port=fx.http,
                      tcp_port=_free_port())

    def poisoned(*pa):
        raise AssertionError("must not be called")
    start = time.monotonic()
    out = nr.run_node(tcp, role="watcher", expected_aid=fx.aid, authorized=True,
                      budget=ExecutionBudget(started=start, deadline=start + 30, cancel=Cancellation()),
                      lock_timeout_s=None, duration_s=1.0, ready_name=None, passcode=poisoned,
                      select_root=poisoned, publish=poisoned, observe=poisoned)
    assert (out.failure.kind, out.failure.code) == INVALID
    assert out.observation.local == "unchanged" and out.observation.network == "not-started"
    assert os.listdir(os.path.join(fx.head, "run")) == []


# ---------------------------------------------------------------------------
# Readonly binding and identity checks, under both locks
# ---------------------------------------------------------------------------

def _cut_grant(fx):
    with stores(fx) as s:
        _ingest(s["db"], fx.cut)


def _other_aid(fx):
    fx.expected = "B" + fx.aid[1:-1] + ("A" if fx.aid[-1] != "A" else "B")


def _other_port(fx):
    fx.address = dataclasses.replace(fx.address, http_port=_free_port())


def _unprovisioned(fx):
    with stores(fx) as s:
        with s["db"].env.begin(write=True) as txn:
            txn.drop(s["db"].env.open_db(b"w1.", txn=txn, create=False), delete=True)


def _mailbox_marker(fx):
    add_named(target(fx.plan, "db"), b"m1policy.")


def _corrupt_binding(fx):
    with stores(fx) as s:
        with s["db"].env.begin(write=True) as txn:
            txn.put(b"binding", b"{}", db=s["db"].env.open_db(b"w1.", txn=txn, create=False))


REFUSALS = {"grant cut": _cut_grant, "expected aid differs": _other_aid, "http port differs": _other_port,
            "no w1 reservation": _unprovisioned, "m1policy beside w1": _mailbox_marker,
            "corrupt binding": _corrupt_binding}


@pytest.mark.parametrize("case", sorted(REFUSALS))
def test_binding_and_identity_refusals_happen_readonly_before_any_writable_open(sandbox, monkeypatch, case):
    fx = provision(sandbox)
    fx.expected = None
    REFUSALS[case](fx)
    before = hashes(fx)
    reopens = Reopens(monkeypatch)
    calls = poison(monkeypatch)
    res = run(fx, expected=fx.expected, address=fx.address)
    assert failure(res) == STATE
    assert reopens.writable() == [] and res.uses["passcode"] == 0 and res.published == []
    assert [n for n, _ro in reopens.seen] == ["Keeper", "Baser"] and calls == []
    assert hashes(fx) == before
    assert_released(fx)


@pytest.mark.parametrize("field", ["aid", "root", "name", "base", "alias", "http_port", "role"])
def test_admission_compares_the_binding_itself_with_the_address_and_expected_aid(sandbox, monkeypatch, field):
    """The library's own store checks imply most of these equalities; this
    pins admission's direct comparison, independent of them."""
    fx = provision(sandbox)
    real = watchserving.checkWatcherProvisioned
    other = {"aid": "B" + "A" * 43, "root": fx.head + "x", "name": "other", "base": "other", "alias": "other",
             "http_port": fx.http + 1 if fx.http < 65535 else fx.http - 1, "role": "mailbox"}

    def skewed(**kw):
        return dataclasses.replace(real(**kw), **{field: other[field]})
    monkeypatch.setattr(watchserving, "checkWatcherProvisioned", skewed)
    reopens = Reopens(monkeypatch)
    res = run(fx)
    assert failure(res) == STATE
    assert reopens.writable() == [] and res.uses["passcode"] == 0 and res.published == []
    assert_released(fx)


def test_admission_accepts_the_unskewed_binding_through_the_same_seam(sandbox, monkeypatch):
    fx = provision(sandbox)
    real = watchserving.checkWatcherProvisioned
    calls = []

    def counted(**kw):
        calls.append(sorted(kw))
        return real(**kw)
    monkeypatch.setattr(watchserving, "checkWatcherProvisioned", counted)
    res = run(fx)
    assert failure(res) is None and calls and calls[0] == ["db"]


# ---------------------------------------------------------------------------
# Cross-role exclusion (P7-W1 N.3)
# ---------------------------------------------------------------------------

def _witness_run(fx):
    start = time.monotonic()
    return nr.run_node(fx.address, role="witness", expected_aid=fx.aid, authorized=True,
                       budget=ExecutionBudget(started=start, deadline=start + 30, cancel=Cancellation()),
                       lock_timeout_s=None, duration_s=0.2, ready_name=None, passcode=lambda: PASSCODE,
                       select_root=lambda: installation_lock_root(Keeper), publish=lambda r: None,
                       observe=lambda: None)


def test_a_witness_refuses_a_store_carrying_a_w1_reservation_before_any_writable_open(sandbox, templates,
                                                                                       monkeypatch):
    fx = make(sandbox, templates)
    add_named(target(fx.plan, "db"), b"w1.")
    reopens = Reopens(monkeypatch)
    out = _witness_run(fx)
    assert (out.failure.kind, out.failure.code) == STATE
    assert reopens.writable() == []


def test_a_witness_without_a_w1_reservation_still_runs(sandbox, templates):
    out = _witness_run(make(sandbox, templates))
    assert out.failure is None and out.value["schema_version"] == "1" and out.value["role"] == "witness"


def test_a_mailbox_refuses_a_store_carrying_a_w1_reservation_before_any_writable_open(sandbox, monkeypatch):
    fx = provision_mailbox(sandbox)
    assert failure(run(fx, role="mailbox", duration=0.2)) is None           # control: the root itself runs
    add_named(target(fx.plan, "db"), b"w1.")
    reopens = Reopens(monkeypatch)
    res = run(fx, role="mailbox")
    assert failure(res) == STATE and reopens.writable() == [] and res.uses["passcode"] == 0


def test_a_watcher_refuses_a_mailbox_root_without_opening_its_mailboxer(sandbox, monkeypatch):
    mfx = provision_mailbox(sandbox)
    fx = SimpleNamespace(address=NodeAddress(head_dir=mfx.head, name=mfx.address.name, base=mfx.address.base,
                                             alias=mfx.address.alias, http_port=mfx.http, tcp_port=None),
                         aid=mfx.aid)
    reopens = Reopens(monkeypatch)
    calls = poison(monkeypatch)
    res = run(fx)
    assert failure(res) == STATE and reopens.writable() == [] and calls == []
    assert [n for n, _ro in reopens.seen] == ["Keeper", "Baser"]


# ---------------------------------------------------------------------------
# The ready predicate
# ---------------------------------------------------------------------------

def _break(break_, fx):
    def apply(graph):
        db = graph.hby.db
        if break_ == "tcp location":
            from keri.recording import LocationRecord
            db.locs.pin(keys=(graph.aid, "tcp"), val=LocationRecord(url="tcp://127.0.0.1:9/"))
        elif break_ == "other http location":
            from keri.recording import LocationRecord
            db.locs.pin(keys=(graph.aid, "http"), val=LocationRecord(url="http://127.0.0.1:9/"))
        elif break_ == "controller end disabled":
            end = db.ends.get(keys=(graph.aid, Roles.controller, graph.aid))
            end.enabled = False
            db.ends.pin(keys=(graph.aid, Roles.controller, graph.aid), val=end)
        elif break_ == "service faulted":
            graph.service.fault = "watcher.policy.fault"
        elif break_ == "grant withdrawn":
            _ingest(db, fx.cut)
        elif break_ == "policy row changed":
            with db.env.begin(write=True) as txn:
                txn.put(b"binding", b"{}", db=db.env.open_db(b"w1.", txn=txn, create=False))
        elif break_ == "extra route":
            graph.app.add_route("/receipts", object())
        elif break_ == "conflict index unloaded":
            graph.service.evidence.conflicts = None
        elif break_ == "scheduler detached":
            graph.service.evidence = None
        elif break_ == "scheduler over its round limit":
            graph.service.evidence.active.extend([SimpleNamespace(fetch=None)] * 3)
        elif break_ == "reply doer swapped":
            graph.doers[3].service = object()
        elif break_ == "evidence doer swapped":
            graph.doers[2].service = object()
        elif break_ == "tcp listener attached":
            graph.tcp = object()
        elif break_ == "service habitat swapped":
            graph.service.hab = object()
        elif break_ == "W kever transferable":
            dict.__setitem__(db.kevers, graph.aid, SimpleNamespace(transferable=True))   # in memory only
    return apply


BREAKS = ["tcp location", "other http location", "controller end disabled", "service faulted", "grant withdrawn",
          "policy row changed", "extra route", "conflict index unloaded", "scheduler detached",
          "scheduler over its round limit", "reply doer swapped", "evidence doer swapped", "tcp listener attached",
          "service habitat swapped", "W kever transferable"]


@pytest.mark.parametrize("break_", BREAKS)
@pytest.mark.parametrize("when", ["post-enter", "post-recurrence"])
def test_the_ready_predicate_refuses_an_unhealthy_graph(sandbox, monkeypatch, break_, when):
    fx = provision(sandbox)
    real = nwa.check_ready
    hits = []

    def broken(graph, *, address, generation):
        hits.append(1)
        if len(hits) == (1 if when == "post-enter" else 2):
            _break(break_, fx)(graph)
        return real(graph, address=address, generation=generation)
    monkeypatch.setattr(nwa, "check_ready", broken)
    res = run(fx)
    assert failure(res) == STATE and res.published == []
    assert len(hits) == (1 if when == "post-enter" else 2)


def test_the_ready_predicate_is_called_post_enter_and_post_recurrence_and_holds_with_no_subscriptions(
        sandbox, monkeypatch):
    fx = provision(sandbox)
    real = nwa.check_ready
    seen = []

    def spy(graph, *, address, generation):
        seen.append((len(graph.service.watches), graph.service.evidence.rounds))
        return real(graph, address=address, generation=generation)
    monkeypatch.setattr(nwa, "check_ready", spy)
    res = run(fx)
    assert failure(res) is None and len(seen) == 2
    assert all(watches == 0 for watches, _ in seen)              # ready asserts ability, not freshness


def test_dynamic_names_every_active_witness_fetch_for_drain(sandbox, monkeypatch):
    fx = provision(sandbox)
    seen = {}
    real = nwa.prepare

    def prepare(address, **kw):
        seen["graph"] = graph = real(address, **kw)
        return graph
    monkeypatch.setattr(nwa, "prepare", prepare)
    assert failure(run(fx)) is None
    graph = seen["graph"]
    fetch = SimpleNamespace(client=SimpleNamespace(cs=None))
    graph.service.evidence.active[:] = [SimpleNamespace(fetch=fetch), SimpleNamespace(fetch=None)]
    assert graph.dynamic() == [fetch]
    graph.service.evidence = None
    assert graph.dynamic() == []


@pytest.mark.parametrize("skew", ["http port", "tcp port"])
def test_the_ready_predicate_compares_the_actual_socket_with_the_address_it_is_given(sandbox, monkeypatch, skew):
    """The predicate's own address checks, independent of admission: the bound
    socket must be the address's HTTP port, and a watcher address has no TCP."""
    fx = provision(sandbox)
    real = nwa.check_ready
    seen = []

    def skewed(graph, *, address, generation):
        if skew == "http port":
            other = dataclasses.replace(address, http_port=address.http_port + 1 if address.http_port < 65535
                                        else address.http_port - 1)
        else:
            other = dataclasses.replace(address, tcp_port=_free_port())
        try:
            return real(graph, address=other, generation=generation)
        except nwa.Refusal as ex:
            seen.append(ex.pair)
            raise
    monkeypatch.setattr(nwa, "check_ready", skewed)
    res = run(fx)
    assert failure(res) == STATE and res.published == [] and seen == [STATE]
    assert_released(fx)


def test_prepare_refuses_a_habitat_other_than_the_expected_aid(sandbox, monkeypatch):
    fx = provision(sandbox)
    real = nwa.prepare
    built = []

    def other(address, **kw):
        kw["expected_aid"] = "B" + fx.aid[1:-1] + ("A" if fx.aid[-1] != "A" else "B")
        return real(address, **kw)
    monkeypatch.setattr(nwa, "prepare", other)
    monkeypatch.setattr(nwa.watching, "setupWatcher", lambda **kw: built.append(1) or [])
    res = run(fx)
    assert failure(res) == STATE and res.published == [] and built == []
    assert_released(fx)


def test_a_watcher_policy_error_while_building_the_graph_is_invalid_state(sandbox, monkeypatch):
    fx = provision(sandbox)

    def refusing(**kw):
        raise watchserving.WatcherPolicyError("stores are not the binding's")
    monkeypatch.setattr(nwa.watching, "setupWatcher", refusing)
    res = run(fx)
    assert failure(res) == STATE and res.published == [] and res.uses["passcode"] == 1
    assert res.outcome.observation.cleanup == "complete"
    assert_released(fx)


@pytest.mark.parametrize("shape", ["doers reordered", "a doer missing", "evidence doer of another service"])
def test_prepare_refuses_a_graph_that_is_not_the_exact_watcher_shape(sandbox, monkeypatch, shape):
    fx = provision(sandbox)
    real = nwa.watching.setupWatcher

    def reshaped(**kw):
        doers = real(**kw)
        if shape == "doers reordered":
            return [doers[0], doers[2], doers[1]]
        if shape == "a doer missing":
            return doers[:2]
        doers[1].service = object()
        return doers
    monkeypatch.setattr(nwa.watching, "setupWatcher", reshaped)
    res = run(fx)
    assert failure(res) == STATE and res.published == []
    assert res.outcome.observation.cleanup == "complete"
    assert_released(fx)
