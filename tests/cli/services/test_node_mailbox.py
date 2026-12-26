# -*- encoding: utf-8 -*-
"""
tests.cli.services.test_node_mailbox module

W-105 (W-97 P7-M1 Section S): the mailbox driver of the foreground node, the
readonly binding and identity checks made under both locks, the witness
refusal of a mailbox reservation, and complete mailbox runs.

Every root is provisioned inside the test's own sandbox (its LMDBer and
Configer roots and the installation lock root redirected first): an
encrypted Keeper and a V2 Baser populated through an injected Habery, one
nontransferable local M with its controller endpoint record and exact HTTP
location, two remote AIDs A and S, A's signed mailbox grant to M, an empty
checked configuration file and a completed offline provisioning
(m1policy., m1seen. and R/mailbox-deny.json). The binding pins R's device and
inode, so a root is never copied. No reg directory exists.
"""
import contextlib
import hashlib
import inspect
import json
import os
import secrets
import socket
import subprocess
import sys
import time
from types import SimpleNamespace

import lmdb
import pytest

from keri.app import habbing, indirecting, mailboxing
from keri.app.keeping import Keeper
from keri.app.storing import Mailboxer
from keri.cli.common.runtime import installation_lock_root
from keri.cli.services import node_mailbox as nm
from keri.cli.services import node_runtime as nr
from keri.cli.services import node_watcher
from keri.cli.services import node_witness as nw
from keri.cli.services.node_planning import NodeAddress, plan as make_plan
from keri.cli.services.types import Cancellation, ExecutionBudget
from keri.core import Kevery, Parser, Revery, Router
from keri.core.signing import Salter
from keri.db.basing import Baser
from keri.db.dbing import LMDBer
from keri.kering import Roles, Vrsn_2_0
from keri.vdr import eventing as veventing
from tests.cli.services.test_node_admission import sandbox, target  # noqa: F401
from tests.cli.services.test_node_witness import (PASSCODE, STATE, _ProvisionCf, _free_port, assert_released,
                                                  make, templates)  # noqa: F401

NAME, BASE, ALIAS = "post", "east", "box"
KINDS = ("ks", "db", "mbx")
CLASSES = {"ks": Keeper, "db": Baser, "mbx": Mailboxer}
LEAVES = {"ks": NAME, "db": NAME, "mbx": ALIAS}
INVALID = ("invalid_input", "INVALID_ARGUMENT")


def _ingest(db, msgs, local=False):
    rvy = Revery(db=db, rtr=Router())
    kvy = Kevery(db=db, lax=False, local=local, rvy=rvy)
    kvy.registerReplyRoutes(router=rvy.rtr)
    Parser(framed=True, kvy=kvy, rvy=rvy, version=Vrsn_2_0).parse(ims=bytearray(msgs))


def provision(sandbox, label="R", *, grant=True, provisioned=True):
    """One complete mailbox root under sandbox/label. Returns its facts."""
    http = _free_port()
    head = os.path.join(sandbox.root, label)
    os.mkdir(head, 0o700)
    os.mkdir(os.path.join(head, "run"), 0o700)
    address = NodeAddress(head_dir=head, name=NAME, base=BASE, alias=ALIAS, http_port=http, tcp_port=None)
    plan = make_plan(address, role="mailbox")
    opened = {}
    for kind in ("ks", "db"):
        store = CLASSES[kind](name=LEAVES[kind], base=BASE, headDirPath=head, temp=False, reopen=False)
        store.reopen(exact="fresh")
        opened[kind] = store
    hby = habbing.Habery(name=NAME, base=BASE, ks=opened["ks"], db=opened["db"], cf=_ProvisionCf(),
                         bran=PASSCODE, temp=False, version=Vrsn_2_0)
    hab = hby.makeHab(name=ALIAS, transferable=False)
    _ingest(hby.db, hab.makeEndRole(eid=hab.pre, role=Roles.controller), local=True)
    _ingest(hby.db, hab.makeLocScheme(url=f"http://127.0.0.1:{http}/", scheme="http"), local=True)
    remotes = habbing.Habery(name="w105-remotes", temp=True, salt=Salter().qb64, version=Vrsn_2_0)
    try:
        a = remotes.makeHab(name="a", transferable=False)
        s = remotes.makeHab(name="s", transferable=False)
        for r in (a, s):
            _ingest(hby.db, r.msgOwnInception(framed=True))
        if grant:
            _ingest(hby.db, a.makeEndRole(eid=hab.pre, role=Roles.mailbox))
        A, S = a.pre, s.pre
        cut = bytes(a.makeEndRole(eid=hab.pre, role=Roles.mailbox, allow=False))
    finally:
        remotes.close(clear=True)
    mbx = Mailboxer(name=ALIAS, base=BASE, headDirPath=head, temp=False, reopen=False)
    mbx.reopen(exact="fresh")
    binding = None
    if provisioned:
        st = os.stat(head)
        binding = dict(v=1, role="mailbox", root=head, name=NAME, base=BASE, alias=ALIAS, aid=hab.pre,
                       root_dev=st.st_dev, root_ino=st.st_ino, epoch=secrets.token_hex(16))
        said = hby.db.eans.get(keys=(A, Roles.mailbox, hab.pre)).qb64
        mailboxing.provisionMailbox(db=hby.db, mbx=mbx, binding=binding,
                                    grants=[dict(recipient=A, end_said=said, senders=[S], topics=["/receipt"])])
    aid = hab.pre
    assert mbx.close() is True
    hby.close()
    cf = target(plan, "cf")
    os.makedirs(os.path.dirname(cf), mode=0o700, exist_ok=True)
    fd = os.open(cf, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.write(fd, b"{}\n")
    os.close(fd)
    assert not os.path.exists(os.path.join(head, "keri", "reg"))
    return SimpleNamespace(address=address, plan=plan, aid=aid, head=head, http=http, A=A, S=S, cut=cut,
                           binding=binding)


@contextlib.contextmanager
def stores(fx):
    opened = {}
    try:
        for kind in KINDS:
            store = CLASSES[kind](name=LEAVES[kind], base=BASE, headDirPath=fx.head, temp=False, reopen=False)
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
    calls = []

    def poisoned(label):
        def raiser(*pa, **kw):
            calls.append(label)
            raise AssertionError("poisoned: " + label)
        return raiser
    for klas, label in ((veventing.Reger, "Reger"), (veventing.Tevery, "Tevery")):
        mp.setattr(klas, "__init__", poisoned(label))
    mp.setattr(habbing.Hab, "receipt", poisoned("Hab.receipt"))
    for label in ("setupWitness", "Directant", "Respondant", "Clienter"):
        if hasattr(indirecting, label):
            mp.setattr(indirecting, label, poisoned(label))
    return calls


def run(fx, *, role="mailbox", duration=0.3, passcode=PASSCODE, observe=None, publish=None, startup=30.0,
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


# ---------------------------------------------------------------------------
# The driver surface and the closed registry
# ---------------------------------------------------------------------------

def test_the_driver_surface_matches_the_witness_driver():
    for name in ("prepare", "check_ready"):
        assert inspect.signature(getattr(nm, name)) == inspect.signature(getattr(nw, name))
    assert issubclass(nm.Refusal, Exception) and nm.HOST == "127.0.0.1"


def test_the_registry_maps_exactly_witness_mailbox_and_watcher():
    assert dict(nr._DRIVERS) == {"witness": nw, "mailbox": nm, "watcher": node_watcher, "registrar": nr.node_registrar,
                                 "observer": nr.node_observer}


def test_the_driver_builds_no_witness_tel_tcp_or_postman_component():
    source = inspect.getsource(nm)
    body = source.split('"""', 2)[2]
    for banned in ("setupWitness", "Directant", "Respondant", "Clienter", "Reger", "Tevery", "tcpPort",
                   "keri.cli.common", "keri.cli.commands", "from ...cli", "from ..common", "from ..commands"):
        assert banned not in body, banned


# ---------------------------------------------------------------------------
# Complete runs
# ---------------------------------------------------------------------------

def test_a_mailbox_node_publishes_ready_v2_serves_its_oobi_and_stops_v2(sandbox, monkeypatch):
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
    assert ready == {"schema_version": "2", "kind": "keri.node.ready", "role": "mailbox", "pid": os.getpid(),
                     "generation": ready["generation"], "aid": fx.aid, "ports": {"http": fx.http, "tcp": None},
                     "oobis": [f"http://127.0.0.1:{fx.http}/oobi/{fx.aid}/controller"]}
    assert res.outcome.value == {"schema_version": "2", "kind": "keri.node.stopped", "role": "mailbox",
                                 "generation": ready["generation"], "aid": fx.aid, "reason": "duration-expired"}
    assert probe.status == 200 and missing.status == 404
    assert res.uses["passcode"] == 1 and calls == []
    assert res.outcome.observation.network == "complete" and res.outcome.observation.cleanup == "complete"
    assert_released(fx)
    assert not os.path.exists(os.path.join(fx.head, "keri", "reg"))
    assert sorted(os.listdir(installation_lock_root(Keeper))) == sorted(c.identity + ".lock"
                                                                        for c in fx.plan.claims)


def test_the_mailbox_graph_borrows_the_writable_stores_opened_after_the_probes(sandbox, monkeypatch):
    fx = provision(sandbox)
    reopens = Reopens(monkeypatch)
    seen = {}
    real = nm.prepare

    def prepare(address, **kw):
        seen["stores"] = dict(kw["stores"])
        graph = real(address, **kw)
        seen["graph"] = graph
        return graph
    monkeypatch.setattr(nm, "prepare", prepare)
    res = run(fx)
    assert failure(res) is None
    assert reopens.seen == [("Keeper", True), ("Baser", True), ("Mailboxer", True),
                            ("Keeper", False), ("Baser", False), ("Mailboxer", False)]
    graph, stores_ = seen["graph"], seen["stores"]
    assert set(stores_) == {"ks", "db", "mbx"}
    assert graph.hby.ks is stores_["ks"] and graph.hby.db is stores_["db"]
    assert graph.service.mbx is stores_["mbx"] and graph.aid == fx.aid and graph.hab.pre == fx.aid
    assert graph.tcp is None and graph.dynamic() == []
    assert [type(d).__name__ for d in graph.doers] == ["HaberyDoer", "_ContainedServerDoer",
                                                       "MailboxMaintenanceDoer"]
    kinds = [type(r).__name__ for r, _close in graph.owned]
    assert kinds == ["_M1Servant", "Server"]


def test_role_and_address_must_be_compatible_before_any_effect(sandbox):
    fx = provision(sandbox)
    tcp = NodeAddress(head_dir=fx.head, name=NAME, base=BASE, alias=ALIAS, http_port=fx.http,
                      tcp_port=_free_port())

    def poisoned():
        raise AssertionError("must not be called")
    start = time.monotonic()
    out = nr.run_node(tcp, role="mailbox", expected_aid=fx.aid, authorized=True,
                      budget=ExecutionBudget(started=start, deadline=start + 30, cancel=Cancellation()),
                      lock_timeout_s=None, duration_s=1.0, ready_name=None, passcode=poisoned,
                      select_root=poisoned, publish=poisoned, observe=poisoned)
    assert (out.failure.kind, out.failure.code) == INVALID
    assert out.observation.local == "unchanged" and out.observation.network == "not-started"
    assert os.listdir(os.path.join(fx.head, "run")) == []


# ---------------------------------------------------------------------------
# Readonly binding and identity checks, under both locks
# ---------------------------------------------------------------------------

def _drop_deny(fx):
    os.remove(os.path.join(fx.head, mailboxing.DenyName))


def _bad_deny(fx):
    path = os.path.join(fx.head, mailboxing.DenyName)
    os.chmod(path, 0o600)
    with open(path, "wb") as f:
        f.write(b'{"v":1,"epoch":"' + b"0" * 32 + b'","revoked":[]}')


def _cut_grant(fx):
    with stores(fx) as s:
        _ingest(s["db"], fx.cut)


def _other_aid(fx):
    fx.expected = "B" + fx.aid[1:-1] + ("A" if fx.aid[-1] != "A" else "B")


REFUSALS = {"deny missing": _drop_deny, "deny for another epoch": _bad_deny, "grant cut": _cut_grant,
            "expected aid differs": _other_aid}


@pytest.mark.parametrize("case", sorted(REFUSALS))
def test_binding_and_identity_refusals_happen_readonly_before_any_writable_open(sandbox, monkeypatch, case):
    fx = provision(sandbox)
    fx.expected = None
    REFUSALS[case](fx)
    before = hashes(fx)
    reopens = Reopens(monkeypatch)
    res = run(fx, expected=fx.expected)
    assert failure(res) == STATE
    assert reopens.writable() == [] and res.uses["passcode"] == 0 and res.published == []
    assert hashes(fx) == before
    assert_released(fx)


def test_an_unprovisioned_root_is_refused_for_mailbox(sandbox, monkeypatch):
    fx = provision(sandbox, provisioned=False)
    reopens = Reopens(monkeypatch)
    res = run(fx)
    assert failure(res) == STATE and reopens.writable() == []


def test_a_witness_refuses_a_store_carrying_a_mailbox_reservation(sandbox, templates, monkeypatch):
    fx = make(sandbox, templates)
    path = target(fx.plan, "db")
    env = lmdb.open(path, create=False, max_dbs=128)
    with env.begin(write=True) as txn:
        env.open_db(mailboxing.PolicyDb, txn=txn, create=True)        # present, even empty, forbids witness
    env.close()
    reopens = Reopens(monkeypatch)
    start = time.monotonic()
    out = nr.run_node(fx.address, role="witness", expected_aid=fx.aid, authorized=True,
                      budget=ExecutionBudget(started=start, deadline=start + 30, cancel=Cancellation()),
                      lock_timeout_s=None, duration_s=0.2, ready_name=None, passcode=lambda: PASSCODE,
                      select_root=lambda: installation_lock_root(Keeper), publish=lambda r: None,
                      observe=lambda: None)
    assert (out.failure.kind, out.failure.code) == STATE
    assert reopens.writable() == []


def test_a_witness_without_a_reservation_still_runs(sandbox, templates):
    fx = make(sandbox, templates)
    start = time.monotonic()
    out = nr.run_node(fx.address, role="witness", expected_aid=fx.aid, authorized=True,
                      budget=ExecutionBudget(started=start, deadline=start + 30, cancel=Cancellation()),
                      lock_timeout_s=None, duration_s=0.2, ready_name=None, passcode=lambda: PASSCODE,
                      select_root=lambda: installation_lock_root(Keeper), publish=lambda r: None,
                      observe=lambda: None)
    assert out.failure is None and out.value["schema_version"] == "1" and out.value["role"] == "witness"


# ---------------------------------------------------------------------------
# The ready predicate
# ---------------------------------------------------------------------------

def _graph(fx, monkeypatch):
    seen = {}
    real = nm.check_ready

    def spy(graph, **kw):
        seen.setdefault("graph", graph)
        seen.setdefault("kw", kw)
        return real(graph, **kw)
    monkeypatch.setattr(nm, "check_ready", spy)
    return seen


@pytest.mark.parametrize("break_", ["tcp location", "other http location", "service faulted", "deny removed",
                                    "extra route"])
def test_the_ready_predicate_refuses_an_unhealthy_graph(sandbox, monkeypatch, break_):
    fx = provision(sandbox)
    real = nm.check_ready
    hits = []

    def broken(graph, *, address, generation):
        if not hits:
            hits.append(1)
            db = graph.hby.db
            if break_ == "tcp location":
                from keri.recording import LocationRecord
                db.locs.pin(keys=(graph.aid, "tcp"), val=LocationRecord(url="tcp://127.0.0.1:9/"))
            elif break_ == "other http location":
                from keri.recording import LocationRecord
                db.locs.pin(keys=(graph.aid, "http"), val=LocationRecord(url="http://127.0.0.1:9/"))
            elif break_ == "service faulted":
                graph.service.fault = "mailbox.policy.fault"
            elif break_ == "deny removed":
                _drop_deny(fx)
            elif break_ == "extra route":
                graph.app.add_route("/receipts", object())
        return real(graph, address=address, generation=generation)
    monkeypatch.setattr(nm, "check_ready", broken)
    res = run(fx)
    assert failure(res) == STATE and res.published == []


def test_module_imports_no_cli_layer_in_a_fresh_process():
    code = ("import sys\n"
            "import keri.cli.services.node_mailbox\n"
            "bad = [m for m in sys.modules if m.startswith(('keri.cli.common', 'keri.cli.commands',"
            " 'keri.cli.presentation', 'keri.vdr'))]\n"
            "print(bad)\n")
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=120, env=env,
                       stdin=subprocess.DEVNULL)
    assert r.returncode == 0, r.stderr[-400:]
    assert "keri.cli.common" not in r.stdout and "keri.cli.commands" not in r.stdout


@pytest.mark.parametrize("field", ["aid", "root", "name", "base", "alias"])
def test_admission_compares_the_binding_itself_with_the_address_and_expected_aid(sandbox, monkeypatch, field):
    """The library's own store checks imply most of these equalities; this
    pins admission's direct comparison, independent of them."""
    import dataclasses
    fx = provision(sandbox)
    real = mailboxing.checkMailboxProvisioned
    other = {"aid": "B" + "A" * 43, "root": fx.head + "x", "name": "other", "base": "other", "alias": "other"}

    def skewed(**kw):
        # no grants: checkGrant cannot mask the comparison under test
        return dataclasses.replace(real(**kw), grants=(), **{field: other[field]})
    monkeypatch.setattr(mailboxing, "checkMailboxProvisioned", skewed)
    reopens = Reopens(monkeypatch)
    res = run(fx)
    assert failure(res) == STATE
    assert reopens.writable() == [] and res.uses["passcode"] == 0 and res.published == []
    assert_released(fx)


def test_admission_accepts_the_unskewed_binding_through_the_same_seam(sandbox, monkeypatch):
    fx = provision(sandbox)
    real = mailboxing.checkMailboxProvisioned
    calls = []

    def counted(**kw):
        calls.append(sorted(kw))
        return real(**kw)
    monkeypatch.setattr(mailboxing, "checkMailboxProvisioned", counted)
    res = run(fx)
    assert failure(res) is None and calls and calls[0] == ["db", "mbx"]
