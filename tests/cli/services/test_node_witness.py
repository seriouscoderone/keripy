# -*- encoding: utf-8 -*-
"""
tests.cli.services.test_node_witness module

ADR-011 Wave C core (P6-ADR011-step-c-and-daemon.md at 22ba121a): the witness
driver, the continuous admission steps of node_admission and the C2
activation proofs P1-P5 (P6 lives with the drain in test_node_runtime).

Every graph is a disposable, already provisioned, encrypted (aeid protected)
witness profile: an exact-fresh Keeper and Baser populated through an
injected Habery, one non-transferable witness habitat, its signator, the
controller endpoint record and own HTTP and TCP locations made by signed
replies, one pre-provisioned resolved OOBI record, exact-fresh Reger and
Mailboxer, and an empty checked configuration file. A template is built once
per module below a canonical private parent and copied into each test's own
sandbox, whose LMDBer and Configer roots (and so the installation lock root)
are redirected before anything runs. Nothing touches the real home.
"""
import contextlib
import hashlib
import inspect
import json
import os
import shutil
import socket
import sys
import tempfile
import time
from types import MappingProxyType, SimpleNamespace

import lmdb
import pytest

from keri import kering
from keri.app import habbing, indirecting
from keri.app.configing import Configer
from keri.app.keeping import Keeper, Manager
from keri.app.storing import Mailboxer
from keri.cli.common.runtime import installation_lock_root
from keri.cli.services import node_admission as na
from keri.cli.services import node_runtime as nr
from keri.cli.services import node_witness as nw
from keri.cli.services.node_planning import NodeAddress, plan as make_plan
from keri.cli.services.types import Cancellation, ExecutionBudget
from keri.core import eventing as keventing
from keri.core.signing import Salter
from keri.help import helping
from keri.db.basing import Baser
from keri.db.dbing import LMDBer
from keri.kering import Roles
from keri.recording import HabitatRecord, LocationRecord, OobiRecord, EndpointRecord
from keri.vdr.eventing import Reger
from tests.cli.services.test_node_admission import (_private_parent, _remove_sandbox, sandbox,  # noqa: F401
                                                    set_version, target)

PASSCODE = "w86-Passcode-0123456789ab"      # disposable fixture passcode, never printed
WRONG = "w86-NotThePasscode-987654"
NAME, BASE, ALIAS = "wit", "b", "wit"
STORE_KINDS = ("ks", "db", "reg", "mbx")
CLASSES = {"ks": Keeper, "db": Baser, "reg": Reger, "mbx": Mailboxer}
CLASSES_BY_NAME = {klas.__name__: klas for klas in CLASSES.values()}
LEAVES = {"ks": NAME, "db": NAME, "reg": ALIAS, "mbx": ALIAS}
STATE = ("invalid_state", "INVALID_STATE")


# ---------------------------------------------------------------------------
# Provisioning
# ---------------------------------------------------------------------------

class _ProvisionCf:
    """Provisioning-time empty configuration: no Configer, no file."""
    opened, temp = True, False

    def get(self):
        return {}

    def close(self, clear=False):
        return True


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _redirect(mp, root):
    for key in ("primary", "alt", "temp"):
        os.makedirs(os.path.join(root, key), mode=0o700, exist_ok=True)
    for klas in (LMDBer, Configer):
        mp.setattr(klas, "HeadDirPath", os.path.join(root, "primary"))
        mp.setattr(klas, "AltHeadDirPath", os.path.join(root, "alt"))
    mp.setattr(LMDBer, "TempHeadDir", os.path.join(root, "temp"))


def _provision(root, *, transferable=False, pending=False, remote=False):
    """One complete profile under root/R. Returns its facts."""
    http, tcp = _free_port(), _free_port()
    head = os.path.join(root, "R")
    os.mkdir(head, 0o700)
    os.mkdir(os.path.join(head, "run"), 0o700)
    address = NodeAddress(head_dir=head, name=NAME, base=BASE, alias=ALIAS, http_port=http, tcp_port=tcp)
    plan = make_plan(address)
    opened = {}
    for kind in ("ks", "db"):
        store = CLASSES[kind](name=LEAVES[kind], base=BASE, headDirPath=head, temp=False, reopen=False)
        store.reopen(exact="fresh")
        opened[kind] = store
    hby = habbing.Habery(name=NAME, base=BASE, ks=opened["ks"], db=opened["db"], cf=_ProvisionCf(),
                         bran=PASSCODE, temp=False)
    hab = hby.makeHab(name=ALIAS, transferable=transferable)
    msgs = bytearray()
    msgs.extend(hab.makeEndRole(eid=hab.pre, role=Roles.controller))
    msgs.extend(hab.makeLocScheme(url=f"http://127.0.0.1:{http}/", scheme="http"))
    msgs.extend(hab.makeLocScheme(url=f"tcp://127.0.0.1:{tcp}/", scheme="tcp"))
    hab.psr.parse(ims=msgs)
    hby.db.roobi.put(keys=(f"http://127.0.0.1:9/oobi/{hab.pre}/controller",),
                     val=OobiRecord(cid=hab.pre, state="resolved"))
    if pending:                                  # an unresolved OOBI at a loopback port where nothing listens
        url = f"http://127.0.0.1:{_free_port()}/oobi/{hab.pre}/witness/{hab.pre}"
        hby.db.oobis.put(keys=(url,), val=OobiRecord(date=helping.nowIso8601()))
    rpre = None
    if remote:                                   # an unrelated remote KEL, accepted into db.kels and db.states
        with habbing.openHby(name="w86-remote", temp=True) as other:
            for i in range(64):                  # its prefix sorts after the witness's in db key order
                them = other.makeHab(name=f"them{i}", transferable=False)
                if them.pre > hab.pre:
                    break
            assert them.pre > hab.pre
            rpre = them.pre
            hab.psr.parse(ims=bytearray(them.replay()))
        assert hby.db.states.get(keys=rpre) is not None and hby.db.habs.get(keys=rpre) is None
    spre = hby.db.hbys.get(habbing.SIGNER)
    reg = Reger(name=ALIAS, base=BASE, headDirPath=head, db=hby.db, temp=False, reopen=False)
    reg.reopen(exact="fresh")
    mbx = Mailboxer(name=ALIAS, base=BASE, headDirPath=head, temp=False, reopen=False)
    mbx.reopen(exact="fresh")
    aid = hab.pre
    assert reg.close() is True and mbx.close() is True
    hby.close()
    cf = target(plan, "cf")
    os.makedirs(os.path.dirname(cf), mode=0o700, exist_ok=True)
    fd = os.open(cf, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.write(fd, b"{}\n")
    os.close(fd)
    return SimpleNamespace(head=head, aid=aid, spre=spre, http=http, tcp=tcp, rpre=rpre)


@pytest.fixture(scope="module")
def templates():
    root = tempfile.mkdtemp(prefix="kli-w86-tpl-", dir=_private_parent())
    os.chmod(root, 0o700)
    cache = SimpleNamespace(root=root, built={})
    try:
        yield cache
    finally:
        _remove_sandbox(root)


def _template(cache, key, **kwa):
    if key not in cache.built:
        base = os.path.join(cache.root, key)
        os.mkdir(base, 0o700)
        with pytest.MonkeyPatch.context() as mp:
            _redirect(mp, base)
            cache.built[key] = _provision(base, **kwa)
    return cache.built[key]


def make(sandbox, templates, label="R", *, key="plain", tcp=True, **kwa):
    """A private copy of a template profile inside this test's sandbox."""
    tpl = _template(templates, key, **kwa)
    head = os.path.join(sandbox.root, label)
    shutil.copytree(tpl.head, head, symlinks=True)
    address = NodeAddress(head_dir=head, name=NAME, base=BASE, alias=ALIAS, http_port=tpl.http,
                          tcp_port=tpl.tcp if tcp else None)
    fx = SimpleNamespace(address=address, plan=make_plan(address), aid=tpl.aid, spre=tpl.spre, rpre=tpl.rpre, head=head,
                         http=tpl.http, tcp=tpl.tcp if tcp else None)
    if not tcp:
        with stores(fx) as s:
            s["db"].locs.rem(keys=(fx.aid, "tcp"))
    return fx


@contextlib.contextmanager
def stores(fx):
    """The four stores opened writable exact-existing, for test mutations."""
    opened = {}
    try:
        for kind in STORE_KINDS:
            kwa = dict(name=LEAVES[kind], base=BASE, headDirPath=fx.head, temp=False, reopen=False)
            if kind == "reg":
                kwa["db"] = opened["db"]
            store = CLASSES[kind](**kwa)
            store.reopen(exact="existing", readonly=False)
            opened[kind] = store
        yield opened
    finally:
        for store in reversed(list(opened.values())):
            assert store.close() is True


def data_hash(fx, kind):
    with open(os.path.join(target(fx.plan, kind), "data.mdb"), "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def hashes(fx):
    return {kind: data_hash(fx, kind) for kind in STORE_KINDS}


# ---------------------------------------------------------------------------
# Running
# ---------------------------------------------------------------------------

def run(fx, *, duration=0.2, ready_name=None, passcode=PASSCODE, observe=None, publish=None, startup=30.0,
        lock_timeout=None, expected=None, cancel=None):
    published = []
    uses = {"passcode": 0}

    def capability():
        uses["passcode"] += 1
        if uses["passcode"] > 1:
            raise RuntimeError("consumed")
        return passcode

    start = time.monotonic()
    budget = ExecutionBudget(started=start, deadline=start + startup, cancel=cancel or Cancellation())
    outcome = nr.run_node(fx.address, role="witness", expected_aid=expected or fx.aid, authorized=True,
                          budget=budget, lock_timeout_s=lock_timeout, duration_s=duration, ready_name=ready_name,
                          passcode=capability, select_root=lambda: installation_lock_root(Keeper),
                          publish=publish or published.append, observe=observe or (lambda: None))
    return SimpleNamespace(outcome=outcome, published=published, uses=uses, budget=budget)


def failure(res):
    f = res.outcome.failure
    return None if f is None else (f.kind, f.code)


def assert_released(fx):
    """Everything this run held is gone: record, ready files, node lock, lease."""
    run_dir = os.path.join(fx.head, "run")
    assert sorted(os.listdir(run_dir)) == ["node.lock"], os.listdir(run_dir)
    fd = os.open(os.path.join(run_dir, "node.lock"), os.O_RDWR)
    try:
        import fcntl
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


class Spies:
    """Restorable, test-scoped recorders (monkeypatch only)."""

    def __init__(self, mp):
        self.mp = mp
        self.reopens = []          # (class name, readonly, exact)
        self.inits = []            # (class name, kwargs subset)
        self.writes = []           # path of every write transaction begun
        self.events = []           # ordered phase markers and writes
        self.graph = None
        self.config = None
        self.prepared = None       # data.mdb hashes and write counts around prepare
        self.entered = None        # the same after every doer's enter, before the first recur
        real_reopen = LMDBer.reopen

        def reopen(store, readonly=False, *, exact=None, **kw):
            self.reopens.append((type(store).__name__, readonly, exact))
            self.events.append(("reopen", type(store).__name__, readonly))
            return real_reopen(store, readonly=readonly, exact=exact, **kw)
        mp.setattr(LMDBer, "reopen", reopen)
        real_open = lmdb.open
        spies = self

        class Env:
            def __init__(self, env, path):
                self._env, self._path = env, path

            def begin(self, *pa, **kw):
                write = kw.get("write", pa[1] if len(pa) > 1 else False)
                if write:
                    spies.writes.append(self._path)
                    spies.events.append(("write", self._path))
                return self._env.begin(*pa, **kw)

            def __getattr__(self, name):
                return getattr(self._env, name)

        def open_(path, *pa, **kw):
            return Env(real_open(path, *pa, **kw), os.path.realpath(path.rstrip("/")))
        mp.setattr(lmdb, "open", open_)
        for klas in (Reger, Mailboxer):
            real_init = klas.__init__

            def init(store, *pa, _real=real_init, _name=klas.__name__, **kw):
                self.inits.append((_name, {k: kw.get(k, "absent") for k in ("headDirPath", "temp", "reopen")},
                                   kw.get("db", None)))
                return _real(store, *pa, **kw)
            mp.setattr(klas, "__init__", init)
        real_prepare = nw.prepare

        def prepare(address, **kw):
            self.config = kw["config"]
            before = {k: hashlib.sha256(open(os.path.join(kw["stores"][k].path, "data.mdb"), "rb").read())
                      .hexdigest() for k in STORE_KINDS}
            mark = len(self.writes)
            self.events.append(("prepare", "enter"))
            graph = real_prepare(address, **kw)
            self.events.append(("prepare", "exit"))
            after = {k: hashlib.sha256(open(os.path.join(kw["stores"][k].path, "data.mdb"), "rb").read())
                     .hexdigest() for k in STORE_KINDS}
            self.prepared = SimpleNamespace(before=before, after=after, writes=self.writes[mark:], mark=mark,
                                            stores=kw["stores"])
            self.graph = graph
            return graph
        mp.setattr(nw, "prepare", prepare)
        real_ready = nr._Node.ready

        def ready(node, session, graph):
            if self.entered is None:            # first predicate: after entry, before any recurrence
                stores = self.prepared.stores
                self.entered = SimpleNamespace(
                    hashes={k: hashlib.sha256(open(os.path.join(stores[k].path, "data.mdb"), "rb").read())
                            .hexdigest() for k in STORE_KINDS},
                    writes=self.writes[self.prepared.mark:])
            return real_ready(node, session, graph)
        mp.setattr(nr._Node, "ready", ready)

    def writable(self):
        return [r for r in self.reopens if r[1] is False]


# ---------------------------------------------------------------------------
# Profile and success
# ---------------------------------------------------------------------------

def test_the_provisioned_profile_runs_and_releases_everything(sandbox, templates, monkeypatch):
    fx = make(sandbox, templates)
    spies = Spies(monkeypatch)
    res = run(fx)
    assert failure(res) is None
    assert res.outcome.value == {"schema_version": "1", "kind": "keri.node.stopped", "role": "witness",
                                 "generation": res.published[0]["generation"], "aid": fx.aid,
                                 "reason": "duration-expired"}
    assert res.uses["passcode"] == 1
    assert [r for r in spies.reopens] == ([(CLASSES[k].__name__, True, "existing") for k in STORE_KINDS]
                                          + [(CLASSES[k].__name__, False, "existing") for k in STORE_KINDS])
    assert res.outcome.observation.network == "complete" and res.outcome.observation.cleanup == "complete"
    assert_released(fx)


def test_the_ready_object_is_built_from_observed_values(sandbox, templates, monkeypatch):
    fx = make(sandbox, templates)
    res = run(fx)
    assert len(res.published) == 1
    ready = res.published[0]
    gen = ready["generation"]
    assert len(gen) == 32 and all(c in "0123456789abcdef" for c in gen)
    assert ready == {"schema_version": "1", "kind": "keri.node.ready", "role": "witness", "pid": os.getpid(),
                     "generation": gen, "aid": fx.aid, "ports": {"http": fx.http, "tcp": fx.tcp},
                     "oobis": [f"http://127.0.0.1:{fx.http}/oobi/{fx.aid}/controller"]}


def test_http_only_reports_a_null_tcp_port_and_binds_no_tcp_listener(sandbox, templates, monkeypatch):
    fx = make(sandbox, templates, tcp=False)
    spies = Spies(monkeypatch)
    res = run(fx)
    assert failure(res) is None
    assert res.published[0]["ports"] == {"http": fx.http, "tcp": None}
    assert spies.graph.tcp is None and spies.graph.directant is None


# ---------------------------------------------------------------------------
# C2 profile: refusals while every store is readonly
# ---------------------------------------------------------------------------

def _drop_global(key):
    def mutate(fx, s):
        s["ks"].gbls.rem(key)
    return mutate


def _empty_aeid(fx, s):
    s["ks"].gbls.pin("aeid", "")


def _drop_signator(fx, s):
    s["db"].hbys.rem(habbing.SIGNER)


def _drop_signator_key(fx, s):
    pub = s["ks"].sits.get(keys=fx.spre).new.pubs[0]
    assert s["ks"].delVal(s["ks"].pris.sdb, pub.encode()) is True


def _drop_signator_state(fx, s):
    s["db"].states.rem(keys=fx.spre)


def _drop_witness_key(fx, s):
    pub = s["ks"].sits.get(keys=fx.aid).new.pubs[0]
    assert s["ks"].delVal(s["ks"].pris.sdb, pub.encode()) is True


def _drop_witness_prms(fx, s):
    s["ks"].prms.rem(keys=fx.aid)


def _drop_alias(fx, s):
    s["db"].names.rem(keys=("", ALIAS))


def _extra_hab(fx, s):
    s["db"].habs.pin(keys=fx.spre, val=HabitatRecord(hid=fx.spre, name="other"))


def _group_hab(fx, s):
    rec = s["db"].habs.get(keys=fx.aid)
    rec.mid = fx.spre
    s["db"].habs.pin(keys=fx.aid, val=rec)


def _signify_hab(fx, s):
    rec = s["db"].habs.get(keys=fx.aid)
    rec.sid = fx.aid
    s["db"].habs.pin(keys=fx.aid, val=rec)


PROFILE_CASES = {
    "no aeid": _drop_global("aeid"), "empty aeid": _empty_aeid, "no pidx": _drop_global("pidx"),
    "no algo": _drop_global("algo"), "no salt": _drop_global("salt"), "no tier": _drop_global("tier"),
    "no signator": _drop_signator, "no signator key": _drop_signator_key,
    "no signator state": _drop_signator_state, "no witness key": _drop_witness_key,
    "no witness parameters": _drop_witness_prms, "no alias": _drop_alias, "extra habitat": _extra_hab,
    "group habitat": _group_hab, "signify habitat": _signify_hab,
}


@pytest.mark.parametrize("case", sorted(PROFILE_CASES))
def test_an_incomplete_or_ambiguous_profile_is_refused_before_any_writable_open(sandbox, templates, monkeypatch,
                                                                               case):
    fx = make(sandbox, templates)
    with stores(fx) as s:
        PROFILE_CASES[case](fx, s)
    before = hashes(fx)
    spies = Spies(monkeypatch)
    res = run(fx)
    assert failure(res) == STATE
    assert spies.writable() == [] and spies.writes == [] and spies.graph is None
    assert res.uses["passcode"] == 0 and res.published == []
    assert hashes(fx) == before
    assert_released(fx)


def test_a_mismatched_expected_aid_is_refused_before_any_writable_open(sandbox, templates, monkeypatch):
    fx = make(sandbox, templates)
    spies = Spies(monkeypatch)
    res = run(fx, expected=fx.spre)
    assert failure(res) == STATE and spies.writable() == [] and res.uses["passcode"] == 0


def test_a_transferable_witness_alias_is_refused_before_graph_construction(sandbox, templates, monkeypatch):
    fx = make(sandbox, templates, key="transferable", transferable=True)
    spies = Spies(monkeypatch)
    res = run(fx)
    assert failure(res) == STATE and spies.writable() == [] and spies.graph is None


def test_orphan_and_migration_controls_fail_at_readonly_admission(sandbox, templates, monkeypatch):
    fx = make(sandbox, templates, "orphan")
    with stores(fx) as s:
        s["db"].habs.pin(keys="EOrphanXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX",
                         val=HabitatRecord(hid="EOrphanXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX", name="orphan"))
    before = hashes(fx)
    spies = Spies(monkeypatch)
    res = run(fx)
    # Baser.reload's orphan removal (basing.py:1459) is attempted inside the
    # readonly environment, refused there and mapped at that stage.
    assert failure(res) == STATE and spies.writable() == [] and spies.graph is None
    assert set(spies.writes) <= {os.path.realpath(target(fx.plan, "db"))} and hashes(fx) == before
    fx2 = make(sandbox, templates, "migration")
    set_version(target(fx2.plan, "db"), b"0.0.1")
    before = hashes(fx2)
    spies2 = Spies(monkeypatch)
    res = run(fx2)
    assert failure(res) == STATE and spies2.writable() == [] and spies2.writes == [] and hashes(fx2) == before


def test_a_wrong_passcode_is_an_authentication_failure_without_keystore_delta(sandbox, templates, monkeypatch):
    fx = make(sandbox, templates)
    before = hashes(fx)
    spies = Spies(monkeypatch)
    res = run(fx, passcode=WRONG)
    assert failure(res) == ("authentication", "KEYSTORE_AUTH_FAILED")
    assert res.uses["passcode"] == 1 and res.published == []
    assert spies.graph is None and spies.writes == []
    assert hashes(fx) == before
    assert res.outcome.observation.cleanup == "complete"        # the parent's double close was tolerated
    assert_released(fx)


# ---------------------------------------------------------------------------
# P1 / P2 / P3: write-free setup on the admitted profile
# ---------------------------------------------------------------------------

def test_p1_empty_snapshot_setup_makes_no_endpoint_oobi_or_configuration_writes(sandbox, templates, monkeypatch):
    fx = make(sandbox, templates)
    calls = []
    for name in ("makeEndRole", "makeLocScheme"):
        real = getattr(habbing.BaseHab, name)

        def spy(hab, *pa, _real=real, _name=name, **kw):
            calls.append(_name)
            return _real(hab, *pa, **kw)
        monkeypatch.setattr(habbing.BaseHab, name, spy)
    reconfigures = []
    real_reconf = habbing.Habery.reconfigure

    def reconf(hby, *pa, **kw):
        reconfigures.append(type(hby.cf).__name__)
        return real_reconf(hby, *pa, **kw)
    monkeypatch.setattr(habbing.Habery, "reconfigure", reconf)
    spies = Spies(monkeypatch)
    res = run(fx)
    assert failure(res) is None
    assert reconfigures == ["_ConfigView", "_ConfigView"]        # habbing.py:318 and :361
    assert calls == []
    with stores(fx) as s:                                        # runtime may drain the pending OOBI after ready
        assert s["db"].roobi.get(keys=(f"http://127.0.0.1:9/oobi/{fx.aid}/controller",)) is not None
    assert spies.prepared.writes == []                           # actual write calls during setup
    assert spies.prepared.before == spies.prepared.after         # every store byte-identical after setup
    assert spies.entered.writes == []                            # and after every doer's enter,
    assert spies.entered.hashes == spies.prepared.before         # before the first recurrence (advisor Q4)
    assert [e for e in spies.events if e[0] == "prepare"] == [("prepare", "enter"), ("prepare", "exit")]


def test_p2_kever_reconstruction_writes_nothing_and_readonly_admission_is_byte_identical(sandbox, templates,
                                                                                          monkeypatch):
    fx = make(sandbox, templates)
    locks_before = {k: os.path.exists(os.path.join(target(fx.plan, k), "lock.mdb")) for k in STORE_KINDS}
    states = []
    real_kever = keventing.Kever.__init__

    def kever(self, *pa, **kw):
        if kw.get("state") is not None:
            states.append(kw["state"].i)
        return real_kever(self, *pa, **kw)
    monkeypatch.setattr(keventing.Kever, "__init__", kever)
    marks = []
    real_reload = Baser.reload

    def reload(db, *pa, **kw):
        marks.append(("reload", "enter", len(spies.writes)))
        try:
            return real_reload(db, *pa, **kw)
        finally:
            marks.append(("reload", "exit", len(spies.writes)))
    monkeypatch.setattr(Baser, "reload", reload)
    probe_hashes = {}
    real_close = na._Inspection.close_probes

    def close_probes(insp):
        result = real_close(insp)
        probe_hashes.update(hashes(fx))
        return result
    monkeypatch.setattr(na._Inspection, "close_probes", close_probes)
    before = hashes(fx)
    spies = Spies(monkeypatch)
    res = run(fx)
    assert failure(res) is None
    assert fx.aid in states                                      # real accepted state was reconstructed
    assert len([m for m in marks if m[1] == "enter"]) == 2       # readonly and writable reloads
    for enter, exit_ in zip(marks[::2], marks[1::2]):
        assert enter[2] == exit_[2]                              # no write transaction inside reload
    assert probe_hashes == before                                # data.mdb byte-identical through readonly admission
    locks_after = {k: os.path.exists(os.path.join(target(fx.plan, k), "lock.mdb")) for k in STORE_KINDS}
    assert locks_before == locks_after == {k: True for k in STORE_KINDS}   # lock.mdb disclosed separately


def test_p3_protected_keeper_startup_has_no_keystore_delta(sandbox, templates, monkeypatch):
    fx = make(sandbox, templates)
    before = data_hash(fx, "ks")
    spies = Spies(monkeypatch)
    res = run(fx)
    assert failure(res) is None
    assert spies.prepared.writes == []
    assert spies.prepared.before["ks"] == spies.prepared.after["ks"] == before
    assert data_hash(fx, "ks") == before                         # and nothing after recurrence either


def test_p3_control_the_update_aeid_path_is_a_detected_write(sandbox, monkeypatch):
    """Disposable library control (keeping.py:821-833): an empty aeid makes
    Manager setup write, and the instrumentation sees it."""
    spies = Spies(monkeypatch)
    head = os.path.join(sandbox.root, "control")
    os.mkdir(head, 0o700)
    ks = Keeper(name="control", base=BASE, headDirPath=head, temp=False, reopen=False)
    ks.reopen(exact="fresh")
    try:
        mark = len(spies.writes)
        signer = Salter(raw=b"0123456789abcdef").signer(transferable=False, temp=True)
        Manager(ks=ks, seed=signer.qb64, aeid=signer.verfer.qb64)
        assert spies.writes[mark:] != []
        assert ks.gbls.get("aeid") == signer.verfer.qb64
    finally:
        assert ks.close() is True


# ---------------------------------------------------------------------------
# P4: borrowed Reger and Mailboxer
# ---------------------------------------------------------------------------

def test_p4_the_graph_borrows_the_writable_reger_and_mailboxer_opened_after_the_probes(sandbox, templates,
                                                                                         monkeypatch):
    fx = make(sandbox, templates)
    seen = {}
    real_setup = indirecting.setupWitness

    def setup(**kw):
        seen.update(reger=kw["reger"], mbx=kw["mbx"], opened=(kw["reger"].opened, kw["mbx"].opened),
                    readonly=(kw["reger"].readonly, kw["mbx"].readonly), keys=sorted(kw))
        return real_setup(**kw)
    monkeypatch.setattr(indirecting, "setupWitness", setup)
    spies = Spies(monkeypatch)
    res = run(fx)
    assert failure(res) is None
    assert [i[0] for i in spies.inits] == ["Reger", "Mailboxer", "Reger", "Mailboxer"]
    for _name, kw, _db in spies.inits:
        assert kw == {"headDirPath": fx.head, "temp": False, "reopen": False}
    assert spies.inits[2][2] is spies.graph.hby.db                 # the actual writable Baser
    assert seen["opened"] == (True, True) and seen["readonly"] == (False, False)
    assert seen["keys"] == ["alias", "diagnostic", "hby", "httpHost", "httpPort", "mbx", "owner", "reger",
                            "tcpHost", "tcpPort"]
    order = [e for e in spies.events if e[0] in ("reopen", "prepare")]
    assert order.index(("reopen", "Reger", False)) > order.index(("reopen", "Mailboxer", True))


def test_p4_no_default_store_is_created_even_when_graph_construction_fails(sandbox, templates, monkeypatch):
    fx = make(sandbox, templates)

    def broken(*pa, **kw):
        raise RuntimeError("fault")
    monkeypatch.setattr(indirecting, "Oobiery", broken)
    spies = Spies(monkeypatch)
    res = run(fx)
    assert failure(res) == ("internal", "INTERNAL_ERROR")
    assert [i[0] for i in spies.inits] == ["Reger", "Mailboxer", "Reger", "Mailboxer"]
    assert res.published == []
    assert_released(fx)


# ---------------------------------------------------------------------------
# P5: the checked configuration
# ---------------------------------------------------------------------------

def test_p5_the_checked_cf_is_read_once_and_only_the_view_contract_is_used(sandbox, templates, monkeypatch):
    fx = make(sandbox, templates)
    cf_path = target(fx.plan, "cf")
    with open(cf_path, "rb") as f:
        provisioned = f.read()
    reads = []
    real_pread = os.pread

    def pread(fd, n, offset):
        data = real_pread(fd, n, offset)
        reads.append((n, offset, data))
        return data
    monkeypatch.setattr(os, "pread", pread)

    def poisoned(*pa, **kw):
        raise AssertionError("Configer constructed")
    monkeypatch.setattr(Configer, "__init__", poisoned)
    spies = Spies(monkeypatch)
    res = run(fx)
    assert failure(res) is None
    assert b"".join(r[2] for r in reads) == provisioned
    assert [r[:2] for r in reads] == [(65537, 0), (65537 - len(provisioned), len(provisioned))]
    assert set(spies.config.uses) <= {"get", "close", "temp", "opened"} and "get" in spies.config.uses
    with open(cf_path, "rb") as f:
        assert f.read() == provisioned


CF_BAD = {
    "nonempty": b'{"dt": "2026-12-23T00:00:00+00:00"}\n', "array": b"[]", "bom": b"\xef\xbb\xbf{}",
    "trailing": b"{} {}", "not utf-8": b'{"\xff": 1}', "duplicate": b'{"a": 1, "a": 1}', "nan": b"NaN",
    "empty file": b"", "overflow": b"{}" + b" " * 65535,
}


@pytest.mark.parametrize("case", sorted(CF_BAD))
def test_p5_a_nonempty_or_malformed_cf_is_refused_before_any_writable_open(sandbox, templates, monkeypatch, case):
    fx = make(sandbox, templates)
    cf_path = target(fx.plan, "cf")
    with open(cf_path, "wb") as f:
        f.write(CF_BAD[case])
    spies = Spies(monkeypatch)
    res = run(fx)
    assert failure(res) == STATE
    assert spies.writable() == [] and spies.graph is None and res.uses["passcode"] == 0


def test_p5_whitespace_around_the_empty_object_is_accepted():
    assert na._empty_object(b" \n{ }\n\t") and na._empty_object(b"{}")
    assert not na._empty_object(b"{}" + b" " * 65536 + b"x")


def test_p5_a_cf_replaced_after_admission_is_refused(sandbox, templates, monkeypatch):
    fx = make(sandbox, templates)
    cf_path = target(fx.plan, "cf")
    real = na._Inspection.config_view

    def swap(insp):
        os.rename(cf_path, cf_path + ".old")
        with open(cf_path, "wb") as f:
            f.write(b"{}\n")
        os.chmod(cf_path, 0o600)
        return real(insp)
    monkeypatch.setattr(na._Inspection, "config_view", swap)
    spies = Spies(monkeypatch)
    res = run(fx)
    assert failure(res) == STATE and spies.writable() == []


def test_p5_the_view_contract():
    view = na._ConfigView()
    assert view.opened is True and view.temp is False
    first, second = view.get(), view.get()
    assert first == {} and first is not second
    assert view.close() is True and view.close(clear=False) is True and view.opened is False
    with pytest.raises(RuntimeError):
        view.get()
    with pytest.raises(ValueError):
        view.close(clear=True)
    with pytest.raises(AttributeError):
        view.path


# ---------------------------------------------------------------------------
# H1: writable reopen identity
# ---------------------------------------------------------------------------

def _stage(monkeypatch):
    """Whether open_writable itself refused (raised) or returned."""
    seen = {"raised": None}
    real = na._Inspection.open_writable

    def open_writable(insp):
        try:
            result = real(insp)
        except BaseException:
            seen["raised"] = True
            raise
        seen["raised"] = False
        return result
    monkeypatch.setattr(na._Inspection, "open_writable", open_writable)
    return seen


@pytest.mark.parametrize("kind", STORE_KINDS)
def test_h1_a_data_file_replaced_before_the_writable_open_is_refused_before_it(sandbox, templates, monkeypatch, kind):
    fx = make(sandbox, templates)
    path = os.path.join(target(fx.plan, kind), "data.mdb")
    real = na._Inspection.close_probes

    def replace(insp):
        result = real(insp)
        shutil.copy2(path, path + ".copy")
        os.rename(path + ".copy", path)          # same bytes, new inode
        return result
    monkeypatch.setattr(na._Inspection, "close_probes", replace)
    stage = _stage(monkeypatch)
    spies = Spies(monkeypatch)
    res = run(fx)
    assert failure(res) == STATE and stage["raised"] is None    # the session's checkpoint refused first
    assert spies.writable() == [] and spies.graph is None and res.uses["passcode"] == 0
    assert os.path.exists(path)                  # the ambiguous file is never deleted


def _writable_hooks(monkeypatch, klass, *, at_init=None, at_open=None):
    """Run at_init when the writable instance of klass is constructed (the
    second construction) and at_open inside its writable native open."""
    count = {"n": 0}
    real_init = CLASSES_BY_NAME[klass].__init__

    def init(store, *pa, **kw):
        real_init(store, *pa, **kw)
        count["n"] += 1
        if count["n"] == 2 and at_init is not None:
            at_init()
    monkeypatch.setattr(CLASSES_BY_NAME[klass], "__init__", init)
    real_reopen = LMDBer.reopen

    def reopen(store, readonly=False, *, exact=None, **kw):
        if type(store).__name__ == klass and readonly is False and at_open is not None:
            at_open()
        return real_reopen(store, readonly=readonly, exact=exact, **kw)
    monkeypatch.setattr(LMDBer, "reopen", reopen)


@pytest.mark.parametrize("kind", STORE_KINDS)
def test_h1_an_identity_change_during_the_native_open_is_refused_by_that_open(sandbox, templates, monkeypatch,
                                                                              kind):
    """Only H1 sees this: a different inode is present when H1 looks and the
    admitted one is back during the native open, so the post-open walk
    matches the admission snapshot again."""
    fx = make(sandbox, templates)
    path = os.path.join(target(fx.plan, kind), "data.mdb")

    def swap_out():
        os.rename(path, path + ".orig")
        shutil.copy2(path + ".orig", path)

    def swap_back():
        os.rename(path + ".orig", path)
    stage = _stage(monkeypatch)
    spies = Spies(monkeypatch)
    _writable_hooks(monkeypatch, CLASSES[kind].__name__, at_init=swap_out, at_open=swap_back)
    res = run(fx)
    assert failure(res) == STATE and stage["raised"] is True
    assert spies.graph is None and res.uses["passcode"] == 0


@pytest.mark.parametrize("kind", STORE_KINDS)
def test_h1_a_sibling_store_changed_during_an_open_is_refused_by_that_open(sandbox, templates, monkeypatch, kind):
    """H1 of the opening store sees nothing; the walk right after the open does."""
    fx = make(sandbox, templates)
    other = STORE_KINDS[(STORE_KINDS.index(kind) + 1) % len(STORE_KINDS)]
    path = os.path.join(target(fx.plan, other), "data.mdb")

    def replace():
        shutil.copy2(path, path + ".copy")
        os.rename(path + ".copy", path)
    stage = _stage(monkeypatch)
    spies = Spies(monkeypatch)
    _writable_hooks(monkeypatch, CLASSES[kind].__name__, at_open=replace)
    res = run(fx)
    assert failure(res) == STATE and stage["raised"] is True
    assert spies.graph is None and res.uses["passcode"] == 0


# ---------------------------------------------------------------------------
# Decision 4: exact own locations and the controller record
# ---------------------------------------------------------------------------

def _set_loc(scheme, url):
    def mutate(fx, s):
        if url is None:
            s["db"].locs.rem(keys=(fx.aid, scheme))
        else:
            s["db"].locs.pin(keys=(fx.aid, scheme), val=LocationRecord(url=url(fx) if callable(url) else url))
    return mutate


def _controller(record):
    def mutate(fx, s):
        if record is None:
            s["db"].ends.rem(keys=(fx.aid, Roles.controller, fx.aid))
        else:
            s["db"].ends.pin(keys=(fx.aid, Roles.controller, fx.aid), val=record)
    return mutate


def _bad_arity(fx, s):
    s["db"].locs.pin(keys=(fx.aid, "http", "extra"), val=LocationRecord(url=f"http://127.0.0.1:{fx.http}/"))


def _non_string(fx, s):
    s["db"].locs.pin(keys=(fx.aid, "http"), val=LocationRecord(url=5))


LOC_REFUSED = {
    "http missing": _set_loc("http", None), "http nullified": _set_loc("http", ""),
    "localhost": _set_loc("http", lambda fx: f"http://localhost:{fx.http}/"),
    "double slash": _set_loc("http", lambda fx: f"http://127.0.0.1:{fx.http}//"),
    "wrong port": _set_loc("http", lambda fx: f"http://127.0.0.1:{fx.http + 1}/"),
    "leading zero": _set_loc("http", lambda fx: f"http://127.0.0.1:0{fx.http}/"),
    "uppercase": _set_loc("http", lambda fx: f"HTTP://127.0.0.1:{fx.http}/"),
    "path": _set_loc("http", lambda fx: f"http://127.0.0.1:{fx.http}/x"),
    "query": _set_loc("http", lambda fx: f"http://127.0.0.1:{fx.http}/?q"),
    "whitespace": _set_loc("http", lambda fx: f"http://127.0.0.1:{fx.http}/ "),
    "wildcard": _set_loc("http", lambda fx: f"http://0.0.0.0:{fx.http}/"),
    "empty scheme": _set_loc("http", lambda fx: f"127.0.0.1:{fx.http}"),
    "https trap": _set_loc("https", lambda fx: f"https://127.0.0.1:{fx.http}/"),
    "other scheme": _set_loc("ws", lambda fx: f"ws://127.0.0.1:{fx.http}/"),
    "tcp wrong port": _set_loc("tcp", lambda fx: f"tcp://127.0.0.1:{fx.tcp + 1}/"),
    "tcp localhost": _set_loc("tcp", lambda fx: f"tcp://localhost:{fx.tcp}/"),
    "bad key arity": _bad_arity, "non-string url": _non_string,
    "controller missing": _controller(None),
    "controller disabled": _controller(EndpointRecord(allowed=True, enabled=False)),
    "controller disallowed": _controller(EndpointRecord(allowed=False)),
}

LOC_ACCEPTED = {
    "no final slash": _set_loc("http", lambda fx: f"http://127.0.0.1:{fx.http}"),
    "tcp missing": _set_loc("tcp", None), "tcp nullified": _set_loc("tcp", ""),
    "https nullified": _set_loc("https", ""),
}


@pytest.mark.parametrize("case", sorted(LOC_REFUSED))
def test_d4_a_noncanonical_or_unauthorized_own_endpoint_refuses_after_binding(sandbox, templates, monkeypatch, case):
    fx = make(sandbox, templates)
    with stores(fx) as s:
        LOC_REFUSED[case](fx, s)
    before = {k: v for k, v in hashes(fx).items()}
    spies = Spies(monkeypatch)
    res = run(fx)
    assert failure(res) == STATE
    assert res.published == [] and spies.graph is not None
    assert res.outcome.observation.network == "complete"         # it bound, then drained
    assert hashes(fx)["ks"] == before["ks"]
    assert_released(fx)


@pytest.mark.parametrize("case", sorted(LOC_ACCEPTED))
def test_d4_canonical_variants_are_ready(sandbox, templates, monkeypatch, case):
    fx = make(sandbox, templates)
    with stores(fx) as s:
        LOC_ACCEPTED[case](fx, s)
    res = run(fx)
    assert failure(res) is None and len(res.published) == 1


def test_d4_tcp_disabled_refuses_a_nonempty_own_tcp_location(sandbox, templates, monkeypatch):
    fx = make(sandbox, templates, tcp=False)
    with stores(fx) as s:
        s["db"].locs.pin(keys=(fx.aid, "tcp"), val=LocationRecord(url=f"tcp://127.0.0.1:{_free_port()}/"))
    res = run(fx)
    assert failure(res) == STATE and res.published == []


def test_d4_tcp_disabled_accepts_a_nullified_own_tcp_location(sandbox, templates, monkeypatch):
    fx = make(sandbox, templates, tcp=False)
    with stores(fx) as s:
        s["db"].locs.pin(keys=(fx.aid, "tcp"), val=LocationRecord(url=""))
    res = run(fx)
    assert failure(res) is None


def test_d4_an_occupied_port_is_a_listener_mismatch_not_a_success(sandbox, templates, monkeypatch):
    fx = make(sandbox, templates)
    blocker = socket.socket()
    blocker.bind(("127.0.0.1", fx.http))
    blocker.listen(1)
    try:
        res = run(fx)
    finally:
        blocker.close()
    assert failure(res) == STATE and res.published == []
    assert_released(fx)


def test_the_driver_seam_signatures():
    assert list(inspect.signature(nw.prepare).parameters) == ["address", "expected_aid", "stores", "config",
                                                             "passcode", "register", "diagnostic"]
    assert list(inspect.signature(nw.check_ready).parameters) == ["graph", "address", "generation"]
    for fn in (nw.prepare, nw.check_ready):
        params = list(inspect.signature(fn).parameters.values())
        assert params[0].kind is inspect.Parameter.POSITIONAL_OR_KEYWORD
        assert all(p.kind is inspect.Parameter.KEYWORD_ONLY for p in params[1:])


def test_the_owner_adapter_registers_one_closer_per_resource_and_never_the_coordinator(sandbox, templates,
                                                                                       monkeypatch):
    fx = make(sandbox, templates)
    seen = {}
    real_setup = indirecting.setupWitness

    def setup(**kw):
        seen["owner"] = kw["owner"]
        return real_setup(**kw)
    monkeypatch.setattr(indirecting, "setupWitness", setup)
    spies = Spies(monkeypatch)
    res = run(fx)
    assert failure(res) is None
    kinds = [type(r).__name__ for r, _ in spies.graph.owned]
    assert kinds == ["Clienter", "_TrackingServer", "Server", "_TrackingServer"]
    assert getattr(seen["owner"], "__self__", None) is None and seen["owner"].__name__ == "owner"


def test_a_pending_oobi_to_a_refused_loopback_port_fails_the_graph_after_ready_and_drains(sandbox, templates,
                                                                                        monkeypatch):
    """Characterization (hio 0.7.21, reported, not contained here): on a
    refused non-blocking connect hio's TCP client send raises EPIPE, which is
    outside its handled set, so the Clienter's recurrence raises through the
    Doist. The node reports a later failure with null data, drains and
    releases; it never reports success while the graph is broken."""
    fx = make(sandbox, templates, key="pending", pending=True)
    tracker = []
    real = socket.socket.__init__

    def traced(this, *pa, **kw):
        real(this, *pa, **kw)
        tracker.append(this)
    monkeypatch.setattr(socket.socket, "__init__", traced)
    seen = {}
    ready_path = os.path.join(fx.head, "run", "ready.json")

    def sink(ready):
        seen["ready"] = ready
        seen["file"] = json.loads(open(ready_path, "rb").read())    # the ready file was published
    res = run(fx, duration=2.0, ready_name="ready.json", publish=sink)
    assert seen["file"] == seen["ready"]                         # it was ready first
    if sys.platform == "darwin" or failure(res) is not None:     # Darwin raises EPIPE on the refused connect
        assert failure(res) == ("internal", "INTERNAL_ERROR") and res.outcome.value is None
        assert res.outcome.observation.local == "changed"           # stores were opened writable
    obs = res.outcome.observation
    assert obs.network == "complete" and obs.cleanup == "complete"   # listeners were up; all closed
    assert not os.path.exists(ready_path)                        # invalidated after ready
    assert [s for s in tracker if s.fileno() != -1] == []
    assert_released(fx)


def test_an_unrelated_remote_kel_does_not_block_admission(sandbox, templates):
    """W-86/Q3 control (architect #4128): only db.habs is the dedicated-witness
    policy; a remote KEL in db.kels/db.states is not a local habitat."""
    fx = make(sandbox, templates, key="remote", remote=True)
    with stores(fx) as s:
        assert s["db"].states.get(keys=fx.rpre) is not None
        assert [keys for keys, _ in s["db"].habs.getTopItemIter()] == [(fx.aid,)]
    res = run(fx)
    assert failure(res) is None and len(res.published) == 1


def test_an_accepted_extra_local_habitat_is_refused_before_any_writable_open(sandbox, templates, monkeypatch):
    """W-86/Q3 control: the other habitat (the signator's accepted prefix) would
    load cleanly, and it is still refused, readonly, with nothing repaired."""
    fx = make(sandbox, templates)
    with stores(fx) as s:
        assert s["db"].states.get(keys=fx.spre) is not None    # accepted: it would load
        s["db"].habs.pin(keys=fx.spre, val=HabitatRecord(hid=fx.spre, name="other"))
    before = hashes(fx)
    spies = Spies(monkeypatch)
    res = run(fx)
    assert failure(res) == STATE and spies.writable() == [] and res.uses["passcode"] == 0
    assert hashes(fx) == before
    with stores(fx) as s:
        assert s["db"].habs.get(keys=fx.spre) is not None       # no repair


@pytest.mark.parametrize("which", ["signator", "remote"])
def test_an_accepted_extra_habitat_is_refused_wherever_it_sorts(sandbox, templates, monkeypatch, which):
    """The remote prefix sorts after the witness, so no check that looks only
    at the first habs record can pass it; both have accepted key state, so
    the W-80 orphan check does not see them."""
    fx = make(sandbox, templates, key="remote", remote=True)
    key = fx.spre if which == "signator" else fx.rpre
    with stores(fx) as s:
        assert s["db"].states.get(keys=key) is not None
        s["db"].habs.pin(keys=key, val=HabitatRecord(hid=key, name="other"))
        keys = [k for k, _ in s["db"].habs.getTopItemIter()]
    if which == "remote":
        assert keys == [(fx.aid,), (fx.rpre,)]
    spies = Spies(monkeypatch)
    res = run(fx)
    assert failure(res) == STATE and spies.writable() == [] and res.uses["passcode"] == 0
