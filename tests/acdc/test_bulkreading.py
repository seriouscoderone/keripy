# -*- encoding: utf-8 -*-
"""tests.acdc.test_bulkreading module

W-111 (P7 R1b wave 1R): offline V2 ACDC bulk publication reader.

A module-scoped world uses the real issuer path (Regery, Registrar,
stageBulk, finalizeBulk, KEL anchors) once. It captures issuer I's accepted
rows and KEL bytes at pin 1, after U1=(A0,B0) is finalized and U2=(A1) is
staged and anchored, and at pin 2, after U2 is finalized. Each test then
provisions its own publication root R for service P (Baser with the verified
issuer and observer KELs, an empty config, the bulkpolicy. grant and a
RegBaser with the accepted rows and bulkpub. records) and reads it through
keri.acdc.bulkreading. Every store root, alternate root and temp root is
redirected into the test's own tmp_path.
"""

import ast
import contextlib
import gc
import hashlib
import json
import multiprocessing
import os
import subprocess
import sys
import threading
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from keri import Vrsn_2_0
from keri.acdc import Regery, Registrar, acdcmap, regeventing
from keri.acdc import bulkreading as br
from keri.acdc.regbasing import RegBaser
from keri.acdc.registraring import PublishedBatch
from keri.app import openHby
from keri.app.configing import Configer
from keri.core import Counter, Noncer
from keri.core.serdering import SerderKERI
from keri.core.signing import Tiers
from keri.db.dbing import LMDBer

LIBRARY = Path(br.__file__)
CAPTURED = "2026-12-20T00:00:00.000000+00:00"
NAME = "pub"


# ---------------------------------------------------------------- isolation

def redirect(mp, base):
    """Point primary, alternate and temp heads of every store class below base."""
    for klas in (LMDBer, Configer):
        mp.setattr(klas, "HeadDirPath", str(base / "default-head"))
        mp.setattr(klas, "AltHeadDirPath", str(base / "default-alt"))
        mp.setattr(klas, "TempHeadDir", str(base / "default-temp"))
    for sub in ("default-head", "default-alt", "default-temp"):
        (base / sub).mkdir(parents=True, exist_ok=True)


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    redirect(monkeypatch, tmp_path)
    return tmp_path


def fdCount():
    return len(os.listdir("/dev/fd"))


@contextlib.contextmanager
def balance():
    """Every descriptor and thread opened inside is released; collector off."""
    enabled = gc.isenabled()
    gc.collect()
    gc.disable()
    fds, threads = fdCount(), threading.active_count()
    try:
        yield
        assert threading.active_count() == threads, "thread left running"
        assert fdCount() == fds, "descriptor left open"
    finally:
        if enabled:
            gc.enable()


# ---------------------------------------------------------------- the issuer world

def dumpRows(baser):
    """Every named table of a RegBaser as {name: [(key, value), ...]}."""
    rows = {}
    with baser.env.begin() as txn:
        names = [bytes(k).decode() for k, _ in txn.cursor() if bytes(k) != b"__version__"]
    for name in names:
        with baser.env.begin() as txn:
            handle = baser.env.open_db(name.encode(), txn=txn, create=False)
            rows[name] = [(bytes(k), bytes(v)) for k, v in txn.cursor(db=handle)]
    return rows


def anchor(hab, registry, serder):
    seal = dict(i=registry.regk, s=serder.sad["n"], d=serder.said)
    hab.interact(data=[seal], framed=True, gvrsn=Vrsn_2_0)
    assert registry.anchorMsg(serder.said) is True


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    base = tmp_path_factory.mktemp("w111-world")
    with pytest.MonkeyPatch.context() as mp:
        redirect(mp, base)
        with (openHby(name="issuer", version=Vrsn_2_0) as ih,
              openHby(name="observer", version=Vrsn_2_0) as oh,
              openHby(name="outsider", version=Vrsn_2_0) as xh):
            issuer = ih.makeHab(name="issuer", icount=2, isith="2", ncount=2, nsith="2")
            observer = oh.makeHab(name="observer")
            outsider = xh.makeHab(name="outsider")
            rgy = Regery(hby=ih, name=ih.name, temp=True)
            try:
                reg = Registrar(rgy)
                master = reg.makeRegistry("master", issuer.pre)
                rip = rgy.store.event(master.regk)
                anchor(issuer, master, rip)
                A = reg.makeRegistry("A", issuer.pre)
                B = reg.makeRegistry("B", issuer.pre)
                a0, b0 = rgy.store.event(A.regk), rgy.store.event(B.regk)
                u1 = reg.stageBulk(master, [a0, b0], tuid=Noncer(raw=b"w111-tree-uuid-1"))
                issuer.interact(data=[u1.seal])
                reg.finalizeBulk(u1)
                pub1 = reg.publishedBatches(master)[0]
                kel1 = (issuer.kever.sn, issuer.kever.serder.said)

                # U2 is staged and its master update anchored and accepted, not finalized
                acdc = acdcmap(israid=issuer.pre, regid=a0.said, attribute=dict(d="", role="a"),
                               iseaid=observer.pre)
                _, a1 = reg.issue(A, acdc)
                u2 = reg.stageBulk(master, [a1])
                issuer.interact(data=[u2.seal])
                master.processEscrows()
                assert rgy.store.headEvent(master.regk).said == u2.event.said
                assert len(reg.publishedBatches(master)) == 1
                rows1 = dumpRows(rgy.store.baser)
                replay1 = bytes(issuer.replay())

                reg.finalizeBulk(u2)
                pub2 = reg.publishedBatches(master)[1]
                kel2 = (issuer.kever.sn, issuer.kever.serder.said)
                rows2 = dumpRows(rgy.store.baser)
                replay2 = bytes(issuer.replay())

                # A second master of the same issuer, for the swapped-master control
                other = reg.makeRegistry("other", issuer.pre)
                orip = rgy.store.event(other.regk)
                anchor(issuer, other, orip)
                C = reg.makeRegistry("C", issuer.pre)
                c0 = rgy.store.event(C.regk)
                uo = reg.stageBulk(other, [c0], tuid=Noncer(raw=b"w111-tree-uuid-2"))
                issuer.interact(data=[uo.seal])
                reg.finalizeBulk(uo)
                pubOther = reg.publishedBatches(other)[0]
                rowsOther = dumpRows(rgy.store.baser)
                replayOther = bytes(issuer.replay())
            finally:
                rgy.close()
            obsReplay = bytes(observer.replay())
            outReplay = bytes(outsider.replay())
            ipre, opre, xpre = issuer.pre, observer.pre, outsider.pre

    def pin(batch, update, kel):
        return br.Checkpoint(issuer=ipre, masterRipSaid=batch.rip.said, tuid=update.tuid,
                             lastMasterSn=update.event.sn, lastUpdateSaid=update.event.said,
                             mainRoot=update.mainRoot, kelSn=kel[0], kelSaid=kel[1],
                             capturedUtc=CAPTURED)

    return SimpleNamespace(issuer=ipre, observer=opre, outsider=xpre, pub1=pub1, pub2=pub2,
                           pubOther=pubOther, rows1=rows1, rows2=rows2, rowsOther=rowsOther,
                           replay1=replay1, replay2=replay2, replayOther=replayOther,
                           obsReplay=obsReplay, outReplay=outReplay,
                           pin1=pin(pub1, u1, kel1), pin2=pin(pub2, u2, kel2), u1=u1, u2=u2,
                           pinOtherTuid=uo.tuid)


# ---------------------------------------------------------------- provisioning P

def habery(root):
    """Open P's Habery on its own root: keystore, Baser and config under root."""
    cf = Configer(name=NAME, headDirPath=str(root), temp=False, reopen=True)
    return openHby(name=NAME, temp=False, headDirPath=str(root), cf=cf, version=Vrsn_2_0,
                   tier=Tiers.low)


def policyFor(root, aid, world, pin, peers):
    st = os.stat(root)
    return dict(v=1, role="publication", root=str(root), root_dev=st.st_dev, root_ino=st.st_ino,
                name=NAME, base="", alias=NAME, aid=aid, epoch="0123456789abcdef0123456789abcdef",
                issuer=world.issuer, master=pin.masterRipSaid, peers=sorted(peers),
                checkpoint=json.loads(br.encodeCheckpoint(pin)))


def provision(root, world, *, pin, batches, rows, replay, peers=None, policy=None, cf=b"{}",
              records=None, head=None, extraHabs=(), observerKel=True, tables=(),
              rawPolicy=None, transferable=True):
    """Build P's root R offline (fixture only). Returns P's service AID.

    policy may be a callable receiving the default dict and returning the
    stored one; records and head override the bulkpub. rows; tables adds
    raw named tables to the RegBaser as (name, dupsort).
    """
    root.mkdir(parents=True)
    root = Path(os.path.realpath(root))
    with habery(root) as ph:
        hab = ph.makeHab(name=NAME, transferable=transferable)
        for name in extraHabs:
            ph.makeHab(name=name)
        ph.psr.parse(ims=bytearray(replay))
        if observerKel:
            ph.psr.parse(ims=bytearray(world.obsReplay))
        stored = policyFor(root, hab.pre, world, pin, peers or [world.observer])
        if policy is not None:
            stored = policy(stored)
        if stored is not None or rawPolicy is not None:
            raw = json.dumps(stored).encode("utf-8")
            if rawPolicy is not None:
                raw = rawPolicy(stored) if callable(rawPolicy) else rawPolicy
            with ph.db.env.begin(write=True) as txn:
                handle = ph.db.env.open_db(br.POLICY_TABLE, txn=txn)
                txn.put(br.POLICY_KEY, raw, db=handle)
        aid = hab.pre
    (root / "keri" / "cf" / f"{NAME}.json").write_bytes(cf)

    rb = RegBaser(name=NAME, headDirPath=str(root), reopen=False)
    LMDBer.reopen(rb, exact="fresh")           # exactly the tables written below, nothing else
    try:
        with rb.env.begin(write=True) as txn:
            for name, items in rows.items():
                handle = rb.env.open_db(name.encode(), txn=txn)
                for key, value in items:
                    txn.put(key, value, db=handle)
            for name, dupsort in tables:
                rb.env.open_db(name.encode(), txn=txn, dupsort=dupsort)
            if records is not False:
                handle = rb.env.open_db(br.PUBLICATION_TABLE.encode(), txn=txn)
                items = records if records is not None else {
                    br.recordKey(sn): br.encodeRecord(batch) for sn, batch in enumerate(batches, 1)}
                for key, value in items.items():
                    txn.put(key, value, db=handle)
                if head is not False:
                    txn.put(br.HEAD_KEY, head if head is not None else br.encodeCheckpoint(pin), db=handle)
    finally:
        rb.close()
    return aid


def provisioned(tmp_path, world, stage=2, **kwa):
    """P at pin 1 (only U1, U2 staged in the rows) or pin 2 (U1, U2)."""
    root = tmp_path / f"R-{stage}"
    defaults = dict(pin=world.pin1, batches=[world.pub1], rows=world.rows1, replay=world.replay1)
    if stage == 2:
        defaults = dict(pin=world.pin2, batches=[world.pub1, world.pub2], rows=world.rows2,
                        replay=world.replay2)
    defaults.update(kwa)
    provision(root, world, **defaults)
    return Path(os.path.realpath(root))


@contextlib.contextmanager
def opened(root):
    """P's Baser (borrowed) and its PublicationStore."""
    with habery(root) as ph:
        store = br._PublicationStore(name=NAME, headDirPath=str(root)).openExisting()
        try:
            yield ph.db, store
        finally:
            store.close()


def serve(root, pin, cursor=None, budget=None, observer=None, world=None, until=None):
    """Open, verify and page from cursor to the end. Returns the pages."""
    pages = []
    with opened(root) as (db, store):
        pub = br.openPublication(baser=store, db=db, checkpoint=pin)
        auth = br.FixtureAuthority(pub)
        cursor = cursor or br.startCursor(pin)
        while True:
            grant = auth.grant(observer=observer or world.observer, request=pin.lastUpdateSaid,
                               cursor=cursor, expires=4102444800.0)
            result = br.page(publication=pub, grant=grant, cursor=cursor, budget=budget)
            pages.append(result)
            if result.batch is None or (until and len(pages) >= until):
                break
            cursor = result.nextCursor
    return pages


def same(batch, original):
    return (batch.rip.raw == original.rip.raw and batch.event.raw == original.event.raw
            and [c.raw for c in batch.children] == [c.raw for c in original.children]
            and batch.stream == original.stream)


# ---------------------------------------------------------------- Gate R

def test_pin_one_serves_only_the_first_finalized_batch(tmp_path, world):
    """U2 is staged, anchored and accepted in the rows, yet pin 1 serves U1 only."""
    root = provisioned(tmp_path, world, stage=1)
    pages = serve(root, world.pin1, world=world)
    assert len(pages) == 2
    first, terminal = pages
    assert first.priorCursor == br.startCursor(world.pin1)
    assert same(first.batch, world.pub1) and first.done is True
    assert first.nextCursor == br.Cursor(world.pin1.masterRipSaid, world.pin1.tuid, 1,
                                         world.pub1.event.said)
    assert terminal.batch is None and terminal.done is True
    assert terminal.nextCursor == terminal.priorCursor == first.nextCursor


def test_pin_two_serves_both_batches_in_order_and_the_same_bytes_after_restart(tmp_path, world):
    root = provisioned(tmp_path, world, stage=2)
    pages = serve(root, world.pin2, world=world)
    assert [p.done for p in pages] == [False, True, True]
    assert same(pages[0].batch, world.pub1) and same(pages[1].batch, world.pub2)
    assert pages[1].priorCursor == br.Cursor(world.pin2.masterRipSaid, world.pin2.tuid, 1,
                                             world.pub1.event.said)
    assert pages[2].batch is None
    again = serve(root, world.pin2, world=world)
    assert [br.encodeRecord(p.batch) for p in again[:2]] == [br.encodeRecord(p.batch) for p in pages[:2]]
    # From (1, U1) a fresh reader returns U2 then the terminal page
    later = serve(root, world.pin2, cursor=pages[1].priorCursor, world=world)
    assert same(later[0].batch, world.pub2) and later[1].batch is None


def test_pages_verify_at_an_independent_observer(tmp_path, world):
    root = provisioned(tmp_path, world, stage=2)
    pages = serve(root, world.pin2, world=world)
    with openHby(name="verifier", version=Vrsn_2_0) as vh:
        vh.makeHab(name="verifier")
        vh.psr.parse(ims=bytearray(world.replay2))
        state = regeventing.ingestSitBatch(pages[0].batch, db=vh.db)
        state = regeventing.ingestSitBatch(pages[1].batch, db=vh.db, previous=state)
    assert state.mainRoot == world.pin2.mainRoot and state.head.said == world.pin2.lastUpdateSaid


def test_pages_are_detached_from_the_stores(tmp_path, world):
    """A verified publication keeps serving after both stores are closed, and
    each page holds fresh copies."""
    root = provisioned(tmp_path, world, stage=2)
    with opened(root) as (db, store):
        pub = br.openPublication(baser=store, db=db, checkpoint=world.pin2)
    assert store.env is None or not store.opened
    auth = br.FixtureAuthority(pub)
    start = br.startCursor(world.pin2)
    one = br.page(publication=pub, grant=auth.grant(observer=world.observer, request=world.pin2.lastUpdateSaid,
                                                    cursor=start, expires=4102444800.0), cursor=start, budget=None)
    two = br.page(publication=pub, grant=auth.grant(observer=world.observer, request=world.pin2.lastUpdateSaid,
                                                    cursor=start, expires=4102444800.0), cursor=start, budget=None)
    assert same(one.batch, world.pub1) and br.encodeRecord(one.batch) == br.encodeRecord(two.batch)
    assert one.batch.rip is not two.batch.rip and one.batch.event is not two.batch.event
    assert one.done is False


# ---------------------------------------------------------------- helpers for refusals

def reason(call):
    with pytest.raises(br.BulkReadError) as caught:
        call()
    assert str(caught.value) == caught.value.reason          # the message is the code alone
    return caught.value.reason


def refusal(root, pin, budget=None):
    with opened(root) as (db, store):
        return reason(lambda: br.openPublication(baser=store, db=db, checkpoint=pin, budget=budget))


def treeHash(root):
    """Hash every file under root except LMDB lock files."""
    digest = hashlib.sha256()
    for path in sorted(Path(root).rglob("*")):
        rel = path.relative_to(root).as_posix()
        if path.is_file() and path.name != "lock.mdb":
            digest.update(rel.encode() + b"\0" + path.read_bytes() + b"\0")
        elif path.is_dir():
            digest.update(rel.encode() + b"/\0")
    return digest.hexdigest()


def listing(base):
    return sorted(p.relative_to(base).as_posix() for p in Path(base).rglob("*"))


# ---------------------------------------------------------------- Gate A

@pytest.mark.parametrize("role", ["registrar", "registry", "observer", "backer"])
def test_gate_a_hosting_roles_are_refused_before_any_open(tmp_path, world, role):
    """No transport, role token or listener exists for a publication service:
    kli node run refuses the role before touching the provisioned root. After
    the N4 join the registrar is a run role, refused here for its missing
    arguments rather than as an unknown role, still before any open."""
    # P8-CHO N4 (W-137/Q1) and N5 (W-140): registrar and observer are run roles after the joins, so
    # this bare argv (no address, AID or --yes) is refused as usage, still before any open
    code = {"registrar": "INVALID_ARGUMENT", "observer": "INVALID_ARGUMENT"}.get(role, "UNSUPPORTED_CAPABILITY")
    root = provisioned(tmp_path, world, stage=2)
    before = treeHash(root)
    env = dict(os.environ, PYTHONPATH=str(LIBRARY.parents[2]), HOME=str(tmp_path / "home"),
               TMPDIR=str(tmp_path / "tmp"))
    (tmp_path / "home").mkdir()
    (tmp_path / "tmp").mkdir()
    done = subprocess.run([sys.executable, "-P", "-s", "-m", "keri.cli.kli", "node", "run", "--role", role,
                           "--head-dir", str(root), "--name", NAME, "--output", "json"],
                          stdin=subprocess.DEVNULL, capture_output=True, env=env, cwd=tmp_path, timeout=120)
    assert done.returncode == 2 and done.stderr == b""
    envelope = json.loads(done.stdout)
    assert envelope["ok"] is False and envelope["error"]["code"] == code
    assert envelope["error"]["partial_state"]["local"] == "unchanged"
    assert treeHash(root) == before
    assert listing(tmp_path / "home") == [] and listing(tmp_path / "tmp") == []


def test_gate_a_legacy_and_keri_bodies_are_unsupported(world):
    # This tree can no longer build a legacy vcp (SerderKERI refuses the ilk), so
    # the V1 registry inception body is written out as its wire JSON.
    vcp = SimpleNamespace(raw=json.dumps(dict(v="KERI10JSON0000ff_", t="vcp", d="E" + "A" * 43, i=world.issuer,
                                              ii=world.issuer, s="0", c=["NB"], bt="0", b=[], n="0AAA"),
                                         separators=(",", ":")).encode())
    for victim in ("rip", "event", "child"):
        batch = world.pub1
        if victim == "rip":
            batch = PublishedBatch(vcp, batch.event, batch.children, batch.stream)
        elif victim == "event":
            batch = PublishedBatch(batch.rip, vcp, batch.children, batch.stream)
        else:
            batch = PublishedBatch(batch.rip, batch.event, (vcp,) + batch.children[1:], batch.stream)
        assert reason(lambda: br.decodeRecord(br.encodeRecord(batch))) == "unsupported"
    # A V2 registry body of the wrong kind is unsupported too: a bup where a rip belongs
    swapped = PublishedBatch(world.pub1.event, world.pub1.event, world.pub1.children, world.pub1.stream)
    assert reason(lambda: br.decodeRecord(br.encodeRecord(swapped))) == "unsupported"


def test_gate_a_the_reader_holds_no_transport_cli_or_key_imports():
    tree = ast.parse(LIBRARY.read_text())
    modules = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            modules.add(("." * node.level) + (node.module or ""))
            if node.module == "registraring":
                assert [alias.name for alias in node.names] == ["PublishedBatch"]
    assert modules == {"json", "os", "re", "stat", "struct", "threading", "time", "dataclasses", "datetime",
                       "types", "lmdb", "..core", "..db.basing", "..db.dbing", "..kering", ".", ".regbasing",
                       ".registraring"}
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    names |= {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
    forbidden = {"socket", "http", "falcon", "keeping", "habbing", "signing", "Keeper", "Manager", "Signer",
                 "Salter", "Regery", "RegistryStore", "Registrar", "Suber", "input", "getpass", "print",
                 "sign", "put", "pin", "rem", "delete", "drop", "ks", "mgr", "hab", "hby"}
    assert names & forbidden == set(), names & forbidden


# ---------------------------------------------------------------- the exact store

def test_store_is_opened_read_only_and_never_written(tmp_path, world):
    """Every data file is 0400 during open, replay and paging; bytes do not move."""
    root = provisioned(tmp_path, world, stage=2)
    reg = root / "keri" / "acdc" / "reg" / NAME
    files = [reg / "data.mdb"]
    before = treeHash(reg)
    for f in files:
        os.chmod(f, 0o400)
    try:
        pages = serve(root, world.pin2, world=world)
    finally:
        for f in files:
            os.chmod(f, 0o600)
    assert len(pages) == 3 and treeHash(reg) == before
    with opened(root) as (db, store):
        with store.env.begin() as txn:
            for name, handle in store.handles.items():
                assert handle.flags(txn)["dupsort"] is False, name
        assert set(store.handles) == set(br.STORE_TABLES) | {br.PUBLICATION_TABLE}
        assert store.readonly is True
        assert reason(lambda: store.reopen()) == "store-invalid"
        assert reason(lambda: store.openExisting()) == "store-invalid"


def test_store_refuses_a_missing_target_without_any_fallback(tmp_path):
    root = tmp_path / "empty"
    root.mkdir()
    before = listing(tmp_path)
    with balance():
        store = br._PublicationStore(name=NAME, headDirPath=str(root))
        assert reason(store.openExisting) == "store-invalid"
        assert not store.opened and store.env is None
    assert listing(tmp_path) == before


@pytest.mark.parametrize("change, code", [
    (dict(tables=(("bulkmirror.", False),)), "store-role"),
    (dict(records=False), "store-role"),
    (dict(tables=(("extra.", False),)), "store-handles"),
    (dict(tables=(("dups.", True),)), "store-handles"),
])
def test_store_refuses_the_wrong_tables(tmp_path, world, change, code):
    root = provisioned(tmp_path, world, stage=1, **change)
    with balance():
        store = br._PublicationStore(name=NAME, headDirPath=str(root))
        assert reason(store.openExisting) == code
        assert not store.opened and not store.handles


def test_store_refuses_a_missing_or_flagged_fixed_handle(tmp_path, world):
    rows = {name: items for name, items in world.rows1.items() if name != "sits."}
    root = provisioned(tmp_path, world, stage=1, rows=rows)
    assert reason(br._PublicationStore(name=NAME, headDirPath=str(root)).openExisting) == "store-handles"
    rows = dict(world.rows1)
    flagged = tmp_path / "flagged"
    rows.pop("heds.")
    provision(flagged, world, pin=world.pin1, batches=[world.pub1], rows=rows, replay=world.replay1,
              tables=(("heds.", True),))
    flagged = Path(os.path.realpath(flagged))
    assert reason(br._PublicationStore(name=NAME, headDirPath=str(flagged)).openExisting) == "store-handles"


def test_failed_open_and_failed_close_leak_nothing(tmp_path, world, monkeypatch):
    """Held tracebacks, a disabled cyclic collector and a close that raises
    still release every descriptor; the original refusal is what surfaces."""
    root = provisioned(tmp_path, world, stage=1, tables=(("bulkmirror.", False),))
    with balance():
        store = br._PublicationStore(name=NAME, headDirPath=str(root))
        with pytest.raises(br.BulkReadError) as held:
            store.openExisting()
        assert held.value.reason == "store-role" and held.tb is not None
        del store
    real = LMDBer.close

    def failing(self, clear=False):
        raise RuntimeError("close failed")

    monkeypatch.setattr(LMDBer, "close", failing)
    with balance():
        store = br._PublicationStore(name=NAME, headDirPath=str(root))
        with pytest.raises(br.BulkReadError) as held:
            store.openExisting()
        assert held.value.reason == "store-role" and store.env is None and not store.opened
        del store
    monkeypatch.setattr(LMDBer, "close", real)


def test_a_full_serve_balances_descriptors_and_threads(tmp_path, world):
    root = provisioned(tmp_path, world, stage=2)
    serve(root, world.pin2, world=world)                       # warm imports and caches
    with balance():
        pages = serve(root, world.pin2, world=world)
        assert len(pages) == 3
        del pages


# ---------------------------------------------------------------- policy

def drop(field):
    def change(policy):
        policy.pop(field)
        return policy
    return change


def put(**fields_):
    def change(policy):
        policy.update(fields_)
        return policy
    return change


@pytest.mark.parametrize("change, code", [
    (lambda p: None, "policy-absent"),
    (drop("epoch"), "policy-invalid"),
    (put(extra=1), "policy-invalid"),
    (put(v=2), "policy-invalid"),
    (put(v=True), "policy-invalid"),
    (put(role="mirror"), "policy-invalid"),
    (put(epoch="0123456789ABCDEF0123456789ABCDEF"), "policy-invalid"),
    (put(epoch="0123"), "policy-invalid"),
    (put(peers=[]), "policy-invalid"),
    (put(root_ino=-1), "policy-invalid"),
    (put(root="/elsewhere"), "policy-mismatch"),
    (lambda p: dict(p, root_ino=p["root_ino"] + 1), "policy-mismatch"),
    (lambda p: dict(p, root_dev=p["root_dev"] + 1), "policy-mismatch"),
    (put(name="other"), "policy-mismatch"),
    (put(base="other"), "policy-mismatch"),
    (put(alias="other"), "policy-mismatch"),
])
def test_policy_is_closed_and_bound_to_the_actual_root(tmp_path, world, change, code):
    root = provisioned(tmp_path, world, stage=1, policy=change)
    assert refusal(root, world.pin1) == code


def test_policy_binds_identity_issuer_master_peers_and_pin(tmp_path, world):
    cases = [
        (put(aid=world.observer), "policy-mismatch"),              # a peer, not the local identity
        (put(aid=world.outsider), "policy-mismatch"),              # nobody's identity here
        (put(issuer=world.observer), "policy-mismatch"),
        (put(master=world.pub2.event.said), "policy-mismatch"),
        (lambda p: dict(p, peers=sorted([world.observer, world.issuer])), "policy-mismatch"),
        (lambda p: dict(p, peers=[world.observer, world.observer]), "policy-invalid"),
        (lambda p: dict(p, peers=sorted([world.observer, world.outsider], reverse=True)), "policy-invalid"),
        (lambda p: dict(p, checkpoint=json.loads(br.encodeCheckpoint(replace(world.pin1,
                                                 capturedUtc="2026-12-20T00:00:01.000000+00:00")))),
         "policy-mismatch"),
    ]
    for index, (change, code) in enumerate(cases):
        root = tmp_path / f"case-{index}"
        provision(root, world, pin=world.pin1, batches=[world.pub1], rows=world.rows1, replay=world.replay1,
                  policy=change)
        assert refusal(Path(os.path.realpath(root)), world.pin1) == code, index


def test_policy_needs_exactly_one_identity_and_every_kel(tmp_path, world):
    root = provisioned(tmp_path, world, stage=1, extraHabs=("second",))
    assert refusal(root, world.pin1) == "policy-mismatch"
    lone = tmp_path / "lone"
    provision(lone, world, pin=world.pin1, batches=[world.pub1], rows=world.rows1, replay=world.replay1,
              observerKel=False)
    assert refusal(Path(os.path.realpath(lone)), world.pin1) == "kel-missing"


def duplicated(policy):
    """The default policy with one field repeated, same value: still refused."""
    return json.dumps(policy).encode("utf-8")[:-1] + b', "role": "publication"}'


@pytest.mark.parametrize("raw", [duplicated, b'{"v":1,"v":1}', b"\xff\xfe", b"[]", b'{"a":' * 40 + b"1" + b"}" * 40])
def test_policy_raw_must_be_strict_json(tmp_path, world, raw):
    root = provisioned(tmp_path, world, stage=1, rawPolicy=raw)
    assert refusal(root, world.pin1) == "policy-invalid"


@pytest.mark.parametrize("cf", [b'{"x":1}', b"", b"[]", b"{" + b" " * 80 + b"}"])
def test_service_configuration_must_be_empty(tmp_path, world, cf):
    root = provisioned(tmp_path, world, stage=1, cf=cf)
    assert refusal(root, world.pin1) == "config-invalid"


# ---------------------------------------------------------------- checkpoint

def test_checkpoint_codec_and_validation(world):
    raw = br.encodeCheckpoint(world.pin2)
    assert br.decodeCheckpoint(raw) == world.pin2 and b" " not in raw
    assert json.loads(raw) == [getattr(world.pin2, name) for name in br.CHECKPOINT_FIELDS]
    bad = [
        replace(world.pin2, lastMasterSn=0), replace(world.pin2, lastMasterSn=True),
        replace(world.pin2, kelSn=-1), replace(world.pin2, issuer="not-qb64"),
        replace(world.pin2, mainRoot=world.pin2.mainRoot[:-1]), replace(world.pin2, tuid=7),
        replace(world.pin2, capturedUtc="2026-12-25T00:00:00"),
        replace(world.pin2, capturedUtc="2026-12-25T01:00:00.000000+01:00"),
    ]
    for checkpoint in bad:
        assert reason(lambda: br.encodeCheckpoint(checkpoint)) == "checkpoint-invalid"
    assert reason(lambda: br.encodeCheckpoint(tuple(world.pin2.__dict__.values()))) == "checkpoint-invalid"
    for raw_ in (raw + b" ", json.dumps(json.loads(raw), indent=1).encode(), raw.replace(b"[", b"[1,", 1),
                 b"\xff", b"{}"):
        assert reason(lambda: br.decodeCheckpoint(raw_)) == "checkpoint-invalid"
    assert br.startCursor(world.pin2) == br.Cursor(world.pin2.masterRipSaid, world.pin2.tuid, 0,
                                                   world.pin2.masterRipSaid)


def test_stale_substituted_and_extending_pins_are_refused(tmp_path, world):
    root = provisioned(tmp_path, world, stage=2)
    assert refusal(root, world.pin1) == "checkpoint-rollback"
    other = replace(world.pin2, capturedUtc="2026-12-20T00:00:01.000000+00:00")
    assert refusal(root, other) == "checkpoint-substituted"
    assert refusal(root, replace(world.pin2, lastMasterSn=3)) == "checkpoint-ahead"


# ---------------------------------------------------------------- Gate R-

def kelSaid(db, pre, sn):
    dig = db.kels.getLast(keys=pre, on=sn)
    return db.evts.get(keys=(pre, dig)).said


def tampered(world, sn, batch):
    return {br.recordKey(1): br.encodeRecord(world.pub1), br.recordKey(2): br.encodeRecord(world.pub2),
            br.recordKey(sn): br.encodeRecord(batch)}


def test_r_minus_missing_extra_and_unknown_records(tmp_path, world):
    cases = [
        (2, dict(records={br.recordKey(2): br.encodeRecord(world.pub2)}), world.pin2, "record-missing"),
        (1, dict(records={br.recordKey(1): br.encodeRecord(world.pub1),
                          br.recordKey(2): br.encodeRecord(world.pub2)}), world.pin1, "record-extra"),
        (1, dict(records={br.recordKey(1): br.encodeRecord(world.pub1), b"x": b"1"}), world.pin1,
         "record-extra"),
        (1, dict(records={br.recordKey(1): br.encodeRecord(world.pub1), b"b:" + b"0" * 16: b"1"}), world.pin1,
         "record-invalid"),
        (1, dict(records={br.recordKey(1): br.encodeRecord(world.pub1), b"b:000000000000000A": b"1"}),
         world.pin1, "record-extra"),
        (1, dict(head=False), world.pin1, "record-missing"),
        (1, dict(records={br.recordKey(1): br.encodeRecord(world.pub1)[:-1]}), world.pin1, "record-invalid"),
    ]
    for index, (stage, change, pin, code) in enumerate(cases):
        root = provisioned(tmp_path / f"c{index}", world, stage=stage, **change)
        assert refusal(root, pin) == code, index


def test_r_minus_tampered_batches_never_open(tmp_path, world):
    p1 = world.pub1
    child = bytearray(br.encodeRecord(PublishedBatch(p1.rip, p1.event, p1.children[:1], p1.stream)))
    truncated = bytearray(br.encodeRecord(p1))
    raw = p1.children[1].raw
    at = truncated.index(raw)
    truncated[at - 4:at + len(raw)] = len(raw[:-12]).to_bytes(4, "big") + raw[:-12]
    cases = [
        ("disclosure deleted", {br.recordKey(1): bytes(child)}, world.rows1, "batch-invalid"),
        ("child truncated", {br.recordKey(1): bytes(truncated)}, world.rows1, "record-invalid"),
        ("master swapped", {br.recordKey(1): br.encodeRecord(world.pubOther)}, world.rowsOther,
         "record-mismatch"),
        ("children reordered", {br.recordKey(1): br.encodeRecord(PublishedBatch(
            p1.rip, p1.event, p1.children[::-1], p1.stream))}, world.rows1, "batch-invalid"),
        ("stream swapped", {br.recordKey(1): br.encodeRecord(PublishedBatch(
            p1.rip, p1.event, p1.children, world.pub2.stream))}, world.rows1, "batch-invalid"),
    ]
    for index, (label, records, rows, code) in enumerate(cases):
        root = provisioned(tmp_path / f"t{index}", world, stage=1, records=records, rows=rows)
        assert refusal(root, world.pin1) == code, label


def test_r_minus_local_history_must_match(tmp_path, world):
    def edit(table, key, value):
        rows = {name: list(items) for name, items in world.rows1.items()}
        rows[table] = [(k, value if k == key else v) for k, v in rows[table] if value is not None or k != key]
        return rows

    from keri.core import Number

    p1 = world.pub1
    master = p1.rip.said.encode()
    child = p1.children[0]
    ancs = dict(world.rows1["ancs."])[master]
    number = Number(qb64b=bytearray(ancs[:-44]))
    cases = [
        ("child body", edit("evts.", child.said.encode(), p1.children[1].raw)),
        ("child body missing", edit("evts.", child.said.encode(), None)),
        ("child position", edit("tels.", b"%s.%032x" % (child.said.encode(), 0), None)),
        ("update position", edit("tels.", b"%s.%032x" % (master, 1), world.pub2.event.said.encode())),
        ("master anchor", edit("ancs.", master, ancs[:-44] + p1.event.said.encode())),
        ("master anchor sn", edit("ancs.", master, Number(num=number.num + 1).qb64b + ancs[-44:])),
        ("master anchor missing", edit("ancs.", master, None)),
    ]
    for index, (label, rows) in enumerate(cases):
        root = provisioned(tmp_path / f"h{index}", world, stage=1, rows=rows)
        assert refusal(root, world.pin1) == "record-mismatch", label


def test_r_minus_kel_pin_and_frontier(tmp_path, world):
    root = provisioned(tmp_path / "probe", world, stage=2)
    with opened(root) as (db, store):
        sn2, _ = regeventing.vetAnchor(world.pub2.event, db=db, issuer=world.issuer)
        early = kelSaid(db, world.issuer, sn2 - 1)
        last = db.kevers[world.issuer].sn
    cases = [
        (replace(world.pin2, kelSn=sn2 - 1, kelSaid=early), "anchor-beyond-kel"),
        (replace(world.pin2, kelSaid=world.pin2.mainRoot), "kel-mismatch"),
        (replace(world.pin2, kelSn=last + 1), "kel-mismatch"),
        (replace(world.pin2, tuid=Noncer(raw=b"w111-forged-tuid").qb64), "checkpoint-mismatch"),
        (replace(world.pin2, mainRoot=world.pin1.mainRoot), "checkpoint-mismatch"),
        (replace(world.pin2, lastUpdateSaid=world.pub1.event.said), "checkpoint-mismatch"),
    ]
    for index, (pin, code) in enumerate(cases):
        root = provisioned(tmp_path / f"k{index}", world, stage=2, pin=pin)
        assert refusal(root, pin) == code, index


def opener(tmp_path, world, stage=2, **kwa):
    root = provisioned(tmp_path, world, stage=stage, **kwa)
    stack = contextlib.ExitStack()
    db, store = stack.enter_context(opened(root))
    pin = world.pin2 if stage == 2 else world.pin1
    pub = br.openPublication(baser=store, db=db, checkpoint=pin)
    stack.close()
    return pub, br.FixtureAuthority(pub), pin


def test_r_minus_grants_are_private_one_use_and_exact(tmp_path, world):
    pub, auth, pin = opener(tmp_path, world)
    start = br.startCursor(pin)

    def ask(grant, cursor=start, budget=None):
        return br.page(publication=pub, grant=grant, cursor=cursor, budget=budget)

    def issue(**kwa):
        args = dict(observer=world.observer, request=pin.lastUpdateSaid, cursor=start, expires=4102444800.0)
        args.update(kwa)
        return auth.grant(**args)

    good = issue()
    assert ask(good).batch is not None
    assert reason(lambda: ask(good)) == "unauthorized"                  # consumed
    assert reason(lambda: ask(issue(approved=False))) == "unauthorized"  # pending
    assert reason(lambda: ask(issue(approved=1))) == "unauthorized"
    assert reason(lambda: ask(issue(cursor=br.Cursor(pin.masterRipSaid, pin.tuid, 1,
                                                     world.pub1.event.said)))) == "unauthorized"
    assert reason(lambda: ask(issue(request="nope"))) == "unauthorized"
    clock = SimpleNamespace(now=100.0)
    expiring = issue(expires=100.0)
    assert reason(lambda: ask(expiring, budget=br.Budget(clock=lambda: clock.now))) == "unauthorized"
    stale = issue(expires=100.0, cursor="garbage")                      # authorization precedes the cursor
    assert reason(lambda: ask(stale, cursor="garbage", budget=br.Budget(clock=lambda: clock.now))) \
        == "unauthorized"
    assert ask(issue(expires=100.5), budget=br.Budget(clock=lambda: clock.now)).batch is not None
    for forged in (True, None, object(), replace(issue(), observer=world.observer), "grant"):
        assert reason(lambda: ask(forged)) == "unauthorized"
    other, otherAuth, _ = opener(tmp_path / "second", world)
    foreign = otherAuth.grant(observer=world.observer, request=pin.lastUpdateSaid, cursor=start,
                              expires=4102444800.0)
    assert reason(lambda: ask(foreign)) == "unauthorized"
    assert reason(lambda: br.FixtureAuthority(pub)) == "unauthorized"   # one authority per publication
    auth.revoke(world.observer)
    assert reason(lambda: ask(issue())) == "unauthorized"


def test_r_minus_outsiders_learn_nothing_about_existence(tmp_path, world):
    pub, auth, pin = opener(tmp_path, world)
    start = br.startCursor(pin)
    answers = []
    for cursor in (start, br.Cursor(pin.masterRipSaid, pin.tuid, 7, pin.masterRipSaid),
                   br.Cursor("E" + "A" * 43, pin.tuid, 0, "E" + "A" * 43), "garbage"):
        grant = auth.grant(observer=world.outsider, request=pin.lastUpdateSaid, cursor=cursor,
                           expires=4102444800.0)
        with pytest.raises(br.BulkReadError) as caught:
            br.page(publication=pub, grant=grant, cursor=cursor, budget=None)
        answers.append((type(caught.value), str(caught.value), caught.value.args))
    assert len(set(answers)) == 1 and answers[0][1] == "unauthorized"
    # The enrolled observer gets cursor-invalid for the same cursors, after authorization only
    for cursor in (br.Cursor(pin.masterRipSaid, pin.tuid, 7, pin.masterRipSaid),
                   br.Cursor("E" + "A" * 43, pin.tuid, 0, "E" + "A" * 43),
                   br.Cursor(pin.masterRipSaid, world.pinOtherTuid, 0, pin.masterRipSaid),
                   br.Cursor(pin.masterRipSaid, pin.tuid, 1, world.pub2.event.said),
                   br.Cursor(pin.masterRipSaid, pin.tuid, True, world.pub1.event.said),
                   br.Cursor(pin.masterRipSaid, pin.tuid, -1, pin.masterRipSaid), "garbage"):
        grant = auth.grant(observer=world.observer, request=pin.lastUpdateSaid, cursor=cursor,
                           expires=4102444800.0)
        assert reason(lambda: br.page(publication=pub, grant=grant, cursor=cursor, budget=None)) == "cursor-invalid"


def test_r_minus_revocation_during_a_read_returns_no_bytes(tmp_path, world):
    pub, auth, pin = opener(tmp_path, world)
    start = br.startCursor(pin)
    calls = []

    def monotonic():
        calls.append(1)
        if len(calls) == 3:                    # after admission, before output
            auth.revoke(world.observer)
        return 0.0

    grant = auth.grant(observer=world.observer, request=pin.lastUpdateSaid, cursor=start, expires=4102444800.0)
    result = []
    with pytest.raises(br.BulkReadError) as caught:
        result.append(br.page(publication=pub, grant=grant, cursor=start, budget=br.Budget(monotonic=monotonic)))
    assert caught.value.reason == "unauthorized" and result == [] and len(calls) >= 3
    # The terminal page is rechecked too
    pub, auth, pin = opener(tmp_path / "t", world, stage=1)
    end = br.Cursor(pin.masterRipSaid, pin.tuid, 1, world.pub1.event.said)
    calls.clear()
    grant = auth.grant(observer=world.observer, request=pin.lastUpdateSaid, cursor=end, expires=4102444800.0)
    assert reason(lambda: br.page(publication=pub, grant=grant, cursor=end,
                                  budget=br.Budget(monotonic=monotonic))) == "unauthorized"


def test_r_minus_closed_publication_and_no_shorter_success(tmp_path, world):
    pub, auth, pin = opener(tmp_path, world)
    start = br.startCursor(pin)
    first = br.page(publication=pub, grant=auth.grant(observer=world.observer, request=pin.lastUpdateSaid,
                                                      cursor=start, expires=4102444800.0), cursor=start, budget=None)
    assert first.done is False and first.nextCursor.afterMasterSn == 1   # never done short of the pin
    pub.close()
    grant = auth.grant(observer=world.observer, request=pin.lastUpdateSaid, cursor=first.nextCursor,
                       expires=4102444800.0)
    assert reason(lambda: br.page(publication=pub, grant=grant, cursor=first.nextCursor, budget=None)) == "closed"
    assert reason(lambda: br.page(publication=object(), grant=grant, cursor=start, budget=None)) == "store-invalid"


def test_r_minus_no_issuer_call_or_key_access(tmp_path, world, monkeypatch):
    """With key, keystore and issuer entry points rigged to fail, verification
    and paging still succeed: none of them is reached."""
    from keri.acdc import registraring
    from keri.app import keeping
    from keri.core import signing

    root = provisioned(tmp_path, world, stage=2)

    def trap(*args, **kwa):
        raise AssertionError("forbidden call")

    with habery(root) as ph:
        store = br._PublicationStore(name=NAME, headDirPath=str(root)).openExisting()
        ph.ks.close()
        for target, name in [(signing.Signer, "__init__"), (signing.Signer, "sign"), (signing.Salter, "signer"),
                             (keeping.Manager, "sign"), (keeping.Manager, "__init__"),
                             (keeping.Keeper, "reopen"), (registraring.Registrar, "__init__"),
                             (registraring.Registrar, "finalizeBulk"), (registraring.Registrar, "stageBulk")]:
            monkeypatch.setattr(target, name, trap)
        try:
            pub = br.openPublication(baser=store, db=ph.db, checkpoint=world.pin2)
            auth = br.FixtureAuthority(pub)
            cursor, pages = br.startCursor(world.pin2), []
            while True:
                grant = auth.grant(observer=world.observer, request=world.pin2.lastUpdateSaid, cursor=cursor,
                                   expires=4102444800.0)
                pages.append(br.page(publication=pub, grant=grant, cursor=cursor, budget=None))
                if pages[-1].batch is None:
                    break
                cursor = pages[-1].nextCursor
        finally:
            store.close()
            monkeypatch.undo()
    assert len(pages) == 3


# ---------------------------------------------------------------- codec

def test_codec_round_trip_and_strictness(world):
    raw = br.encodeRecord(world.pub1)
    assert raw[0] == 1 and int.from_bytes(raw[1:5], "big") == 2
    assert same(br.decodeRecord(raw), world.pub1)
    assert br.recordKey(1) == b"b:0000000000000001" and br.recordKey(255) == b"b:00000000000000ff"
    for sn in (0, -1, True, 1 << 64, "1"):
        assert reason(lambda: br.recordKey(sn)) == "record-invalid"
    bad = [
        b"", b"\x01", bytes([2]) + raw[1:], raw[:1] + (0).to_bytes(4, "big") + raw[5:],
        raw + b"\x00", raw[:-1], raw[:1] + (3).to_bytes(4, "big") + raw[5:],
        raw[:1] + (1).to_bytes(4, "big") + raw[5:],
    ]
    for item in bad:
        assert reason(lambda: br.decodeRecord(item)) == "record-invalid", item[:8]
    assert reason(lambda: br.decodeRecord("text")) == "record-invalid"
    garbled = PublishedBatch(world.pub1.rip, world.pub1.event, world.pub1.children, world.pub1.stream)
    body = bytearray(br.encodeRecord(garbled))
    at = body.index(world.pub1.rip.raw)
    body[at] = ord("x")                                            # not a body at all: invalid, not unsupported
    assert reason(lambda: br.decodeRecord(bytes(body))) == "record-invalid"
    assert reason(lambda: br.encodeRecord(replace(world.pub1, children=list(world.pub1.children)))) \
        == "record-invalid"
    assert reason(lambda: br.encodeRecord(world.pin1)) == "record-invalid"


def frame(count, sizes, fill=b""):
    out = bytearray([1]) + count.to_bytes(4, "big")
    for size in sizes:
        out += size.to_bytes(4, "big")
    return bytes(out + fill)


def test_default_codec_caps_at_limit_and_limit_plus_one():
    """Size and count gates fire on declared lengths, before any body is read."""
    L = br.LIMITS
    assert reason(lambda: br.decodeRecord(frame(L["children"] + 1, []))) == "over-budget"
    assert reason(lambda: br.decodeRecord(frame(L["children"], []))) == "record-invalid"
    assert reason(lambda: br.decodeRecord(frame(1, [L["event_bytes"] + 1]))) == "over-budget"
    assert reason(lambda: br.decodeRecord(frame(1, [L["event_bytes"]]))) == "record-invalid"
    assert reason(lambda: br.decodeRecord(frame(1, [0, 0, 0, L["stream_bytes"] + 1]))) == "over-budget"
    assert reason(lambda: br.decodeRecord(frame(1, [0, 0, 0, L["stream_bytes"]]))) == "record-invalid"
    assert reason(lambda: br.decodeRecord(b"\x02" * (L["page_bytes"] + 1))) == "over-budget"
    assert reason(lambda: br.decodeRecord(b"\x02" * L["page_bytes"])) == "record-invalid"


# ---------------------------------------------------------------- bounds

def test_budgets_may_lower_but_never_raise_a_cap():
    for name, cap in br.LIMITS.items():
        over = cap + (1 if isinstance(cap, int) else 0.5)
        for value in (over, 0, -1, True, "1", None):
            assert reason(lambda: br.decodeRecord(b"", budget=br.Budget(**{name: value}))) == "over-budget", name
        assert reason(lambda: br.decodeRecord(b"", budget=br.Budget(**{name: cap}))) == "record-invalid"
    for bad in (dict(clock=None), dict(monotonic=1), dict(cancelled=True)):
        assert reason(lambda: br.decodeRecord(b"", budget=br.Budget(**bad))) == "over-budget"
    assert reason(lambda: br.decodeRecord(b"", budget=SimpleNamespace(**br.LIMITS))) == "over-budget"


def depth(value):
    if isinstance(value, dict):
        return 1 + max((depth(v) for v in value.values()), default=0)
    if isinstance(value, list):
        return 1 + max((depth(v) for v in value), default=0)
    return 1


@pytest.fixture(scope="module")
def measured(world, tmp_path_factory):
    """Exact sizes of the pin 2 publication, for limit and limit-1 budgets."""
    base = tmp_path_factory.mktemp("w111-measure")
    with pytest.MonkeyPatch.context() as mp:
        redirect(mp, base)
        root = provisioned(base, world, stage=2)
        with opened(root) as (db, store):
            kever = db.kevers[world.issuer]
            kel = [db.evts.get(keys=(world.issuer, db.kels.getLast(keys=world.issuer, on=sn)))
                   for sn in range(kever.sn + 1)]
            with db.env.begin() as txn:
                policy = bytes(txn.get(br.POLICY_KEY, db=db.env.open_db(br.POLICY_TABLE, txn=txn, create=False)))
            with store.env.begin() as txn:
                rows = [(bytes(k), bytes(v)) for k, v in txn.cursor(db=store.handles[br.PUBLICATION_TABLE])]
    batches = [world.pub1, world.pub2]
    serders = [s for b in batches for s in (b.rip, b.event, *b.children)]
    records = [v for k, v in rows if k != br.HEAD_KEY]
    return dict(
        root=root, updates=2, leaves=sum(len(b.children) for b in batches),
        children=max(len(b.children) for b in batches),
        event_bytes=max(len(s.raw) for s in serders), stream_bytes=max(len(b.stream) for b in batches),
        page_bytes=max(len(v) for v in records), kel_events=len(kel),
        kel_event_bytes=max(len(e.raw) for e in kel), signatures=2,
        nesting=max(max(depth(s.sad) for s in serders), depth(json.loads(policy))),
        table_bytes=sum(len(k) + len(v) for k, v in rows), memory_bytes=sum(len(v) for v in records),
        policy_bytes=len(policy), policyDepth=depth(json.loads(policy)))


def registryCount(world, tmp_path):
    with openHby(name="count", version=Vrsn_2_0) as vh:
        vh.makeHab(name="count")
        vh.psr.parse(ims=bytearray(world.replay2))
        state = regeventing.ingestSitBatch(world.pub1, db=vh.db)
        state = regeventing.ingestSitBatch(world.pub2, db=vh.db, previous=state)
    return len(state.registries)


@pytest.mark.parametrize("cap", ["updates", "leaves", "children", "event_bytes", "stream_bytes", "page_bytes",
                                 "kel_events", "kel_event_bytes", "signatures", "nesting", "table_bytes",
                                 "memory_bytes", "policy_bytes", "registries"])
def test_every_publication_cap_at_limit_and_limit_minus_one(world, measured, cap, tmp_path):
    root = measured["root"]
    limit = registryCount(world, tmp_path) if cap == "registries" else measured[cap]
    pages = serve(root, world.pin2, budget=br.Budget(**{cap: limit}), world=world)
    with opened(root) as (db, store):
        pub = br.openPublication(baser=store, db=db, checkpoint=world.pin2, budget=br.Budget(**{cap: limit}))
    assert len(pages) == 3 and pub.checkpoint == world.pin2
    expected = "over-budget"
    if cap == "policy_bytes" or (cap == "nesting" and measured["policyDepth"] >= limit):
        expected = "policy-invalid"
    assert refusal(root, world.pin2, budget=br.Budget(**{cap: limit - 1})) == expected


def test_peer_and_witness_caps(tmp_path, world, monkeypatch):
    root = provisioned(tmp_path / "peers", world, stage=1, peers=[world.observer, world.outsider],
                       replay=world.replay1 + world.outReplay)
    with opened(root) as (db, store):
        assert br.openPublication(baser=store, db=db, checkpoint=world.pin1, budget=br.Budget(peers=2))
        assert reason(lambda: br.openPublication(baser=store, db=db, checkpoint=world.pin1,
                                                 budget=br.Budget(peers=1))) == "policy-invalid"
        kever = db.kevers[world.issuer]
        monkeypatch.setattr(kever, "wits", ["B" + "A" * 43, "B" + "B" * 43])     # in memory only
        assert br.openPublication(baser=store, db=db, checkpoint=world.pin1, budget=br.Budget(witnesses=2))
        assert reason(lambda: br.openPublication(baser=store, db=db, checkpoint=world.pin1,
                                                 budget=br.Budget(witnesses=1))) == "over-budget"


def test_default_update_cap_at_limit_and_limit_plus_one(tmp_path, world):
    root = provisioned(tmp_path, world, stage=2)
    assert refusal(root, replace(world.pin2, lastMasterSn=br.LIMITS["updates"] + 1)) == "over-budget"
    assert refusal(root, replace(world.pin2, lastMasterSn=br.LIMITS["updates"])) == "checkpoint-ahead"


def test_concurrent_reads_are_bounded_per_service_and_per_peer(tmp_path, world):
    root = provisioned(tmp_path, world, stage=2, peers=[world.observer, world.outsider],
                       replay=world.replay2 + world.outReplay)
    with opened(root) as (db, store):
        pub = br.openPublication(baser=store, db=db, checkpoint=world.pin2)
    auth = br.FixtureAuthority(pub)
    start = br.startCursor(world.pin2)
    seen = {}

    def nested(observer, reads):
        calls = []

        def monotonic():
            calls.append(1)
            if len(calls) == 2 and observer not in seen:          # after the outer admission
                seen[observer] = "running"
                grant = auth.grant(observer=observer, request=world.pin2.lastUpdateSaid, cursor=start,
                                   expires=4102444800.0)
                try:
                    seen[observer] = br.page(publication=pub, grant=grant, cursor=start,
                                             budget=br.Budget(reads=reads)).batch is not None
                except br.BulkReadError as ex:
                    seen[observer] = ex.reason
            return 0.0
        return monotonic

    for other, reads, expect in ((world.outsider, 1, "busy"), (world.outsider, 2, True),
                                 (world.observer, 2, "busy")):
        seen.clear()
        grant = auth.grant(observer=world.observer, request=world.pin2.lastUpdateSaid, cursor=start,
                           expires=4102444800.0)
        result = br.page(publication=pub, grant=grant, cursor=start,
                         budget=br.Budget(monotonic=nested(other, reads), reads=reads))
        assert result.batch is not None and seen[other] == expect, (other, reads)
    assert pub._reading == set()


@pytest.mark.parametrize("which", ["page", "open"])
def test_deadlines_and_cancellation(tmp_path, world, which):
    root = provisioned(tmp_path, world, stage=2)
    seconds = "page_seconds" if which == "page" else "rebuild_seconds"

    def clock(after):
        ticks = iter([0.0])
        return lambda: next(ticks, after)

    def run(budget):
        if which == "open":
            with opened(root) as (db, store):
                return br.openPublication(baser=store, db=db, checkpoint=world.pin2, budget=budget)
        pub, auth, pin = opener(tmp_path / f"o{len(os.listdir(tmp_path))}", world)
        start = br.startCursor(pin)
        grant = auth.grant(observer=world.observer, request=pin.lastUpdateSaid, cursor=start, expires=4102444800.0)
        return br.page(publication=pub, grant=grant, cursor=start, budget=budget)

    limit = br.LIMITS[seconds]
    assert run(br.Budget(monotonic=clock(limit), **{seconds: limit}))
    assert reason(lambda: run(br.Budget(monotonic=clock(limit + 0.001), **{seconds: limit}))) == "over-budget"
    assert reason(lambda: run(br.Budget(cancelled=lambda: True))) == "cancelled"
    count = []
    late = lambda: count.append(1) or len(count) > 1
    assert reason(lambda: run(br.Budget(cancelled=late))) == "cancelled"


def test_local_read_deadline_and_future_captures(tmp_path, world):
    root = provisioned(tmp_path, world, stage=2)

    def stepping(step):
        state = SimpleNamespace(now=0.0)

        def monotonic():
            state.now += step
            return state.now
        return monotonic

    # Three bulkpub. rows; each row ticks the clock twice (the rebuild check and the
    # read check), so the last read check lands 6 steps after the read began
    with opened(root) as (db, store):
        assert br.openPublication(baser=store, db=db, checkpoint=world.pin2,
                                  budget=br.Budget(monotonic=stepping(0.125), read_seconds=0.75))
    assert refusal(root, world.pin2, budget=br.Budget(monotonic=stepping(0.125), read_seconds=0.74)) \
        == "over-budget"
    captured = br.datetime.fromisoformat(CAPTURED).timestamp()
    with opened(root) as (db, store):
        assert br.openPublication(baser=store, db=db, checkpoint=world.pin2, budget=br.Budget(clock=lambda: captured))
    assert refusal(root, world.pin2, budget=br.Budget(clock=lambda: captured - 0.001)) == "checkpoint-invalid"


def test_page_rechecks_what_it_serves(tmp_path, world):
    """Even if retained bytes changed after verification, a page never serves a
    batch whose prior link is not the cursor."""
    pub, auth, pin = opener(tmp_path, world)
    pub._records = br.MappingProxyType({1: pub._records[1], 2: pub._records[1]})
    cursor = br.Cursor(pin.masterRipSaid, pin.tuid, 1, world.pub1.event.said)
    grant = auth.grant(observer=world.observer, request=pin.lastUpdateSaid, cursor=cursor, expires=4102444800.0)
    assert reason(lambda: br.page(publication=pub, grant=grant, cursor=cursor, budget=None)) == "record-mismatch"


def test_event_nesting_cap_at_limit_and_limit_minus_one(world):
    deepest = max(depth(s.sad) for s in (world.pub1.rip, world.pub1.event, *world.pub1.children))
    raw = br.encodeRecord(world.pub1)
    assert same(br.decodeRecord(raw, budget=br.Budget(nesting=deepest)), world.pub1)
    assert reason(lambda: br.decodeRecord(raw, budget=br.Budget(nesting=deepest - 1))) == "over-budget"


# ---------------------------------------------------------------- W-116: bounded reply parse (W-115/Q2)

def inChild(target, seconds=30):
    """Run target() in a forked child: a hang fails as "hung", never hangs the suite.
    Returns ("ok", value), ("refused", reason) or ("hung", None)."""
    ctx = multiprocessing.get_context("fork")
    queue = ctx.Queue()

    def run():
        try:
            queue.put(("ok", target()))
        except Exception as ex:
            queue.put(("refused", getattr(ex, "reason", repr(ex))))

    child = ctx.Process(target=run)
    child.start()
    child.join(seconds)
    if child.is_alive():
        child.kill()
        child.join()
        return ("hung", None)
    return queue.get(timeout=10)


def oversized(stream, delta):
    """The reply with its attachment group count changed by delta, contents intact."""
    raw = bytearray(stream)
    size = SerderKERI(raw=bytearray(raw)).size
    ctr = Counter(qb64b=bytearray(raw[size:]), version=Vrsn_2_0)
    new = Counter(code=ctr.code, count=ctr.count + delta, version=Vrsn_2_0).qb64b
    assert len(new) == len(ctr.qb64b)
    raw[size:size + len(new)] = new
    return bytes(raw)


def groupOnly():
    """A generic group counter with nothing after it: the parser consumes the
    counter, then waits for the group's bytes with an empty buffer."""
    return Counter(code=br.Parser(version=Vrsn_2_0).sucodes.GenericGroup, count=1, version=Vrsn_2_0).qb64b


def variants(stream):
    """Every short or malformed framing of one complete signed reply."""
    return {
        "group-counter-only": groupOnly(),
        "cut-1": stream[:-1], "cut-4": stream[:-4], "cut-40": stream[:-40],
        "oversized-count": oversized(stream, 1), "undersized-count": oversized(stream, -1),
        "empty": b"", "trailing-partial": stream + stream[:20], "trailing-complete": stream + stream,
    }


def test_signatures_take_one_bounded_step_on_every_framing(world):
    for batch in (world.pub1, world.pub2):
        stream = bytes(batch.stream)
        assert inChild(lambda: br._signatures(stream, br._budget(None))) == ("ok", None)
        for label, bad in variants(stream).items():
            # The codec frames fields by length, so every variant still decodes
            assert br.decodeRecord(br.encodeRecord(replace(batch, stream=bad))).stream == bad, label
            assert inChild(lambda: br._signatures(bad, br._budget(None))) == ("refused", "batch-invalid"), label


def test_signatures_close_the_parsator_on_every_path(world):
    stream = bytes(world.pub2.stream)

    def body():
        closed = []
        real = br.Parser.groupParsator

        def tracked(self, **kwa):
            gen = real(self, **kwa)

            class Tracked:
                def __next__(self_):
                    return next(gen)

                def close(self_):
                    gen.close()
                    closed.append(gen.gi_frame is None)                  # finished, not suspended
            return Tracked()

        br.Parser.groupParsator = tracked                                # only inside the forked child
        outcomes = [br._signatures(stream, br._budget(None))]
        for bad in (stream[:-4], stream + stream[:20], b""):
            try:
                br._signatures(bad, br._budget(None))
                outcomes.append("accepted")
            except br.BulkReadError as ex:
                outcomes.append(ex.reason)
        return outcomes, closed

    assert inChild(body) == ("ok", ([None, "batch-invalid", "batch-invalid", "batch-invalid"],
                                    [True, True, True, True]))


def test_open_publication_refuses_a_short_stream_record(tmp_path, world):
    for label, bad in variants(bytes(world.pub1.stream)).items():
        root = provisioned(tmp_path / label, world, stage=1, batches=[replace(world.pub1, stream=bad)])

        def attempt():
            with opened(root) as (db, store):
                br.openPublication(baser=store, db=db, checkpoint=world.pin1)

        reg = root / "keri" / "acdc" / "reg" / NAME                   # the publication store
        before = treeHash(reg)
        assert inChild(attempt) == ("refused", "batch-invalid"), label
        assert treeHash(reg) == before, label


def mirrorFor(root, world):
    """An observer mirror root (fixture only): Baser with I's KEL, RegBaser with
    the fixed tables and an empty bulkmirror. table."""
    root.mkdir(parents=True)
    root = Path(os.path.realpath(root))
    with habery(root) as oh:
        oh.makeHab(name=NAME)
        oh.psr.parse(ims=bytearray(world.replay2))
    rb = RegBaser(name=NAME, headDirPath=str(root), reopen=False)
    LMDBer.reopen(rb, exact="fresh")
    try:
        with rb.env.begin(write=True) as txn:
            for name in br.STORE_TABLES + (br.MIRROR_TABLE,):
                rb.env.open_db(name.encode(), txn=txn)
    finally:
        rb.close()
    return root


def test_mirror_round_refuses_a_short_stream_page_and_retries_cleanly(tmp_path, world):
    from keri.acdc import mirroring as mr
    honest = serve(provisioned(tmp_path, world, stage=1), world.pin1, world=world)
    for label, bad in variants(bytes(world.pub1.stream)).items():
        root = mirrorFor(tmp_path / f"O-{label}", world)
        tampered = replace(honest[0], batch=replace(world.pub1, stream=bad))

        def attempt():
            with habery(root) as oh:
                store = mr._MirrorStore(name=NAME, headDirPath=str(root)).openExisting()
                try:
                    try:
                        mr.syncRound(baser=store, db=oh.db, checkpoint=world.pin1,
                                     fetch=lambda cursor: tampered, budget=None)
                    except mr.MirrorError as ex:
                        refusal = ex.reason
                    else:
                        refusal = None
                    with store.env.begin() as txn:
                        rows = list(txn.cursor(db=store.handles[br.MIRROR_TABLE]))
                    busy = store._busy
                    # The same store accepts the honest page at once: busy was released
                    pages = {p.priorCursor: p for p in honest}
                    out = mr.syncRound(baser=store, db=oh.db, checkpoint=world.pin1,
                                       fetch=lambda cursor: pages[cursor], budget=None)
                    return refusal, len(rows), busy, out.complete
                finally:
                    store.close()

        assert inChild(attempt) == ("ok", ("batch-invalid", 0, False, True)), label


# ---------------------------------------------------------------- W-135 · P8-CHO §H live authority

EPOCH = "0123456789abcdef0123456789abcdef"
NOW = 1_798_000_000_000_000                 # integer UTC microseconds
SKEW = 30_000_000


class Clocks:
    """Injected UTC microseconds and monotonic seconds."""

    def __init__(self, utc=NOW, mono=100.0):
        self.utc, self.mono = utc, mono

    def clock(self):
        return self.utc

    def monotonic(self):
        return self.mono


class Admissions:
    """In-memory double of the servant's durable admission: one row per
    (epoch, observer, request), expiry dt+30 s; refusal is a fixed reason."""

    def __init__(self):
        self.rows, self.refuse = {}, None

    def __call__(self, *, epoch, observer, request, dt):
        if self.refuse is not None:
            raise br.BulkReadError(self.refuse)
        if (epoch, observer, request) in self.rows:
            raise br.BulkReadError("unauthorized")
        self.rows[(epoch, observer, request)] = dt + SKEW
        return dt + SKEW


@contextlib.contextmanager
def live(tmp_path, world, *, clocks=None, peers=None, replay=None, admit=None):
    """A verified publication with a live authority."""
    kwa = {} if peers is None else dict(peers=peers, replay=replay)
    root = provisioned(tmp_path, world, **kwa)
    clocks = clocks or Clocks()
    admit = admit or Admissions()
    with opened(root) as (db, store):
        pub = br.openPublication(baser=store, db=db, checkpoint=world.pin2)
        auth = br._LiveAuthority(pub, admit=admit, clock=clocks.clock, monotonic=clocks.monotonic)
        yield SimpleNamespace(db=db, pub=pub, auth=auth, admit=admit, pin=world.pin2, clocks=clocks, root=root)


def said(n):
    """A distinct well-formed request SAID."""
    from keri.core import Diger
    return Diger(ser=b"w135-request-%d" % n).qb64


def commit(env, observer, request, dt=None, cursor=None, deadline=None):
    return env.auth.commit(observer=observer, request=request, epoch=EPOCH,
                           cursor=cursor or br.startCursor(env.pin),
                           dt=env.clocks.utc if dt is None else dt,
                           deadline=env.clocks.mono + 5.0 if deadline is None else deadline)


def test_h2_a_committed_request_mints_one_grant_that_serves_one_page(tmp_path, world):
    with live(tmp_path, world) as env:
        start = br.startCursor(env.pin)
        assert env.auth._issued == {}                               # zero grants before commit
        grant = commit(env, world.observer, said(1))
        assert env.admit.rows == {(EPOCH, world.observer, said(1)): NOW + SKEW}
        assert grant.expires == NOW + SKEW + 1                      # exclusive upper bound
        result = br.page(publication=env.pub, grant=grant, cursor=start, budget=None)
        assert same(result.batch, world.pub1) and not result.done
        assert reason(lambda: br.page(publication=env.pub, grant=grant, cursor=start, budget=None)) \
            == "unauthorized"                                           # consumed
        env.auth.release(grant)
        assert env.auth._issued == {} and env.auth._active == {} and env.auth._consumed == set()
        assert reason(lambda: br.page(publication=env.pub, grant=grant, cursor=start, budget=None)) \
            == "unauthorized"                                           # retired


def test_h2_a_refused_or_inexact_admission_never_mints(tmp_path, world):
    with live(tmp_path, world) as env:
        commit(env, world.observer, said(2))
        assert reason(lambda: commit(env, world.observer, said(2))) == "unauthorized"   # duplicate
        for code in ("busy", "store-invalid", "unauthorized"):
            env.admit.refuse = code
            assert reason(lambda: commit(env, world.observer, said(3))) == code
        assert len(env.auth._issued) == 1
    with live(tmp_path / "inexact", world, admit=lambda **kwa: kwa["dt"] + SKEW + 1) as env:
        assert reason(lambda: commit(env, world.observer, said(4))) == "store-invalid"
        assert env.auth._issued == {}


def test_h2_grant_expiry_page_deadline_and_backward_clock_are_enforced(tmp_path, world):
    with live(tmp_path, world) as env:
        start = br.startCursor(env.pin)
        grant = commit(env, world.observer, said(5), dt=NOW)
        env.clocks.utc = NOW + SKEW                                     # dt + 30 s still valid
        assert br.page(publication=env.pub, grant=grant, cursor=start, budget=None).batch is not None
        env.auth._still(grant, None)
        env.clocks.utc = NOW + SKEW + 1
        assert reason(lambda: env.auth._still(grant, None)) == "unauthorized"
        env.auth.release(grant)
        expired = commit(env, world.observer, said(6), dt=NOW + 1)
        env.clocks.utc = NOW + SKEW + 2
        assert reason(lambda: br.page(publication=env.pub, grant=expired, cursor=start, budget=None)) \
            == "unauthorized"
        env.auth.release(expired)
        late = commit(env, world.observer, said(7), dt=NOW + SKEW + 2, deadline=env.clocks.mono + 5.0)
        env.clocks.mono += 5.0
        assert br.page(publication=env.pub, grant=late, cursor=start, budget=None).batch is not None
        env.auth._still(late, None)                                     # at the deadline
        env.clocks.mono += 0.001
        assert reason(lambda: env.auth._still(late, None)) == "unauthorized"
        env.auth.release(late)
        back = commit(env, world.observer, said(8), dt=NOW + SKEW + 2)
        env.clocks.utc = NOW + SKEW + 1                                 # UTC went backward
        assert reason(lambda: br.page(publication=env.pub, grant=back, cursor=start, budget=None)) \
            == "unauthorized"


def test_h2_one_outstanding_per_peer_and_four_in_total_through_release(tmp_path, world, extraPeers):
    peers = sorted([world.observer, *extraPeers.aids])
    with live(tmp_path, world, peers=peers, replay=world.replay2 + extraPeers.replay) as env:
        start = br.startCursor(env.pin)
        first = commit(env, peers[0], said(10))
        br.page(publication=env.pub, grant=first, cursor=start, budget=None)
        second = commit(env, peers[0], said(11))
        assert reason(lambda: br.page(publication=env.pub, grant=second, cursor=start, budget=None)) == "busy"
        assert reason(lambda: br.page(publication=env.pub, grant=second, cursor=start, budget=None)) \
            == "unauthorized"                                           # consumed even when busy
        env.auth.release(second)
        held = [first]
        for n, peer in enumerate(peers[1:4], 1):
            grant = commit(env, peer, said(20 + n))
            br.page(publication=env.pub, grant=grant, cursor=start, budget=None)
            held.append(grant)
        assert len(env.auth._active) == br.LIVE_TOTAL == 4
        fifth = commit(env, peers[4], said(30))
        assert reason(lambda: br.page(publication=env.pub, grant=fifth, cursor=start, budget=None)) == "busy"
        env.auth.release(fifth)
        env.auth.release(held[0])
        again = commit(env, peers[4], said(31))
        assert br.page(publication=env.pub, grant=again, cursor=start, budget=None).batch is not None


def test_h2_copied_foreign_stopped_and_revoked_grants_refuse(tmp_path, world):
    with live(tmp_path, world) as env:
        start = br.startCursor(env.pin)
        grant = commit(env, world.observer, said(40))
        assert reason(lambda: br.page(publication=env.pub, grant=replace(grant), cursor=start, budget=None)) \
            == "unauthorized"
        assert reason(lambda: commit(env, world.outsider, said(41))) == "unauthorized"   # not a peer
        assert reason(lambda: env.auth.commit(observer=world.observer, request=said(42), epoch="f" * 32,
                                              cursor=start, dt=NOW, deadline=200.0)) == "unauthorized"
        assert reason(lambda: br.FixtureAuthority(env.pub)) == "unauthorized"   # one authority
        assert reason(lambda: br._LiveAuthority(env.pub, admit=Admissions(), clock=env.clocks.clock,
                                                monotonic=env.clocks.monotonic)) == "unauthorized"
        br.page(publication=env.pub, grant=grant, cursor=start, budget=None)
        env.auth.revoke(world.observer)                                 # mid-write: no further output
        assert reason(lambda: env.auth._still(grant, None)) == "unauthorized"
        env.auth.release(grant)
        env.auth.stop()
        assert reason(lambda: commit(env, world.observer, said(43))) == "closed"
    pub, auth, pin = opener(tmp_path / "f2", world)
    assert reason(lambda: br._LiveAuthority(pub, admit=Admissions(), clock=Clocks().clock,
                                            monotonic=Clocks().monotonic)) == "unauthorized"
    released = []
    with live(tmp_path / "stop", world) as env:
        start = br.startCursor(env.pin)
        grant = commit(env, world.observer, said(44))
        br.page(publication=env.pub, grant=grant, cursor=start, budget=None)
        env.auth.stop()                                                 # drain between two writes
        assert reason(lambda: env.auth._still(grant, None)) == "unauthorized"
        env.auth.release(grant)
        released.append(env.auth._issued == {} and env.auth._active == {})
    assert released == [True]


@pytest.fixture(scope="module")
def extraPeers(tmp_path_factory):
    """Four more enrolled observer KELs, for the total live grant bound."""
    base = tmp_path_factory.mktemp("w135-peers")
    aids, replay = [], b""
    with pytest.MonkeyPatch.context() as mp:
        redirect(mp, base)
        for n in range(4):
            with openHby(name=f"peer{n}", version=Vrsn_2_0) as h:
                hab = h.makeHab(name=f"peer{n}")
                aids.append(hab.pre)
                replay += bytes(hab.replay())
    return SimpleNamespace(aids=aids, replay=replay)
