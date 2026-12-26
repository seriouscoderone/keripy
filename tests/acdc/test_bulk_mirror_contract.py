# -*- encoding: utf-8 -*-
"""tests.acdc.test_bulk_mirror_contract module

W-115 (P7 R1b+O2 wave 3): the joined contract between the publication
reader P (keri.acdc.bulkreading) and the observer mirror O
(keri.acdc.mirroring), plus a mechanical check of docs/bulk-mirror.md.

Every exchange between O and P goes through ``Reader``: one fresh one-use
grant from P's FixtureAuthority per request, then bulkreading.page. That
is O's only path to P. There is no transport. Issuer I (two keys), master
M, children A and B, U1=(A0,B0) and U2=(A1) are built once with real
signatures; I rotates after pin 2 without any republication. Observer O
is enrolled at P; outsider X is not. Every store root lies under the
test's tmp_path.
"""

import ast
import contextlib
import gc
import inspect
import json
import os
import re
import socket
import subprocess
import sys
from dataclasses import fields, replace
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from keri import Vrsn_2_0
from keri.acdc import Regery, Registrar, acdcmap
from keri.acdc import bulkreading as br
from keri.acdc import mirroring as mr
from keri.app import openHby
from keri.core import Noncer

from tests.acdc.test_bulkreading import (CAPTURED, anchor, balance, dumpRows, isolated,  # noqa: F401
                                         inChild, listing, opened, provisioned, redirect, treeHash)
from tests.acdc.test_mirroring import (AUDIT, CAPTURE, ask, mirrored, mirrorRoot, mirrorRows,
                                       observation, view, watched)

ROOT = Path(__file__).resolve().parents[2]
GUIDE = ROOT / "docs" / "bulk-mirror.md"
LIBRARIES = (Path(br.__file__), Path(mr.__file__))
FOREVER = 4102444800.0


# ---------------------------------------------------------------- the issuer world

@pytest.fixture(scope="module")
def world(tmp_path_factory):
    base = tmp_path_factory.mktemp("w115-world")
    with pytest.MonkeyPatch.context() as mp:
        redirect(mp, base)
        with (openHby(name="issuer", version=Vrsn_2_0) as ih, openHby(name="observer", version=Vrsn_2_0) as oh,
              openHby(name="outsider", version=Vrsn_2_0) as xh):
            issuer = ih.makeHab(name="issuer", icount=2, isith="2", ncount=2, nsith="2")
            observer = oh.makeHab(name="observer")
            outsider = xh.makeHab(name="outsider")
            rgy = Regery(hby=ih, name=ih.name, temp=True)
            try:
                reg = Registrar(rgy)
                master = reg.makeRegistry("master", issuer.pre)
                anchor(issuer, master, rgy.store.event(master.regk))
                A = reg.makeRegistry("A", issuer.pre)
                B = reg.makeRegistry("B", issuer.pre)
                a0, b0 = rgy.store.event(A.regk), rgy.store.event(B.regk)
                u1 = reg.stageBulk(master, [a0, b0], tuid=Noncer(raw=b"w115-tree-uuid-1"))
                issuer.interact(data=[u1.seal])
                reg.finalizeBulk(u1)
                pub1 = reg.publishedBatches(master)[0]
                kel1 = (issuer.kever.sn, issuer.kever.serder.said)
                replayK1 = bytes(issuer.replay())                     # I's KEL ending at pin 1's position
                acdc = acdcmap(israid=issuer.pre, regid=a0.said, attribute=dict(d="", role="a"),
                               iseaid=observer.pre)
                _, a1 = reg.issue(A, acdc)
                u2 = reg.stageBulk(master, [a1])
                issuer.interact(data=[u2.seal])
                master.processEscrows()
                rows1 = dumpRows(rgy.store.baser)                     # U2 staged and anchored, not finalized
                replay1 = bytes(issuer.replay())
                reg.finalizeBulk(u2)
                pub2 = reg.publishedBatches(master)[1]
                kel2 = (issuer.kever.sn, issuer.kever.serder.said)
                rows2 = dumpRows(rgy.store.baser)
                replay2 = bytes(issuer.replay())
                issuer.rotate()                                       # nothing is republished
                kelRot = (issuer.kever.sn, issuer.kever.serder.said)
                replayRot = bytes(issuer.replay())
            finally:
                rgy.close()
            obsReplay = bytes(observer.replay())
            ipre, opre, xpre = issuer.pre, observer.pre, outsider.pre

    def pin(batch, update, kel):
        return br.Checkpoint(issuer=ipre, masterRipSaid=batch.rip.said, tuid=update.tuid,
                             lastMasterSn=update.event.sn, lastUpdateSaid=update.event.said,
                             mainRoot=update.mainRoot, kelSn=kel[0], kelSaid=kel[1], capturedUtc=CAPTURED)

    return SimpleNamespace(issuer=ipre, observer=opre, outsider=xpre, pub1=pub1, pub2=pub2, rows1=rows1,
                           rows2=rows2, replay1=replay1, replay2=replay2, replayK1=replayK1,
                           replayRot=replayRot, obsReplay=obsReplay, pin1=pin(pub1, u1, kel1),
                           pin2=pin(pub2, u2, kel2), kel1=kel1, kel2=kel2, kelRot=kelRot,
                           A=a0.said, B=b0.said, a0=a0.said, b0=b0.said, a1=a1.said)


# ---------------------------------------------------------------- P, O and the only path between them

def publication(root, pin):
    """Open P on its root, verify the publication, close the stores. The
    returned publication holds detached record bytes only."""
    with opened(root) as (db, store):
        pub = br.openPublication(baser=store, db=db, checkpoint=pin)
    return pub, br.FixtureAuthority(pub)


class Reader:
    """O's only path to P: one fresh one-use grant per request, then page."""

    def __init__(self, pub, auth, observer, budget=None, clock=None):
        self.pub, self.auth, self.observer, self.budget = pub, auth, observer, budget
        self.clock = clock or (lambda: 0.0)
        self.calls = []
        self.online = True

    def __call__(self, cursor):
        self.calls.append((self.clock(), cursor))
        if not self.online:
            raise ConnectionError("P offline")
        grant = self.auth.grant(observer=self.observer, request=self.pub.checkpoint.lastUpdateSaid,
                                cursor=cursor, expires=FOREVER)
        return br.page(publication=self.pub, grant=grant, cursor=cursor, budget=self.budget)

    @property
    def cursors(self):
        return [cursor for _, cursor in self.calls]


def reader(root, pin, world, **kwa):
    pub, auth = publication(root, pin)
    return Reader(pub, auth, kwa.pop("observer", world.observer), **kwa)


def sync(root, pin, fetch, budget=None):
    with mirrored(root) as (db, store):
        return mr.syncRound(baser=store, db=db, checkpoint=pin, fetch=fetch, budget=budget)


def refused(call, klas=mr.MirrorError):
    with pytest.raises(klas) as caught:
        call()
    return caught.value.reason


def pubRows(root):
    """P's bulkpub. b: records exactly as provisioned."""
    rb = br._PublicationStore(name="pub", headDirPath=str(root)).openExisting()
    try:
        with rb.env.begin() as txn:
            return {bytes(k): bytes(v) for k, v in txn.cursor(db=rb.handles[br.PUBLICATION_TABLE])
                    if bytes(k).startswith(br.RECORD_PREFIX)}
    finally:
        rb.close()


@pytest.fixture
def stages(tmp_path, world):
    """P at pin 1 (U2 staged in its rows, not published) and P at pin 2, on two roots."""
    return SimpleNamespace(one=provisioned(tmp_path, world, stage=1), two=provisioned(tmp_path, world, stage=2))


def h1(root, world, stages):
    """O complete at pin 1 through the joined path."""
    assert sync(root, world.pin1, reader(stages.one, world.pin1, world)).complete
    return root


# ---------------------------------------------------------------- Gate A

@pytest.mark.parametrize("role", ["registrar", "registry", "observer", "backer"])
def test_gate_a_hosting_roles_are_refused_on_both_roots(tmp_path, world, stages, role):
    """No role token, listener or transport exists for P or O: kli node run
    refuses each hosting role before touching either provisioned root. After
    the N4 join the registrar is a run role, refused here for its missing
    arguments rather than as an unknown role, still before any open."""
    # P8-CHO N4 (W-137/Q1) and N5 (W-140): registrar and observer are run roles after the joins, so
    # this bare argv (no address, AID or --yes) is refused as usage, still before any open
    code = {"registrar": "INVALID_ARGUMENT", "observer": "INVALID_ARGUMENT"}.get(role, "UNSUPPORTED_CAPABILITY")
    mirror = h1(mirrorRoot(tmp_path, world, replay=world.replay2), world, stages)
    for index, root in enumerate((stages.two, mirror)):
        before = treeHash(root)
        home, tmp = tmp_path / f"home-{index}", tmp_path / f"tmp-{index}"
        home.mkdir()
        tmp.mkdir()
        env = dict(os.environ, PYTHONPATH=str(LIBRARIES[0].parents[2]), HOME=str(home), TMPDIR=str(tmp))
        done = subprocess.run([sys.executable, "-P", "-s", "-m", "keri.cli.kli", "node", "run", "--role", role,
                               "--head-dir", str(root), "--name", "pub" if index == 0 else "mirror",
                               "--output", "json"],
                              stdin=subprocess.DEVNULL, capture_output=True, env=env, cwd=tmp_path, timeout=120)
        assert done.returncode == 2 and done.stderr == b""
        envelope = json.loads(done.stdout)
        assert envelope["ok"] is False and envelope["error"]["code"] == code
        assert treeHash(root) == before and listing(home) == [] and listing(tmp) == []


def legacyBody(world):
    # This tree can no longer build a legacy vcp, so a self-describing V1 body stands in for one
    return SimpleNamespace(raw=json.dumps(dict(v="KERI10JSON0000ff_", t="vcp", d="E" + "A" * 43, i=world.issuer,
                                               ii=world.issuer, s="0", c=[], bt="0", b=[], n=""),
                                          separators=(",", ":")).encode())


def test_gate_a_legacy_bodies_are_unsupported_on_both_sides(tmp_path, world, stages):
    vcp = legacyBody(world)
    legacy = br.PublishedBatch(world.pub1.rip, world.pub1.event, (vcp,) + world.pub1.children[1:], world.pub1.stream)
    # P: a provisioned legacy record never becomes a publication
    root = provisioned(tmp_path / "legacy", world, stage=1, batches=[legacy])
    with opened(root) as (db, store):
        assert refused(lambda: br.openPublication(baser=store, db=db, checkpoint=world.pin1),
                       br.BulkReadError) == "unsupported"
    # O: the same body inside a page is refused before any write, and a round stops there
    mirror = mirrorRoot(tmp_path, world, replay=world.replay2)
    good = reader(stages.one, world.pin1, world)
    page = replace(good(br.startCursor(world.pin1)), batch=legacy)
    with mirrored(mirror) as (db, store):
        assert refused(lambda: mr.ingestPage(baser=store, db=db, checkpoint=world.pin1, cursor=page.priorCursor,
                                             page=page, budget=None)) == "unsupported"
        assert refused(lambda: mr.syncRound(baser=store, db=db, checkpoint=world.pin1, fetch=lambda c: page,
                                            budget=None)) == "unsupported"
    assert mirrorRows(mirror) == {}


BANNED = {"setupBacker", "ReceiptEnd", "Respondant", "rct", "vrc", "vic", "socket", "http", "falcon", "hio",
          "kraming", "Kevery", "Tevery", "Habery", "Manager", "Keeper", "Signer", "sign", "listen", "serve",
          "urlopen", "requests", "Doist", "DoDoer"}


def names(path):
    tree = ast.parse(path.read_text())
    found = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    found |= {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    modules = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            modules.add("." * node.level + (node.module or ""))
        elif isinstance(node, ast.Import):
            modules.update(a.name for a in node.names)
    return found, modules


def test_gate_a_neither_library_holds_backer_receipt_transport_key_or_cli_code():
    for path in LIBRARIES:
        found, modules = names(path)
        assert found & BANNED == set(), path.name
        assert not any("cli" in m or "http" in m or "socket" in m or "hio" in m or "keeping" in m
                       or "habbing" in m or "kraming" in m for m in modules), (path.name, modules)
    # This contract test imports no CLI module either; Gate A drives kli only as a subprocess
    _, modules = names(Path(__file__))
    assert not any(m.startswith("keri.cli") for m in modules)


# ---------------------------------------------------------------- Gate R through the joined path

def test_r_pin_one_serves_only_u1_and_the_mirror_completes_h1(tmp_path, world, stages):
    root = mirrorRoot(tmp_path, world, replay=world.replayK1)                       # O's KEL ends at pin 1's
    fetch = reader(stages.one, world.pin1, world)
    out = sync(root, world.pin1, fetch)
    assert out.complete and fetch.cursors == [br.startCursor(world.pin1)]          # U1 is pin 1's final page
    v = view(root, world.pin1, observation(world, world.kel1))
    assert v.complete == world.pin1 and dict(v.index) == {(world.A, 0): world.a0, (world.B, 0): world.b0}
    assert ask(v, world.A, 0).status == "observed" and ask(v, world.A, 0).eventSaid == world.a0
    assert ask(v, world.A, 1).status == "absentAtCheckpoint"                        # staged U2 never left P
    # The terminal cursor is the only empty success
    end = fetch(out.cursor)
    assert end.batch is None and end.done is True and end.nextCursor == out.cursor


def test_r_extend_to_pin_two_after_restarting_both_sides(tmp_path, world, stages):
    root = h1(mirrorRoot(tmp_path, world, replay=world.replay2), world, stages)
    before = view(root, world.pin1, observation(world))
    # Pin 2 is a separate offline action at P; both sides open fresh
    fetch = reader(stages.two, world.pin2, world)
    out = sync(root, world.pin2, fetch)
    assert out.complete and fetch.cursors == [br.Cursor(world.pin2.masterRipSaid, world.pin2.tuid, 1,
                                                        world.pub1.event.said)]   # from (1, U1.said) only
    v = view(root, world.pin2, observation(world))
    assert v.complete == world.pin2 and v.verifiedThrough == (2, world.pub2.event.said)
    assert dict(v.index) == {(world.A, 0): world.a0, (world.B, 0): world.b0, (world.A, 1): world.a1}
    assert before.complete == world.pin1
    # O retains exactly P's signed record bytes, and P serves the same bytes after a restart
    rows = mirrorRows(root)
    assert {k: v for k, v in rows.items() if k.startswith(br.RECORD_PREFIX)} == pubRows(stages.two)
    first = [fetch(c) for c in (br.startCursor(world.pin2),)]
    again = reader(stages.two, world.pin2, world)
    assert [br.encodeRecord(p.batch) for p in first] == [br.encodeRecord(again(br.startCursor(world.pin2)).batch)]
    # Exact replay of the whole pin changes nothing and asks P for nothing
    replay = reader(stages.two, world.pin2, world)
    assert sync(root, world.pin2, replay).changed is False and replay.calls == []
    assert mirrorRows(root) == rows


# ---------------------------------------------------------------- Gate R- through the joined path

def test_r_minus_altered_pages_never_reach_the_mirror(tmp_path, world, stages):
    root = h1(mirrorRoot(tmp_path, world, replay=world.replay2), world, stages)
    rows = mirrorRows(root)
    honest = reader(stages.two, world.pin2, world)
    u1 = honest(br.startCursor(world.pin2))
    u2 = honest(u1.nextCursor)
    p2 = world.pub2

    def via(change):
        """A tampering hop between P and O for the U2 request only."""
        def fetch(cursor):
            return change(u2) if cursor == u2.priorCursor else honest(cursor)
        return fetch

    cases = [
        ("truncated child", via(lambda p: replace(p, batch=replace(p2, children=()))), "record-invalid"),
        ("forged tuid", via(lambda p: replace(p, checkpoint=replace(p.checkpoint, tuid=Noncer(
            raw=b"w115-forged-tuid").qb64))), "page-invalid"),
        ("stale pin", via(lambda p: replace(p, checkpoint=world.pin1)), "page-invalid"),
        ("master rip swapped for an update", via(lambda p: replace(p, batch=replace(p2, rip=world.pub1.event))), "unsupported"),
    ]
    for label, fetch, code in cases:
        with pytest.raises((mr.MirrorError, br.BulkReadError)) as caught:
            sync(root, world.pin2, fetch)
        assert caught.value.reason == code, label
        assert mirrorRows(root) == rows, label
        v = view(root, world.pin2, observation(world))
        assert v.complete == world.pin1 and ask(v, world.A, 1).status == "stale", label
    # Short or malformed streams in the U2 page (W-115/Q2): each refuses at once in a
    # forked child, so a regression fails as "hung" instead of hanging the suite
    s2 = bytes(p2.stream)
    for label, bad in {"cut-4": s2[:-4], "cut-40": s2[:-40], "trailing-partial": s2 + s2[:20],
                       "empty": b""}.items():
        fetch = via(lambda p, bad=bad: replace(p, batch=replace(p2, stream=bad)))

        def attempt(fetch=fetch):
            try:
                sync(root, world.pin2, fetch)
            except (mr.MirrorError, br.BulkReadError) as ex:
                return ex.reason
            return None

        assert inChild(attempt) == ("ok", "batch-invalid"), label
        assert mirrorRows(root) == rows, label
        v = view(root, world.pin2, observation(world))
        assert v.complete == world.pin1 and ask(v, world.A, 1).status == "stale", label
    # Omitted U1: from the start cursor of an empty mirror, U2 is handed over first
    empty = mirrorRoot(tmp_path, world, replay=world.replay2, label="omitted")
    start = br.startCursor(world.pin2)
    assert refused(lambda: sync(empty, world.pin2, lambda c: replace(u2, priorCursor=c))) == "record-mismatch"
    assert mirrorRows(empty) == {} and view(empty, world.pin2, observation(world)).complete is None
    assert start == u1.priorCursor


def test_r_minus_outsider_revocation_and_no_existence_oracle(tmp_path, world, stages):
    root = h1(mirrorRoot(tmp_path, world, replay=world.replay2), world, stages)
    rows = mirrorRows(root)
    # X is not enrolled: a real cursor and a cursor that names nothing refuse alike
    x = reader(stages.two, world.pin2, world, observer=world.outsider)
    real = br.Cursor(world.pin2.masterRipSaid, world.pin2.tuid, 1, world.pub1.event.said)
    bogus = br.Cursor(world.pin2.masterRipSaid, world.pin2.tuid, 1, world.pub2.event.said)
    assert {refused(lambda c=c: x(c), br.BulkReadError) for c in (real, bogus)} == {"unauthorized"}
    # O revoked at P before its request: the round refuses and the mirror keeps H1
    o = reader(stages.two, world.pin2, world)
    o.auth.revoke(world.observer)
    assert refused(lambda: sync(root, world.pin2, o), br.BulkReadError) == "unauthorized"
    # Revoked while P assembles the page: no page leaves P
    clock = SimpleNamespace(calls=0)
    late = reader(stages.two, world.pin2, world)

    def tick():
        clock.calls += 1
        if clock.calls == 2:
            late.auth.revoke(world.observer)        # after admission, before the output check
        return 0.0

    late.budget = br.Budget(clock=tick)
    assert refused(lambda: sync(root, world.pin2, late), br.BulkReadError) == "unauthorized"
    assert mirrorRows(root) == rows
    assert view(root, world.pin2, observation(world)).complete == world.pin1


# ---------------------------------------------------------------- Gate O through the joined path

KILLER = r'''
import json, os, sys
from keri import Vrsn_2_0
from keri.acdc import bulkreading as br, mirroring as mr
from keri.app import openHby
from keri.app.configing import Configer
from keri.core.signing import Tiers
P, O, raw, observer, mode, at = sys.argv[1:]
pin, at = br.decodeCheckpoint(raw.encode()), int(at)

def habery(root, name):
    cf = Configer(name=name, headDirPath=root, temp=False, reopen=True)
    return openHby(name=name, temp=False, headDirPath=root, cf=cf, version=Vrsn_2_0, tier=Tiers.low)

with habery(P, "pub") as ph:
    store = br._PublicationStore(name="pub", headDirPath=P).openExisting()
    pub = br.openPublication(baser=store, db=ph.db, checkpoint=pin)
    store.close()
auth = br.FixtureAuthority(pub)

def fetch(cursor):
    grant = auth.grant(observer=observer, request=pin.lastUpdateSaid, cursor=cursor, expires=4102444800.0)
    return br.page(publication=pub, grant=grant, cursor=cursor, budget=None)

count = [0]
real = mr._stage if mode == "before" else mr._commit
def wrapped(*a, **k):
    real(*a, **k)
    count[0] += 1
    if count[0] == at:
        os._exit(9)          # before: every put done, never committed; after: committed, never returned
setattr(mr, "_stage" if mode == "before" else "_commit", wrapped)
with habery(O, "mirror") as oh:
    store = mr._MirrorStore(name="mirror", headDirPath=O).openExisting()
    mr.syncRound(baser=store, db=oh.db, checkpoint=pin, fetch=fetch, budget=None)
sys.exit(3)
'''


def kill(tmp_path, P, O, pin, world, mode, at):
    script = tmp_path / "killer.py"
    script.write_text(KILLER)
    for name in ("home", "tmp"):
        (tmp_path / name).mkdir(exist_ok=True)
    env = dict(os.environ, PYTHONPATH=str(LIBRARIES[0].parents[2]), HOME=str(tmp_path / "home"),
               TMPDIR=str(tmp_path / "tmp"))
    done = subprocess.run([sys.executable, "-P", "-s", str(script), str(P), str(O), br.encodeCheckpoint(pin).decode(),
                           world.observer, mode, str(at)], capture_output=True, env=env, cwd=tmp_path, timeout=120)
    assert done.returncode == 9, done.stderr[-2000:]


def test_o_kill_before_and_after_each_commit_during_a_live_round(tmp_path, world, stages):
    """Pin 2 from empty commits U1 then U2 (with complete). A process holding
    both P and O dies before, then after, each commit; a restarted round
    resumes from the committed tip only."""
    root = mirrorRoot(tmp_path, world, replay=world.replay2)
    for at, sn in ((1, 1), (2, 2)):
        before = mirrorRows(root)
        kill(tmp_path, stages.two, root, world.pin2, world, "before", 1)
        assert mirrorRows(root) == before, sn                      # nothing of the page survived
        kill(tmp_path, stages.two, root, world.pin2, world, "after", 1)
        rows = mirrorRows(root)
        assert sorted(k for k in rows if k.startswith(br.RECORD_PREFIX)) == [br.recordKey(n) for n in range(1, sn + 1)]
        assert (mr.COMPLETE_KEY in rows) is (sn == 2), sn
        assert json.loads(rows[mr.TIP_KEY])[2] == sn
        v = view(root, world.pin2, observation(world))
        assert (v.complete == world.pin2) is (sn == 2), sn         # never a partial pin 2 view
        assert (world.A, 1) in v.index if sn == 2 else (world.A, 1) not in v.index
    # A restarted round asks P for nothing more; exact replay of U2 leaves the counts unchanged
    fetch = reader(stages.two, world.pin2, world)
    assert sync(root, world.pin2, fetch).complete and fetch.calls == []
    u2 = reader(stages.two, world.pin2, world)(br.Cursor(world.pin2.masterRipSaid, world.pin2.tuid, 1,
                                                         world.pub1.event.said))
    rows = mirrorRows(root)
    with mirrored(root) as (db, store):
        again = mr.ingestPage(baser=store, db=db, checkpoint=world.pin2, cursor=u2.priorCursor, page=u2, budget=None)
    assert again.changed is False and mirrorRows(root) == rows
    assert view(root, world.pin2, observation(world)).complete.mainRoot == world.pin2.mainRoot


def test_o_restart_mid_extension_completes_only_at_a_frontier_that_matches(tmp_path, world, stages):
    """The mirror stores the tip cursor, not the pin of an extension in
    progress. Each pin is checked against the committed prefix at its
    terminal page: one the committed rows do not reproduce refuses without
    writing complete; one they do reproduce completes; pin 2 resumes from
    the committed tip."""
    root = mirrorRoot(tmp_path, world, replay=world.replay2)
    kill(tmp_path, stages.two, root, world.pin2, world, "after", 1)   # U1 committed, pin 2 incomplete
    rows = mirrorRows(root)
    tip = br.Cursor(world.pin2.masterRipSaid, world.pin2.tuid, 1, world.pub1.event.said)
    forged = replace(world.pin1, mainRoot=world.pin2.mainRoot)        # height 1, frontier not reproduced
    end = br.Page(checkpoint=forged, priorCursor=tip, batch=None, nextCursor=tip, done=True)
    calls = []
    assert refused(lambda: sync(root, forged, lambda c: calls.append(c) or end)) == "checkpoint-mismatch"
    assert calls == [tip] and mirrorRows(root) == rows
    # Pin 1 is reproduced by the committed U1: its terminal page from P completes it
    one = reader(stages.one, world.pin1, world)
    assert sync(root, world.pin1, one).complete and one.cursors == [tip]
    assert view(root, world.pin1, observation(world)).complete == world.pin1
    # Pin 2 then resumes from the committed tip only
    fetch = reader(stages.two, world.pin2, world)
    assert sync(root, world.pin2, fetch).complete
    assert fetch.cursors == [tip]


# ---------------------------------------------------------------- Gate O- through the joined path

def test_o_minus_refusals_keep_h1_while_p_stays_online(tmp_path, world, stages, monkeypatch):
    root = h1(mirrorRoot(tmp_path, world, replay=world.replay2), world, stages)
    rows = mirrorRows(root)
    honest = reader(stages.two, world.pin2, world)
    u2 = honest(br.Cursor(world.pin2.masterRipSaid, world.pin2.tuid, 1, world.pub1.event.said))
    stream = bytearray(world.pub2.stream)
    stream[-10] = ord("A") if stream[-10] != ord("A") else ord("B")
    cases = [
        ("wrong signature", replace(world.pub2, stream=bytes(stream)), "batch-invalid"),
        ("duplicate child", replace(world.pub2, children=world.pub2.children * 2), "batch-invalid"),
        ("wrong root", replace(world.pub2, children=world.pub1.children[:1]), "batch-invalid"),
    ]
    for label, batch, code in cases:
        fetch = lambda c, b=batch: replace(honest(c), batch=b)
        assert refused(lambda: sync(root, world.pin2, fetch)) == code, label
        assert mirrorRows(root) == rows, label
    # Same ordinal, different bytes: a redelivered U1 that differs is a conflict
    swapped = lambda c: replace(honest(c), batch=replace(world.pub1, children=world.pub1.children[::-1]))
    with mirrored(root) as (db, store):
        page = swapped(br.startCursor(world.pin2))
        assert refused(lambda: mr.ingestPage(baser=store, db=db, checkpoint=world.pin2, cursor=page.priorCursor,
                                             page=page, budget=None)) == "conflict"
    # Disk full: the page aborts, P stays online, and the next round completes
    with mirrored(root) as (db, store):
        info, stat = store.env.info(), store.env.stat()
    monkeypatch.setattr(mr._MirrorStore, "MapSize", (info["last_pgno"] + 1) * stat["psize"] + stat["psize"])
    assert refused(lambda: sync(root, world.pin2, honest)) == "storage-full"
    assert mirrorRows(root) == rows
    v = view(root, world.pin2, observation(world))
    assert v.complete == world.pin1 and ask(v, world.A, 1).status == "stale" and ask(v, world.A, 1).lagBatches == 1
    monkeypatch.undo()
    assert sync(root, world.pin2, reader(stages.two, world.pin2, world)).complete


def test_o_minus_missing_signer_history_asks_p_for_nothing(tmp_path, world, stages, monkeypatch):
    def trap(*args, **kwa):
        raise AssertionError("network")

    for name in ("socket", "create_connection", "getaddrinfo"):
        monkeypatch.setattr(socket, name, trap)
    for replay, code in ((b"", "kel-missing"), (world.replayK1, "kel-mismatch")):
        root = mirrorRoot(tmp_path, world, replay=replay, label=f"O-{code}")
        fetch = reader(stages.two, world.pin2, world)
        assert refused(lambda: sync(root, world.pin2, fetch)) == code
        assert fetch.calls == [] and mirrorRows(root) == {}


# ---------------------------------------------------------------- Privacy

def test_privacy_lookups_never_reach_p_in_any_state(tmp_path, world, stages, monkeypatch):
    root = mirrorRoot(tmp_path, world, replay=world.replay2)
    fetch = reader(stages.two, world.pin2, world)
    assert sync(root, world.pin2, fetch).complete
    made = len(fetch.calls)
    fetch.online = False                                                 # P offline from here on
    empty = mirrorRoot(tmp_path, world, replay=world.replay2, label="zero-cache")
    views = [view(root, world.pin2, observation(world)),                 # hits and misses
             view(root, world.pin2, None),                               # unavailable KEL evidence
             view(root, world.pin2, replace(observation(world), said=world.pin2.mainRoot)),  # conflict
             view(empty, world.pin2, observation(world))]                # zero cache
    queries = [(world.A, 0), (world.A, 1), (world.B, 0), (world.B, 1), (world.A, 9)]
    with watched(monkeypatch) as recorder:
        answers = [ask(v, r, s, after) for v in views for r, s in queries for after in (10, 301)]  # 301: expired
    assert recorder.calls == [] and AUDIT["events"] == [] and len(fetch.calls) == made
    assert {a.status for a in answers} == {"observed", "absentAtCheckpoint", "stale", "unknown", "conflict"}
    # A round with P offline fails at the reader and writes nothing; the views keep answering
    with pytest.raises(ConnectionError):
        sync(empty, world.pin2, fetch)
    assert mirrorRows(empty) == {} and len(fetch.calls) == made + 1
    assert ask(views[0], world.A, 1).status == "observed"


def test_privacy_scheduled_rounds_are_identical_for_different_query_traces(tmp_path, world, stages):
    def run(label, trace):
        root = mirrorRoot(tmp_path, world, replay=world.replay2, label=label)
        clock = SimpleNamespace(t=0.0)
        seen = []
        for pin, stage in ((world.pin1, stages.one), (world.pin2, stages.two)):   # two scheduled rounds
            fetch = reader(stage, pin, world, clock=lambda: clock.t)
            sync(root, pin, fetch)
            seen += fetch.calls
            clock.t += 60.0
            v = view(root, pin, observation(world))
            for registry, sn in trace:                                    # lookups between rounds
                ask(v, registry, sn)
        return seen, mirrorRows(root)

    one = run("t1", [(world.A, 0)] * 7)
    two = run("t2", [(world.B, 4), (world.A, 1), (world.pin2.mainRoot, 0)])
    assert one == two and len(one[0]) == 2


def test_privacy_age_and_kel_age_boundaries_on_the_joined_view(tmp_path, world, stages):
    root = mirrorRoot(tmp_path, world, replay=world.replay2)
    sync(root, world.pin2, reader(stages.two, world.pin2, world))
    fresh = view(root, world.pin2, observation(world, at=0))
    assert [ask(fresh, world.A, 1, after).status for after in (120, 121)] == ["observed", "stale"]
    late = view(root, world.pin2, observation(world, at=200))
    assert [ask(late, world.A, 1, after).status for after in (300, 301)] == ["observed", "stale"]
    assert ask(late, world.A, 1, 300).ageSeconds == 300


def test_privacy_rotation_without_republication_turns_results_stale(tmp_path, world, stages):
    root = mirrorRoot(tmp_path, world, replay=world.replay2)
    sync(root, world.pin2, reader(stages.two, world.pin2, world))
    assert ask(view(root, world.pin2, observation(world)), world.A, 1).status == "observed"
    reported = view(root, world.pin2, observation(world, world.kelRot))           # not yet verified at O
    assert ask(reported, world.A, 1).status == "unknown"
    rotated = mirrorRoot(tmp_path, world, replay=world.replayRot, label="rotated")
    fetch = reader(stages.two, world.pin2, world)                                  # P still serves pin 2
    assert sync(rotated, world.pin2, fetch).complete
    for obs in (observation(world, world.kelRot), observation(world)):
        assert ask(view(rotated, world.pin2, obs), world.A, 1).status == "stale"


# ---------------------------------------------------------------- Bounds

def test_bounds_shared_caps_at_limit_and_one_below(tmp_path, world, stages):
    batches = (world.pub1, world.pub2)
    measures = dict(children=max(len(b.children) for b in batches),
                    signatures=2,
                    event_bytes=max(len(s.raw) for b in batches for s in (b.rip, b.event, *b.children)),
                    stream_bytes=max(len(b.stream) for b in batches),
                    page_bytes=max(len(br.encodeRecord(b)) for b in batches))
    for cap, limit in measures.items():
        root = mirrorRoot(tmp_path, world, replay=world.replay2, label=f"ok-{cap}")
        budget = br.Budget(**{cap: limit})
        assert sync(root, world.pin2, reader(stages.two, world.pin2, world, budget=budget), budget).complete, cap
        root = mirrorRoot(tmp_path, world, replay=world.replay2, label=f"over-{cap}")
        budget = br.Budget(**{cap: limit - 1})
        with pytest.raises((mr.MirrorError, br.BulkReadError)) as caught:
            sync(root, world.pin2, reader(stages.two, world.pin2, world, budget=budget), budget)
        assert caught.value.reason == "over-budget", cap
        assert view(root, world.pin2, observation(world)).complete is None, cap


def test_bounds_cancellation_stops_a_round_before_any_request(tmp_path, world, stages):
    root = mirrorRoot(tmp_path, world, replay=world.replay2)
    fetch = reader(stages.two, world.pin2, world)
    assert refused(lambda: sync(root, world.pin2, fetch, br.Budget(cancelled=lambda: True))) == "cancelled"
    assert fetch.calls == [] and mirrorRows(root) == {}


def test_bounds_joined_rounds_balance_with_the_collector_off(tmp_path, world, stages):
    warm = mirrorRoot(tmp_path, world, replay=world.replay2, label="warm")
    sync(warm, world.pin2, reader(stages.two, world.pin2, world))
    root = mirrorRoot(tmp_path, world, replay=world.replay2)
    held = []
    with balance():                                    # cyclic GC off, descriptors and threads counted
        o = reader(stages.two, world.pin2, world)
        o.auth.revoke(world.observer)
        try:
            sync(root, world.pin2, o)
        except br.BulkReadError as ex:
            held.append(ex)                            # traceback kept alive across the balance check
        assert sync(root, world.pin2, reader(stages.two, world.pin2, world)).complete
        v = view(root, world.pin2, observation(world))
        assert ask(v, world.A, 1).status == "observed"
        del v
    assert [ex.reason for ex in held] == ["unauthorized"] and held[0].__traceback__ is not None
    assert gc.isenabled()


# ---------------------------------------------------------------- the guide

def section(text, title):
    match = re.search(rf"^## {re.escape(title)}\n(.*?)(?=^## |\Z)", text, re.S | re.M)
    assert match, title
    return match.group(1)


def table(text, title):
    rows = []
    for line in section(text, title).splitlines():
        if line.startswith("|") and not re.match(r"^\|\s*-", line):
            rows.append([cell.strip() for cell in line.strip().strip("|").split("|")])
    return rows[1:]                                    # without the header row


def code(cell):
    found = re.findall(r"`([^`]+)`", cell)
    assert len(found) == 1, cell
    return found[0]


def test_guide_matches_the_libraries():
    """docs/bulk-mirror.md: every listed name, value and signature is read
    from the libraries, and every claim names a test that exists."""
    text = GUIDE.read_text()
    reasons = {code(r[0]): r[1] for r in table(text, "Reason codes")}
    assert set(reasons) == set(mr.REASONS) and len(table(text, "Reason codes")) == len(mr.REASONS)
    for name, home in reasons.items():
        assert home == ("bulkreading" if name in br.REASONS else "mirroring"), name
    assert {code(r[0]): r[1] for r in table(text, "Limits")} == {k: repr(v) for k, v in br.LIMITS.items()}
    assert [code(r[0]) for r in table(text, "Lookup statuses")] == list(mr.STATUSES)
    constants = {code(r[0]): code(r[1]) for r in table(text, "Constants")}
    assert constants == {
        "bulkreading.PUBLICATION_TABLE": repr(br.PUBLICATION_TABLE), "bulkreading.MIRROR_TABLE": repr(br.MIRROR_TABLE),
        "bulkreading.HEAD_KEY": repr(br.HEAD_KEY), "bulkreading.RECORD_PREFIX": repr(br.RECORD_PREFIX),
        "bulkreading.RECORD_VERSION": repr(br.RECORD_VERSION), "bulkreading.POLICY_TABLE": repr(br.POLICY_TABLE),
        "bulkreading.POLICY_KEY": repr(br.POLICY_KEY), "bulkreading.STORE_TABLES": repr(br.STORE_TABLES),
        "mirroring.TIP_KEY": repr(mr.TIP_KEY), "mirroring.COMPLETE_KEY": repr(mr.COMPLETE_KEY),
        "mirroring.CAPTURE_AGE": repr(mr.CAPTURE_AGE), "mirroring.KEL_AGE": repr(mr.KEL_AGE),
        "mirroring.MAX_LAG": repr(mr.MAX_LAG),
    }
    shapes = {code(r[0]): code(r[1]) for r in table(text, "Value shapes")}
    expected = {}
    for module, klas in ((br, br.Checkpoint), (br, br.Cursor), (br, br.Page), (br, br.PublishedBatch),
                         (mr, mr.Ingested), (mr, mr.KelObservation), (mr, mr.MirrorView), (mr, mr.LookupResult)):
        prefix = "bulkreading" if module is br else "mirroring"
        expected[f"{prefix}.{klas.__name__}"] = "(" + ", ".join(f.name for f in fields(klas)) + ")"
    expected["bulkreading.Budget"] = "(" + ", ".join(f.name for f in fields(br.Budget)) + ")"
    assert shapes == expected
    assert list(br.CHECKPOINT_FIELDS) == [f.name for f in fields(br.Checkpoint)]
    assert list(mr.CURSOR_FIELDS) == [f.name for f in fields(br.Cursor)]
    api = re.findall(r"^(bulkreading|mirroring)\.(\w+)(\(.*\))$", section(text, "API"), re.M)
    documented = {f"{m}.{n}": sig for m, n, sig in api}
    actual = {f"{prefix}.{name}": str(inspect.signature(getattr(module, name)))
              for module, prefix, names_ in (
                  (br, "bulkreading", ("openPublication", "page", "startCursor", "encodeCheckpoint",
                                       "decodeCheckpoint", "recordKey", "encodeRecord", "decodeRecord")),
                  (mr, "mirroring", ("ingestPage", "syncRound", "openView", "lookup")))
              for name in names_}
    actual["bulkreading.FixtureAuthority.grant"] = str(inspect.signature(br.FixtureAuthority.grant))
    actual["bulkreading.FixtureAuthority.revoke"] = str(inspect.signature(br.FixtureAuthority.revoke))
    documented.update({f"{m}.FixtureAuthority.{n}": sig for m, n, sig in re.findall(
        r"^(bulkreading)\.FixtureAuthority\.(\w+)(\(.*\))$", section(text, "API"), re.M)})
    assert documented == actual
    # Every evidence row names a test function that exists in the named file
    evidence = table(text, "Evidence")
    assert len(evidence) >= 20
    sources = {}
    for claim, path, test in evidence:
        path, test = code(path), code(test)
        if path not in sources:
            sources[path] = (ROOT / path).read_text()
        assert re.search(rf"^def {re.escape(test)}\(", sources[path], re.M), (claim, path, test)
    # No push, URL, route or CLI verb is offered as available
    assert "kli bulk" not in text and "http://" not in text and "https://" not in text
