# -*- encoding: utf-8 -*-
"""
tests.app.test_watch_rotation module

P8-W step 2a (W-142): the pure rotation seam of keri.app.watchrotation, built
on the frozen W-141 vectors (tests/app/test_watch_precedence.py builders):
branch snapshots, typed transition outcomes closing the library gaps G-2
recorded, metered scratch replay, the tip and prefix runs and the precedence
classification.
"""
import pytest

from keri.app import watchrotation as wr
from keri.core import Parser
from keri.kering import Version

from tests.app.test_watch_precedence import (A, B, D, F, H, I0, KEYS, O, BUILDERS, WITS)

PINS = frozenset((A, B, D, F))


def dom(raw):
    ims = bytearray(raw)
    d = Parser(version=Version).parseOneBare(ims=ims, framed=True, processive=False)
    assert not ims
    return d.serder, list(d.sigers), list(d.wigers)


def vector(name):
    return BUILDERS[name]()


def chain(v, *labels):
    """The verified snapshots of labels, from the inception."""
    snap = wr.snapshotOf(*dom(v.frames[labels[0]])).snapshot
    out = [snap]
    for label in labels[1:]:
        snap = wr.transition(snap, *dom(v.frames[label]), pins=PINS).snapshot
        out.append(snap)
    return out


def outcome(prior, v, label, pins=PINS):
    try:
        wr.transition(prior, *wr.decode(v.frames[label]), pins=pins)
    except wr.Outcome as ex:
        return type(ex).__name__, ex.reason
    return "Verified", None


# --- snapshots -----------------------------------------------------------------------------

def test_the_inception_snapshot_is_the_pinned_scope():
    snap = wr.snapshotOf(*dom(vector("V0").frames["I0"])).snapshot
    assert snap == wr.Snapshot(oid=O, sn=0, said=I0.said, ilk="icp", lastEst=(0, I0.said),
                               keys=(KEYS[0].verfer.qb64,), kt="1", ndigs=(H(1),), nt="1",
                               wits=(A, B), bt=2, cuts=(), adds=())


def test_v0_a_forward_rotation_moves_keys_commitment_and_witnesses():
    v = vector("V0")
    i0, x1, r2, x3 = chain(v, "I0", "X1", "R2", "X3")
    assert (x1.sn, x1.lastEst, x1.wits) == (1, (0, I0.said), (A, B))
    assert r2.keys == (KEYS[1].verfer.qb64,) and r2.ndigs == (H(2),) and r2.lastEst == (2, r2.said)
    assert (r2.wits, r2.bt, r2.cuts, r2.adds) == ((B, D), 2, (A,), (D,))
    assert (x3.wits, x3.lastEst, x3.keys) == ((B, D), (2, r2.said), r2.keys)


def test_v1_survivors_keep_their_order_and_additions_follow_in_wire_order():
    i0, x1, r2, r3 = chain(vector("V1"), "I0", "X1", "R2", "R3")
    assert (r2.wits, r2.bt) == ((A, B), 1)
    assert (r3.wits, r3.bt, r3.cuts, r3.adds) == ((A, F, D), 2, (B,), (F, D))
    verified = wr.transition(r2, *dom(vector("V1").frames["R3"]), pins=PINS)
    assert [w.index for w in verified.wigers] == [0, 2]


# --- typed outcomes, closing the G-2 library gaps ---------------------------------------------

V2_OUTCOMES = {
    "R2.prior": ("Invalid", "prior"),
    "R2.said": ("Invalid", "framing"),
    "R2.key": ("Invalid", "commitment"),
    "R2.oldkey": ("Invalid", "controller signature"),
    "R2.noondex": ("Incomplete", "commitment proof"),
    "R2.ondex1": ("Invalid", "commitment"),
    "R2.dupidx": ("Invalid", "controller signatures"),      # accepted by the library (G-2 V2)
    "R2.nt": ("Invalid", "threshold"),
    "R2.exhausted": ("Unsupported", "exhausted next"),
    "R2.extra": ("Invalid", "witness receipt"),             # accepted by the library (G-2 V2)
    "R2": ("Verified", None),
}


@pytest.mark.parametrize("label", sorted(V2_OUTCOMES))
def test_v2_every_mutation_has_its_typed_outcome(label):
    v = vector("V2")
    x1 = chain(v, "I0", "X1")[-1]
    assert outcome(x1, v, label) == V2_OUTCOMES[label]


V3_OUTCOMES = {
    "R2.cut.dup": ("Invalid", "cuts"), "R2.cut.absent": ("Invalid", "cuts"), "R2.add.dup": ("Invalid", "adds"),
    "R2.add.existing": ("Invalid", "adds"), "R2.intersect": ("Invalid", "adds"),
    "R2.bt.over": ("Invalid", "toad"), "R2.bt.zero": ("Invalid", "toad"),
    "R2.cut.all": ("Unsupported", "no witnesses"),         # accepted by the library (G-2 V3)
    "R2.oldidx": ("Invalid", "witness receipt"),
}


@pytest.mark.parametrize("label", sorted(V3_OUTCOMES))
def test_v3_every_witness_set_mutation_is_refused(label):
    v = vector("V3")
    x1 = chain(v, "I0", "X1")[-1]
    assert outcome(x1, v, label) == V3_OUTCOMES[label]


def test_v3_an_unpinned_addition_is_unsupported_and_a_pinned_one_verifies():
    v = vector("V3")
    x1 = chain(v, "I0", "X1")[-1]
    assert outcome(x1, v, "R2.unpinned", pins=frozenset((A, B, D))) == ("Unsupported", "unpinned witness")
    assert outcome(x1, v, "R2.unpinned") == ("Verified", None)


def test_receipts_below_the_threshold_are_incomplete_but_verify_for_merging():
    v = vector("V8")
    x1 = chain(v, "I0", "X1")[-1]
    assert outcome(x1, v, "R'2.partial") == ("Incomplete", "receipts")
    partial = wr.verifyEvent(x1, *dom(v.frames["R'2.partial"]), pins=PINS)
    assert [w.index for w in partial.wigers] == [0] and partial.snapshot.wits == (B, D)


def test_decode_takes_one_exact_bounded_frame():
    v = vector("V4")
    with pytest.raises(wr.Invalid, match="framing"):
        wr.decode(v.frames["X3.trunc"])
    with pytest.raises(wr.Invalid, match="framing"):
        wr.decode(v.frames["X3"] + b"x")
    with pytest.raises(wr.Invalid, match="framing"):
        wr.decode(b"\x00" * (wr.FrameMax + 1))
    assert wr.decode(v.frames["X3"])[0].sn == 3


def test_an_out_of_scope_event_is_unsupported():
    v = vector("V0")
    x1 = chain(v, "I0", "X1")[-1]
    with pytest.raises(wr.Unsupported, match="icp"):
        wr.transition(x1, *dom(v.frames["I0"]), pins=PINS)


# --- metered scratch replay -------------------------------------------------------------------

def events(v, *labels):
    return [dom(v.frames[label]) for label in labels]


def test_a_replay_feeds_one_event_per_step_and_closes_its_store():
    v = vector("V0")
    rep = wr.Replayer(events(v, "I0", "X1", "R2", "X3"))
    steps = 0
    while not rep.done:
        rep.step()
        steps += 1
    assert steps == 4 and rep.closed
    assert rep.errors == [None] * 4 and rep.kever.sn == 3 and rep.kever.wits == (B, D)
    assert rep.matches(chain(v, "I0", "X1", "R2", "X3")[-1])


def test_v6_the_tip_run_and_the_prefix_run_disagree_and_recovery_is_held():
    v = vector("V6")
    accepted = events(v, "I0", "X1", "X2", "X3")
    snaps = chain(v, "I0", "X1", "X2", "X3")
    expect = wr.transition(snaps[1], *dom(v.frames["R2.new"]), pins=PINS).snapshot     # B' = [B,D]
    with pytest.raises(wr.Invalid, match="witness receipt"):                            # old-set indices
        wr.verifyEvent(snaps[1], *dom(v.frames["R2.old"]), pins=PINS)
    for receipts, tip_error, prefix_error in (("new", "MissingWitnessSignatureError", None),
                                               ("old", None, "MissingWitnessSignatureError")):
        cand = dom(v.frames[f"R2.{receipts}"])
        dual = wr.DualReplay(accepted, cand, n=2)
        dual.run()
        assert dual.tipDerived == ((A, B), (), ()) and dual.prefixDerived == ((B, D), (A,), (D,))
        assert dual.tip.error == tip_error and dual.prefix.error == prefix_error
        assert not dual.tip.matches(expect)                 # never [B,D] at the tip
        assert dual.prefix.matches(expect) == (prefix_error is None)
        assert dual.tip.closed and dual.prefix.closed


def test_v5_unchanged_witness_recovery_passes_both_runs_and_still_holds():
    v = vector("V5")
    snaps = chain(v, "I0", "X1", "X2", "X3")
    cand = dom(v.frames["R2"])
    expect = wr.verifyEvent(snaps[1], *cand, pins=PINS).snapshot
    dual = wr.DualReplay(events(v, "I0", "X1", "X2", "X3"), cand, n=2)
    dual.run()
    assert dual.tip.matches(expect) and dual.prefix.matches(expect)
    assert wr.classify(accepted="ixn", candidate="rot", n=2, est=0, tip=3, intervening=False,
                       complete=True) == ("hold", "recovery")


# --- the G-2 precedence table -------------------------------------------------------------------

@pytest.mark.parametrize("case, expect", [
    (dict(accepted="ixn", candidate="rot", n=2, est=0, tip=3, intervening=False, complete=True), ("hold", "recovery")),
    (dict(accepted="ixn", candidate="rot", n=3, est=0, tip=3, intervening=False, complete=False), ("hold", "recovery")),
    (dict(accepted="ixn", candidate="rot", n=2, est=3, tip=3, intervening=True, complete=True), ("hold", "precedence")),
    (dict(accepted="rot", candidate="rot", n=2, est=2, tip=2, intervening=False, complete=True), ("conflict", "establishment")),
    (dict(accepted="rot", candidate="rot", n=2, est=2, tip=2, intervening=False, complete=False), ("hold", "incomplete")),
    (dict(accepted="rot", candidate="ixn", n=2, est=2, tip=2, intervening=False, complete=True), ("hold", "precedence")),
    (dict(accepted="ixn", candidate="ixn", n=2, est=0, tip=2, intervening=False, complete=True), ("hold", "precedence")),
])
def test_classification_never_switches_history_and_latches_only_two_complete_rotations(case, expect):
    assert wr.classify(**case) == expect


# --- binding v2 and the offline prepareRotation ---------------------------------------------------

import json  # noqa: E402

from keri.app import habbing, watchserving as ws  # noqa: E402
from keri.core.signing import Salter, Signer  # noqa: E402

from tests.app.test_watch_service import (World, Served, _ingest, _good, _raw, freePort)  # noqa: E402,F401

J = Signer(raw=bytes(range(32)), transferable=False).verfer.qb64     # the fifth disposable pin (#6290)


def v2doc(doc, extra):
    """doc as a v2 binding whose single subject adds extra pins."""
    out = json.loads(json.dumps(doc))
    out["v"] = 2
    for s in out["subjects"]:
        s["extra"] = sorted(extra, key=lambda x: x["aid"])
    return out


def pinned(*names):
    ports = dict(A=6101, B=6102, D=6103, F=6104)
    aids = dict(A=A, B=B, D=D, F=F)
    return [dict(aid=aids[n], port=ports[n]) for n in names]


def g2binding():
    """A binding over the G-2 world: inception witnesses A and B."""
    doc = _good()
    doc["subjects"][0]["witnesses"] = pinned("A", "B")
    doc["subjects"][0]["oobi"] = f"http://127.0.0.1:6101/oobi/{doc['subjects'][0]['oid']}/witness/{A}"
    return doc


def test_v1_decoding_is_unchanged_and_v2_needs_the_explicit_opt_in():
    v1 = _raw(g2binding())
    assert ws.decodeBinding(v1) == ws.decodeBinding(v1, rotation=True)
    assert ws.decodeBinding(v1).subjects[0].extra == ()
    v2 = _raw(v2doc(g2binding(), pinned("D", "F")))
    with pytest.raises(ws.WatcherPolicyError, match="unsupported binding version"):
        ws.decodeBinding(v2)
    b = ws.decodeBinding(v2, rotation=True)
    assert b.v == 2 and b.subjects[0].extra == tuple(ws.Witness(**x) for x in pinned("D", "F"))
    assert b.subjects[0].pins == tuple(ws.Witness(**x) for x in pinned("A", "B", "D", "F"))
    assert ws._encodeBinding(b) == ws._canonical(json.loads(v2))


def _bad(change):
    doc = v2doc(g2binding(), pinned("D", "F"))
    change(doc, doc["subjects"][0])
    return doc


BAD_V2 = {
    "five pins (J on 6105)": lambda d, s: s.__setitem__("extra", sorted(pinned("D", "F") + [dict(aid=J, port=6105)],
                                                                         key=lambda x: x["aid"])),
    "extra not sorted": lambda d, s: s.__setitem__("extra", sorted(pinned("D", "F"), key=lambda x: x["aid"],
                                                                   reverse=True)),
    "extra repeats a pin": lambda d, s: s.__setitem__("extra", pinned("A")),
    "extra port reused": lambda d, s: s.__setitem__("extra", [dict(aid=D, port=6101)]),
    "extra on the http port": lambda d, s: s.__setitem__("extra", [dict(aid=D, port=d["http_port"])]),
    "extra is the controller": lambda d, s: s.__setitem__("extra", [dict(aid=d["controller"], port=6103)]),
    "extra is the subject": lambda d, s: s.__setitem__("extra", [dict(aid=s["oid"], port=6103)]),
    "extra missing": lambda d, s: s.pop("extra"),
    "extra field": lambda d, s: s["extra"][0].__setitem__("x", 1),
    "extra not a list": lambda d, s: s.__setitem__("extra", {}),
}


@pytest.mark.parametrize("name", sorted(BAD_V2))
def test_v2_pins_are_closed_and_separate_and_at_most_four(name):
    with pytest.raises(ws.WatcherPolicyError) as refused:
        ws.decodeBinding(_raw(_bad(BAD_V2[name])), rotation=True)
    assert "unsupported binding version" not in str(refused.value)     # refused for its pins, not its version


def test_four_pins_including_the_inception_witnesses_decode():
    b = ws.decodeBinding(_raw(v2doc(g2binding(), pinned("D", "F"))), rotation=True)
    assert len(b.subjects[0].pins) == 4


# a real provisioned root with one extra pin, B3

def addWitness(world, tag="B3"):
    """An accepted nontransferable witness with its exact loopback location in W's store."""
    rhby = habbing.Habery(name=f"r{tag}", temp=True, salt=Salter(raw=b"w142-extra-p%04d" % len(world.remotes)).qb64)
    world.remotes[tag] = (rhby, rhby.makeHab(name=tag, transferable=False))
    world.ports[tag] = freePort()
    _ingest(world.hby.db, world.rhab(tag).msgOwnInception(framed=True))
    _ingest(world.hby.db, world.rhab(tag).makeLocScheme(url=f"http://127.0.0.1:{world.ports[tag]}/"))
    return dict(aid=world.rhab(tag).pre, port=world.ports[tag])


@pytest.fixture
def world(tmp_path):
    w = World(tmp_path)
    yield w
    w.close()


def prepare(world, extra=None, budget=1000, prior=None):
    extra = extra if extra is not None else {}
    subjects = {s.oid: extra.get(s.oid, []) for s in (prior or ws.readWatcherPolicy(world.hby.db)).subjects}
    return wr.prepareRotation(db=world.hby.db, priorBinding=prior or ws.readWatcherPolicy(world.hby.db),
                              subjects=subjects, budget=budget)


def test_prepare_rotation_stages_the_v2_binding_and_changes_nothing_else(world):
    world.provision()
    b1 = ws.readWatcherPolicy(world.hby.db)
    pin = addWitness(world)
    before = world.rows()
    b2 = prepare(world, {world.O: [pin]})
    after = world.rows()
    assert set(after) == set(before) and {k for k in after if after[k] != before[k]} == {b"binding"}
    assert b2.v == 2 and b2.epoch != b1.epoch and ws._Epoch.match(b2.epoch)
    for old, new in zip(b1.subjects, b2.subjects):
        assert (new.oid, new.inception_said, new.oobi, new.witnesses) == (old.oid, old.inception_said, old.oobi,
                                                                         old.witnesses)
    assert b2.subject(world.O).extra == (ws.Witness(**pin),) and b2.subject(world.O2).extra == ()
    assert (b2.aid, b2.controller, b2.grant_said, b2.root, b2.http_port) == (b1.aid, b1.controller, b1.grant_said,
                                                                           b1.root, b1.http_port)
    with pytest.raises(ws.WatcherPolicyError):                 # older readers refuse v2
        ws.checkWatcherProvisioned(db=world.hby.db)
    assert ws.checkWatcherProvisioned(db=world.hby.db, rotation=True) == b2
    world.reopen()                                               # durable across reopen
    assert ws.readWatcherPolicy(world.hby.db, rotation=True) == b2


def test_prepare_rotation_after_a_cut_keeps_the_cut_row(world):
    served = Served(world)
    assert served.add()[0].status == 204 and served.cut(1.0)[0].status == 204
    cut = world.rows()[world.watchKey()]
    pin = addWitness(world)
    prepare(world, {world.O: [pin]})
    assert world.rows()[world.watchKey()] == cut


def _enabled(world):
    Served(world).add()


def _pending(world):
    world.provision()
    _put(world, f"pending:{world.O}".encode(), dict(said=world.rhab("O").kever.serder.said, sn=1))


def _conflict(world):
    world.provision()
    _put(world, f"conflict:{world.O}".encode(), dict(dt="2026-01-01T00:00:00.000000+00:00", left="E" + "a" * 43,
                                                      right="E" + "b" * 43, sn=1))


def _unknown(world):
    world.provision()
    _put(world, b"mystery", dict(x=1))


def _put(world, key, doc):
    env = world.hby.db.env
    with env.begin(write=True) as txn:
        txn.put(key, ws._canonical(doc), db=env.open_db(b"w1.", txn=txn, create=False))


REFUSALS = {"an enabled subscription": (_enabled, "subscription is enabled"),
            "a pending marker": (_pending, "pending, conflict or hold"),
            "a conflict latch": (_conflict, "pending, conflict or hold"),
            "an unknown row": (_unknown, "unknown row")}


@pytest.mark.parametrize("name", sorted(REFUSALS))
def test_prepare_rotation_refuses_and_keeps_everything_on(world, name):
    setup, reason = REFUSALS[name]
    setup(world)
    pin = addWitness(world)
    prior = ws.readWatcherPolicy(world.hby.db)
    before = world.rows()
    with pytest.raises(ws.WatcherPolicyError, match=reason):
        prepare(world, {world.O: [pin]}, prior=prior)
    assert world.rows() == before


def test_prepare_rotation_refuses_a_stale_prior_binding_a_small_budget_and_bad_pins(world):
    world.provision()
    pin = addWitness(world)
    prior = ws.readWatcherPolicy(world.hby.db)
    before = world.rows()
    stale = ws.Binding(**{**prior.__dict__, "epoch": "0" * 32})
    with pytest.raises(ws.WatcherPolicyError, match="prior binding"):
        prepare(world, {world.O: [pin]}, prior=stale)
    with pytest.raises(ws.WatcherPolicyError, match="budget"):
        prepare(world, {world.O: [pin]}, budget=1)
    with pytest.raises(ws.WatcherPolicyError, match="location"):          # no accepted location for the pin
        prepare(world, {world.O: [dict(aid=J, port=6105)]})
    with pytest.raises(ws.WatcherPolicyError, match="subjects"):
        wr.prepareRotation(db=world.hby.db, priorBinding=prior, subjects={world.O: [pin]}, budget=1000)
    more = [addWitness(world, f"B{n}") for n in (4, 5, 6)]
    with pytest.raises(ws.WatcherPolicyError, match="too many pins"):      # five pins for O
        prepare(world, {world.O: [pin] + more})
    assert world.rows() == before


def test_prepare_rotation_refuses_a_v2_prior_binding(world):
    world.provision()
    pin = addWitness(world)
    b2 = prepare(world, {world.O: [pin]})
    with pytest.raises(ws.WatcherPolicyError, match="prior binding"):
        wr.prepareRotation(db=world.hby.db, priorBinding=b2, subjects={s.oid: [] for s in b2.subjects}, budget=1000)


def test_prepare_rotation_revalidates_accepted_history_and_refuses_escrowed_events(tmp_path):
    from tests.app.test_watch_evidence import EvWorld
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    w = EvWorld(tmp_path / "a")
    try:
        w.provision()
        s1, m1 = w.ixn(sn=1, prior=w.said())
        s2, m2 = w.ixn(sn=2, prior=s1.said)
        _ingest(w.hby.db, m1 + m2)
        assert w.hby.db.kevers[w.O].sn == 2
        pin = addWitness(w)
        need = 3 + 1 + len(w.rows())                                     # O's three events, O2's one, each row
        with pytest.raises(ws.WatcherPolicyError, match="budget"):
            prepare(w, {w.O: [pin]}, budget=need - 1)
        assert prepare(w, {w.O: [pin]}, budget=need).v == 2
    finally:
        w.close()
    w = EvWorld(tmp_path / "b")
    try:
        w.provision()
        s1, m1 = w.ixn(sn=1, prior=w.said())
        s2, m2 = w.ixn(sn=2, prior=s1.said)
        _ingest(w.hby.db, m2)                                            # out of order: escrowed
        before = w.rows()
        with pytest.raises(ws.WatcherPolicyError, match="escrowed"):
            prepare(w, {w.O: [addWitness(w)]})
        assert w.rows() == before
    finally:
        w.close()
