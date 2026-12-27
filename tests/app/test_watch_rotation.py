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
