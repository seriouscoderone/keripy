# -*- encoding: utf-8 -*-
"""
keri.app.watchrotation module

P8-W watcher subject rotation (docs/decisions/work-packets/P8-W-watcher-rotation.md),
the verification seam: pure transition checks over detached branch snapshots,
a metered private scratch replay, the tip and prefix runs that expose the
library's non-advancing witness derivation, and the precedence classification
of competing candidates. Nothing here writes to a live store, contacts a
network or imports the CLI.

A Snapshot is the verified state of O after one event: its sequence number and
SAID, its last establishment event, ordered current keys and threshold, ordered
next digests and threshold, ordered witnesses and threshold, and the cuts and
adds of its last establishment event. The input to verification is always the
pinned inception and the exact predecessor chain, never a supplied key state.

Outcomes other than a verified snapshot are typed: Invalid (proves nothing,
reject the source), Incomplete (verified so far, not enough yet), Unsupported
(outside the trial: pause) and Unresolved (two branches cannot be decided).
"""
from collections import namedtuple
from dataclasses import dataclass

from hio.help import decking

from ..kering import Ilks, Kinds, Version
from ..core import Kevery, Parser, SerderKERI, Tholder, Verfer
from ..core.coring import Diger
from ..db import basing

FrameMax = 8192                  # bytes per event frame (W-100)
ControllerSigsMax = 1
WitnessSigsMax = 4
WitnessesMax = 4                 # pins and witnesses per subject
_Groups = ("sigers", "wigers", "frcs")
_Escrows = ("ooes", "pses", "pwes", "pdes", "ldes", "dels")


class Outcome(Exception):
    """A typed verification outcome other than a verified snapshot. reason is
    a fixed string, never peer data."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class Invalid(Outcome):
    """Malformed, misattributed or contradicted: the source proves nothing."""


class Incomplete(Outcome):
    """Verified so far, but signatures, receipts or a predecessor are missing."""


class Unsupported(Outcome):
    """Outside the trial: delegation, groups, traits, other ilks or versions."""


class Unresolved(Outcome):
    """Two authenticated branches that cannot be decided here."""


@dataclass(frozen=True)
class Snapshot:
    """The detached, immutable verified state of O after one event."""
    oid: str
    sn: int
    said: str
    ilk: str
    lastEst: tuple
    keys: tuple
    kt: str
    ndigs: tuple
    nt: str
    wits: tuple
    bt: int
    cuts: tuple
    adds: tuple


Verified = namedtuple("Verified", "snapshot serder sigers wigers")


# --- framing ---------------------------------------------------------------------------------

def decode(frame):
    """One exact bounded frame: a V2 JSON SerderKERI with only controller
    signatures, witness receipts and at most one first-seen couple, exactly
    one controller signature, at most four receipts and nothing after it.

    Returns:
        (serder, sigers, wigers)"""
    if not isinstance(frame, (bytes, bytearray)) or not frame or len(frame) > FrameMax:
        raise Invalid("framing")
    ims = bytearray(frame)
    try:
        dom = Parser(version=Version).parseOneBare(ims=ims, framed=True, processive=False)
    except Exception:
        raise Invalid("framing") from None
    if ims:
        raise Invalid("framing")
    serder = dom.serder
    if not isinstance(serder, SerderKERI) or serder.pvrsn.major != 2 or serder.kind != Kinds.json:
        raise Unsupported("version")
    for name, value in vars(dom).items():
        if isinstance(value, list) and value and name not in _Groups:
            raise Invalid("attachment class")
    if not 1 <= len(dom.sigers) <= ControllerSigsMax:
        raise Invalid("controller signatures")
    if len(dom.wigers) > WitnessSigsMax or len(dom.frcs) > 1:
        raise Invalid("witness receipts")
    return serder, list(dom.sigers), list(dom.wigers)


# --- pure checks -------------------------------------------------------------------------------

def _distinct(items, reason):
    if len(set(items)) != len(items):
        raise Invalid(reason)


def _controller(serder, sigers, keys, kt):
    """Verifies every controller signature against keys; returns the sorted
    distinct indices. A duplicate or invalid signature is Invalid; too few
    is Incomplete."""
    indices = [s.index for s in sigers]
    if len(set(indices)) != len(indices):
        raise Invalid("controller signatures")
    for siger in sigers:
        if not siger.index < len(keys) or not Verfer(qb64=keys[siger.index]).verify(siger.raw, serder.raw):
            raise Invalid("controller signature")
    if not Tholder(sith=kt).satisfy(sorted(indices)):
        raise Incomplete("controller threshold")
    return sorted(indices)


def _receipts(serder, wigers, wits):
    """Verifies every receipt under the event's own witness list; any invalid
    or repeated receipt is Invalid even when the threshold would be met."""
    indices = [w.index for w in wigers]
    if len(set(indices)) != len(indices):
        raise Invalid("witness receipt")
    for wiger in wigers:
        if not wiger.index < len(wits) or not Verfer(qb64=wits[wiger.index]).verify(wiger.raw, serder.raw):
            raise Invalid("witness receipt")
    return sorted(wigers, key=lambda w: w.index)


def _thresholds(ked):
    """One current key at kt 1 and one next commitment at nt 1."""
    if not ked.get("n"):
        raise Unsupported("exhausted next")
    if (len(ked.get("k", ())) != 1 or ked.get("kt") != "1" or len(ked["n"]) != 1 or ked.get("nt") != "1"):
        raise Invalid("threshold")


def snapshotOf(serder, sigers, wigers, *, pins=None):
    """Verifies the pinned inception: V2 JSON, self-addressing, one key at kt 1,
    one next digest at nt 1, no traits or delegation, 1-4 distinct witnesses
    with 1 <= bt <= len, signed by its key and receipted to its threshold.

    Returns:
        Verified"""
    ked = serder.ked
    if serder.ilk != Ilks.icp or serder.pvrsn.major != 2 or serder.kind != Kinds.json or "di" in ked:
        raise Unsupported(serder.ilk)
    if serder.sn != 0 or serder.pre != serder.said:
        raise Invalid("inception")
    if ked.get("c"):
        raise Unsupported("traits")
    _thresholds(ked)
    wits = tuple(ked.get("b", ()))
    _distinct(wits, "witnesses")
    bt = int(ked.get("bt", "0"), 16)
    if not 1 <= len(wits) <= WitnessesMax or not 1 <= bt <= len(wits):
        raise Unsupported("witnesses")
    if pins is not None and not set(wits) <= set(pins):
        raise Unsupported("unpinned witness")
    _controller(serder, sigers, ked["k"], ked["kt"])
    wigers = _receipts(serder, wigers, wits)
    if len(wigers) < bt:
        raise Incomplete("receipts")
    snap = Snapshot(oid=serder.pre, sn=0, said=serder.said, ilk=Ilks.icp, lastEst=(0, serder.said),
                    keys=tuple(ked["k"]), kt=ked["kt"], ndigs=tuple(ked["n"]), nt=ked["nt"], wits=wits, bt=bt,
                    cuts=(), adds=())
    return Verified(snap, serder, list(sigers), wigers)


def verifyEvent(prior, serder, sigers, wigers, *, pins):
    """Verifies serder as the event after prior: identity, sequence and prior
    digest, controller signatures (for a rotation: new key, exposed prior
    commitment by ondex, both thresholds), the derived witness list B' and
    every receipt under B'. Does not require the receipt threshold, so that
    receipts from several sources can be merged first.

    Returns:
        Verified"""
    if serder.ilk not in (Ilks.ixn, Ilks.rot):
        raise Unsupported(serder.ilk)
    if serder.pvrsn.major != 2 or serder.kind != Kinds.json:
        raise Unsupported("version")
    if serder.pre != prior.oid or serder.sn != prior.sn + 1:
        raise Invalid("sequence")
    ked = serder.ked
    if ked.get("p") != prior.said:
        raise Invalid("prior")
    if serder.ilk == Ilks.ixn:
        _controller(serder, sigers, prior.keys, prior.kt)
        snap = Snapshot(oid=prior.oid, sn=serder.sn, said=serder.said, ilk=Ilks.ixn, lastEst=prior.lastEst,
                        keys=prior.keys, kt=prior.kt, ndigs=prior.ndigs, nt=prior.nt, wits=prior.wits,
                        bt=prior.bt, cuts=prior.cuts, adds=prior.adds)
        return Verified(snap, serder, list(sigers), _receipts(serder, wigers, prior.wits))
    if ked.get("c"):
        raise Unsupported("traits")
    if not prior.ndigs:
        raise Unsupported("exhausted next")
    _thresholds(ked)
    keys = tuple(ked["k"])
    indices = _controller(serder, sigers, keys, ked["kt"])
    ondices = []
    for siger in sigers:
        if siger.ondex is None:
            raise Incomplete("commitment proof")       # no implicit ondex for a current-only signature
        if not siger.ondex < len(prior.ndigs):
            raise Invalid("commitment")
        committed = Diger(qb64=prior.ndigs[siger.ondex])
        exposed = Diger(ser=Verfer(qb64=keys[siger.index]).qb64b, code=committed.code)
        if exposed.qb64 != committed.qb64:
            raise Invalid("commitment")
        ondices.append(siger.ondex)
    if len(set(ondices)) != len(ondices) or not Tholder(sith=prior.nt).satisfy(sorted(ondices)):
        raise Invalid("commitment")
    if not indices:
        raise Incomplete("controller threshold")
    cuts, adds = tuple(ked.get("br", ())), tuple(ked.get("ba", ()))
    _distinct(cuts, "cuts")
    if not set(cuts) <= set(prior.wits):
        raise Invalid("cuts")
    _distinct(adds, "adds")
    if set(adds) & (set(prior.wits) | set(cuts)):
        raise Invalid("adds")
    wits = tuple(w for w in prior.wits if w not in cuts) + adds
    try:
        bt = int(ked.get("bt", ""), 16)
    except (TypeError, ValueError):
        raise Invalid("toad") from None
    if not wits:
        raise Unsupported("no witnesses")
    if not 1 <= bt <= len(wits):
        raise Invalid("toad")
    if len(wits) > WitnessesMax:
        raise Unsupported("witnesses")
    if not set(wits) <= set(pins):
        raise Unsupported("unpinned witness")
    snap = Snapshot(oid=prior.oid, sn=serder.sn, said=serder.said, ilk=Ilks.rot, lastEst=(serder.sn, serder.said),
                    keys=keys, kt=ked["kt"], ndigs=tuple(ked["n"]), nt=ked["nt"], wits=wits, bt=bt,
                    cuts=cuts, adds=adds)
    return Verified(snap, serder, list(sigers), _receipts(serder, wigers, wits))


def witnessed(verified):
    """True when verified's distinct valid receipts meet its own threshold."""
    return len({w.index for w in verified.wigers}) >= verified.snapshot.bt


def transition(prior, serder, sigers, wigers, *, pins):
    """verifyEvent plus the receipt threshold: Incomplete("receipts") below it."""
    verified = verifyEvent(prior, serder, sigers, wigers, pins=pins)
    if not witnessed(verified):
        raise Incomplete("receipts")
    return verified


# --- precedence ---------------------------------------------------------------------------------

def classify(*, accepted, candidate, n, est, tip, intervening, complete):
    """The P8-W G-2 disposition of a distinct authenticated candidate at n
    against the accepted event at n (both ilks), with the accepted last
    establishment sn est, the accepted tip and whether an establishment event
    intervenes between n and the tip. complete means both branches were
    independently accepted by scratch replay and fully witnessed.

    Returns:
        (disposition, reason): ("hold", "recovery" | "precedence" | "incomplete")
            or ("conflict", "establishment"); nothing ever switches history"""
    if accepted == Ilks.rot and candidate == Ilks.rot:            # A1
        return ("conflict", "establishment") if complete else ("hold", "incomplete")
    if candidate == Ilks.rot and accepted == Ilks.ixn and est < n <= tip and not intervening:
        return "hold", "recovery"                                 # A0: eligible for checks only
    return "hold", "precedence"                                   # stale rot, A2 or reverse A0


# --- metered scratch replay ---------------------------------------------------------------------

def kevSnapshot(kever):
    """A Snapshot of an accepted library Kever."""
    return Snapshot(oid=kever.prefixer.qb64, sn=kever.sn, said=kever.serder.said, ilk=kever.ilk,
                    lastEst=(kever.lastEst.s, kever.lastEst.d), keys=tuple(v.qb64 for v in kever.verfers),
                    kt=kever.tholder.sith, ndigs=tuple(d.qb64 for d in kever.ndigers), nt=kever.ntholder.sith,
                    wits=tuple(kever.wits), bt=kever.toader.num, cuts=tuple(kever.cuts), adds=tuple(kever.adds))


class Replayer:
    """Replays events, inception first, into a private disposable Baser through
    a non-lax remote Kevery (local, direct and lax off, no prefixes, its own
    cue deck), one event per step(), with no dispatcher and no escrow
    processing. A witness cue aborts. The store is closed on every exit.

    Parameters:
        events (list): (serder, sigers, wigers) per event
        derive (bool): record Kever.deriveBacks for the last event before it"""

    def __init__(self, events, *, derive=False):
        self.events = list(events)
        self.derive = derive
        self.derived = None
        self.errors = []
        self.kever = None
        self.accepted = False
        self.done = not self.events
        self.closed = True
        self.db = self.kvy = None

    @property
    def error(self):
        return self.errors[-1] if self.errors else None

    def step(self):
        """Feeds the next event. Returns True while more remain."""
        if self.done:
            return False
        try:
            if self.db is None:
                self.db = basing.Baser(name="watchrotation", temp=True, reopen=True)
                self.closed = False
                self.kvy = Kevery(db=self.db, lax=False, local=False, direct=False, cues=decking.Deck())
            serder, sigers, wigers = self.events[len(self.errors)]
            last = len(self.errors) == len(self.events) - 1
            pre = serder.pre
            if last and self.derive and pre in self.db.kevers:
                wits, cuts, adds = self.db.kevers[pre].deriveBacks(serder)
                self.derived = (tuple(wits), tuple(cuts), tuple(adds))
            try:
                self.kvy.processEvent(serder, list(sigers), wigers=list(wigers))
                error = None
            except Exception as ex:
                error = type(ex).__name__
            kinds = [cue.get("kin") for cue in self.kvy.cues]
            self.kvy.cues.clear()
            if "witness" in kinds:
                error = "witness cue"
            self.errors.append(error)
            if error is not None or last:
                self._finish(serder, sigers, wigers)
        except Exception:
            self.errors.append("replay")
            self._close()
            self.done = True
            raise Invalid("replay") from None
        return not self.done

    def run(self):
        while self.step():
            pass
        return self

    def _finish(self, serder, sigers, wigers):
        db, pre, said = self.db, serder.pre, serder.said
        if pre in db.kevers:
            self.kever = kevSnapshot(db.kevers[pre])
        fn = db.fons.get(keys=(pre, said))
        escrowed = any(said in (v.decode() if isinstance(v, bytes) else v)
                       for name in _Escrows for _k, _on, v in getattr(db, name).getTopItemIter(keys=(pre,)))
        self.accepted = (self.error is None and self.kever is not None and self.kever.said == said
                         and db.kels.getLast(keys=pre, on=serder.sn) == said
                         and db.evts.get(keys=(pre, said)) is not None and fn is not None
                         and db.fels.get(keys=pre, on=fn.num) == said
                         and {s.qb64 for s in sigers} <= {s.qb64 for s in db.sigs.get(keys=(pre, said))}
                         and {w.qb64 for w in wigers} <= {w.qb64 for w in db.wigs.get(keys=(pre, said))}
                         and not escrowed)
        self._close()
        self.done = True

    def _close(self):
        if self.db is not None:
            db, self.db, self.kvy = self.db, None, None
            db.close(clear=True)
        self.closed = True

    def matches(self, expect):
        """True when the last event was accepted and the library's Kever equals
        the expected snapshot in every field."""
        return self.accepted and self.kever == expect


class DualReplay:
    """The two mandatory scratch runs for an A0 candidate at n: the tip run
    replays the accepted branch through T then submits the candidate; the
    prefix run replays only through n-1, whose SAID must be the candidate's
    prior. Steps alternate one event at a time. The result is evidence for
    a hold: it never authorizes a live switch.

    Parameters:
        accepted (list): (serder, sigers, wigers) from the inception through T
        candidate (tuple): (serder, sigers, wigers) at n
        n (int): the candidate's sequence number, 1 <= n <= T + 1"""

    def __init__(self, accepted, candidate, *, n):
        if not 1 <= n <= len(accepted) or candidate[0].sn != n:
            raise Invalid("sequence")
        if accepted[n - 1][0].said != candidate[0].ked.get("p"):
            raise Invalid("prior")
        self.tip = Replayer(list(accepted) + [candidate], derive=True)
        self.prefix = Replayer(list(accepted[:n]) + [candidate], derive=True)

    @property
    def done(self):
        return self.tip.done and self.prefix.done

    @property
    def tipDerived(self):
        return self.tip.derived

    @property
    def prefixDerived(self):
        return self.prefix.derived

    def step(self):
        """One event of whichever run is behind. Returns True while more remain."""
        run = self.tip if (not self.tip.done and (self.prefix.done
                                                   or len(self.tip.errors) <= len(self.prefix.errors))) else self.prefix
        run.step()
        return not self.done

    def run(self):
        while self.step():
            pass
        return self
