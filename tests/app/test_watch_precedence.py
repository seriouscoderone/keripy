# -*- encoding: utf-8 -*-
"""
tests.app.test_watch_precedence module

P8-W G-2 (W-141): frozen V0-V9 precedence vectors and real remote Kevery
replay probes, before any watcher rotation support exists.

Each vector is built from deterministic, disposable V2 signers: K0-K3 for the
subject O and the nontransferable witnesses A, B, D and F, pinned to ports
6101-6104. Nothing here listens, connects, or imports the watcher. The frozen
fixtures in tests/app/fixtures/watch_rotation/ hold, per vector, the exact raw
frames, their digest chains, the per-source transcripts, and the actual library
trace of every run: the outcome (exception class and message head) of each
submission, the Kever state, KEL and FEL rows, signatures, witness receipts,
witness lists and every escrow before and after it, plus the deriveBacks
result of the tip and prefix runs for A0 recovery candidates.

Every run replays into its own private, disposable Baser through a non-lax
remote Kevery (lax=False, local=False, direct=False, no local prefixes, its
own cue deck, cues discarded) that is fed one event at a time with
processEvent, exactly as app/watchevidence.py does, and never processes an
escrow. The one exception is the V9 "ld-sweep" run, which calls the library's
own likely-duplicitous escrow sweep twice, as an explicit observation: once as
it is, keeping the row, and once with that probe's escrow timeout at zero,
showing that the ldes escrow can later empty.

The traces are the library's behavior at this commit, not the watcher's
dispositions: the fixtures carry the contract's expected watcher evidence
beside them, and list the clauses that only the later acquisition engine can
show (limits, restart, cut and re-add, fairness).

The tests rebuild every frame and rerun every probe, and require byte-equal
frames and equal traces. Regenerate the fixtures only for a reviewed change,
by calling freeze() from a scratch script under a scratch HOME and TMPDIR.
"""
import hashlib
import json
import re
from pathlib import Path

import pytest
from hio.help import decking

from keri.core import Kevery, Parser, eventing, serdering
from keri.core.coring import Diger, MtrDex
from keri.core.signing import Signer
from keri.db import basing
from keri.kering import Kinds, Version

FIXTURES = Path(__file__).parent / "fixtures" / "watch_rotation"
VECTORS = ("V0", "V1", "V2", "V3", "V4", "V5", "V6", "V7", "V8", "V9")
PORTS = {"A": 6101, "B": 6102, "D": 6103, "F": 6104}

# the escrow and record tables recorded before and after every submission
TABLES = ("ooes", "pses", "pwes", "pdes", "udes", "uwes", "ures", "vres", "ldes", "dels", "qnfs", "misfits",
          "esrs")


# --- deterministic disposable signers ---------------------------------------------------------

def _seed(label):
    """A disposable 32-byte seed derived from a public label; never stored or printed."""
    return hashlib.blake2b(b"keripy W-141 disposable signer " + label.encode(), digest_size=32).digest()


KEYS = tuple(Signer(raw=_seed(f"K{i}"), transferable=True) for i in range(4))
WITS = {name: Signer(raw=_seed(name), transferable=False) for name in PORTS}
A, B, D, F = (WITS[name].verfer.qb64 for name in "ABDF")


def H(k):
    """The next-key commitment to Kk, in the commitment's own Diger code."""
    return Diger(ser=KEYS[k].verfer.qb64b, code=MtrDex.Blake3_256).qb64


def _icp():
    return eventing.incept(keys=[KEYS[0].verfer.qb64], isith="1", ndigs=[H(1)], nsith="1",
                           toad=2, wits=[A, B], kind=Kinds.json, code=MtrDex.Blake3_256)


I0 = _icp()
O = I0.pre


def ixn(sn, prior, data=None):
    """Xn: an interaction at sn extending prior."""
    return eventing.interact(pre=O, dig=prior.said, sn=sn, data=data if data is not None else [],
                             kind=Kinds.json)


def rot(sn, prior, *, key=1, nxt=2, wits=(A, B), cuts=(A,), adds=(D,), toad=2):
    """Rn: a rotation at sn exposing Kkey and committing H(Knxt), built by the library."""
    return eventing.rotate(pre=O, keys=[KEYS[key].verfer.qb64], dig=prior.said, sn=sn, isith="1",
                           ndigs=[H(nxt)] if nxt is not None else [], nsith="1" if nxt is not None else "0",
                           toad=toad, wits=list(wits), cuts=list(cuts), adds=list(adds), kind=Kinds.json)


def forge(serder, **fields):
    """The same event with fields replaced and a fresh SAID, for mutations the
    library's own builder refuses to make."""
    sad = dict(serder.sad)
    sad.update(fields)
    sad["d"] = ""
    return serdering.SerderKERI(sad=sad, makify=True)


def sign(serder, key, index=0, ondex=0):
    """One controller signature by Kkey; ondex None makes it current-only."""
    if ondex is None:
        return KEYS[key].sign(serder.raw, index=index, only=True)
    return KEYS[key].sign(serder.raw, index=index, ondex=ondex)


def receipts(serder, spec):
    """Witness receipts from a spec such as "B0 D1": witness name, then the index."""
    return [WITS[item[0]].sign(serder.raw, index=int(item[1:])) for item in spec.split()]


def frame(serder, sigers, spec):
    return bytes(eventing.messagize(serder, sigers=sigers, wigers=receipts(serder, spec)))


# --- the probe ---------------------------------------------------------------------------------

class Probe:
    """One private disposable Baser and one non-lax remote Kevery."""

    count = 0

    def __init__(self, labels):
        Probe.count += 1
        self.labels = labels
        self.db = basing.Baser(name=f"w141-probe-{Probe.count}", temp=True, reopen=True)
        # the library's temp stores live under a fresh temp directory, never under HOME
        assert self.db.temp and not Path(self.db.path).resolve().is_relative_to(Path.home().resolve())
        self.kvy = Kevery(db=self.db, lax=False, local=False, direct=False, cues=decking.Deck())
        assert not self.kvy.prefixes and not self.kvy.lax and not self.kvy.local and not self.kvy.direct

    def close(self):
        self.db.close(clear=True)

    def submit(self, raw):
        ims = bytearray(raw)
        try:
            dom = Parser(version=Version).parseOneBare(ims=ims, framed=True, processive=False)
        except Exception as ex:
            return dict(stage="parse", error=_error(ex), cues=[])
        if ims:
            return dict(stage="parse", error="trailing bytes", cues=[])
        try:
            self.kvy.processEvent(dom.serder, dom.sigers, wigers=dom.wigers)
            error = None
        except Exception as ex:
            error = _error(ex)
        cues = [cue.get("kin") for cue in self.kvy.cues]
        self.kvy.cues.clear()
        return dict(stage="kevery", error=error, cues=cues)

    def derive(self, serder):
        """Kever.deriveBacks for a candidate against the current tip, without submitting it."""
        if O not in self.db.kevers:
            return dict(error="no kever")
        kever = self.db.kevers[O]
        try:
            wits, cuts, adds = kever.deriveBacks(serder)
        except Exception as ex:
            return dict(error=_error(ex))
        return dict(error=None, tip=kever.sn, wits=self._r(list(wits)), cuts=self._r(list(cuts)),
                    adds=self._r(list(adds)))

    def sweep(self, expired=False):
        """The library's own likely-duplicitous escrow sweep, run once as an
        observation. expired sets this probe's own TimeoutLDE to zero first, as
        if the escrow's time had passed."""
        if expired:
            self.kvy.TimeoutLDE = 0
        try:
            self.kvy.processEscrowDuplicitous()
            error = None
        except Exception as ex:
            error = _error(ex)
        cues = [cue.get("kin") for cue in self.kvy.cues]
        self.kvy.cues.clear()
        return dict(stage="sweep", error=error, cues=cues)

    def state(self):
        db = self.db
        out = {}
        if O in db.kevers:
            k = db.kevers[O]
            out["kever"] = dict(sn=k.sn, said=self._r(k.serder.said), ilk=k.ilk,
                                lastEst=[k.lastEst.s, self._r(k.lastEst.d)],
                                keys=self._r([v.qb64 for v in k.verfers]), kt=k.tholder.sith,
                                ndigs=self._r([d.qb64 for d in k.ndigers]), nt=k.ntholder.sith,
                                wits=self._r(list(k.wits)), cuts=self._r(list(k.cuts)),
                                adds=self._r(list(k.adds)), bt=k.toader.num)
        else:
            out["kever"] = None
        out["kel"] = [[on, self._r(val)] for _keys, on, val in db.kels.getTopItemIter()]
        out["fel"] = [[on, self._r(val)] for _keys, on, val in db.fels.getTopItemIter()]
        out["evts"] = sorted(self._r(keys[1]) for keys, _val in db.evts.getTopItemIter())
        out["fons"] = {self._r(keys[1]): val.num for keys, val in db.fons.getTopItemIter()}
        # dtss holds local timestamps: only which events have one is deterministic
        out["dtss"] = sorted(self._r(keys[1]) for keys, _val in db.dtss.getTopItemIter())
        out["sigs"] = self._sigs(db.sigs)
        out["wigs"] = self._sigs(db.wigs)
        out["wits"] = {self._r(keys[1]): self._r([w.qb64 for w in val]) for keys, val in self._items(db.wits)}
        out["escrows"] = {name: [self._r(list(item)) for item in getattr(db, name).getTopItemIter()]
                          for name in TABLES}
        return out

    @staticmethod
    def _items(suber):
        """Groups a set table's (keys, value) items by key."""
        grouped = {}
        for keys, val in suber.getTopItemIter():
            grouped.setdefault(tuple(keys), []).append(val)
        return list(grouped.items())

    def _sigs(self, suber):
        rows = {}
        for keys, siger in suber.getTopItemIter():
            rows.setdefault(self._r(keys[1]), []).append([siger.index, siger.ondex, siger.qb64])
        return rows

    def _r(self, val):
        """Renders a stored value, naming every known prefix, key, commitment and SAID."""
        if isinstance(val, (list, tuple)):
            return [self._r(v) for v in val]
        if isinstance(val, bytes):
            val = val.decode()
        if isinstance(val, str):
            return self.labels.get(val, val)
        if hasattr(val, "said") and hasattr(val, "raw"):
            return self._r(val.said)
        if hasattr(val, "qb64"):
            return self._r(val.qb64)
        if hasattr(val, "_asdict"):
            return {key: self._r(v) for key, v in val._asdict().items()}
        if hasattr(val, "__dataclass_fields__"):
            return {key: self._r(getattr(val, key)) for key in val.__dataclass_fields__}
        return val


def _error(ex):
    """The exception class and the head of its message, before any event dump."""
    head = re.split(r"[{\n]", str(ex))[0].strip()
    return f"{type(ex).__name__}: {head[:160]}" if head else type(ex).__name__


# --- the vectors -------------------------------------------------------------------------------

def _base_labels():
    labels = {O: "O", **{WITS[n].verfer.qb64: n for n in PORTS}}
    for i, k in enumerate(KEYS):
        labels[k.verfer.qb64] = f"K{i}"
        labels[H(i)] = f"H(K{i})"
    return labels


class Vector:
    """One vector: named frames, digest chains, sources and runs."""

    def __init__(self, name, transcript, expected, deferred=()):
        self.name, self.transcript, self.expected = name, transcript, list([expected])
        self.deferred = list(deferred)
        self.frames, self.events, self.chains, self.sources, self.runs = {}, {}, {}, {}, {}
        self.names = {}

    def add(self, label, serder, sigers, spec, *, raw=None, event=None):
        """Adds a frame. A frame that only varies the attachments of an event
        already added (label "R2.old" beside "R2.new") names the event by the
        first label given for its SAID."""
        self.events[label] = serder
        self.names.setdefault(serder.said, event or label)
        self.frames[label] = raw if raw is not None else frame(serder, sigers, spec)
        return serder

    def chain(self, name, *labels):
        self.chains[name] = [[self.events[l].sn, self.events[l].ilk, l, self.events[l].said,
                              self.events[l].sad.get("p")] for l in labels]

    def run(self, name, *steps):
        self.runs[name] = list(steps)

    def labels(self):
        return {**_base_labels(), **self.names}


def _common(v, n=1, data=None):
    """I0 then X1..Xn under [A, B], each signed by K0 and fully receipted."""
    i0 = v.add("I0", I0, [sign(I0, 0)], "A0 B1")
    prior, out = i0, [i0]
    for sn in range(1, n + 1):
        x = ixn(sn, prior)
        prior = v.add(f"X{sn}", x, [sign(x, 0)], "A0 B1")
        out.append(prior)
    return out


def v0():
    v = Vector("V0", "I0 X1 R2 X3. A supplies 0-1, B 0-3, D 2-3.",
               "Fetch A,B,D once. A[0]/B[1] sign 0-1, B[0]/D[1] sign 2-3. Accept tip 3 with lastEst=2. "
               "Reopen and require a new round.",
               ["Fetch A,B,D once (engine, P8-W step 3)", "Reopen and require a new round (engine, step 3)"])
    i0, x1 = _common(v)
    r2 = rot(2, x1)
    v.add("R2", r2, [sign(r2, 1)], "B0 D1")
    x3 = ixn(3, r2)
    v.add("X3", x3, [sign(x3, 1)], "B0 D1")
    v.chain("accepted", "I0", "X1", "R2", "X3")
    v.sources = {"A": ["I0", "X1"], "B": ["I0", "X1", "R2", "X3"], "D": ["R2", "X3"]}
    v.run("B", "I0", "X1", "R2", "X3")
    v.run("A+D", "I0", "X1", "R2", "X3")
    v.run("A,B,D", "I0", "X1", "I0", "X1", "R2", "X3", "R2", "X3")
    v.run("D-alone", "R2", "X3")
    return v


def v1():
    v = Vector("V1", "R2 with empty cuts/adds, bt=1 then another forward rotation at 3 exposing K2, "
               "cutting B, adding F then D, bt=2.",
               "Sets [A,B] then [A,F,D]. Verify indices 0,2 on last event. Historical receipts stay "
               "under their original order.")
    i0, x1 = _common(v)
    r2 = rot(2, x1, cuts=(), adds=(), toad=1)
    v.add("R2", r2, [sign(r2, 1)], "A0 B1")
    r3 = rot(3, r2, key=2, nxt=3, wits=(A, B), cuts=(B,), adds=(F, D), toad=2)
    v.add("R3", r3, [sign(r3, 2)], "A0 D2")
    v.chain("accepted", "I0", "X1", "R2", "R3")
    v.run("forward", "I0", "X1", "R2", "R3")
    return v


def v2():
    v = Vector("V2", "Independently vary wrong prior, wrong SAID, wrong key, missing or out-of-range ondex, "
               "duplicate index, malformed nt, exhausted next, invalid extra receipt.",
               "Fail each without promotion or false conflict. Capture actual partial-signature escrow "
               "separately.",
               ["Fail the round and reject the source (engine, step 2)"])
    i0, x1 = _common(v)
    r2 = rot(2, x1)
    v.add("R2", r2, [sign(r2, 1)], "B0 D1")
    bad = forge(r2, p=i0.said)
    v.add("R2.prior", bad, [sign(bad, 1)], "B0 D1")
    v.add("R2.said", r2, [], "", raw=v.frames["R2"].replace(r2.said.encode(), x1.said.encode(), 1))
    key = rot(2, x1, key=2, nxt=3)
    v.add("R2.key", key, [sign(key, 2)], "B0 D1")
    v.add("R2.oldkey", r2, [sign(r2, 0)], "B0 D1")
    v.add("R2.noondex", r2, [sign(r2, 1, ondex=None)], "B0 D1")
    v.add("R2.ondex1", r2, [sign(r2, 1, ondex=1)], "B0 D1")
    v.add("R2.dupidx", r2, [sign(r2, 1), sign(r2, 2)], "B0 D1")
    nt = forge(r2, nt="2")
    v.add("R2.nt", nt, [sign(nt, 1)], "B0 D1")
    ex = rot(2, x1, nxt=None)
    v.add("R2.exhausted", ex, [sign(ex, 1)], "B0 D1")
    after = rot(3, ex, key=2, nxt=3, wits=(B, D), cuts=(), adds=())
    v.add("R3.after", after, [sign(after, 2)], "B0 D1")
    v.add("R2.extra", r2, [sign(r2, 1)], "B0 D1 A1")
    v.chain("accepted", "I0", "X1")
    for label in ("R2.prior", "R2.said", "R2.key", "R2.oldkey", "R2.noondex", "R2.ondex1", "R2.dupidx",
                  "R2.nt", "R2.extra"):
        v.run(label, "I0", "X1", label)
    v.run("R2.exhausted", "I0", "X1", "R2.exhausted", "R3.after")
    v.run("control", "I0", "X1", "R2")
    return v


def v3():
    v = Vector("V3", "Duplicate/absent cut, duplicate/existing add, intersection, bt beyond length, bt=0 with "
               "survivors, cut all and bt=0, unpinned F, old indices on R2.",
               "Reject or pause. Zero-witness case stays unavailable even if library accepts. Zero requests to "
               "unpinned endpoints.",
               ["Zero requests to unpinned endpoints (engine, step 2)"])
    i0, x1 = _common(v)
    r2 = rot(2, x1)
    v.add("R2", r2, [sign(r2, 1)], "B0 D1")
    cases = {"cut.dup": dict(br=[A, A]), "cut.absent": dict(br=[F]), "add.dup": dict(ba=[D, D]),
             "add.existing": dict(ba=[B]), "intersect": dict(ba=[A]), "bt.over": dict(bt="3"),
             "bt.zero": dict(bt="0"), "cut.all": dict(br=[A, B], ba=[], bt="0")}
    for case, fields in cases.items():
        ev = forge(r2, **fields)
        v.add(f"R2.{case}", ev, [sign(ev, 1)], "" if case == "cut.all" else "B0 D1")
    unpinned = rot(2, x1, adds=(F,))
    v.add("R2.unpinned", unpinned, [sign(unpinned, 1)], "B0 F1")
    v.add("R2.oldidx", r2, [sign(r2, 1)], "A0 B1")
    v.chain("accepted", "I0", "X1")
    for case in (*cases, "unpinned", "oldidx"):
        v.run(f"R2.{case}", "I0", "X1", f"R2.{case}")
    return v


def v4():
    v = Vector("V4", "Missing D, missing B bridge, full replacement without overlap, missing interior frame, "
               "wrong content length, divergent heights, union of five pins.",
               "No positive answer. No extra client or retry. Test each W-100 limit and limit+1, slow peer "
               "and fairness under two rounds.",
               ["No positive answer, no extra client or retry (engine, step 3)",
                "Wrong Content-Length is an HTTP fault: only its truncated-frame analog is probed here",
                "Union of five pins is a binding refusal before any fetch: no frames (step 2 policy)",
                "Each W-100 limit and limit+1, slow peer, fairness under two rounds (engine, step 3)"])
    i0, x1 = _common(v)
    r2 = rot(2, x1)
    v.add("R2", r2, [sign(r2, 1)], "B0 D1")
    x3 = ixn(3, r2)
    v.add("X3", x3, [sign(x3, 1)], "B0 D1")
    full = rot(2, x1, cuts=(A, B), adds=(D, F))
    v.add("R2.full", full, [sign(full, 1)], "D0 F1")
    fx3 = ixn(3, full)
    v.add("X3.full", fx3, [sign(fx3, 1)], "D0 F1")
    v.add("X3.trunc", x3, [], "", raw=v.frames["X3"][:-10])
    v.chain("accepted", "I0", "X1", "R2", "X3")
    v.chain("replacement", "I0", "X1", "R2.full", "X3.full")
    v.sources = {"missing.D": {"A": ["I0", "X1"], "B": ["I0", "X1", "R2", "X3"]},
                 "missing.B.bridge": {"A": ["I0", "X1"], "B": ["I0", "X1"], "D": ["R2", "X3"]},
                 "full.replacement": {"A": ["I0", "X1"], "B": ["I0", "X1"], "D": ["R2.full", "X3.full"],
                                      "F": ["R2.full", "X3.full"]},
                 "missing.interior": {"A": ["I0", "X1"], "B": ["I0", "X1", "X3"], "D": ["R2", "X3"]},
                 "wrong.length": {"A": ["I0", "X1"], "B": ["I0", "X1", "R2", "X3.trunc"], "D": ["R2", "X3"]},
                 "divergent.heights": {"A": ["I0", "X1"], "B": ["I0", "X1", "R2", "X3"], "D": ["R2"]}}
    for case, sources in v.sources.items():
        for src, labels in sources.items():
            v.run(f"{case}/{src}", *labels)
        v.run(f"{case}/union", *[l for labels in sources.values() for l in labels])
    return v


def v5():
    v = Vector("V5", "Accepted I0 X1 X2 X3 then rot at 2 with p=X1, unchanged [A,B] and bt=2. Also n=T.",
               "Compare actual A0 tip acceptance with prefix replay. Record leftovers. Durable recovery hold, "
               "unchanged live tip, no conflict.",
               ["Durable recovery hold, unchanged live tip (engine, step 2)"])
    i0, x1, x2, x3 = _common(v, 3)
    r2 = rot(2, x1, cuts=(), adds=())
    v.add("R2", r2, [sign(r2, 1)], "A0 B1")
    r3 = rot(3, x2, cuts=(), adds=())
    v.add("R3", r3, [sign(r3, 1)], "A0 B1")
    v.chain("accepted", "I0", "X1", "X2", "X3")
    v.chain("recovery.2", "I0", "X1", "R2")
    v.chain("recovery.T", "I0", "X1", "X2", "R3")
    v.run("tip.R2", "I0", "X1", "X2", "X3", ("derive", "R2"), "R2")
    v.run("prefix.R2", "I0", "X1", ("derive", "R2"), "R2")
    v.run("tip.R3", "I0", "X1", "X2", "X3", ("derive", "R3"), "R3")
    v.run("prefix.R3", "I0", "X1", "X2", ("derive", "R3"), "R3")
    return v


def v6():
    v = Vector("V6", "Same at 2 with R2. Run B[0]/D[1] then separate A[0]/B[1] receipts.",
               "Tip deriveBacks returns [A,B], prefix [B,D]. Record actual differing witness acceptance or "
               "escrow. Never grant live recovery even if one passes.",
               ["Never grant live recovery (engine, step 2)"])
    i0, x1, x2, x3 = _common(v, 3)
    r2 = rot(2, x1)
    v.add("R2.new", r2, [sign(r2, 1)], "B0 D1", event="R2")
    v.add("R2.old", r2, [sign(r2, 1)], "A0 B1")
    v.chain("accepted", "I0", "X1", "X2", "X3")
    v.chain("recovery.2", "I0", "X1", "R2.new")  # the event is named R2
    for receipts_ in ("new", "old"):
        v.run(f"tip.{receipts_}", "I0", "X1", "X2", "X3", ("derive", f"R2.{receipts_}"), f"R2.{receipts_}")
        v.run(f"prefix.{receipts_}", "I0", "X1", ("derive", f"R2.{receipts_}"), f"R2.{receipts_}")
    return v


def v7():
    v = Vector("V7", "Accepted I0 X1 X2 R3 then competing rot at 2 with p=X1. Also try n=E, bad p and n>T+1.",
               "E=3 excludes A0 at 2. No stale-triggered latch. Test same-height A1 separately. Missing "
               "predecessor and out-of-order escrow never advance.",
               ["No stale-triggered latch (engine, step 2)"])
    i0, x1, x2 = _common(v, 2)
    r3 = rot(3, x2)
    v.add("R3", r3, [sign(r3, 1)], "B0 D1")
    r2c = rot(2, x1, nxt=3)
    v.add("R2c", r2c, [sign(r2c, 1)], "B0 D1")
    r3c = rot(3, x2, nxt=3)
    v.add("R3c", r3c, [sign(r3c, 1)], "B0 D1")
    r4 = rot(4, x1, key=2, nxt=3, wits=(B, D), cuts=(), adds=())
    v.add("R4.badp", r4, [sign(r4, 2)], "B0 D1")
    r5 = rot(5, r3, key=2, nxt=3, wits=(B, D), cuts=(), adds=())
    v.add("R5", r5, [sign(r5, 2)], "B0 D1")
    v.chain("accepted", "I0", "X1", "X2", "R3")
    v.chain("competing.R3c", "I0", "X1", "X2", "R3c")
    base = ("I0", "X1", "X2", "R3")
    v.run("stale.R2c", *base, ("derive", "R2c"), "R2c")
    v.run("a1.R3c", *base, ("derive", "R3c"), "R3c")
    v.run("branch.R3c", "I0", "X1", "X2", "R3c")
    v.run("badp.R4", *base, "R4.badp")
    v.run("ooo.R5", *base, "R5")
    return v


def v8():
    v = Vector("V8", "R2 and R'2 after I0 X1 in both orders and concurrent. Remove D receipt from second in a "
               "separate run.",
               "Two complete branch proofs latch conflict atomically. Partial pair holds. Third candidate "
               "cannot replace either. Survive restart, cut and re-add.",
               ["Atomic latch, survive restart, cut and re-add (engine, step 2 and 3)"])
    i0, x1 = _common(v)
    r2 = rot(2, x1)
    v.add("R2", r2, [sign(r2, 1)], "B0 D1")
    r2p = rot(2, x1, nxt=3)
    v.add("R'2", r2p, [sign(r2p, 1)], "B0 D1")
    v.add("R'2.partial", r2p, [sign(r2p, 1)], "B0")
    r2pp = rot(2, x1, nxt=0)
    v.add("R''2", r2pp, [sign(r2pp, 1)], "B0 D1")
    v.chain("branch.R2", "I0", "X1", "R2")
    v.chain("branch.R'2", "I0", "X1", "R'2")
    v.chain("third.R''2", "I0", "X1", "R''2")
    v.run("order.R2-R'2", "I0", "X1", "R2", "R'2", "R''2")
    v.run("order.R'2-R2", "I0", "X1", "R'2", "R2", "R''2")
    v.run("branch.R2", "I0", "X1", "R2")
    v.run("branch.R'2", "I0", "X1", "R'2")
    v.run("branch.R'2.partial", "I0", "X1", "R'2.partial")
    v.run("order.R2-R'2.partial", "I0", "X1", "R2", "R'2.partial")
    return v


def v9():
    v = Vector("V9", "X2 versus R2 both orders, two different signed X2, duplicate X2, invalid alternate, "
               "partial witness escrow, likely duplicity escrow and later removal.",
               "Apply A2 and reverse A0, preserve evidence, no stale or escrow-only conflict. Identical "
               "duplicate idempotent.",
               ["Preserve evidence, no escrow-only conflict (engine, step 2)"])
    i0, x1 = _common(v)
    x2 = ixn(2, x1)
    v.add("X2", x2, [sign(x2, 0)], "A0 B1")
    x2b = ixn(2, x1, data=[dict(n="alternate")])
    v.add("X2b", x2b, [sign(x2b, 0)], "A0 B1")
    x2c = ixn(2, x1, data=[dict(n="invalid")])
    v.add("X2c.badsig", x2c, [sign(x2c, 3)], "A0 B1")
    v.add("X2.partial", x2, [sign(x2, 0)], "A0")
    r2 = rot(2, x1)
    v.add("R2", r2, [sign(r2, 1)], "B0 D1")
    v.add("R2.old", r2, [sign(r2, 1)], "A0 B1")
    v.chain("interaction", "I0", "X1", "X2")
    v.chain("rotation", "I0", "X1", "R2")
    v.run("x-then-r", "I0", "X1", "X2", ("derive", "R2"), "R2")
    v.run("x-then-r.old", "I0", "X1", "X2", ("derive", "R2.old"), "R2.old")
    v.run("r-then-x", "I0", "X1", "R2", "X2")
    v.run("two-x", "I0", "X1", "X2", "X2b")
    v.run("dup-x", "I0", "X1", "X2", "X2")
    v.run("invalid-alt", "I0", "X1", "X2", "X2c.badsig")
    v.run("partial", "I0", "X1", "X2.partial")
    v.run("ld-sweep", "I0", "X1", "X2", "X2b", ("sweep",), ("sweep", "expired"))
    return v


BUILDERS = dict(V0=v0, V1=v1, V2=v2, V3=v3, V4=v4, V5=v5, V6=v6, V7=v7, V8=v8, V9=v9)


def replay(v):
    """Runs every run of v, each in its own probe, and returns the traces."""
    labels = v.labels()
    traces = {}
    for name, steps in v.runs.items():
        probe = Probe(labels)
        try:
            trace = [dict(step="start", state=probe.state())]
            for step in steps:
                if isinstance(step, tuple) and step[0] == "derive":
                    trace.append(dict(step=f"derive {step[1]}", derive=probe.derive(v.events[step[1]])))
                elif isinstance(step, tuple) and step[0] == "sweep":
                    expired = step[1:] == ("expired",)
                    trace.append(dict(step="sweep ldes" + (" expired" if expired else ""),
                                      outcome=probe.sweep(expired=expired), state=probe.state()))
                else:
                    trace.append(dict(step=step, outcome=probe.submit(v.frames[step]), state=probe.state()))
            traces[name] = trace
        finally:
            probe.close()
    return traces


def document(v):
    labels = v.labels()
    return dict(vector=v.name, contract=dict(transcript=v.transcript, expected=v.expected),
                deferred=v.deferred, subject=O, pins={n: dict(aid=WITS[n].verfer.qb64, port=p)
                                                         for n, p in PORTS.items()},
                labels={label: aid for aid, label in sorted(labels.items(), key=lambda kv: kv[1])},
                frames={label: raw.decode() for label, raw in v.frames.items()},
                chains=v.chains, sources=v.sources,
                runs={name: [list(s) if isinstance(s, tuple) else s for s in steps]
                      for name, steps in v.runs.items()},
                traces=replay(v))


def freeze(root=FIXTURES):
    """Writes every vector's document. Only for a reviewed change; never from a test."""
    root.mkdir(parents=True, exist_ok=True)
    for name, build in BUILDERS.items():
        (root / f"{name}.json").write_text(dumps(document(build())))


def dumps(doc):
    """JSON with one line per frame, chain row and trace step, for review."""
    out = ["{"]
    keys = list(doc)
    for n, key in enumerate(keys):
        val = doc[key]
        end = "," if n < len(keys) - 1 else ""
        if key in ("frames", "chains", "traces") and val:
            out.append(f" {json.dumps(key)}: {{")
            items = list(val.items())
            for m, (k, v) in enumerate(items):
                sep = "," if m < len(items) - 1 else ""
                if key == "frames":
                    out.append(f"  {json.dumps(k)}: {json.dumps(v)}{sep}")
                else:
                    rows = ",\n".join(f"   {json.dumps(row)}" for row in v)
                    out.append(f"  {json.dumps(k)}: [\n{rows}\n  ]{sep}")
            out.append(f" }}{end}")
        else:
            out.append(f" {json.dumps(key)}: {json.dumps(val)}{end}")
    out.append("}")
    return "\n".join(out) + "\n"


def frozen(name):
    return json.loads((FIXTURES / f"{name}.json").read_text())


@pytest.fixture(scope="module")
def live():
    """Every vector rebuilt and replayed once at this commit."""
    return {name: json.loads(json.dumps(document(build()))) for name, build in BUILDERS.items()}


def runs(live, name):
    return live[name]["traces"]


def last(trace):
    return trace[-1]


def at(trace, step):
    """The last trace entry for step."""
    return [t for t in trace if t["step"] == step][-1]


def tip(entry):
    k = entry["state"]["kever"]
    return k and (k["sn"], k["said"])


def escrowed(entry):
    return {name: len(rows) for name, rows in entry["state"]["escrows"].items() if rows and name != "esrs"}


def error(entry):
    e = entry["outcome"]["error"]
    return e and e.split(":")[0]


# --- the frozen vectors reproduce ----------------------------------------------------------------

def test_g2_fixtures_cover_v0_to_v9_and_hold_no_signing_seed():
    assert sorted(p.stem for p in FIXTURES.glob("*.json")) == list(VECTORS)
    secrets = [k.qb64 for k in KEYS] + [w.qb64 for w in WITS.values()]
    secrets += [_seed(label).hex() for label in ("K0", "K1", "K2", "K3", *PORTS)]
    for path in FIXTURES.glob("*.json"):
        text = path.read_text()
        assert not any(secret in text for secret in secrets), path.name


@pytest.mark.parametrize("name", VECTORS)
def test_g2_frames_chains_and_sources_rebuild_byte_for_byte(live, name):
    want, got = frozen(name), live[name]
    for key in ("vector", "contract", "deferred", "subject", "pins", "labels", "frames", "chains", "sources",
                "runs"):
        assert got[key] == want[key], key
    for label, raw in want["frames"].items():
        if label not in ("R2.said", "X3.trunc"):     # the two deliberately broken frames
            assert serdering.SerderKERI(raw=raw.encode()).said in want["labels"].values(), label


@pytest.mark.parametrize("name", VECTORS)
def test_g2_every_trace_reproduces_on_this_commit(live, name):
    want = frozen(name)["traces"]
    assert list(live[name]["traces"]) == list(want)
    for run, trace in want.items():
        assert live[name]["traces"][run] == trace, run


def test_g2_each_probe_is_a_private_non_lax_remote_kevery_that_processes_no_escrow(monkeypatch):
    """Every escrow processor of the library fails the test if called, except
    the one observation sweep of V9 ld-sweep, which is excluded here."""
    called = []
    for attr in dir(Kevery):
        if attr.startswith("processEscrow"):
            monkeypatch.setattr(Kevery, attr, lambda self, *a, _n=attr, **k: called.append(_n))
    seen = []
    original = Kevery.__init__

    def spy(self, *a, **k):
        original(self, *a, **k)
        seen.append(self)

    monkeypatch.setattr(Kevery, "__init__", spy)
    for name, build in BUILDERS.items():
        v = build()
        v.runs.pop("ld-sweep", None)
        replay(v)
    assert called == []
    assert seen and all(not k.lax and not k.local and not k.direct and not k.prefixes for k in seen)
    assert len({id(k.db) for k in seen}) == len(seen)        # one private store per run


# --- what the library actually does, vector by vector ----------------------------------------

def test_v0_any_source_order_reaching_r2_accepts_tip_3_and_the_library_has_no_bridge_rule(live):
    r = runs(live, "V0")
    for run in ("B", "A+D", "A,B,D"):
        end = last(r[run])["state"]
        assert end["kever"]["sn"] == 3 and end["kever"]["lastEst"] == [2, "R2"]
        assert end["kever"]["wits"] == ["B", "D"] and end["wits"] == {"I0": ["A", "B"], "R2": ["B", "D"]}
        assert {said: sorted(i for i, _o, _s in rows) for said, rows in end["wigs"].items()} == {
            "I0": [0, 1], "X1": [0, 1], "R2": [0, 1], "X3": [0, 1]}
        assert escrowed(last(r[run])) == {}
    # A then D bridges nothing, yet the library accepts: the bridge rule is the watcher's
    assert last(r["A+D"])["state"]["kel"] == last(r["B"])["state"]["kel"]
    assert [error(t) for t in r["D-alone"][1:]] == ["OutOfOrderError"] * 2
    assert escrowed(last(r["D-alone"])) == {"ooes": 2} and last(r["D-alone"])["state"]["kever"] is None


def test_v1_sets_ab_then_afd_and_the_last_event_carries_indices_0_and_2(live):
    end = last(runs(live, "V1")["forward"])["state"]
    assert end["wits"] == {"I0": ["A", "B"], "R2": ["A", "B"], "R3": ["A", "F", "D"]}
    assert end["kever"]["wits"] == ["A", "F", "D"] and end["kever"]["bt"] == 2
    assert [i for i, _o, _s in end["wigs"]["R3"]] == [0, 2]
    assert [i for i, _o, _s in end["wigs"]["R2"]] == [0, 1] and [i for i, _o, _s in end["wigs"]["X1"]] == [0, 1]


def test_v2_each_mutation_fails_without_promotion_or_a_false_conflict_except_two_library_gaps(live):
    r = runs(live, "V2")
    expect = {"R2.prior": ("MisdigestError", {}), "R2.said": ("ExtractionError", {}),
              "R2.key": ("MissingSignatureError", {"pses": 1}), "R2.oldkey": ("ValidationError", {}),
              "R2.noondex": ("MissingSignatureError", {"pses": 1}),
              "R2.ondex1": ("MissingSignatureError", {"pses": 1}), "R2.nt": ("ValidationError", {})}
    for run, (exc, escrows) in expect.items():
        end = last(r[run])
        assert (error(end), escrowed(end), tip(end)) == (exc, escrows, (1, "X1")), run
        assert [row for row in end["state"]["kel"] if row[0] == 2] == []
    assert last(r["R2.said"])["outcome"]["stage"] == "parse"
    # the partial-signature escrow holds the signed event and its receipts, not a KEL row
    held = last(r["R2.noondex"])["state"]
    assert held["escrows"]["pses"] == [[["I0"], 2, "R2"]] and held["wigs"]["R2"] and "R2" in held["evts"]
    # library gaps the watcher must close itself: a duplicate controller index and an invalid
    # extra receipt are accepted as long as one valid signature and the threshold verify
    for run in ("R2.dupidx", "R2.extra"):
        end = last(r[run])
        assert error(end) is None and tip(end) == (2, "R2") and escrowed(end) == {}, run
    assert [i for i, _o, _s in last(r["R2.extra"])["state"]["wigs"]["R2"]] == [0, 1]
    assert len(last(r["R2.dupidx"])["state"]["sigs"]["R2"]) == 1
    # an exhausted next set is accepted, and nothing rotates after it
    ex = r["R2.exhausted"]
    assert error(ex[-2]) is None and ex[-2]["state"]["kever"]["ndigs"] == []
    assert error(ex[-1]) == "ValidationError" and tip(ex[-1]) == (2, "R2.exhausted")
    assert not any(t["state"]["escrows"]["ldes"] for run in r.values() for t in run if "state" in t)


def test_v3_witness_set_mutations_reject_or_escrow_but_the_library_accepts_three(live):
    r = runs(live, "V3")
    for case in ("cut.dup", "cut.absent", "add.dup", "add.existing", "intersect", "bt.over", "bt.zero"):
        end = last(r[f"R2.{case}"])
        assert error(end) in ("ValidationError", "ValueError") and tip(end) == (1, "X1"), case
        assert escrowed(end) == {}, case
    cut = last(r["R2.cut.all"])["state"]["kever"]
    assert (cut["sn"], cut["wits"], cut["bt"]) == (2, [], 0)    # accepted: unavailable for the watcher
    unpinned = last(r["R2.unpinned"])["state"]["kever"]
    assert (unpinned["sn"], unpinned["wits"]) == (2, ["B", "F"])  # accepted: F is not pinned for O here
    old = last(r["R2.oldidx"])
    assert error(old) == "MissingWitnessSignatureError" and escrowed(old) == {"pwes": 1} and tip(old) == (1, "X1")


def test_v4_transcript_faults_the_library_cannot_see(live):
    r, doc = runs(live, "V4"), live["V4"]
    assert doc["deferred"] and set(doc["sources"]) == {
        "missing.D", "missing.B.bridge", "full.replacement", "missing.interior", "wrong.length",
        "divergent.heights"}
    # with no bridge from one source, or a complete replacement, the library still accepts tip 3
    assert tip(last(r["missing.B.bridge/union"])) == (3, "X3")
    replaced = last(r["full.replacement/union"])["state"]["kever"]
    assert (replaced["sn"], replaced["wits"]) == (3, ["D", "F"])
    # a source's own detached suffix never advances
    for run in ("missing.B.bridge/D", "full.replacement/D", "full.replacement/F", "missing.interior/D"):
        assert last(r[run])["state"]["kever"] is None and escrowed(last(r[run])) == {"ooes": 2}, run
    gap = r["missing.interior/union"]
    first = next(t for t in gap if t["step"] == "X3")
    assert error(first) == "OutOfOrderError" and tip(first) == (1, "X1")      # B's X3 arrives before R2
    assert tip(last(gap)) == (3, "X3") and escrowed(last(gap)) == {"ooes": 1}   # the leftover escrow stays
    trunc = at(r["wrong.length/B"], "X3.trunc")
    assert trunc["outcome"]["stage"] == "parse" and error(trunc) == "ExtractionError" and tip(trunc) == (2, "R2")
    assert tip(last(r["divergent.heights/D"])) is None


def test_v5_unchanged_witness_recovery_is_accepted_at_the_tip_and_leaves_the_displaced_rows(live):
    r = runs(live, "V5")
    for n, run in ((2, "R2"), (3, "R3")):
        t, p = last(r[f"tip.{run}"]), last(r[f"prefix.{run}"])
        assert error(t) is None and error(p) is None
        assert t["state"]["kever"] == p["state"]["kever"] and t["state"]["kever"]["lastEst"] == [n, run]
        assert at(r[f"tip.{run}"], f"derive {run}")["derive"]["wits"] == ["A", "B"]
        kel = t["state"]["kel"]
        assert [s for s, said in kel if said == run] == [n]
        assert [said for s, said in kel if s == n] == [f"X{n}", run]          # the displaced row stays at n
        assert [said for s, said in kel if s > n] == ["X3"][: 3 - n]          # and so does the leftover above
        assert t["state"]["fel"][-1] == [4, run] and p["state"]["fel"][-1] == [n, run]
        assert escrowed(t) == {} and escrowed(p) == {}


def test_v6_the_non_advancing_witness_trap_tip_and_prefix_disagree(live):
    r = runs(live, "V6")
    tip_d = at(r["tip.new"], "derive R2.new")["derive"]
    pre_d = at(r["prefix.new"], "derive R2.new")["derive"]
    assert (tip_d["tip"], tip_d["wits"], tip_d["cuts"], tip_d["adds"]) == (3, ["A", "B"], [], [])
    assert (pre_d["tip"], pre_d["wits"], pre_d["cuts"], pre_d["adds"]) == (1, ["B", "D"], ["A"], ["D"])
    # new-set receipts: escrowed at the tip, accepted at the prefix
    assert error(last(r["tip.new"])) == "MissingWitnessSignatureError" and tip(last(r["tip.new"])) == (3, "X3")
    assert escrowed(last(r["tip.new"])) == {"pwes": 1}
    assert error(last(r["prefix.new"])) is None and last(r["prefix.new"])["state"]["kever"]["wits"] == ["B", "D"]
    # old-set receipts: accepted at the tip under [A,B] although R2 cuts A and adds D
    told = last(r["tip.old"])["state"]
    assert error(last(r["tip.old"])) is None and told["kever"]["sn"] == 2 and told["kever"]["said"] == "R2"
    assert (told["kever"]["wits"], told["kever"]["cuts"], told["kever"]["adds"]) == (["A", "B"], [], [])
    assert told["wits"]["R2"] == ["A", "B"]
    assert error(last(r["prefix.old"])) == "MissingWitnessSignatureError"
    assert escrowed(last(r["prefix.old"])) == {"pwes": 1}


def test_v7_e_3_excludes_a0_at_2_and_a1_needs_independent_branches(live):
    r = runs(live, "V7")
    for run in ("stale.R2c", "a1.R3c"):
        end = last(r[run])
        assert error(end) == "LikelyDuplicitousError" and tip(end) == (3, "R3") and escrowed(end) == {"ldes": 1}
    assert tip(last(r["branch.R3c"])) == (3, "R3c") and escrowed(last(r["branch.R3c"])) == {}
    assert error(last(r["badp.R4"])) == "MisdigestError" and tip(last(r["badp.R4"])) == (3, "R3")
    assert error(last(r["ooo.R5"])) == "OutOfOrderError" and escrowed(last(r["ooo.R5"])) == {"ooes": 1}
    assert tip(last(r["ooo.R5"])) == (3, "R3")


def test_v8_neither_rotation_supersedes_the_other_in_either_order(live):
    r = runs(live, "V8")
    for run, first, second in (("order.R2-R'2", "R2", "R'2"), ("order.R'2-R2", "R'2", "R2")):
        trace = r[run]
        assert error(at(trace, first)) is None and error(at(trace, second)) == "LikelyDuplicitousError"
        assert error(at(trace, "R''2")) == "LikelyDuplicitousError"
        assert tip(last(trace)) == (2, first) and escrowed(last(trace)) == {"ldes": 2}
        assert [said for s, said in last(trace)["state"]["kel"] if s == 2] == [first]
    assert tip(last(r["branch.R2"])) == (2, "R2") and tip(last(r["branch.R'2"])) == (2, "R'2")
    partial = last(r["branch.R'2.partial"])
    assert error(partial) == "MissingWitnessSignatureError" and escrowed(partial) == {"pwes": 1}
    assert error(last(r["order.R2-R'2.partial"])) == "LikelyDuplicitousError"


def test_v9_interactions_supersede_nothing_and_escrow_proves_no_conflict(live):
    r = runs(live, "V9")
    xr = r["x-then-r"]
    assert at(xr, "derive R2")["derive"]["wits"] == ["A", "B"]
    assert error(last(xr)) == "MissingWitnessSignatureError" and tip(last(xr)) == (2, "X2")
    old = last(r["x-then-r.old"])["state"]["kever"]           # reverse A0 accepted under the old set
    assert (old["sn"], old["said"], old["wits"]) == (2, "R2", ["A", "B"])
    for run in ("r-then-x", "two-x", "invalid-alt"):
        end = last(r[run])
        assert error(end) == "LikelyDuplicitousError" and escrowed(end) == {"ldes": 1}, run
    assert tip(last(r["r-then-x"])) == (2, "R2")
    # an invalid signature is escrowed as likely duplicitous before any verification
    assert last(r["invalid-alt"])["state"]["escrows"]["ldes"] == [[["I0"], 2, "X2c.badsig"]]
    dup = r["dup-x"]
    assert error(dup[-1]) is None and dup[-1]["state"] == dup[-2]["state"]
    assert error(last(r["partial"])) == "MissingWitnessSignatureError" and escrowed(last(r["partial"])) == {"pwes": 1}
    sweep = r["ld-sweep"]
    assert escrowed(at(sweep, "sweep ldes")) == {"ldes": 1}
    assert escrowed(at(sweep, "sweep ldes expired")) == {} and tip(last(sweep)) == (2, "X2")
