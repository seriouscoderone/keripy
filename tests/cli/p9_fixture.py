# -*- encoding: utf-8 -*-
"""
tests.cli.p9_fixture module

Test-only writer and orchestration barriers for the P9 group observation
proof (ADR-015, W-151 / P9-D; P9-staged-plan section G4). Never imported by
runtime code, and no runtime code carries a hook for it.

``GroupFixture`` builds independent disposable member keystores and drives
one real KERI 2.0, JSON, nondelegated, unwitnessed two-of-three group
inception through the library: each member's own Habery, the proposer's
``Counselor.start``, the cosigner's independent signature, the proposer's
``Parser``/``Kevery`` acceptance and the existing Counselor escrow
processors. Positive evidence is only ever written by that machinery,
never by inserting rows. ``tamper`` is the one exception, for negative
tests, and is named as such.

Every writable open happens inside an exclusive lease on that keystore's
Keeper and Baser claims (the same claims, lock identities and installation
lock root a reader takes shared), acquired before the store opens and
released after it closes. ``hold`` exposes that lease as a barrier: while
it is held, readers of the observed keystore are busy.

The fixture assumes the process is already isolated. It refuses to run
unless the installation lock root and every store it would open or lease
resolve under the given scratch root, whether the process got there by a
scratch HOME (the alternate head) or by patched store heads.

Public API for the proof (P9-D tests, P9-E clients):

* ``GroupFixture(root, prefix, ...)`` creates the members and exchanges
  their verified KELs.
* ``propose()`` returns the public ``Target`` (keystore name and base, pre,
  sn 0, said) of the pending inception in the proposer's keystore.
* ``cosign(target)`` returns the cosigner's independently signed copy of
  the identical inception.
* ``accept(target, signed, stop=...)`` feeds it to the proposer and advances
  the existing escrow machinery to the requested stop point, bounded by a
  deadline.
* ``hold()`` takes the writer lease without opening anything, as a barrier.
* ``evidence(target)`` reads the authoritative rows directly, under a
  shared lease, for comparison with what clients report.
"""
import contextlib
import os
import signal
import threading
import time
from dataclasses import dataclass

from keri.app import configing, habbing, keeping, notifying, storing
from keri.app.grouping import Counselor
from keri.cli.common.runtime import installation_lock_root
from keri.cli.services.locking import Lease, lock_identity
from keri.cli.services.storage import resolve_store_path
from keri.cli.services.types import AccessMode, ResourceClaim
from keri.core import Diger, Kevery, Number, Parser, Prefixer, SerderKERI
from keri.db import basing
from keri.kering import Kinds, Vrsn_2_0
from keri.vdr import eventing as veventing

STORE_CLASSES = (keeping.Keeper, basing.Baser, veventing.Reger, configing.Configer, notifying.Noter,
                 storing.Mailboxer)
GROUP = "group"
DEADLINE_S = 30.0

# Stop points of ``accept``.
ACCEPTED_ONLY = "accepted"            # Kevery acceptance; no Counselor step
WITNESS_ESCROW = "witness-escrow"     # then processPartialSignedEscrow only: gpwe, no cgms
COMPLETE = "complete"                 # the existing escrow machinery to cgms
STOPS = (ACCEPTED_ONLY, WITNESS_ESCROW, COMPLETE)


class FixtureError(AssertionError):
    """The writer could not establish the requested protocol state."""


@dataclass(frozen=True)
class Target:
    """The public coordinates of one group inception in one keystore."""
    name: str
    base: str
    pre: str
    sn: int
    said: str


def _inside(path, root):
    real = os.path.realpath(path)
    return real == root or real.startswith(root + os.sep)


def require_isolation(root, name="p9-probe", base=""):
    """Refuse unless the installation lock root and every store class's
    resolved directory for (name, base) lie under ``root``. Creates nothing."""
    root = os.path.realpath(root)
    lock = installation_lock_root(keeping.Keeper)
    paths = [lock] + [resolve_store_path(klas, name=name, base=base).path for klas in STORE_CLASSES]
    outside = [path for path in paths if not _inside(path, root)]
    if outside:
        raise FixtureError(f"paths outside the scratch root: {outside}")
    return lock


def _claims(root, name, base, mode):
    require_isolation(root, name, base)
    claims = []
    for kind, klas in (("ks", keeping.Keeper), ("db", basing.Baser)):
        path = resolve_store_path(klas, name=name, base=base).path
        claims.append(ResourceClaim(kind=kind, path=path, mode=mode, identity=lock_identity(path=path)))
    return claims


@contextlib.contextmanager
def lease(root, name, base="", *, mode=AccessMode.WRITE, timeout_s=DEADLINE_S):
    """Hold the claims a reader of keystore (name, base) takes, in ``mode``,
    after checking they resolve under ``root``. Nothing is opened."""
    held = Lease(installation_lock_root(keeping.Keeper), _claims(root, name, base, mode))
    held.acquire(deadline=time.monotonic() + timeout_s)
    try:
        yield held
    finally:
        held.release()


@contextlib.contextmanager
def bounded(timeout_s, what):
    """One deadline over a whole writer step, armed before its lease is
    requested and yielded for the cooperative checks between steps. On the
    main thread of a POSIX process an ITIMER_REAL interval timer also
    interrupts a step that never returns (the Parser, a processor, the
    writer's close or the lease release), raising FixtureError there; the
    timer is disarmed and the previous SIGALRM handler restored on every
    exit. Refuses to run over a timer someone else armed."""
    deadline = time.monotonic() + timeout_s
    armed = hasattr(signal, "setitimer") and threading.current_thread() is threading.main_thread()
    if not armed:
        yield deadline
        return
    if signal.getitimer(signal.ITIMER_REAL)[0] > 0:
        raise FixtureError("an interval timer is already armed in this process")
    live = [True]

    def expire(signum, frame):
        if live[0]:
            raise FixtureError(f"the writer did not finish {what} before its deadline")

    previous = signal.signal(signal.SIGALRM, expire)
    signal.setitimer(signal.ITIMER_REAL, max(timeout_s, 0.001))
    try:
        yield deadline
    finally:
        live[0] = False                         # a late signal is now harmless
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


@contextlib.contextmanager
def writable(root, name, base="", *, timeout_s=DEADLINE_S, **kwa):
    """One member's writable Habery, opened under its exclusive lease and
    closed before the lease is released."""
    with lease(root, name, base, timeout_s=timeout_s):
        hby = habbing.Habery(name=name, base=base, temp=False, free=True, **kwa)
        try:
            yield hby
        finally:
            hby.close()


class GroupFixture:
    """Three independent member keystores and one group inception.

    ``proposer`` and ``cosigner`` are member indexes. The proposer's keystore
    is the observed one; the group is local there. ``version``, ``kind``,
    ``delegated`` and ``witnessed`` exist to build the refusal vectors; the
    positive vector is the default: KERI 2.0, JSON, no delegation, no
    witnesses. ``bran`` encrypts every member keystore with that passcode."""

    def __init__(self, root, prefix="p9", *, base="", proposer=0, cosigner=1, version=Vrsn_2_0, kind=Kinds.json,
                 delegated=False, witnessed=False, bran=None):
        self.root = os.path.realpath(root)
        self.lock_root = require_isolation(self.root)
        if {proposer, cosigner} - {0, 1, 2} or proposer == cosigner:
            raise ValueError("proposer and cosigner must be distinct member indexes 0-2")
        self.base, self.version, self.kind, self.bran = base, version, kind, bran
        self.proposer, self.cosigner = proposer, cosigner
        self.names = tuple(f"{prefix}-m{i}" for i in (1, 2, 3))
        self.mids = []
        kels = []
        for name in self.names:
            with writable(self.root, name, base, version=version, bran=bran) as hby:
                hab = hby.makeHab(name="member", transferable=True, version=version)
                self.mids.append(hab.pre)
                kels.append(bytes(hab.msgOwnEvent(sn=0, framed=True, gvrsn=version)))
        self.delpre = self.wits = None
        extra = []
        if delegated:
            with writable(self.root, f"{prefix}-delegator", base, version=version, bran=bran) as hby:
                hab = hby.makeHab(name="delegator", transferable=True, version=version)
                self.delpre = hab.pre
                extra.append(bytes(hab.msgOwnEvent(sn=0, framed=True, gvrsn=version)))
        if witnessed:
            with writable(self.root, f"{prefix}-witness", base, version=version, bran=bran) as hby:
                hab = hby.makeHab(name="witness", transferable=False, version=version)
                self.wits = [hab.pre]
        for i, name in enumerate(self.names):
            with writable(self.root, name, base, version=version, bran=bran) as hby:
                for j, kel in enumerate(kels + extra):
                    if j != i:
                        Parser(version=version).parse(ims=bytearray(kel),
                                                      kvy=Kevery(db=hby.db, lax=True, local=False))
                for j, mid in enumerate(self.mids):
                    if j != i and mid not in hby.kevers:
                        raise FixtureError("a member KEL was not accepted")
        self.target = None

    # -- the group --------------------------------------------------------

    def _group_kwa(self):
        kwa = dict(smids=list(self.mids), isith="2", nsith="2", version=self.version, kind=self.kind)
        kwa.update(toad=1, wits=list(self.wits)) if self.wits else kwa.update(toad=0, wits=[])
        if self.delpre:
            kwa["delpre"] = self.delpre
        return kwa

    def _counselor(self, hby):
        return Counselor(hby=hby, version=self.version, kind=self.kind)

    def propose(self, *, timeout_s=DEADLINE_S):
        """The proposer creates the group and starts the Counselor on its
        partially signed inception; returns the public Target after the
        matching escrow row is committed and the writer has released. One
        deadline (``bounded``) covers the lease, the step and cleanup."""
        name = self.names[self.proposer]
        with bounded(timeout_s, "the proposal"), \
                writable(self.root, name, self.base, timeout_s=timeout_s, version=self.version, bran=self.bran) as hby:
            mhab = hby.habByName("member")
            ghab = hby.makeGroupHab(group=GROUP, mhab=mhab, **self._group_kwa())
            pre = ghab.pre
            self._counselor(hby).start(ghab=ghab, prefixer=Prefixer(qb64=pre), number=Number(sn=0),
                                       diger=Diger(qb64=pre))
            rows = [(n.num, d.qb64) for n, d in hby.db.gpse.get(keys=(pre,))]
            if rows != [(0, pre)]:
                raise FixtureError("the partial signature escrow row was not committed")
        self.target = Target(name=name, base=self.base, pre=pre, sn=0, said=pre)
        return self.target

    def cosign(self, target, *, timeout_s=DEADLINE_S):
        """The cosigner independently builds the same group in its own
        keystore and signs the identical inception. Returns the framed,
        signed event bytes, after checking version, kind and signer index.
        One deadline (``bounded``) covers the lease, the step and cleanup."""
        name = self.names[self.cosigner]
        with bounded(timeout_s, "the cosignature"), \
                writable(self.root, name, self.base, timeout_s=timeout_s, version=self.version, bran=self.bran) as hby:
            ghab = hby.makeGroupHab(group=GROUP, mhab=hby.habByName("member"), **self._group_kwa())
            if ghab.pre != target.pre:
                raise FixtureError("the cosigner derived a different group")
            signed = bytes(ghab.msgOwnInception(allowPartiallySigned=True, framed=True, gvrsn=self.version))
        serder = SerderKERI(raw=signed)
        if (serder.said, serder.pre, serder.sn, serder.pvrsn, serder.kind) != \
                (target.said, target.pre, 0, self.version, self.kind):
            raise FixtureError("the cosigned inception differs from the target")
        return signed

    def accept(self, target, signed, *, stop=COMPLETE, timeout_s=DEADLINE_S):
        """Under the proposer's reacquired exclusive lease: recheck the frozen
        target, feed the cosigner's signature through the Parser and Kevery
        (unless the inception is already accepted, when resuming from an
        earlier stop), then advance the existing escrow machinery to ``stop``
        by calling its processors directly (advisor W-151/Q1 A4: no Doist, so
        no witness, mailbox or delegation I/O). One outer deadline
        (``bounded``), armed before the lease is requested, bounds the lease
        wait, the parse, every escrow step, the final evidence checks and
        cleanup; never a tick count. The writer is closed and released on
        every exit."""
        if stop not in STOPS:
            raise ValueError(f"stop must be one of {STOPS}")
        with bounded(timeout_s, f"acceptance to {stop}") as deadline, \
                writable(self.root, target.name, target.base, timeout_s=timeout_s,
                         version=self.version, bran=self.bran) as hby:
            self._before(deadline, "its writer")
            db, pre, said = hby.db, target.pre, target.said
            body = db.evts.get(keys=(pre, said))
            accepted = db.kels.get(keys=pre, on=0)
            if body is None or body.said != said or accepted not in ([], [said]):
                raise FixtureError("the frozen target changed before acceptance")
            kvy = Kevery(db=db, lax=True, local=False)
            if not accepted:                    # resuming after an earlier stop feeds nothing again
                Parser(version=self.version).parse(ims=bytearray(signed), kvy=kvy, local=True)
            counselor = self._counselor(hby)
            while db.kels.getLast(keys=pre, on=0) != said:
                self._before(deadline, "acceptance")
                kvy.processEscrows()
            if stop == ACCEPTED_ONLY:
                self._before(deadline, "its acceptance checks")
                return
            if stop == WITNESS_ESCROW:
                counselor.processPartialSignedEscrow()
                if self._escrow(db.gpwe, pre) != [(0, said)] or db.cgms.get(keys=(pre, Number(sn=0).qb64)):
                    raise FixtureError("the witness escrow stop point was not reached")
                self._before(deadline, "its witness escrow checks")
                return
            while db.cgms.get(keys=(pre, Number(sn=0).qb64)) is None:
                self._before(deadline, "completion")
                counselor.processEscrows()
            if self._escrow(db.gpse, pre) or self._escrow(db.gpwe, pre):
                raise FixtureError("an escrow row survived completion")
            self._before(deadline, "its completion checks")

    @staticmethod
    def _before(deadline, what):
        if time.monotonic() >= deadline:
            raise FixtureError(f"the writer did not reach {what} before its deadline")

    @staticmethod
    def _escrow(suber, pre):
        return [(n.num, d.qb64) for n, d in suber.get(keys=(pre,))]

    # -- barriers and inspection -------------------------------------------

    def hold(self, target=None, *, timeout_s=DEADLINE_S):
        """The proposer's exclusive writer lease, opening nothing: readers of
        the observed keystore are busy while it is held."""
        target = target or self.target
        return lease(self.root, target.name, target.base, timeout_s=timeout_s)

    def evidence(self, target=None):
        """The authoritative rows for the target, read directly from a
        readonly Baser under a shared lease."""
        target = target or self.target
        pre, said = target.pre, target.said
        with lease(self.root, target.name, target.base, mode=AccessMode.READ):
            db = basing.Baser(name=target.name, base=target.base, temp=False, readonly=True, reopen=True)
            try:
                body = db.evts.get(keys=(pre, said))
                fon = db.fons.get(keys=(pre, said))
                cgms = db.cgms.get(keys=(pre, Number(sn=0).qb64))
                return {
                    "body": body.said if body is not None else None,
                    "ilk": body.ilk if body is not None else None,
                    "signers": sorted(s.index for s in db.sigs.get(keys=(pre, said))),
                    "kel": list(db.kels.getAllItemIter(keys=pre)),
                    "fon": fon.num if fon is not None else None,
                    "fel": db.fels.get(keys=pre, on=fon.num) if fon is not None else None,
                    "gpse": self._escrow(db.gpse, pre),
                    "gpwe": self._escrow(db.gpwe, pre),
                    "cgms": cgms.qb64 if cgms is not None else None,
                }
            finally:
                db.close()

    def tamper(self, change, target=None):
        """NEGATIVE TESTS ONLY: apply ``change(db)`` to the proposer's
        writable Baser under the exclusive lease. Never on a positive path."""
        target = target or self.target
        with lease(self.root, target.name, target.base):
            db = basing.Baser(name=target.name, base=target.base, temp=False, reopen=True)
            try:
                change(db)
            finally:
                db.close()
