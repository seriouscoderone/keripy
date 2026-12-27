# -*- encoding: utf-8 -*-
"""
KERI
keri.app.watching module

"""
import random
from collections import namedtuple
from dataclasses import dataclass

from hio.base import doing
from hio.help import decking, ogler

from ..kering import Version
from .habbing import Habery
from .indirecting import _ownedHttp, _witnessHttpError, _W1Limits
from .watchserving import (WatchService, WatcherPolicyError, EvidenceDoer, ReplyDoer, watchApp,
                           checkWatcherStores)

logger = ogler.getLogger()


def setupWatcher(*, hby, hab, httpHost, httpPort, owner, diagnostic, rotation=False):
    """Assemble the W1 standalone watcher over admitted, borrowed handles.

    Requires the open persistent V2 Habery of one completely provisioned
    watcher root (exactly its ks, db and cf stores, an empty configuration),
    hab the bound local W, the literal loopback host, the bound integer port
    and callable owner(resource) and diagnostic(fixed_code). Validates before
    allocating and constructs no fallback identity, listener, client or store:
    no receipt, query, OOBI resolution, mailbox, registry or TEL component.
    The HTTP servant and wrapper are registered with owner on construction and
    nothing binds here. The driver prepends HaberyDoer; one Doist owns
    recurrence. rotation (default False) opts in to a P8-W v2 binding and its
    subject rotation; without it a v2 binding is refused.

    Returns:
        doers (list): [contained HTTP server doer, EvidenceDoer, ReplyDoer]"""
    if not callable(owner) or not callable(diagnostic):
        raise TypeError("owner and diagnostic must be callable")
    if type(httpHost) is not str or httpHost != "127.0.0.1":
        raise ValueError("watcher listens on 127.0.0.1 only")
    if type(httpPort) is not int:
        raise TypeError("httpPort must be an int")
    if not 1 <= httpPort <= 65535:
        raise ValueError("httpPort out of range")
    if (not isinstance(hby, Habery) or hby.temp or not hby.db.opened or not hby.ks.opened
            or getattr(hby, "version", Version).major != Version.major):
        raise ValueError("watcher needs an open persistent V2 Habery")
    if hby.habs.get(getattr(hab, "pre", None)) is not hab:
        raise WatcherPolicyError("hab is not this habery's identifier")
    service = WatchService(hby=hby, hab=hab, diagnostic=diagnostic, rotation=rotation)
    checkWatcherStores(hby=hby, binding=service.binding)
    if service.binding.http_port != httpPort:
        raise ValueError("httpPort is not the bound location")
    app = watchApp(service, errorHandler=_witnessHttpError(diagnostic, code="watcher.http.unhandled"))
    httpDoer = _ownedHttp(host=httpHost, port=httpPort, app=app, owner=owner, diagnostic=diagnostic,
                          limits=_W1Limits)
    httpDoer.server.servant.onTick = service.beginTick
    return [httpDoer, EvidenceDoer(service=service), ReplyDoer(service=service)]

Stateage = namedtuple("Stateage", 'even ahead behind duplicitous')

States = Stateage(even="even", ahead="ahead", behind="behind", duplicitous="duplicitous")


@dataclass
class DiffState:
    """ Difference between a remote KeyStateRecord and local for the same AID.

    Uses Stateage to represent whether the remote KSR is even, ahead, behind or duplicitous

    """
    pre: str  # The AID of the KSR
    wit: str  # The entity reporting the KSR (non-local)
    state: Stateage  # The state of the remote KSR relative to local
    sn: int  # The sequence number of the remote KSR
    dig: str  # The digest of the latest event of the remote KSR


class Adjudicator:
    """ The Adjudicator of Key State

    This class performs key state adjudication by checking any key state reported by the watcher set for a given
    watched AID and compares the reported values against the local key state for the watched AID and the key state
    of all other responding watchers.  It uses a per-adjudication threshold to determine what is acceptable duplicity
    for each adjudication.

    Cues are sent out for each round of adjudication with the following kins:

       keyStateConsistent - Key state of all queries watchers is consistent with local key state
       keyStateLagging - Key state from some watchers is behind local key state and other watchers
       keyStateUpdate - A threshold satisfying number of watchers report new key state for watched AID
       keyStateDuplicitous - Duplicity has been detected on some set of watchers (provided in the cue)

    Consumers of the Adjudicator's cues are safe to retrieve new key state from one of the Watchers listed in the
    cue of `keyStateUpdated` is received.  All other kins require controller intervention and should be bubbled up.

    """

    def __init__(self, hby, hab, msgs=None, cues=None):
        """ Create instance of Adjudicator for adjudicating key state

        Parameters:
            hby (Habery): database and Habitat environment
            hab (Hab): identifier database environment
            msgs (Deck): incoming requests to adjudicate key state
            cues (Deck): outgoing responses to adjudication of key state

        """
        self.hby = hby
        self.hab = hab
        self.msgs = msgs if msgs is not None else decking.Deck()
        self.cues = cues if cues is not None else decking.Deck()

    def performAdjudications(self):
        """ Process loop of existing messages requesting key state adjudication """
        while self.msgs:
            msg = self.msgs.pull()

            watched = msg["oid"]
            toad = msg["toad"] if "toad" in msg else None

            self.adjudicate(watched, toad)

    def adjudicate(self, watched, toad=None):
        """ Perform key state adjudication against the `watched` AID and provided threshold

        If `toad` is not provided, the full set of watchers must come to consensus before `keyStateUpdate`
        will be reported.

        Parameters:
            watched (str): qb64 AID to adjudicate for key state duplicity
            toad (int): threshold of acceptable duplicity amongst available watchers


        """
        watchers = set()
        for (cid, aid, oid), observed in self.hab.db.obvs.getTopItemIter(keys=(self.hab.pre,)):
            if observed.enabled and oid == watched:
                watchers.add(aid)

        toad = int(toad) if toad else len(watchers)
        if toad > len(watchers):
            raise ValueError(f"Threshold of {toad} is greater than number watchers {len(watchers)}")

        states = []
        mystate = self.hab.kevers[watched].state()
        for watcher in watchers:
            saider = self.hab.db.knas.get(keys=(watched, watcher))
            if saider is None:
                logger.info(f"No key state from watcher {watcher} for {watched}")
                continue

            ksn = self.hab.db.ksns.get(keys=(saider.qb64,))
            states.append(diffState(watcher, mystate, ksn))

        dups = [state for state in states if state.state == States.duplicitous]
        ahds = [state for state in states if state.state == States.ahead]
        bhds = [state for state in states if state.state == States.behind]

        if len(dups) > 0:
            cue = dict(kin="keyStateDuplicitous", cid=self.hab.pre, oid=watched, wids=watchers, dups=dups)
            self.cues.append(cue)

            logger.error(f"Duplicity detected for AID {watched}, local key state remains intact.")
            for state in dups:
                logger.error(f"\tWatcher {state.wit} at seq No. {state.sn} with digest: {state.dig}")

        elif len(ahds) > 0:
            # Only group habs can be behind their watchers
            # First check for duplicity among the watchers that are ahead (possible only if toad is below
            # super majority)
            digs = set([state.dig for state in ahds])
            if len(digs) > 1:  # Duplicity across watcher sets
                cue = dict(kin="keyStateDuplicitous", cid=self.hab.pre, oid=watched, wids=watchers, dups=ahds)
                self.cues.append(cue)

                logger.error(f"There are multiple duplicitous events on watcher for {watched}")
                for state in ahds:
                    logger.error(f"\tWatcher {state.wit} at seq No. {state.sn} with digest: {state.dig}")

            elif len(ahds) >= toad:  # all witnesses that are ahead agree on the event
                logger.info(f"Threshold ({toad}) satisfying number of watchers ({len(ahds)}) are ahead")
                for state in ahds:
                    logger.info(f"\tWatcher {state.wit} at Seq No. {state.sn} with digest: {state.dig}")

                state = random.choice(ahds)
                cue = dict(kin="keyStateUpdate", cid=self.hab.pre, oid=watched, wids=watchers, sn=state.sn, aheads=ahds)
                self.cues.append(cue)

        elif len(bhds) > 0:
            cue = dict(kin="keyStateLagging", cid=self.hab.pre, oid=watched, wids=watchers, behind=bhds)
            self.cues.append(cue)

            logger.info("The following watchers are behind the local KEL:")
            for state in bhds:
                logger.info(f"\tWatcher {state.wit} at seq No. {state.sn} with digest: {state.dig}")

            logger.info(f"Recommend the checking those watchers for access to {watched} witnesses")

        else:
            cue = dict(kin="keyStateConsistent", cid=self.hab.pre, oid=watched, wids=watchers, states=states)
            self.cues.append(cue)
            logger.info(f"Local key state is consistent with the {len(states)} (out of "
                        f"{len(watchers)} total) watchers that responded")


    def adjudicateRound(self, *, watched, observations, toad=None):
        """Adjudicates one current round of direct signed observations of
        watched (P7-W1 Q). Additive: no log, cue, queue or automatic update,
        and the legacy adjudicate is unchanged.

        The selection is every watcher W of this controller C that C's own
        evidence authorizes for watched now (keri.app.watchclient.authorized):
        N = len(selection). Each observation is a result issued by
        watchclient.requestState for (C, W, watched) under W's current
        confirmed add, consumed here once. Its frame, when observed, is
        verified again. A selected W without a usable frame counts as missing.

        Parameters:
            watched (str): qb64 AID of the watched identifier
            observations (iterable): StateResults of this round, one per W at most
            toad (int | None): native int threshold 1..N, default N

        Returns:
            dict: exactly {kind, responding, missing, states}: kind one of missing,
            keyStateDuplicitous, insufficient, keyStateUpdate, keyStateLagging or
            keyStateConsistent; responding and missing sorted tuples of W; states
            the verified DiffStates sorted by W.

        Raises:
            ValueError: a duplicate, unselected, foreign, unissued or already
            consumed observation, or an invalid toad"""
        from . import watchclient

        c, db = self.hab.pre, self.hby.db
        selection = {}
        try:
            rows = watchclient.readClient(db)
        except watchclient.WatcherClientError:
            rows = {}
        for (rc, w, o) in rows:
            if rc == c and o == watched:
                said = watchclient.authorized(db, c, w, o)
                if said is not None:
                    selection[w] = said
        n = len(selection)
        observations = list(observations)
        seen = set()
        for obs in observations:
            w = getattr(obs, "watcher", None)
            if (not isinstance(obs, watchclient.StateResult) or obs.controller != c or obs.watched != watched
                    or w not in selection or obs.add_said != selection[w]):
                raise ValueError("unselected or foreign observation")
            if w in seen:
                raise ValueError("duplicate observation source")
            seen.add(w)
        if n:
            toad = n if toad is None else toad
            if type(toad) is not int or not 1 <= toad <= n:
                raise ValueError("toad must be a native int in 1..N")
        for obs in observations:
            if not watchclient.consume(obs):
                raise ValueError("observation not issued for this round or already consumed")

        reports = {}
        for obs in observations:
            if obs.status != "observed":
                continue
            verified = watchclient.verifyStateReply(obs.frame, watcher=obs.watcher, watched=watched)
            if verified is not None:
                reports[obs.watcher] = verified[1]
        responding = tuple(sorted(reports))
        missing = tuple(sorted(set(selection) - set(reports)))
        kever = db.kevers.get(watched)
        if kever is None or not n or not reports:
            return dict(kind="missing", responding=responding, missing=missing, states=())

        local = kever.state()
        states = []
        for w in responding:
            ksr = reports[w]
            diff = diffState(w, local, ksr)
            if diff.state == States.behind and db.kels.getLast(keys=watched, on=diff.sn) != diff.dig:
                diff = DiffState(diff.pre, w, States.duplicitous, diff.sn, diff.dig)
            states.append(diff)
        states = tuple(states)
        digs = {}
        for st in states:
            digs.setdefault(st.sn, set()).add(st.dig)
        if any(st.state == States.duplicitous for st in states) or any(len(d) > 1 for d in digs.values()):
            kind = "keyStateDuplicitous"
        elif len(states) < toad:
            kind = "insufficient"
        else:
            ahead = [st for st in states if st.state == States.ahead]
            if ahead:
                agreed = {(st.sn, st.dig) for st in ahead}
                kind = "keyStateUpdate" if len(agreed) == 1 and len(ahead) >= toad else "insufficient"
            elif any(st.state == States.behind for st in states):
                kind = "keyStateLagging"
            elif len(states) == n and all(st.state == States.even for st in states):
                kind = "keyStateConsistent"
            else:
                kind = "insufficient"
        return dict(kind=kind, responding=responding, missing=missing, states=states)


class AdjudicationDoer(doing.Doer):
    """ Doer class responsible for process adjudication requests in an Adjudicator's msgs """

    def __init__(self, adjudicator):
        """ Create instance of Doer for performing key state adjudications """
        self.adjudicator = adjudicator
        super(AdjudicationDoer, self).__init__()

    def recur(self, tyme):
        """ Perform one pass over all adjudication requests

        Parameters:
            tyme (float): relative cycle time
            """
        self.adjudicator.performAdjudications()


def diffState(wit, preksn, witksn):
    """ Return a record of the differences between the states provided by `wit` and local state

    Parameters:
        wit (str): qb64 AID of entity reporting key state
        preksn (KeyStateRecord): Local key state of AID
        witksn (KeyStateRecord): Key state of AID as provided by `wit`

    Returns:
        state (WitnessState): record indicating the differenced between the two provided KSN records

    """
    mypre = preksn.i
    pre = witksn.i
    mysn = int(preksn.s, 16)
    mydig = preksn.d
    sn = int(witksn.s, 16)
    dig = witksn.d

    if pre != mypre:
        raise ValueError(f"can't compare key states from different AIDs {mypre}/{pre}")

    # At the same sequence number, check the DIGs
    if mysn == sn:
        if mydig == dig:
            state = States.even
        else:
            state = States.duplicitous

    # This witness is behind and will need to be caught up.
    elif mysn > sn:
        state = States.behind

    # mysn < witstate.sn - We are behind this witness (multisig or restore situation).
    # Must ensure that controller approves this event or a recovery rotation is needed
    else:
        state = States.ahead

    return DiffState(pre, wit, state, sn, dig)
