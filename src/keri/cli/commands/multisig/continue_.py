# -*- encoding: utf-8 -*-
"""
KERI
keri.kli.commands module

``kli multisig continue`` (W-56 / P3-T2-multisig S1b, Option B): a legacy
leaf with in-place safety fixes; no sidecar, no typed operation.

* Readonly checks under the lease kli already holds, before any writable
  open: the alias (3), a group identifier (2; a single-signature delegated
  identifier never has a group delegation entry, advisor W-45/C9), exactly
  one event of the group waiting for its delegator's approval (none is 3;
  more than one is 5, C8), that event as the group's accepted key event log
  row and its latest event (5), no completion recorded for a different
  event (5), and the delegator's key state (3). The selected event is
  frozen and rechecked after the writable open, before any processing
  starts; a completion already recorded for it is reported without
  starting anything.
* The member elected to collect the delegation (by the first signing key,
  as the delegation stage elects) completes it only through in-memory
  state of the process that began it (the Anchorer's witness publisher), so
  a new process cannot complete it unless that process already recorded
  the delegation: STALLED (5), before any effect (advisor W-56/Q1 E1). A
  recorded delegation of a different event is 5.
* Any other member sends one query for the delegator's anchoring event, as
  legacy did, and waits for it; nothing is retried or re-sent (architect
  #2996). An earlier process's query is held unanswered by the delegator's
  witness for a limited time only, so a follower can time out (7).
* The mailbox is polled for the topics "/receipt" and "/replay" only, with
  a handler-less Exchanger (human #2826; architect #2835). The legacy
  command also polled "/multisig", "/credential", "/delegate", "/challenge"
  and "/oobi" without an Exchanger and moved the mailbox cursors past those
  messages, which were dropped: messages consumed by earlier runs cannot be
  recovered here (no cursor rewind). An exchange message that still arrives
  on the two topics is verified and saved, but no notice is written for it,
  so other kli commands do not surface it.
* Completion is the recorded completion digest **and** the accepted key
  event log row at the event's sequence number, both equal to the frozen
  event SAID, read again after processing stops. The wait is bounded by the
  invocation budget: OPERATION_TIMEOUT (7) reports the last stage observed
  locally; cancellation is INTERRUPTED (130).
* Unscoped effects stay and are disclosed: the Counselor and its Anchorer
  process every pending group and delegation escrow of the keystore (an
  unrelated delegation whose delegator is unknown stops the run), the
  mailbox is polled for every local identifier, and the Exchanger's escrow
  pass covers every stored partially signed exchange message.
* Without --version the mailbox poll is built with the library defaults,
  which cannot encode its topics (F-64; legacy failed with an internal
  error). So when processing is needed and some accepted local identifier
  has an allowed mailbox endpoint or witnesses, the run is refused with
  UNSUPPORTED_OPTION (2) before any effect (architect #3011/#3023). The
  version must match the witness or mailbox protocol (1.0 or 2.0): a
  mismatch is not detected and ends in a timeout (F-65).
"""
import argparse

from hio.base import doing
from hio.help import ogler

from ...common import Parsery, setupHby, printIdentifier, parseVersion

from ....app import (MailboxDirector, HaberyDoer,
                     Counselor, WitnessInquisitor)
from ....core import Number
from ....kering import Kinds
from ....peer import Exchanger


logger = ogler.getLogger()

parser = argparse.ArgumentParser(description='Process any incoming events that will progress local pending multisig '
                                             'events.',
                                 parents=[Parsery.keystore()])
parser.set_defaults(handler=lambda args: handler(args) )
parser.add_argument('--alias', '-a', help='human readable alias for the local identifier prefix', required=True)
parser.add_argument('--version', default=None, required=False, type=parseVersion,
                    help='KERI protocol version for mailbox recovery and follow-up queries, such as 1.0 or 2.0')

TOPICS = ("/receipt", "/replay")      # human #2826: KEL material only


def handler(args):
    plan = precheck(name=args.name, base=args.base, alias=args.alias, version=args.version)
    kever = ContinueDoer(name=args.name, base=args.base, bran=args.bran, alias=args.alias, version=args.version,
                         plan=plan)
    return [kever]


def _update():
    import importlib
    return importlib.import_module("keri.cli.commands.multisig.update")


def _with_readonly_db():
    import importlib
    return importlib.import_module("keri.cli.commands.multisig.interact").with_readonly_db


class Plan:
    """The frozen pending event: group, member, delegator, the single
    delegation escrow entry, whether this member is elected and whether its
    completion is already recorded."""

    def __init__(self, *, pre, member, delpre, sn, said, elected=False, done=False):
        self.pre, self.member, self.delpre, self.sn, self.said = pre, member, delpre, sn, said
        self.elected, self.done = elected, done

    def key(self):
        return self.pre, self.member, self.delpre, self.sn, self.said, self.elected, self.done


def precheck(*, name, base, alias, version=None):
    """Readonly, before any writable open: the frozen Plan. Without
    --version, a run that would poll a mailbox is refused (W-56/Q2)."""
    def check(db):
        plan = plan_continue(db, alias)
        if version is None and not plan.done and schedules_poller(db):
            raise _update().error("UNSUPPORTED_OPTION", "USAGE", "without --version the mailbox poll cannot be "
                                  "built for a local identifier with a mailbox or witnesses; nothing was changed",
                                  "pass --version matching your witness or mailbox protocol (1.0 or 2.0)",
                                  argument="--version")
        return plan
    return _with_readonly_db()(name, base, check)


def schedules_poller(db):
    """Readonly (architect #3011; advisor W-56/Q2): some accepted local
    identifier has an allowed mailbox endpoint role or witnesses, so the
    MailboxDirector would poll it (indirecting.py addPollers)."""
    from ...services import identifiers
    from ....kering import Roles
    for (pre,), _ in db.habs.getTopItemIter():
        try:
            kever = identifiers.current_kever(db, pre)
        except identifiers.IdentifierRefusal:
            continue
        if kever is None:
            continue
        if kever.wits:
            return True
        if any(end.allowed for _, end in db.ends.getTopItemIter(keys=(pre, Roles.mailbox))):
            return True
    return False


def plan_continue(db, alias):
    """Select and check the one pending group event of ``alias``."""
    from ...services import identifiers
    from ...common import errors
    u = _update()
    try:
        habord = identifiers.select_habitat(db, alias)
        kind = identifiers.record_kind(habord)
    except identifiers.IdentifierRefusal as refusal:
        if refusal.code == "ALIAS_NOT_FOUND":
            raise u.alias_not_found() from None
        raise u.error(refusal.code, errors.KIND_TO_CATEGORY[refusal.kind].name,
                      "the stored identifier state is inconsistent; nothing was changed",
                      "inspect the keystore with the previous kli", resource_type="state") from None
    if kind == "external":
        raise u.alias_not_found()
    if kind != "group":
        raise u.error("NOT_A_GROUP", "USAGE", "the alias is not a local group multisig identifier; nothing was "
                      "changed", "a single-signature delegated identifier completes its delegation without kli "
                      "multisig continue; check it with kli status", argument="--alias", resource_type="alias")
    pre = habord.hid
    entries = db.gdee.get(keys=(pre,))
    if not entries:
        raise u.error("NO_PENDING_EVENT", "NOT_FOUND", "no event of the group is waiting for its delegator's "
                      "approval in this keystore; nothing was changed", "check the group's state with kli status",
                      argument="--alias", resource_type="state")
    if len(entries) > 1:
        raise u.conflict("MULTIPLE_PENDING_EVENTS", f"{len(entries)} events of the group are waiting for their "
                         "delegator's approval; one cannot be selected, so nothing was changed",
                         "inspect the group's key state and escrows before any recovery", argument="--alias")
    number, diger = entries[0]
    sn, said = number.sn, diger.qb64

    def state(code, message):
        return u.conflict(code, message + "; nothing was changed",
                          "inspect the group's key state and escrows before any recovery", argument="--alias")

    try:
        kever = identifiers.current_kever(db, pre)
        mkever = identifiers.current_kever(db, habord.mid) if habord.mid else None
    except identifiers.IdentifierRefusal:
        raise state("STATE_INVALID", "the stored key state of the group or its local member is inconsistent") \
            from None
    if kever is None:
        raise state("STATE_INVALID", "the group has a pending event but no accepted key state")
    if mkever is None:
        raise state("MEMBER_NOT_ACCEPTED", "the local member identifier of the group has no accepted key state")
    kel = db.kels.getLast(keys=pre, on=sn)
    if kel != said:
        raise state("KEL_CONFLICT", f"the group key event log holds a different event at sn {sn} than the "
                    "pending one")
    if kever.sn != sn or kever.serder.said != said:     # advisor W-56/Q1 E2: the frozen head
        raise state("STATE_INVALID", f"the group key state has moved past the pending event at sn {sn}")
    done = db.cgms.get(keys=(pre, number.qb64))
    if done is not None and done.qb64 != said:
        raise state("COMPLETION_MISMATCH", f"the completion recorded for sn {sn} names a different event")
    delpre = kever.delpre
    if not delpre:
        raise state("STATE_INVALID", "the group's pending event is not a delegated event")
    try:
        dkever = identifiers.current_kever(db, delpre)
    except identifiers.IdentifierRefusal:
        dkever = None
    if dkever is None:
        raise u.error("DELEGATOR_NOT_FOUND", "NOT_FOUND", "the delegator's key state is not known in this "
                      "keystore, so its approval cannot be found; nothing was changed",
                      "resolve the delegator's OOBI first", argument="--alias", resource_type="aid")
    elected = mkever.verfers[0].qb64 == kever.verfers[0].qb64    # the gdee stage's own rule (F-60)
    if elected:
        delegated = db.cdel.get(keys=pre, on=sn)
        if delegated is None:
            raise u.conflict("STALLED", "this member was elected to collect the delegator's approval, and only "
                             f"the process that began the event can complete that ({_anchorer_stage(db, pre, said)}); "
                             "nothing was changed", "inspect the group's delegation escrows before any recovery",
                             argument="--alias")
        if delegated.qb64 != said:
            raise state("COMPLETION_MISMATCH", f"the delegation recorded for sn {sn} names a different event")
    return Plan(pre=pre, member=habord.mid, delpre=delpre, sn=sn, said=said, elected=elected,
                done=done is not None)


def _anchorer_stage(db, pre, said):
    """The delegation escrow row observed for the event (advisor W-56/Q1 E1)."""
    for stage, label in (("dpwe", "waiting for witness receipts"), ("dune", "waiting for the delegator's anchor"),
                         ("dpub", "waiting to publish the approval")):
        if getattr(db, stage).get(keys=(pre, said)) is not None:
            return f"its delegation is {label}"
    return "no delegation escrow row is stored"


class ContinueDoer(doing.DoDoer):
    """ DoDoer running the doers for recovering pending multisig events. """

    def __init__(self, name, base, bran, alias, version=None, plan=None):
        self.alias = alias
        self.version = version
        self.kind = Kinds.json
        self.plan = plan
        self.hby = setupHby(name=name, base=base, bran=bran, version=self.version)
        try:
            self.hbyDoer = HaberyDoer(habery=self.hby)   # closes the Habery after every other doer
            self.counselor = Counselor(hby=self.hby, version=version, kind=Kinds.json)
            self.witq = WitnessInquisitor(hby=self.hby)
            kwa = dict(version=version, gvrsn=version, kind=self.kind) if version is not None else {}
            self.mbx = MailboxDirector(hby=self.hby, topics=list(TOPICS),
                                       exc=Exchanger(hby=self.hby, handlers=[]), **kwa)
            doers = [self.hbyDoer, doing.doify(self.recover)]
            super(ContinueDoer, self).__init__(doers=doers)
        except BaseException:
            _update().close_quietly(self.hby)
            raise

    def recover(self, tymth, tock=0.0, **opts):
        """ Command line status handler

        """
        self.wind(tymth)
        self.tock = tock
        _ = (yield tock)

        u = _update()
        plan = plan_continue(self.hby.db, self.alias)      # rechecked under the lease
        if plan.key() != self.plan.key():
            raise u.conflict("STATE_CHANGED", "the pending group event changed after it was checked; nothing was "
                             "changed", "inspect the group's key state and escrows before any recovery",
                             argument="--alias")
        number = Number(sn=plan.sn)
        if not plan.done:          # a completion already recorded and checked starts nothing (architect #2997)
            graph = [self.mbx, self.counselor, self.witq]
            self.extend(graph)
            if not plan.elected:   # one legacy anchor query, no retry (architect #2996)
                anchor = dict(i=plan.pre, s=number.numh, d=plan.said)
                kwa = dict(version=self.version, gvrsn=self.version, kind=self.kind) \
                    if self.version is not None else {}
                self.witq.query(src=plan.member, pre=plan.delpre, anchor=anchor, **kwa)

            print(f"Checking mailboxes for any events to process")
            waiter = u.Waiter()
            while not self._completed(plan, number):
                if waiter.expired():
                    raise u.timed_out(self._observed(plan, number),
                                      "inspect the group's key state and escrows before any recovery; running the "
                                      "command again resumes the same event and processes every escrow again")
                yield self.tock
            self.remove(graph)
            if not self._completed(plan, number):     # rechecked once nothing else runs
                raise u.conflict("STATE_CHANGED", f"the completion of the event at sn {plan.sn} changed while "
                                 "the command stopped", "inspect the group's key state before any recovery")

        print()
        printIdentifier(self.hby, plan.pre)
        self.remove([self.hbyDoer])     # closes the Habery; nothing else is left running
        return True

    def _completed(self, plan, number):
        """The completion digest and the accepted KEL row at the event's sn
        both name the frozen event; a different event is a conflict (5)."""
        u = _update()
        kel = self.hby.db.kels.getLast(keys=plan.pre, on=plan.sn)
        if kel != plan.said:
            raise u.conflict("KEL_CONFLICT", f"the group key event log holds a different event at sn {plan.sn}",
                             "inspect the group's key state before any recovery")
        done = self.hby.db.cgms.get(keys=(plan.pre, number.qb64))
        if done is not None and done.qb64 != plan.said:
            raise u.conflict("COMPLETION_MISMATCH", f"the completion recorded for sn {plan.sn} names a different "
                             "event", "inspect the group's key state before any recovery")
        return done is not None

    def _observed(self, plan, number):
        """The timeout message: only what is observed in the local store."""
        db = self.hby.db
        pending = [(n.qb64, d.qb64) for n, d in db.gdee.get(keys=(plan.pre,))]
        witnessing = [(n.qb64, d.qb64) for n, d in db.gpwe.get(keys=(plan.pre,))]
        if (number.qb64, plan.said) in pending:
            state = "the delegator's anchoring event was not observed after one query for it"
        elif (number.qb64, plan.said) in witnessing:
            hab = self.hby.habs.get(plan.pre)
            wits = len(hab.kever.wits) if hab is not None else "its"
            wigs = db.wigs.get(keys=(plan.pre, plan.said)) or []
            state = f"the delegator's approval was observed and {len(wigs)} of {wits} witness receipts are recorded"
        else:
            state = "it is no longer pending here, but no completion was recorded"
        return f"the group event {plan.said} at sn {plan.sn} was not completed within the time allowed: {state}"
