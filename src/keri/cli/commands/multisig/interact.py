# -*- encoding: utf-8 -*-
"""
keri.kli.commands.multisig module

``kli multisig interact`` (W-53 / P3-T2-multisig S2, Option B): a legacy
leaf with in-place safety fixes; no sidecar, no typed operation.

* Readonly checks under the lease kli already holds, before any writable
  open (advisor W-53/D1): the alias (3), a group identifier (2; legacy
  signed and stored an interaction event in a single-sig identifier's KEL
  and then failed), its accepted key state (5; legacy failed after setup),
  a local member that contributed a current signing key (2), qualified
  ``--aids`` prefixes (2), and the interaction event dry-built from the
  accepted state with ``--data`` (2).
* ``--aids`` is the signer list carried in the notice, as in legacy. It is
  not checked against the stored membership: after a membership-changing
  rotation the stored list can be stale (advisor W-53/G1).
* Every store the command opens (the Habery and the Notifier's Noter) is
  registered as it opens and closed on every exit path.
* Completion is the recorded completion digest **and** the accepted KEL
  row at the event's sequence number, both equal to the event SAID. The
  wait is bounded by the invocation budget: OPERATION_TIMEOUT (7) reports
  what is observed locally and is not retryable, because running the
  command again signs a new event.
"""

import argparse
import importlib
from ordered_set import OrderedSet as oset

from hio.base import doing
from hio.help import ogler

from ...common import Parsery, config, setupHby, printIdentifier, parseVersion

from ....kering import Kinds, Vrsn_1_0
from ....app import (Notifier, Multiplexor, Counselor,
                     MailboxDirector, HaberyDoer, Poster,
                     multisigInteractExn)
from ....app.grouping import loadHandlers

from ....core import Prefixer, Number, Diger, SerderKERI, Parser
from ....peer import Exchanger


logger = ogler.getLogger()

parser = argparse.ArgumentParser(description='Begin or join an interaction event of a group identifier',
                                 parents=[Parsery.keystore()])
parser.set_defaults(handler=lambda args: interactGroupIdentifier(args))
parser.add_argument('--alias', '-a', help='human readable alias for the local group identifier', required=True)
parser.add_argument('--data', '-d', help='Anchor data, \'@\' allowed', default=[], action="store", required=True)
parser.add_argument("--aids", "-g", help="qualified prefix of a signing member to list in the notice sent to the "
                                         "other members; repeat for each (default: the stored signing members, which "
                                         "kli multisig rotate does not update after a membership change)",
                    action="append", required=False, default=None)
parser.add_argument('--version', default=None, required=False, type=parseVersion,
                    help='KERI protocol version for the group interaction event, such as 1.0 or 2.0')


def _update():
    return importlib.import_module("keri.cli.commands.multisig.update")


def _vc_create():
    return importlib.import_module("keri.cli.commands.vc.create")


def interactGroupIdentifier(args):
    """
    Performs an interaction event on the group identifier specified as an argument.  The identifier prefix of the
    environment represented by the name parameter must be a member of the group identifier.  It signs the
    interaction event, sends it to the other members and waits, within the time allowed, for the group key event
    log to accept it.

    Parameters:
        args (parseargs):  command line parameters

    """
    u = _update()
    data = config.parseData(args.data)
    aids = None if args.aids is None else [u.parse_prefix(aid, "--aids") for aid in args.aids]

    def check(db, pre, kever):
        check_signer(db, pre, kever)
        dry_interaction(kever, data, args.version)

    u.group_precheck(name=args.name, base=args.base, alias=args.alias, check=check)
    ixnDoer = GroupMultisigInteract(name=args.name, alias=args.alias, aids=aids, base=args.base, bran=args.bran,
                                    data=data, version=args.version)

    doers = [ixnDoer]
    return doers


def with_readonly_db(name, base, fn):
    """Run ``fn(db)`` on a readonly Baser under the lease kli already holds,
    before any writable open; the store is closed on every path and the
    primary failure wins. Returns ``fn``'s result."""
    from ...services.storage import CloseFailed, ReadSession, StoreMissing, StoreUnsupported
    from ....db.basing import Baser
    u = _update()
    session = ReadSession()
    try:
        try:
            db = session.open(Baser, name=name, base=base or "")
        except (StoreMissing, StoreUnsupported):
            raise u.error("KEYSTORE_NOT_FOUND", "NOT_FOUND", "the keystore does not exist",
                          "run kli init first or check --name/--base", resource_type="keystore") from None
        result = fn(db)
    except BaseException:
        try:
            session.close()
        except CloseFailed:   # the primary failure wins
            logger.error("a readonly store did not close after a failed check")
        raise
    try:
        session.close()
    except CloseFailed:
        raise u.error("READONLY_CLOSE_FAILED", "INTERNAL",
                      "the keystore did not close cleanly after checking; nothing was changed",
                      "inspect the keystore before retrying", resource_type="keystore") from None
    return result


def check_signer(db, pre, kever):
    """Readonly: the local member of group ``pre`` contributed one of the
    group's current signing keys (GroupHab.sign refuses otherwise)."""
    from ...services import identifiers
    u = _update()
    habord = db.habs.get(keys=pre)
    mid = habord.mid if habord is not None else None
    try:
        mkever = identifiers.current_kever(db, mid) if mid else None
    except identifiers.IdentifierRefusal:
        mkever = None
    if mkever is None:
        raise u.conflict("MEMBER_NOT_ACCEPTED", "the local member identifier of the group has no accepted key "
                         "state; nothing was changed", "inspect the keystore with kli status", argument="--alias")
    if mkever.fetchLatestContribTo(verfers=kever.verfers) is None:
        raise u.error("NOT_A_SIGNING_MEMBER", "USAGE", "the local member holds none of the group's current "
                      "signing keys; nothing was changed", "run the command in the keystore of a signing member",
                      argument="--alias", resource_type="aid")


def dry_interaction(kever, data, version):
    """Readonly: build, without signing or storing, the interaction event
    GroupHab.interact would build from the accepted state."""
    from ....core import eventing
    kwa = dict(version=version) if version is not None else {}
    try:
        eventing.interact(pre=kever.prefixer.qb64, dig=kever.serder.said, sn=kever.sner.num + 1,
                          data=data, **kwa)
    except Exception:  # noqa: BLE001 - every builder refusal is the same public fact
        from ...common import errors
        raise errors.usage_error("INVALID_ARGUMENT", argument="--data",
                                 message="--data is not valid anchor data for an interaction event",
                                 resource_type=None) from None


class OwnsNoter:
    """DoDoer mixin: the Notifier's Noter, registered when it opened, is
    closed when the whole doer exits (success, failure or interrupt). The
    Habery is closed by its HaberyDoer."""

    def exit(self, deeds=None):
        try:
            super().exit(deeds=deeds)
        finally:
            if deeds is None:           # a partial exit is DoDoer.remove
                _vc_create().close_owned(self.extraStores)


def open_group_doers(doer, hby):
    """The Noter-owning Notifier, Multiplexor and Exchanger every group
    event command builds; the Noter is registered in doer.extraStores."""
    doer.extraStores = []
    notifier = Notifier(hby, noter=_vc_create().owned_noter(doer.extraStores, hby))
    mux = Multiplexor(hby, notifier=notifier)
    exc = Exchanger(hby=hby, handlers=[])
    loadHandlers(exc, mux)
    return mux, exc


def close_after_failure(doer, hby):
    """Constructor failure: every store opened so far is closed, the primary
    failure wins."""
    _vc_create().close_owned(getattr(doer, "extraStores", []))
    if hby is not None:
        _update().close_quietly(hby)


def await_completion(doer, hby, pre, sn, said, what):
    """Generator: until the completion digest and the KEL row at ``sn`` both
    equal ``said``. A different KEL row or digest is a conflict (5); the
    invocation budget running out is OPERATION_TIMEOUT (7) with what is
    observed locally."""
    u = _update()
    number = Number(sn=sn)
    waiter = u.Waiter()
    while True:
        kel = hby.db.kels.getLast(keys=pre, on=sn)
        if kel is not None and kel != said:
            raise u.conflict("KEL_CONFLICT", f"the group key event log holds a different event at sn {sn}",
                             "inspect the group's key state before any recovery")
        diger = hby.db.cgms.get(keys=(pre, number.qb64))
        if diger is not None:
            if getattr(diger, "qb64", diger) != said:
                raise u.conflict("COMPLETION_MISMATCH", f"the completion recorded for sn {sn} names a different "
                                 "event", "inspect the group's key state before any recovery")
            if kel == said:
                return
        if waiter.expired():
            raise u.timed_out(observed(hby, pre, sn, said, what, kel == said),
                              f"inspect the group's key state and escrows before any recovery; running the command "
                              f"again {what['rerun']}")
        yield doer.tock


def bounded(doer, gen, message):
    """Generator: drive the legacy generator ``gen`` (the send to a
    delegator) within the invocation budget; OPERATION_TIMEOUT (7) with
    ``message`` when it runs out."""
    u = _update()
    waiter = u.Waiter()
    while True:
        try:
            tock = next(gen)
        except StopIteration as ex:
            return ex.value
        if waiter.expired():
            gen.close()
            raise u.timed_out(message, "inspect the group's key state and the delegator's before any recovery")
        yield tock if tock is not None else doer.tock


def observed(hby, pre, sn, said, what, accepted):
    """The timeout message: only what is observed in the local store."""
    stored = hby.db.evts.get(keys=(pre, said)) is not None
    if accepted:
        state = "the group key event log accepted it, but its completion (witness receipts or delegation) " \
                "was not recorded"
    elif stored:
        state = "it is stored locally but the group key event log has not accepted it (other members' " \
                "signatures not yet observed)"
    else:
        state = "whether it is stored locally is unknown"
    return f"the group {what['event']} {said} at sn {sn} was not completed within the time allowed: {state}"


class GroupMultisigInteract(OwnsNoter, doing.DoDoer):
    """
    Command line DoDoer to launch the needed coroutines to run launch Multisig interaction.
       This DoDoer will remove the multisig coroutine and exit when it receives a message
       that the multisig coroutine has successfully completed a cooperative interaction.

    """

    def __init__(self, name, alias, aids, base, bran, data, version=None):
        self.base = base
        self.bran = bran
        self.alias = alias
        self.aids = list(aids) if aids is not None else None
        self.data = data
        self.version = version
        self.extraStores = []

        self.hby = None
        try:
            self.hby = setupHby(name=name, base=base, bran=bran, version=self.version)
            self.hbyDoer = HaberyDoer(habery=self.hby)  # setup doer
            self.postman = Poster(hby=self.hby, version=self.version, kind=Kinds.json)

            self.mux, exc = open_group_doers(self, self.hby)

            kwa = dict(version=version, gvrsn=version, kind=Kinds.json) if version is not None else {}
            mbd = MailboxDirector(hby=self.hby, topics=['/receipt', '/multisig'], exc=exc,
                                  **kwa)
            self.counselor = Counselor(hby=self.hby, version=version, kind=Kinds.json)

            doers = [self.hbyDoer, self.postman, mbd, self.counselor]
            self.toRemove = list(doers)

            doers.extend([doing.doify(self.interactDo)])

            super(GroupMultisigInteract, self).__init__(doers=doers)
        except BaseException:
            close_after_failure(self, self.hby)
            raise

    def interactDo(self, tymth, tock=0.0, **kwa):
        """ Create or participate in an interaction event for a distributed multisig identifier

        Parameters:
            tymth (function): injected function wrapper closure returned by .tymen() of
                Tymist instance. Calling tymth() returns associated Tymist .tyme.
            tock (float): injected initial tock value

        """
        # enter context
        self.wind(tymth)
        self.tock = tock
        _ = (yield self.tock)

        u = _update()
        ghab = u.writable_group(self.hby, self.alias)      # rechecked under the lease
        if not ghab.accepted:
            raise u.conflict("GROUP_NOT_ACCEPTED", "the group has no accepted key state yet; nothing was changed",
                             "complete the group inception first", argument="--alias")
        smids, rmids = list(ghab.smids), list(ghab.rmids or [])
        aids = self.aids if self.aids is not None else smids

        kwa = dict(version=self.version, gvrsn=self.version) if self.version is not None else {}
        ixn = ghab.interact(data=self.data, framed=True, **kwa)
        serder = SerderKERI(raw=ixn)

        exn, ims = multisigInteractExn(ghab=ghab, aids=aids, ixn=ixn,
                                       version=Vrsn_1_0, kind=Kinds.json)
        local = Parser(version=exn.pvrsn).parse(ims=bytearray(exn.raw + ims),
                                                framed=True,
                                                processive=False)[0]
        self.mux.exc.logEvent(serder=local.serder, pathed=local.ptds,
                              tsgs=local.tsgs, cigars=local.cigars,
                              essrs=local.essrs)
        self.mux.add(local.serder)
        others = [mid for mid in oset(smids + rmids) if mid != ghab.mhab.pre]   # never fails after signing

        for recpt in others:  # send notification to other participants as a signalling mechanism
            self.postman.send(src=ghab.mhab.pre, dest=recpt, topic="multisig", serder=exn, attachment=ims)

        prefixer = Prefixer(qb64=ghab.pre)
        number = Number(sn=serder.sn)
        diger = Diger(qb64b=serder.saidb)
        self.counselor.start(prefixer=prefixer, number=number, diger=diger, ghab=ghab)

        yield from await_completion(self, self.hby, ghab.pre, serder.sn, serder.said,
                                    dict(event="interaction event", rerun="signs a new interaction event"))

        print()
        printIdentifier(self.hby, ghab.pre)
        self.remove(self.toRemove)
