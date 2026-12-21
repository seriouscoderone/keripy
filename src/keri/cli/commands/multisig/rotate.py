# -*- encoding: utf-8 -*-
"""
keri.kli.commands.multisig module

``kli multisig rotate`` (W-53 / P3-T2-multisig S2, Option B): a legacy
leaf with in-place safety fixes; no sidecar, no typed operation.

* Argument checks before any store opens (2): ``mid`` or ``mid:sn``
  selectors with a qualified prefix and a non-negative decimal sn,
  qualified witness prefixes, and ``--witnesses`` never combined with
  ``--witness-cut``/``--witness-add``.
* Readonly resolution under the lease kli already holds, before any
  writable open (advisor W-53/D1, D3, D4; architect Q4, Q7): the alias (3),
  a group (2), its accepted state (5); every selected member known (3), its
  selected event present (3) and an establishment event (2), exactly one
  signing key and at most one next digest per member (a member with more
  is unsupported, 2: legacy silently took the first), a rotation member
  that has abandoned rotation (2), the local member among the signers (2),
  the prior next-key commitment satisfied by the selected keys (5) and the
  rotation event dry-built as GroupHab.rotate would build it (2). Legacy
  raised these after setup, and its member check after reading them.
* Defaulted members come from the stored record, which ``kli multisig
  rotate`` does not update after a membership change (advisor W-53/G1,
  backlog H-19). A stored list that no longer matches the group's current
  signing keys is refused (5) instead of being used; a rotation that
  changes the effective ordered membership prints a fixed warning.
* The resolution is repeated on the writable store before signing; any
  difference is 5 and nothing is signed. Group rotation never changes the
  Keeper (advisor W-53/D4), so the single-controller rotation guard does
  not apply. A historical selection for the local member is passed through
  unchanged: the current key is never substituted.
* Witness changes keep the order given (legacy used unordered sets).
* Every store the command opens (the Habery and the Notifier's Noter) is
  registered as it opens and closed on every exit path. Completion is the
  recorded digest and the accepted KEL row, both equal to the event SAID;
  every wait, including the send to a delegator, is bounded by the
  invocation budget (7, not retryable: running the command again signs a
  new rotation).
"""

import argparse
import importlib
import sys
from math import ceil
from ordered_set import OrderedSet as oset

from hio.base import doing
from hio.help import ogler

from ...common import (Parsery, config, addRotationArgs,
                       setupHby, printIdentifier, parseVersion)

from ....kering import Kinds, Vrsn_1_0
from ....app import (Counselor, MailboxDirector, HaberyDoer, Poster,
                     multisigRotateExn)

from ....core import Prefixer, Number, Diger, SerderKERI, Parser


logger = ogler.getLogger()

parser = argparse.ArgumentParser(description='Begin or join a rotation of a group identifier',
                                 parents=[Parsery.keystore()])
parser.set_defaults(handler=lambda args: rotateGroupIdentifier(args))
parser.add_argument('--alias', '-a', help='human readable alias for the local group identifier', required=True)
parser.add_argument("--smids", "-s", help="signing member for the rotation event, as prefix (its latest key) or "
                                          "prefix:sn (the key of its establishment event at decimal sn); repeat for "
                                          "each, in order (default: the stored signing members, which this command "
                                          "does not update after a membership change)",
                    action="append", required=False, default=None)
parser.add_argument("--rmids", help="rotation member for the rotation event, as prefix or prefix:sn; repeat for "
                                    "each, in order (default: the signing members)",
                    action="append", required=False, default=None)
parser.add_argument('--version', default=None, required=False, type=parseVersion,
                    help='KERI protocol version for the group rotation event, such as 1.0 or 2.0')

addRotationArgs(parser)

MEMBERSHIP_WARNING = ("warning: this rotation changes the group's members; kli multisig rotate does not update "
                      "the member list stored in this keystore, so later commands that default to it need the "
                      "members given explicitly")


def _update():
    return importlib.import_module("keri.cli.commands.multisig.update")


def _interact():
    return importlib.import_module("keri.cli.commands.multisig.interact")


def rotateGroupIdentifier(args):
    """
    Performs a rotation on the group identifier specified as an argument.  The identifier prefix of the environment
    represented by the name parameter must be a member of the group identifier.  Each member must already have
    rotated its own identifier.  It signs the group rotation event, sends it to the other members and waits, within
    the time allowed, for the group key event log to accept it.

    Parameters:
        args (parseargs):  command line parameters

    """
    u = _update()
    smids = None if args.smids is None else [parse_selector(s, "--smids") for s in args.smids]
    rmids = None if args.rmids is None else [parse_selector(s, "--rmids") for s in args.rmids]
    wits = [u.parse_prefix(w, "--witnesses") for w in args.witnesses]
    cuts = [u.parse_prefix(w, "--witness-cut") for w in args.cuts]
    adds = [u.parse_prefix(w, "--witness-add") for w in args.witness_add]
    if wits and (cuts or adds):
        from ...common import errors
        raise errors.usage_error("INVALID_ARGUMENT", argument="--witnesses",
                                 message="--witnesses replaces the witness list and cannot be combined with "
                                         "--witness-cut or --witness-add", resource_type=None)
    data = config.parseData(args.data) if args.data is not None else None
    request = Request(smids=smids, rmids=rmids, wits=wits, cuts=cuts, adds=adds, isith=args.isith,
                      nsith=args.nsith, toad=args.toad, data=data, version=args.version)

    resolved = {}

    def check(db, pre, kever):
        resolved["plan"] = resolve(db, pre, kever, request)

    u.group_precheck(name=args.name, base=args.base, alias=args.alias, check=check)
    if resolved["plan"].changes_membership:
        print(MEMBERSHIP_WARNING, file=sys.stderr)

    rotDoer = GroupMultisigRotate(name=args.name, base=args.base, bran=args.bran, alias=args.alias,
                                  request=request, plan=resolved["plan"])

    doers = [rotDoer]
    return doers


def parse_selector(value, argument):
    """``mid`` or ``mid:sn``: a qualified prefix and a non-negative decimal sn."""
    from ...common import errors
    parts = str(value).split(":")
    if len(parts) not in (1, 2) or (len(parts) == 2 and not (parts[1].isascii() and parts[1].isdigit())):
        raise errors.usage_error("INVALID_ARGUMENT", argument=argument,
                                 message=f"{argument} must be a member prefix or prefix:sn with a decimal sn",
                                 resource_type=None)
    mid = _update().parse_prefix(parts[0], argument)
    return (mid, int(parts[1]) if len(parts) == 2 else None)


class Request:
    """The frozen command-line request."""

    def __init__(self, *, smids, rmids, wits, cuts, adds, isith, nsith, toad, data, version):
        self.smids, self.rmids = smids, rmids
        self.wits, self.cuts, self.adds = wits, cuts, adds
        self.isith, self.nsith, self.toad = isith, nsith, toad
        self.data, self.version = data, version


class Plan:
    """The resolved rotation: ordered members, their keys and next digests,
    the witness deltas and the dry-built event SAID."""

    def __init__(self, **kwa):
        self.__dict__.update(kwa)

    def key(self):
        return (self.smids, self.rmids, [v.qb64 for v in self.merfers], [d.qb64 for d in self.migers],
                self.cuts, self.adds, self.said)


def resolve(db, pre, kever, request):
    """Readonly: resolve the request against ``db`` into a Plan, or refuse.
    Runs on the readonly store before any writable open and again on the
    writable one before signing."""
    u = _update()
    habord = db.habs.get(keys=pre)
    stored_smids = list(habord.smids or [])
    stored_rmids = list(habord.rmids or stored_smids)

    if request.smids is None:
        _check_stored_members(db, kever, stored_smids)
        smid_sel = [(mid, None) for mid in stored_smids]
    else:
        smid_sel = list(request.smids)
    rmid_sel = list(request.rmids) if request.rmids is not None else list(smid_sel)

    smids, merfers = [], []
    for mid, sn in smid_sel:
        serder = _member_event(db, mid, sn, "--smids")
        if len(serder.verfers) != 1:
            raise _unsupported_member(mid, "--smids", "more than one signing key")
        smids.append(mid)
        merfers.append(serder.verfers[0])

    rmids, migers = [], []
    for mid, sn in rmid_sel:
        serder = _member_event(db, mid, sn, "--rmids")
        if not serder.ndigers:
            raise u.error("MEMBER_ABANDONED", "USAGE", f"rotation member {mid} has no next key digest (it has "
                          "abandoned rotation); nothing was changed", "leave it out of --rmids",
                          argument="--rmids", resource_type="aid")
        if len(serder.ndigers) != 1:
            raise _unsupported_member(mid, "--rmids", "more than one next key digest")
        rmids.append(mid)
        migers.append(serder.ndigers[0])

    if habord.mid not in smids:
        raise u.error("NOT_A_SIGNING_MEMBER", "USAGE", "the local member is not among the signing members of "
                      "this rotation; nothing was changed", "include the local member in --smids",
                      argument="--smids", resource_type="aid")

    indices = []
    for idx, diger in enumerate(kever.ndigers):
        pdigs = [Diger(ser=verfer.qb64b, code=diger.code).qb64 for verfer in merfers]
        if diger.qb64 in pdigs:
            indices.append(idx)
    if not kever.ntholder.satisfy(indices):
        raise u.conflict("PRIOR_NEXT_UNSATISFIED", "the selected signing keys do not satisfy the group's prior "
                         "next-key commitment; nothing was changed",
                         "each member must first rotate its own identifier, and its new key state be known here",
                         argument="--smids")

    ewits = list(kever.wits)
    if request.wits:
        cuts = [w for w in ewits if w not in request.wits]
        adds = [w for w in request.wits if w not in ewits]
    else:
        cuts, adds = list(request.cuts), list(request.adds)

    said = _dry_rotation(kever, merfers, migers, cuts, adds, request)
    changes = (smids, rmids) != (stored_smids, stored_rmids)
    return Plan(smids=smids, rmids=rmids, merfers=merfers, migers=migers, cuts=cuts, adds=adds, said=said,
                changes_membership=changes)


def _check_stored_members(db, kever, stored):
    """Defaults rely on the stored member list; refuse it when it no longer
    matches the group's current signing keys (advisor W-53/G1)."""
    from ...services import identifiers
    u = _update()
    current = []
    for mid in stored:
        try:
            mkever = identifiers.current_kever(db, mid)
        except identifiers.IdentifierRefusal:
            mkever = None
        found = mkever.fetchLatestContribTo(verfers=kever.verfers) if mkever is not None else None
        if found is not None:
            current.append(found[1])
    if len(stored) != len(kever.verfers) or sorted(current) != list(range(len(kever.verfers))):
        raise u.conflict("STALE_MEMBERSHIP", "the member list stored in this keystore does not match the group's "
                         "current signing keys; nothing was changed",
                         "give the members explicitly with --smids and --rmids", argument="--smids")


def _member_event(db, mid, sn, argument):
    """The member's latest establishment event, or its event at ``sn``,
    which must be an establishment event."""
    from ...services import identifiers
    u = _update()
    try:
        mkever = identifiers.current_kever(db, mid)
    except identifiers.IdentifierRefusal:
        mkever = None
    if mkever is None:
        raise u.error("MEMBER_NOT_FOUND", "NOT_FOUND", f"no accepted key state is known for member {mid}; "
                      "nothing was changed", "resolve the member's OOBI first", argument=argument,
                      resource_type="aid")
    if sn is None:
        dig = db.kels.getLast(keys=mid, on=mkever.lastEst.s)
    else:
        dig = db.kels.getLast(keys=mid, on=sn)
        if dig is None:
            raise u.error("EVENT_NOT_FOUND", "NOT_FOUND", f"member {mid} has no accepted event at sn {sn}; "
                          "nothing was changed", "check the member's key event log", argument=argument,
                          resource_type="state")
    serder = db.evts.get(keys=(mid, dig)) if dig is not None else None
    if serder is None:
        raise u.conflict("STATE_INVALID", f"the stored key event log of member {mid} is inconsistent; nothing "
                         "was changed", "inspect the keystore", argument=argument)
    if not serder.estive:
        raise u.error("NOT_ESTABLISHMENT", "USAGE", f"the event of member {mid} at sn {sn} is not an "
                      "establishment event; nothing was changed", "select an establishment event (icp, rot, "
                      "dip or drt)", argument=argument, resource_type="state")
    return serder


def _unsupported_member(mid, argument, what):
    return _update().error("UNSUPPORTED_MEMBER", "USAGE", f"member {mid} has {what}, which group rotation "
                           "does not support; nothing was changed", "select a single-key member",
                           argument=argument, resource_type="aid")


def _dry_rotation(kever, merfers, migers, cuts, adds, request):
    """Readonly: the event GroupHab.rotate would build (BaseHab.rotate
    defaults), without signing or storing; returns its SAID."""
    from ....core import eventing
    from ....core.coring import Tholder
    isith, nsith, toad = request.isith, request.nsith, request.toad
    if isith is None:
        isith = kever.ntholder.sith
    if nsith is None:
        nsith = isith
    if toad is None and not cuts and not adds:
        toad = kever.toader.num
    if isith is None:
        isith = f"{max(1, ceil(len(merfers) / 2)):x}"
    if nsith is None:
        nsith = f"{max(0, ceil(len(migers) / 2)):x}"
    kwa = dict(version=request.version) if request.version is not None else {}
    build = eventing.deltate if kever.delpre is not None else eventing.rotate
    try:
        serder = build(pre=kever.prefixer.qb64, keys=[v.qb64 for v in merfers], dig=kever.serder.said,
                       sn=kever.sner.num + 1, isith=Tholder(sith=isith).sith, nsith=Tholder(sith=nsith).sith,
                       ndigs=[d.qb64 for d in migers], toad=toad, wits=kever.wits, cuts=cuts, adds=adds,
                       data=request.data, **kwa)
    except Exception:  # noqa: BLE001 - every builder refusal is the same public fact
        from ...common import errors
        raise errors.usage_error("INVALID_ARGUMENT", argument="--isith",
                                 message="the thresholds, witness changes or anchor data do not make a valid "
                                         "rotation event for these members", resource_type=None) from None
    return serder.said


class GroupMultisigRotate(_interact().OwnsNoter, doing.DoDoer):
    """
    Command line DoDoer to launch the needed coroutines to run launch Multisig rotation.
       This DoDoer will remove the multisig coroutine and exit when it recieves a message
       that the multisig coroutine has successfully completed a cooperative rotation.

    """

    def __init__(self, name, base, bran, alias, request, plan):
        self.alias = alias
        self.request = request
        self.plan = plan
        self.version = request.version
        self.extraStores = []

        self.hby = None
        try:
            self.hby = setupHby(name=name, base=base, bran=bran, version=self.version)
            self.hbyDoer = HaberyDoer(habery=self.hby)  # setup doer
            self.mux, exc = _interact().open_group_doers(self, self.hby)

            version = self.version
            kwa = dict(version=version, gvrsn=version, kind=Kinds.json) if version is not None else {}
            mbd = MailboxDirector(hby=self.hby, topics=['/receipt', '/multisig', '/replay'], exc=exc,
                                  **kwa)
            self.counselor = Counselor(hby=self.hby, version=version, kind=Kinds.json)
            self.postman = Poster(hby=self.hby, version=version, kind=Kinds.json)

            doers = [mbd, self.hbyDoer, self.counselor, self.postman]
            self.toRemove = list(doers)

            doers.extend([doing.doify(self.rotateDo)])

            super(GroupMultisigRotate, self).__init__(doers=doers)
        except BaseException:
            _interact().close_after_failure(self, self.hby)
            raise

    def rotateDo(self, tymth, tock=0.0, **opts):
        """ Create or participate in an rotation event for a distributed multisig identifier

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
        plan = resolve(self.hby.db, ghab.pre, ghab.kever, self.request)
        if plan.key() != self.plan.key():
            raise u.conflict("STATE_CHANGED", "the group or member key state changed after it was checked; "
                             "nothing was changed", "inspect the key state and run the command again")

        number = Number(sn=ghab.kever.sn + 1)
        kwa = dict(version=self.version, gvrsn=self.version) if self.version is not None else {}
        rot = ghab.rotate(isith=self.request.isith, nsith=self.request.nsith,
                          toad=self.request.toad, cuts=list(plan.cuts), adds=list(plan.adds), data=self.request.data,
                          verfers=plan.merfers, digers=plan.migers, framed=True, **kwa)

        rserder = SerderKERI(raw=rot)
        # Create a notification EXN message to send to the other agents
        exn, ims = multisigRotateExn(ghab=ghab,
                                     smids=plan.smids,
                                     rmids=plan.rmids,
                                     rot=bytearray(rot),
                                     version=Vrsn_1_0,
                                     kind=Kinds.json)
        local = Parser(version=exn.pvrsn).parse(ims=bytearray(exn.raw + ims),
                                                framed=True,
                                                processive=False)[0]
        self.mux.exc.logEvent(serder=local.serder, pathed=local.ptds,
                              tsgs=local.tsgs, cigars=local.cigars,
                              essrs=local.essrs)
        self.mux.add(local.serder)
        others = [mid for mid in oset(plan.smids + plan.rmids) if mid != ghab.mhab.pre]

        for recpt in others:  # Send event AND notification message to others
            self.postman.send(src=ghab.mhab.pre,
                              dest=recpt,
                              topic="multisig",
                              serder=exn,
                              attachment=bytearray(ims))

        prefixer = Prefixer(qb64=ghab.pre)
        self.counselor.start(ghab=ghab, prefixer=prefixer, number=number, diger=Diger(qb64=rserder.said))

        what = dict(event="rotation event", rerun="signs a new rotation event")
        yield from _interact().await_completion(self, self.hby, ghab.pre, rserder.sn, rserder.said, what)

        if ghab.kever.delpre:
            yield from _interact().bounded(self, self.postman.sendEventToDelegator(hab=ghab, sender=ghab.mhab,
                                                                                    fn=ghab.kever.sn),
                                           "the group rotation was accepted, but sending it to the delegator "
                                           "was not confirmed within the time allowed")

        print()
        printIdentifier(self.hby, ghab.pre)
        self.remove(self.toRemove)
