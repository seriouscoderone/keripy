# -*- encoding: utf-8 -*-
"""
keri.kli.commands.multisig module

``kli multisig incept`` (W-53 / P3-T2-multisig S2, Option B): a legacy
leaf with in-place safety fixes; no sidecar, no typed operation.

* ``--file`` is read once, before any store opens: missing (3), not a JSON
  object or an unsupported ``version`` (2; legacy printed and called
  ``sys.exit(-1)``). ``--version`` keeps precedence over the file.
* ``--wait`` keeps its arity and is still unused; when it is given a fixed
  warning says so. Every wait is bounded by the invocation budget.
* The branch is chosen readonly, under the lease kli already holds, from
  the group alias in the file's namespace (architect Q3, Q6, Q8):

  - **existing group:** the stored group is waited on as legacy did (the
    file's other fields are not used). It must be a group (2); its KEL and
    completion at sn 0 must not name another event (5); and it must be
    complete or have an escrowed inception in progress for exactly that
    prefix, sn 0 and digest (otherwise not resumable, 5). An elected
    member whose witness stage cannot finish in a new process is reported
    as stalled (5). Nothing is signed or sent again.
  - **new group:** the local alias must be a single-signature identifier
    (2); only the fields the group inception accepts are allowed (2;
    unknown fields and ``merfers``/``migers`` were crashes or silently
    overwritten); ``aids`` is a non-empty list of unique qualified
    prefixes that includes the local member (2; legacy failed after
    storing the group); each member is known (3) with exactly one signing
    key and at most one next digest (2); a delegator is qualified (2) and
    known (3). The inception event is dry-built from the same builders the
    library uses (advisor W-53/D1, D2), which checks thresholds, witnesses
    and anchor data (2) and yields the group prefix; it must equal the
    event SAID (2: a non-self-addressing prefix cannot be completed), and
    no identifier with that prefix may exist here (5: legacy stored it a
    second time under the new alias).

  The choice is repeated on the writable store before anything is signed;
  any difference is 5.
* Thresholds (the library's group inception defaults): when the file omits
  ``isith``, the signing threshold isith defaults to ceil(n/2) of the
  members' signing keys (at least 1), so two members sign 1-of-2 and three
  sign 2-of-3. nsith defaults to isith when that is given, otherwise to
  ceil(n/2) of the next digests; a non-transferable group has nsith 0.
* Every store the command opens (the Habery and the Notifier's Noter) is
  registered as it opens and closed on every exit path. Completion is the
  recorded digest and the accepted KEL row at sn 0, both equal to the
  inception SAID. A timeout (7) reports what is observed locally and is
  not retryable.
"""

import argparse
import importlib
import sys
from math import ceil
from ordered_set import OrderedSet as oset

from hio.base import doing
from hio.help import ogler

from ...common import Parsery, setupHby, printIdentifier, parseVersion

from ....kering import Kinds, Version, Versionage, Vrsn_1_0, Vrsn_2_0
from ....app import (Counselor, MailboxDirector, HaberyDoer, Poster,
                     multisigInceptExn)
from ....core import Prefixer, Number, Diger, Parser

logger = ogler.getLogger()

parser = argparse.ArgumentParser(description='Initialize a group identifier prefix',
                                 parents=[Parsery.keystore()])
parser.set_defaults(handler=lambda args: inceptMultisig(args))
parser.add_argument('--alias', '-a', help='human readable alias for the local identifier prefix', required=True)
parser.add_argument("--wait", "-w", help="unused; kept for compatibility (the wait is bounded by --timeout)",
                    default=None)

parser.add_argument('--group', '-g', help="Human readable environment reference for group identifier", required=True)
parser.add_argument('--file', '-f', help="Filename to use to create the identifier (JSON options; isith defaults to "
                    "ceil(n/2) of the members' signing keys (at least 1), so two members sign 1-of-2; nsith defaults "
                    "to isith, else ceil(n/2) of the next digests)", default="", required=True)
parser.add_argument('--version', default=None, required=False, type=parseVersion,
                    help='KERI protocol version for the group inception event, such as 1.0 or 2.0')

WAIT_WARNING = "warning: --wait has no effect; the wait is bounded by --timeout"

# the fields a new group inception accepts (advisor W-53/D2): consumed by
# this command (aids, rmids, version) or passed to makeGroupHab/GroupHab.incept
OPTION_KEYS = frozenset({"aids", "rmids", "version", "ns", "code", "transferable", "isith", "nsith", "toad",
                         "wits", "delpre", "estOnly", "DnD", "data", "kind"})
VERSIONS = (Vrsn_1_0, Vrsn_2_0)


def _update():
    return importlib.import_module("keri.cli.commands.multisig.update")


def _interact():
    return importlib.import_module("keri.cli.commands.multisig.interact")


def normalizeOptions(opts):
    """
    Normalize JSON-loaded multisig inception options.
    """
    if isinstance(opts.get("version"), (list, tuple)):
        opts["version"] = Versionage(*opts["version"])
    return opts


def read_options(path):
    """The inception file, read once and closed: a JSON object with a
    supported version when it names one."""
    from ...common import config
    opts = config._read_json(path, argument="--file")
    try:
        if not isinstance(opts, dict):
            raise TypeError("not an object")
        normalizeOptions(opts)
        if "version" in opts and opts["version"] not in VERSIONS:
            raise ValueError("unsupported version")
    except (TypeError, ValueError):
        raise config._invalid("--file") from None
    return opts


def inceptMultisig(args):
    """
    Reads the options file and creates and signs the inception event for the group identifier, sends it to the
    other members and waits, within the time allowed, for the group key event log to accept it.  For a group
    alias that already exists it waits on the stored inception instead.

    Parameters:
        args: Parsed arguments from the command line

    """
    if args.wait is not None:
        print(WAIT_WARNING, file=sys.stderr)

    opts = read_options(args.file)
    if args.version is not None:
        opts["version"] = args.version

    plan = _interact().with_readonly_db(args.name, args.base,
                                        lambda db: plan_incept(db, alias=args.alias, group=args.group, opts=opts))

    icpDoer = GroupMultisigIncept(name=args.name, base=args.base, alias=args.alias, bran=args.bran,
                                  group=args.group, wait=args.wait, plan=plan, **opts)

    doers = [icpDoer]
    return doers


class Plan:
    """The branch chosen readonly and the identity it relies on."""

    def __init__(self, **kwa):
        self.done = False
        self.__dict__.update(kwa)

    def key(self):
        return (self.branch, self.pre)          # progress (done) between the two checks is legitimate


def _usage(code, message, suggestion, argument="--file", resource_type=None):
    return _update().error(code, "USAGE", message, suggestion, argument=argument, resource_type=resource_type)


def _invalid_options(message):
    return _usage("INVALID_ARGUMENT", f"{message}; nothing was changed",
                  "fix the inception file (see kli multisig incept --help)")


def plan_incept(db, *, alias, group, opts):
    """Readonly: choose and check the branch on ``db``. Runs on the
    readonly store before any writable open and again on the writable one
    before anything is signed."""
    from ...services import identifiers
    u = _update()
    try:
        habord = identifiers.select_habitat(db, alias)
        kind = identifiers.record_kind(habord)
    except identifiers.IdentifierRefusal as refusal:
        if refusal.code == "ALIAS_NOT_FOUND":
            raise u.alias_not_found() from None
        raise u.conflict("STATE_INVALID", "the stored identifier state is inconsistent; nothing was changed",
                         "inspect the keystore with the previous kli") from None
    if kind == "external":
        raise u.alias_not_found()

    ns = opts.get("ns")
    if ns is not None and not isinstance(ns, str):
        raise _invalid_options("ns must be a namespace name")
    pre = db.names.get(keys=(ns or "", group))
    if pre is not None:
        return _plan_existing(db, pre)
    if kind != "single":
        raise _usage("NOT_A_SINGLE_SIG", "the local member alias must name a local single-signature "
                     "identifier; nothing was changed", "use the alias of the local member identifier",
                     argument="--alias", resource_type="alias")
    return _plan_new(db, habord.hid, opts)


def _plan_existing(db, pre):
    """Existing group: complete, or an escrowed sn 0 inception in progress
    for exactly this prefix and digest (advisor W-53/D6; architect Q8)."""
    from ...services import identifiers
    u = _update()
    habord = db.habs.get(keys=pre)
    if habord is None:
        raise u.conflict("STATE_INVALID", "the stored group alias names no identifier record; nothing was "
                         "changed", "inspect the keystore", argument="--group")
    if identifiers.record_kind(habord) != "group":
        raise _usage("NOT_A_GROUP", "the group alias names an identifier that is not a group multisig "
                     "identifier; nothing was changed", "choose another group alias", argument="--group",
                     resource_type="alias")
    zero = Number(sn=0).qb64
    kel = db.kels.getLast(keys=pre, on=0)
    done = db.cgms.get(keys=(pre, zero))
    done = getattr(done, "qb64", done)
    if kel not in (None, pre) or done not in (None, pre):
        raise u.conflict("KEL_CONFLICT", "the group's stored inception names a different event; nothing was "
                         "changed", "inspect the group's key state before any recovery", argument="--group")
    if kel == pre and done == pre:
        return Plan(branch="existing", pre=pre, done=True)
    stages = [stage for stage in ("gpse", "gdee", "gpwe")
              for (row,), (number, diger) in getattr(db, stage).getTopItemIter()
              if row == pre and number.sn == 0 and diger.qb64 == pre]
    if not stages:
        raise u.conflict("NOT_RESUMABLE", "the group's inception is incomplete and no inception in progress "
                         "was found for it in this keystore; nothing was changed",
                         "inspect the group's key state and escrows before any recovery", argument="--group")
    if "gpwe" in stages and _elected_stall(db, pre, habord):
        raise u.conflict("STALLED", "the group's inception is waiting for witness receipts that this member "
                         "was elected to collect in an earlier process, so it cannot complete here; nothing was "
                         "changed", "inspect the group's witness receipts before any recovery", argument="--group")
    return Plan(branch="existing", pre=pre, done=False)


def _elected_stall(db, pre, habord):
    """The C11 predicate: the elected member with witnesses and all receipts
    in hand completes only on a receipt cue from the process that started
    the inception."""
    kever = db.kevers[pre] if db.states.get(keys=pre) is not None else None
    mkever = db.kevers[habord.mid] if habord.mid and db.states.get(keys=habord.mid) is not None else None
    if kever is None or mkever is None or not kever.wits:
        return False
    elected = mkever.verfers[0].qb64 == kever.verfers[0].qb64
    wigs = db.wigs.get(keys=(pre, pre)) or []
    return elected and len(wigs) == len(kever.wits)


def _plan_new(db, mid, opts):
    """New group: the accepted fields, members and delegator, and the
    dry-built inception event."""
    from ...services import identifiers
    u = _update()
    extra = sorted(set(opts) - OPTION_KEYS)
    if extra:
        raise _invalid_options(f"the inception file has fields a group inception does not accept: "
                               f"{', '.join(map(str, extra))}")
    aids = _prefix_list(opts.get("aids"), "aids", required=True)
    rmids = _prefix_list(opts.get("rmids"), "rmids", required=False)
    if mid not in aids:
        raise _usage("NOT_A_SIGNING_MEMBER", "the local member is not in aids, so it cannot sign the group "
                     "inception; nothing was changed", "include the local member identifier in aids",
                     resource_type="aid")

    def member(mid_, what):
        try:
            kever = identifiers.current_kever(db, mid_)
        except identifiers.IdentifierRefusal:
            kever = None
        if kever is None:
            raise u.error("MEMBER_NOT_FOUND", "NOT_FOUND", f"no accepted key state is known for {what} {mid_}; "
                          "nothing was changed", "resolve the member's OOBI first", argument="--file",
                          resource_type="aid")
        return kever

    merfers, migers = [], []
    for smid in aids:
        kever = member(smid, "signing member")
        if len(kever.verfers) != 1:
            raise _usage("UNSUPPORTED_MEMBER", f"signing member {smid} has more than one signing key, which a "
                         "group does not support; nothing was changed", "select single-key members",
                         resource_type="aid")
        merfers.append(kever.verfers[0])
    for rmid in (rmids if rmids is not None else aids):
        kever = member(rmid, "rotation member")
        if len(kever.ndigers) > 1:
            raise _usage("UNSUPPORTED_MEMBER", f"rotation member {rmid} has more than one next key digest, which "
                         "a group does not support; nothing was changed", "select single-key members",
                         resource_type="aid")
        migers.extend(kever.ndigers)            # an abandoned member contributes none (legacy)

    delpre = opts.get("delpre")
    if delpre is not None:
        delpre = _prefix(delpre, "delpre")
        try:
            known = identifiers.current_kever(db, delpre)
        except identifiers.IdentifierRefusal:
            known = None
        if known is None:
            raise u.error("DELEGATOR_NOT_FOUND", "NOT_FOUND", "no accepted key state is known for the "
                          "delegator; nothing was changed", "resolve the delegator's OOBI first",
                          argument="--file", resource_type="aid")

    serder = _dry_inception(opts, merfers, migers, delpre)
    if serder.pre != serder.said:
        raise _usage("UNSUPPORTED_OPTION", "only self-addressing group prefixes can be completed, so code and "
                     "transferable must keep their defaults; nothing was changed",
                     "remove code and transferable from the inception file")
    try:
        exists = db.habs.get(keys=serder.pre) is not None or identifiers.current_kever(db, serder.pre) is not None
    except identifiers.IdentifierRefusal:
        exists = True
    if exists:
        raise u.conflict("GROUP_EXISTS", "an identifier with this group's prefix already exists in this keystore "
                         "(the same members and options make the same group); nothing was changed",
                         "use the existing group alias", argument="--file")
    return Plan(branch="new", pre=serder.pre, smids=aids, rmids=rmids)


def _prefix(value, field):
    from ....core import Prefixer
    try:
        if not isinstance(value, str):
            raise TypeError(field)
        return Prefixer(qb64=value).qb64
    except Exception:  # noqa: BLE001 - every malformed value is the same public fact
        raise _invalid_options(f"{field} must hold qualified identifier prefixes") from None


def _prefix_list(value, field, *, required):
    if value is None and not required:
        return None
    if not isinstance(value, list) or (required and not value):
        raise _invalid_options(f"{field} must be a {'non-empty ' if required else ''}list of member prefixes")
    out = [_prefix(v, field) for v in value]
    if len(set(out)) != len(out):
        raise _invalid_options(f"{field} must not repeat a member")
    return out


def _dry_inception(opts, merfers, migers, delpre):
    """Readonly: the event GroupHab.incept would build (its defaults and
    BaseHab.incept's), without signing or storing."""
    from ....core import eventing
    from ....core.coring import MtrDex, Tholder
    from ....kering import TraitDex
    try:
        transferable = opts.get("transferable", True)
        code = opts.get("code", MtrDex.Blake3_256)
        isith, nsith = opts.get("isith"), opts.get("nsith")
        if nsith is None:
            nsith = isith
        if not transferable:
            nsith, code = "0", MtrDex.Ed25519N
        if isith is None:
            isith = f"{max(1, ceil(len(merfers) / 2)):x}"
        if nsith is None:
            nsith = f"{max(0, ceil(len(migers) / 2)):x}"
        cnfg = []
        if opts.get("estOnly", False):
            cnfg.append(TraitDex.EstOnly)
        if opts.get("DnD", False):
            cnfg.append(TraitDex.DoNotDelegate)
        kwa = dict(keys=[v.qb64 for v in merfers], isith=Tholder(sith=isith).sith, nsith=Tholder(sith=nsith).sith,
                   ndigs=[d.qb64 for d in migers], toad=opts.get("toad"), wits=opts.get("wits"), cnfg=cnfg,
                   data=opts.get("data"), code=code, kind=opts.get("kind", Kinds.json),
                   version=opts.get("version") or Version)
        if delpre:
            return eventing.delcept(delpre=delpre, **kwa)
        return eventing.incept(**kwa)
    except Exception:  # noqa: BLE001 - every builder refusal is the same public fact
        raise _invalid_options("the thresholds, witnesses, configuration or anchor data do not make a valid "
                               "group inception event") from None


class GroupMultisigIncept(_interact().OwnsNoter, doing.DoDoer):

    def __init__(self, name, base, alias, bran, group, wait, version=None, plan=None, **kwa):
        self.name = name
        self.version = version
        self.alias = alias
        self.inits = dict(kwa)
        if self.version is not None:
            self.inits["version"] = self.version
        self.group = group
        self.wait = wait                      # unused (architect W-53/Q1)
        self.plan = plan
        self.extraStores = []
        init_kind = self.inits.get("kind", Kinds.json)

        self.hby = None
        try:
            self.hby = setupHby(name=name, base=base, bran=bran, version=self.version)
            self.hbyDoer = HaberyDoer(habery=self.hby)  # setup doer

            topics = ['/receipt', '/multisig', '/replay']
            if "delpre" in self.inits:
                topics.append('/delegate')

            self.mux, exc = _interact().open_group_doers(self, self.hby)
            if self.version is not None:
                self.mbx = MailboxDirector(hby=self.hby, topics=topics, exc=exc,
                                           version=self.version, gvrsn=self.version,
                                           kind=init_kind)
            else:
                self.mbx = MailboxDirector(hby=self.hby, topics=topics, exc=exc)
            self.counselor = Counselor(hby=self.hby,
                                       version=self.version,
                                       kind=init_kind)
            self.postman = Poster(hby=self.hby, version=self.version,
                                  kind=init_kind)

            doers = [self.hbyDoer, self.mbx, self.counselor, self.postman]
            self.toRemove = list(doers)

            doers.extend([doing.doify(self.inceptDo)])

            super(GroupMultisigIncept, self).__init__(doers=doers)
        except BaseException:
            _interact().close_after_failure(self, self.hby)
            raise

    def inceptDo(self, tymth, tock=0.0, **kwa):
        """ Create or participate in an inception event for a distributed multisig identifier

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
        hab = self.hby.habByName(name=self.alias)
        if hab is None:
            raise u.alias_not_found()
        plan = plan_incept(self.hby.db, alias=self.alias, group=self.group, opts=self.inits)
        if self.plan is not None and plan.key() != self.plan.key():
            raise u.conflict("STATE_CHANGED", "the keystore changed after it was checked; nothing was changed",
                             "inspect the keystore and run the command again")
        ns = self.inits.get("ns")

        if plan.branch == "new":
            smids = plan.smids
            rmids = plan.rmids
            inits = {k: v for k, v in self.inits.items() if k not in ("aids", "rmids")}

            ghab = self.hby.makeGroupHab(group=self.group, mhab=hab, smids=smids,
                                         rmids=rmids, **inits)

            icp = ghab.msgOwnInception(allowPartiallySigned=True,
                                       gvrsn=self.version if self.version is not None else Version)

            # Create a notification EXN message to send to the other agents
            exn, ims = multisigInceptExn(ghab.mhab,
                                         smids=ghab.smids,
                                         rmids=ghab.rmids,
                                         icp=icp,
                                         version=Vrsn_1_0,
                                         kind=self.inits.get("kind", Kinds.json))
            local = Parser(version=exn.pvrsn).parse(ims=bytearray(exn.raw + ims),
                                                    framed=True,
                                                    processive=False)[0]
            self.mux.exc.logEvent(serder=local.serder, pathed=local.ptds,
                                  tsgs=local.tsgs, cigars=local.cigars,
                                  essrs=local.essrs)
            self.mux.add(local.serder)
            others = [mid for mid in oset(smids + (rmids or [])) if mid != ghab.mhab.pre]

            for recpt in others:  # this goes to other participants only as a signaling mechanism
                self.postman.send(src=ghab.mhab.pre,
                                  dest=recpt,
                                  topic="multisig",
                                  serder=exn,
                                  attachment=ims)

            logger.info(f"Group identifier inception initialized for {ghab.pre}")
            prefixer = Prefixer(qb64=ghab.pre)
            number = Number(sn=0)
            diger = Diger(qb64=prefixer.qb64)
            self.counselor.start(prefixer=prefixer, number=number, diger=diger,
                                 ghab=ghab)

        else:
            ghab = self.hby.habByName(name=self.group, ns=ns)

        if not plan.done:
            what = dict(event="inception event", rerun="only waits on what is stored here; it does not send the "
                                                       "proposal to the other members again")
            yield from _interact().await_completion(self, self.hby, ghab.pre, 0, ghab.pre, what)

        if ghab.kever.delpre:
            yield from _interact().bounded(self, self.postman.sendEventToDelegator(hab=ghab, sender=ghab.mhab,
                                                                                    fn=ghab.kever.sn),
                                           "the group inception was accepted, but sending it to the delegator "
                                           "was not confirmed within the time allowed")

        print()
        printIdentifier(self.hby, ghab.pre)
        self.remove(self.toRemove)
