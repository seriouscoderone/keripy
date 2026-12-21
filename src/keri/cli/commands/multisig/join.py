# -*- encoding: utf-8 -*-
"""
keri.kli.commands.multisig.join module

``kli multisig join`` stays a legacy leaf (W-54 / P3-T2-multisig S3, Option
B: no sidecar, human output only), with in-place safety fixes under human
#2963 (J-D1-A..J-D4-A):

* Stores: the Habery, the Reger and the Noter are each registered as they
  open and closed independently (Noter, Reger, Habery) on every path,
  including a constructor failure. The Verifier is built after setup and
  checked to be set up.
* Approval: without --auto every proposal is approved at a terminal through
  the bounded reader; with no terminal the command refuses (8) before any
  store opens. --auto never prompts. It approves an existing group's
  proposals only; joining a new group (an inception, or a rotation into a
  group this keystore does not hold) needs explicit approval at a terminal
  and is refused under --auto (8). A registry proposal needs a registry
  name, which --auto cannot supply, so it is refused under --auto (8).
* Sender authority (F-56): the Multiplexor never checks that a proposal's
  sender belongs to the group. Before anything is signed, the sender must
  differ from the local member, its KEL must be known here (else 3), the KEL
  must show it signs for the group's current keys (for a rotation also that
  its new key is exposed by the group's prior next commitment at the
  signature's own ondex; for an inception, that it contributes a key) (else
  5), and its signature on the proposed event, read from the stored
  proposal with an isolated parser, must verify at that index (else 9).
* Exact proposals: what is signed is what is shown. An inception is
  dry-built from the proposal and this keystore's member key state; an
  interaction is dry-built on the group's state; a rotation must follow the
  group's last event, include a key of the local member and satisfy the
  prior next threshold; an anchor must be the group's next interaction and
  carry the seal of the embedded registry event. A difference is
  PROPOSAL_MISMATCH or PROPOSAL_STALE (5), before any write. An event that
  is already accepted is never signed again, nor a second event at a
  sequence number another pending event holds; a further notice for a group
  event already completed here is removed as complete.
* Local signer: an existing group signs with its own member; a new
  membership needs exactly one local identifier that contributes a current
  signing key (none, or more than one, is refused, 5).
* Names: a taken group alias is refused (5) before the group record is
  written, and a group this keystore already holds is not joined again (5);
  at a terminal a taken name is asked again.
* Passes: the notices present when the first eligible one appears are frozen
  and handled in order. A refusal proven before any effect keeps its notice
  and the pass goes on; anything else (a failure after an effect, a
  timeout, cancellation) stops the pass, with the notice kept. The exit
  status is 0 when every handled notice completed, else the first refusal's
  (2, 3, 5, 8 or 9); a deadline is 7 and cancellation 130. Notices that are
  not multisig proposals are left alone and do not count.
* Waits: every wait (for a notice, for delivery, for completion) is bounded
  by the invocation budget. Completion is the authoritative record: the
  group's completion digest and KEL row for icp/ixn/rot, the registry or
  credential completion for vcp/iss/rev, and the stored endpoint-role reply
  for rpy.
* Ingestion of signatures uses a parser of the attachments' own CESR genus,
  so --version 1.0 no longer drops them silently. The member's own
  signature is ingested as a local source (legacy parsed it as a remote one,
  which the Kevery drops), and the signatures are checked to be stored.
* TEL completion (F-66, fixed in the keripy library): a group vcp/iss/rev
  event waits in the library's anchorless escrow until the group's anchor is
  recorded, then completes through normal group processing; a deadline is
  still 7 with the notice kept. join does not replay the escrow.
"""
import argparse
import importlib
import json
import sys
from ordered_set import OrderedSet as oset

from hio.base import doing
from hio.help import ogler
from prettytable import PrettyTable

from ...common import Parsery, setupHby, printIdentifier, parseVersion

from ....kering import (TraitCodex, Kinds, MissingAnchorError, Version, Vrsn_1_0, Ilks)
from ....app import (MailboxDirector, WitnessInquisitor,
                     Notifier, Multiplexor, Counselor, Organizer, Poster,
                     multisigInceptExn, multisigInteractExn, multisigRotateExn,
                     multisigRpyExn, multisigRegistryInceptExn, multisigIssueExn,
                     multisigRevokeExn)
from ....app.grouping import loadHandlers

from ....core import (Prefixer, Number, Diger, Tholder, Seqner,
                      Schemer, Parser, Revery, SerderKERI,
                      SerderACDC, TraitDex, messagize)

from ....peer import Exchanger, cloneMessage
from ....vdr import Verifier, Regery, Credentialer, Registrar


logger = ogler.getLogger()

parser = argparse.ArgumentParser(description='Join group multisig inception, rotation or interaction event.',
                                 parents=[Parsery.keystore()])
parser.set_defaults(handler=lambda args: join(args))
parser.add_argument('--group', '-g', help='human-readable name for the multisig group identifier prefix', required=False, default=None)
parser.add_argument("--auto", "-Y", help="auto approve any delegation request non-interactively", action="store_true")
parser.add_argument('--version', default=None, required=False, type=parseVersion,
                    help='KERI protocol version for mailbox queries while joining, such as 1.0 or 2.0')

ROUTES = ("/multisig/icp", "/multisig/ixn", "/multisig/rot", "/multisig/rpy", "/multisig/vcp", "/multisig/iss",
          "/multisig/rev")


def _update():
    return importlib.import_module("keri.cli.commands.multisig.update")


def _create():
    return importlib.import_module("keri.cli.commands.vc.create")


def _incept():
    return importlib.import_module("keri.cli.commands.multisig.incept")


class Refusal(Exception):
    """A notice refused before any effect for it: the notice is kept and the
    pass goes on."""

    def __init__(self, error):
        super().__init__(error.message)
        self.error = error


def refuse(code, category, message, suggestion):
    return Refusal(_update().error(code, category, message, suggestion, resource_type="state"))


def interactive():
    import threading
    from ...common import existing
    return threading.current_thread() is threading.main_thread() and existing._stdin_is_tty()


def ask(prompt):
    """One answer line through the bounded terminal reader. No answer (end of
    input, or no terminal) is None."""
    from ...common import errors, existing
    budget = existing.get_invocation_budget()
    if budget is None or not interactive():
        return None
    try:
        raw = existing._read_line_bytes(prompt, budget.deadline, cancel=budget.cancel, echo=True, limit=4096)
    except TimeoutError:
        raise errors.timeout_error() from None
    except (KeyboardInterrupt, existing._Cancelled):
        raise errors.interrupted_error() from None
    if raw is None:
        return None
    return raw.split(b"\n", 1)[0].rstrip(b"\r").decode("utf-8", "replace")


def join(args):
    """ Wait for and provide interactive confirmation of group multisig inception, rotation or interaction events

    Parameters:
        args(Namespace): parsed arguments namespace object

    """
    if not args.auto and not interactive():
        raise _update().error("INPUT_REQUIRED", "INPUT_REQUIRED", "joining asks for approval of each proposal at a "
                              "terminal and none is available; nothing was changed",
                              "run it at a terminal, or pass --auto to approve an existing group's proposals")
    joinDoer = JoinDoer(name=args.name, base=args.base, bran=args.bran, group=args.group, auto=args.auto,
                        version=args.version)
    return [joinDoer]


def evidence(serder, attached):
    """The signatures attached to an embedded proposal event, read with an
    isolated parser of their own CESR genus (F-58: stored pathed material is
    v2-genus even for v1 bodies). None when nothing parses."""
    if not attached:
        return None
    try:
        doms = Parser().parse(ims=bytearray(serder.raw + bytes(attached)), framed=True, processive=False)
    except Exception:  # noqa: BLE001 - unparseable evidence is no evidence
        return None
    return doms[0] if doms else None


def bind_sender(hby, sender, local, keys, sigers, raw, *, ndigers=None):
    """KEL-only proof that ``sender`` signed ``raw`` with its key at the index
    it holds in ``keys`` (and, with ``ndigers``, that this key is exposed by
    the prior next commitment at the signature's own ondex)."""
    from ....core import Diger as _Diger
    if sender == local:
        raise refuse("SENDER_NOT_AUTHORIZED", "CONFLICT", "the proposal was sent by the local member itself; "
                     "nothing was signed", "join proposals from the other members")
    skever = hby.kevers.get(sender)
    if skever is None:
        raise refuse("SENDER_NOT_FOUND", "NOT_FOUND", "the proposal's sender has no key state known here; nothing "
                     "was signed", "resolve the sender's OOBI, then run join again")
    found = skever.fetchLatestContribTo(verfers=keys)
    if found is None:
        raise refuse("SENDER_NOT_AUTHORIZED", "CONFLICT", "the proposal's sender does not hold a signing key of "
                     "the group; nothing was signed", "join proposals from the group's members only")
    _, idx, _ = found
    matching = [siger for siger in (sigers or ()) if siger.index == idx]
    if not matching or not keys[idx].verify(sig=matching[0].raw, ser=raw):
        raise refuse("INVALID_SIGNATURE", "VERIFICATION", "the proposal does not carry a valid signature from its "
                     "sender on the proposed event; nothing was signed", "ask the sender to send the proposal again")
    if ndigers is not None:
        ondex = matching[0].ondex
        if (ondex is None or not 0 <= ondex < len(ndigers)
                or _Diger(ser=keys[idx].qb64b, code=ndigers[ondex].code).qb64 != ndigers[ondex].qb64):
            raise refuse("SENDER_NOT_AUTHORIZED", "CONFLICT", "the rotation's sender is not exposed by the group's "
                         "prior next key commitment at its signature's position; nothing was signed",
                         "join rotations proposed by a current member with a prior next commitment")
    return idx


class JoinDoer(doing.DoDoer):
    """ Doist doer capable of polling for group multisig events and prompting user for action

    """

    def __init__(self, name, base, bran, group, auto=False, version=None):
        """ Create doer for polling for group multisig events and either approve automatically or prompt user

        Parameters:
            name (str): database environment name
            base (str): database directory prefix
            bran (str): passcode to unlock keystore
            group (str): human-readable name for the multisig identifier prefix
            auto (bool): non-interactively approve an existing group's proposals
        """
        self.group = group
        self.version = version
        self.auto = auto
        create = _create()
        self.owned = []                       # Habery, Reger, Noter as each opens; closed in reverse
        try:
            self.hby = setupHby(name=name, base=base, bran=bran, version=self.version)
            self.owned.append(self.hby)
            self.rgy = Regery(hby=self.hby, name=name, base=base,
                              reger=create.owned_reger(self.owned, self.hby, name, base))
            self.witq = WitnessInquisitor(hby=self.hby)
            self.org = Organizer(hby=self.hby)
            self.notifier = Notifier(hby=self.hby, noter=create.owned_noter(self.owned, self.hby))
            self.exc = Exchanger(hby=self.hby, handlers=[])
            self.verifier = Verifier(hby=self.hby, reger=self.rgy.reger)
            if not self.verifier.inited:
                raise _update().error("INTERNAL_ERROR", "INTERNAL", "the credential verifier could not be set up; "
                                      "nothing was changed", "report this")
            self.rvy = Revery(db=self.hby.db, lax=True)
            self.hby.kvy.registerReplyRoutes(self.rvy.rtr)
            # Signatures are ingested with a parser of their own genus (F-58).
            self.psr = Parser(kvy=self.hby.kvy, tvy=self.rgy.tvy, rvy=self.rvy, vry=self.verifier, exc=self.exc)

            mux = Multiplexor(hby=self.hby, notifier=self.notifier)
            self.mux = mux
            loadHandlers(exc=self.exc, mux=mux)
            self.counselor = Counselor(hby=self.hby, version=self.version, kind=Kinds.json)

            self.registrar = Registrar(hby=self.hby, rgy=self.rgy, counselor=self.counselor)
            self.credentialer = Credentialer(hby=self.hby, rgy=self.rgy, registrar=self.registrar,
                                             verifier=self.verifier)

            kwa = dict(version=self.version, gvrsn=self.version, kind=Kinds.json) if self.version is not None else {}
            self.mbx = MailboxDirector(hby=self.hby, exc=self.exc, topics=['/receipt', '/multisig', '/replay',
                                                                           '/delegate'],
                                       **kwa)
            self.postman = Poster(hby=self.hby, version=self.version, kind=Kinds.json)

            doers = [self.witq, self.mbx, self.counselor, self.registrar, self.credentialer, self.postman]
            self.toRemove = list(doers)
            doers.extend([doing.doify(self.joinDo)])
            super(JoinDoer, self).__init__(doers=doers)
        except BaseException:
            create.close_owned(self.owned)
            raise

    def exit(self, deeds=None):
        try:
            super(JoinDoer, self).exit(deeds=deeds)
        finally:
            _create().close_owned(self.owned)

    # ------------------------------------------------------------------
    # the pass

    def eligible(self):
        return [(keys, notice) for keys, notice in self.notifier.noter.notes.getTopItemIter()
                if notice.attrs.get('r') in ROUTES]

    def joinDo(self, tymth, tock=0.0, **kwa):
        """
        Parameters:
            tymth (function): injected function wrapper closure returned by .tymen() of
                Tymist instance. Calling tymth() returns associated Tymist .tyme.
            tock (float): injected initial tock value

        Returns:
            doifiable Doist compatible generator method
        """
        # enter context
        self.wind(tymth)
        self.tock = tock
        _ = (yield self.tock)

        print("Waiting for group multisig events...")
        u = _update()
        waiter = u.Waiter()
        while not (frozen := self.eligible()):
            if waiter.expired():
                raise u.timed_out("no group multisig proposal arrived before the deadline",
                                  "run join again once a member has sent a proposal, or with a longer --timeout")
            yield self.tock

        handlers = {'/multisig/icp': self.incept, '/multisig/ixn': self.interact, '/multisig/rot': self.rotate,
                    '/multisig/rpy': self.rpy, '/multisig/vcp': self.vcp, '/multisig/iss': self.iss,
                    '/multisig/rev': self.rev}
        refusals = []
        for keys, notice in frozen:
            attrs = notice.attrs
            route = attrs['r']
            try:
                done = yield from handlers[route](attrs)
            except Refusal as refusal:
                refusals.append(refusal.error)
                print(f"{route} proposal {attrs.get('d')} was not joined: {refusal.error.message}", file=sys.stderr)
                if not self.auto:
                    delete = ask("\nDelete event [Y|n]? ")
                    if delete in ("Y", "y"):
                        self.notifier.noter.notes.rem(keys=keys)
                continue

            if done:
                self.notifier.noter.notes.rem(keys=keys)

            yield self.tock

        self.remove(self.toRemove)
        if refusals:
            raise refusals[0]

    # ------------------------------------------------------------------
    # shared steps

    def approve(self, question):
        """--auto approves; otherwise the bounded prompt, and a decline or no
        answer is refused (8) with the notice kept."""
        if self.auto:
            return
        yn = ask(f"\n{question} [Y|n]? ")
        if yn not in ('', 'y', 'Y'):
            raise refuse("APPROVAL_DECLINED", "INPUT_REQUIRED", "the proposal was not approved; nothing was "
                         "signed", "run join again to approve it")

    def explicit_approval(self, what):
        """Joining a new group needs a person's approval (J-D4-A)."""
        if self.auto:
            raise refuse("APPROVAL_REQUIRED", "INPUT_REQUIRED", f"joining a new group by {what} needs explicit "
                         "approval at a terminal, which --auto does not give; nothing was changed",
                         "run join without --auto at a terminal")
        self.approve("Join")

    def group_name(self):
        """The new group's alias: --group or "default-group" under --auto
        (refused when taken), else asked until a free name is given."""
        if self.auto:
            group = self.group if self.group is not None else "default-group"
            if self.name_taken(group):
                raise refuse("ALIAS_TAKEN", "CONFLICT", "the group alias is already in use in this keystore; "
                             "nothing was changed", "pass a free alias with --group")
            return group
        while True:
            group = ask("\nEnter group name for new AID: ")
            if group is None or not group.strip():
                raise refuse("INPUT_REQUIRED", "INPUT_REQUIRED", "no group name was entered; nothing was changed",
                             "run join again and enter a group name")
            if self.name_taken(group):
                print(f"AID group name {group} is already in use, please try again")
                continue
            return group

    def name_taken(self, group):
        return self.hby.habByName(group) is not None or self.hby.db.names.get(keys=("", group)) is not None

    def load(self, attrs, embed):
        said = attrs.get("d")
        exn, pathed = cloneMessage(self.hby, said=said) if said else (None, None)
        if exn is None:
            raise refuse("PROPOSAL_NOT_FOUND", "NOT_FOUND", "the notice's proposal message is not stored here; "
                         "nothing was signed", "ask the sender to send the proposal again")
        try:
            sad = exn.ked['e'][embed]
            serder = SerderKERI(sad=sad) if embed not in ("acdc",) else SerderACDC(sad=sad)
        except Exception:  # noqa: BLE001 - every malformed embed is the same public fact
            raise refuse("PROPOSAL_MISMATCH", "CONFLICT", "the proposal does not hold a valid event of its kind; "
                         "nothing was signed", "ask the sender to send the proposal again") from None
        return exn, pathed or {}, serder

    def kel_said(self, pre, sn):
        return self.hby.db.kels.getLast(keys=pre, on=sn)

    def completed(self, serder):
        """The group event is accepted and its completion recorded: another
        member's notice for an event already joined here."""
        saider = self.hby.db.cgms.get(keys=(serder.pre, Number(sn=serder.sn).qb64))
        return (self.kel_said(serder.pre, serder.sn) == serder.said and saider is not None
                and saider.qb64 == serder.said)

    def pending_other(self, pre, sn, said):
        """Another event pending here at the same sequence number."""
        for table in (self.hby.db.pses, self.hby.db.pwes):
            for dig in table.get(keys=pre, on=sn):
                if dig != said:
                    return True
        return False

    def require_next(self, kever, serder, *, already_ok=False):
        """``serder`` follows ``kever`` exactly. Returns True when it is
        already accepted (never signed again)."""
        if self.kel_said(serder.pre, serder.sn) == serder.said:
            if already_ok:
                return True
            raise refuse("ALREADY_ACCEPTED", "CONFLICT", "the proposed event is already accepted here and is "
                         "not signed again; nothing was changed", "check the group with kli status")
        if kever.sn != serder.sn - 1 or kever.serder.said != serder.ked.get('p'):
            raise refuse("PROPOSAL_STALE", "CONFLICT", "the proposed event does not follow this keystore's last "
                         "event of the group; nothing was signed", "bring the group's key state up to date, or "
                         "ask for a proposal on the current state")
        if self.pending_other(serder.pre, serder.sn, serder.said):
            raise refuse("PROPOSAL_CONFLICT", "CONFLICT", "another event of the group is pending here at the same "
                         "sequence number; nothing was signed", "resolve the pending event first")
        return False

    def group_hab(self, gid):
        from ....app import GroupHab
        hab = self.hby.habs.get(gid) if gid else None
        if hab is None:
            raise refuse("GROUP_NOT_FOUND", "NOT_FOUND", "the proposal's group is not held in this keystore; "
                         "nothing was signed", "join the group first")
        if not isinstance(hab, GroupHab):
            raise refuse("NOT_A_GROUP", "CONFLICT", "the proposal names a local identifier that is not a group; "
                         "nothing was signed", "check the proposal")
        if hab.mhab.kever.fetchLatestContribTo(verfers=hab.kever.verfers) is None:
            raise refuse("NOT_A_SIGNING_MEMBER", "CONFLICT", "the local member holds no current signing key of the "
                         "group; nothing was signed", "only current signing members can join this proposal")
        return hab

    def local_signer(self, smids, keys):
        """J-D3-A: the one local identifier in ``smids`` that contributes a
        key in ``keys``; none or several are refused."""
        from ....app import GroupHab
        eligible = [hab for hab in self.hby.habs.values()
                    if not isinstance(hab, GroupHab) and hab.pre in smids
                    and hab.kever is not None and hab.kever.fetchLatestContribTo(verfers=keys) is not None]
        if not eligible:
            raise refuse("NOT_A_MEMBER", "CONFLICT", "no local identifier contributes a signing key to the "
                         "proposed group; nothing was changed", "check the proposal's members")
        if len(eligible) > 1:
            raise refuse("MULTIPLE_LOCAL_MEMBERS", "CONFLICT", "more than one local identifier contributes a "
                         "signing key to the proposed group, so the signer cannot be chosen; nothing was changed",
                         "join from a keystore that holds one member of the group")
        return eligible[0]

    def wait_for(self, check, message, suggestion, step=None):
        u = _update()
        waiter = u.Waiter()
        while not check():
            if waiter.expired():
                raise u.timed_out(message, suggestion)
            if step is not None:
                step()
            yield self.tock

    def deliver(self, src, recipients, exn, atc):
        for recpt in recipients:  # this goes to other participants only as a signaling mechanism
            self.postman.send(src=src, dest=recpt, topic="multisig", serder=exn, attachment=atc)
            yield from self.wait_for(lambda: self.postman.sent(said=exn.said),
                                     "a member did not take delivery of the signed proposal before the deadline",
                                     "check the members' endpoints; the local signature is stored")
            self.postman.cues.clear()

    def startCounselor(self, hab, prefixer, number, diger):
        self.counselor.start(prefixer=prefixer, number=number, diger=diger, ghab=hab)

        def done():
            saider = self.hby.db.cgms.get(keys=(prefixer.qb64, number.qb64))
            return (saider is not None and saider.qb64 == diger.qb64
                    and self.kel_said(prefixer.qb64, number.num) == diger.qb64)
        yield from self.wait_for(done, "the group event was not completed before the deadline",
                                 "run join or multisig continue_ again later; the local signature is stored")

    def ingest(self, serder, attached, hab, sigers):
        """Parse the proposer's signatures and the local ones on ``serder``
        and check both are stored (no silent parse failure)."""
        from ....db.dbing import dgKey
        self.psr.parseOne(ims=bytes(bytearray(serder.raw) + bytes(attached)))
        own = messagize(serder=serder, sigers=sigers, framed=True)
        self.psr.parseOne(ims=bytes(own), local=True)     # a local member's signature from a remote source is dropped
        stored = {siger.index for siger in self.hby.db.sigs.get(keys=dgKey(serder.preb, serder.saidb))}
        if not {siger.index for siger in sigers} <= stored:
            raise _update().error("SIGNATURES_NOT_STORED", "CONFLICT", "the anchoring event's signatures were not "
                                  "stored; the pass stopped", "check the proposal and run join again")
        return own

    def check_anchor(self, hab, exn, pathed, aserder, tel):
        """K7/G2 before co-signing an anchor: the group's next interaction,
        sealing the embedded TEL event, sent by a current signer. Returns
        True when the anchor is already accepted (not signed again)."""
        kever = hab.kever
        if aserder.pre != hab.pre or aserder.ilk != Ilks.ixn:
            raise refuse("UNSUPPORTED_ANCHOR", "USAGE", "only an interaction event of the group can anchor this "
                         "proposal; nothing was signed", "ask for an interaction-anchored proposal")
        already = self.require_next(kever, aserder, already_ok=True)
        seal = dict(i=tel.pre, s=tel.snh, d=tel.said)
        if seal not in (aserder.ked.get('a') or []):
            raise refuse("PROPOSAL_MISMATCH", "CONFLICT", "the anchoring event does not seal the proposed registry "
                         "event; nothing was signed", "ask the sender to send the proposal again")
        if already and kever.lastEst.s >= aserder.sn:
            raise refuse("PROPOSAL_STALE", "CONFLICT", "the anchoring event predates the group's current keys; "
                         "nothing was signed", "ask for a proposal on the current state")
        dom = evidence(aserder, pathed.get("anc"))
        bind_sender(self.hby, exn.ked['i'], hab.mhab.pre, kever.verfers, dom.sigers if dom else None, aserder.raw)
        return already

    def sender_alias(self, sender):
        contact = self.org.get(sender)
        return contact['alias'] if contact and 'alias' in contact else "Unknown Participant"

    # ------------------------------------------------------------------
    # /multisig/icp

    def plan_incept(self, attrs):
        exn, pathed, oicp = self.load(attrs, "icp")
        payload = exn.ked['a']
        smids = payload.get("smids") or []
        rmids = payload.get("rmids")
        if oicp.ilk not in (Ilks.icp, Ilks.dip) or payload.get("gid", oicp.pre) != oicp.pre:
            raise refuse("PROPOSAL_MISMATCH", "CONFLICT", "the proposal's group does not match its inception "
                         "event; nothing was changed", "ask the sender to send the proposal again")
        if self.hby.habs.get(oicp.pre) is not None and self.completed(oicp):
            return exn, oicp, self.hby.habs[oicp.pre].mhab, smids, rmids, None
        if self.hby.habs.get(oicp.pre) is not None or self.hby.db.habs.get(keys=oicp.pre) is not None:
            raise refuse("GROUP_EXISTS", "CONFLICT", "this group is already held in this keystore; it is not "
                         "joined again and nothing was changed", "use the existing group alias")
        mhab = self.local_signer(smids, oicp.verfers)
        inits = dict(version=oicp.pvrsn, kind=oicp.kind, isith=oicp.ked["kt"], nsith=oicp.ked["nt"],
                     estOnly=TraitCodex.EstOnly in oicp.ked["c"], DnD=TraitCodex.DoNotDelegate in oicp.ked["c"],
                     toad=oicp.ked["bt"], wits=oicp.ked["b"], delpre=oicp.ked["di"] if "di" in oicp.ked else None)
        try:
            merfers, migers = self.hby.extractMerfersMigers(smids, rmids)
            opts = {k: v for k, v in inits.items() if k != "delpre"}
            dry = _incept()._dry_inception(opts, merfers, migers, inits["delpre"])
        except Exception:  # noqa: BLE001 - a member without key state here, or an unbuildable proposal
            dry = None
        if dry is None or dry.said != oicp.said or dry.pre != oicp.pre:
            raise refuse("PROPOSAL_MISMATCH", "CONFLICT", "the proposed inception is not the event this keystore "
                         "would sign from the proposal's members and settings (a member's key state may differ); "
                         "nothing was changed", "bring the members' key state up to date and ask for a new "
                         "proposal")
        dom = evidence(oicp, pathed.get("icp"))
        bind_sender(self.hby, exn.ked['i'], mhab.pre, oicp.verfers, dom.sigers if dom else None, oicp.raw)
        return exn, oicp, mhab, smids, rmids, inits

    def incept(self, attrs):
        """ Join a group multisig inception event

        """
        exn, oicp, mhab, smids, rmids, inits = self.plan_incept(attrs)
        if inits is None:
            print(f"Group Multisig Inception of {oicp.pre} is already complete.")
            return True
        both = list(oset(smids + (rmids or [])))

        print()
        print("Group Multisig Inception proposed:")
        print(f"Proposed by: {self.sender_alias(exn.ked['i'])} ({exn.ked['i']})")
        print(f"Group: {oicp.pre}")
        print(f"Local signer: {mhab.name} ({mhab.pre})")
        self.showEvent(mhab, both, oicp.ked)

        self.explicit_approval("inception")
        group = self.group_name()
        exn, oicp, mhab, smids, rmids, inits = self.plan_incept(attrs)        # recheck after the prompts
        if inits is None:
            return True

        ghab = self.hby.makeGroupHab(group=group, mhab=mhab, smids=smids, rmids=rmids, **inits)

        icp = ghab.msgOwnInception(allowPartiallySigned=True,
                                   gvrsn=self.version if self.version is not None else Version)

        exn, ims = multisigInceptExn(ghab.mhab,
                                     smids=ghab.smids,
                                     rmids=ghab.rmids,
                                     icp=icp,
                                     version=Vrsn_1_0,
                                     kind=oicp.kind)
        local = Parser(version=exn.pvrsn).parse(ims=bytearray(exn.raw + ims),
                                                framed=True,
                                                processive=False)[0]
        self.mux.exc.logEvent(serder=local.serder, pathed=local.ptds,
                              tsgs=local.tsgs, cigars=local.cigars,
                              essrs=local.essrs)
        self.mux.add(local.serder)
        others = list(oset(smids + (rmids or [])))
        others.remove(ghab.mhab.pre)
        yield from self.deliver(ghab.mhab.pre, others, exn, ims)

        prefixer = Prefixer(qb64=ghab.pre)
        number = Number(sn=0)
        diger = Diger(qb64=prefixer.qb64)
        yield from self.startCounselor(ghab, prefixer, number, diger)

        print()
        printIdentifier(self.hby, ghab.pre)

        return True

    # ------------------------------------------------------------------
    # /multisig/ixn

    def plan_interact(self, attrs):
        from ....core import eventing
        exn, pathed, oixn = self.load(attrs, "ixn")
        payload = exn.ked['a']
        pre = payload.get("gid")
        smids = payload.get("smids") or []
        rmids = payload.get("rmids")
        ghab = self.group_hab(pre)
        if oixn.ilk != Ilks.ixn or oixn.pre != pre:
            raise refuse("PROPOSAL_MISMATCH", "CONFLICT", "the proposal's group does not match its interaction "
                         "event; nothing was signed", "ask the sender to send the proposal again")
        if ghab.mhab.pre not in set(smids + (rmids or [])):
            raise refuse("NOT_A_MEMBER", "CONFLICT", "the local member is not a requested signer of the "
                         "interaction; nothing was signed", "check the proposal's members")
        kever = ghab.kever
        if self.completed(oixn):
            return exn, oixn, ghab, smids, rmids, True
        self.require_next(kever, oixn)
        try:
            dry = eventing.interact(pre=pre, dig=kever.serder.said, sn=oixn.sn, data=oixn.ked['a'],
                                    version=oixn.pvrsn, kind=oixn.kind)
        except Exception:  # noqa: BLE001
            dry = None
        if dry is None or dry.said != oixn.said:
            raise refuse("PROPOSAL_MISMATCH", "CONFLICT", "the proposed interaction is not the event this keystore "
                         "would sign; nothing was signed", "ask the sender to send the proposal again")
        dom = evidence(oixn, pathed.get("ixn"))
        bind_sender(self.hby, exn.ked['i'], ghab.mhab.pre, kever.verfers, dom.sigers if dom else None, oixn.raw)
        return exn, oixn, ghab, smids, rmids, False

    def interact(self, attrs):
        exn, oixn, ghab, smids, rmids, complete = self.plan_interact(attrs)
        data = oixn.ked['a']
        if complete:
            print(f"Group Multisig Interaction {oixn.said} for {ghab.name} ({ghab.pre}) is already complete.")
            return True

        print(f"Group Multisig Interaction for {ghab.name} ({ghab.pre}) proposed:")
        print(f"Proposed by: {self.sender_alias(exn.ked['i'])} ({exn.ked['i']})")
        print(f"Data:")
        print(json.dumps(data, indent=2))

        self.approve("Join")
        exn, oixn, ghab, smids, rmids, complete = self.plan_interact(attrs)   # recheck after the prompt
        if complete:
            return True

        event_version = oixn.pvrsn
        ixn = ghab.interact(data=data, framed=True, version=event_version, gvrsn=event_version, kind=oixn.kind)
        serder = SerderKERI(raw=ixn)
        if serder.said != oixn.said:     # cannot happen after the dry build; never report another event
            raise _update().error("PROPOSAL_MISMATCH", "CONFLICT", "the signed interaction differs from the "
                                  "proposal; the pass stopped", "check the group with kli status")

        ixn = ghab.msgOwnEvent(allowPartiallySigned=True, sn=oixn.sn, framed=True, gvrsn=event_version)

        exn, ims = multisigInteractExn(ghab, aids=ghab.smids, ixn=ixn,
                                       version=Vrsn_1_0,
                                       kind=oixn.kind)
        local = Parser(version=exn.pvrsn).parse(ims=bytearray(exn.raw + ims),
                                                framed=True,
                                                processive=False)[0]
        self.mux.exc.logEvent(serder=local.serder, pathed=local.ptds,
                              tsgs=local.tsgs, cigars=local.cigars,
                              essrs=local.essrs)
        self.mux.add(local.serder)
        others = list(oset(smids + (rmids or [])))
        others.remove(ghab.mhab.pre)
        yield from self.deliver(ghab.mhab.pre, others, exn, ims)

        prefixer = Prefixer(qb64=ghab.pre)
        number = Number(sn=serder.sn)
        diger = Diger(qb64b=serder.saidb)
        yield from self.startCounselor(ghab, prefixer, number, diger)

        print()
        printIdentifier(self.hby, ghab.pre)

        return True

    def showEvent(self, hab, mids, ked):
        print("Participants:")

        thold = Tholder(sith=ked["kt"])
        self.printMemberTable(mids, hab, thold)

        print()
        print("Configuration:")

        tab = PrettyTable()
        tab.field_names = ["Name", "Value"]
        tab.align["Name"] = "l"

        if "di" in ked:
            m = self.org.get(ked["di"])
            alias = m['alias'] if m else "Unknown Delegator"
            tab.add_row(["Delegator", f"{alias} ({ked['di']}))"])

        if not thold.weighted:
            tab.add_row(["Signature Threshold", thold.num])

        tab.add_row(["Establishment Only", TraitDex.EstOnly in ked["c"]])
        tab.add_row(["Do Not Delegate", TraitDex.DoNotDelegate in ked["c"]])
        tab.add_row(["Witness Threshold", ked["bt"]])
        tab.add_row(["Witnesses", "\n".join(ked["b"])])

        print(tab)

    # ------------------------------------------------------------------
    # /multisig/rot

    def plan_rotate(self, attrs):
        from ....app import GroupHab
        exn, pathed, orot = self.load(attrs, "rot")
        payload = exn.ked['a']
        smids = payload.get("smids") or []
        rmids = payload.get("rmids")
        pre = orot.pre
        if orot.ilk not in (Ilks.rot, Ilks.drt) or payload.get("gid", pre) != pre:
            raise refuse("PROPOSAL_MISMATCH", "CONFLICT", "the proposal's group does not match its rotation event; "
                         "nothing was signed", "ask the sender to send the proposal again")
        kever = self.hby.kevers.get(pre)
        if kever is None:
            raise refuse("GROUP_NOT_FOUND", "NOT_FOUND", "the group's key state is not known here, so its rotation "
                         "cannot be checked; nothing was changed", "resolve the group's OOBI, then run join again")
        ghab = self.hby.habs.get(pre)
        if ghab is not None and self.completed(orot):
            return exn, orot, ghab, ghab.mhab, smids, rmids, True
        self.require_next(kever, orot)
        if ghab is not None:
            if not isinstance(ghab, GroupHab):
                raise refuse("NOT_A_GROUP", "CONFLICT", "the proposal names a local identifier that is not a "
                             "group; nothing was signed", "check the proposal")
            mhab = ghab.mhab
            if mhab.kever.fetchLatestContribTo(verfers=orot.verfers) is None:
                raise refuse("NOT_A_MEMBER", "CONFLICT", "the local member holds no key in the proposed rotation; "
                             "nothing was signed", "check the proposal's members")
        else:
            mhab = self.local_signer(smids, orot.verfers)
        indices = []
        for idx, diger in enumerate(kever.ndigers):
            if diger.qb64 in [Diger(ser=verfer.qb64b, code=diger.code).qb64 for verfer in orot.verfers]:
                indices.append(idx)
        if not kever.ntholder.satisfy(indices):
            raise refuse("PROPOSAL_MISMATCH", "CONFLICT", "the proposed rotation's keys do not satisfy the group's "
                         "prior next threshold; nothing was signed", "ask for a rotation the group can accept")
        sender = exn.ked['i']
        skever = self.hby.kevers.get(sender)
        if skever is not None and sender != mhab.pre and skever.fetchLatestContribTo(verfers=kever.verfers) is None:
            raise refuse("SENDER_NOT_AUTHORIZED", "CONFLICT", "the rotation's sender is not a current signing "
                         "member of the group; nothing was signed", "join rotations proposed by a current member")
        dom = evidence(orot, pathed.get("rot"))
        bind_sender(self.hby, sender, mhab.pre, orot.verfers, dom.sigers if dom else None, orot.raw,
                    ndigers=kever.ndigers)
        return exn, orot, ghab, mhab, smids, rmids, False

    def rotate(self, attrs):
        """ Rotate group multisig

        """
        exn, orot, ghab, mhab, smids, rmids, complete = self.plan_rotate(attrs)
        if complete:
            print(f"Group Multisig Rotation {orot.said} for {ghab.name} ({ghab.pre}) is already complete.")
            return True

        print()
        print("Group Multisig Rotation proposed:")
        print(f"Proposed by: {self.sender_alias(exn.ked['i'])} ({exn.ked['i']})")
        print(f"Local signer: {mhab.name} ({mhab.pre})")
        self.showRotation(mhab, smids, rmids or [], orot.ked)

        if ghab is None:
            self.explicit_approval("rotation")
            group = self.group_name()
        else:
            self.approve("Join")
            group = None
        exn, orot, ghab, mhab, smids, rmids, complete = self.plan_rotate(attrs)    # recheck after the prompts
        if complete:
            return True

        if ghab is None:
            ghab = self.hby.joinGroupHab(orot.pre, group=group, mhab=mhab, smids=smids, rmids=rmids)

        ghab.rotate(serder=orot, smids=smids, rmids=rmids, framed=True, gvrsn=orot.pvrsn)

        rot = ghab.msgOwnEvent(allowPartiallySigned=True, sn=orot.sn, gvrsn=orot.pvrsn)

        exn, ims = multisigRotateExn(ghab,
                                     smids=ghab.smids,
                                     rmids=ghab.rmids,
                                     rot=rot,
                                     version=Vrsn_1_0,
                                     kind=orot.kind)
        local = Parser(version=exn.pvrsn).parse(ims=bytearray(exn.raw + ims),
                                                framed=True,
                                                processive=False)[0]
        self.mux.exc.logEvent(serder=local.serder, pathed=local.ptds,
                              tsgs=local.tsgs, cigars=local.cigars,
                              essrs=local.essrs)
        self.mux.add(local.serder)
        others = list(oset(smids + (rmids or [])))
        others.remove(ghab.mhab.pre)
        yield from self.deliver(ghab.mhab.pre, others, exn, ims)

        serder = SerderKERI(raw=rot)
        prefixer = Prefixer(qb64=ghab.pre)
        number = Number(sn=serder.sn)

        yield from self.startCounselor(ghab, prefixer, number, Diger(qb64=serder.said))

        print()
        printIdentifier(self.hby, ghab.pre)

        return True

    def showRotation(self, hab, smids, rmids, ked):
        print()
        print("Signing Members")
        thold = Tholder(sith=ked["kt"])
        self.printMemberTable(smids, hab, thold)

        print()
        print("Rotation Members")
        nthold = Tholder(sith=ked["nt"])
        self.printMemberTable(rmids, hab, nthold)

        print()
        print("Configuration:")

        tab = PrettyTable()
        tab.field_names = ["Name", "Value"]
        tab.align["Name"] = "l"

        if "di" in ked:
            m = self.org.get(ked["di"])
            alias = m['alias'] if m else "Unknown Delegator"
            tab.add_row(["Delegator", f"{alias} ({ked['di']}))"])

        if not thold.weighted:
            tab.add_row(["Signature Threshold", thold.num])

        tab.add_row(["Witness Threshold", ked["bt"]])
        if "ba" in ked and ked["ba"]:
            tab.add_row(["Added Witnesses", "\n".join(ked["ba"])])
        if "br" in ked and ked["br"]:
            tab.add_row(["Removed Witnesses", "\n".join(ked["br"])])

        print(tab)

    def printMemberTable(self, mids, hab, thold):
        tab = PrettyTable()
        fields = ["Local", "Name", "AID"]

        if thold.weighted:
            fields.append("Threshold")

        tab.field_names = fields
        tab.align["Name"] = "l"

        for idx, mid in enumerate(mids):
            if mid == hab.pre:
                row = ["*", hab.name, hab.pre]
                if thold.weighted:
                    row.append(thold.sith[idx])

                tab.add_row(row)
            else:
                m = self.org.get(mid)
                alias = m['alias'] if m else "Unknown Participant"
                row = [" ", alias, mid]
                if thold.weighted:
                    row.append(thold.sith[idx])
                tab.add_row(row)

        print(tab)

    # ------------------------------------------------------------------
    # /multisig/rpy

    def plan_rpy(self, attrs):
        exn, pathed, rserder = self.load(attrs, "rpy")
        payload = exn.ked['a']
        gid = payload.get("gid")
        hab = self.group_hab(gid)
        if rserder.ilk != Ilks.rpy or rserder.ked.get('r') != "/end/role/add":
            raise refuse("UNSUPPORTED_REPLY", "USAGE", "only an endpoint role authorization (/end/role/add) can be "
                         "joined; nothing was signed", "ask for an /end/role/add proposal")
        data = rserder.ked.get('a') or {}
        cid, eid, role = data.get('cid'), data.get('eid'), data.get('role')
        if cid != gid or not eid or not role:
            raise refuse("PROPOSAL_MISMATCH", "CONFLICT", "the endpoint role authorization is not for this group; "
                         "nothing was signed", "check the proposal")
        kever = hab.kever
        dom = evidence(rserder, pathed.get("rpy"))
        # trans-indexed signature groups: (prefixer, number, diger, sigers)
        tsgs = [tsg for tsg in (dom.tsgs if dom else []) if tsg[0].qb64 == gid]
        if not tsgs:
            raise refuse("INVALID_SIGNATURE", "VERIFICATION", "the proposal carries no group signature from its "
                         "sender on the reply; nothing was signed", "ask the sender to send the proposal again")
        _, number, diger, isigers = tsgs[0]
        if number.num != kever.lastEst.s or diger.qb64 != kever.lastEst.d:
            raise refuse("PROPOSAL_STALE", "CONFLICT", "the reply is signed under group keys that are not the "
                         "group's current keys here; nothing was signed", "bring the group's key state up to date, "
                         "or ask for a proposal on the current state")
        bind_sender(self.hby, exn.ked['i'], hab.mhab.pre, kever.verfers, isigers, rserder.raw)
        return exn, pathed, rserder, hab, cid, eid, role

    def role_added(self, cid, role, eid, said):
        saider = self.hby.db.eans.get(keys=(cid, role, eid))
        end = self.hby.db.ends.get(keys=(cid, role, eid))
        return saider is not None and saider.qb64 == said and end is not None and (end.allowed or end.enabled)

    def rpy(self, attrs):
        """  Handle reply messages

        Parameters:
            attrs (dict): attributes of the reply message

        Returns:
            bool: True when the reply is approved and processed, otherwise False
            """
        exn, pathed, rserder, hab, cid, eid, role = self.plan_rpy(attrs)

        endpoint = self.org.get(eid)
        if endpoint is None or 'alias' not in endpoint:
            endpointAlias = "Unknown Endpoint"
        else:
            endpointAlias = endpoint['alias']

        print(f"\nEndpoint Role Authorization (from {self.sender_alias(exn.ked['i'])}):")
        print(f"    Controller: {hab.name} ({cid})")
        print(f"    Role: {role.capitalize()}")
        print(f"    Endpoint Provider: {endpointAlias} ({eid})")

        self.approve("Approve")
        exn, pathed, rserder, hab, cid, eid, role = self.plan_rpy(attrs)       # recheck after the prompt

        # Parse the reply with "their" signatures, then sign it and parse ours
        self.psr.parseOne(ims=bytes(bytearray(rserder.raw) + pathed["rpy"]))
        anc = hab.endorse(rserder, framed=False)
        self.psr.parseOne(ims=bytes(anc), local=True)

        smids = hab.db.signingMembers(pre=hab.pre)
        smids.remove(hab.mhab.pre)

        for recp in smids:  # this goes to other participants only as a signaling mechanism
            exn, atc = multisigRpyExn(ghab=hab, rpy=anc,
                                      version=Vrsn_1_0,
                                      kind=rserder.kind)
            self.postman.send(src=hab.mhab.pre,
                              dest=recp,
                              topic="multisig",
                              serder=exn,
                              attachment=atc)

        def step():
            self.rgy.processEscrows()
            self.rvy.processEscrowReply()
        yield from self.wait_for(lambda: self.role_added(cid, role, eid, rserder.said),
                                 "the endpoint role authorization was not accepted before the deadline",
                                 "run join again later; the local signature is stored", step=step)

        print(f"End role authorization added for role {role}")
        return True

    # ------------------------------------------------------------------
    # /multisig/vcp

    def plan_vcp(self, attrs):
        exn, pathed, aserder = self.load(attrs, "anc")
        _, _, vserder = self.load(attrs, "vcp")
        payload = exn.ked['a']
        hab = self.group_hab(payload.get("gid"))
        if vserder.ilk not in (Ilks.vcp,) or vserder.ked.get('ii') != hab.pre:
            raise refuse("PROPOSAL_MISMATCH", "CONFLICT", "the registry inception is not for this group; nothing "
                         "was signed", "check the proposal")
        if self.auto:
            raise refuse("REGISTRY_NAME_REQUIRED", "INPUT_REQUIRED", "a group registry needs a name, which --auto "
                         "cannot supply; nothing was changed", "run join without --auto at a terminal")
        already = self.check_anchor(hab, exn, pathed, aserder, vserder)
        return exn, pathed, aserder, vserder, hab, payload.get("usage"), already

    def vcp(self, attrs):
        """  Handle registry inception messages

        Parameters:
            attrs (dict): attributes of the reply message

        Returns:
            bool: True when the registry creation is approved and processed
            """
        exn, pathed, aserder, vserder, hab, usage, already = self.plan_vcp(attrs)
        print(f"\nGroup Credential Regitry Creation (from {self.sender_alias(exn.ked['i'])}):")
        print(f"Usage: {usage}:\n")

        self.approve("Approve")
        while True:
            registryName = ask("Name for Registry: ")
            if registryName is None or not registryName.strip():
                raise refuse("REGISTRY_NAME_REQUIRED", "INPUT_REQUIRED", "no registry name was entered; nothing "
                             "was changed", "run join again and enter a registry name")
            if self.rgy.registryByName(registryName) is None:
                break
            print(f"Registry name {registryName} is already in use, please try again")
        exn, pathed, aserder, vserder, hab, usage, already = self.plan_vcp(attrs)    # recheck after the prompts

        anc = self.ingest(aserder, pathed.get("anc", b""), hab, hab.sign(aserder.raw)) if not already else None

        try:
            self.rgy.tvy.processEvent(serder=vserder)
        except MissingAnchorError:
            pass

        self.rgy.makeRegistry(name=registryName, prefix=hab.pre, vcp=vserder)
        self.registrar.incept(vserder, aserder)

        smids = hab.db.signingMembers(pre=hab.pre)
        smids.remove(hab.mhab.pre)

        for recp in smids if anc is not None else []:  # this goes to other participants only as a signaling mechanism
            exn, atc = multisigRegistryInceptExn(
                ghab=hab,
                vcp=vserder.raw,
                anc=anc,
                usage=usage,
                version=Vrsn_1_0,
                kind=vserder.kind,
            )
            self.postman.send(src=hab.mhab.pre,
                              dest=recp,
                              topic="multisig",
                              serder=exn,
                              attachment=atc)

        def step():
            self.rgy.processEscrows()
            self.verifier.processEscrows()

        def done():
            ctel = self.rgy.reger.ctel.get(keys=(vserder.pre, Seqner(sn=0).qb64))     # the anchoring event's SAID
            return self.registrar.complete(vserder.pre, sn=0) and ctel is not None and ctel.qb64 == aserder.said
        yield from self.wait_for(done, "the group registry was not completed before the deadline",
                                 "run join again later; the local signature is stored", step=step)

        print(f"Registry {vserder.pre} created.")
        return True

    # ------------------------------------------------------------------
    # /multisig/iss

    def schema(self, said):
        scraw = self.verifier.resolver.resolve(said)
        if not scraw:
            raise refuse("SCHEMA_NOT_FOUND", "NOT_FOUND", "the credential's schema is not held here; nothing was "
                         "signed", "import the schema with kli vc schema import_, then run join again")
        return Schemer(raw=scraw)

    def plan_iss(self, attrs):
        exn, pathed, aserder = self.load(attrs, "anc")
        _, _, iserder = self.load(attrs, "iss")
        _, _, creder = self.load(attrs, "acdc")
        schemer = self.schema(creder.schema)
        hab = self.group_hab(creder.israid)
        if iserder.ilk not in (Ilks.iss, Ilks.bis) or iserder.ked.get('i') != creder.said:
            raise refuse("PROPOSAL_MISMATCH", "CONFLICT", "the issuance event is not for the proposed credential; "
                         "nothing was signed", "check the proposal")
        already = self.check_anchor(hab, exn, pathed, aserder, iserder)
        return exn, pathed, aserder, iserder, creder, schemer, hab, already

    def iss(self, attrs):
        """  Handle issue messages

        Parameters:
            attrs (dict): attributes of the reply message

        Returns:
            bool: True when the credential issuance is approved and processed
            """
        exn, pathed, aserder, iserder, creder, schemer, hab, already = self.plan_iss(attrs)
        acdc = creder.sad

        print(f"\nGroup Credential Issuance Proposed (from {self.sender_alias(exn.ked['i'])}):")
        print(f"Credential {acdc['d']}:")
        print(f"    Type: {schemer.sed['title']}")
        print(f"    Issued By: {hab.name} ({hab.pre})")

        if "i" in acdc["a"]:
            isse = acdc['a']['i']
            contact = self.org.get(isse)
            if contact is not None and "alias" in contact:
                print(f"    Issued To: {contact['alias']} ({isse})")
            else:
                print(f"    Issued To: Unknown AID ({isse})")

        print("    Data:")
        for k, v in acdc['a'].items():
            if k not in ('d', 'i'):
                print(f"        {k}: {v}")

        self.approve("Approve")
        exn, pathed, aserder, iserder, creder, schemer, hab, already = self.plan_iss(attrs)   # recheck

        anc = self.ingest(aserder, pathed.get("anc", b""), hab, hab.sign(aserder.raw)) if not already else None

        try:
            self.rgy.tvy.processEvent(serder=iserder)
        except MissingAnchorError:
            pass

        acdc = bytearray(creder.raw) + pathed.get("acdc", b"")
        self.psr.parseOne(ims=bytes(acdc))

        self.credentialer.issue(creder, iserder)
        self.registrar.issue(creder, iserder, aserder)

        smids = hab.db.signingMembers(pre=hab.pre)
        smids.remove(hab.mhab.pre)

        for recp in smids if anc is not None else []:  # this goes to other participants only as a signaling mechanism
            exn, atc = multisigIssueExn(
                ghab=hab,
                acdc=acdc,
                iss=iserder.raw,
                anc=anc,
                version=Vrsn_1_0,
                kind=iserder.kind,
            )
            self.postman.send(src=hab.mhab.pre,
                              dest=recp,
                              topic="multisig",
                              serder=exn,
                              attachment=atc)

        def step():
            self.rgy.processEscrows()
            self.verifier.processEscrows()
        yield from self.wait_for(lambda: self.credentialer.complete(said=creder.said),
                                 "the credential issuance was not completed before the deadline",
                                 "run join again later; the local signature is stored", step=step)

        print(f"Credential {creder.said} complete.")
        return True

    # ------------------------------------------------------------------
    # /multisig/rev

    def plan_rev(self, attrs):
        exn, pathed, aserder = self.load(attrs, "anc")
        _, _, rserder = self.load(attrs, "rev")
        said = exn.ked['a'].get('said')
        creder = self.verifier.reger.creds.get(keys=(said,)) if said else None
        if creder is None:
            raise refuse("CREDENTIAL_NOT_FOUND", "NOT_FOUND", "the credential to revoke is not held here; nothing "
                         "was signed", "check the proposal's credential SAID")
        schemer = self.schema(creder.schema)
        hab = self.group_hab(creder.israid)
        if rserder.ilk not in (Ilks.rev, Ilks.brv) or rserder.ked.get('i') != creder.said:
            raise refuse("PROPOSAL_MISMATCH", "CONFLICT", "the revocation event is not for the proposed credential; "
                         "nothing was signed", "check the proposal")
        already = self.check_anchor(hab, exn, pathed, aserder, rserder)
        return exn, pathed, aserder, rserder, creder, schemer, hab, already

    def rev(self, attrs):
        """  Handle revocation messages

        Parameters:
            attrs (dict): attributes of the reply message

        Returns:
            bool: True when the revocation is approved and processed
            """
        exn, pathed, aserder, rserder, creder, schemer, hab, already = self.plan_rev(attrs)

        print(f"\nGroup Credential Revocation Proposed (from {self.sender_alias(exn.ked['i'])}):")
        print(f"Credential {creder.said}:")
        print(f"    Type: {schemer.sed['title']}")
        print(f"    Issued By: {hab.name} ({hab.pre})")

        # Resolve via .iseaid so an aggregate ('acg') credential names its issuee here too (#1529).
        isse = creder.iseaid
        if isse is not None:
            contact = self.org.get(isse)
            if contact is not None and "alias" in contact:
                print(f"    Issued To: {contact['alias']} ({isse})")
            else:
                print(f"    Issued To: Unknown AID ({isse})")

        self.approve("Approve Revocation")
        exn, pathed, aserder, rserder, creder, schemer, hab, already = self.plan_rev(attrs)  # recheck

        anc = self.ingest(aserder, pathed.get("anc", b""), hab, hab.sign(aserder.raw)) if not already else None

        try:
            self.rgy.tvy.processEvent(serder=rserder)
        except MissingAnchorError:
            pass

        self.registrar.revoke(creder, rserder, aserder)

        smids = hab.db.signingMembers(pre=hab.pre)
        smids.remove(hab.mhab.pre)

        for recp in smids if anc is not None else []:  # this goes to other participants only as a signaling mechanism
            exn, atc = multisigRevokeExn(
                ghab=hab,
                said=creder.said,
                rev=rserder.raw,
                anc=anc,
                version=Vrsn_1_0,
                kind=rserder.kind,
            )
            self.postman.send(src=hab.mhab.pre,
                              dest=recp,
                              topic="multisig",
                              serder=exn,
                              attachment=atc)

        yield from self.wait_for(lambda: self.registrar.complete(creder.said, sn=rserder.sn),
                                 "the revocation was not completed before the deadline",
                                 "run join again later; the local signature is stored",
                                 step=self.rgy.processEscrows)

        print(f"Credential {creder.said} revoked.")
        # Same resolution for the issuee this revocation is streamed to (#1529).
        recp = creder.iseaid
        if hab.witnesser() and recp is not None:
            msgs = []
            for msg in self.hby.db.clonePreIter(pre=creder.israid):
                serder = SerderKERI(raw=msg)
                atc = msg[serder.size:]
                msgs.append((serder, atc))
            for msg in self.rgy.reger.clonePreIter(pre=creder.said):
                serder = SerderKERI(raw=msg)
                atc = msg[serder.size:]
                msgs.append((serder, atc))

            for (serder, atc) in msgs:
                self.postman.send(src=hab.mhab.pre, dest=recp, topic="credential", serder=serder,
                                  attachment=atc)

            last = msgs[-1][0]
            yield from self.wait_for(lambda: self.postman.sent(said=last.said),
                                     "the revocation was not delivered to the issuee before the deadline",
                                     "send it again with kli vc revoke --send or ipex")

        return True
