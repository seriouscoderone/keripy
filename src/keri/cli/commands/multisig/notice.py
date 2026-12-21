# -*- encoding: utf-8 -*-
"""
keri.kli.commands module

``kli multisig notice`` (W-45 / P3-T2-multisig S1, Option B): a legacy
leaf with in-place safety fixes; no sidecar, no typed operation.

* Readonly checks under the lease kli already holds, before any writable
  open: the alias (3), a group identifier (2; legacy did nothing and
  exited 0), its accepted key state (5) and an icp, rot or ixn as its
  latest event (2; legacy raised after setup).
* The legacy command called ``hab.members()``, which GroupHab does not
  define, so it failed for every group. The members are read from the
  group record (smids, rmids).
* Before anything is sent, every other member must have a usable endpoint
  in the role the Poster will choose (5 otherwise: the Poster skips a
  member it cannot reach and the legacy wait never ended).
* The event body is the accepted one from the KEL; its attachments are
  rebuilt from the keystore (advisor W-45/C5). The /multisig wrapper stays
  KERI 1.0, which members accept for a KERI 2.0 group event too (W-45
  spike).
* A Poster cue means an HTTP response of any status came back from the
  member's endpoint: not delivery, and not acceptance by the member. The
  wait is bounded by the invocation budget; members that did not answer in
  time are OPERATION_TIMEOUT (7), and what was handed off stays handed off.
"""
import argparse
import importlib
from ordered_set import OrderedSet as oset

from hio.base import doing
from hio.help import ogler

from ...common import Parsery, setupHby

from ....kering import Ilks, Vrsn_1_0, Roles
from ....app import (HaberyDoer, Poster, multisigRotateExn,
                     multisigInceptExn, multisigInteractExn)
from ....core import SerderKERI


logger = ogler.getLogger()

parser = argparse.ArgumentParser(description='Notify other participants of the last event in a group multisig AID',
                                 parents=[Parsery.keystore()])
parser.set_defaults(handler=lambda args: handler(args))
parser.add_argument('--alias', '-a', help='human readable alias for the new identifier prefix', required=True)
parser.add_argument("--config", "-c", help="directory override for configuration data")
parser.add_argument('--aeid', help='qualified base64 of non-transferable identifier prefix for  authentication '
                                   'and encryption of secrets in keystore', default=None)

NOTICE_ILKS = (Ilks.icp, Ilks.rot, Ilks.ixn)


def _update():
    return importlib.import_module("keri.cli.commands.multisig.update")


def handler(args):
    """
    Send the /multisig/rot EXN notification message to other members of a multisig group about the last event in the KEL
    Parameters:
        args(Namespace): arguments object from command line
    """

    name = args.name
    base = args.base
    bran = args.bran
    alias = args.alias

    _update().group_precheck(name=name, base=base, alias=alias, check=_check_event)
    noticeDoer = NoticeDoer(name=name, base=base, alias=alias, bran=bran)

    doers = [noticeDoer]
    return doers


def _check_event(db, pre, kever):
    if kever.serder.ilk not in NOTICE_ILKS:
        raise _unsupported_event(kever.serder.ilk)


def _unsupported_event(ilk):
    from ...common import errors
    return errors.usage_error("EVENT_UNSUPPORTED", argument="--alias",
                              message=f"the group's latest event is a {ilk}; only icp, rot and ixn can be "
                                      f"noticed; nothing was sent", resource_type="state")


def reachable(hab, recp):
    """True when the endpoint role the Poster chooses for ``recp`` has a
    usable URL for every endpoint in it (it picks one at random)."""
    schemes = _update().URL_SCHEMES
    ends = hab.endsFor(recp)
    roles = [r for r in (Roles.controller, Roles.agent, Roles.mailbox) if r in ends]
    if not roles and Roles.witness in ends:
        roles = [Roles.witness]
    if not roles:
        return False
    return all(ends[role] and all(any(s in schemes for s in locs) for locs in ends[role].values())
               for role in roles)


class NoticeDoer(doing.DoDoer):
    """ DoDoer Sending EXN notices to other participants.
    """

    def __init__(self, name, base, alias, bran):
        update = _update()
        hby = setupHby(name=name, base=base, bran=bran)
        try:
            self.hbyDoer = HaberyDoer(habery=hby)  # setup doer
            self.alias = alias
            self.hby = hby
            self.hab = update.writable_group(hby, alias)

            self.postman = Poster(hby=self.hby)
            doers = [self.hbyDoer, self.postman, doing.doify(self.noticeDo)]

            super(NoticeDoer, self).__init__(doers=doers)
        except BaseException:
            update.close_quietly(hby)
            raise

    def noticeDo(self, tymth, tock=0.0, **kwa):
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

        update = _update()
        hab = self.hab
        smids, rmids = list(hab.smids), list(hab.rmids or [])
        serder = hab.kever.serder
        ilk = serder.ilk
        if ilk not in NOTICE_ILKS:                    # rechecked under the lease
            raise _unsupported_event(ilk)

        others = list(oset(smids + rmids))
        if hab.mhab.pre not in others:
            raise update.conflict("NOT_A_MEMBER", "the local member is not in the group's member lists; nothing "
                                  "was sent", "inspect the group with kli status")
        others.remove(hab.mhab.pre)
        unreachable = [recp for recp in others if not reachable(hab, recp)]
        if unreachable:
            raise update.conflict("NO_ENDPOINT", f"no usable endpoint is known for {len(unreachable)} of "
                                  f"{len(others)} other members; nothing was sent",
                                  "resolve the members' OOBIs first")

        msg = hab.msgOwnEvent(sn=hab.kever.sn, framed=True,
                              gvrsn=serder.pvrsn)
        eserder = SerderKERI(raw=msg)
        atc = bytearray(msg)
        del atc[:eserder.size]

        if ilk in (Ilks.rot,):
            exn, ims = multisigRotateExn(ghab=hab, smids=smids, rmids=rmids or None, rot=msg,
                                         version=Vrsn_1_0)
        elif ilk in (Ilks.icp,):
            exn, ims = multisigInceptExn(hab=hab.mhab, smids=smids, rmids=rmids or None, icp=msg,
                                         version=Vrsn_1_0)
        else:
            exn, ims = multisigInteractExn(ghab=hab, aids=smids, ixn=msg,
                                           version=Vrsn_1_0)
        print(f"Sending {ilk} event to {len(others)} participants.")

        for recpt in others:
            self.postman.send(src=hab.mhab.pre, dest=recpt, topic="multisig",
                              serder=eserder, attachment=atc)
            self.postman.send(src=hab.mhab.pre,
                              dest=recpt,
                              topic="multisig",
                              serder=exn,
                              attachment=ims)

        wait = update.Waiter()
        while len(self.postman.cues) != (2 * len(others)):
            if wait.expired():
                answered = len({cue["dest"] for cue in self.postman.cues})
                raise update.timed_out(f"{answered} of {len(others)} members' endpoints answered within the time "
                                       f"allowed; the notice may be partly sent",
                                       "rerun to resend, or check the members' endpoints")
            yield self.tock

        print(f"Notice for event #{serder.sn} ({serder.ked['t']}) sent.")
        print("Each member's endpoint answered; delivery and acceptance by the members are not confirmed.")
        toRemove = [self.hbyDoer, self.postman]
        self.remove(toRemove)

        return
