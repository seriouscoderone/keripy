# -*- encoding: utf-8 -*-
"""
keri.kli.commands.vc.revoke module

``kli vc revoke`` stays a legacy leaf (W-51 / P3-T2-credentials S2, Option B:
no sidecar; it is a notifier site the W-36 seam does not delegate). In-place
safety fixes:

* A readonly pre-check under the lease kli already holds, before any
  writable store opens: the alias, the registry, the credential and its
  issued state, and every --send recipient. The legacy command printed
  "invalid registry name" / "invalid credential SAID" and exited 0, and
  resolved --send contacts only after the revocation was anchored.
* Every store the doer opens is registered as it opens and closed
  independently when a later constructor fails (D-VC-CREATE-HANDLE).

The success goal is unchanged: Registrar completion of the revocation,
then the legacy delivery to the issuee and --send recipients.
"""
import argparse
import importlib

from hio.base import doing

from ...common import Parsery, setupHby

from ....kering import ValidationError, Ilks, Vrsn_1_0
from ....app import (MailboxDirector, HaberyDoer, Counselor,
                     Multiplexor, Poster, Organizer, Notifier,
                     GroupHab, multisigRevokeExn)
from ....app.grouping import loadHandlers

from ....core import SealEvent, Seqner, SerderKERI
from ....peer import Exchanger
from ....vdr import Regery, Registrar, Verifier


parser = argparse.ArgumentParser(description='Revoke a verifiable credential',
                                 parents=[Parsery.keystore()])
parser.set_defaults(handler=lambda args: revokeCredential(args))
parser.add_argument('--registry-name', '-r', help='Human readable name for registry, defaults to name of Habitat',
                    default=None)
parser.add_argument('--alias', '-a', help='human readable alias for the new identifier prefix', required=True)
parser.add_argument('--said', help='is SAID vc content qb64')
parser.add_argument('--send', help='alias of contact to send the revocation events to (can be repeated)',
                    required=False, action="append")
parser.add_argument("--time", help="timestamp for the revocation", required=False, default=None)


def _create():
    return importlib.import_module("keri.cli.commands.vc.create")


def revokeCredential(args):
    name = args.name
    if args.said is None:
        from ...common import errors
        raise errors.usage_error("MISSING_ARGUMENT", argument="--said", message="--said is required")
    _create().readonly_precheck(name=name, base=args.base, alias=args.alias, registry=args.registry_name,
                                registry_required=True, said=args.said, recipients=tuple(args.send or ()),
                                recipient_argument="--send")

    revokeDoer = RevokeDoer(name=name, alias=args.alias, said=args.said, base=args.base, bran=args.bran,
                            registryName=args.registry_name, timestamp=args.time, send=args.send)

    doers = [revokeDoer]
    return doers


class RevokeDoer(doing.DoDoer):

    def __init__(self, name, alias, said, base, bran, registryName, send, timestamp, **kwa):
        self.said = said
        self.send = send
        self.timestamp = timestamp
        self.registryName = registryName
        create = _create()
        owned = []                                   # D-VC-CREATE-HANDLE: each store as it opens
        try:
            self.hby = setupHby(name=name, base=base, bran=bran)
            owned.append(self.hby)
            self.hab = self.hby.habByName(alias)
            if self.hab is None:
                raise create._alias_not_found()
            self.org = Organizer(hby=self.hby)
            self.rgy = Regery(hby=self.hby, name=name, base=base, reger=create.owned_reger(owned, self.hby, name, base))
            self.hbyDoer = HaberyDoer(habery=self.hby)  # setup doer
            self.counselor = Counselor(hby=self.hby)
            self.registrar = Registrar(hby=self.hby, rgy=self.rgy, counselor=self.counselor)
            self.verifier = Verifier(hby=self.hby, reger=self.rgy.reger)
            self.postman = Poster(hby=self.hby)
            notifier = Notifier(self.hby, noter=create.owned_noter(owned, self.hby))
            mux = Multiplexor(self.hby, notifier=notifier)
            exc = Exchanger(hby=self.hby, handlers=[])
            loadHandlers(exc, mux)

            mbx = MailboxDirector(hby=self.hby, topics=["/receipt", "/multisig", "/credential"],
                                  verifier=self.verifier, exc=exc)
            doers = [self.hbyDoer, mbx, self.counselor, self.registrar, self.postman]
            self.toRemove = list(doers)
            doers.extend([doing.doify(self.revokeDo)])
            super(RevokeDoer, self).__init__(doers=doers, **kwa)
        except BaseException:                         # anywhere in the constructor (W-51 M1)
            create.close_owned(owned)
            raise

    def revokeDo(self, tymth, tock=0.0, **kwa):
        """  Revoke Credential doer method


        Parameters:
            tymth (function): injected function wrapper closure returned by .tymen() of
                 Tymist instance. Calling tymth() returns associated Tymist .tyme.
             tock (float): injected initial tock value

        """
        self.wind(tymth)
        self.tock = tock
        _ = (yield self.tock)

        create = _create()
        registry = self.rgy.registryByName(self.registryName)
        if registry is None:                 # rechecked under the lease; nothing has been written
            raise create._precheck_error("REGISTRY_NOT_FOUND")

        try:
            creder = self.verifier.reger.creds.get(keys=(self.said,))
            if creder is None:
                raise create._precheck_error("CREDENTIAL_NOT_FOUND")

            kwargs = dict()
            if self.timestamp is not None:
                kwargs['dt'] = self.timestamp

            registry = self.rgy.regs[registry.regk]
            hab = registry.hab

            state = registry.tever.vcState(vci=creder.said)
            if state is None or state.et != Ilks.iss:   # a revoked one failed later as duplicitous
                raise create._precheck_error("CREDENTIAL_NOT_REVOCABLE")

            rserder = registry.revoke(said=creder.said, **kwargs)

            vcid = rserder.ked["i"]
            rseq = Seqner(snh=rserder.ked["s"])
            rseal = SealEvent(vcid, rseq.snh, rserder.said)
            rseal = dict(i=rseal.i, s=rseal.s, d=rseal.d)

            if registry.estOnly:
                anc = hab.rotate(data=[rseal], framed=True)
            else:
                anc = hab.interact(data=[rseal], framed=True)

            aserder = SerderKERI(raw=bytes(anc))
            self.registrar.revoke(creder, rserder, aserder)

            if isinstance(self.hab, GroupHab):
                smids = self.hab.db.signingMembers(pre=self.hab.pre)
                smids.remove(self.hab.mhab.pre)

                for recp in smids:  # this goes to other participants only as a signaling mechanism
                    exn, atc = multisigRevokeExn(ghab=self.hab, said=creder.said, rev=rserder.raw, anc=anc,
                                                 version=Vrsn_1_0)
                    self.postman.send(src=self.hab.mhab.pre,
                                      dest=recp,
                                      topic="multisig",
                                      serder=exn,
                                      attachment=atc)

            while not self.registrar.complete(creder.said, sn=1):
                yield self.tock

            # Resolve the issuee via .iseaid so an aggregate ('acg') credential is notified of
            # its own revocation too: its .attrib is None and the issuee lives at
            # .sad["A"][1]["i"]. An untargeted credential still yields no recipient. (#1529)
            recps = [creder.iseaid] if creder.iseaid is not None else []
            if self.send is not None:
                recps.extend(self.send)

            senderHab = self.hab.mhab if isinstance(self.hab, GroupHab) else self.hab

            if len(recps) > 0:
                msgs = []
                for msg in self.hby.db.clonePreIter(pre=creder.israid):
                    serder = SerderKERI(raw=msg)
                    atc = msg[serder.size:]
                    msgs.append((serder, atc))
                for msg in self.rgy.reger.clonePreIter(pre=creder.said):
                    serder = SerderKERI(raw=msg)
                    atc = msg[serder.size:]
                    msgs.append((serder, atc))

                sent = 0
                for send in recps:
                    if send in self.hby.kevers:
                        recp = send
                    else:
                        recp = self.org.findExact("alias", send)
                        if len(recp) == 0:
                            raise ValueError(f"no contact found with alias {send!r}")
                        if len(recp) > 1:
                            raise ValueError(f"multiple contacts match alias {send!r}, use prefix instead")
                        recp = recp[0]['id']
                    for (serder, atc) in msgs:
                        self.postman.send(src=senderHab.pre, dest=recp, topic="credential", serder=serder,
                                          attachment=atc)
                        sent += 1

                while not len(self.postman.cues) == sent:
                    yield self.tock

        except ValidationError as ex:
            raise ex

        self.remove(self.toRemove)
