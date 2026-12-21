# -*- encoding: utf-8 -*-
"""
KERI
keri.kli.commands.vc.registry.incept module

``kli vc registry incept`` stays a legacy leaf (W-51 / P3-T2-credentials S2,
Option B: no sidecar; it is a notifier site the W-36 seam does not
delegate). In-place safety fixes:

* --no-backers with --backers is a typed usage error (2) instead of a
  printed line and -1; the value grammar of both flags is unchanged.
* A readonly pre-check under the lease kli already holds, before any
  writable store opens: the alias exists; the issuer's latest key event is
  KERI 1.0 (H-8: a registry inception event cannot be built after a 2.0
  event, and the legacy command failed only after its writable setup); the
  registry name is not already used (the library would incept a second,
  unnamed registry). Both checks run again under the lease right before the
  registry is made.
* A group issuer's --usage text is asked before any effect, through the
  bounded terminal reader; without a terminal it is INPUT_REQUIRED (8). The
  legacy command called input() after the anchor was written.
* Every store the doer opens is registered as it opens and closed
  independently when a later constructor fails (D-VC-CREATE-HANDLE).

The success goal is unchanged: Registrar completion, then the legacy
"Registry: ..." line. Anchors keep the library's default event version.
"""
import importlib

import argparse

from hio.base import doing
from hio.help import ogler

from ....common import Parsery, setupHby

from .....app import (GroupHab, Notifier, MailboxDirector,
                      HaberyDoer, Multiplexor, Counselor,
                      Poster, multisigRegistryInceptExn)
from .....app.grouping import loadHandlers

from .....kering import Vrsn_1_0, Kinds
from .....core import SerderKERI, SealEvent
from .....peer import Exchanger
from .....vdr import Regery, Registrar


logger = ogler.getLogger()

parser = argparse.ArgumentParser(description='Initialize a new credential registry',
                                 parents=[Parsery.keystore()])
parser.set_defaults(handler=lambda args: registryIncept(args))
parser.add_argument('--registry-name', '-r', help='Human readable name for registry, defaults to name of Habitat',
                    default=None)
parser.add_argument('--nonce', help='Unique random value to seed the credential registry',
                    default=None, required=False)
parser.add_argument("--no-backers", "-nb", help="do not allow setting up backers different from the anchoring KEL "
                                                "witnesses", default=True, action="store")
parser.add_argument('--backers', help='New set of backers different from the anchoring KEL witnesses.  Can '
                                      'appear multiple times', metavar="<prefix>", default=[], action="append",
                    required=False)
parser.add_argument("--establishment-only", "-eo", help="Only allow establishment events for the anchoring events of "
                                                        "this registry", default=False, action="store")
parser.add_argument('--alias', '-a', help='human readable alias for the new identifier prefix', required=True)
parser.add_argument('--usage', '-u', help='For multisig issuers, a message to other participants about how this'
                                          ' registry is to be used',
                    default=None)


def _create():
    return importlib.import_module("keri.cli.commands.vc.create")


def ask_usage():
    """The group issuer's registry description, asked once before any
    effect through the bounded terminal reader (no unguarded input())."""
    import threading
    from ....common import errors, existing
    budget = existing.get_invocation_budget()
    if (threading.current_thread() is not threading.main_thread() or not existing._stdin_is_tty()
            or budget is None):
        raise errors.KliError("INPUT_REQUIRED", errors.Category.INPUT_REQUIRED,
                              "a group issuer needs a registry description and no terminal is available",
                              argument="--usage", suggested_action="pass --usage TEXT")
    try:
        raw = existing._read_line_bytes("Please enter a description of the credential registry: ",
                                        budget.deadline, cancel=budget.cancel, echo=True, limit=4096)
    except TimeoutError:
        raise errors.timeout_error() from None
    except (KeyboardInterrupt, existing._Cancelled):
        raise errors.interrupted_error() from None
    if raw is None or len(raw) > 4096:
        raise errors.KliError("INPUT_REQUIRED", errors.Category.INPUT_REQUIRED,
                              "no registry description was entered", argument="--usage",
                              suggested_action="pass --usage TEXT")
    return raw.split(b"\n", 1)[0].rstrip(b"\r").decode("utf-8", "replace")


def registryIncept(args):
    name = args.name
    alias = args.alias
    bran = args.bran
    base = args.base
    registryName = args.registry_name if args.registry_name is not None else alias
    nonce = args.nonce
    estOnly = args.establishment_only
    noBackers = args.no_backers
    backers = args.backers
    usage = args.usage

    if noBackers and backers:
        from ....common import errors
        raise errors.usage_error("INVALID_ARGUMENT", argument="--backers",
                                 message="--no-backers and --backers can not both be provided")

    facts = _create().readonly_precheck(name=name, base=base, alias=alias, new_registry=registryName, h8=True)
    if facts["group"] and usage is None:
        usage = ask_usage()

    icpDoer = RegistryInceptor(name=name, base=base, alias=alias, bran=bran, registryName=registryName,
                               nonce=nonce, estOnly=estOnly, noBackers=noBackers, baks=backers, usage=usage)

    doers = [icpDoer]
    return doers


class RegistryInceptor(doing.DoDoer):
    """ Creates a registry

    """

    def __init__(self, name, base, alias, bran, registryName, nonce, estOnly, noBackers, baks, usage, toad=None, vcp=None, **kwa):
        """  Create RegistryIncepter to pass message and process cues

        Parameters:
            name (str): name of habery and shared db and file path
            base (str): optional if "" path component of shared db and files.
            alias(str): human readable name of identifier to use for registry inception
            bran (str): Base64 21 char string that is used as base material for
                        seed. bran allows alphanumeric passcodes generated by key managers
                        like 1password to be key store for seed.
            registryName(str): human readable name for newly created registry
            nonce (str): unique random value to seed the credential registry
            estOnly (bool): only allow establishment events for anchoring events
            noBackers (bool): do not allow setting up backers different from witnesses
            baks (list): new set of backers different from witnesses
            usage (str): message about how this registry is to be used
            toad (str): hex of witness threshold for the registry
            vcp (Serder): optional vcp event serder if configured outside the Registry

        """
        self.name = name
        self.alias = alias
        self.registryName = registryName
        self.nonce = nonce
        self.estOnly = estOnly
        self.noBackers = noBackers
        self.baks = baks
        self.usage = usage
        self.toad = toad
        self.vcp = vcp
        create = _create()
        owned = []                                   # D-VC-CREATE-HANDLE: each store as it opens
        try:
            self.hby = setupHby(name=name, base=base, bran=bran)
            owned.append(self.hby)
            self.rgy = Regery(hby=self.hby, name=name, base=base, reger=create.owned_reger(owned, self.hby, name, base))
            self.hbyDoer = HaberyDoer(habery=self.hby)  # setup doer
            counselor = Counselor(hby=self.hby)
            self.postman = Poster(hby=self.hby)

            notifier = Notifier(self.hby, noter=create.owned_noter(owned, self.hby))
            mux = Multiplexor(self.hby, notifier=notifier)
            exc = Exchanger(hby=self.hby, handlers=[])
            loadHandlers(exc, mux)

            mbx = MailboxDirector(hby=self.hby, topics=["/receipt", "/multisig", "/replay"], exc=exc, kind=Kinds.json)
            self.registrar = Registrar(hby=self.hby, rgy=self.rgy, counselor=counselor)
            doers = [self.hbyDoer, counselor, self.registrar, self.postman, mbx]
            self.toRemove = list(doers)

            doers.extend([doing.doify(self.inceptDo, **kwa)])
            super(RegistryInceptor, self).__init__(doers=doers)
        except BaseException:                         # anywhere in the constructor (W-51 M1)
            create.close_owned(owned)
            raise

    def inceptDo(self, tymth, tock=0.0, **kwa):
        """ Process incoming messages to incept a credential registry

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

        create = _create()
        hab = self.hby.habByName(self.alias)
        if hab is None:
            raise create._alias_not_found()
        # rechecked under the lease right before any effect (advisor W-51/A5)
        if self.vcp is None and hab.kever.serder.pvrsn.major != 1:
            raise create._precheck_error("REGISTRY_VERSION_UNSUPPORTED")
        if self.rgy.reger.regs.get(keys=(self.registryName,)) is not None:
            raise create._precheck_error("REGISTRY_EXISTS")
        if isinstance(hab, GroupHab) and self.usage is None:
            raise create._error("INPUT_REQUIRED", "INPUT_REQUIRED",
                                "a group issuer needs a registry description; nothing was changed",
                                "pass --usage TEXT", argument="--usage")

        registry_kwa = {
            'nonce': self.nonce,
            'noBackers': self.noBackers,
            'baks': self.baks,
            'estOnly': self.estOnly,
            'toad': self.toad,
            'vcp': self.vcp
        }
        registry = self.rgy.makeRegistry(name=self.registryName, prefix=hab.pre, **registry_kwa)

        rseal = SealEvent(registry.regk, "0", registry.regd)
        rseal = dict(i=rseal.i, s=rseal.s, d=rseal.d)
        if self.estOnly:
            anc = hab.rotate(data=[rseal], framed=True)
        else:
            anc = hab.interact(data=[rseal], framed=True)

        aserder = SerderKERI(raw=bytes(anc))
        self.registrar.incept(iserder=registry.vcp, anc=aserder)

        if isinstance(hab, GroupHab):
            usage = self.usage

            smids = hab.db.signingMembers(pre=hab.pre)
            smids.remove(hab.mhab.pre)

            for recp in smids:  # this goes to other participants only as a signaling mechanism
                exn, atc = multisigRegistryInceptExn(ghab=hab, vcp=registry.vcp.raw, anc=anc, usage=usage,
                                                     version=Vrsn_1_0)
                self.postman.send(src=hab.mhab.pre,
                                  dest=recp,
                                  topic="multisig",
                                  serder=exn,
                                  attachment=atc)

        while not self.registrar.complete(pre=registry.regk, sn=0):
            self.rgy.processEscrows()
            yield self.tock

        print("Registry:  {}({}) \n\tcreated for Identifier Prefix:  {}".format(self.registryName,
                                                                                registry.regk, hab.pre))

        self.remove(self.toRemove)
