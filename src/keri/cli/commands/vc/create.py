# -*- encoding: utf-8 -*-
"""
KERI
keri.kli.commands.vc.create module

``kli vc create`` stays a legacy leaf (W-51 / P3-T2-credentials S2, Option B:
no sidecar; it is a notifier site the W-36 seam does not delegate). In-place
safety fixes:

* B10: every ``@file`` input is read once with a closed handle, and a
  decode failure is a typed usage error (2).
* A readonly pre-check (``readonly_precheck``, shared with ``vc revoke`` and
  ``vc registry incept``) runs under the lease kli already holds, before any
  writable store opens: the issuer alias, the registry, the schema and the
  recipient must exist, each refusal typed.
* D-VC-CREATE-HANDLE: every store the issuer opens (Habery, Regery's Reger,
  the Notifier's Noter) is registered as it opens and closed independently,
  newest first, when a later constructor fails; the primary failure is
  kept. A credential that fails its schema is a typed error, not a printed
  line and a half-built doer.

The success goal is unchanged: the legacy Credentialer completion, then the
``<SAID> has been created.`` line.
"""
import argparse
import json
from typing import Optional

from hio.base import doing
from hio.help import ogler

import importlib

from ...common import existing
from ...common.parsing import Parsery

from ....kering import ConfigurationError, Vrsn_1_0

from ....app import (MailboxDirector, HaberyDoer, GroupHab, Counselor,
                     Multiplexor, Organizer, Poster, Notifier,
                     serialize, multisigIssueExn)
from ....app.grouping import loadHandlers

from ....core import (Prefixer, Number, Diger, SealEvent,
                      SerderKERI, SerderACDC, NumDex)

from ....help import helping
from ....peer import Exchanger
from ....vdr import Regery, Registrar, Credentialer, Verifier


logger = ogler.getLogger()

parser = argparse.ArgumentParser(description='Issue a verifiable credential',
                                 parents=[Parsery.keystore()])
parser.set_defaults(handler=lambda args: issueCredential(args))
parser.add_argument('--registry-name', '-r', help='Human readable name for registry, defaults to name of Habitat',
                    default=None)
parser.add_argument('--schema', '-s', help='qb64 SAID of Schema to issue',
                    default=None, required=False)
parser.add_argument('--edges', '-e', help='AC/DC Edge links',
                    default=None)
parser.add_argument('--rules', help='AC/DC Rules Section',
                    default=None)
parser.add_argument('--recipient', '-R', help='alias or qb64 identifier prefix of the recipient of the credential',
                    default=None)
parser.add_argument('--data', '-d', help='Credential data, \'@\' allowed', default=None, action="store", required=False)
parser.add_argument('--credential', help='Full credential, \'@\' allowed', default=None, action="store",
                    required=False)
parser.add_argument('--alias', '-a', help='human readable alias for issuer of the new credential', required=True)
parser.add_argument("--private", help="flag to indicate if this credential needs privacy preserving features",
                    action="store_true")
parser.add_argument("--private-credential-nonce", help="nonce for vc",
                    action="store")
parser.add_argument("--private-subject-nonce", help="nonce for subject",
                    action="store")
parser.add_argument("--time", help="timestamp for the credential creation", required=False, default=None)


def read_json(value, argument, message):
    """One JSON input, inline or ``@file``: the file is read once and closed,
    and a missing file or invalid JSON is a typed usage error (B10)."""
    from ...common import errors
    try:
        if value.startswith("@"):
            with open(value[1:], "r", encoding="utf-8") as f:
                raw = f.read()
        else:
            raw = value
        return json.loads(raw)
    except FileNotFoundError:
        raise errors.KliError("INPUT_FILE_NOT_FOUND", errors.Category.NOT_FOUND, "the input file does not exist",
                              argument=argument, resource_type="file",
                              suggested_action="check the @path given to " + argument) from None
    except (OSError, UnicodeDecodeError, ValueError):
        raise errors.usage_error("INVALID_ARGUMENT", argument=argument, resource_type="file",
                                 message=message) from None


def issueCredential(args):
    name = args.name
    data = None
    rules = None
    edges = None
    credential = None
    if args.data is not None:
        data = read_json(args.data, "--data", "data supplied must be value JSON to issue in a credential")
        if args.edges is not None:
            edges = read_json(args.edges, "--edges", "edges supplied must be value JSON to issue in a credential")
        if args.rules is not None:
            rules = read_json(args.rules, "--rules", "rules supplied must be value JSON to issue in a credential")
    elif args.credential is not None:
        credential = read_json(args.credential, "--credential",
                               "data supplied must be value JSON to issue in a credential")
    else:
        from ...common import errors
        raise errors.usage_error("MISSING_ARGUMENT", argument="--data",
                                 message="credential or data supplied must be value JSON to issue in a credential")

    if args.schema is not None and args.schema == "":
        from ...common import errors
        raise errors.usage_error("INVALID_ARGUMENT", argument="--schema",
                                 message="--schema value must not be empty.  Provide a valid qb64 SAID.")
    schema = args.schema if credential is None else (credential.get("s") if isinstance(credential, dict) else None)
    readonly_precheck(name=name, base=args.base, alias=args.alias, registry=args.registry_name,
                      registry_required=True, schema=schema,
                      recipients=[args.recipient] if credential is None and args.recipient is not None else ())

    issueDoer = CredentialIssuer(name=name,
                                 alias=args.alias,
                                 base=args.base,
                                 bran=args.bran,
                                 registryName=args.registry_name,
                                 schema=args.schema,
                                 recipient=args.recipient,
                                 data=data,
                                 edges=edges,
                                 rules=rules,
                                 credential=credential,
                                 timestamp=args.time,
                                 private=args.private,
                                 private_credential_nonce=args.private_credential_nonce,
                                 private_subject_nonce=args.private_subject_nonce,
                                 )

    doers = [issueDoer]
    return doers


# ---------------------------------------------------------------------------
# shared safety helpers (vc create, vc revoke, vc registry incept; W-51)
# ---------------------------------------------------------------------------

def owned_reger(owned, hby, name, base):
    """The Reger a Regery would open, registered before it opens so a later
    failure (Regery.setup included) still closes it."""
    from ....vdr.eventing import Reger
    reger = Reger(name=name, base=base, db=hby.db, temp=False, reopen=False)
    owned.append(reger)
    reger.reopen()
    return reger


def owned_noter(owned, hby):
    """The Noter a Notifier would open, registered before it opens."""
    from ....app.notifying import Noter
    noter = Noter(name=hby.name, base=hby.base, temp=hby.temp, reopen=False)
    owned.append(noter)
    noter.reopen()
    return noter


def close_owned(owned):
    """Close every registered store newest first; one failing close never
    stops the others, and the caller's primary failure is re-raised."""
    while owned:
        store = owned.pop()
        try:
            store.close()
        except Exception:  # noqa: BLE001 - the primary failure wins
            logger.error("a store did not close after a failed command setup")


def _error(code, category, message, suggestion, *, argument=None, resource_type=None):
    from ...common import errors
    return errors.KliError(code, getattr(errors.Category, category), message, argument=argument,
                           resource_type=resource_type, suggested_action=suggestion)


def _alias_not_found():
    return _error("ALIAS_NOT_FOUND", "NOT_FOUND", "no local identifier has that alias; nothing was changed",
                  "run kli list to see the local aliases", argument="--alias", resource_type="alias")


def _credential_invalid():
    return _error("CREDENTIAL_INVALID", "USAGE",
                  "the credential could not be built or does not satisfy its schema; nothing was issued",
                  "check --data, --edges, --rules and --schema against the schema", resource_type="credential")


PRECHECK = {
    "REGISTRY_NOT_FOUND": ("NOT_FOUND", "no credential registry has that name; nothing was changed",
                           "run kli vc registry list to see the registries", "--registry-name"),
    "REGISTRY_EXISTS": ("CONFLICT", "a credential registry with that name already exists; nothing was changed",
                        "choose another --registry-name", "--registry-name"),
    "REGISTRY_VERSION_UNSUPPORTED": (
        "CONFLICT", "the issuer's latest key event is not KERI 1.0, and a KERI 1.0 registry cannot be anchored "
        "after it (H-8); nothing was changed", "see kli vc registry incept --help; this combination is not "
        "supported yet", "--alias"),
    "SCHEMA_NOT_FOUND": ("NOT_FOUND", "the credential schema is not in this keystore; nothing was issued",
                         "import it with kli vc schema import_ or resolve its OOBI first", "--schema"),
    "CREDENTIAL_NOT_FOUND": ("NOT_FOUND", "no stored credential has that SAID; nothing was changed",
                             "check the SAID with kli vc list", "--said"),
    "CREDENTIAL_NOT_REVOCABLE": ("CONFLICT", "the credential is not in an issued state; nothing was changed",
                                 "check its status with kli vc list", "--said"),
    "RECIPIENT_NOT_FOUND": ("NOT_FOUND", "no known identifier or contact matches the recipient; nothing was changed",
                            "pass a known AID or an exact contact alias", None),
    "RECIPIENT_AMBIGUOUS": ("USAGE", "more than one contact has that alias; nothing was changed",
                            "pass the recipient's AID instead", None),
    "REGISTRY_UNREADABLE": ("CONFLICT", "the credential registry store could not be read; nothing was changed",
                            "inspect the keystore with the previous kli", None),
}


def _precheck_error(code, argument=None):
    category, message, suggestion, default_argument = PRECHECK[code]
    return _error(code, category, message, suggestion, argument=argument or default_argument, resource_type="state")


def readonly_precheck(*, name, base, alias, registry=None, registry_required=False, new_registry=None,
                      schema=None, said=None, recipients=(), recipient_argument="--recipient", h8=False):
    """Readonly checks before any writable store opens (H8 first among
    them for registry inception). Runs under the lease kli already holds:
    the Baser and, when needed, the registry store are opened readonly and
    closed again; nothing is created. Returns {"group": bool}."""
    from ...common import errors
    from ...services import identifiers
    from ...services.storage import CloseFailed, ReadSession, StoreMissing, StoreUnsupported
    from ....app.organizing import BaseOrganizer
    from ....db.basing import Baser
    from ....vdr.eventing import Reger
    session = ReadSession()
    try:
        try:
            db = session.open(Baser, name=name, base=base or "")
        except (StoreMissing, StoreUnsupported):
            raise _error("KEYSTORE_NOT_FOUND", "NOT_FOUND", "the keystore does not exist",
                         "run kli init first or check --name/--base", resource_type="keystore") from None
        try:
            habord = identifiers.select_habitat(db, alias)
            if identifiers.record_kind(habord) not in ("single", "group"):
                raise _alias_not_found()
            kever = identifiers.current_kever(db, habord.hid)
        except identifiers.IdentifierRefusal as refusal:
            if refusal.code == "ALIAS_NOT_FOUND":
                raise _alias_not_found() from None
            raise _error(refusal.code, errors.KIND_TO_CATEGORY[refusal.kind].name,
                         "the stored identifier state is inconsistent; nothing was changed",
                         "inspect the keystore with the previous kli", resource_type="state") from None
        group = identifiers.record_kind(habord) == "group"
        if h8 and kever is not None and kever.serder.pvrsn.major != 1:
            raise _precheck_error("REGISTRY_VERSION_UNSUPPORTED")
        if schema is not None and db.schema.get(keys=(schema,)) is None:
            raise _precheck_error("SCHEMA_NOT_FOUND")
        if registry is not None or registry_required or new_registry is not None or said is not None:
            try:
                reger = session.open(Reger, name=name, base=base or "", db=db)
            except StoreMissing:
                reger = None
            except StoreUnsupported:
                raise _precheck_error("REGISTRY_UNREADABLE") from None
            try:
                if new_registry is not None and reger is not None and reger.regs.get(keys=(new_registry,)):
                    raise _precheck_error("REGISTRY_EXISTS")
                record = None
                if registry_required:
                    record = reger.regs.get(keys=(registry,)) if reger is not None and registry is not None else None
                    if record is None:
                        raise _precheck_error("REGISTRY_NOT_FOUND")
                if said is not None:
                    creder = reger.creds.get(keys=(said,)) if reger is not None else None
                    if creder is None:
                        raise _precheck_error("CREDENTIAL_NOT_FOUND")
                    state = reger.tevers[record.registryKey].vcState(said) if record is not None else None
                    if state is None or state.et != "iss":   # rev fails later as duplicitous; bis was refused
                        raise _precheck_error("CREDENTIAL_NOT_REVOCABLE")
            except errors.KliError:
                raise
            except Exception:  # noqa: BLE001 - an undecodable registry row is stored-state damage
                raise _precheck_error("REGISTRY_UNREADABLE") from None
        if recipients:
            org = BaseOrganizer(hby=None, cigsdb=db.ccigs, datadb=db.cons, fielddb=db.cfld, imgsdb=db.imgs)
            for recipient in recipients:
                if identifiers.current_kever(db, recipient) is not None:
                    continue
                found = org.findExact("alias", recipient)
                if len(found) == 0:
                    raise _precheck_error("RECIPIENT_NOT_FOUND", argument=recipient_argument)
                if len(found) > 1:
                    raise _precheck_error("RECIPIENT_AMBIGUOUS", argument=recipient_argument)
    except BaseException:
        try:
            session.close()
        except CloseFailed:   # the primary failure wins
            logger.error("a readonly store did not close after a failed check")
        raise
    try:
        session.close()
    except CloseFailed:
        raise _error("READONLY_CLOSE_FAILED", "INTERNAL",
                     "the keystore did not close cleanly after checking; nothing was changed",
                     "inspect the keystore before retrying", resource_type="keystore") from None
    return {"group": group}


class CredentialIssuer(doing.DoDoer):
    """
    Credential issuer DoDoer

    """

    def __init__(self, name, alias, base, bran, registryName=None, schema=None, edges=None, recipient=None, data=None,
                 rules=None, credential=None, timestamp=None, private:bool=False, private_credential_nonce:Optional[str]=None,
                 private_subject_nonce:Optional[str]=None,):
        """ Create DoDoer for issuing a credential and managing the processes needed to complete issuance

        Parameters:
            name:
             registryName:
             schema:
             edges:
             recipient:
             data: (dict) credential data dict
             credential: (dict) full credential to issue when joining a multisig issuance
             out (str): Filename for credential output
             private (bool): apply nonce used for privacy preserving ACDC
             private_credential_nonce (Optional[str]): nonce used for privacy vc
             private_subject_nonce (Optional[str]): nonce used for subject

        """
        if schema is not None and schema == "":
            raise ConfigurationError("--schema value must not be empty.  Provide a valid qb64 SAID.")

        self.name = name
        self.registryName = registryName
        self.timestamp = timestamp
        owned = []                                   # D-VC-CREATE-HANDLE: each store as it opens
        try:
            self.hby = existing.setupHby(name=name, base=base, bran=bran)
            owned.append(self.hby)
            self.hab = self.hby.habByName(alias)
            if self.hab is None:
                raise _alias_not_found()

            self.rgy = Regery(hby=self.hby, name=name, base=base, reger=owned_reger(owned, self.hby, name, base))
            self.hbyDoer = HaberyDoer(habery=self.hby)  # setup doer
            self.counselor = Counselor(hby=self.hby)
            self.registrar = Registrar(hby=self.hby, rgy=self.rgy, counselor=self.counselor)
            self.org = Organizer(hby=self.hby)
            self.postman = Poster(hby=self.hby)
            notifier = Notifier(self.hby, noter=owned_noter(owned, self.hby))
            mux = Multiplexor(self.hby, notifier=notifier)
            exc = Exchanger(hby=self.hby, handlers=[])
            loadHandlers(exc, mux)

            self.verifier = Verifier(hby=self.hby, reger=self.rgy.reger)
            mbx = MailboxDirector(hby=self.hby, topics=["/receipt", "/multisig", "/credential"],
                                  verifier=self.verifier, exc=exc)
            self.credentialer = Credentialer(hby=self.hby, rgy=self.rgy, registrar=self.registrar,
                                             verifier=self.verifier)

            try:
                if credential is None:
                    if recipient is None:
                        recp = None
                    elif recipient in self.hby.kevers:
                        recp = recipient
                    else:
                        recp = self.org.findExact("alias", recipient)
                        if len(recp) == 0:
                            raise ValueError(f"no contact found with alias {recipient!r}")
                        if len(recp) > 1:
                            raise ValueError(f"multiple contacts match alias {recipient!r}, use prefix instead")
                        recp = recp[0]['id']

                    if self.timestamp is not None:
                        data["dt"] = self.timestamp

                    self.creder = self.credentialer.create(regname=registryName,
                                                           recp=recp,
                                                           schema=schema,
                                                           source=edges,
                                                           rules=rules,
                                                           data=data,
                                                           private=private,
                                                           private_credential_nonce=private_credential_nonce,
                                                           private_subject_nonce=private_subject_nonce)
                else:
                    self.creder = SerderACDC(sad=credential) # proving.Creder(ked=credential)
                    self.credentialer.validate(creder=self.creder)

            except ConfigurationError:
                # the legacy command printed the library text and returned a half-built doer
                raise _credential_invalid() from None
            doers = [self.hbyDoer, mbx, self.counselor, self.registrar, self.credentialer, self.postman]
            self.toRemove = list(doers)

            doers.extend([doing.doify(self.createDo)])
            super(CredentialIssuer, self).__init__(doers=doers)
        except BaseException:                         # anywhere in the constructor (W-51 M1)
            close_owned(owned)
            raise

    def createDo(self, tymth, tock=0.0, **kwa):
        """  Issue Credential doer method


        Parameters:
            tymth (function): injected function wrapper closure returned by .tymen() of
                 Tymist instance. Calling tymth() returns associated Tymist .tyme.
             tock (float): injected initial tock value
        """
        self.wind(tymth)
        self.tock = tock
        _ = (yield self.tock)

        registry = self.rgy.registryByName(self.registryName)
        if registry is None:                 # rechecked under the lease; nothing has been written
            raise _precheck_error("REGISTRY_NOT_FOUND")
        hab = registry.hab

        dt = self.creder.attrib["dt"] if "dt" in self.creder.attrib else helping.nowIso8601()
        iserder = registry.issue(said=self.creder.said, dt=dt)

        rseal = SealEvent(iserder.pre, iserder.snh, iserder.said)
        rseal = dict(i=rseal.i, s=rseal.s, d=rseal.d)

        if registry.estOnly:
            anc = hab.rotate(data=[rseal], framed=True)

        else:
            anc = hab.interact(data=[rseal], framed=True)

        aserder = SerderKERI(raw=anc)
        self.credentialer.issue(self.creder, iserder)
        self.registrar.issue(self.creder, iserder, aserder)

        acdc = serialize(self.creder, Prefixer(qb64=iserder.pre),
                         Number(num=iserder.sn, code=NumDex.Huge),
                         Diger(qb64=iserder.said))

        if isinstance(self.hab, GroupHab):
            smids = self.hab.db.signingMembers(pre=self.hab.pre)
            smids.remove(self.hab.mhab.pre)

            for recp in smids:  # this goes to other participants only as a signaling mechanism
                exn, atc = multisigIssueExn(ghab=self.hab, acdc=acdc, iss=iserder.raw, anc=anc,
                                            version=Vrsn_1_0)
                self.postman.send(src=self.hab.mhab.pre,
                                  dest=recp,
                                  topic="multisig",
                                  serder=exn,
                                  attachment=atc)

        while not self.credentialer.complete(said=self.creder.said):
            self.rgy.processEscrows()
            yield self.tock

        print(f"{self.creder.said} has been created.")
        self.remove(self.toRemove)
