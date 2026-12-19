# -*- encoding: utf-8 -*-
"""
keri.kli.commands module

``kli interact`` (W-29 / P2-T1-mutations, W-34 C2): anchor data in an
interaction event.

Local mode (a witnessless, undelegated, single-controller target that is not
establishment-only; no receipt endpoint or witness authentication; no reached
configuration OOBIs; empty pending OOBI queues) runs the typed service
``keri.cli.services.lifecycle.lifecycle_operation``; --data is parsed and
frozen once. ``--dry-run`` previews (exit 10); ``--confirm-token`` or
``--yes`` approve. Every other mode is gated: human mode hands it to the
legacy doer flow (``run_legacy``); a machine mode is UNSUPPORTED_CAPABILITY (2).
"""
import argparse
import importlib
import json

from hio.base import doing

from ..common import Parsery, setupHby, parseVersion

from ...kering import ConfigurationError, Kinds
from ...help import helping
from ...app import HaberyDoer, Receiptor, WitnessReceiptor, MailboxDirector

parser = argparse.ArgumentParser(description='Create and publish an interaction event',
                                 parents=[Parsery.keystore()])
parser.set_defaults(handler=lambda args: interact(args))
parser.add_argument('--alias', '-a', help='human readable alias for the new identifier prefix', required=True)
parser.add_argument('--data', '-d', help='Anchor data, \'@\' allowed', default=None, action="store", required=False)
parser.add_argument("--receipt-endpoint", help="Attempt to connect to witness receipt endpoint for witness receipts.",
                    dest="endpoint", action='store_true')
parser.add_argument("--authenticate", '-z', help="Prompt the controller for authentication codes for each witness",
                    action='store_true')
parser.add_argument('--code', help='<Witness AID>:<code> formatted witness auth codes.  Can appear multiple times',
                    default=[], action="append", required=False)
parser.add_argument('--code-time', help='Time the witness codes were captured.', default=None, required=False)
parser.add_argument('--version', default=None, required=False, type=parseVersion,
                    help='KERI protocol version for the interaction event, such as 1.0 or 2.0')
parser.add_argument('--dry-run', dest='dry_run', action='store_true',
                    help='preview the interaction and print its confirmation token; change nothing')
parser.add_argument('--confirm-token', dest='confirm_token', default=None,
                    help='approve the interaction previewed with --dry-run')
parser.add_argument('--yes', action='store_true', help='approve the interaction without a preview')

PATH = ("interact",)


def interact(args):
    """
    Performs a rotation of the identifier of the environment represented by the provided name parameter

        args (parseargs):  Command line argument

    """
    if getattr(args, "dry_run", False) or getattr(args, "confirm_token", None) is not None:
        from ..common import errors
        raise errors.usage_error("UNSUPPORTED_CAPABILITY", argument="--dry-run",
                                 message="preview and token approval run through kli, not this handler")
    name = args.name
    alias = args.alias
    base = args.base
    bran = args.bran
    version = args.version

    if args.data is not None:
        try:
            if args.data.startswith("@"):
                with open(args.data[1:], "r") as f:        # no leaked handle
                    data = json.load(f)
            else:
                data = json.loads(args.data)
        except json.JSONDecodeError:
            raise ConfigurationError("data supplied must be value JSON to anchor in a seal")

        if not isinstance(data, list):
            data = [data]

    else:
        data = None

    ixnDoer = InteractDoer(name=name, base=base, alias=alias, bran=bran, data=data, authenticate=args.authenticate,
                           endpoint=args.endpoint, codes=args.code, codeTime=args.code_time, version=version)

    return [ixnDoer]


class InteractDoer(doing.DoDoer):
    """
    DoDoer that launches Doers needed to create an interaction event and publication of the event
    to all appropriate witnesses
    """

    def __init__(self, name, base, bran, alias, version=None, data: list = None, endpoint=False, authenticate=False,
                 codes=None, codeTime=None, hby=None, prompt=True):
        """
        Returns DoDoer with all registered Doers needed to perform interaction event.

        Parameters:
            name is human readable str of identifier
            proto is tcp or http method for communicating with Witness
            data is list of dicts of committed data such as seals
            hby (CLI-only, W-29 run_legacy) is an already set-up Habery whose owner closes it
            prompt (CLI-only) False means a missing witness code is INPUT_REQUIRED, never input()
       """

        self.alias = alias
        self.data = data
        self.endpoint = endpoint
        self.authenticate = authenticate
        self.codes = codes if codes is not None else []
        self.codeTime = codeTime
        self.version = version

        self.prompt = prompt
        self.hby = hby if hby is not None else setupHby(name=name, base=base, bran=bran, version=self.version)
        self.hbyDoer = HaberyDoer(habery=self.hby)  # setup doer
        kwa = dict(version=version, gvrsn=version, kind=Kinds.json) if version is not None else {}
        self.mbx = MailboxDirector(hby=self.hby, topics=['/receipt', "/replay", "/reply"],
                                   **kwa)
        doers = [self.hbyDoer, self.mbx, doing.doify(self.interactDo)]

        super(InteractDoer, self).__init__(doers=doers)

    def interactDo(self, tymth, tock=0.0, **opts):
        """
        Returns:
            doifiable Doist compatible generator method
        Usage:
            add result of doify on this method to doers list
        """
        self.wind(tymth)
        self.tock = tock
        _ = (yield self.tock)

        hab = self.hby.habByName(name=self.alias)
        kwa = dict(version=self.version, gvrsn=self.version) if self.version is not None else {}
        hab.interact(data=self.data, framed=True, **kwa)

        auths = {}
        if self.authenticate:
            codeTime = helping.fromIso8601(self.codeTime) if self.codeTime is not None else helping.nowIso8601()
            for arg in self.codes:
                (wit, code) = arg.split(":")
                auths[wit] = f"{code}#{codeTime}"

            for wit in hab.kever.wits:
                if wit in auths:
                    continue
                if not self.prompt:
                    from ..common import errors
                    raise errors.KliError("INPUT_REQUIRED", errors.Category.INPUT_REQUIRED,
                                          "a witness authentication code is missing", argument="--code",
                                          suggested_action="pass --code <witness AID>:<code> for every witness")
                code = input(f"Entire code for {wit}: ")
                auths[wit] = f"{code}#{helping.nowIso8601()}"

        if self.endpoint:
            receiptor = Receiptor(hby=self.hby)
            self.extend([receiptor])

            yield from receiptor.receipt(hab.pre, sn=hab.kever.sn, auths=auths)
            self.remove([receiptor])

        else:

            witDoer = WitnessReceiptor(hby=self.hby, auths=auths)
            self.extend(doers=[witDoer])

            if hab.kever.wits:
                witDoer.msgs.append(dict(pre=hab.pre))
                while not witDoer.cues:
                    _ = yield self.tock

            self.remove([witDoer])

        print(f'Prefix  {hab.pre}')
        print(f'New Sequence No.  {hab.kever.sn}')
        for idx, verfer in enumerate(hab.kever.verfers):
            print(f'\tPublic key {idx + 1}:  {verfer.qb64}')

        toRemove = [self.hbyDoer, self.mbx]
        self.remove(toRemove)

        return


# ---------------------------------------------------------------------------
# W-29 typed route (run_cli) and human-only legacy binding (run_legacy); the
# shared lifecycle flow lives with the incept leaf.
# ---------------------------------------------------------------------------

def _incept():
    return importlib.import_module("keri.cli.commands.incept")


def _human(data, out):
    _incept().human_keys(data, out, sequence=True)


def _merge(values, selector):
    """--data parsed once (inline JSON or @file), frozen; the rest public."""
    from ..common import config, errors
    from ..services import lifecycle
    inc = _incept()
    alias = values.get("alias")
    if not alias:
        raise errors.usage_error("MISSING_ARGUMENT", argument="--alias")
    codes = tuple(values.pop("code", ()) or ())
    data = config.parseData(values["data"]) if values.get("data") is not None else None
    version = inc.to_version(values.get("version"))
    reasons = []
    for key, reason in (("endpoint", "receipt-endpoint"), ("authenticate", "authentication")):
        if values.get(key):
            reasons.append(reason)
    if codes:
        reasons.append("authentication")
    try:
        intent = lifecycle.interact_intent(data=data, version=inc.version_pair(version))
    except (TypeError, ValueError):
        raise inc.invalid("--data", "the anchor data is not valid JSON data") from None
    legacy = {"data": data, "endpoint": bool(values.get("endpoint", False)),
              "authenticate": bool(values.get("authenticate", False)), "code_time": values.get("code_time"),
              "version": inc.version_pair(version)}
    return inc.Merged(alias=alias, intent=intent, reasons=reasons, cf_name=selector.name, cf_base=selector.base,
                      cf_head=None, legacy=legacy, codes=codes or None)


def run_cli(parsed, *, flags, budget, renderer):
    return _incept().drive(PATH, "interact", parsed, flags=flags, budget=budget, renderer=renderer, merge=_merge,
                           human=_human, slots=("passcode", "codes"))


def run_legacy(values, *, secrets, context):
    """Human-only legacy binding: the unchanged InteractDoer flow over the
    frozen data and code set; nothing is re-read or prompted."""
    from ..services import lifecycle
    from ...kering import Versionage
    inc = _incept()
    version = values.get("version")
    hby = inc.legacy_habery(values, secrets=secrets, context=context)
    data = lifecycle.thaw_json(values["data"]) if values.get("data") is not None else None
    doer = InteractDoer(name=values["name"], base=values["base"], bran=None, alias=values["alias"],
                        version=None if version is None else Versionage(*version), data=data,
                        endpoint=values["endpoint"], authenticate=values["authenticate"],
                        codes=list(secrets.get("codes") or ()), codeTime=values["code_time"], hby=hby, prompt=False)
    return [doer]
