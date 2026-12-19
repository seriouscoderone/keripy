# -*- encoding: utf-8 -*-
"""
keri.kli.commands module

``kli rotate`` (W-29 / P2-T1-mutations, W-34 C2): rotate an identifier's keys.

Local mode (a witnessless, undelegated, single-controller target; no witness
changes, receipt endpoint, proxy or witness authentication; no reached
configuration OOBIs; empty pending OOBI queues) runs the typed service
``keri.cli.services.lifecycle.lifecycle_operation`` with the Q5 next-key
check (a replay residue only warns). ``--dry-run`` previews (exit 10);
``--confirm-token`` or ``--yes`` approve. Every other mode is gated: human
mode hands it to the legacy doer flow (``run_legacy``); a machine mode is
UNSUPPORTED_CAPABILITY (2).

B4: without --nsith/--next-count, the --file values are kept; the legacy
defaults ('1' and 1) apply only when neither flag nor file supplies them.
"""
import argparse
import importlib
from dataclasses import dataclass

from hio.base import doing

from ..common import Parsery, config, addRotationArgs, setupHby, parseVersion

from ...kering import ConfigurationError, Kinds
from ...core import Number, NumDex
from ...help import helping
from ...app import (HaberyDoer, Receiptor, WitnessReceiptor,
                    MailboxDirector, Anchorer, Poster)


parser = argparse.ArgumentParser(description='Rotate keys',
                                 parents=[Parsery.keystore()])
parser.set_defaults(handler=lambda args: rotate(args))
parser.add_argument('--alias', '-a', help='human readable alias for the new identifier prefix', required=True)
parser.add_argument('--file', '-f', help='file path of config options (JSON) for rotation', default="", required=False)
parser.add_argument('--next-count', '-C', help='Count of pre-rotated keys (signing keys after next rotation).',
                    default=None, type=int, required=False)
parser.add_argument("--receipt-endpoint", help="Attempt to connect to witness receipt endpoint for witness receipts.",
                    dest="endpoint", action='store_true')
parser.add_argument("--authenticate", '-z', help="Prompt the controller for authentication codes for each witness",
                    action='store_true')
parser.add_argument('--code', help='<Witness AID>:<code> formatted witness auth codes.  Can appear multiple times',
                    default=[], action="append", required=False)
parser.add_argument('--code-time', help='Time the witness codes were captured.', default=None, required=False)

parser.add_argument("--proxy", help="alias for delegation communication proxy", default=None)

parser.add_argument('--version', default=None, required=False, type=parseVersion,
                    help='KERI protocol version for the rotation event, such as 1.0 or 2.0')

addRotationArgs(parser)
parser.add_argument('--dry-run', dest='dry_run', action='store_true',
                    help='preview the rotation and print its confirmation token; change nothing')
parser.add_argument('--confirm-token', dest='confirm_token', default=None,
                    help='approve the rotation previewed with --dry-run')
parser.add_argument('--yes', action='store_true', help='approve the rotation without a preview')

PATH = ("rotate",)


@dataclass
class RotateOptions:
    """
    Configurable options for a rotation performed at the command line.
    Each of the defaults is depended on by the option merge_args_with_file function.
    """
    isith: int | str | list | None
    ncount: int | None
    nsith: int | str | list = '0'
    toad: int = None
    wits: list = None
    witsCut: list = None
    witsAdd: list = None
    data: list = None


@dataclass
class _RotateFileOptions(RotateOptions):
    """File options with nsith absent as None, so B4 can tell a supplied
    threshold from the dataclass default."""
    nsith: int | str | list | None = None


def rotate(args):
    """
    Performs a rotation of the identifier of the environment represented by the provided name parameter

        args (parseargs):  Command line argument

    """
    if getattr(args, "dry_run", False) or getattr(args, "confirm_token", None) is not None:
        from ..common import errors
        raise errors.usage_error("UNSUPPORTED_CAPABILITY", argument="--dry-run",
                                 message="preview and token approval run through kli, not this handler")
    opts = mergeArgsWithFile(args)
    rotDoer = RotateDoer(name=args.name, base=args.base, alias=args.alias, endpoint=args.endpoint,
                         bran=args.bran, wits=opts.wits,
                         cuts=opts.witsCut, adds=opts.witsAdd,
                         isith=opts.isith, nsith=opts.nsith,
                         count=opts.ncount, toad=opts.toad,
                         data=opts.data, proxy=args.proxy, authenticate=args.authenticate,
                         codes=args.code, codeTime=args.code_time, version=args.version)

    doers = [rotDoer]

    return doers


def emptyOptions():
    """
    Empty rotation options used for merging file and command line options
    """
    return RotateOptions(
        isith=None, ncount=None
    )


def mergeArgsWithFile(args):
    """
    Combine the file-based configuration with command line specified arguments
        args (Namespace): the arguments from the command line
    """
    rotate_opts = config.loadFileOptions(args.file, _RotateFileOptions) if args.file != '' else emptyOptions()

    if args.isith is not None:
        rotate_opts.isith = args.isith
    if args.nsith is not None:
        rotate_opts.nsith = args.nsith
    elif args.file == '' or rotate_opts.nsith is None:     # B4: a file threshold is kept
        rotate_opts.nsith = '1'
    if args.next_count is not None:
        rotate_opts.ncount = int(args.next_count)
    elif args.file == '' or rotate_opts.ncount is None:    # B4: a file count is kept
        rotate_opts.ncount = 1
    if args.toad is not None:
        rotate_opts.toad = int(args.toad)
    if len(args.witnesses) > 0:
        rotate_opts.wits = args.witnesses
    if len(args.cuts) > 0:
        rotate_opts.witsCut = args.cuts
    if len(args.witness_add) > 0:
        rotate_opts.witsAdd = args.witness_add

    if args.data is not None:
        rotate_opts.data = config.parseData(args.data)

    return rotate_opts


class RotateDoer(doing.DoDoer):
    """
    DoDoer that launches Doers needed to perform a rotation and publication of the rotation event
    to all appropriate witnesses
    """

    def __init__(self, name, base, bran, alias, version=None, endpoint=False, isith=None, nsith=None, count=None,
                 toad=None, wits=None, cuts=None, adds=None, data: list = None, proxy=None, authenticate=False,
                 codes=None, codeTime=None, hby=None, prompt=True):
        """
        Returns DoDoer with all registered Doers needed to perform rotation.

        Parameters:
            name is human-readable str of identifier
            isith is current signing threshold as int or str hex or list of str weights
            nsith is next signing threshold as int or str hex or list of str weights
            count is int next number of signing keys
            toad is int or str hex of witness threshold after cuts and adds
            cuts is list of qb64 pre of witnesses to be removed from witness list
            adds is list of qb64 pre of witnesses to be added to witness list
            data is list of dicts of committed data such as seals
            proxy is optional name of proxy Hab to use to send messages to delegator
            hby (CLI-only, W-29 run_legacy) is an already set-up Habery whose owner closes it
            prompt (CLI-only) False means a missing witness code is INPUT_REQUIRED, never input()

       """

        self.alias = alias
        self.isith = isith
        self.nsith = nsith
        self.count = count
        self.toad = toad
        self.data = data
        self.endpoint = endpoint
        self.authenticate = authenticate
        self.codes = codes if codes is not None else []
        self.codeTime = codeTime
        self.version = version

        self.wits = wits if wits is not None else []
        self.cuts = cuts if cuts is not None else []
        self.adds = adds if adds is not None else []

        self.prompt = prompt
        self.hby = hby if hby is not None else setupHby(name=name, base=base, bran=bran, version=self.version)
        self.hbyDoer = HaberyDoer(habery=self.hby)  # setup doer

        self.proxy = self.hby.habByName(proxy) if proxy is not None else None
        self.swain = Anchorer(hby=self.hby, proxy=self.proxy, version=self.version, kind=Kinds.json)
        self.postman = Poster(hby=self.hby, version=self.version, kind=Kinds.json)
        kwa = dict(version=self.version, gvrsn=self.version, kind=Kinds.json) if self.version is not None else {}
        self.mbx = MailboxDirector(hby=self.hby, topics=['/receipt', "/replay", "/reply"],
                                   **kwa)
        doers = [self.hbyDoer, self.mbx, self.swain, self.postman, doing.doify(self.rotateDo)]

        super(RotateDoer, self).__init__(doers=doers)

    def rotateDo(self, tymth, tock=0.0, **kwa):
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
        if hab is None:
            raise ConfigurationError(f"Alias {self.alias} is invalid")

        receiptor = Receiptor(hby=self.hby)
        self.extend([receiptor])

        if self.wits:
            if self.adds or self.cuts:
                raise ConfigurationError("you can only specify witnesses or cuts and add")
            ewits = hab.kever.wits

            # wits= [a,b,c]  wits=[b, z]
            self.cuts = set(ewits) - set(self.wits)
            self.adds = set(self.wits) - set(ewits)
            if self.endpoint:
                for wit in self.adds:
                    yield from receiptor.catchup(hab.pre, wit)

        kwa = dict(version=self.version, gvrsn=self.version) if self.version is not None else {}
        hab.rotate(isith=self.isith, nsith=self.nsith, ncount=self.count, toad=self.toad,
                   cuts=list(self.cuts), adds=list(self.adds),
                   data=self.data, framed=True, **kwa)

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

        if hab.kever.delpre:
            self.swain.delegation(pre=hab.pre, sn=hab.kever.sn, auths=auths, proxy=self.proxy)
            print("Waiting for delegation approval...")
            while not self.swain.complete(hab.kever.prefixer, Number(num=hab.kever.sn, code=NumDex.Huge)):
                yield self.tock

        elif hab.kever.wits:
            if self.endpoint:
                yield from receiptor.receipt(hab.pre, sn=hab.kever.sn, auths=auths)
            else:
                for wit in self.adds:
                    self.mbx.addPoller(hab, witness=wit)

                print("Waiting for witness receipts...")
                witDoer = WitnessReceiptor(hby=self.hby, auths=auths)
                self.extend(doers=[witDoer])
                yield self.tock

                witDoer.msgs.append(dict(pre=hab.pre))
                while not witDoer.cues:
                    _ = yield self.tock

                self.remove([witDoer])

        if hab.kever.delpre:
            if self.proxy is not None:
                sender = self.proxy
            else:
                sender = hab
            yield from self.postman.sendEventToDelegator(hab=hab, sender=sender, fn=hab.kever.sn)

        print(f'Prefix  {hab.pre}')
        print(f'New Sequence No.  {hab.kever.sn}')
        for idx, verfer in enumerate(hab.kever.verfers):
            print(f'\tPublic key {idx + 1}:  {verfer.qb64}')

        toRemove = [self.hbyDoer, self.swain, self.mbx, self.postman, receiptor]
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
    """The (B4-fixed) legacy merge over the typed values, run once."""
    import argparse as _argparse
    from ..common import errors
    from ..services import lifecycle
    inc = _incept()
    alias = values.get("alias")
    if not alias:
        raise errors.usage_error("MISSING_ARGUMENT", argument="--alias")
    codes = tuple(values.pop("code", ()) or ())
    ns = _argparse.Namespace(file=values.get("file", ""), isith=values.get("isith"), nsith=values.get("nsith"),
                             next_count=inc.to_int(values.get("next_count"), "--next-count"),
                             toad=inc.to_int(values.get("toad"), "--toad"),
                             witnesses=list(values.get("witnesses", [])), cuts=list(values.get("cuts", [])),
                             witness_add=list(values.get("witness_add", [])), data=values.get("data"))
    opts = mergeArgsWithFile(ns)
    version = inc.to_version(values.get("version"))
    reasons = []
    for key, reason in (("endpoint", "receipt-endpoint"), ("proxy", "proxy"), ("authenticate", "authentication")):
        if values.get(key):
            reasons.append(reason)
    if codes:
        reasons.append("authentication")
    try:
        intent = lifecycle.rotate_intent(isith=opts.isith, nsith=opts.nsith, ncount=inc.to_int(opts.ncount, "--file"),
                                         toad=inc.to_int(opts.toad, "--file"), wits=opts.wits, cuts=opts.witsCut,
                                         adds=opts.witsAdd, data=opts.data, version=inc.version_pair(version))
    except (TypeError, ValueError):
        raise inc.invalid("--file", "the rotation options are not valid") from None
    legacy = {"options": dict(opts.__dict__), "endpoint": bool(values.get("endpoint", False)),
              "proxy": values.get("proxy"), "authenticate": bool(values.get("authenticate", False)),
              "code_time": values.get("code_time"), "version": inc.version_pair(version)}
    return inc.Merged(alias=alias, intent=intent, reasons=reasons, cf_name=selector.name, cf_base=selector.base,
                      cf_head=None, legacy=legacy, codes=codes or None)


def run_cli(parsed, *, flags, budget, renderer):
    return _incept().drive(PATH, "rotate", parsed, flags=flags, budget=budget, renderer=renderer, merge=_merge,
                           human=_human, slots=("passcode", "codes"))


def run_legacy(values, *, secrets, context):
    """Human-only legacy binding: the unchanged RotateDoer flow over frozen
    values and the frozen code set; nothing is re-merged, re-read or
    prompted (a missing witness code is INPUT_REQUIRED)."""
    from ..services import lifecycle
    from ...kering import Versionage
    inc = _incept()
    opts = lifecycle.thaw_json(values["options"])
    version = values.get("version")
    hby = inc.legacy_habery(values, secrets=secrets, context=context)
    doer = RotateDoer(name=values["name"], base=values["base"], bran=None, alias=values["alias"],
                      version=None if version is None else Versionage(*version), endpoint=values["endpoint"],
                      isith=opts["isith"], nsith=opts["nsith"], count=opts["ncount"], toad=opts["toad"],
                      wits=opts["wits"], cuts=opts["witsCut"], adds=opts["witsAdd"], data=opts["data"],
                      proxy=values["proxy"], authenticate=values["authenticate"],
                      codes=list(secrets.get("codes") or ()), codeTime=values["code_time"], hby=hby, prompt=False)
    return [doer]
