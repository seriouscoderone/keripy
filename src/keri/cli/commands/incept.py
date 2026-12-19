# -*- encoding: utf-8 -*-
"""
KERI
keri.kli.commands module

``kli incept`` (W-29 / P2-T1-mutations, W-34 C2): create a new identifier.

Local mode (no witnesses, no delegator, no receipt endpoint, no proxy, no
reached configuration OOBIs or named endpoint section, empty pending OOBI
queues) runs the typed service ``keri.cli.services.lifecycle
.lifecycle_operation``: readonly admission and planning, then under one
exclusive lease on the keystore, database and selected configuration file a
single Habery setup, the inception and an exact readback. ``--dry-run``
previews (exit 10); ``--confirm-token`` or ``--yes`` approve.

Every other mode is gated: in human mode it is handed to the unchanged legacy
doer flow through the human-only LegacyDelegation (``run_legacy``); in a
machine mode it is UNSUPPORTED_CAPABILITY (2) before any effect.

B1: ``--est-only`` takes an explicit true/false value (the arity is kept).
B3: a supplied ``--config`` (including "") selects the custom configuration
head; without it the default Habery configuration file is used.
"""
import argparse
import importlib
from dataclasses import dataclass

from hio.base import doing
from hio.help import ogler

from ..common import Parsery, config, setupHby, parseVersion

from ...app import (HaberyDoer, WitnessReceiptor, Receiptor,
                    MailboxDirector, Configer, Anchorer, Poster)

from ...core import Number, NumDex
from ...kering import Kinds, Version, Versionage


logger = ogler.getLogger()

PATH = ("incept",)


def strict_bool(text):
    """B1 (human #1397): an explicit true or false (any letter case); the
    flag keeps its value arity, and no other spelling is truthy."""
    if isinstance(text, str) and text.lower() in ("true", "false"):
        return text.lower() == "true"
    raise argparse.ArgumentTypeError("expected true or false")


parser = argparse.ArgumentParser(description='Initialize a prefix', 
                                 parents=[Parsery.keystore()])
parser.set_defaults(handler=lambda args: handler(args))
parser.add_argument('--alias', '-a', help='human readable alias for the new identifier prefix', required=True)
parser.add_argument("--config", "-c", help="directory override for configuration data")
parser.add_argument("--receipt-endpoint", help="Attempt to connect to witness receipt endpoint for witness receipts.",
                    dest="endpoint", action='store_true')
parser.add_argument("--proxy", help="alias for delegation communication proxy", default="")

parser.add_argument('--file', '-f', help='Filename to use to create the identifier', default="", required=False)
parser.add_argument('--version', default=None, required=False, type=parseVersion,
                    help='KERI protocol version for the inception event, such as 1.0 or 2.0')

parser.add_argument('--aeid', help='qualified base64 of non-transferable identifier prefix for  authentication '
                                   'and encryption of secrets in keystore', default=None)
parser.add_argument('--transferable', '-tf', action="store_true",
                    help='Whether the prefix is transferable or non-transferable')
parser.add_argument('--wits',         '-w', default=[], required=False, action="append", metavar="<prefix>",
                    help='New set of witnesses, replaces all existing witnesses.  Can appear multiple times')
parser.add_argument('--toad',         '-t', default=None, required=False, type=int,
                    help='int or str hex of witness threshold (threshold of accountable duplicity)',)
parser.add_argument('--icount',       '-ic', default=None, required=False,
                    help='incepting key count for number of keys used for inception')
parser.add_argument('--isith',        '-s', default=None, required=False,
                    help='signing threshold for the inception event')
parser.add_argument('--ncount',       '-nc', default=None, required=False,
                    help='next key count for number of next keys used on first rotation')
parser.add_argument('--nsith',        '-x', default=None, required=False,
                    help='signing threshold for the next rotation event',)
parser.add_argument('--est-only',     '-e', type=strict_bool, default=None, metavar="{true,false}",
                    help='only allow establishment events in KEL for this prefix (true or false)')
parser.add_argument('--data',         '-d', default=None, required=False, action="store",
                    help='Anchor data, \'@\' allowed',)
parser.add_argument('--delpre',       '-di', default=None, required=False, action="store",
                    help='Delegator AID for delegated identfiers',)
parser.add_argument('--dry-run', dest='dry_run', action='store_true',
                    help='preview the inception and print its confirmation token; change nothing')
parser.add_argument('--confirm-token', dest='confirm_token', default=None,
                    help='approve the inception previewed with --dry-run')
parser.add_argument('--yes', action='store_true', help='approve the inception without a preview')


@dataclass
class InceptOptions:
    """ Options loaded from file parameter.

    """
    transferable: bool | None
    wits: list | None
    icount: int | None
    isith: int | str | list | None
    ncount: int | None
    nsith: int | str | list | None = '0'
    toad: int = 0
    delpre: str = None
    estOnly: bool = False
    data: list = None
    version: Versionage = Version
    kind: str = Kinds.json


def handler(args):
    """
    Create KERI identifier prefix in specified key store with alias

    Parameters:
        args(Namespace): arguments object from command line
    """

    if getattr(args, "dry_run", False) or getattr(args, "confirm_token", None) is not None:
        from ..common import errors
        raise errors.usage_error("UNSUPPORTED_CAPABILITY", argument="--dry-run",
                                 message="preview and token approval run through kli, not this handler")
    name = args.name
    base = args.base
    bran = args.bran
    alias = args.alias
    config_dir = args.config
    endpoint = args.endpoint
    proxy = args.proxy

    kwa = mergeArgsWithFile(args).__dict__

    icpDoer = InceptDoer(name=name, base=base, alias=alias, bran=bran, endpoint=endpoint, proxy=proxy,
                         cnfg=config_dir, **kwa)

    doers = [icpDoer]
    return doers


def emptyOptions():
    """
    Initializes an empty inception options to be used only when required values are passed in at the command line
    """
    return InceptOptions(
        transferable=None, wits=None, icount=None, isith=None, ncount=None, nsith=None
    )


def mergeArgsWithFile(args):
    """
    Merge options specified with command line arguments with any specified config file
    with command line arguments taking precedence.
    """
    required_args = ['transferable', 'wits', 'icount', 'isith', 'ncount', 'nsith', 'toad']
    if args.file is None or args.file == '':
        config.checkRequiredArgs(args, required_args)

    incept_opts = config.loadFileOptions(args.file, InceptOptions) if args.file != '' else emptyOptions()

    if isinstance(incept_opts.version, (list, tuple)):
        incept_opts.version = Versionage(*incept_opts.version)

    incept_opts.transferable = True if args.transferable else incept_opts.transferable
    if len(args.wits) > 0:
        incept_opts.wits = args.wits
    if args.icount is not None:
        incept_opts.icount = int(args.icount)
    if args.toad is not None:
        incept_opts.toad = int(args.toad)
    if args.icount is not None:
        incept_opts.icount = int(args.icount)
    if args.isith is not None:
        incept_opts.isith = args.isith
    if args.ncount is not None:
        incept_opts.ncount = int(args.ncount)
    if args.nsith is not None:
        incept_opts.nsith = args.nsith
    if args.est_only is not None:
        incept_opts.estOnly = args.est_only
    if args.data is not None:
        incept_opts.data = config.parseData(args.data)
    if args.delpre is not None:
        incept_opts.delpre = args.delpre
    if args.version is not None:
        incept_opts.version = args.version

    return incept_opts


class InceptDoer(doing.DoDoer):
    """ DoDoer for creating a new identifier prefix and Hab with an alias.
    """

    def __init__(self, name, base, alias, bran, endpoint, proxy=None, cnfg=None, hby=None, **kwa):
        """``hby`` (CLI-only, W-29 run_legacy): an already set-up Habery whose
        owner closes it; no configuration file or Habery is opened here."""
        self.endpoint = endpoint
        self.version = kwa.get("version")
        if hby is None:
            cf = None
            if cnfg is not None:       # B3: the supplied value, not the imported module
                cf = Configer(name=name,
                              base="",
                              headDirPath=cnfg,
                              temp=False,
                              reopen=True,
                              clear=False)
            hby = setupHby(name=name, base=base, bran=bran, cf=cf, version=self.version)
        self.hby = hby
        self.proxy = self.hby.habByName(proxy) if proxy is not None else None
        self.hbyDoer = HaberyDoer(habery=self.hby)  # setup doer
        self.swain = Anchorer(hby=self.hby, proxy=self.proxy, version=self.version,
                              kind=kwa.get("kind", Kinds.json))
        self.postman = Poster(hby=self.hby, version=self.version,
                              kind=kwa.get("kind", Kinds.json))
        if self.version is not None:
            self.mbx = MailboxDirector(hby=self.hby, topics=['/receipt', "/replay", "/reply"],
                                       version=self.version, gvrsn=self.version,
                                       kind=kwa.get("kind", Kinds.json))
        else:
            self.mbx = MailboxDirector(hby=self.hby, topics=['/receipt', "/replay", "/reply"])
        doers = [self.hbyDoer, self.postman, self.mbx, self.swain, doing.doify(self.inceptDo)]

        self.inits = kwa
        self.alias = alias
        super(InceptDoer, self).__init__(doers=doers)

    def inceptDo(self, tymth, tock=0.0, **kwa):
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

        hab = self.hby.makeHab(name=self.alias, **self.inits)
        witDoer = WitnessReceiptor(hby=self.hby)
        receiptor = Receiptor(hby=self.hby)
        self.extend([witDoer, receiptor])

        if hab.kever.delpre:
            self.swain.delegation(pre=hab.pre, sn=0, version=self.version)
            print("Waiting for delegation approval...")
            while not self.swain.complete(hab.kever.prefixer, Number(num=hab.kever.sn, code=NumDex.Huge)):
                yield self.tock

        elif hab.kever.wits:
            print("Waiting for witness receipts...")
            if self.endpoint:
                yield from receiptor.receipt(hab.pre, sn=0)
            else:
                witDoer.msgs.append(dict(pre=hab.pre))
                while not witDoer.cues:
                    _ = yield self.tock

        if hab.kever.delpre:
            if self.proxy is not None:
                sender = self.proxy
            else:
                sender = hab
            yield from self.postman.sendEventToDelegator(hab=hab, sender=sender, fn=hab.kever.sn)

        print(f'Prefix  {hab.pre}')
        for idx, verfer in enumerate(hab.kever.verfers):
            print(f'\tPublic key {idx + 1}:  {verfer.qb64}')
        print()

        toRemove = [self.hbyDoer, witDoer, self.mbx, self.swain, self.postman, receiptor]
        self.remove(toRemove)

        return


# ---------------------------------------------------------------------------
# W-29 typed route (run_cli) and human-only legacy binding (run_legacy).
# ``drive`` is the lifecycle adapter flow shared with rotate and interact;
# W-29 owns no common/ file, so the shared glue lives with this leaf.
# ---------------------------------------------------------------------------

LIFECYCLE_TEMPLATES = {
    "CONFIG_UNSUPPORTED": ("the configuration file cannot be used: it is inaccessible, not a regular file, too large "
                           "or has an unsupported extension; nothing was changed",
                           "check the configuration file's location, permissions and extension"),
    "CONFIG_INVALID": ("the configuration file is not valid for this operation; nothing was changed",
                       "fix the configuration file"),
    "CONFIG_SECRET_FORBIDDEN": ("configuration files may not carry secrets; nothing was changed",
                                "remove the secret from the configuration file"),
    "ALIAS_EXISTS": ("an identifier with this alias already exists; nothing was changed", "choose another --alias"),
    "ALIAS_NOT_FOUND": ("no identifier has this alias in the keystore", "run kli list to see the aliases"),
    "STATE_INVALID": ("the stored identifier state is damaged; nothing was changed",
                      "inspect the keystore with the previous kli"),
    "KEYSTORE_INCOMPLETE": ("the keystore is not completely initialized; nothing was changed",
                            "inspect the keystore with the previous kli"),
    "SIGNATOR_INVALID": ("the keystore's data-at-rest signer is missing or damaged; nothing was changed",
                         "inspect the keystore with the previous kli"),
    "NEXT_KEYS_MISMATCH": ("the stored next keys do not match the next-key digests the KEL committed; rotation "
                           "would diverge; nothing was changed",
                           "inspect the keystore with the previous kli before rotating"),
    "ROTATION_UNSUPPORTED": ("this identifier cannot rotate; nothing was changed",
                             "check the identifier with kli status"),
    "ESTABLISHMENT_ONLY": ("this identifier only allows establishment events; nothing was changed",
                           "rotate instead of interacting"),
    "THRESHOLD_INVALID": ("the signing threshold does not fit the key count; nothing was changed",
                          "check the thresholds and key counts"),
    "STALE_CONFIRMATION": ("the keystore or configuration changed since it was checked; this approval committed "
                           "no event", "preview again with --dry-run"),
    "EVENT_REJECTED": ("the event could not be completed; the keystore may have changed",
                       "inspect the identifier with kli status before retrying"),
    "EVENT_NOT_ACCEPTED": ("the event was not found accepted after it was made; the keystore changed",
                           "inspect the identifier with kli status"),
    "READONLY_CLOSE_FAILED": ("the keystore did not close cleanly after checking; nothing was changed",
                              "inspect the keystore before retrying"),
    "STORE_PATH_CHANGED": ("the keystore location changed during the operation",
                           "inspect the keystore before retrying"),
}


def _shared():
    return importlib.import_module("keri.cli.commands.verify")


def templates():
    return {**_shared().KEYSTORE_TEMPLATES, **LIFECYCLE_TEMPLATES}


class Merged:
    """One leaf's frozen merged input: the typed intent, the input-level
    reasons it is gated, the configuration coordinates, the legacy option
    values for delegation and the resolved witness codes."""

    def __init__(self, *, alias, intent, reasons, cf_name, cf_base, cf_head, legacy, codes=None):
        self.alias = alias
        self.intent = intent
        self.reasons = tuple(reasons)
        self.cf_name = cf_name
        self.cf_base = cf_base
        self.cf_head = cf_head
        self.legacy = legacy
        self.codes = codes


def invalid(argument, message=None):
    from ..common import errors
    return errors.usage_error("INVALID_ARGUMENT", argument=argument, message=message)


def to_int(value, argument):
    if value is None or isinstance(value, int):
        return value
    try:
        return int(value)
    except (TypeError, ValueError):
        raise invalid(argument) from None


def to_version(value):
    if value is None:
        return None
    try:
        return parseVersion(value)
    except argparse.ArgumentTypeError:
        raise invalid("--version", "the protocol version must be 1.0 or 2.0") from None


def version_pair(version):
    return None if version is None else (version.major, version.minor)


def config_error(refused):
    from ..common import errors
    from ..services import lifecycle
    message, suggestion = LIFECYCLE_TEMPLATES.get(refused.code, (None, None))
    category = errors.KIND_TO_CATEGORY[lifecycle.FAILURE_KINDS[refused.code]]
    if refused.code in ("OPERATION_TIMEOUT",):
        return errors.timeout_error()
    if refused.code in ("INTERRUPTED",):
        return errors.interrupted_error()
    resource = getattr(refused, "details", {}).get("resource_type") or "file"
    return errors.KliError(refused.code, category, message or errors.public_message(refused.code),
                           resource_type=resource, suggested_action=suggestion)


def unsupported_gated():
    from ..common import errors
    return errors.usage_error("UNSUPPORTED_CAPABILITY", resource_type="command",
                              message="this mode (witnesses, delegation, receipt endpoint, proxy, configured OOBIs "
                                      "or a group) runs only in human mode without --dry-run, --confirm-token, "
                                      "--yes or --once")


def _secret(credential):
    if credential is None:
        return None
    inner = getattr(credential, "credential", credential)      # a terminal-collected Prompted credential
    return inner.reveal()


def delegation(path, selector, merged, snapshot, credential, slots):
    """The human-only LegacyDelegation (W-36): frozen values (no secrets),
    the secret bundle, the complete resolved slots and a write profile
    claiming the Keeper, Baser and the selected configuration file."""
    from ...app.keeping import Keeper
    from ..common import dispatching
    from ..common.runtime import DispatchProfile, ROTATION_GUARDED, installation_lock_root
    from ..services import lifecycle
    from ..services.secrets import SecretBundle
    paths = lifecycle.store_paths(selector)
    claims = lifecycle.lifecycle_claims(paths, snapshot.selection.physical_path)
    profile = DispatchProfile(path=tuple(path), mode="write", claims=claims,
                              lock_root=installation_lock_root(Keeper), name=selector.name, base=selector.base,
                              rotation_guard=tuple(path) in ROTATION_GUARDED)
    values = {"name": selector.name, "base": selector.base, "alias": merged.alias,
              "configuration_snapshot": snapshot.carrier(), **merged.legacy}
    secrets = SecretBundle(passcode=_secret(credential), codes=merged.codes)
    return dispatching.LegacyDelegation(values=values, secrets=secrets, resolved_slots=frozenset(slots),
                                        profile=profile)


CLEANUP_WARNING = {"code": "CLEANUP_FAILED", "message": "a resource did not close cleanly; inspect before retrying"}


def _cleanup_failed(primary):
    """kli's W-17 G06 decoration of the readonly admission (kli.py
    _cleanup_failed), applied here because the shared intake glue reports a
    store that did not close as a raw CloseFailed or a marked error: no
    primary is CLEANUP_FAILED/1; an error keeps its code with cleanup=failed,
    the redacted warning and retryable=False."""
    from dataclasses import replace
    from ..common import errors
    if primary is None:
        return errors.internal_error("CLEANUP_FAILED",
                                     observation=replace(errors.UNKNOWN_OBSERVATION, cleanup="failed"),
                                     warnings=(dict(CLEANUP_WARNING),))
    more = () if any(w["code"] == "CLEANUP_FAILED" for w in primary.warnings) else (dict(CLEANUP_WARNING),)
    return primary.with_observation(replace(primary.observation, cleanup="failed"), retryable=False,
                                    warnings=primary.warnings + more)


def _intake(shared, spec, parsed, flags, budget, renderer):
    """The shared keystore intake (passcode once, H-12 readonly guard) with
    the same cleanup-failure reporting as kli's legacy-route guard."""
    from ..common import errors
    from ..services.storage import CloseFailed, cleanup_failed
    try:
        return shared.keystore_inputs(spec, parsed, flags, budget, renderer)
    except CloseFailed:
        raise _cleanup_failed(None) from None
    except errors.KliError as error:
        if cleanup_failed(error):
            raise _cleanup_failed(error) from None
        raise


def _approval(confirm, renderer):
    """The effective approval of a local run, supplied by the adapter (the
    service never sees the renderer or a TTY). Human #2088 Option A (W-39,
    architect #2095): human mode without --dry-run/--confirm-token approves
    the validated intent immediately, as the legacy commands did; machine
    output needs --yes or --confirm-token (8 otherwise)."""
    from ..common import dryrun
    if confirm.dry_run:
        return "plan"
    if confirm.yes:
        return "yes"
    if confirm.confirm_token is not None:
        return "token"
    if not renderer.mode.machine:
        return "yes"
    raise dryrun.confirmation_required()


def drive(path, kind, parsed, *, flags, budget, renderer, merge, human, slots):
    """The lifecycle adapter: approval flags, keystore input (passcode once),
    the leaf merge (options file and data read once), the configuration
    selection and frozen read, then either the typed local operation or, for
    a gated mode, the human delegation record (machine: 2)."""
    from ..common import dryrun, errors, catalog
    from ..services import lifecycle, planning
    parsed = dict(parsed)
    confirm = dryrun.ConfirmFlags(dry_run=bool(parsed.get("dry_run", False)),
                                  confirm_token=parsed.get("confirm_token"),
                                  yes=bool(parsed.get("yes", False))).check()     # conflicts: usage 2 first
    shared = _shared()
    spec = catalog.describe(path)
    # the controls stay in the schema-validated input (an empty token is usage 2,
    # never an approval), then leave the merged values
    values, selector, credential, warnings = _intake(shared, spec, parsed, flags, budget, renderer)
    for control in ("dry_run", "confirm_token", "yes"):
        values.pop(control, None)
    merged = merge(values, selector)
    try:
        selection = lifecycle.select_config(name=merged.cf_name, base=merged.cf_base, head=merged.cf_head)
        snapshot = lifecycle.snapshot_config(selection, budget=budget)
    except lifecycle.ConfigRefused as refused:
        return renderer.error(config_error(refused), dry_run=confirm.dry_run)
    gated = lambda: (renderer.error(unsupported_gated(), dry_run=confirm.dry_run)
                     if (renderer.mode.machine or flags.once or confirm.dry_run or confirm.yes
                         or confirm.confirm_token is not None)
                     else delegation(path, selector, merged, snapshot, credential, slots))
    if merged.reasons or lifecycle.intent_not_local(kind, merged.intent):
        return gated()
    approval = _approval(confirm, renderer)
    request = lambda approval, token=None: lifecycle.LifecycleRequest(
        kind=kind, keystore=selector, alias=merged.alias, intent=merged.intent, config=snapshot,
        approval=approval, token=token)
    run = lambda req: shared.run_typed(lifecycle.lifecycle_operation, req, credential, path=path,
                                       templates=templates(), flags=flags, budget=budget)
    if approval == "plan":
        plan, more, error = run(request("plan"))
        warnings += more
        if error is not None:
            if error.code == "MODE_NOT_LOCAL":
                return gated()
            return renderer.error(error, dry_run=True)
        preview = planning.preview(plan)
        if renderer.mode.machine:
            return renderer.result(preview, warnings=warnings, dry_run=True)
        _human_warnings(renderer, more)
        renderer.stdout.write(dryrun.render_human(preview))
        renderer.stdout.flush()
        return errors.EXIT_DRY_RUN
    if approval == "yes":
        req = request("yes")
    else:
        req = request("token", confirm.confirm_token)
    data, more, error = run(req)
    warnings += more
    if error is not None:
        if error.code == "MODE_NOT_LOCAL":
            return gated()
        return renderer.error(error)
    if renderer.mode.machine:
        return renderer.result(data, warnings=warnings)
    _human_warnings(renderer, more)
    human(data, renderer.stdout)
    renderer.stdout.flush()
    return 0


def _human_warnings(renderer, warnings):
    for w in warnings:
        renderer.diagnostic(f"kli: warning [{w['code']}]: {w['message']}")


def human_keys(data, out, *, sequence):
    """The legacy primary lines (incept.py/rotate.py/interact.py prints)."""
    out.write(f"Prefix  {data['aid']}\n")
    if sequence:
        out.write(f"New Sequence No.  {data['sn']}\n")
    for idx, key in enumerate(data["public_keys"]):
        out.write(f"\tPublic key {idx + 1}:  {key}\n")


def _human(data, out):
    human_keys(data, out, sequence=False)
    out.write("\n")


def _merge(values, selector):
    """The legacy merge (mergeArgsWithFile) over the typed values, run once:
    the options file and --data are read here only."""
    from ..common import errors
    from ..services import lifecycle
    alias = values.get("alias")
    if not alias:
        raise errors.usage_error("MISSING_ARGUMENT", argument="--alias")
    est_only = values.get("est_only")
    if est_only is not None:
        try:
            est_only = strict_bool(est_only)
        except argparse.ArgumentTypeError:
            raise invalid("--est-only", "--est-only takes true or false") from None
    ns = argparse.Namespace(
        name=selector.name, base=selector.base, bran=None, alias=alias,
        transferable=bool(values.get("transferable", False)), wits=list(values.get("wits", [])),
        toad=to_int(values.get("toad"), "--toad"), icount=to_int(values.get("icount"), "--icount"),
        isith=values.get("isith"), ncount=to_int(values.get("ncount"), "--ncount"), nsith=values.get("nsith"),
        est_only=est_only, data=values.get("data"), delpre=values.get("delpre"),
        version=to_version(values.get("version")), file=values.get("file", ""))
    opts = mergeArgsWithFile(ns)
    reasons = []
    if values.get("endpoint"):
        reasons.append("receipt-endpoint")
    if values.get("proxy"):
        reasons.append("proxy")
    if opts.kind != Kinds.json:
        reasons.append("serialization-kind")
    version = opts.version
    if isinstance(version, (list, tuple)) and not isinstance(version, Versionage):
        version = Versionage(*version)
    try:
        intent = lifecycle.incept_intent(
            transferable=bool(opts.transferable), icount=to_int(opts.icount, "--icount"), isith=opts.isith,
            ncount=to_int(opts.ncount, "--ncount"), nsith=opts.nsith, toad=to_int(opts.toad, "--toad"),
            wits=opts.wits or [], delpre=opts.delpre, est_only=bool(opts.estOnly), data=opts.data,
            version=version_pair(version))
    except (TypeError, ValueError):
        raise invalid("--file", "the inception options are not valid") from None
    custom = "config" in values                       # B3: a supplied value, "" included
    options = dict(opts.__dict__)
    options["version"] = version_pair(version)
    legacy = {"options": options, "endpoint": bool(values.get("endpoint", False)),
              "proxy": values.get("proxy", "")}
    return Merged(alias=alias, intent=intent, reasons=reasons, cf_name=selector.name,
                  cf_base="" if custom else selector.base, cf_head=values["config"] if custom else None,
                  legacy=legacy)


def run_cli(parsed, *, flags, budget, renderer):
    return drive(PATH, "incept", parsed, flags=flags, budget=budget, renderer=renderer, merge=_merge,
                 human=_human, slots=("passcode",))


def legacy_habery(values, *, secrets, context):
    """The shared run_legacy opening (W-34:114, architect #2149): the frozen
    configuration is revalidated under the core lease (stale 5), then the
    accepted custody order of ``lifecycle.open_owned_stores``: independently
    owned closed Keeper/Baser, the real configuration file, a Habery built
    over the closed stores and owned, the same stores reopened writable, and
    one public setup. Nothing prompts; an authentication failure is 4."""
    from dataclasses import replace
    from ..common import errors
    from ..services import lifecycle
    from ..services.identifiers import KeystoreSelector
    from ...kering import AuthError
    version = values.get("version")
    try:
        snapshot = lifecycle.snapshot_from_carrier(values["configuration_snapshot"])
        lifecycle.revalidate_config(snapshot, budget=context.budget)
        paths = lifecycle.store_paths(KeystoreSelector(name=values["name"], base=values["base"]))
        hby = lifecycle.open_owned_stores(context, name=values["name"], base=values["base"], paths=paths,
                                          config=snapshot,
                                          version=Version if version is None else Versionage(*version))
    except Exception as exc:  # noqa: BLE001 - only recognized lifecycle refusals are translated
        parts = lifecycle.refusal(exc)
        if parts is None:
            raise
        code, kind, local = parts
        error = config_error(exc)
        if local != "unchanged":
            error = error.with_observation(replace(errors.UNKNOWN_OBSERVATION, cleanup="unknown"))
        raise error from None
    bran = secrets.get("passcode")
    try:
        hby.setup(bran=bran.replace("-", "") if bran else None, free=True, temp=False)
    except (AuthError, ValueError):
        raise errors.KliError("KEYSTORE_AUTH_FAILED", errors.Category.AUTH,
                              "the keystore could not be opened with the supplied passcode",
                              resource_type="keystore",
                              observation=replace(errors.UNKNOWN_OBSERVATION, cleanup="unknown")) from None
    finally:
        bran = None
    return hby


def run_legacy(values, *, secrets, context):
    """Human-only legacy binding (W-36 / P2-human-legacy-delegation): the
    unchanged InceptDoer flow over frozen values; nothing is re-merged,
    re-read or prompted."""
    from ..services import lifecycle
    options = lifecycle.thaw_json(values["options"])
    version = options.get("version")
    options["version"] = Version if version is None else Versionage(*version)
    hby = legacy_habery({**values, "version": version}, secrets=secrets, context=context)
    doer = InceptDoer(name=values["name"], base=values["base"], alias=values["alias"], bran=None,
                      endpoint=values["endpoint"], proxy=values["proxy"], hby=hby, **options)
    return [doer]
