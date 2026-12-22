# -*- encoding: utf-8 -*-
"""
keri.kli.commands module

``kli init`` (W-60; W-58 D-INIT-FRESH-PATH, W-18, ADR-012 Set S, B2, B5):
create or open a keystore, its database and its credential store.

Main dispatch runs ``run_cli`` from the ``init.spec.json`` sidecar. Every
mode goes through the one typed service
``keri.cli.services.lifecycle.init_operation``: one shared preselection of
the Keeper, Baser and Reger targets (mixed roots: 2 before any creation),
exact-target creation (``reopen(exact="fresh"|"existing")``, no fallback, no
remake), the W-18 credential decision before any writable open, claims on
ks/db/reg and the selected configuration file, one ``Habery.setup``, a
completion check of the hidden Signator and the Regery, then the selected
OOBI and well-known goals judged by their own records (B5).

- A plain human invocation (no --dry-run/--confirm-token/--yes/--once, human
  output) runs at once, in every mode, as the legacy script did.
- A public local persistent init (default or 2.0 version, random signing
  keys, no salt/seed, no configured or pending network work) also has the
  typed ADR-004 route: --dry-run previews (10), --confirm-token or --yes
  approves; machine output without either is 8.
- A temporary keystore, explicit version 1.0, --salt, --seed (H-10) or
  configured/pending OOBI work is human-only: with machine output or any
  control it is UNSUPPORTED_CAPABILITY (2) before any effect.

B2: ``--temp``/``-t`` takes exactly one explicit true or false (any letter
case, default false); false is a persistent keystore.
"""
import argparse
import getpass
import importlib

from hio.base import doing
from hio.help import ogler

from ..common import Parsery, parseVersion

from ...app import (Habery, Configer, Oobiery,
                    Authenticator, Result, Algos)

from ...kering import ConfigurationError
from ...vdr import Regery


logger = ogler.getLogger()

PATH = ("init",)


def strict_bool(text):
    """B2 (human #1397 P2-D1, the incept B1 rule): an explicit true or false
    in any letter case; no other spelling, and no bare flag."""
    if isinstance(text, str) and text.lower() in ("true", "false"):
        return text.lower() == "true"
    raise argparse.ArgumentTypeError("expected true or false")


def handler(args):
    """
    Launch KERI database initialization

    Parameters:
        args(Namespace): arguments object from command line
    """
    if getattr(args, "dry_run", False) or getattr(args, "confirm_token", None) is not None \
            or getattr(args, "yes", False):
        from ..common import errors
        raise errors.usage_error("UNSUPPORTED_CAPABILITY", argument="--dry-run",
                                 message="preview and approval run through kli, not this handler")
    init = InitDoer(args)
    return [init]


parser = argparse.ArgumentParser(description='Create a database and keystore',
                                 parents=[Parsery.keystore()])
parser.set_defaults(handler=handler)

# Parameters for basic structure of database
parser.add_argument('--temp', '-t', type=strict_bool, default=False, metavar="{true,false}",
                    help='create a temporary keystore, used for testing (true or false)')
parser.add_argument('--salt', '-s', help='qualified base64 salt for creating key pairs', required=False)
parser.add_argument("--config-dir", "-c", dest="configDir", help="directory override for configuration data")
parser.add_argument('--config-file',
                    dest="configFile",
                    action='store',
                    default=None,
                    help="configuration filename override")

parser.add_argument('--nopasscode', help='create an unencrypted keystore', action='store_true')
parser.add_argument('--aeid', '-a', help='qualified base64 of non-transferable identifier prefix for authentication '
                                         'and encryption of secrets in keystore', default=None)
parser.add_argument('--seed', '-e', help='qualified base64 private-signing key (seed) for the aeid from which the '
                                         'private decryption key may be derived', default=None)
parser.add_argument('--version', default=None, required=False, type=parseVersion,
                    help='KERI protocol version for initialization-time parsing, such as 1.0 or 2.0')
parser.add_argument('--dry-run', dest='dry_run', action='store_true',
                    help='preview the initialization and print its confirmation token; change nothing')
parser.add_argument('--confirm-token', dest='confirm_token', default=None,
                    help='approve the initialization previewed with --dry-run')
parser.add_argument('--yes', action='store_true', help='approve the initialization without a preview')


class InitDoer(doing.DoDoer):
    """The direct-handler flow (tests/cli/test_kli_commands.py), unchanged
    except that a failed OOBI is reported from its record's state (B5)."""

    def __init__(self, args, **kwa):
        self.args = args
        super(InitDoer, self).__init__(doers=[doing.doify(self.initialize)])

    def initialize(self, tymth, tock=0.0, **kwa):

        # enter context
        self.wind(tymth)
        self.tock = tock
        _ = (yield self.tock)

        args = self.args
        name = args.name
        if name is None or name == "":
            raise ConfigurationError("Name is required and can not be empty")

        base = args.base
        temp = args.temp
        bran = args.bran
        configFile = args.configFile
        configDir = args.configDir
        version = args.version

        if not args.nopasscode and not bran and args.seed is None:
            print("Creating encrypted keystore, please enter your 21 character passcode:")
            while True:
                bran = getpass.getpass("Passcode: ")
                retry = getpass.getpass("Re-enter passcode: ")

                if bran != retry:
                    print("Passcodes do not match, try again.")
                else:
                    break

        kwa = dict()
        kwa["salt"] = args.salt
        kwa["bran"] = bran
        kwa["aeid"] = args.aeid
        kwa["seed"] = args.seed
        if version is not None:
            kwa["version"] = version
        if args.salt is None:
            kwa["algo"] = Algos.randy

        cf = None
        if configFile is not None:
            cf = Configer(name=configFile,
                          base="",
                          headDirPath=configDir,
                          temp=False,
                          reopen=True,
                          clear=False)

        hby = Habery(name=name, base=base, temp=temp, cf=cf, **kwa)
        rgy = Regery(hby=hby, name=name, base=base, temp=temp)

        print("KERI Keystore created at:", hby.ks.path)
        print("KERI Database created at:", hby.db.path)
        print("KERI Credential Store created at:", rgy.reger.path)
        if hby.mgr.aeid:
            print("\taeid:", hby.mgr.aeid)

        oc = hby.db.oobis.cnt()
        if oc:
            print(f"\nLoading {oc} OOBIs...")

            obi = Oobiery(hby=hby, version=version)
            self.extend(obi.doers)

            while oc > hby.db.roobi.cnt():
                yield 0.25

            for (oobi,), obr in hby.db.roobi.getTopItemIter():
                if obr.state in (Result.resolved,):
                    print(oobi, "succeeded")
                if obr.state in (Result.failed,):
                    print(oobi, "failed")

            self.remove(obi.doers)

        wc = [oobi for (oobi,), _ in hby.db.woobi.getTopItemIter()]
        if len(wc) > 0:
            print(f"\nAuthenticating Well-Knowns...")
            authn = Authenticator(hby=hby)
            self.extend(authn.doers)

            while True:
                cap = []
                for (_,), wk in hby.db.wkas.getTopItemIter(keys=b''):
                    cap.append(wk.url)

                if set(wc) & set(cap) == set(wc):
                    break

                yield 0.5

            self.remove(authn.doers)

        hby.close()


# ---------------------------------------------------------------------------
# W-60 typed route (run_cli). The service never parses argv, prompts, prints
# or controls the exit; this adapter resolves every input once.
# ---------------------------------------------------------------------------

INIT_TEMPLATES = {
    "STORE_ROOTS_MIXED": ("the keystore, database and credential store would be in different store roots; "
                          "nothing was created", "make one store root usable for all three stores"),
    "STORE_TARGET_UNSUPPORTED": ("a store target is unsafe or unsupported (a link, wrong kind, permissions or "
                                 "version); nothing was repaired", "inspect the store location"),
    "STORE_TARGET_MISSING": ("the store root directory does not exist; nothing was created",
                             "create the store root directory first"),
    "STORE_TARGET_CONFLICT": ("a store target already exists, changed or disappeared during initialization; "
                              "nothing was retried", "inspect the store location before retrying"),
    "KEYSTORE_INCOMPLETE": ("the existing keystore, database or credential store is incomplete; nothing was "
                            "repaired", "inspect the stores with the previous kli"),
    "STATE_INVALID": ("the existing keystore state is damaged; nothing was repaired",
                      "inspect the stores with the previous kli"),
    "SIGNATOR_INVALID": ("the existing keystore's data-at-rest signer is missing or damaged; nothing was repaired",
                         "inspect the stores with the previous kli"),
    "PASSPHRASE_NOT_APPLICABLE": ("a credential was supplied but the existing keystore is not encrypted; nothing "
                                  "was changed", "drop the passcode, seed or aeid (and KLI_KEYSTORE_PASSCODE)"),
    "INPUT_REQUIRED": ("the keystore is encrypted; a passcode is required",
                       "pass --passcode-file PATH or --passcode-fd N, or set KLI_KEYSTORE_PASSCODE"),
    "KEYSTORE_AUTH_FAILED": ("the supplied credential does not authenticate the keystore's aeid; nothing was "
                             "initialized", "check the passcode, --seed and --aeid"),
    "STALE_CONFIRMATION": ("the stores or the configuration changed since they were checked; nothing was "
                           "initialized", "preview again with --dry-run"),
    "READONLY_CLOSE_FAILED": ("a store did not close cleanly after checking; nothing was initialized",
                              "inspect the stores before retrying"),
    "INIT_REJECTED": ("the keystore could not be initialized; stores may have been created",
                      "inspect the stores before retrying"),
    "INIT_NOT_VERIFIED": ("the initialized keystore could not be verified; stores were created",
                          "inspect the stores before retrying"),
    "OOBI_RESOLUTION_FAILED": ("a selected OOBI did not resolve; the stores were initialized",
                               "check the configured OOBIs, then resolve them with kli oobi resolve"),
    "WELL_KNOWN_AUTH_FAILED": ("a selected well-known authentication failed; the stores were initialized",
                               "check the configured well-known OOBIs"),
    "CONFIG_UNSUPPORTED": ("the configuration file cannot be used: it is inaccessible, not a regular file, too "
                           "large or has an unsupported extension; nothing was changed",
                           "check the configuration file's location, permissions and extension"),
    "CONFIG_INVALID": ("the configuration file is not valid; nothing was changed", "fix the configuration file"),
    "CONFIG_SECRET_FORBIDDEN": ("configuration files may not carry secrets; nothing was changed",
                                "remove the secret from the configuration file"),
}

PASSCODE_PROMPT_ATTEMPTS = 3


def _errors():
    from ..common import errors
    return errors


def invalid(argument, message):
    return _errors().usage_error("INVALID_ARGUMENT", argument=argument, message=message)


def refusal_error(refused):
    """A lifecycle refusal raised before the operation runs (selection,
    readonly classification, configuration): its fixed public template."""
    errors = _errors()
    from ..services import lifecycle
    code = refused.code
    if code == "OPERATION_TIMEOUT":
        return errors.timeout_error()
    if code == "INTERRUPTED":
        return errors.interrupted_error()
    message, suggestion = INIT_TEMPLATES.get(code, (None, None))
    category = errors.KIND_TO_CATEGORY[lifecycle.FAILURE_KINDS[code]]
    details = getattr(refused, "details", {})
    return errors.KliError(code, category, message or errors.public_message(code),
                           argument=details.get("argument"), resource_type=details.get("resource_type") or "keystore",
                           suggested_action=suggestion)


def unsupported_gated():
    return _errors().usage_error(
        "UNSUPPORTED_CAPABILITY", resource_type="command",
        message="this init mode (temporary keystore, protocol 1.0, --salt, --seed, or configured or pending "
                "OOBIs) runs only in human mode without --dry-run, --confirm-token, --yes or --once")


def _read_hidden(prompt, budget):
    """One bounded no-echo terminal line (the prompt_passcode transport with
    its own prompt text): framed, never logged."""
    import threading
    from ..common import existing
    from ..common.secrets import map_secret_error
    from ..services import secrets as ssecrets
    from ..services.runtime import interrupting_observer
    errors = _errors()
    if budget.cancel.requested:
        raise errors.interrupted_error()
    if budget.expired():
        raise errors.timeout_error("SECRET_READ_TIMEOUT")
    if threading.current_thread() is not threading.main_thread() or not existing._stdin_is_tty():
        raise errors.KliError("INPUT_REQUIRED", errors.Category.INPUT_REQUIRED,
                              "a passcode is required and no bounded terminal prompt is available here",
                              argument="--passcode")
    with interrupting_observer(budget.cancel):
        try:
            raw = existing._read_secret_bytes(prompt, budget.deadline, cancel=budget.cancel)
        except (KeyboardInterrupt, existing._Cancelled):
            raise errors.interrupted_error() from None
        except TimeoutError:
            raise errors.timeout_error("SECRET_READ_TIMEOUT") from None
    if budget.cancel.requested:
        raise errors.interrupted_error()
    if budget.expired():
        raise errors.timeout_error("SECRET_READ_TIMEOUT")
    if raw is None or raw in (b"", b"\n", b"\r\n"):
        raise errors.KliError("INPUT_REQUIRED", errors.Category.INPUT_REQUIRED,
                              "an encrypted keystore needs a passcode", argument="--passcode")
    try:
        return ssecrets.frame_scalar(raw[:ssecrets.MAX_SECRET_BYTES + 1])
    except ssecrets.SecretSourceError as err:
        raise map_secret_error(err, argument="--passcode") from None


def prompt_new_passcode(budget, renderer):
    """The legacy double entry (init.py:83-92), bounded: hidden, on the one
    budget, at most three attempts, prompts and notices on stderr."""
    renderer.diagnostic("Creating encrypted keystore, please enter your 21 character passcode:")
    for _ in range(PASSCODE_PROMPT_ATTEMPTS):
        first = _read_hidden("Passcode: ", budget)
        second = _read_hidden("Re-enter passcode: ", budget)
        if first == second:
            return first
        renderer.diagnostic("Passcodes do not match, try again.")
    raise invalid("--passcode", "the passcode entries did not match")


def check_new_passcode(passcode, *, temp):
    """A passcode that will derive a fresh keystore's seed: at least 21
    characters, no hyphen among the first 21 (ADR-003: other commands strip
    hyphens before deriving, so such a keystore could not be reopened) and
    derivable by the library. Never reflects the value."""
    from ..services import lifecycle
    if len(passcode) < 21:
        raise invalid("--passcode", "a new keystore passcode needs at least 21 characters")
    if "-" in passcode[:21]:
        raise invalid("--passcode", "a new keystore passcode may not contain a hyphen in its first 21 characters")
    if lifecycle.init_passcode_signer(passcode, temp=temp) is None:
        raise invalid("--passcode", "the passcode cannot derive a keystore key")


def check_material(*, salt, seed, aeid):
    """Complete CESR values (ADR-003): a salt, a private signing seed and a
    public aeid that Manager can use; usage 2 naming the flag, never the
    value."""
    from ...core.signing import Encrypter, Salter, Signer
    if salt is not None:
        try:
            if Salter(qb64=salt).qb64 != salt:
                raise ValueError
        except Exception:  # noqa: BLE001 - fixed refusal, no material or library text
            raise invalid("--salt", "the salt must be one complete qualified base64 salt") from None
    if seed is not None:
        try:
            if Signer(qb64=seed, transferable=False).qb64 != seed:
                raise ValueError
        except Exception:  # noqa: BLE001 - fixed refusal, no material or library text
            raise invalid("--seed", "the seed must be one complete qualified base64 signing seed") from None
    if aeid is not None:
        try:
            Encrypter(verkey=aeid)
        except Exception:  # noqa: BLE001 - fixed refusal
            raise invalid("--aeid", "the aeid must be one complete qualified base64 public key") from None


def _fail(renderer, error, confirm):
    """A refusal; a preview run's envelope keeps meta.dry_run."""
    return renderer.error(error, dry_run=True) if confirm.dry_run else renderer.error(error)


def _approval(confirm, renderer):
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


def _config(values, selector, temp, budget):
    """Exactly one Configer (W-58): without --config-file the keystore's own
    name/base at the default head (--config-dir alone has no effect; a
    temporary keystore then uses a unique temporary file); with it that one
    component, base "" and --config-dir as supplied, "" included."""
    from ..services import lifecycle
    from ..services.storage import _component
    if "config_file" in values:
        name = values["config_file"]
        try:
            _component(name, "config file", required=True)
        except ValueError:
            raise invalid("--config-file", "the configuration file must be one file name") from None
        base, head = "", values.get("config_dir")
    elif temp:
        return None
    else:
        name, base, head = selector.name, selector.base, None
    selection = lifecycle.select_config(name=name, base=base, head=head)
    return lifecycle.snapshot_config(selection, budget=budget)


def run_cli(parsed, *, flags, budget, renderer):
    import os
    from ..common import catalog, dryrun, secrets
    from ..services import lifecycle, planning
    from ..services.secrets import SecretBundle
    verify = importlib.import_module("keri.cli.commands.verify")     # the shared keystore adapter glue
    errors = _errors()
    values = dict(parsed)
    confirm = dryrun.ConfirmFlags(dry_run=bool(values.get("dry_run", False)),
                                  confirm_token=values.get("confirm_token"),
                                  yes=bool(values.get("yes", False))).check()     # conflicts: usage 2 first
    spec = catalog.describe(PATH)
    for p in spec["parameters"]:
        if p["name"] not in values and not p["secret"]:
            for env_name in p["env"]:
                if env_name in os.environ:
                    values[p["name"]] = os.environ[env_name]
                    break
    passcode_arg = values.pop("passcode", None)
    salt = values.pop("salt", None)
    seed = values.pop("seed", None)
    if "name" not in values:
        raise errors.usage_error("MISSING_ARGUMENT", argument="--name")
    catalog.validate_input(spec, values)          # an empty token is usage 2, never an approval
    for control in ("dry_run", "confirm_token", "yes"):
        values.pop(control, None)
    # W-17 G15 (A23/A23b): only the passcode slot is wired; another selected source is refused, never discarded
    for flag in flags.secret_flags:
        if secrets.RUNTIME_SLOT_FLAGS[flag][0] != "passcode":
            raise errors.usage_error("UNSUPPORTED_CAPABILITY", argument="--" + flag,
                                     message="this secret source is not delivered to this command in this release")
    for slot in ("salt", "seed"):
        env_name = secrets.SLOTS[slot]["env"]
        if env_name in os.environ:
            raise errors.usage_error("UNSUPPORTED_CAPABILITY", argument=env_name,
                                     message="this secret source is not delivered to this command in this release")
    selector = verify.keystore_selector(values)
    renderer.keystore = selector.name
    temp = strict_bool(values["temp"]) if "temp" in values else False      # B2, before selection and KDF
    version = values.get("version")
    version = None if version is None else parseVersion(version)
    nopasscode = bool(values.get("nopasscode", False))
    aeid = values.get("aeid") or None
    slot = {"bran": passcode_arg}
    slot.update(secrets.runtime_slot_values(flags.secret_flags))
    passcode, warnings = secrets.resolve_slot("passcode", slot, env=os.environ, budget=budget)
    warnings = tuple(dict(w) for w in warnings)
    if not renderer.mode.machine:
        for w in warnings:
            renderer.diagnostic(f"kli: warning [{w['code']}]: {w['message']}")
        warnings = ()
    # W-17 G16 / W-18 + P2-D2: contradictory credential selections, before any prompt, store or HIO
    if nopasscode and passcode is not None:
        raise invalid("--nopasscode", "--nopasscode conflicts with a selected passcode source")
    if seed is not None and aeid is None:
        raise invalid("--seed", "--seed requires an explicit --aeid")
    if nopasscode and (seed is not None or aeid is not None):
        raise invalid("--nopasscode", "--nopasscode conflicts with --aeid/--seed (an encrypted store)")
    if seed is not None and passcode is not None:
        raise invalid("--seed", "--seed conflicts with a passcode from any source")
    check_material(salt=salt, seed=seed, aeid=aeid)

    try:
        config = _config(values, selector, temp, budget)
        targets = None if temp else lifecycle.select_init_stores(selector.name, selector.base)
    except lifecycle._Refused as refused:
        return _fail(renderer, refusal_error(refused), confirm)

    reasons = []
    if temp:
        reasons.append("temporary")
    if version is not None and (version.major, version.minor) == (1, 0):
        reasons.append("protocol-v1")
    if salt is not None:
        reasons.append("salt")
    if seed is not None:
        reasons.append("seed")
    if config is not None and config.effects()[0]:
        reasons.append("configuration-oobis")
    controlled = (renderer.mode.machine or flags.once or confirm.dry_run or confirm.yes
                  or confirm.confirm_token is not None)
    if controlled and reasons:
        return _fail(renderer, unsupported_gated(), confirm)
    approval = _approval(confirm, renderer) if controlled else "yes"
    encryption = "none" if nopasscode else ("seed" if seed is not None else "passcode")

    if encryption == "passcode" and passcode is None:
        try:
            state = "absent" if temp else lifecycle.classify_init_marker(targets)
        except lifecycle._Refused as refused:
            return _fail(renderer, refusal_error(refused), confirm)
        if state in ("absent", "encrypted"):
            if renderer.mode.machine or flags.non_interactive or not secrets.stdin_is_tty():
                raise errors.KliError("INPUT_REQUIRED", errors.Category.INPUT_REQUIRED,
                                      "an encrypted keystore needs a passcode and this invocation is not interactive",
                                      argument="--passcode",
                                      suggested_action="pass --passcode-file PATH or --passcode-fd N, set "
                                                       "KLI_KEYSTORE_PASSCODE, or use --nopasscode")
            passcode = prompt_new_passcode(budget, renderer)
    if passcode is not None and (temp or targets.fresh):
        check_new_passcode(passcode, temp=temp)

    credential = SecretBundle(passcode=passcode, seed=seed, salt=salt)
    passcode = seed = salt = None
    try:
        request = lifecycle.InitRequest(
            keystore=selector, temp=temp, targets=targets, config=config, encryption=encryption, aeid=aeid,
            salted=credential.get("salt") is not None, version=None if version is None else (version.major,
                                                                                             version.minor),
            typed=controlled, approval=approval,
            token=confirm.confirm_token if approval == "token" else None)
        data, more, error = verify.run_typed(lifecycle.init_operation, request, credential, path=PATH,
                                             templates=INIT_TEMPLATES, flags=flags, budget=budget)
    finally:
        credential.clear()
    warnings += more
    if error is not None:
        if error.code == "MODE_NOT_LOCAL":
            return _fail(renderer, unsupported_gated(), confirm)
        return _fail(renderer, error, confirm)
    if approval == "plan":
        preview = planning.preview(data)
        if renderer.mode.machine:
            return renderer.result(preview, warnings=warnings, dry_run=True)
        renderer.stdout.write(dryrun.render_human(preview))
        renderer.stdout.flush()
        return errors.EXIT_DRY_RUN
    paths = data.pop("paths")
    if renderer.mode.machine:
        return renderer.result(data, warnings=warnings)
    for w in more:
        renderer.diagnostic(f"kli: warning [{w['code']}]: {w['message']}")
    human(data, paths, renderer.stdout)
    renderer.stdout.flush()
    return 0


def human(data, paths, out):
    """The legacy store lines (init.py:113-116); OOBI and well-known goals by
    ordinal (B5: no URL is printed). The aeid line is not printed: an aeid
    derived from a passcode is not exported (W-58)."""
    out.write(f"KERI Keystore created at: {paths['ks']}\n")
    out.write(f"KERI Database created at: {paths['db']}\n")
    out.write(f"KERI Credential Store created at: {paths['reg']}\n")
    if data["resolved"]:
        out.write(f"\nLoading {data['resolved']} OOBIs...\n")
        for i in range(1, data["resolved"] + 1):
            out.write(f"OOBI {i} succeeded\n")
    if data["authenticated"]:
        out.write("\nAuthenticating Well-Knowns...\n")
        for i in range(1, data["authenticated"] + 1):
            out.write(f"well-known {i} succeeded\n")
