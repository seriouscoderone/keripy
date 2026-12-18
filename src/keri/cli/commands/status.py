# -*- encoding: utf-8 -*-
"""
KERI
keri.kli.commands.status module

``kli status`` (W-23 / P2-T1-reads): the accepted public state of one local
identifier, read through the typed readonly service
``keri.cli.services.identifiers.status_operation``. ``run_cli`` is the
upgraded adapter (machine and human); ``handler`` keeps the legacy
``handler(args) -> doers`` entry for direct callers and renders the same
human layout from the same typed result.
"""
import argparse
import json
import os

from hio.base import doing

from ..common import Parsery

PATH = ("status",)

parser = argparse.ArgumentParser(description='View status of a local AID',
                                 parents=[Parsery.keystore()])
parser.set_defaults(handler=lambda args: handler(args))
parser.add_argument('--alias', '-a', help='human readable alias for the new identifier prefix', default=None)
parser.add_argument("--verbose", "-V", help="print JSON of all current events", action="store_true")


# ---------------------------------------------------------------------------
# Upgraded adapter
# ---------------------------------------------------------------------------

def run_cli(parsed, *, flags, budget, renderer):
    """Resolve input, run the typed read once, render once."""
    from ..common import catalog
    from ..services import identifiers
    spec = catalog.describe(PATH)
    values, selector, credential, warnings = _inputs(spec, parsed, flags, budget, renderer)
    request = identifiers.StatusRequest(keystore=selector, alias=values.get("alias"),
                                        verbose=bool(values.get("verbose", False)))
    data, more, error = _run(identifiers.status_operation, request, credential, flags=flags, budget=budget)
    warnings += more
    if error is not None:
        return renderer.error(error)
    if renderer.mode.machine:
        return renderer.result(data, warnings=warnings)
    _human(data, renderer.stdout)
    return 0


# Fixed public wording for the failure codes this command can expose
# (architect W-25/A2): code -> (message, suggested action). No runtime
# value is ever interpolated.
_TEMPLATES = {
    'KEYSTORE_NOT_FOUND': ('the keystore does not exist',
                              'run kli init first or check --name/--base'),
    'KEYSTORE_UNREADABLE': ('the keystore could not be read without writing; nothing was repaired',
                               'inspect the keystore with the previous kli'),
    'PASSPHRASE_NOT_APPLICABLE': ('a passcode was supplied but the keystore is not encrypted',
                                     'unset KLI_KEYSTORE_PASSCODE or drop --passcode/--passcode-file/--passcode-fd'),
    'INPUT_REQUIRED': ('the keystore is encrypted; a passcode is required',
                          'pass --passcode-file PATH or --passcode-fd N, or set KLI_KEYSTORE_PASSCODE'),
    'KEYSTORE_AUTH_FAILED': ('the keystore could not be opened with the supplied passcode',
                                'check the passcode source'),
    'STATE_INVALID': ('the stored identifier state is inconsistent; nothing was repaired',
                         'inspect the keystore with the previous kli'),
    'ALIAS_NOT_FOUND': ('no local identifier has that alias',
                           'run kli list to see the local aliases'),
    'ALIAS_REQUIRED': ('more than one local identifier exists; an alias is required',
                          'pass --alias ALIAS (kli list shows the local aliases)'),
    'NO_IDENTIFIERS': ('the keystore has no local identifiers',
                          'run kli incept first'),
    'UNSUPPORTED_RECORD': ("this identifier's record kind is not supported by this command",
                              'run kli list to see the record kind'),
    'HISTORY_INCOMPLETE': ('the stored event history is incomplete; nothing was repaired',
                              'inspect the keystore with the previous kli'),
}

def _inputs(spec, parsed, flags, budget, renderer):
    """Explicit values merged once by key presence with each parameter's
    environment fallback (applied at execution only), schema validation of
    the public values, then the passcode slot through the accepted source
    resolver and the readonly H-12 applicability check. When no source is
    selected, output is human and --non-interactive is absent, an encrypted
    keystore's passcode is collected with the public bounded prompt on the
    original budget (W-25/A5; it refuses with input-required without a
    terminal); otherwise a missing required passcode is input-required."""
    from ..common import catalog, errors, secrets
    values = dict(parsed)
    for p in spec["parameters"]:
        if p["name"] not in values and not p["secret"]:
            for env_name in p["env"]:
                if env_name in os.environ:
                    values[p["name"]] = os.environ[env_name]
                    break
    passcode_arg = values.pop("passcode", None)
    if "name" not in values:
        raise errors.usage_error("MISSING_ARGUMENT", argument="--name")
    catalog.validate_input(spec, values)
    for flag in flags.secret_flags:
        if secrets.RUNTIME_SLOT_FLAGS[flag][0] != "passcode":
            raise errors.usage_error("UNSUPPORTED_CAPABILITY", argument="--" + flag,
                                     message="this secret source is not delivered to this command in this release")
    selector = _selector(values)
    renderer.keystore = selector.name
    slot = {"bran": passcode_arg}
    slot.update(secrets.runtime_slot_values(flags.secret_flags))
    passcode, warnings = secrets.resolve_slot("passcode", slot, env=os.environ, budget=budget)
    warnings = tuple(dict(w) for w in warnings)
    if not renderer.mode.machine:
        for w in warnings:
            renderer.diagnostic(f"kli: warning [{w['code']}]: {w['message']}")
        warnings = ()
    permitted = passcode is None and not renderer.mode.machine and not flags.non_interactive
    aeid = secrets.guard_passcode_applicability(selector.name, selector.base,
                                                passcode_selected=passcode is not None, interactive=permitted)
    from ..services.identifiers import Credential
    if passcode is None and aeid:
        from ..common.existing import prompt_passcode
        return values, selector, _Prompted(Credential(prompt_passcode(budget=budget))), warnings
    return values, selector, (Credential(passcode) if passcode is not None else None), warnings


class _Prompted:
    """A credential collected at the terminal: only these are re-prompted
    after an authentication failure (W-25/A5); a selected source never is."""
    __slots__ = ("credential",)

    def __init__(self, credential):
        self.credential = credential


_PROMPT_ATTEMPTS = 3      # legacy setupHby: three attempts in total, all on one budget


def _selector(values):
    from ..common import errors
    from ..services.identifiers import KeystoreSelector
    try:
        return KeystoreSelector(name=values["name"], base=values.get("base", ""))
    except ValueError:
        raise errors.usage_error("INVALID_ARGUMENT", argument="--name") from None


def _run(builder, request, credential, *, flags=None, budget=None):
    """Execute the typed operation under the original budget, finalize once
    after cleanup, then give a recognized domain failure this command's
    fixed wording (architect W-25/A2); code, category, observation and
    warnings are kept, and unknown codes keep the central fallback."""
    from ..common import catalog, errors
    from ..common.runtime import installation_lock_root
    from ..services import runtime
    from ..services.types import RunPolicy
    from ...app.keeping import Keeper
    policy = RunPolicy() if flags is None else RunPolicy(timeout_s=flags.timeout, lock_timeout_s=flags.lock_timeout,
                                                         once=flags.once)
    prompted = isinstance(credential, _Prompted)
    if prompted:
        credential = credential.credential
    attempts = 1
    while True:
        # each attempt is a fresh operation; execute() has closed every store
        # and released the lease before it returns, so nothing is held while
        # the next passcode is read (W-25/A5)
        operation = builder(request, credential=credential, lock_root=installation_lock_root(Keeper))
        outcome = runtime.execute(operation, policy=policy, budget=budget)
        data, warnings, error = errors.finalize_outcome(outcome, public_flags=catalog.public_flags(PATH))
        if not (prompted and attempts < _PROMPT_ATTEMPTS and error is not None
                and error.code == "KEYSTORE_AUTH_FAILED"):
            break
        from ..common.existing import prompt_passcode
        from ..services.identifiers import Credential
        credential = Credential(prompt_passcode(budget=budget))
        attempts += 1
    if error is not None and error.code in _TEMPLATES:
        message, suggestion = _TEMPLATES[error.code]
        error = error.with_observation(error.observation, message=message, suggested_action=suggestion)
    return data, tuple(warnings), error


# ---------------------------------------------------------------------------
# Human rendering (the printIdentifier layout, common/displaying.py)
# ---------------------------------------------------------------------------

def _human(data, out):
    from ..common.terming import Colors, Symbols
    write = out.write
    if data["accepted"]:
        write(f"Alias: \t{data['alias']}\n")
        write(f"Identifier: {data['prefix']}\n")
        write(f"Seq No:\t{data['sn']}\n")
        if data["delegated"]:
            write("Delegated Identifier\n")
            write(f"    Delegator:  {data['delegator']} ")
            if data["delegation_anchored"]:
                write(f"{Colors.OKGREEN}{Symbols.CHECKMARK} Anchored{Colors.ENDC}\n")
            else:
                write(f"{Colors.FAIL}{Symbols.FAILED} Not Anchored{Colors.ENDC}\n")
            write("\n")
        if data["group"] is not None:
            write("Group Identifier\n")
            write(f"    Local Identifier:  {data['group']['member']} ")
            write(f"{Colors.OKGREEN}{Symbols.CHECKMARK} Fully Signed{Colors.ENDC}\n")
        write("\nWitnesses:\n")
        write(f"Count:\t\t{len(data['witnesses'])}\n")
        write(f"Receipts:\t{data['receipts']}\n")
        write(f"Threshold:\t{data['threshold']}\n")
        write("\nPublic Keys:\t\n")
        for idx, key in enumerate(data["public_keys"]):
            write(f"\t{idx + 1}. {key}\n")
        write("\n")
    else:
        write(f"Identifier: {data['prefix']}\n")
        write("Seq No:\t0\n")
        if data["group"] is not None:
            write("Group Identifier\n")
            write(f"    Local Identifier:  {data['group']['member']} ")
            write(f"{Colors.FAIL}{Symbols.FAILED} Not Anchored{Colors.ENDC}\n")
        write("\n")
    if "history" in data:
        write("\nWitnesses:\t\n")
        for idx, wit in enumerate(data["witnesses"]):
            write(f"\t{idx + 1}. {wit}\n")
        write("\n")
        for sad in data["history"]:
            write(json.dumps(sad, indent=1)[:10000] + "\n")
            write("\n")
    out.flush()


# ---------------------------------------------------------------------------
# Legacy direct-caller entry
# ---------------------------------------------------------------------------

def handler(args):
    kwa = dict(args=args)
    return [doing.doify(status, **kwa)]


def status(tymth, tock=0.0, **opts):
    """Legacy doer: the same typed read and human layout; a failure raises
    its typed error instead of printing and returning silently (B8)."""
    import sys
    _ = (yield tock)
    args = opts["args"]
    from ..services import identifiers
    selector = _selector({"name": args.name, "base": args.base or ""})
    credential = identifiers.Credential(args.bran) if args.bran else None
    request = identifiers.StatusRequest(keystore=selector, alias=args.alias, verbose=bool(args.verbose))
    data, _, error = _run(identifiers.status_operation, request, credential)
    if error is not None:
        raise error
    _human(data, sys.stdout)
