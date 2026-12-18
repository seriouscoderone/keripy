# -*- encoding: utf-8 -*-
"""
KERI
keri.kli.commands.version module

``kli version`` (W-23 / P2-T1-reads): the package version, and with a
selected keystore its database version, through the typed service
``keri.cli.services.identifiers.version_operation``. Package-only output
opens nothing; a selected keystore is opened readonly. Machine success is
written only after every requested observation succeeded.
"""
import argparse
import os

from hio.base import doing

from ..common import Parsery

PATH = ("version",)

parser = argparse.ArgumentParser(description='Print version of KLI', parents=[Parsery.keystore(required=False)])
parser.set_defaults(handler=lambda args: handler(args))


def run_cli(parsed, *, flags, budget, renderer):
    """Resolve input, run the typed read once, render once."""
    from ..common import catalog
    from ..services import identifiers
    spec = catalog.describe(PATH)
    selected = _selected(spec, parsed)
    credential, warnings = None, ()
    keystore = None
    if selected:
        if not renderer.mode.machine:
            # legacy order: the library line is printed before the keystore is
            # resolved or opened, so it also precedes any keystore failure
            renderer.stdout.write(f"Library version: {identifiers.library_version()}\n")
            renderer.stdout.flush()
        _, keystore, credential, warnings = _inputs(spec, parsed, flags, budget, renderer)
    else:
        catalog.validate_input(spec, {})
        _no_unrequested_secrets(flags, parsed)
    request = identifiers.VersionRequest(keystore=keystore)
    data, more, error = _run(identifiers.version_operation, request, credential, flags=flags, budget=budget)
    warnings += more
    if error is not None:
        return renderer.error(error)
    if renderer.mode.machine:
        return renderer.result(data, warnings=warnings)
    _human(data, renderer.stdout, library=keystore is None)
    return 0


def _selected(spec, parsed):
    """A keystore is selected by --name or the non-empty KLI_KEYSTORE_NAME,
    resolved here at execution, never in discovery."""
    return "name" in parsed or "KLI_KEYSTORE_NAME" in os.environ


def _no_unrequested_secrets(flags, parsed):
    """Without a selected keystore a passcode or base has nothing to apply to."""
    from ..common import errors
    if parsed.get("passcode") is not None or flags.secret_flags:
        raise errors.usage_error("INVALID_ARGUMENT", argument="--passcode",
                                 message="a passcode applies only with a selected keystore (--name)")
    if parsed.get("base"):
        raise errors.usage_error("INVALID_ARGUMENT", argument="--base",
                                 message="--base applies only with a selected keystore (--name)")


def _human(data, out, *, library=True):
    if library:
        out.write(f"Library version: {data['library']}\n")
    if data["database"] is not None:
        out.write(f"Database version: {data['database']}\n")
    out.flush()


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
# Legacy direct-caller entry
# ---------------------------------------------------------------------------

def handler(args):
    kwa = dict(args=args)
    return [doing.doify(version, **kwa)]


def version(tymth, tock=0.0, **opts):
    """ Command line version handler
    """
    import sys
    _ = (yield tock)
    args = opts["args"]
    from ..services import identifiers
    if args.name is not None:
        sys.stdout.write(f"Library version: {identifiers.library_version()}\n")
    keystore = _selector({"name": args.name, "base": args.base or ""}) if args.name is not None else None
    credential = identifiers.Credential(args.bran) if args.bran and keystore is not None else None
    data, _, error = _run(identifiers.version_operation, identifiers.VersionRequest(keystore=keystore), credential)
    if error is not None:
        raise error
    _human(data, sys.stdout, library=keystore is None)
