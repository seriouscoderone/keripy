# -*- encoding: utf-8 -*-
"""
KERI
keri.kli.commands.list module

``kli list`` (W-23 / P2-T1-reads): the local identifiers of a keystore in a
deterministic (record-key) order, read through the common admission gateway
(``keri.cli.gateway``, capability ``identifiers.list``; W-150) and its typed
readonly service ``keri.cli.services.identifiers.list_operation``. ``--verbose`` adds each
identifier's current accepted event (B7; explicitly none when there is no
accepted event). ``--limit``/``--cursor`` bound the listing and ``--fields``
projects each row (the prefix is always kept); without them the output is
the complete legacy listing.
"""
import argparse
import json
import os

from hio.base import doing

from ..common import Parsery

PATH = ("list",)

parser = argparse.ArgumentParser(description='List existing identifiers',
                                 parents=[Parsery.keystore()])
parser.set_defaults(handler=lambda args: list_identifiers(args))
parser.add_argument("--verbose", "-V", help="print JSON of all current events", action="store_true")
parser.add_argument("--limit", help="return at most N identifiers (N >= 1); default: all", default=None)
parser.add_argument("--cursor", help="continue after the position a previous page returned", default=None)
parser.add_argument("--fields", default=None,
                    help="comma-separated fields to keep: alias,prefix,kind,namespace,accepted,current_event "
                         "(prefix is always kept)")


def run_cli(parsed, *, flags, budget, renderer):
    """Resolve input, run the typed read once, render once."""
    from ..common import catalog
    spec = catalog.describe(PATH)
    values, selector, credential, warnings = _inputs(spec, parsed, flags, budget, renderer)
    request = _request(values, selector)
    data, more, error = _run(request, credential, flags=flags, budget=budget)
    warnings += more
    if error is not None:
        return renderer.error(error)
    page = {"truncated": data["truncated"], "next_cursor": data["next_cursor"]}
    if renderer.mode.value == "ndjson":
        for item in data["identifiers"]:
            renderer.item(item)
        return renderer.result({"count": len(data["identifiers"])}, warnings=warnings, **page)
    if renderer.mode.machine:
        return renderer.result({"identifiers": data["identifiers"]}, warnings=warnings, **page)
    _human(data["identifiers"], request.verbose, renderer.stdout)
    if data["truncated"]:
        renderer.diagnostic(f"kli: more identifiers remain; continue with --cursor {data['next_cursor']}")
    return 0


def _request(values, selector):
    """Typed request; a malformed bound or projection is a usage error."""
    from ..common import errors
    from ..services import identifiers
    fields = None
    if "fields" in values:
        fields = tuple(values["fields"].split(","))
    limit = int(values["limit"]) if "limit" in values else None      # schema-checked digits
    try:
        return identifiers.ListRequest(keystore=selector, verbose=bool(values.get("verbose", False)),
                                       limit=limit, cursor=values.get("cursor"), fields=fields)
    except ValueError:
        raise errors.usage_error("INVALID_ARGUMENT", argument="--fields" if fields is not None else "--limit") from None


def _human(items, verbose, out):
    """Legacy line per identifier; --verbose adds its current event JSON."""
    for item in items:
        if "alias" in item and "prefix" in item:
            out.write(f"{item['alias']} ({item['prefix']})\n")
        else:
            out.write(" ".join(str(item[k]) for k in item) + "\n")
        if "current_event" in item:
            if item["current_event"] is None:
                out.write("\tno accepted event\n")
            else:
                out.write(json.dumps(item["current_event"], indent=1) + "\n")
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
    'INVALID_CURSOR': ('the cursor is not a valid position for this listing',
                          'restart the listing without --cursor'),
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


def _run(request, credential, *, flags=None, budget=None):
    """Hand each attempt to the common admission gateway (ADR-015, W-150)
    under the original budget, finalize once after cleanup, then give a
    recognized domain failure this command's fixed wording (architect
    W-25/A2); code, category, observation and warnings are kept, and
    unknown codes keep the central fallback. The legacy doer supplies no
    budget, so one is begun here exactly as the runner would begin it."""
    from .. import gateway
    from ..common import catalog, errors
    from ..services import runtime
    from ..services.types import RunPolicy
    policy = RunPolicy() if flags is None else RunPolicy(timeout_s=flags.timeout, lock_timeout_s=flags.lock_timeout,
                                                         once=flags.once)
    if budget is None:
        budget = runtime.begin_budget(policy)
    prompted = isinstance(credential, _Prompted)
    if prompted:
        credential = credential.credential
    attempts = 1
    while True:
        # each attempt is a fresh gateway sample; the runner has closed every
        # store and released the lease before it returns, so nothing is held
        # while the next passcode is read (W-25/A5)
        outcome = gateway.invoke(version=gateway.VERSION, capability=gateway.LIST, request=request,
                                 credential=credential, policy=policy, budget=budget)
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

def list_identifiers(args):
    """ Command line list handler

    """
    kwa = dict(args=args)
    return [doing.doify(ids, **kwa)]


def ids(tymth, tock=0.0, **opts):
    """Legacy doer: the same typed read and layout (B7 --verbose honoured)."""
    import sys
    _ = (yield tock)
    args = opts["args"]
    from ..common import catalog
    from ..services import identifiers
    credential = identifiers.Credential(args.bran) if args.bran else None
    values = {"name": args.name, "base": args.base or "", "verbose": bool(args.verbose)}
    values.update({k: getattr(args, k) for k in ("limit", "cursor", "fields") if getattr(args, k, None) is not None})
    catalog.validate_input(catalog.describe(PATH), values)
    request = _request(values, _selector(values))
    data, _, error = _run(request, credential)
    if error is not None:
        raise error
    _human(data["identifiers"], request.verbose, sys.stdout)
    if data["truncated"]:
        sys.stderr.write(f"kli: more identifiers remain; continue with --cursor {data['next_cursor']}\n")
