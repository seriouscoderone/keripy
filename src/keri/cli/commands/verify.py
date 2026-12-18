# -*- encoding: utf-8 -*-
"""
keri.kli.commands module

``kli verify`` (W-24 / P2-T1-mutations): each indexed signature is checked
on its own against the CURRENT keys of ``--prefix`` through the readonly
typed service ``keri.cli.services.lifecycle.verify_operation`` (advisor
W-24/Q1 A-Q1). This is not historical-state or threshold verification. An
invalid signature is verification/9.

This module also holds the keystore adapter glue shared by the W-24
keystore leaves (below).
"""
import argparse

from hio.base import doing

from ..common import Parsery

PATH = ("verify",)

parser = argparse.ArgumentParser(description='Verify signature(s) on arbitrary data', 
                                 parents=[Parsery.keystore()])
parser.set_defaults(handler=lambda args: handler(args))
parser.add_argument("--prefix", help="Identifier prefix of the signer", required=True)
parser.add_argument('--text', '-t', help='Original signed text or file (starts with "@")', required=True)
parser.add_argument('--signature', '-s', default=[], help='list of signatures to verify (can appear multiple times)',
                    action="append", required=True)

_LEAF_TEMPLATES = {
    "SIGNATURE_MALFORMED": ("a --signature value is not an indexed signature", "pass the signatures kli sign printed"),
    "SIGNATURE_INDEX_INVALID": ("a signature index is beyond the current keys of the signer",
                                "check the signer prefix and the signature"),
    "PREFIX_NOT_FOUND": ("the signer prefix has no accepted key state in this keystore",
                         "resolve the signer's OOBI first"),
    "SIGNATURE_INVALID": ("a signature does not verify against the signer's current keys",
                          "check the data and the signatures; signatures by superseded keys do not verify"),
}


def run_cli(parsed, *, flags, budget, renderer):
    """Resolve input, verify once, render once."""
    from ..common import catalog
    from ..services import lifecycle
    spec = catalog.describe(PATH)
    values, selector, credential, warnings = keystore_inputs(spec, parsed, flags, budget, renderer)
    payload = read_payload(values["text"])
    signatures = values["signature"]
    request = lifecycle.VerifyRequest(keystore=selector, prefix=values["prefix"], payload=payload,
                                      signatures=tuple(signatures))
    data, more, error = run_typed(lifecycle.verify_operation, request, credential, path=PATH,
                                  templates={**KEYSTORE_TEMPLATES, **_LEAF_TEMPLATES}, flags=flags, budget=budget)
    warnings += more
    if error is not None:
        return renderer.error(error)
    if renderer.mode.machine:
        return renderer.result(data, warnings=warnings)
    _human(data, renderer.stdout)
    renderer.stdout.flush()
    return 0


def _human(data, out):
    """The legacy lines (verify.py:66-67)."""
    for result in data["signatures"]:
        out.write("Signature {} is valid.\n".format(result["index"] + 1))


# ---------------------------------------------------------------------------
# Keystore adapter glue shared by the W-24 keystore leaves (verify, sign,
# oobi generate, oobi clean). It is the W-23 leaf glue (aid.py/_inputs,
# _run) parameterized by path and fixed wording; W-24 owns no common/ file.
# ---------------------------------------------------------------------------

KEYSTORE_TEMPLATES = {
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
    'ALIAS_REQUIRED': ('the keystore has several identifiers; choose one',
                       'pass --alias (run kli list to see the local aliases)'),
    'NO_IDENTIFIERS': ('the keystore has no identifiers',
                       'run kli incept first'),
}

PROMPT_ATTEMPTS = 3      # legacy setupHby: three attempts in total, all on one budget


class Prompted:
    """A credential collected at the terminal: only these are re-prompted
    after an authentication failure (W-25/A5); a selected source never is."""
    __slots__ = ("credential",)

    def __init__(self, credential):
        self.credential = credential


def keystore_inputs(spec, parsed, flags, budget, renderer):
    """W-23 _inputs: explicit values merged once by key presence with each
    parameter's environment fallback, schema validation of the public
    values, then the passcode slot through the accepted source resolver
    and the readonly H-12 applicability check, with the public bounded
    prompt only for human, interactive, unselected-source invocations
    (W-25/A5). Returns (values, selector, credential|Prompted|None, warnings)."""
    import os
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
    selector = keystore_selector(values)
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
        return values, selector, Prompted(Credential(prompt_passcode(budget=budget))), warnings
    return values, selector, (Credential(passcode) if passcode is not None else None), warnings


def keystore_selector(values):
    from ..common import errors
    from ..services.identifiers import KeystoreSelector
    try:
        return KeystoreSelector(name=values["name"], base=values.get("base", ""))
    except ValueError:
        raise errors.usage_error("INVALID_ARGUMENT", argument="--name") from None


def run_typed(builder, request, credential, *, path, templates, flags=None, budget=None):
    """W-23 _run: execute under the original budget (a fresh operation per
    prompted attempt; nothing is held between attempts), finalize once,
    then apply this command's fixed wording to a recognized code."""
    from ..common import catalog, errors
    from ..common.runtime import installation_lock_root
    from ..services import runtime
    from ..services.types import RunPolicy
    from ...app.keeping import Keeper
    policy = RunPolicy() if flags is None else RunPolicy(timeout_s=flags.timeout, lock_timeout_s=flags.lock_timeout,
                                                         once=flags.once)
    prompted = isinstance(credential, Prompted)
    holder = credential if prompted else None
    if prompted:
        credential = credential.credential
    attempts = 1
    while True:
        operation = builder(request, credential=credential, lock_root=installation_lock_root(Keeper))
        outcome = runtime.execute(operation, policy=policy, budget=budget)
        data, warnings, error = errors.finalize_outcome(outcome, public_flags=catalog.public_flags(path))
        if not (prompted and attempts < PROMPT_ATTEMPTS and error is not None
                and error.code == "KEYSTORE_AUTH_FAILED"):
            break
        from ..common.existing import prompt_passcode
        from ..services.identifiers import Credential
        credential = Credential(prompt_passcode(budget=budget))
        holder.credential = credential   # a later operation of this invocation reuses the accepted entry
        attempts += 1
    if error is not None and error.code in templates:
        message, suggestion = templates[error.code]
        error = error.with_observation(error.observation, message=message, suggested_action=suggestion)
    return data, tuple(warnings), error


def read_payload(text, *, argument="--text"):
    """The exact bytes legacy sign/verify used (sign.py:49-56): ``@path``
    read once in text mode (universal newlines, UTF-8) then UTF-8 encoded,
    otherwise the argument text itself. Bounded (MAX_PAYLOAD_BYTES); a
    missing file is not found (3); an unreadable one, a directory, invalid
    UTF-8 or an oversize payload is a usage error naming the flag. No path
    or content is ever echoed."""
    from ..common import errors
    from ..services.lifecycle import MAX_PAYLOAD_BYTES
    if not text.startswith("@"):
        data = text.encode("utf-8")
    else:
        try:
            with open(text[1:], "r", encoding="utf-8", newline=None) as f:
                chars = f.read(MAX_PAYLOAD_BYTES + 1)
        except FileNotFoundError:
            raise errors.KliError("INPUT_FILE_NOT_FOUND", errors.Category.NOT_FOUND,
                                  "the input file does not exist", argument=argument, resource_type="file",
                                  suggested_action="check the @path given to " + argument) from None
        except (OSError, UnicodeDecodeError):
            raise errors.usage_error("INVALID_ARGUMENT", argument=argument, resource_type="file",
                                     message="the input file cannot be read as UTF-8 text") from None
        data = chars.encode("utf-8")
    if len(data) > MAX_PAYLOAD_BYTES:
        raise errors.usage_error("INVALID_ARGUMENT", argument=argument,
                                 message="the input is larger than 16 MiB")
    return data


def handler(args):
    """
    Verify signatures on arbitrary data

    Parameters:
        args(Namespace): arguments object from command line
    """
    kwa = dict(args=args)
    return [doing.doify(verify, **kwa)]


def verify(tymth, tock=0.0, **opts):
    """Legacy doer: the same typed verification; a failure raises its typed error."""
    import sys
    from ..services import lifecycle
    from ..services.identifiers import Credential
    _ = (yield tock)
    args = opts["args"]
    selector = keystore_selector({"name": args.name, "base": args.base or ""})
    credential = Credential(args.bran) if args.bran else None
    request = lifecycle.VerifyRequest(keystore=selector, prefix=args.prefix, payload=read_payload(args.text),
                                      signatures=tuple(args.signature))
    data, _, error = run_typed(lifecycle.verify_operation, request, credential, path=PATH,
                               templates={**KEYSTORE_TEMPLATES, **_LEAF_TEMPLATES})
    if error is not None:
        raise error
    _human(data, sys.stdout)
