# -*- encoding: utf-8 -*-
"""
keri.kli.commands.oobi module

``kli oobi generate`` (W-24 / P2-T1-mutations): role OOBIs of one local
identifier, formatted from stored endpoints by the readonly typed service
``keri.cli.services.lifecycle.oobi_generate_operation``. No network, no
writable open. The legacy URL choice is kept (HTTPS when both rows exist,
F-25). The legacy interactive alias pick (raw input()) is not offered: one
identifier is selected automatically, several need --alias (W-25/A1).
"""
import argparse
import importlib

from hio.base import doing

from ...common import Parsery

PATH = ("oobi", "generate")

parser = argparse.ArgumentParser(description='Generate and print role OOBIs for the AID of the provide alias.',
                                 parents=[Parsery.keystore()])
parser.set_defaults(handler=lambda args: handler(args))
parser.add_argument('--alias', '-a', help='human readable alias for the new identifier prefix', default=None)
parser.add_argument("--role", "-r", help="role of oobis to generate", required=True)

_LEAF_TEMPLATES = {
    "NO_WITNESSES": ("the identifier has no witnesses", "choose another role or identifier"),
    "ENDPOINT_NOT_FOUND": ("a witness has no http or https endpoint", "resolve the witness OOBI first"),
    "ENDPOINT_INVALID": ("a stored endpoint has an unsupported scheme", "re-add the endpoint with http or https"),
}


def _shared():
    return importlib.import_module("keri.cli.commands.verify")


def _templates():
    return {**_shared().KEYSTORE_TEMPLATES, **_LEAF_TEMPLATES}


def run_cli(parsed, *, flags, budget, renderer):
    """Resolve input, run the typed read once, render once."""
    from ...common import catalog
    from ...services import lifecycle
    shared = _shared()
    spec = catalog.describe(PATH)
    values, selector, credential, warnings = shared.keystore_inputs(spec, parsed, flags, budget, renderer)
    request = lifecycle.OobiGenerateRequest(keystore=selector, alias=values.get("alias"), role=values["role"])
    data, more, error = shared.run_typed(lifecycle.oobi_generate_operation, request, credential, path=PATH,
                                         templates=_templates(), flags=flags, budget=budget)
    warnings += more
    if error is not None:
        return renderer.error(error)
    if not data["complete"]:
        warnings += ({"code": "ENDPOINT_MISSING",
                      "message": "an endpoint without an http or https location was reached; "
                                 "OOBIs after it were not generated"},)
    if renderer.mode.machine:
        return renderer.result(data, warnings=warnings)
    _human(data, renderer.stdout)
    renderer.stdout.flush()
    return 0


def _human(data, out):
    """The legacy lines (oobi/generate.py:54-87), including its messages."""
    for oobi in data["oobis"]:
        out.write(f"{oobi['url']}\n")
    if not data["complete"]:
        kind = "controller" if data["role"] == "controller" else "mailbox"
        out.write(f"{data['alias']} identifier {data['prefix']} does not have any {kind} endpoints\n")


def handler(args):
    """ command line method for generating oobies
    Parameters:
        args(Namespace): parse args namespace object
    """
    kwa = dict(args=args)
    return [doing.doify(generate, **kwa)]


def generate(tymth, tock=0.0, **opts):
    """Legacy doer: the same typed read; a failure raises its typed error."""
    import sys
    from ...common import errors
    from ...services import lifecycle
    _ = (yield tock)
    args = opts["args"]
    shared = _shared()
    from ...services.identifiers import Credential
    credential = Credential(args.bran) if args.bran else None
    selector = shared.keystore_selector({"name": args.name, "base": args.base or ""})
    try:
        request = lifecycle.OobiGenerateRequest(keystore=selector, alias=args.alias, role=args.role)
    except ValueError:
        raise errors.usage_error("INVALID_ARGUMENT", argument="--role") from None
    data, _, error = shared.run_typed(lifecycle.oobi_generate_operation, request, credential, path=PATH,
                                      templates=_templates())
    if error is not None:
        raise error
    _human(data, sys.stdout)
