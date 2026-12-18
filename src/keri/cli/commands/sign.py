# -*- encoding: utf-8 -*-
"""
KERI
keri.kli.commands module

``kli sign`` (W-24 / P2-T1-mutations): indexed signatures of arbitrary data
by the current keys of a local identifier, through the readonly typed
service ``keri.cli.services.lifecycle.sign_operation`` (advisor W-24/Q1
B-Q1): no writable open, no KEL event, no payload echo. Group and external
identifiers are refused as unsupported. ``--dry-run`` is refused before any
input is read (H-10: a private-payload preview has no approved design).
"""
import argparse
import importlib

from hio.base import doing

from ..common import Parsery

PATH = ("sign",)

parser = argparse.ArgumentParser(description='Sign an arbitrary string',
                                 parents=[Parsery.keystore()])
parser.set_defaults(handler=lambda args: handler(args))
parser.add_argument('--alias', '-a', help='human readable alias for the new identifier prefix', required=True)
parser.add_argument('--text', '-t', help='Text or file (starts with "@") to sign', required=True)
parser.add_argument('--dry-run', dest='dry_run', action='store_true',
                    help='not supported: signing arbitrary data has no zero-effect preview (always refused)')

_LEAF_TEMPLATES = {
    "SIGNING_UNSUPPORTED": ("this identifier cannot sign locally (group or external identifier)",
                            "sign with a single-controller local identifier"),
    "SIGNING_KEY_MISSING": ("a current signing key is missing from the keystore; nothing was repaired",
                            "inspect the keystore with the previous kli"),
}


def _shared():
    return importlib.import_module("keri.cli.commands.verify")


def _templates():
    return {**_shared().KEYSTORE_TEMPLATES, **_LEAF_TEMPLATES}


def run_cli(parsed, *, flags, budget, renderer):
    """Refuse a preview first, then resolve input, sign once, render once."""
    from ..common import catalog, dryrun
    from ..services import lifecycle
    if parsed.get("dry_run"):
        return renderer.error(dryrun.preview_unsupported())
    shared = _shared()
    spec = catalog.describe(PATH)
    values, selector, credential, warnings = shared.keystore_inputs(spec, parsed, flags, budget, renderer)
    payload = shared.read_payload(values["text"])
    request = lifecycle.SignRequest(keystore=selector, alias=values["alias"], payload=payload)
    data, more, error = shared.run_typed(lifecycle.sign_operation, request, credential, path=PATH,
                                         templates=_templates(), flags=flags, budget=budget)
    warnings += more
    if error is not None:
        return renderer.error(error)
    if renderer.mode.machine:
        return renderer.result(data, warnings=warnings)
    _human(data, renderer.stdout)
    renderer.stdout.flush()
    return 0


def _human(data, out):
    """The legacy lines (sign.py:59-60)."""
    for idx, sig in enumerate(data["signatures"]):
        out.write("{}. {}\n".format(idx + 1, sig))


def handler(args):
    """
    Sign arbitrary data

    Parameters:
        args(Namespace): arguments object from command line
    """
    kwa = dict(args=args)
    return [doing.doify(sign, **kwa)]


def sign(tymth, tock=0.0, **opts):
    """Legacy doer: the same typed signing; a failure raises its typed error."""
    import sys
    from ..common import dryrun
    from ..services import lifecycle
    from ..services.identifiers import Credential
    _ = (yield tock)
    args = opts["args"]
    if getattr(args, "dry_run", False):
        raise dryrun.preview_unsupported()
    shared = _shared()
    selector = shared.keystore_selector({"name": args.name, "base": args.base or ""})
    credential = Credential(args.bran) if args.bran else None
    request = lifecycle.SignRequest(keystore=selector, alias=args.alias, payload=shared.read_payload(args.text))
    data, _, error = shared.run_typed(lifecycle.sign_operation, request, credential, path=PATH,
                                      templates=_templates())
    if error is not None:
        raise error
    _human(data, sys.stdout)
