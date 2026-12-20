# -*- encoding: utf-8 -*-
"""
KERI
keri.kli.commands.contacts.find module

``kli contacts find`` (W-46 / P3-T2-ops Part B): contacts whose --field
(default alias) matches --value as the legacy case-insensitive ``.*value.*``
regular expression, through the typed readonly service
``keri.cli.services.contacts.contact_find_operation``. The match is decided
on the verified signed value; a contact whose index value matches but whose
record does not verify is listed by AID only. An invalid pattern is a usage
error (2).
"""
import argparse
import importlib
import json

from hio.base import doing
from hio.help import ogler

from ...common import Parsery


logger = ogler.getLogger()

PATH = ("contacts", "find")

parser = argparse.ArgumentParser(description='Find contacts by field value', parents=[Parsery.keystore()])
parser.set_defaults(handler=lambda args: handler(args),
                    transferable=True)
parser.add_argument('--field', '-f', help='field name to search (default: alias)', default='alias')
parser.add_argument('--value', '-v', help='value or regex pattern to match', required=True)


def _get():
    return importlib.import_module("keri.cli.commands.contacts.get")


def request(selector, values):
    from ...services import contacts
    g = _get()
    field = values.pop("field", None) or "alias"
    value = g.required(values, "value", "--value")
    return contacts.ContactFindRequest(keystore=selector, field=field, value=value)


def render(data, req, write):
    """The legacy layout: a not-found line, or one indented JSON list."""
    g = _get()
    if not data["contacts"]:
        write(f"No contacts found matching {req.field}='{req.value}'\n")
        return
    items = [json.loads(g.contact_json(item)) for item in data["contacts"]]
    write(json.dumps(items, indent=2) + "\n")


def run_cli(parsed, *, flags, budget, renderer):
    from ...services import contacts
    g = _get()
    values, selector, credential, warnings = g.intake(PATH, parsed, flags, budget, renderer)
    req = request(selector, values)
    data, more, error = g.run_read(contacts.contact_find_operation, req, credential, PATH, flags=flags, budget=budget)
    if error is not None:
        return renderer.error(error)
    if renderer.mode.machine:
        return renderer.result(data, warnings=warnings + tuple(more))
    g.human_warnings(renderer, more)
    render(data, req, renderer.stdout.write)
    renderer.stdout.flush()
    return 0


def handler(args):
    kwa = dict(args=args)
    return [doing.doify(find, **kwa)]


def find(tymth, tock=0.0, **opts):
    """ Command line handler for finding contacts by field value (typed readonly path) """
    import sys
    from ...services import contacts
    _ = (yield tock)
    args = opts["args"]
    g = _get()
    selector, credential = g.legacy_selector(args)
    req = request(selector, {"field": args.field, "value": args.value})
    data = g.legacy_read(contacts.contact_find_operation, req, credential, PATH)
    render(data, req, sys.stdout.write)
