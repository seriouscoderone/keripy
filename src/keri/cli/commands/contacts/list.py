# -*- encoding: utf-8 -*-
"""
KERI
keri.kli.commands.contacts module

``kli contacts list`` (W-46 / P3-T2-ops Part B): every contact the field
index discovers, projected from its verified signed record with its
challenges and well-known authentications, through the typed readonly
service ``keri.cli.services.contacts.contact_list_operation``. A contact
whose signed record is missing or does not verify is listed by AID only
with ``verified`` false (architect #2561); index values are never shown.
"""
import argparse
import importlib

from hio.base import doing
from hio.help import ogler

from ...common import Parsery


logger = ogler.getLogger()

PATH = ("contacts", "list")

parser = argparse.ArgumentParser(description='List existing contacts',
                                 parents=[Parsery.keystore()])
parser.set_defaults(handler=lambda args: handler(args))


def _get():
    return importlib.import_module("keri.cli.commands.contacts.get")


def render(data, write):
    """The legacy layout: one indented JSON object per contact."""
    for item in data["contacts"]:
        write(_get().contact_json(item) + "\n")


def run_cli(parsed, *, flags, budget, renderer):
    from ...services import contacts
    g = _get()
    values, selector, credential, warnings = g.intake(PATH, parsed, flags, budget, renderer)
    data, more, error = g.run_read(contacts.contact_list_operation, contacts.ContactListRequest(keystore=selector),
                                   credential, PATH, flags=flags, budget=budget)
    if error is not None:
        return renderer.error(error)
    if renderer.mode.machine:
        return renderer.result(data, warnings=warnings + tuple(more))
    g.human_warnings(renderer, more)
    render(data, renderer.stdout.write)
    renderer.stdout.flush()
    return 0


def handler(args):
    kwa = dict(args=args)
    return [doing.doify(list, **kwa)]


def list(tymth, tock=0.0, **opts):
    """ Command line list handler (typed readonly path) """
    import sys
    from ...services import contacts
    _ = (yield tock)
    g = _get()
    selector, credential = g.legacy_selector(opts["args"])
    data = g.legacy_read(contacts.contact_list_operation, contacts.ContactListRequest(keystore=selector),
                         credential, PATH)
    render(data, sys.stdout.write)
