# -*- encoding: utf-8 -*-
"""
KERI
keri.kli.commands.vc.registry.list module

``kli vc registry list`` (W-43 / P3-T2-credentials S1): the credential
registries of one keystore, read through the typed readonly service
``keri.cli.services.credentials.registry_list_operation``. The registry
store is opened readonly over the readonly Baser; no Regery, Tevery or
Parser is built and nothing is created (an absent registry store lists
nothing). Human output keeps the legacy ``name : registry : issuer`` lines;
a missing keystore is a typed error (3) instead of a message and -1.
"""
import argparse
import importlib

from hio.base import doing
from hio.help import ogler

from ....common import Parsery


logger = ogler.getLogger()

PATH = ("vc", "registry", "list")

parser = argparse.ArgumentParser(description='List credential registry names and identifiers',
                                 parents=[Parsery.keystore()])
parser.set_defaults(handler=lambda args: list_registries(args))
parser.add_argument("--verbose", "-V", help="print JSON of all current events", action="store_true")


def _glue():
    return importlib.import_module("keri.cli.commands.vc.export")


def line(item):
    return f"{item['name']} : {item['registry']} : {item['issuer']}\n"


def run_cli(parsed, *, flags, budget, renderer):
    from ....services import credentials
    glue = _glue()
    values, selector, credential, warnings = glue.intake(PATH, parsed, flags, budget, renderer)
    request = credentials.RegistryListRequest(keystore=selector, verbose=bool(values.pop("verbose", False)))
    data, more, error = glue.run_service(credentials.registry_list_operation, request, credential, PATH,
                                         flags=flags, budget=budget)
    if error is not None:
        return renderer.error(error)
    if renderer.mode.machine:
        return renderer.result(data, warnings=warnings + tuple(more))
    glue.human_warnings(renderer, more)
    renderer.stdout.write("".join(line(item) for item in data["registries"]))
    renderer.stdout.flush()
    return 0


def list_registries(args):
    """ Command line list credential registries handler

    """
    kwa = dict(args=args)
    return [doing.doify(registries, **kwa)]


def registries(tymth, tock=0.0, **opts):
    """The legacy entry for direct callers over the typed readonly path; a
    failure raises its typed error."""
    _ = (yield tock)
    import sys
    from ....services import credentials
    args = opts["args"]
    glue = _glue()
    selector, credential = glue.legacy_selector(args)
    data = glue.legacy_run(credentials.registry_list_operation,
                           credentials.RegistryListRequest(keystore=selector), credential, PATH)
    sys.stdout.write("".join(line(item) for item in data["registries"]))
