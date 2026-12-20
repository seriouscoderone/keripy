# -*- encoding: utf-8 -*-
"""
KERI
keri.kli.commands.contacts.rename module

``kli contacts rename`` (W-46 / P3-T2-ops Part B): set the alias of one
contact, selected by --aid or exact --old-alias, keeping its other fields,
through the typed service ``keri.cli.services.contacts.contact_change_operation``.
The selected signed record must verify; the change is the public
Organizer.set under the accepted W-29 custody (owned stores, one public
Habery setup with an existing usable signator), whose several writes are
reported, not retried, if they stop part way.

Approval (human #2088 A): human mode renames immediately, as before;
machine output needs --yes or --confirm-token (8); --dry-run previews (10).
"""
import argparse
import importlib

from hio.base import doing
from hio.help import ogler

from ...common import Parsery


logger = ogler.getLogger()

PATH = ("contacts", "rename")

parser = argparse.ArgumentParser(description='Rename a contact alias', parents=[Parsery.keystore()])
parser.set_defaults(handler=lambda args: handler(args),
                    transferable=True)
parser.add_argument('--aid', '-a', help='contact AID prefix', required=False, default=None)
parser.add_argument('--old-alias', dest='old_alias', help='current alias to lookup', required=False, default=None)
parser.add_argument('--alias', help='new alias to set', required=True)
parser.add_argument('--dry-run', dest='dry_run', action='store_true',
                    help='preview the change and print its confirmation token; change nothing')
parser.add_argument('--confirm-token', dest='confirm_token', default=None,
                    help='approve the change previewed with --dry-run')
parser.add_argument('--yes', action='store_true', help='approve the change without a preview')


def _get():
    return importlib.import_module("keri.cli.commands.contacts.get")


def run_cli(parsed, *, flags, budget, renderer):
    return _get().run_change("rename", PATH, parsed, flags=flags, budget=budget, renderer=renderer)


def handler(args):
    kwa = dict(args=args)
    return [doing.doify(rename, **kwa)]


def rename(tymth, tock=0.0, **opts):
    """ Command line handler for renaming a contact alias (typed path) """
    _ = (yield tock)
    _get().legacy_change("rename", PATH, opts["args"], yes=True)
