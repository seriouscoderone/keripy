# -*- encoding: utf-8 -*-
"""
KERI
keri.kli.commands.contacts module

``kli contacts replace`` (W-46 / P3-T2-ops Part B): replace the contact
information of a known identifier (--prefix, with accepted key state) with
only the given alias, through the typed service
``keri.cli.services.contacts.contact_change_operation``. Replace is not
merge: every other field is dropped. A previous record that does not verify
is discarded, not repaired, and disclosed; an absent one is created. The
change is the public Organizer.replace under the accepted W-29 custody.

Approval (human #2088 A): human mode replaces immediately, as before;
machine output needs --yes or --confirm-token (8); --dry-run previews (10).
"""
import argparse
import importlib

from hio.base import doing
from hio.help import ogler

from ...common import Parsery


logger = ogler.getLogger()

PATH = ("contacts", "replace")

# Could be expanded to provide arbitrary data if desired
parser = argparse.ArgumentParser(description='Replace contact information for identifier prefix with alias information', 
                                 parents=[Parsery.keystore()])
parser.set_defaults(handler=lambda args: handler(args))
parser.add_argument('--prefix', '-o', help='identifier prefix to replace contact information for', required=True)
parser.add_argument('--alias', '-a', help='human readable alias for the contact', required=True)
parser.add_argument('--dry-run', dest='dry_run', action='store_true',
                    help='preview the change and print its confirmation token; change nothing')
parser.add_argument('--confirm-token', dest='confirm_token', default=None,
                    help='approve the change previewed with --dry-run')
parser.add_argument('--yes', action='store_true', help='approve the change without a preview')


def _get():
    return importlib.import_module("keri.cli.commands.contacts.get")


def run_cli(parsed, *, flags, budget, renderer):
    return _get().run_change("replace", PATH, parsed, flags=flags, budget=budget, renderer=renderer)


def handler(args):
    kwa = dict(args=args)
    return [doing.doify(replace, **kwa)]


def replace(tymth, tock=0.0, **opts):
    """ Command line handler for replacing contact information (typed path) """
    _ = (yield tock)
    _get().legacy_change("replace", PATH, opts["args"], yes=True)
