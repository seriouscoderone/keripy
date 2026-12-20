# -*- encoding: utf-8 -*-
"""
KERI
keri.kli.commands.contacts.delete module

``kli contacts delete`` (W-46 / P3-T2-ops Part B): delete one contact,
selected by --aid or exact --alias, through the typed service
``keri.cli.services.contacts.contact_change_operation``. The contact's
signed record must verify (a tampered contact is refused and kept); the
removal is the public Organizer.rem on a Baser-only writable open, and the
contact's stored image is kept and disclosed. A failure part way is
reported, never retried.

Approval: on a terminal the legacy question is asked (bounded y/N; a decline
is 8); --yes/-y or --confirm-token approve; --dry-run previews (10); machine
output or --non-interactive without an approval is 8. Nothing prompts outside that bounded question.
"""
import argparse
import importlib

from hio.base import doing
from hio.help import ogler

from ...common import Parsery


logger = ogler.getLogger()

PATH = ("contacts", "delete")

parser = argparse.ArgumentParser(description='Delete a contact', parents=[Parsery.keystore()])
parser.set_defaults(handler=lambda args: handler(args),
                    transferable=True)
parser.add_argument('--aid', '-a', help='contact AID prefix', required=False, default=None)
parser.add_argument('--alias', help='contact alias to lookup', required=False, default=None)
parser.add_argument('--yes', '-y', help='skip confirmation', action='store_true', default=False)
parser.add_argument('--dry-run', dest='dry_run', action='store_true',
                    help='preview the change and print its confirmation token; change nothing')
parser.add_argument('--confirm-token', dest='confirm_token', default=None,
                    help='approve the change previewed with --dry-run')


def _get():
    return importlib.import_module("keri.cli.commands.contacts.get")


def run_cli(parsed, *, flags, budget, renderer):
    return _get().run_change("delete", PATH, parsed, flags=flags, budget=budget, renderer=renderer)


def handler(args):
    kwa = dict(args=args)
    return [doing.doify(delete, **kwa)]


def delete(tymth, tock=0.0, **opts):
    """ Command line handler for deleting a contact (typed path; --yes required, no prompt) """
    _ = (yield tock)
    args = opts["args"]
    _get().legacy_change("delete", PATH, args, yes=bool(getattr(args, "yes", False)))
