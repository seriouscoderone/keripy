# -*- encoding: utf-8 -*-
"""
KERI
keri.kli.commands module

``kli notifications mark`` (W-42 / P3-T2-ops): mark one notice (--rid) or
every stored notice (--all, the complete selection) as read through the
typed service ``keri.cli.services.operations.notice_change_operation``.
Every selected notice is verified before anything changes; an already read
notice is reported, not rewritten. Marking re-signs the notice, so the
signator must already exist: the Habery is set up through the accepted W-29
custody and never creates a signator, manager globals or repairs a store.
A keystore whose setup would start other work (configuration OOBIs, pending
OOBI queues) is not supported (2).

Approval as for ``kli notifications rem`` (shared ``run_change``).
"""
import argparse
import importlib

from hio.base import doing
from hio.help import ogler

from ...common import Parsery


logger = ogler.getLogger()

PATH = ("notifications", "mark")

parser = argparse.ArgumentParser(description='Display notifications for an identifier',
                                 parents=[Parsery.keystore()])
parser.set_defaults(handler=lambda args: handler(args))
parser.add_argument('--alias', '-a', help='human readable alias for the new identifier prefix', default=None)
parser.add_argument("--rid", '-r', help='notification SAID to mark as read', default=None)
parser.add_argument("--all", help="mark all notifications as read", action="store_true")
parser.add_argument('--dry-run', dest='dry_run', action='store_true',
                    help='preview the change and print its confirmation token; change nothing')
parser.add_argument('--confirm-token', dest='confirm_token', default=None,
                    help='approve the change previewed with --dry-run')
parser.add_argument('--yes', action='store_true', help='approve the change without a preview')


def _rem():
    return importlib.import_module("keri.cli.commands.notifications.rem")


def run_cli(parsed, *, flags, budget, renderer):
    return _rem().run_change("mark", PATH, parsed, flags=flags, budget=budget, renderer=renderer)


def handler(args):
    """
    Mark notifications as read (legacy entry for direct callers).

    Parameters:
        args(Namespace): arguments object from command line
    """
    markDoer = MarkDoer(name=args.name, base=args.base, alias=args.alias, bran=args.bran, rid=args.rid,
                        all=args.all, yes=getattr(args, "yes", False),
                        confirm_token=getattr(args, "confirm_token", None), dry_run=getattr(args, "dry_run", False))
    return [markDoer]


class MarkDoer(doing.DoDoer):
    """Legacy doer over the typed, verify-before-mark path."""

    def __init__(self, name, base, alias, bran, rid, all, yes=False, confirm_token=None, dry_run=False):
        self.kwargs = dict(name=name, base=base, bran=bran, rid=rid, every=bool(all), yes=yes,
                           confirm_token=confirm_token, dry_run=dry_run)
        self.alias = alias
        super(MarkDoer, self).__init__(doers=[doing.doify(self.markDo)])

    def markDo(self, tymth, tock=0.0, **kwa):
        self.wind(tymth)
        self.tock = tock
        _ = (yield self.tock)
        _rem().legacy_change("mark", PATH, **self.kwargs)
        return True
