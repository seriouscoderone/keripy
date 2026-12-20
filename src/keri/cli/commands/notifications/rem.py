# -*- encoding: utf-8 -*-
"""
KERI
keri.kli.commands module

``kli notifications rem`` (W-42 / P3-T2-ops, human #2366 P3-D4=A): remove
one notice (--rid) or every stored notice (--all, the complete selection,
not the first page) through the typed service
``keri.cli.services.operations.notice_change_operation``. Every selected
notice is verified against the signator's accepted key state before any
removal, under the exclusive lease; a notice that does not verify is never
removed. Removal uses the public Noter.rem on an independently owned notice
store; no Habery, Signator, Keeper write or Configer is involved.

Approval: --rid on its own removes immediately in human mode (the legacy
behaviour); --all shows the plan and asks the legacy question on a terminal
(bounded y/N prompt, a decline is 8). --dry-run previews (10);
--confirm-token or --yes approve; machine mode needs one of them (8).

``run_change`` is shared with ``kli notifications mark``.
"""
import argparse
import importlib

from hio.base import doing
from hio.help import ogler

from ...common import Parsery


logger = ogler.getLogger()

PATH = ("notifications", "rem")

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

QUESTION = "Are you sure you want to continue? [y|N]: "
ALL_TEXT = {"remove": "\nThis command will remove all notifications\n\n",
            "mark": "\nThis command will mark all notifications as read\n\n"}
DONE_LINE = {"remove": "removing {rid}\n", "mark": "marking {rid} as read\n"}


def _listing():
    return importlib.import_module("keri.cli.commands.notifications.list")


def _escrow_clear():
    return importlib.import_module("keri.cli.commands.escrow.clear")


def _declined():
    from ...common import errors
    return errors.KliError("CONFIRMATION_DECLINED", errors.Category.INPUT_REQUIRED,
                           "the change was not confirmed; nothing was changed",
                           suggested_action="re-run and confirm, or pass --confirm-token or --yes")


def selection(values):
    """Exactly one of --rid and --all (the legacy command printed a hint and
    exited 0 without one; it is a usage error now)."""
    from ...common import errors
    rid = values.pop("rid", None)
    every = bool(values.pop("all", False))
    if rid is None and not every:
        raise errors.usage_error("MISSING_ARGUMENT", argument="--rid",
                                 message="pass --rid RID or --all to select the notices")
    if rid is not None and every:
        raise errors.usage_error("INVALID_ARGUMENT", argument="--all",
                                 message="--rid and --all are mutually exclusive")
    return rid, every


def mark_config(selector, budget):
    """The frozen W-34 snapshot of the keystore's own configuration file,
    which the Habery that marking needs would open."""
    from ...services import lifecycle
    inc = importlib.import_module("keri.cli.commands.incept")
    try:
        selection_ = lifecycle.select_config(name=selector.name, base=selector.base, head=None)
        return lifecycle.snapshot_config(selection_, budget=budget)
    except lifecycle.ConfigRefused as refused:
        raise inc.config_error(refused) from None


def run_change(action, path, parsed, *, flags, budget, renderer):
    """Input (controls validated with it), selection, pre-access warnings,
    approval, then one typed change."""
    from ...common import catalog, dryrun, errors
    from ...common.existing import prompt_choice
    from ...services import operations, planning
    listing = _listing()
    shared = listing._shared()
    spec = catalog.describe(path)
    values, selector, credential, warnings = shared.keystore_inputs(spec, dict(parsed), flags, budget, renderer)
    confirm = _escrow_clear().confirm_flags(values)
    rid, every = selection(values)
    warnings += listing.notice_warnings(selector, values, renderer)
    config = mark_config(selector, budget) if action == "mark" else None
    machine = renderer.mode.machine
    interactive = not machine and not flags.non_interactive
    run = lambda request: shared.run_typed(operations.notice_change_operation, request, credential, path=path,
                                           templates=listing.templates(), flags=flags, budget=budget)
    request = lambda approval, token=None: operations.NoticeChangeRequest(
        keystore=selector, action=action, rid=rid, all=every, approval=approval, token=token, config=config)
    immediate = not machine and rid is not None          # legacy --rid changed without a question
    if not (confirm.dry_run or confirm.yes or confirm.confirm_token is not None or immediate or interactive):
        return renderer.error(dryrun.confirmation_required())
    if confirm.yes or (immediate and not confirm.dry_run and confirm.confirm_token is None):
        approval = request("yes")
    elif confirm.confirm_token is not None:
        approval = request("token", confirm.confirm_token)
    else:
        plan, more, error = run(request("plan"))
        if error is not None:
            return renderer.error(error, dry_run=confirm.dry_run)
        preview = planning.preview(plan)
        if confirm.dry_run:
            if machine:
                return renderer.result(preview, warnings=warnings + tuple(more), dry_run=True)
            listing.human_warnings(renderer, more)
            renderer.stdout.write(dryrun.render_human(preview))
            renderer.stdout.flush()
            return errors.EXIT_DRY_RUN
        listing.human_warnings(renderer, more)
        renderer.stdout.write(dryrun.render_human(preview))
        renderer.stdout.write(ALL_TEXT[action])
        renderer.stdout.flush()
        if prompt_choice(prompt=QUESTION, options=("y", "Y", "n", "N"), budget=budget) not in ("y", "Y"):
            return renderer.error(_declined())
        approval = request("token", preview["confirm_token"])     # exactly the plan that was shown
    data, more, error = run(approval)
    if error is not None:
        return renderer.error(error)
    if machine:
        return renderer.result(data, warnings=warnings + tuple(more))
    listing.human_warnings(renderer, more)
    done = data["removed"] if action == "remove" else data["marked"]
    for changed in done:
        renderer.stdout.write(DONE_LINE[action].format(rid=changed))
    renderer.stdout.flush()
    return 0


def run_cli(parsed, *, flags, budget, renderer):
    return run_change("remove", PATH, parsed, flags=flags, budget=budget, renderer=renderer)


def legacy_change(action, path, *, name, base, bran, rid, every, yes=False, confirm_token=None, dry_run=False):
    """The legacy doer body over the typed path for direct callers: --rid
    changes immediately; --all needs --yes or --confirm-token (no input());
    --dry-run prints the preview; a failure raises its typed error."""
    import sys
    from ...common import dryrun
    from ...services import operations, planning
    from ...services.identifiers import Credential
    listing = _listing()
    shared = listing._shared()
    values = {"dry_run": dry_run, "confirm_token": confirm_token, "yes": yes, "rid": rid, "all": every}
    confirm = _escrow_clear().confirm_flags(values)
    rid, every = selection(values)
    selector = shared.keystore_selector({"name": name, "base": base or ""})
    if selector.base:
        from ...common.runtime import namespace_warning
        w = namespace_warning()
        sys.stderr.write(f"{w['code']}: {w['message']}\n")
    credential = Credential(bran) if bran else None
    config = None
    if action == "mark":
        from ...services import lifecycle
        try:
            config = lifecycle.snapshot_config(lifecycle.select_config(name=selector.name, base=selector.base,
                                                                       head=None))
        except lifecycle.ConfigRefused as refused:
            raise importlib.import_module("keri.cli.commands.incept").config_error(refused) from None
    run = lambda request: shared.run_typed(operations.notice_change_operation, request, credential, path=path,
                                           templates=listing.templates())
    request = lambda approval, token=None: operations.NoticeChangeRequest(
        keystore=selector, action=action, rid=rid, all=every, approval=approval, token=token, config=config)
    if confirm.dry_run:
        plan, _, error = run(request("plan"))
        if error is not None:
            raise error
        sys.stdout.write(dryrun.render_human(planning.preview(plan)))
        return
    if confirm.confirm_token is not None:
        approved = request("token", confirm.confirm_token)
    elif confirm.yes or rid is not None:
        approved = request("yes")
    else:
        raise dryrun.confirmation_required()
    data, _, error = run(approved)
    if error is not None:
        raise error
    for changed in (data["removed"] if action == "remove" else data["marked"]):
        sys.stdout.write(DONE_LINE[action].format(rid=changed))


def handler(args):
    """
    Remove notifications (legacy entry for direct callers).

    Parameters:
        args(Namespace): arguments object from command line
    """
    removeDoer = RemoveDoer(name=args.name, base=args.base, alias=args.alias, bran=args.bran, rid=args.rid,
                            all=args.all, yes=getattr(args, "yes", False),
                            confirm_token=getattr(args, "confirm_token", None),
                            dry_run=getattr(args, "dry_run", False))
    return [removeDoer]


class RemoveDoer(doing.DoDoer):
    """Legacy doer over the typed, verify-before-remove path."""

    def __init__(self, name, base, alias, bran, rid, all, yes=False, confirm_token=None, dry_run=False):
        self.kwargs = dict(name=name, base=base, bran=bran, rid=rid, every=bool(all), yes=yes,
                           confirm_token=confirm_token, dry_run=dry_run)
        self.alias = alias
        super(RemoveDoer, self).__init__(doers=[doing.doify(self.remDoer)])

    def remDoer(self, tymth, tock=0.0, **kwa):
        self.wind(tymth)
        self.tock = tock
        _ = (yield self.tock)
        legacy_change("remove", PATH, **self.kwargs)
        return True
