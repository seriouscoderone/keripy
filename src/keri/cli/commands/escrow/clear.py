# -*- encoding: utf-8 -*-
"""
KERI
keri.kli.commands.escrow module

``kli escrow clear`` (W-42 / P3-T2-ops, human #2366 P3-D2=A): clear the
fixed Baser-only escrow collection set of ``Baser.clearEscrows`` through the
typed service ``keri.cli.services.operations.escrow_clear_operation``. The
registry (TEL) escrows are neither read nor cleared; the pending-work risk
this can leave is reported as a warning.

Approval (ADR-004): ``--dry-run`` previews (exit 10) and prints the
confirmation token; ``--confirm-token``, ``--yes`` or the legacy ``--force``
approve; a human on a terminal is shown the plan and the legacy question
(bounded y/N prompt, a decline is 8); anything else needs confirmation (8).
There is no unguarded ``input()``.
"""
import argparse
import importlib

from hio.base import doing

from ...common import Parsery

PATH = ("escrow", "clear")

parser = argparse.ArgumentParser(description='Clear escrows',
                                 parents=[Parsery.keystore()])
parser.set_defaults(handler=lambda args: handler(args))
parser.add_argument('--force', action="store_true", required=False,
                    help='True means perform clear without prompting the user')
parser.add_argument('--dry-run', dest='dry_run', action='store_true',
                    help='preview the clear and print its confirmation token; change nothing')
parser.add_argument('--confirm-token', dest='confirm_token', default=None,
                    help='approve the clear previewed with --dry-run')
parser.add_argument('--yes', action='store_true', help='approve the clear without a preview')

_LEAF_TEMPLATES = {
    "STALE_CONFIRMATION": ("the escrows changed since the preview; nothing was cleared",
                           "preview again with --dry-run"),
    "READONLY_CLOSE_FAILED": ("the keystore did not close cleanly after checking; nothing was cleared",
                              "inspect the keystore before retrying"),
    "STORE_PATH_CHANGED": ("the keystore location changed during the operation",
                           "inspect the keystore before retrying"),
    "KEYSTORE_INCOMPLETE": ("the keystore database is missing; nothing was created or cleared",
                            "inspect the keystore with the previous kli"),
    "ESCROW_CLEAR_INCOMPLETE": ("clearing stopped part way; the warnings list what was cleared",
                                "inspect the escrows with kli escrow list before retrying"),
}

QUESTION = "Are you sure you want to continue? [y|N]: "
WARNING_TEXT = "\nThis command will clear all escrows and is not reversible.\n\n"


def _shared():
    return importlib.import_module("keri.cli.commands.verify")


def _templates():
    return {**_shared().KEYSTORE_TEMPLATES, **_LEAF_TEMPLATES}


def _declined():
    from ...common import errors
    return errors.KliError("CONFIRMATION_DECLINED", errors.Category.INPUT_REQUIRED,
                           "the clear was not confirmed; nothing was cleared",
                           suggested_action="re-run and confirm, or pass --confirm-token or --yes")


def confirm_flags(values, *, force_flag=None):
    """The approval controls of the validated input, removed from it.
    ``--force`` (legacy) approves like ``--yes`` and is exclusive with the
    other controls the same way."""
    from ...common import dryrun, errors
    force = bool(values.pop(force_flag, False)) if force_flag else False
    confirm = dryrun.ConfirmFlags(dry_run=bool(values.pop("dry_run", False)),
                                  confirm_token=values.pop("confirm_token", None),
                                  yes=bool(values.pop("yes", False))).check()
    if force:
        if confirm.dry_run or confirm.confirm_token is not None or confirm.yes:
            raise errors.usage_error("INVALID_ARGUMENT", argument="--force",
                                     message="--force, --dry-run, --confirm-token and --yes are mutually exclusive")
        confirm = dryrun.ConfirmFlags(yes=True)
    return confirm


def human_warnings(renderer, warnings):
    for w in warnings:
        renderer.diagnostic(f"kli: warning [{w['code']}]: {w['message']}")


def run_cli(parsed, *, flags, budget, renderer):
    """Input first (the controls are validated with it), then the approval,
    then one typed clear."""
    from ...common import catalog, dryrun, errors
    from ...common.existing import prompt_choice
    from ...services import operations, planning
    shared = _shared()
    spec = catalog.describe(PATH)
    values, selector, credential, warnings = shared.keystore_inputs(spec, dict(parsed), flags, budget, renderer)
    confirm = confirm_flags(values, force_flag="force")
    machine = renderer.mode.machine
    interactive = not machine and not flags.non_interactive
    run = lambda request: shared.run_typed(operations.escrow_clear_operation, request, credential, path=PATH,
                                           templates=_templates(), flags=flags, budget=budget)
    request = lambda approval, token=None: operations.EscrowClearRequest(keystore=selector, approval=approval,
                                                                         token=token)
    if not (confirm.dry_run or confirm.yes or confirm.confirm_token is not None or interactive):
        return renderer.error(dryrun.confirmation_required())
    if confirm.yes:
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
            human_warnings(renderer, more)
            renderer.stdout.write(dryrun.render_human(preview))
            renderer.stdout.flush()
            return errors.EXIT_DRY_RUN
        human_warnings(renderer, more)
        renderer.stdout.write(dryrun.render_human(preview))
        renderer.stdout.write(WARNING_TEXT)
        renderer.stdout.flush()
        if prompt_choice(prompt=QUESTION, options=("y", "Y", "n", "N"), budget=budget) not in ("y", "Y"):
            return renderer.error(_declined())
        approval = request("token", preview["confirm_token"])     # exactly the plan that was shown
    data, more, error = run(approval)
    if error is not None:
        return renderer.error(error)
    if machine:
        return renderer.result(data, warnings=warnings + tuple(more))
    human_warnings(renderer, more)
    return 0


def handler(args):
    """Legacy entry for direct callers: the same typed path, never input()."""
    kwa = dict(args=args)
    return [doing.doify(clear, **kwa)]


def clear(tymth, tock=0.0, **opts):
    """Legacy doer over the typed path: ``--force``/``--yes`` or
    ``--confirm-token`` approve, ``--dry-run`` prints the preview; without
    approval it raises CONFIRMATION_REQUIRED instead of prompting."""
    import sys
    from ...common import dryrun
    from ...services import operations, planning
    from ...services.identifiers import Credential
    _ = (yield tock)
    args = opts["args"]
    values = {"dry_run": getattr(args, "dry_run", False), "confirm_token": getattr(args, "confirm_token", None),
              "yes": getattr(args, "yes", False), "force": getattr(args, "force", False)}
    confirm = confirm_flags(values, force_flag="force")
    shared = _shared()
    selector = shared.keystore_selector({"name": args.name, "base": args.base or ""})
    credential = Credential(args.bran) if args.bran else None
    run = lambda request: shared.run_typed(operations.escrow_clear_operation, request, credential, path=PATH,
                                           templates=_templates())
    if confirm.yes:
        request = operations.EscrowClearRequest(keystore=selector, approval="yes")
    elif confirm.confirm_token is not None:
        request = operations.EscrowClearRequest(keystore=selector, approval="token", token=confirm.confirm_token)
    elif confirm.dry_run:
        plan, _, error = run(operations.EscrowClearRequest(keystore=selector))
        if error is not None:
            raise error
        sys.stdout.write(dryrun.render_human(planning.preview(plan)))
        return
    else:
        raise dryrun.confirmation_required()
    _, _, error = run(request)
    if error is not None:
        raise error
