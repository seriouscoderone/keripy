# -*- encoding: utf-8 -*-
"""
KERI
keri.kli.commands module

``kli oobi clean`` (W-24 / P2-T1-mutations B2): remove one row of the
pending OOBI resolution queue (``db.oobis``, config-loaded OOBIs waiting to
be resolved; not a KERI event-validation escrow). The typed service
``keri.cli.services.lifecycle.oobi_clean_operation`` plans readonly, then,
under one exclusive lease, re-plans, compares the approval and removes
exactly the selected row through a Baser-only writable open.

Approval (ADR-004): ``--dry-run`` previews (exit 10) and prints the
confirmation token; ``--confirm-token`` or ``--yes`` approve; a human on a
terminal confirms the shown plan with a bounded choice prompt; anything
else needs confirmation (8). Without ``--oobi`` a human on a terminal picks
from the numbered legacy list (bounded choice prompt); machine and
non-interactive invocations must pass ``--oobi`` (8).
"""
import argparse
import importlib

from hio.base import doing

from ...common import Parsery

PATH = ("oobi", "clean")

parser = argparse.ArgumentParser(description='Display OOBIs waiting for resolution and allow for clean up',
                                 parents=[Parsery.keystore()])
parser.set_defaults(handler=lambda args: list_oobis(args))
parser.add_argument('--oobi', help='the pending OOBI URL to remove (otherwise choose from a list)', default=None)
parser.add_argument('--dry-run', dest='dry_run', action='store_true',
                    help='preview the removal and print its confirmation token; change nothing')
parser.add_argument('--confirm-token', dest='confirm_token', default=None,
                    help='approve the removal previewed with --dry-run')
parser.add_argument('--yes', action='store_true', help='approve the removal without a preview')

_LEAF_TEMPLATES = {
    "OOBI_NOT_FOUND": ("the OOBI is not in the pending OOBI resolution queue",
                       "run kli oobi clean without --oobi to list the pending OOBIs"),
    "STALE_CONFIRMATION": ("the pending OOBI changed since the preview; nothing was deleted",
                           "preview again with --dry-run"),
    "OOBI_NOT_PENDING": ("the OOBI was no longer pending when it was to be removed",
                         "list the pending OOBIs again"),
    "READONLY_CLOSE_FAILED": ("the keystore did not close cleanly after checking; nothing was deleted",
                              "inspect the keystore before retrying"),
    "STORE_PATH_CHANGED": ("the keystore location changed during the operation",
                           "inspect the keystore before retrying"),
}

NONE_PENDING = "No OOBIs waiting resolution\n"
DELETED = "OOBI deleted\n"


def _shared():
    return importlib.import_module("keri.cli.commands.verify")


def _templates():
    return {**_shared().KEYSTORE_TEMPLATES, **_LEAF_TEMPLATES}


def _oobi_required():
    from ...common import errors
    return errors.KliError("INPUT_REQUIRED", errors.Category.INPUT_REQUIRED,
                           "choose the pending OOBI to remove", argument="--oobi",
                           suggested_action="pass --oobi URL (run kli oobi clean on a terminal to list them)")


def _declined():
    from ...common import errors
    return errors.KliError("CONFIRMATION_DECLINED", errors.Category.INPUT_REQUIRED,
                           "the removal was not confirmed; nothing was deleted",
                           suggested_action="re-run and confirm, or pass --confirm-token or --yes")


def _listing(urls):
    """The legacy list (oobi/clean.py:47-49)."""
    lines = ["The following OOBIs are pending resolution (enter number to delete):\n"]
    lines += [f"\t{idx + 1}: {url}\n" for idx, url in enumerate(urls)]
    return "".join(lines)


def run_cli(parsed, *, flags, budget, renderer):
    """Approval flags first, then input, then one typed path."""
    from ...common import catalog, dryrun, errors
    from ...services import lifecycle
    parsed = dict(parsed)
    confirm = dryrun.ConfirmFlags(dry_run=bool(parsed.pop("dry_run", False)),
                                  confirm_token=parsed.pop("confirm_token", None),
                                  yes=bool(parsed.pop("yes", False))).check()
    interactive = not renderer.mode.machine and not flags.non_interactive
    shared = _shared()
    spec = catalog.describe(PATH)
    values, selector, credential, warnings = shared.keystore_inputs(spec, parsed, flags, budget, renderer)
    run = lambda builder, request: shared.run_typed(builder, request, credential, path=PATH,
                                                     templates=_templates(), flags=flags, budget=budget)
    url = values.get("oobi")
    if url is None:
        if not interactive:
            return renderer.error(_oobi_required())
        data, more, error = run(lifecycle.oobi_inventory_operation, lifecycle.OobiInventoryRequest(keystore=selector))
        if error is not None:
            return renderer.error(error)
        if not data["oobis"]:
            renderer.stdout.write(NONE_PENDING)
            renderer.stdout.flush()
            return 0
        renderer.stdout.write(_listing(data["oobis"]))
        renderer.stdout.flush()
        from ...common.existing import prompt_choice
        choice = prompt_choice(prompt="Number: ", options=tuple(str(i + 1) for i in range(len(data["oobis"]))),
                               budget=budget)
        url = data["oobis"][int(choice) - 1]
    try:
        request = lambda approval, token=None: lifecycle.OobiCleanRequest(keystore=selector, oobi=url,
                                                                          approval=approval, token=token)
        request("plan")
    except ValueError:
        return renderer.error(errors.usage_error("INVALID_ARGUMENT", argument="--oobi"))
    if not (confirm.dry_run or confirm.yes or confirm.confirm_token is not None or interactive):
        return renderer.error(dryrun.confirmation_required())
    if confirm.yes:
        approval = request("yes")
    elif confirm.confirm_token is not None:
        approval = request("token", confirm.confirm_token)
    else:
        from ...services import planning
        plan, more, error = run(lifecycle.oobi_clean_operation, request("plan"))
        warnings += more
        if error is not None:
            return renderer.error(error, dry_run=confirm.dry_run)
        preview = planning.preview(plan)
        if confirm.dry_run:
            if renderer.mode.machine:
                return renderer.result(preview, warnings=warnings, dry_run=True)
            renderer.stdout.write(dryrun.render_human(preview))
            renderer.stdout.flush()
            return errors.EXIT_DRY_RUN
        renderer.stdout.write(dryrun.render_human(preview))
        renderer.stdout.flush()
        from ...common.existing import prompt_choice
        if prompt_choice(prompt="Delete this pending OOBI? (yes/no): ", options=("yes", "no"),
                         budget=budget) != "yes":
            return renderer.error(_declined())
        approval = request("token", preview["confirm_token"])   # exactly the plan that was shown
    data, more, error = run(lifecycle.oobi_clean_operation, approval)
    warnings += more
    if error is not None:
        return renderer.error(error)
    if renderer.mode.machine:
        return renderer.result(data, warnings=warnings)
    renderer.stdout.write(DELETED)
    renderer.stdout.flush()
    return 0


def list_oobis(args):
    """ Command line list handler

    """
    kwa = dict(args=args)
    return [doing.doify(oobis, **kwa)]


def oobis(tymth, tock=0.0, **opts):
    """Legacy doer over the same typed path. No raw input(): without --oobi
    it prints the legacy list and then needs --oobi; with --oobi it previews
    (--dry-run) or removes with --yes/--confirm-token; a failure raises its
    typed error."""
    import sys
    from ...common import dryrun
    from ...services import lifecycle, planning
    from ...services.identifiers import Credential
    _ = (yield tock)
    args = opts["args"]
    confirm = dryrun.ConfirmFlags(dry_run=bool(getattr(args, "dry_run", False)),
                                  confirm_token=getattr(args, "confirm_token", None),
                                  yes=bool(getattr(args, "yes", False))).check()
    shared = _shared()
    selector = shared.keystore_selector({"name": args.name, "base": args.base or ""})
    credential = Credential(args.bran) if args.bran else None
    run = lambda builder, request: shared.run_typed(builder, request, credential, path=PATH,
                                                     templates=_templates())
    url = getattr(args, "oobi", None)
    if url is None:
        data, _, error = run(lifecycle.oobi_inventory_operation, lifecycle.OobiInventoryRequest(keystore=selector))
        if error is not None:
            raise error
        if not data["oobis"]:
            sys.stdout.write(NONE_PENDING)
            return
        sys.stdout.write(_listing(data["oobis"]))
        raise _oobi_required()
    if confirm.yes:
        approval = lifecycle.OobiCleanRequest(keystore=selector, oobi=url, approval="yes")
    elif confirm.confirm_token is not None:
        approval = lifecycle.OobiCleanRequest(keystore=selector, oobi=url, approval="token",
                                              token=confirm.confirm_token)
    elif confirm.dry_run:
        plan, _, error = run(lifecycle.oobi_clean_operation,
                             lifecycle.OobiCleanRequest(keystore=selector, oobi=url))
        if error is not None:
            raise error
        sys.stdout.write(dryrun.render_human(planning.preview(plan)))
        return
    else:
        raise dryrun.confirmation_required()
    data, _, error = run(lifecycle.oobi_clean_operation, approval)
    if error is not None:
        raise error
    sys.stdout.write(DELETED)
