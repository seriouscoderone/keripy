# -*- encoding: utf-8 -*-
"""
KERI
keri.kli.commands.contacts.get module

``kli contacts get`` (W-46 / P3-T2-ops Part B): one contact, selected by
--aid or by exact, case-sensitive --alias, through the typed readonly
service ``keri.cli.services.contacts.contact_get_operation``. The contact is
projected from its verified signed record (a record that does not verify is
refused, never shown) with its accepted challenges and well-known
authentications.

This module also holds the adapter helpers the other contacts leaves share
(intake, selection, templates, approval and rendering).
"""
import argparse
import importlib
import json

from hio.base import doing
from hio.help import ogler

from ...common import Parsery


logger = ogler.getLogger()

PATH = ("contacts", "get")

parser = argparse.ArgumentParser(description='Get a single contact', parents=[Parsery.keystore()])
parser.set_defaults(handler=lambda args: handler(args),
                    transferable=True)
parser.add_argument('--aid', '-a', help='contact AID prefix', required=False, default=None)
parser.add_argument('--alias', help='contact alias to lookup', required=False, default=None)

CONTACT_TEMPLATES = {
    "CONTACT_NOT_FOUND": ("no contact matches the selection; nothing was changed",
                          "run kli contacts list to see the contacts"),
    "CONTACT_ALIAS_AMBIGUOUS": ("more than one contact has that alias; nothing was changed",
                                "select the contact with --aid"),
    "CONTACT_INVALID": ("the contact's signed record did not verify; it was not used or changed",
                        "inspect the keystore with the previous kli"),
    "CONTACT_CHANGE_INCOMPLETE": ("the change stopped part way; the contact may be partly changed",
                                  "run kli contacts get before retrying"),
    "CONTACTS_UNREADABLE": ("a stored contact could not be decoded; nothing was repaired or changed",
                            "inspect the keystore with the previous kli"),
    "CHALLENGE_UNREADABLE": ("a challenge exchange of the contact could not be read, so the result would be "
                             "incomplete; the warnings name it", "inspect the keystore with the previous kli"),
    "AID_NOT_FOUND": ("the identifier has no accepted key state here; nothing was changed",
                      "resolve its OOBI first"),
    "PATTERN_INVALID": ("--value is not a valid regular expression", "fix the pattern"),
    "STALE_CONFIRMATION": ("the contact changed since the preview; nothing more was changed",
                           "preview again with --dry-run"),
    "READONLY_CLOSE_FAILED": ("the keystore did not close cleanly after checking; nothing was changed",
                              "inspect the keystore before retrying"),
    "STORE_PATH_CHANGED": ("the keystore location changed during the operation",
                           "inspect the keystore before retrying"),
    "STATE_INVALID": ("stored keystore state could not be decoded; nothing was repaired or changed",
                      "inspect the keystore with the previous kli"),
    "SIGNATOR_INVALID": ("the keystore's signing identifier is missing or incomplete; nothing was created",
                         "inspect the keystore with the previous kli"),
    "KEYSTORE_INCOMPLETE": ("the keystore is incomplete; nothing was created or repaired",
                            "inspect the keystore with the previous kli"),
    "MODE_NOT_LOCAL": ("this change needs a keystore whose configuration and OOBI queues start no other work; "
                       "this mode is not supported", "resolve or remove the pending OOBIs, then retry"),
}


def _shared():
    return importlib.import_module("keri.cli.commands.verify")


def _incept():
    return importlib.import_module("keri.cli.commands.incept")


def templates():
    return {**_shared().KEYSTORE_TEMPLATES, **CONTACT_TEMPLATES}


def human_warnings(renderer, warnings):
    for w in warnings:
        renderer.diagnostic(f"kli: warning [{w['code']}]: {w['message']}")


def thaw(value):
    from collections.abc import Mapping
    if isinstance(value, Mapping):
        return {k: thaw(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [thaw(v) for v in value]
    return value


def intake(path, parsed, flags, budget, renderer):
    """The shared keystore intake: sidecar source precedence, passcode
    file/fd/environment, no prompt when non-interactive, the H-12 guard."""
    from ...common import catalog
    return _incept()._intake(_shared(), catalog.describe(path), dict(parsed), flags, budget, renderer)


def selection(values, *, aid="aid", alias="alias", aid_flag="--aid", alias_flag="--alias"):
    """Exactly one of the AID and alias selectors (the legacy commands printed
    a hint and exited 0 without one; it is a usage error now)."""
    from ...common import errors
    a, n = values.pop(aid, None), values.pop(alias, None)
    if a is None and n is None:
        raise errors.usage_error("MISSING_ARGUMENT", argument=aid_flag,
                                 message=f"pass {aid_flag} or {alias_flag} to select the contact")
    if a is not None and n is not None:
        raise errors.usage_error("INVALID_ARGUMENT", argument=alias_flag,
                                 message=f"{aid_flag} and {alias_flag} are mutually exclusive")
    return a, n


def required(values, name, flag):
    from ...common import errors
    value = values.pop(name, None)
    if value is None:
        raise errors.usage_error("MISSING_ARGUMENT", argument=flag, message=f"{flag} is required")
    return value


def run_read(builder, request, credential, path, *, flags, budget):
    from ...services import contacts  # noqa: F401  (the service module, imported once)
    return _shared().run_typed(builder, request, credential, path=path, templates=templates(), flags=flags,
                               budget=budget)


def contact_json(item):
    """The legacy JSON of one contact; ``verified`` is shown only when false."""
    item = thaw(item)
    if item.get("verified") is True:
        item.pop("verified")
    return json.dumps(item, indent=2)


def run_cli(parsed, *, flags, budget, renderer):
    from ...services import contacts
    values, selector, credential, warnings = intake(PATH, parsed, flags, budget, renderer)
    aid, alias = selection(values)
    request = contacts.ContactGetRequest(keystore=selector, aid=aid, alias=alias)
    data, more, error = run_read(contacts.contact_get_operation, request, credential, PATH, flags=flags,
                                 budget=budget)
    if error is not None:
        return renderer.error(error)
    if renderer.mode.machine:
        return renderer.result(data, warnings=warnings + tuple(more))
    human_warnings(renderer, more)
    renderer.stdout.write(json.dumps(thaw(data["contact"]), indent=2) + "\n")
    renderer.stdout.flush()
    return 0


# ---------------------------------------------------------------------------
# legacy entries for direct callers: the same typed paths, no prompts
# ---------------------------------------------------------------------------

def legacy_selector(args):
    from ...services.identifiers import Credential
    selector = _shared().keystore_selector({"name": args.name, "base": args.base or ""})
    return selector, (Credential(args.bran) if getattr(args, "bran", None) else None)


def legacy_read(builder, request, credential, path):
    data, _, error = _shared().run_typed(builder, request, credential, path=path, templates=templates())
    if error is not None:
        raise error
    return data


def handler(args):
    kwa = dict(args=args)
    return [doing.doify(get, **kwa)]


def get(tymth, tock=0.0, **opts):
    """ Command line handler for getting a single contact (typed readonly path) """
    _ = (yield tock)
    from ...services import contacts
    args = opts["args"]
    selector, credential = legacy_selector(args)
    aid, alias = selection({"aid": args.aid, "alias": args.alias})
    data = legacy_read(contacts.contact_get_operation,
                       contacts.ContactGetRequest(keystore=selector, aid=aid, alias=alias), credential, PATH)
    print(json.dumps(thaw(data["contact"]), indent=2))


# ---------------------------------------------------------------------------
# shared change flow (delete, rename, replace)
# ---------------------------------------------------------------------------

DONE_LINE = {"delete": "Deleted contact '{display}' ({aid})\n",
             "rename": "Renamed contact {aid} from '{old}' to '{alias}'\n"}


def _escrow_clear():
    return importlib.import_module("keri.cli.commands.escrow.clear")


def declined():
    from ...common import errors
    return errors.KliError("CONFIRMATION_DECLINED", errors.Category.INPUT_REQUIRED,
                           "the change was not confirmed; nothing was changed",
                           suggested_action="re-run and confirm, or pass --confirm-token or --yes")


def change_config(selector, budget=None):
    """The frozen W-34 snapshot of the keystore's own configuration file,
    which the Habery that signing needs would open."""
    from ...services import lifecycle
    try:
        found = lifecycle.select_config(name=selector.name, base=selector.base, head=None)
        return lifecycle.snapshot_config(found, budget=budget)
    except lifecycle.ConfigRefused as refused:
        raise _incept().config_error(refused) from None


def change_selection(action, values):
    """(aid, alias, new_alias) of one change, from the leaf's own flags."""
    if action == "replace":
        return required(values, "prefix", "--prefix"), None, required(values, "alias", "--alias")
    if action == "rename":
        new = required(values, "alias", "--alias")
        aid, alias = selection(values, alias="old_alias", alias_flag="--old-alias")
        return aid, alias, new
    aid, alias = selection(values)
    return aid, alias, None


def done_line(action, data):
    if action == "delete":
        return DONE_LINE["delete"].format(display=data["alias"] or data["aid"], aid=data["aid"])
    if action == "rename":
        return DONE_LINE["rename"].format(aid=data["aid"], old=data["old_alias"] or "<none>", alias=data["alias"])
    return ""


def run_change(action, path, parsed, *, flags, budget, renderer):
    """Input (controls validated with it), selection, approval, one typed change.

    delete keeps the legacy question on a terminal (bounded y/N; a decline is
    8); --yes or a token approve; machine output without one is 8.
    rename/replace (human #2088 A): human mode approves the validated intent
    immediately, as the legacy commands did; machine output needs --yes or
    --confirm-token (8). --dry-run previews (10)."""
    from ...common import dryrun, errors
    from ...common.existing import prompt_choice
    from ...services import contacts, planning
    values, selector, credential, warnings = intake(path, parsed, flags, budget, renderer)
    confirm = _escrow_clear().confirm_flags(values)
    aid, alias, new = change_selection(action, values)
    config = change_config(selector, budget) if action != "delete" else None
    machine = renderer.mode.machine
    run = lambda req: run_read(contacts.contact_change_operation, req, credential, path, flags=flags, budget=budget)
    request = lambda approval, token=None: contacts.ContactChangeRequest(
        keystore=selector, action=action, aid=aid, alias=alias, new_alias=new, approval=approval, token=token,
        config=config)
    asks = action == "delete" and not machine and not flags.non_interactive
    if confirm.yes:
        approved = request("yes")
    elif confirm.confirm_token is not None:
        approved = request("token", confirm.confirm_token)
    elif confirm.dry_run or asks:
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
        pre = plan["parameters"]["aid"]
        display = alias                    # --alias selected exactly this verified alias
        if display is None:                # display only: a failure here falls back to the AID and never
            shown, _, problem = run_read(contacts.contact_get_operation,          # blocks the checked token
                                         contacts.ContactGetRequest(keystore=selector, aid=pre), credential,
                                         path, flags=flags, budget=budget)
            display = (shown["contact"].get("alias") if problem is None else None) or pre
        answer = prompt_choice(prompt=f"Delete contact '{display}' ({pre})? [y/N]: ",
                               options=("y", "Y", "n", "N"), budget=budget)
        if answer not in ("y", "Y"):
            return renderer.error(declined())
        approved = request("token", preview["confirm_token"])     # exactly the selection that was checked
    elif action != "delete" and not machine:
        approved = request("yes")
    else:
        return renderer.error(dryrun.confirmation_required())
    data, more, error = run(approved)
    if error is not None:
        return renderer.error(error)
    if machine:
        return renderer.result(data, warnings=warnings + tuple(more))
    human_warnings(renderer, more)
    renderer.stdout.write(done_line(action, data))
    renderer.stdout.flush()
    return 0


def legacy_change(action, path, args, *, yes):
    """The legacy body for direct callers over the typed path: no prompt;
    delete needs --yes; a failure raises its typed error."""
    import sys
    from ...common import dryrun
    from ...services import contacts
    selector, credential = legacy_selector(args)
    values = {k: getattr(args, k, None) for k in ("aid", "alias", "old_alias", "prefix")}
    aid, alias, new = change_selection(action, values)
    if action == "delete" and not yes:
        raise dryrun.confirmation_required()
    config = change_config(selector) if action != "delete" else None
    data = legacy_read(contacts.contact_change_operation,
                       contacts.ContactChangeRequest(keystore=selector, action=action, aid=aid, alias=alias,
                                                     new_alias=new, approval="yes", config=config),
                       credential, path)
    sys.stdout.write(done_line(action, data))
