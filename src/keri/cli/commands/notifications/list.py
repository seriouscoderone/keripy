# -*- encoding: utf-8 -*-
"""
KERI
keri.kli.commands module

``kli notifications list`` (W-42 / P3-T2-ops): keystore-wide inspection of
the stored notices through the typed readonly service
``keri.cli.services.operations.notice_list_operation``. Each notice is
verified against the signator's accepted key state; one that does not
verify is reported by record id only. The inspection does not wait: an
empty notice store is a successful, empty result.

ADR-008/H-14: with a --base, NOTIFICATION_NAMESPACE_CHANGED is reported
before the notice store is opened. ``--alias`` was never a filter (the
selection is keystore-wide); it is accepted with a fixed OPTION_UNUSED
warning, never ignored silently.
"""
import argparse
import importlib
import json

from hio.base import doing
from hio.help import ogler

from ...common import Parsery


logger = ogler.getLogger()

PATH = ("notifications", "list")

parser = argparse.ArgumentParser(description='Display notifications for an identifier',
                                 parents=[Parsery.keystore()])
parser.set_defaults(handler=lambda args: handler(args))
parser.add_argument('--alias', '-a', help='human readable alias for the new identifier prefix', default=None)
parser.add_argument("--verbose", "-V", help="print JSON of all current events", action="store_true")

ALIAS_UNUSED = {"code": "OPTION_UNUSED",
                "message": "--alias does not select notices: notices are listed and changed keystore-wide"}

NOTICE_TEMPLATES = {
    "NOTICES_UNREADABLE": ("the notice store could not be read without writing; nothing was repaired",
                           "inspect the notice store with the previous kli"),
    "STATE_INVALID": ("a stored notice could not be decoded; nothing was repaired or changed",
                      "inspect the notice store with the previous kli"),
    "STORE_PATH_CHANGED": ("the keystore location changed during the operation",
                           "inspect the keystore before retrying"),
    "NOTICE_NOT_FOUND": ("no stored notice has that record id; nothing was changed",
                         "run kli notifications list to see the record ids"),
    "NOTICE_INVALID": ("a selected notice did not verify; nothing was changed and it was left in place",
                       "inspect the notice store with the previous kli"),
    "NOTICE_CHANGE_INCOMPLETE": ("the change stopped part way; the warnings list what was already done",
                                 "list the notices again before retrying"),
    "STALE_CONFIRMATION": ("the selected notices changed since the preview; nothing more was changed",
                           "preview again with --dry-run"),
    "READONLY_CLOSE_FAILED": ("the keystore did not close cleanly after checking; nothing was changed",
                              "inspect the keystore before retrying"),
    "SIGNATOR_INVALID": ("the keystore's notice signing identifier is missing or incomplete; nothing was created",
                         "inspect the keystore with the previous kli"),
    "KEYSTORE_INCOMPLETE": ("the keystore is incomplete; nothing was created or repaired",
                            "inspect the keystore with the previous kli"),
    "MODE_NOT_LOCAL": ("marking needs a keystore whose configuration and OOBI queues start no other work; "
                       "this mode is not supported", "resolve or remove the pending OOBIs, then retry"),
}


def _shared():
    return importlib.import_module("keri.cli.commands.verify")


def templates():
    return {**_shared().KEYSTORE_TEMPLATES, **NOTICE_TEMPLATES}


def notice_warnings(selector, values, renderer):
    """The warnings that precede any notice store access: the ADR-008
    namespace warning when a base is set, and the unused --alias. Human mode
    writes them to stderr now (kli's own wording for the namespace warning);
    machine mode returns them for the single envelope."""
    from ...common.runtime import namespace_warning
    warnings = []
    if selector.base:
        warnings.append(namespace_warning())
    if values.pop("alias", None) is not None:
        warnings.append(dict(ALIAS_UNUSED))
    if renderer.mode.machine:
        return tuple(warnings)
    for w in warnings:
        if w["code"] == "NOTIFICATION_NAMESPACE_CHANGED":
            renderer.diagnostic(f"{w['code']}: {w['message']}")
        else:
            renderer.diagnostic(f"kli: warning [{w['code']}]: {w['message']}")
    return ()


def human_warnings(renderer, warnings):
    for w in warnings:
        renderer.diagnostic(f"kli: warning [{w['code']}]: {w['message']}")


def render_notices(data, write, *, verbose):
    """The legacy layout (notifications/list.py at the pin): the (datetime,
    record id) key and the route, or the key and the indented notice."""
    for n in data["notices"]:
        key = (n["datetime"], n["rid"])
        if verbose:
            write(f"{key}\n")
            write(json.dumps({"i": n["rid"], "dt": n["datetime"], "r": n["read"], "a": thaw(n.get("attrs"))},
                             indent=4) + "\n")
        else:
            write(f"{key} {n['route'] if n['route'] is not None else 'no route'}\n")


def thaw(value):
    from collections.abc import Mapping
    if isinstance(value, Mapping):
        return {k: thaw(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [thaw(v) for v in value]
    return value


def run_cli(parsed, *, flags, budget, renderer):
    """Resolve input, report the pre-access warnings, run the typed read once."""
    from ...common import catalog
    from ...services import operations
    shared = _shared()
    spec = catalog.describe(PATH)
    values, selector, credential, warnings = shared.keystore_inputs(spec, dict(parsed), flags, budget, renderer)
    warnings += notice_warnings(selector, values, renderer)
    verbose = bool(values.get("verbose", False))
    request = operations.NoticeListRequest(keystore=selector, verbose=verbose)
    data, more, error = shared.run_typed(operations.notice_list_operation, request, credential, path=PATH,
                                         templates=templates(), flags=flags, budget=budget)
    if error is not None:
        return renderer.error(error)
    if renderer.mode.machine:
        return renderer.result(data, warnings=warnings + tuple(more))
    human_warnings(renderer, more)
    render_notices(data, renderer.stdout.write, verbose=verbose)
    renderer.stdout.flush()
    return 0


def handler(args):
    """
    List notifications for an identifier.

    Parameters:
        args(Namespace): arguments object from command line
    """
    notesDoer = NotesDoer(name=args.name, base=args.base, alias=args.alias, bran=args.bran, verbose=args.verbose)
    return [notesDoer]


class NotesDoer(doing.DoDoer):
    """Legacy entry for direct callers over the same typed readonly path:
    no Habery is set up and nothing waits; a failure raises its typed error."""

    def __init__(self, name, base, alias, bran, verbose):
        self.name = name
        self.base = base or ""
        self.alias = alias
        self.bran = bran
        self.verbose = verbose
        super(NotesDoer, self).__init__(doers=[doing.doify(self.readDo)])

    def readDo(self, tymth, tock=0.0, **kwa):
        """Run the typed read once and print the legacy layout."""
        import sys
        from ...services import operations
        from ...services.identifiers import Credential
        self.wind(tymth)
        self.tock = tock
        _ = (yield self.tock)
        shared = _shared()
        selector = shared.keystore_selector({"name": self.name, "base": self.base})
        if selector.base:
            from ...common.runtime import namespace_warning
            w = namespace_warning()
            sys.stderr.write(f"{w['code']}: {w['message']}\n")
        credential = Credential(self.bran) if self.bran else None
        data, _, error = shared.run_typed(operations.notice_list_operation,
                                          operations.NoticeListRequest(keystore=selector, verbose=bool(self.verbose)),
                                          credential, path=PATH, templates=templates())
        if error is not None:
            raise error
        render_notices(data, sys.stdout.write, verbose=bool(self.verbose))
        return True
