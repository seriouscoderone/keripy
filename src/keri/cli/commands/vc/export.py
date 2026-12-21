# -*- encoding: utf-8 -*-
"""
KERI
keri.kli.commands.vc.export module

``kli vc export`` (W-43 / P3-T2-credentials S1): export stored credentials
and their related material through the typed readonly service
``keri.cli.services.credentials.credential_export_operation``.

* The keystore, Baser and registry store are opened readonly (the legacy
  command opened them writable and built a Regery).
* Without --files the artifacts go to standard output in the legacy order
  as their exact stored bytes (human), or base64-encoded in the result data
  (machine output; architect #2651).
* With --files each artifact is written as a new 0600 file named
  ``<SAID>-acdc.cesr``, ``<registry or SAID>-tel.cesr`` or
  ``<AID>-kel.cesr`` in the working directory bound at intake (architect
  #2652). An existing name refuses the whole export before any write (5);
  nothing is overwritten, so no approval is asked (#2653). The legacy
  command named the credential file after an object repr and crashed after
  creating it.
* --alias is still required by the parser and still unused (an
  OPTION_UNUSED warning says so). --dry-run is PREVIEW_UNSUPPORTED (2).

This module also holds the adapter helpers the vc S1 leaves share.
"""
import argparse
import importlib
import os

from hio.base import doing
from hio.help import ogler

from ...common import Parsery


logger = ogler.getLogger()

PATH = ("vc", "export")

parser = argparse.ArgumentParser(description='Export credential from store and any related material',
                                 parents=[Parsery.keystore()])
parser.set_defaults(handler=lambda args: export_credentials(args))
parser.add_argument('--alias', '-a', help='human readable alias for the identifier to whom the credential was issued',
                    required=True)
parser.add_argument("--said", "-s", help="SAID of the credential to export.", required=False, default=None)
parser.add_argument("--tels", help="export the transaction event logs for the credential and any chained credentials",
                    action="store_true")
parser.add_argument("--kels", help="export the key event logs for the issuer's of the credentials", action="store_true")
parser.add_argument("--chains", help="export any chained credentials", action="store_true")
parser.add_argument("--full", help="export credential, signatures, tels, kels and full chains", action="store_true")
parser.add_argument("--files", help="export artifacts to individual files keyed off of AIDs or SAIDS, default is "
                                    "stdout", action="store_true")
parser.add_argument('--dry-run', dest='dry_run', action='store_true',
                    help='not supported: this command cannot preview its output files yet')

CREDENTIAL_TEMPLATES = {
    "REGISTRY_UNREADABLE": ("the credential registry store could not be read; nothing was repaired or changed",
                            "inspect the keystore with the previous kli"),
    "CREDENTIAL_NOT_FOUND": ("no stored credential has that SAID; nothing was written",
                             "check the SAID with kli vc list"),
    "CREDENTIAL_UNREADABLE": ("a stored credential, its anchor or its chain could not be read; nothing was written "
                              "or repaired", "inspect the keystore with the previous kli"),
    "EXPORT_FILE_EXISTS": ("an export file with the same name already exists; no file was written or changed",
                           "move the existing files away or run the export in another directory"),
    "EXPORT_CONFLICT": ("two exported artifacts would share one file name with different contents; no file was "
                        "written", "export the credentials one at a time with --said"),
    "EXPORT_DIRECTORY_CHANGED": ("the working directory changed after the command started; no file was written",
                                 "run the export again"),
    "EXPORT_INCOMPLETE": ("the export stopped part way; the files written before the failure are named in the "
                          "warnings and were kept", "inspect the working directory before retrying"),
    "SCHEMA_INVALID": ("the file is not a valid self-addressed ACDC JSON schema; nothing was imported",
                       "check the schema file and its $id SAID"),
    "SCHEMA_IMPORT_INCOMPLETE": ("the schema import stopped part way; the stored schema may be partly written",
                                 "run the import again and check its SAID"),
    "STALE_CONFIRMATION": ("the stored schema changed since the preview; nothing was imported",
                           "preview again with --dry-run"),
    "READONLY_CLOSE_FAILED": ("the keystore did not close cleanly after checking; nothing was changed",
                              "inspect the keystore before retrying"),
    "STORE_PATH_CHANGED": ("the keystore location changed during the operation",
                           "inspect the keystore before retrying"),
    "STATE_INVALID": ("stored keystore state could not be decoded; nothing was repaired or changed",
                      "inspect the keystore with the previous kli"),
}

ALIAS_UNUSED = {"code": "OPTION_UNUSED",
                "message": "--alias is accepted for compatibility; it does not select what is exported"}


def _shared():
    return importlib.import_module("keri.cli.commands.verify")


def _incept():
    return importlib.import_module("keri.cli.commands.incept")


def templates():
    return {**_shared().KEYSTORE_TEMPLATES, **CREDENTIAL_TEMPLATES}


def human_warnings(renderer, warnings):
    for w in warnings:
        renderer.diagnostic(f"kli: warning [{w['code']}]: {w['message']}")


def intake(path, parsed, flags, budget, renderer):
    """The shared keystore intake: sidecar source precedence, passcode
    file/fd/environment, no prompt when non-interactive, the H-12 guard."""
    from ...common import catalog
    return _incept()._intake(_shared(), catalog.describe(path), dict(parsed), flags, budget, renderer)


def run_service(builder, request, credential, path, *, flags, budget):
    from ...services import credentials  # noqa: F401  (the service module, imported once)
    return _shared().run_typed(builder, request, credential, path=path, templates=templates(), flags=flags,
                               budget=budget)


def legacy_selector(args):
    from ...services.identifiers import Credential
    selector = _shared().keystore_selector({"name": args.name, "base": args.base or ""})
    return selector, (Credential(args.bran) if getattr(args, "bran", None) else None)


def legacy_run(builder, request, credential, path):
    data, _, error = _shared().run_typed(builder, request, credential, path=path, templates=templates())
    if error is not None:
        raise error
    return data


def bind_directory():
    """The working directory, resolved and bound by (st_dev, st_ino) once."""
    from ...common import errors
    try:
        directory = os.path.realpath(os.getcwd())
        st = os.stat(directory)
    except OSError:
        raise errors.KliError("EXPORT_DIRECTORY_CHANGED", errors.Category.CONFLICT,
                              CREDENTIAL_TEMPLATES["EXPORT_DIRECTORY_CHANGED"][0], resource_type="file",
                              suggested_action=CREDENTIAL_TEMPLATES["EXPORT_DIRECTORY_CHANGED"][1]) from None
    return dict(directory=directory, identity=(st.st_dev, st.st_ino))


def write_bytes(stream, raw):
    """Exact bytes to a text stream: through its binary buffer when it has
    one, else as strict UTF-8 (CESR text domain)."""
    buffer = getattr(stream, "buffer", None)
    stream.flush()
    if buffer is not None:
        buffer.write(raw)
        buffer.flush()
    else:
        stream.write(raw.decode("utf-8"))
        stream.flush()


def request_of(values, selector):
    from ...services import credentials
    full = bool(values.pop("full", False))
    files = bool(values.pop("files", False))
    return credentials.CredentialExportRequest(
        keystore=selector, said=values.pop("said", None),
        tels=full or bool(values.pop("tels", False)), kels=full or bool(values.pop("kels", False)),
        chains=full or bool(values.pop("chains", False)),
        **(bind_directory() if files else {}))


def human_output(stream, data):
    import base64
    if data["output"] == "files":
        stream.write("".join(f"{item['file']}\n" for item in data["artifacts"]))
        stream.flush()
        return
    write_bytes(stream, b"".join(base64.b64decode(item["data"]) for item in data["artifacts"]))


def run_cli(parsed, *, flags, budget, renderer):
    from ...common import dryrun
    from ...services import credentials
    values, selector, credential, warnings = intake(PATH, parsed, flags, budget, renderer)
    if values.pop("dry_run", False):
        return renderer.error(dryrun.preview_unsupported(), dry_run=True)
    values.pop("alias", None)
    request = request_of(values, selector)
    data, more, error = run_service(credentials.credential_export_operation, request, credential, PATH,
                                    flags=flags, budget=budget)
    if error is not None:
        return renderer.error(error)
    more = (ALIAS_UNUSED,) + tuple(more)
    if renderer.mode.machine:
        return renderer.result(data, warnings=warnings + more)
    human_warnings(renderer, more)
    human_output(renderer.stdout, data)
    return 0


# ---------------------------------------------------------------------------
# legacy entries for direct callers: the same typed path

def export_credentials(args):
    """ Command line export credentials handler

    """
    tels = args.tels
    kels = args.kels
    chains = args.chains if args.chains is not None else {}

    if args.full:
        tels = kels = chains = True

    ed = ExportDoer(name=args.name,
                    alias=args.alias,
                    base=args.base,
                    bran=args.bran,
                    said=args.said,
                    tels=tels,
                    kels=kels,
                    chains=chains,
                    files=args.files)
    return [ed]


class ExportDoer(doing.DoDoer):
    """The legacy doer over the typed readonly path; no store is opened until
    it runs, and a failure raises its typed error."""

    def __init__(self, name, alias, base, bran, said, tels, kels, chains, files):
        self.name, self.base, self.bran = name, base, bran
        self.values = dict(said=said, tels=bool(tels), kels=bool(kels), chains=bool(chains), files=bool(files))
        super(ExportDoer, self).__init__(doers=[doing.doify(self.exportDo)])

    def exportDo(self, tymth, tock=0.0, **kwa):
        """ Export credential from store and any related material """
        self.wind(tymth)
        self.tock = tock
        _ = (yield self.tock)
        import sys
        from ...services import credentials
        selector, credential = legacy_selector(argparse.Namespace(name=self.name, base=self.base, bran=self.bran))
        data = legacy_run(credentials.credential_export_operation, request_of(dict(self.values), selector),
                          credential, PATH)
        human_output(sys.stdout, data)
        return True
