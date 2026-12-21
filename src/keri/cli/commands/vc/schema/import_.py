# -*- encoding: utf-8 -*-
"""
KERI
keri.kli.commands.vc.schema.import_ module

``kli vc schema import_`` (W-43 / P3-T2-credentials S1): import one ACDC
JSON schema file into the keystore's schema table through the typed service
``keri.cli.services.credentials.schema_import_operation``.

* The parser now uses ``Parsery.keystore()`` (the legacy command built its
  own and bypassed the shared keystore intake, its environment and the
  H-12 passcode guard); its flags are unchanged.
* The file is read once, bounded (1 MiB) and closed, and the schema is
  validated before any keystore is opened; an invalid schema is a fixed
  SCHEMA_INVALID (2) without file or library text.
* The write is a Baser-only writable open, rechecked against the preview,
  then read back by SAID and compared byte for byte. Bytes already stored
  under the SAID are reported and not rewritten.

Approval: human output imports at once, as the legacy command did; machine
output needs --yes or --confirm-token (8 without one); --dry-run previews
(10).
"""
import argparse
import importlib

from hio.base import doing
from hio.help import ogler

from ....common import Parsery

logger = ogler.getLogger()

PATH = ("vc", "schema", "import_")

parser = argparse.ArgumentParser(description='Import ACDC JSON schema file into the schema database',
                                 parents=[Parsery.keystore()])
parser.set_defaults(handler=lambda args: import_schema(args))
parser.add_argument('--schema', '-s', help='path to ACDC JSON schema file to import', required=True)
parser.add_argument('--yes', '-y', help='import without a confirmation token in machine output',
                    action='store_true', default=False)
parser.add_argument('--dry-run', dest='dry_run', action='store_true',
                    help='preview the import and print its confirmation token; change nothing')
parser.add_argument('--confirm-token', dest='confirm_token', default=None,
                    help='approve the import previewed with --dry-run')

DONE = "Schema successfully imported with SAID: {said}\n"


def _glue():
    return importlib.import_module("keri.cli.commands.vc.export")


def read_schema(path, argument="--schema"):
    """(said, bytes) of a validated schema file, or a typed usage error."""
    from ....common import errors
    from ....services import credentials
    try:
        with open(path, "rb") as f:
            raw = f.read(credentials.MAX_SCHEMA_BYTES + 1)
    except FileNotFoundError:
        raise errors.KliError("INPUT_FILE_NOT_FOUND", errors.Category.NOT_FOUND, "the schema file does not exist",
                              argument=argument, resource_type="file",
                              suggested_action="check the path given to " + argument) from None
    except OSError:
        raise errors.usage_error("INVALID_ARGUMENT", argument=argument, resource_type="file",
                                 message="the schema file could not be read") from None
    if not raw or len(raw) > credentials.MAX_SCHEMA_BYTES:
        raise errors.usage_error("INVALID_ARGUMENT", argument=argument, resource_type="file",
                                 message="the schema file must be nonempty and at most 1 MiB")
    parsed = credentials.parse_schema(raw)
    if parsed is None:
        raise errors.KliError("SCHEMA_INVALID", errors.Category.USAGE,
                              "the file is not a valid self-addressed ACDC JSON schema; nothing was imported",
                              argument=argument, resource_type="file",
                              suggested_action="check the schema file and its $id SAID")
    return parsed


def run_cli(parsed, *, flags, budget, renderer):
    from ....common import dryrun, errors
    from ....services import credentials, planning
    glue = _glue()
    values, selector, credential, warnings = glue.intake(PATH, parsed, flags, budget, renderer)
    confirm = importlib.import_module("keri.cli.commands.escrow.clear").confirm_flags(values)
    said, raw = read_schema(values.pop("schema"))
    machine = renderer.mode.machine
    request = lambda approval, token=None: credentials.SchemaImportRequest(
        keystore=selector, said=said, raw=raw, approval=approval, token=token)
    run = lambda req: glue.run_service(credentials.schema_import_operation, req, credential, PATH, flags=flags,
                                       budget=budget)
    if confirm.dry_run:
        plan, more, error = run(request("plan"))
        if error is not None:
            return renderer.error(error, dry_run=True)
        preview = planning.preview(plan)
        if machine:
            return renderer.result(preview, warnings=warnings + tuple(more), dry_run=True)
        glue.human_warnings(renderer, more)
        renderer.stdout.write(dryrun.render_human(preview))
        renderer.stdout.flush()
        return errors.EXIT_DRY_RUN
    if confirm.confirm_token is not None:
        approved = request("token", confirm.confirm_token)
    elif confirm.yes or not machine:
        approved = request("yes")
    else:
        return renderer.error(dryrun.confirmation_required())
    data, more, error = run(approved)
    if error is not None:
        return renderer.error(error)
    if machine:
        return renderer.result(data, warnings=warnings + tuple(more))
    glue.human_warnings(renderer, more)
    renderer.stdout.write(DONE.format(said=data["said"]))
    renderer.stdout.flush()
    return 0


# ---------------------------------------------------------------------------
# legacy entries for direct callers: the same typed path, approved as the
# legacy command was

def import_schema(args):
    """ Command line handler for importing ACDC JSON schema files

    """
    idoer = ImportDoer(name=args.name,
                       base=args.base,
                       bran=args.bran,
                       schema=args.schema)
    return [idoer]


class ImportDoer(doing.DoDoer):
    """The legacy doer over the typed path; no store is opened until it runs,
    and a failure raises its typed error."""

    def __init__(self, name, base, bran, schema):
        self.name, self.base, self.bran = name, base, bran
        self.schemaPath = schema
        super(ImportDoer, self).__init__(doers=[doing.doify(self.importDo)])

    def importDo(self, tymth, tock=0.0, **kwa):
        """ Import ACDC JSON schema file into the schema database """
        self.wind(tymth)
        self.tock = tock
        _ = (yield self.tock)
        import sys
        from ....services import credentials
        glue = _glue()
        said, raw = read_schema(self.schemaPath)
        selector, credential = glue.legacy_selector(argparse.Namespace(name=self.name, base=self.base,
                                                                       bran=self.bran))
        data = glue.legacy_run(credentials.schema_import_operation,
                               credentials.SchemaImportRequest(keystore=selector, said=said, raw=raw,
                                                               approval="yes"), credential, PATH)
        sys.stdout.write(DONE.format(said=data["said"]))
        return True
