# -*- encoding: utf-8 -*-
"""
keri.app.cli.commands module

``kli salt`` (W-24 / P2-T1-mutations): a new random salt. The secret is
published only by the approved atomic no-clobber publisher to
``--write-file PATH`` (ADR-003 §4, H-3 #211). Without a destination the raw
legacy line is shown only on a real terminal (stdin and stdout TTYs, human
output, no --non-interactive); otherwise the command needs input (8) and no
secret is generated.
"""
import argparse

from hio.base import doing

PATH = ("salt",)
KIND = "salt"

parser = argparse.ArgumentParser(description='Print a new random passcode')
parser.set_defaults(handler=lambda args: handler(args))
parser.add_argument("--write-file", dest="write_file", default=None,
                    help="publish the new secret to this new file (mode 0600, never overwritten)")

_TEMPLATES = {
    "DESTINATION_INVALID": ("the --write-file destination is not a valid file path",
                            "pass a file path, not a directory"),
    "DESTINATION_EXISTS": ("the --write-file destination already exists; it was not changed",
                           "choose a new file name"),
    "DESTINATION_DIR_UNSAFE": ("the --write-file directory is not private to you; nothing was written",
                               "use a directory you own that is not group or other writable"),
    "DESTINATION_DIR_NOT_FOUND": ("the --write-file directory does not exist; nothing was written",
                                  "create the directory first"),
    "PUBLICATION_FAILED": ("the secret file could not be written; no file was published",
                           "check the destination directory and retry"),
    "PUBLICATION_INCOMPLETE": ("the secret file was published, but its cleanup did not complete",
                               "keep the published file; inspect its directory for a private staging file"),
}

TERMINAL_WARNING = "kli: the secret is shown on this terminal only; prefer --write-file PATH\n"


def run_cli(parsed, *, flags, budget, renderer):
    return generator_run_cli(KIND, PATH, _TEMPLATES, parsed, flags=flags, budget=budget, renderer=renderer)


def generator_run_cli(kind, path, templates, parsed, *, flags, budget, renderer):
    """The upgraded adapter shared by ``salt`` and ``passcode generate``."""
    import os
    import sys
    from ..common import catalog, errors, secrets
    from ..services import lifecycle
    values = dict(parsed)
    catalog.validate_input(catalog.describe(path), values)
    if flags.secret_flags:
        raise errors.usage_error("UNSUPPORTED_CAPABILITY", argument="--" + sorted(flags.secret_flags)[0],
                                 message="this secret source is not delivered to this command in this release")
    destination = values.get("write_file")
    if destination is None:
        terminal = (not renderer.mode.machine and not flags.non_interactive and secrets.stdin_is_tty()
                    and _isatty(renderer.stdout))
        if not terminal:
            # refused before any secret is generated (ADR-003 §4)
            raise errors.KliError("INPUT_REQUIRED", errors.Category.INPUT_REQUIRED,
                                  "a destination is required: the secret is never written to a pipe or a file "
                                  "descriptor", argument="--write-file",
                                  suggested_action="pass --write-file PATH (a new file, created with mode 0600)")
        secret = lifecycle.generate_secret(kind)
        try:
            renderer.stdout.write(secret + "\n")
            renderer.stdout.flush()
        finally:
            secret = None
        sys.stderr.write(TERMINAL_WARNING)
        return 0
    try:
        request = lifecycle.GenerateRequest(kind=kind, destination=destination)
    except ValueError:
        raise errors.usage_error("INVALID_ARGUMENT", argument="--write-file") from None
    data, warnings, error = _publish(request, path, templates, flags=flags, budget=budget)
    if error is not None:
        return renderer.error(error)
    if renderer.mode.machine:
        return renderer.result(data, warnings=warnings)
    renderer.stdout.write(f"wrote {os.fspath(data['path'])} (mode {data['mode']})\n")
    renderer.stdout.flush()
    return 0


def _isatty(stream):
    try:
        return bool(stream.isatty())
    except (AttributeError, ValueError, OSError):
        return False


def _publish(request, path, templates, *, flags=None, budget=None):
    """Execute the typed generation under the original budget and give a
    recognized failure this command's fixed wording."""
    from ..common import catalog, errors
    from ..common.runtime import installation_lock_root
    from ..services import lifecycle, runtime
    from ..services.types import RunPolicy
    from ...app.keeping import Keeper
    policy = RunPolicy() if flags is None else RunPolicy(timeout_s=flags.timeout, lock_timeout_s=flags.lock_timeout,
                                                         once=flags.once)
    operation = lifecycle.generate_operation(request, lock_root=installation_lock_root(Keeper))
    outcome = runtime.execute(operation, policy=policy, budget=budget)
    data, warnings, error = errors.finalize_outcome(outcome, public_flags=catalog.public_flags(path))
    if error is not None and error.code in templates:
        message, action = templates[error.code]
        error = error.with_observation(error.observation, message=message, suggested_action=action)
    return data, warnings, error


def handler(args):
    return [doing.doify(passcode, args=args)]


def passcode(tymth, tock=0.0, **kwa):
    """ Command line version handler (legacy route): the legacy line, or the
    same typed publication when ``--write-file`` is given.
    """
    _ = (yield tock)
    _legacy(KIND, PATH, _TEMPLATES, kwa.get("args"))


def _legacy(kind, path, templates, args):
    from ..services import lifecycle
    destination = getattr(args, "write_file", None)
    if destination is None:
        print(lifecycle.generate_secret(kind))
        return
    from ..common import errors
    try:
        request = lifecycle.GenerateRequest(kind=kind, destination=destination)
    except ValueError:
        raise errors.usage_error("INVALID_ARGUMENT", argument="--write-file") from None
    _, _, error = _publish(request, path, templates)
    if error is not None:
        raise error
