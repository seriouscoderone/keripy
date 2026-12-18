# -*- encoding: utf-8 -*-
"""
keri.app.cli.commands module

``kli passcode generate`` (W-24 / P2-T1-mutations): a new random
21-character passcode, by the unchanged legacy algorithm. Publication and
the terminal-only display rule are those of ``kli salt`` (ADR-003 §4, H-3).
"""
import argparse
import string

from hio.base import doing

PATH = ("passcode", "generate")
KIND = "passcode"

parser = argparse.ArgumentParser(description='Print a new random salt')
parser.set_defaults(handler=lambda args: handler(args))
parser.add_argument("--write-file", dest="write_file", default=None,
                    help="publish the new passcode to this new file (mode 0600, never overwritten)")

# the legacy public constants, unchanged (the service holds the same values:
# lifecycle.PASSCODE_SIZE / PASSCODE_CHARS)
PASSCODE_SIZE = 21
PASSCODE_CHARS = string.ascii_lowercase + string.ascii_uppercase + '123456789'


def run_cli(parsed, *, flags, budget, renderer):
    from .. import salt as shared
    return shared.generator_run_cli(KIND, PATH, shared._TEMPLATES, parsed, flags=flags, budget=budget,
                                    renderer=renderer)


def handler(args):
    return [doing.doify(salt, args=args)]


def salt(tymth, tock=0.0, **kwa):
    """ Command line version handler (legacy route)
    """
    _ = (yield tock)
    from .. import salt as shared
    shared._legacy(KIND, PATH, shared._TEMPLATES, kwa.get("args"))
