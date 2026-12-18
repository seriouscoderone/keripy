# -*- encoding: utf-8 -*-
"""
KERI
keri.kli.commands.time module

``kli time`` (W-23 / P2-T1-reads): the current UTC time through the typed
service ``keri.cli.services.identifiers.time_operation``. No keystore,
secret or lease is involved.
"""
import argparse

from hio.base import doing

PATH = ("time",)

parser = argparse.ArgumentParser(description='Print a new time')
parser.set_defaults(handler=lambda args: handler(args))


def run_cli(parsed, *, flags, budget, renderer):
    from ..common import catalog, errors
    from ..services import runtime
    from ..services.identifiers import time_operation
    from ..services.types import RunPolicy
    catalog.validate_input(catalog.describe(PATH), dict(parsed))
    if flags.secret_flags:
        raise errors.usage_error("UNSUPPORTED_CAPABILITY", argument="--" + sorted(flags.secret_flags)[0],
                                 message="this secret source is not delivered to this command in this release")
    outcome = runtime.execute(time_operation(), budget=budget,
                              policy=RunPolicy(timeout_s=flags.timeout, lock_timeout_s=flags.lock_timeout,
                                               once=flags.once))
    data, warnings, error = errors.finalize_outcome(outcome)
    if error is not None:
        return renderer.error(error)
    if renderer.mode.machine:
        return renderer.result(data, warnings=warnings)
    renderer.stdout.write(f"{data['time']}\n")
    renderer.stdout.flush()
    return 0


def handler(_):
    return [doing.doify(time)]


def time(tymth, tock=0.0, **kwa):
    """ time
    """
    import sys
    from ..common import errors
    from ..services import runtime
    from ..services.identifiers import time_operation
    from ..services.types import RunPolicy
    _ = (yield tock)
    data, _, error = errors.finalize_outcome(runtime.execute(time_operation(), policy=RunPolicy()))
    if error is not None:
        raise error
    sys.stdout.write(f"{data['time']}\n")
