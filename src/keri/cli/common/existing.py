# -*- encoding: utf-8 -*-
"""
keri.app.cli.common.existing module

"""

import getpass
import sys
from contextlib import contextmanager

from ...kering import AuthError
from ...app import Habery, Keeper
from ...db import Baser
from keri.kering import Version
from .errors import Category, KliError
from .secrets import guard_passcode_applicability


def setupHby(name, base="", bran=None, cf=None, temp=False, noPrompt=False, version=None, budget=None):
    """ Create Habery off of existing directory

    Parameters:
        name(str): name of habitat to create
        base(str): optional base directory prefix
        bran(str): optional passcode if the Habery was created encrypted
        cf (Configer): optional configuration for loading reference data
        temp (bool): True means create database in /tmp
        noPrompt (bool): True means not prompt. Default to False
        budget (ExecutionBudget): optional invocation budget; prompts share
            its cancellation and deadline (ADR-005 §1). Without one, prompts
            are bounded by a fresh observation only.

    Returns:
        Habery:  the configured habery

    Raises:
        KliError: KEYSTORE_NOT_FOUND (3), PASSPHRASE_NOT_APPLICABLE (2),
            INPUT_REQUIRED (8) or KEYSTORE_AUTH_FAILED (4). Nothing is
            printed and the process is never exited here (ADR-003 §1a).
    """
    # H-12: read the aeid through the readonly path before any writable open.
    if not temp:
        aeid = guard_passcode_applicability(name, base, passcode_selected=bool(bran), interactive=not noPrompt)
        if aeid and not bran:
            bran = _prompt("Passcode: ", budget)

    retries = 0
    while True:
        if bran:
            bran = bran.replace("-", "")
        retries += 1
        # Own the stores so a failed authentication closes the LMDB
        # environments instead of leaking them for the process lifetime.
        ks = db = None
        try:
            ks = Keeper(name=name, base=base, temp=temp, reopen=True)
            db = Baser(name=name, base=base, temp=temp, reopen=True)
            hby = Habery(name=name, base=base, bran=bran, ks=ks, db=db, cf=cf, free=True, temp=temp,
                         version=version if version is not None else Version)
            return hby
        except (AuthError, ValueError):
            # Never print the library error: it can carry passcode material.
            _close_stores(ks, db)
            if noPrompt or retries >= 3:
                raise KliError("KEYSTORE_AUTH_FAILED", Category.AUTH,
                               "the keystore could not be opened with the supplied passcode",
                               resource_type="keystore") from None
            bran = _prompt("Passcode: ", budget)
        except BaseException:
            _close_stores(ks, db)
            raise


def _close_stores(*stores):
    """Close whichever stores opened, in reverse order, keeping every
    close attempt even when one fails (W-15 E4)."""
    errors = []
    for store in reversed(stores):
        if store is None:
            continue
        try:
            store.close(clear=store.temp)
        except Exception as ex:  # noqa: BLE001
            errors.append(ex)
    if errors:
        raise errors[0]


def _prompt(prompt, budget=None):
    """Interactive passcode prompt bounded by the invocation budget: SIGINT
    raises to unblock the read (input phase, never a commit), a budget that
    is already cancelled or expired refuses before prompting, and a prompt
    that overruns the deadline is reported as a timeout (ADR-005 §1)."""
    import time
    from ..services.runtime import interrupting_observer
    from ..services.types import Cancellation
    from . import errors as cli_errors
    cancel = budget.cancel if budget is not None else Cancellation()
    if cancel.requested:
        raise cli_errors.interrupted_error()
    if budget is not None and budget.expired():
        raise cli_errors.timeout_error("SECRET_READ_TIMEOUT")
    with interrupting_observer(cancel):
        try:
            value = getpass.getpass(prompt)
        except (KeyboardInterrupt, EOFError):
            raise cli_errors.interrupted_error() from None
    if budget is not None and budget.expired():
        raise cli_errors.timeout_error("SECRET_READ_TIMEOUT")
    return value


@contextmanager
def existingHby(name, base="", bran=None):
    """
    Context manager wrapper for existing Habitat instance.
    Will raise exception if Habitat and database has not already been created.
    Context 'with' statements call .close on exit of 'with' block

    Parameters:
        name(str): name of habitat to create
        base(str): optional base directory prefix
        bran(str): optional passcode if the Habery was created encrypted
    """
    hby = None
    try:
        hby = setupHby(name=name, base=base, bran=bran)
        yield hby

    finally:
        if hby:
            hby.close(clear=hby.temp)


@contextmanager
def existingHab(name, alias, base="", bran=None):
    """
    Context manager wrapper for existing Habitat instance.
    Will raise exception if Habitat and database has not already been created.
    Context 'with' statements call .close on exit of 'with' block

    Parameters:
        name(str): name of habitat to create
        alias(str): alias for the identifier required
        base(str): optional base directory prefix
        bran(str): optional passcode if the Habery was created encrypted
    """
    with existingHby(name, base, bran) as hby:
        hab = hby.habByName(name=alias)
        yield hby, hab


def aliasInput(hby):
    habs = list(hby.habs.values())
    if len(habs) == 1:
        return habs[0].name

    while True:
        print("Enter the number of your local AID to use:")
        for idx, hab in enumerate(habs):
            print(f"\t{idx+1}: {hab.name} ({hab.pre})")
        try:
            idx = input("Number: ")
            idx = int(idx) - 1
            if 0 <= idx < len(habs):
                return habs[idx].name
            else:
                print("Invalid number\n")
        except ValueError:
            print("Invalid number\n")
