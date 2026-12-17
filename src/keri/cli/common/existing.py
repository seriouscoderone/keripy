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


def setupHby(name, base="", bran=None, cf=None, temp=False, noPrompt=False, version=None):
    """ Create Habery off of existing directory

    Parameters:
        name(str): name of habitat to create
        base(str): optional base directory prefix
        bran(str): optional passcode if the Habery was created encrypted
        cf (Configer): optional configuration for loading reference data
        temp (bool): True means create database in /tmp
        noPrompt (bool): True means not prompt. Default to False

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
            bran = _prompt("Passcode: ")

    retries = 0
    while True:
        if bran:
            bran = bran.replace("-", "")
        retries += 1
        # Own the stores so a failed authentication closes the LMDB
        # environments instead of leaking them for the process lifetime.
        ks = Keeper(name=name, base=base, temp=temp, reopen=True)
        db = Baser(name=name, base=base, temp=temp, reopen=True)
        try:
            hby = Habery(name=name, base=base, bran=bran, ks=ks, db=db, cf=cf, free=True, temp=temp,
                         version=version if version is not None else Version)
            return hby
        except (AuthError, ValueError):
            # Never print the library error: it can carry passcode material.
            ks.close(clear=ks.temp)
            db.close(clear=db.temp)
            if noPrompt or retries >= 3:
                raise KliError("KEYSTORE_AUTH_FAILED", Category.AUTH,
                               "the keystore could not be opened with the supplied passcode",
                               resource_type="keystore") from None
            bran = _prompt("Passcode: ")


def _prompt(prompt):
    """Bounded interactive passcode prompt on stderr: input phases may raise
    on SIGINT to unblock (ADR-005), never during a commit."""
    from ..services.runtime import interrupting_observer
    from ..services.types import Cancellation
    with interrupting_observer(Cancellation()):
        return getpass.getpass(prompt)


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
