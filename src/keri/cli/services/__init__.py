# -*- encoding: utf-8 -*-
"""
keri.cli.services package

Application-service layer shipped with the CLI (ADR-006). This package is
inert: importing it constructs no stores, handlers or HIO scheduler, and it
never imports keri.cli.common, keri.cli.commands, argparse or any renderer.
Library packages (keri.core, keri.db, keri.app, keri.vdr, keri.peer) never
import this package.
"""

__all__ = ()
