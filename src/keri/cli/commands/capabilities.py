# -*- encoding: utf-8 -*-
"""
keri.cli.commands.capabilities module

Thin discovery adapter (ADR-002 §4, §7; W-7). The entrypoint routes
``kli capabilities`` straight to the inert catalog before any command
import; this module exists so ordinary multicommand help lists the command
and its sidecar ``capabilities.spec.json`` describes it. It opens nothing.
"""
import argparse

from ..common import catalog

parser = argparse.ArgumentParser(description="Describe the installed command catalog, platform pins and exit codes",
                                 allow_abbrev=False)
parser.set_defaults(handler=lambda args: handler(args))


def handler(args):
    """Human help/dispatch fallback: print the deliberate human rendering."""
    print(catalog.render_human(catalog.capabilities()), end="")
    return []
