# -*- encoding: utf-8 -*-
"""
keri.cli.commands.schema module

Thin discovery adapter (ADR-002 §4, §7; W-7). The entrypoint routes
``kli schema [path...]`` straight to the inert catalog before any command
import; this module exists so ordinary multicommand help lists the command
and its sidecar ``schema.spec.json`` describes it. It opens nothing.
"""
import argparse

from ..common import catalog

parser = argparse.ArgumentParser(description="Describe commands: the full catalog, a group's descriptors, "
                                             "or one command's descriptor", allow_abbrev=False)
parser.set_defaults(handler=lambda args: handler(args))
parser.add_argument("path", nargs="*", help="optional command or group path tokens")


def handler(args):
    """Human help/dispatch fallback: print the deliberate human rendering."""
    print(catalog.render_human(catalog.schema_data(tuple(args.path))), end="")
    return []
