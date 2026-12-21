# -*- encoding: utf-8 -*-
"""
keri.app.cli.commands module

``kli ipex offer`` (W-43 S1, D-IPEX-STUB, human #2366 P3-D3=A): this route
performed no protocol action; it printed a random salt and exited 0, which
read as success. Until the IPEX offer contract is scoped and reviewed it is
an honest unsupported command: the handler raises UNSUPPORTED_CAPABILITY (2)
before anything is scheduled, so no salt or other random value is generated
and nothing is read or written. It stays a legacy command (no sidecar): it
has no JSON-capable mode, and kli refuses machine output for it before the
handler runs.
"""
import argparse


parser = argparse.ArgumentParser(description='Reply to IPEX apply message or initiate an IPEX exchange with an offer'
                                             ' for a credential with certain characteristics')
parser.set_defaults(handler=lambda args: handler(args))


def handler(_):
    from ...common import errors
    raise errors.KliError("UNSUPPORTED_CAPABILITY", errors.Category.USAGE,
                          "kli ipex offer is not implemented: it performs no IPEX exchange, and nothing was done",
                          resource_type="command",
                          suggested_action="no mode of this command is supported yet; use kli ipex grant, admit or "
                                           "spurn for the supported exchanges")
