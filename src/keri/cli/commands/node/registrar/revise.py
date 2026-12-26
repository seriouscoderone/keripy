# -*- encoding: utf-8 -*-
"""
keri.cli.commands.node.registrar.revise module

``kli node registrar revise``: the offline custody adapter that re-pins a stopped registrar's peers, epoch and checkpoint and imports its captured publication from --capture-fd
(P8-CHO at keripy-wt-arch 8b64819a, section B, on the P8-P sections A and E
adapter; W-133). The entrypoint's
custody branch has already made every input-free decision: S1 refusals and
syntax, consent, the one passcode source, the frozen private schemas and
the descriptor's result schema. It has also made the 120 s budget and
installed the flag-only SIGINT/SIGTERM observers.

``run_cli`` hands the bound invocation to ``node_custody_options.run``.
That checks every input descriptor and alias, reads each input once and
calls the custody service once. No core implementation lives here, and
importing this module loads no service, store or scheduler.

``parser`` exists only so the multicommand help tree lists the leaf with the
descriptor's own flags. It has no handler: the token-aware entrypoint routes
this path to the custody branch before any legacy parser is built.
"""
from ....common import catalog as _catalog

PATH = ("node", "registrar", "revise")

parser = _catalog.build_parser(_catalog.describe(PATH))
for _action in parser._actions:                # the help tree states the published requirement too
    _action.required = _action.dest in _catalog.describe(PATH)["input_schema"].get("required", ())
del _action


def run_cli(parsed, *, flags, budget, renderer):
    from ....common import node_custody_options
    return node_custody_options.run(PATH, parsed, flags=flags, budget=budget, renderer=renderer)
