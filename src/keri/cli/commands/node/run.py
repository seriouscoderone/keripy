# -*- encoding: utf-8 -*-
"""
keri.cli.commands.node.run module

``kli node run``: the foreground witness adapter (ADR-011 C; W-80 packet at
keripy-wt-arch 22ba121a). It is reached only through the entrypoint's node
branch, which has already admitted every option, refused the controls the
leaf does not take, required consent, made the startup budget from the
original start and installed the flag-only SIGINT/SIGTERM observers.

The adapter verifies the packaged ready and stopped schemas, resolves the
address once, reads the passcode once, then imports the service and calls
the frozen ``run_node`` seam with its exact keywords. It renders the
drained outcome as exactly one terminal record. Importing this module loads
no service, store, scheduler or address parser.

``parser`` exists only so the multicommand help tree lists the leaf with the
descriptor's own flags and arities, as ``capabilities`` does. It has no
handler: the token-aware entrypoint routes ``kli node run`` to the node
branch before any legacy parser is built, so there is no legacy fallthrough.
"""
from ...common import catalog as _catalog

PATH = ("node", "run")

parser = _catalog.build_parser(_catalog.describe(PATH))
for _action in parser._actions:                # the help tree states the published requirement too
    _action.required = _action.dest in _catalog.describe(PATH)["input_schema"].get("required", ())
del _action


def run_cli(parsed, *, flags, budget, renderer):
    import os
    from ...common import catalog, errors, node_options
    invocation = node_options.bound(PATH, parsed)
    request = invocation.request
    spec = catalog.describe(PATH)
    schemas = node_options.packaged_schemas(spec)          # fail closed before any input or effect
    if budget.cancel.requested:
        return renderer.error(node_options.interrupted())
    address = node_options.resolve_address(request)
    passcode = node_options.read_passcode(flags, budget)
    try:
        if budget.cancel.requested:
            return renderer.error(node_options.interrupted())
        try:
            from ...services.node_runtime import run_node
        except ImportError:
            return renderer.error(errors.internal_error())
        from ....app.keeping import Keeper
        from ...common.runtime import installation_lock_root
        sink = node_options.ReadySink(renderer, address=address, request=request, validator=schemas.ready,
                                      pid=os.getpid())
        outcome = run_node(address, role=request.role, expected_aid=request.expected_aid, authorized=True,
                           budget=budget, lock_timeout_s=request.lock_timeout_s, duration_s=request.duration_s,
                           ready_name=request.ready_name, passcode=passcode,
                           select_root=lambda: installation_lock_root(Keeper),
                           publish=sink, observe=invocation.observe)
    finally:
        if passcode is not None:
            passcode.discard()
    return node_options.render_outcome(renderer, outcome, sink=sink, validator=schemas.stopped, request=request,
                                       public_flags=catalog.public_flags(PATH), public_names=catalog.public_paths())
