# -*- encoding: utf-8 -*-
"""
keri.cli.commands.node.stop module

``kli node stop``: the control-only cooperative stop adapter (ADR-011 D;
W-80 packet at keripy-wt-arch 22ba121a, "Identity, metadata and cooperative
control"; W-91). The entrypoint's node branch has already admitted the
explicit absolute ``--head-dir``, the lowercase hex32 ``--generation``,
``--startup-timeout`` and the required ``--yes``, refused every other
control (no profile, environment selection, address, lock timeout or secret
source), made the budget and installed the flag-only signal observers.

The adapter imports the service and calls the frozen ``stop_node`` seam by
keyword. No process is signalled or killed here or there. Success data is
the closed D2 stop shape for exactly the targeted generation. Importing
this module loads no service.

``parser`` exists only for the multicommand help tree (see run.py).
"""
from ...common import catalog as _catalog

PATH = ("node", "stop")

parser = _catalog.build_parser(_catalog.describe(PATH))
for _action in parser._actions:                # the help tree states the published requirement too
    _action.required = _action.dest in _catalog.describe(PATH)["input_schema"].get("required", ())
del _action


def run_cli(parsed, *, flags, budget, renderer):
    from ...common import catalog, errors, node_options
    invocation = node_options.bound(PATH, parsed)
    request = invocation.request
    validator = node_options.result_validator(catalog.describe(PATH))
    if budget.cancel.requested:
        return renderer.error(node_options.interrupted())
    try:
        from ...services.node_daemon import stop_node
    except ImportError:
        return renderer.error(errors.internal_error())
    outcome = stop_node(request.head_dir, generation=request.generation, authorized=True, budget=budget,
                        observe=invocation.observe)
    return node_options.render_result(renderer, outcome, path=PATH, validator=validator,
                                      check=node_options.stopped_check(request),
                                      public_flags=catalog.public_flags(PATH), public_names=catalog.public_paths())
