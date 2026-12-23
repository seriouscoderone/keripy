# -*- encoding: utf-8 -*-
"""
keri.cli.commands.node.status module

``kli node status``: the control-only status adapter (ADR-011 D; W-80
packet at keripy-wt-arch 22ba121a, "Identity, metadata and cooperative
control"; W-91). The entrypoint's node branch has already admitted the
explicit absolute ``--head-dir`` and ``--startup-timeout``, refused every
other control (no profile, environment selection, address, lock timeout or
secret source) and made the budget.

The adapter imports the service and calls the frozen ``node_status`` seam
by keyword. It opens no store, takes no lock and creates no file. Success
data is the closed D2 status shape. Importing this module loads no service.

``parser`` exists only for the multicommand help tree (see run.py).
"""
from ...common import catalog as _catalog

PATH = ("node", "status")

parser = _catalog.build_parser(_catalog.describe(PATH))
for _action in parser._actions:                # the help tree states the published requirement too
    _action.required = _action.dest in _catalog.describe(PATH)["input_schema"].get("required", ())
del _action


def run_cli(parsed, *, flags, budget, renderer):
    from ...common import catalog, errors, node_options
    request = node_options.bound(PATH, parsed).request
    validator = node_options.result_validator(catalog.describe(PATH))
    if budget.cancel.requested:
        return renderer.error(node_options.interrupted())
    try:
        from ...services.node_daemon import node_status
    except ImportError:
        return renderer.error(errors.internal_error())
    outcome = node_status(request.head_dir, budget=budget)
    return node_options.render_result(renderer, outcome, path=PATH, validator=validator, check=lambda data: True,
                                      public_flags=catalog.public_flags(PATH), public_names=catalog.public_paths())
