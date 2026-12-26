# -*- encoding: utf-8 -*-
"""
keri.cli.commands.node.start module

``kli node start``: the detached node adapter (ADR-011 D; W-80 packet at
keripy-wt-arch 22ba121a, "D seam and process boundary"; W-91), for a witness
or, since M1 section N (P7-M1-mailbox.md at dda20f22), a mailbox, since W1
section N (P7-W1-watcher.md at 18328b19), a watcher, or, since P8-CHO section N
(P8-CHO-hosted-bulk.md at 8b64819a), a registrar, or, since section N5 of
that packet, an observer. It is reached only through
the entrypoint's node branch, which has already admitted every
option exactly as for ``kli node run``, refused the controls the leaf does
not take, required consent, made the startup budget from the original start
and installed the flag-only SIGINT/SIGTERM observers.

The adapter verifies the packaged ready schemas the result must match
(every alternative; the admitted role's branch is checked), resolves the
address once for that role, reads the passcode once into a single-use
capability, then imports the service and calls the frozen ``start_node``
seam with its exact keywords. Launch, the private hand-off and the secret
pipe belong to that service. Success is the committed child's ready report.
Importing this module loads no service, store, scheduler or address parser.

``parser`` exists only for the multicommand help tree (see run.py).
"""
from ...common import catalog as _catalog

PATH = ("node", "start")

parser = _catalog.build_parser(_catalog.describe(PATH))
for _action in parser._actions:                # the help tree states the published requirement too
    _action.required = _action.dest in _catalog.describe(PATH)["input_schema"].get("required", ())
del _action


def run_cli(parsed, *, flags, budget, renderer):
    from ...common import catalog, errors, node_options
    invocation = node_options.bound(PATH, parsed)
    request = invocation.request
    validator = node_options.result_validator(catalog.describe(PATH), request.role)   # before input or effect
    if budget.cancel.requested:
        return renderer.error(node_options.interrupted())
    address = node_options.resolve_address(request)
    passcode = node_options.read_passcode(flags, budget)
    try:
        if budget.cancel.requested:
            return renderer.error(node_options.interrupted())
        try:
            from ...services.node_daemon import start_node
        except ImportError:
            return renderer.error(errors.internal_error())
        outcome = start_node(address, role=request.role, expected_aid=request.expected_aid, authorized=True,
                             budget=budget, lock_timeout_s=request.lock_timeout_s, duration_s=request.duration_s,
                             ready_name=request.ready_name, passcode=passcode, observe=invocation.observe)
    finally:
        if passcode is not None:
            passcode.discard()
    return node_options.render_result(renderer, outcome, path=PATH, validator=validator,
                                      check=node_options.started_check(request, address),
                                      public_flags=catalog.public_flags(PATH), public_names=catalog.public_paths())
