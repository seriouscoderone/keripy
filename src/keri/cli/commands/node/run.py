# -*- encoding: utf-8 -*-
"""
keri.cli.commands.node.run module

``kli node run``: the foreground node adapter (ADR-011 C; W-80 packet at
keripy-wt-arch 22ba121a), for a witness or, since M1 section N
(P7-M1-mailbox.md at keripy-wt-arch dda20f22), a mailbox, since W1
section N (P7-W1-watcher.md at 18328b19), a watcher, or, since P8-CHO
section N4 (P8-CHO-hosted-bulk.md at 8b64819a), a registrar, or, since
section N5 of that packet, an observer. It is reached only through
the entrypoint's node branch, which has already admitted every
option, refused the controls the leaf does not take, required consent, made
the startup budget from the original start and installed the flag-only
SIGINT/SIGTERM observers.

The adapter verifies the packaged ready and stopped schemas (every
alternative of each, checking results against the admitted role's
branch), resolves the address once for that role, reads the passcode
once, then imports the service and calls the frozen ``run_node`` seam with
its exact keywords. It renders the
drained outcome as exactly one terminal record. Importing this module loads
no service, store, scheduler or address parser.

``parser`` exists only so the multicommand help tree lists the leaf with the
descriptor's own flags and arities, as ``capabilities`` does. It has no
handler: the token-aware entrypoint routes ``kli node run`` to the node
branch before any legacy parser is built, so there is no legacy fallthrough.

``child_main`` is the fixed installed launcher of a detached ``kli node
start`` child (ADR-011 D; W-91, per W-90/Q1 as amended #4268–4271). The
start service runs it only as ``python -I -c LAUNCH CH SEC LOG -- node run
...``. CH, SEC and LOG are the inherited private descriptors, passed as
arguments of the ``-c`` script and never as kli options. No public kli
path reaches it, and nothing else selects it: no option, environment
variable or marker.
"""
from ...common import catalog as _catalog

PATH = ("node", "run")
# The only string by which the start service names this launcher.
LAUNCH = "import sys; from keri.cli.commands.node.run import child_main; sys.exit(child_main())"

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
    schemas = node_options.packaged_schemas(spec, request.role)   # fail closed before any input or effect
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
        child = node_options.active_child()
        sink = node_options.ReadySink(renderer, address=address, request=request, validator=schemas.ready,
                                      pid=os.getpid(), forward=None if child is None else child.publish)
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


# ---------------------------------------------------------------------------
# The detached child's fixed launcher
# ---------------------------------------------------------------------------

_FD_TEXT_MAX = 7                                  # decimal digits of a descriptor number
_FORBIDDEN_RUN_TOKENS = ("--node", "--help", "-h", "--describe", "--")
_launched = False


def _secret_flag_names():
    """Every caller-supplied secret source spelling, literal value included
    (--passcode, --salt, --seed, --new and their -file/-fd forms), taken from
    the one secret slot table so a new slot cannot be missed."""
    from ...common import secrets
    return frozenset(flag for slot in secrets.SLOTS.values() for flag in slot["flags"])


def _private_fds(texts):
    """Three distinct descriptor numbers above 2, as plain ASCII decimals."""
    if len(texts) != 3:
        return None
    fds = []
    for text in texts:
        if (type(text) is not str or not 1 <= len(text) <= _FD_TEXT_MAX or not text.isascii()
                or not text.isdigit() or (len(text) > 1 and text[0] == "0")):
            return None
        fds.append(int(text))
    if len(set(fds)) != 3 or min(fds) <= 2:
        return None
    return tuple(fds)


def _run_argv(tokens):
    """Exactly an ordinary non-interactive, consented ``node run`` request
    with no secret source of its own (the launcher appends the pipe), no
    profile, no help or describe, and no end-of-options marker."""
    if tokens[:2] != ["node", "run"]:
        return None
    forbidden = frozenset(_FORBIDDEN_RUN_TOKENS) | _secret_flag_names()
    for tok in tokens:
        if type(tok) is not str:
            return None
        name = tok.partition("=")[0] if tok.startswith("--") else tok
        if name in forbidden:
            return None
    if tokens.count("--non-interactive") != 1 or tokens.count("--yes") != 1:
        return None
    return list(tokens)


def child_main(argv=None):
    """Enter run_child with the three private descriptors and a zero-argument
    invoke that dispatches the ordinary ``kli node run`` once, under the
    child context S sets for that call. Returns the exit code. A malformed
    launch returns 2 and writes nothing. A second call in one process also
    returns 2."""
    global _launched
    import sys
    if _launched:
        return 2
    _launched = True
    argv = list(sys.argv[1:] if argv is None else argv)
    fds = _private_fds(argv[:3])
    if fds is None or argv[3:4] != ["--"]:
        return 2
    run_argv = _run_argv(argv[4:])
    if run_argv is None:
        return 2
    try:
        from ...services.node_daemon import child_context, run_child
    except ImportError:
        return 1
    invoked = []

    def invoke():
        if invoked:
            raise RuntimeError("the child dispatch runs once")
        invoked.append(True)
        from ... import kli
        from ...common import node_options
        with node_options.child(child_context()) as binding:
            return kli.main([*run_argv, "--passcode-fd", str(binding.secret_fd)])

    channel, secret_fd, log_read_fd = fds
    return run_child(channel, secret_fd, log_read_fd, invoke=invoke)
