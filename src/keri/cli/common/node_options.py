# -*- encoding: utf-8 -*-
"""
keri.cli.common.node_options module

CLI-only option, control, consent, input and sink handling for the
continuous ``kli node run`` service (ADR-011 C; W-80 packet at keripy-wt-arch
22ba121a, "C adapter contract" and "Frozen C seam"). The entrypoint's node
branch uses it in this order:

1. ``admit(prepared, flags, environ)`` decides everything that needs no
   input: refused controls, the role, the expected AID, every option's
   syntax, the startup timeout, the duration, the ready-file name and
   consent. It has no effect, reads no file and imports no service.
2. ``startup_budget(started, request)`` makes the one budget from the
   original ``main`` monotonic start.
3. ``signal_observer(cancel)`` installs flag-only SIGINT and SIGTERM
   observers on the main thread, and ``bind(request, observe=...)`` binds
   the request and the observer to the single ``run_cli`` call.

The adapter (``commands/node/run.py``) then calls ``packaged_schemas``,
``resolve_address``, ``read_passcode``, ``ReadySink`` and
``render_outcome``. Address resolution is the only use of the private node
address parser, and it is imported lazily: discovery, help and ``admit``
never load it.

Nothing here prints a value, path or exception text. A secret is held only
by a ``Passcode`` capability.

Wave D (W-91; the packet's "D seam and process boundary", W-90/Q1 as
amended #4268–4271) adds three leaves through the same branch and order:

- ``kli node start`` takes exactly the run inputs and returns the committed
  ready report of a detached child (``NodeRunRequest`` with the start path).
- ``kli node status`` and ``kli node stop`` are control-only: an explicit
  absolute ``--head-dir``, ``--startup-timeout``, and for stop ``--yes``
  and ``--generation`` (``NodeControlRequest``). They take no profile,
  environment selection, address, lock timeout or secret source.

The detached child enters this same branch for ``node run`` inside
``child(context)``, which binds the S-owned ``child_context()`` of that one
dispatch: the budget's origin and deadline come from the parent's begin
frame, the ready report goes only to the parent, the private secret pipe is
the sole passcode source and is closed right after the resolver reads it,
and a parent cancel marks the fresh token without inventing a signal.

M1 section N (P7-M1-mailbox.md at keripy-wt-arch dda20f22) admits a second
role on run and start. ``witness`` stays the default and keeps every v1
shape. ``mailbox`` must be asked for with ``--role mailbox``, never takes
``--tcp``, and needs one explicit passcode file or descriptor in addition
to ``--expected-aid`` and ``--yes``. Each operation-data schema is now a
pair of packaged alternatives (v1 witness, v2 mailbox) embedded in the
descriptors as ``{"anyOf": [v1, v2]}`` (W-104/Q1 erratum to the packet's
``oneOf``, authorized in board #4841: jsonschema 4.26.0 cannot validate a v1
instance against the oneOf wrapper; the two branches stay exclusive through
their required, distinct ``schema_version`` and ``role`` consts); the
adapters verify both and check
every result against the one that matches the admitted role. Status and
stop stay role-free.

W1 section N (P7-W1-watcher.md at keripy-wt-arch 18328b19) admits a third
role, ``watcher``, on the same terms as a mailbox: asked for only with
``--role watcher``, never ``--tcp``, and ``--expected-aid``, ``--yes`` and
one explicit passcode file or descriptor. Each operation-data schema gains
its frozen v3 alternative, embedded as the ordered ``{"anyOf": [v1, v2,
v3]}`` (board #4928 extends the #4841 erratum: the branches stay exclusive
through their required, distinct ``schema_version`` and ``role`` consts).
Witness v1, mailbox v2, status and stop are unchanged.

P8-CHO section N (P8-CHO-hosted-bulk.md at keripy-wt-arch 8b64819a) admits
a fourth role, ``registrar``, on the same terms: asked for only with
``--role registrar``, never ``--tcp``, and ``--expected-aid``, ``--yes`` and
one explicit passcode file or descriptor. Each operation-data schema gains
its frozen v4 alternative, embedded as the ordered ``{"anyOf": [v1, v2, v3,
v4]}`` (never ``oneOf``). A registrar publishes no OOBI: its ready report
carries an empty ``oobis`` list (the v4 schema allows no item), which the
adapters require exactly. Witness v1, mailbox v2, watcher v3, status and
stop are unchanged.

P8-CHO section N5 (the same packet) admits a fifth role, ``observer``, on
the same terms: asked for only with ``--role observer``, never ``--tcp``,
and ``--expected-aid``, ``--yes`` and one explicit passcode file or
descriptor. Each operation-data schema gains its frozen v5 alternative,
embedded as the ordered ``{"anyOf": [v1, v2, v3, v4, v5]}`` (never
``oneOf``). An observer publishes no OOBI either: its ready report carries
an empty ``oobis`` list (the v5 schema allows no item), which the adapters
require exactly. Witness v1, mailbox v2, watcher v3, registrar v4, status
and stop are unchanged; backer stays unsupported.
"""
import contextvars
import hashlib
import json
import math
import os
import re
import signal
import threading
import time
import unicodedata
from contextlib import contextmanager
from dataclasses import dataclass
from importlib import resources
from types import MappingProxyType

from . import errors
from .errors import Category, KliError

RUN_PATH = ("node", "run")
START_PATH = ("node", "start")
STATUS_PATH = ("node", "status")
STOP_PATH = ("node", "stop")
SERVICE_PATHS = (RUN_PATH, START_PATH)            # the run inputs: address, role, AID, consent, timings
CONTROL_PATHS = (STATUS_PATH, STOP_PATH)          # an explicit --head-dir only
DEFAULT_ROLE = "witness"
# M1 N, W1 N, P8-CHO N4 and N5: the admitted roles, in the order of the packaged alternatives.
BRANCH_ROLES = ("witness", "mailbox", "watcher", "registrar", "observer")
ROLES = frozenset(BRANCH_ROLES)
# Roles with no TCP listener that need one explicit passcode source.
EXPLICIT_ROLES = frozenset({"mailbox", "watcher", "registrar", "observer"})
# P8-CHO N: roles whose ready report publishes no controller OOBI (oobis is []).
NO_OOBI_ROLES = frozenset({"registrar", "observer"})
# W-80 C: standalone requests the packet refuses. M1 removed mailbox, W1
# removed watcher, P8-CHO N4 removed registrar and N5 removed observer.
UNSUPPORTED_ROLES = frozenset({"backer", "registry", "oobi", "query"})
DEFAULT_STARTUP_TIMEOUT = 30.0

# Runtime controls the entrypoint strips (common/runtime.py) that each node leaf accepts.
_SERVICE_CONTROLS = frozenset({"--lock-timeout", "--non-interactive", "--passcode-file", "--passcode-fd"})
_ALLOWED_CONTROLS = MappingProxyType({RUN_PATH: _SERVICE_CONTROLS, START_PATH: _SERVICE_CONTROLS,
                                      STATUS_PATH: frozenset({"--non-interactive"}),
                                      STOP_PATH: frozenset({"--non-interactive"})})
_SINGLE_CONTROLS = frozenset({"--lock-timeout", "--non-interactive"})
_HEX32 = re.compile(r"[0-9a-f]{32}")
_ADDRESS_PARAMETERS = ("node", "head_dir", "name", "base", "alias", "http", "tcp", "no_tcp")
_SELECTOR_PARAMETERS = ("node", "head_dir")
_RESERVED_READY = frozenset({"node.lock", "node.json", "node.log", "control"})
_TEMPORARY_SUFFIXES = (".tmp", ".part", "~")

_ROLE_TOKEN = re.compile(r"[a-z][a-z0-9-]{0,31}")
_SECONDS = re.compile(r"(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?")
_BASENAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")

SCHEMA_PACKAGE = __package__ + ".schemas"
# Each kind is a tuple of alternatives in BRANCH_ROLES order: the v1
# witness copy of keripy-wt-arch 22ba121a docs/decisions/contracts/, the v2
# mailbox document frozen by P7-M1-mailbox.md "Three versioned resources"
# (dda20f22), the v3 watcher document frozen by P7-W1-watcher.md "Frozen
# schemas and examples" (18328b19), and the v4 registrar and v5 observer
# documents frozen by P8-CHO-hosted-bulk.md section N (8b64819a). They are
# operation data for these leaves only, never public catalog URNs.
SCHEMAS = MappingProxyType({
    "ready": (("node-ready-v1.schema.json", "urn:keri:kli:node-ready:1",
               "714c31b9920ccf3620e545804c4d2274af5354f36788fab55e30dbdf23bee267"),
              ("node-ready-v2.schema.json", "urn:keri:kli:node-ready:2",
               "628455e7e6f7438c8cc0fc8baaaf84cd1e3487117bb52ea3116c0c054ed90032"),
              ("node-ready-v3.schema.json", "urn:keri:kli:node-ready:3",
               "0063b0f573f5fd23c86489dd0cf149e3c6aeca3324d4bc21eb5e5c556043df08"),
              ("node-ready-v4.schema.json", "urn:keri:kli:node-ready:4",
               "afa4fc6f9d9f3edea01da890221175afcba0d32b90e913f43fd13455b5137ba8"),
              ("node-ready-v5.schema.json", "urn:keri:kli:node-ready:5",
               "fb56d1140e2caad6ecb1fd8ff68149c5356086d95e195ffbee1dab5acc77a504")),
    "stopped": (("node-run-result-v1.schema.json", "urn:keri:kli:node-run-result:1",
                 "fc5400741c637f7468c5a58e85d2aef5aa7e9759fb7606b6ad6be0b4ecb81497"),
                ("node-run-result-v2.schema.json", "urn:keri:kli:node-run-result:2",
                 "a0b1744ed91e3c0f7b891704b71bf6779df5db935afe2c64a8f81267221f7f8b"),
                ("node-run-result-v3.schema.json", "urn:keri:kli:node-run-result:3",
                 "85a2d1e4a61ebdecfe8943e321e47758e4daadacd75b0d9e0fc77c3b5fc1d651"),
                ("node-run-result-v4.schema.json", "urn:keri:kli:node-run-result:4",
                 "d404888ee9fd5cd366b8500d09e39a5edf7017fc33c399186a3e0f208d578422"),
                ("node-run-result-v5.schema.json", "urn:keri:kli:node-run-result:5",
                 "0e8b420c185e3cd8d6738529db150e628571ea9e4aa1ee34dd34a8f749ff52f6")),
})

_REFUSED_TEXT = MappingProxyType({path: f"this control is not accepted by kli node {path[1]}"
                                  for path in SERVICE_PATHS + CONTROL_PATHS})
_PASSCODE_TEXT = MappingProxyType({
    RUN_PATH: "kli node run reads the passcode only from --passcode-file or --passcode-fd",
    START_PATH: "kli node start reads the passcode only from --passcode-file or --passcode-fd",
    STATUS_PATH: "kli node status takes no passcode",
    STOP_PATH: "kli node stop takes no passcode"})
_TIMEOUT_TEXT = MappingProxyType({path: f"kli node {path[1]} is bounded by --startup-timeout; "
                                        "the generic timeout does not apply"
                                  for path in SERVICE_PATHS + CONTROL_PATHS})
_DUPLICATE_TEXT = "this option may be given only once"


# ---------------------------------------------------------------------------
# Errors with fixed public text (never a value, path or exception string)
# ---------------------------------------------------------------------------

def _invalid(argument=None, message=None):
    return errors.usage_error("INVALID_ARGUMENT", argument=argument, message=message)


def _refused(argument, message=None, *, path=RUN_PATH):
    return KliError("UNSUPPORTED_CAPABILITY", Category.USAGE, _REFUSED_TEXT[path] if message is None else message,
                    argument=argument,
                    suggested_action=f"remove it; kli node {path[1]} --help lists the accepted options")


def confirmation_required(path=RUN_PATH):
    if path == STOP_PATH:
        return KliError("CONFIRMATION_REQUIRED", Category.INPUT_REQUIRED, "stopping a node needs explicit consent",
                        argument="--yes", suggested_action="re-run with --yes after checking --generation")
    text = "starting a node needs explicit consent" if path == START_PATH else "running a node needs explicit consent"
    return KliError("CONFIRMATION_REQUIRED", Category.INPUT_REQUIRED, text,
                    argument="--yes", suggested_action="re-run with --yes after checking --expected-aid")


def _internal():
    return errors.internal_error()


def passcode_required(path=RUN_PATH, role="mailbox"):
    """A mailbox, watcher, registrar or observer run or start named no explicit passcode source."""
    return KliError("INPUT_REQUIRED", Category.INPUT_REQUIRED,
                    f"kli node {path[1]} --role {role} needs the keystore passcode from one explicit source",
                    argument="--passcode-file",
                    suggested_action="re-run with --passcode-file PATH or --passcode-fd N")


def interrupted():
    """A signal observed before the service was called: nothing has changed."""
    from ..services.types import Observation
    return errors.interrupted_error(Observation(local="unchanged", network="not-started", cleanup="complete",
                                                stage="bootstrap", aid=None, sn=None, said=None))


# ---------------------------------------------------------------------------
# 1. Admission: no input, no effect, no service import
# ---------------------------------------------------------------------------

@dataclass(frozen=True, repr=False)
class NodeRunRequest:
    """Validated, immutable inputs of one node run. Holds no secret: the
    passcode source names stay in the invocation's runtime flags."""
    path: tuple
    parsed: MappingProxyType
    role: str
    expected_aid: str
    startup_timeout_s: float
    duration_s: float | None
    ready_name: str | None
    lock_timeout_s: float | None
    address_tokens: tuple
    selector_env: MappingProxyType

    def __repr__(self):
        return "NodeRunRequest(<redacted>)"


@dataclass(frozen=True, repr=False)
class NodeControlRequest:
    """Validated, immutable inputs of one ``kli node status`` or ``kli node
    stop``: the explicit absolute head directory and the bound, and for stop
    the targeted generation. ``lock_timeout_s`` is always None (no lock is
    waited for); it is kept so the budget and the binding treat both request
    kinds alike."""
    path: tuple
    parsed: MappingProxyType
    head_dir: str
    startup_timeout_s: float
    generation: str | None
    lock_timeout_s: None = None

    def __repr__(self):
        return "NodeControlRequest(<redacted>)"


def check_controls(flags, environ, path=RUN_PATH):
    """Refuse the stripped runtime controls and ambient selections a node leaf
    does not take, before any value is used (W-80 C: no --once, generic
    --timeout or selected KLI_TIMEOUT, no ambient passcode, no other secret
    slot, no repeated lock timeout; D: status and stop take no lock timeout
    and no secret source at all)."""
    from .runtime import TIMEOUT_ENV
    from .secrets import SLOTS
    allowed = _ALLOWED_CONTROLS[path]
    seen = set()
    for name in flags.controls:
        if name not in allowed:
            raise _refused(name, _TIMEOUT_TEXT[path] if name == "--timeout" else None, path=path)
        if name in _SINGLE_CONTROLS and name in seen:
            raise _invalid(name, _DUPLICATE_TEXT)
        seen.add(name)
    if TIMEOUT_ENV in environ:
        raise _refused(TIMEOUT_ENV, _TIMEOUT_TEXT[path], path=path)
    passcode_env = SLOTS["passcode"]["env"]
    if passcode_env in environ:
        raise _refused(passcode_env, _PASSCODE_TEXT[path], path=path)
    if path in CONTROL_PATHS:
        if flags.secret_flags:                          # unreachable after the control walk; fail closed anyway
            raise _refused("--" + sorted(flags.secret_flags)[0], _PASSCODE_TEXT[path], path=path)
        return
    sources = [flag for flag in ("passcode-file", "passcode-fd") if flag in flags.secret_flags]
    if len(sources) > 1:
        raise KliError("SECRET_SOURCE_CONFLICT", Category.USAGE, "a secret may be supplied through one source only",
                       argument="--" + sources[1])
    from .secrets import runtime_slot_values
    runtime_slot_values(flags.secret_flags)          # a non-integer descriptor is usage 2 before any read


def _parameters(spec):
    return {p["name"]: p for p in spec["parameters"]}


def _walk(spec, tokens):
    """Re-read the original ordered leaf tokens with the descriptor's own
    arities: every option occurrence in order, as (name, value). A repeated
    option, through any spelling, is refused here even if a later stage
    would collapse it."""
    by_flag = {f: p for p in spec["parameters"] for f in p["flags"]}
    occurrences = []
    seen = set()
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        i += 1
        if tok == "--":
            break
        name, sep, inline = tok.partition("=")
        param = by_flag.get(name if tok.startswith("--") else tok)
        if param is None:
            continue                         # the strict parser already refused anything undeclared
        if param["name"] in seen:
            raise _invalid(param["flags"][0], _DUPLICATE_TEXT)
        seen.add(param["name"])
        if param["arity"] == "0":
            if sep:
                raise _invalid(param["flags"][0])
            occurrences.append((param["name"], True))
        elif sep:
            occurrences.append((param["name"], inline))
        elif i < len(tokens):
            occurrences.append((param["name"], tokens[i]))
            i += 1
        else:
            raise _invalid(param["flags"][0])
    return tuple(occurrences)


def _seconds(raw, flag, *, positive):
    """Finite seconds from an argv string: digits only (no sign, no nan or
    inf spelling), positive or nonnegative as required."""
    if type(raw) is not str or len(raw) > 32 or not _SECONDS.fullmatch(raw):
        raise _invalid(flag)
    value = float(raw)
    if not math.isfinite(value) or value < 0 or (positive and value <= 0):
        raise _invalid(flag)
    return value


def safe_head_dir(value):
    """The run/start head-directory rule, for the explicit status/stop
    selector: a normalized absolute POSIX path of 2..4096 characters outside
    "/", with no empty, "." or ".." component, trailing separator, control or
    line-separator character, backslash, lone surrogate or tilde. Nothing is
    expanded and nothing is looked up. (The same rule as the private address
    parser, which status and stop never load.)"""
    if type(value) is not str or not 2 <= len(value) <= 4096:
        return False
    if not value.startswith("/") or value.endswith("/") or "//" in value or "\\" in value or "~" in value:
        return False
    for ch in value:
        if "\ud800" <= ch <= "\udfff" or ch in "\u2028\u2029" or unicodedata.category(ch) == "Cc":
            return False
    return all(part not in ("", ".", "..") for part in value[1:].split("/"))


def check_ready_name(name):
    """A safe single basename for the optional ready file: no separator, no
    leading dot, none of the run directory's own names (compared case
    insensitively, for case-insensitive file systems) and no temporary
    spelling. The runtime still checks the destination itself."""
    if type(name) is not str or not _BASENAME.fullmatch(name):
        raise _invalid("--ready-file")
    folded = name.casefold()
    if folded in _RESERVED_READY or folded.endswith(_TEMPORARY_SUFFIXES):
        raise _invalid("--ready-file")
    return name


def admit(prepared, flags, environ):
    """Every decision that needs no input. Returns a NodeRunRequest for run
    and start, a NodeControlRequest for status and stop."""
    from . import catalog
    path = tuple(prepared.path)
    if path not in SERVICE_PATHS + CONTROL_PATHS:
        raise errors.internal_error("CATALOG_INVALID")      # no rules for an unshipped node path
    spec = prepared.spec
    if not isinstance(spec, dict) or spec.get("path") != list(path) or spec != catalog.describe(path):
        raise errors.internal_error("CATALOG_INVALID")      # a descriptor of another leaf, or a forged one
    child = _CHILD.get()
    if child is not None:
        child.check_admission(path, flags)
    check_controls(flags, environ, path)
    occurrences = _walk(spec, prepared.tokens)
    parsed = dict(prepared.parsed)
    if {name: value for name, value in occurrences} != parsed:
        raise _internal()                                    # the parse and the ordered tokens disagree
    if path in CONTROL_PATHS:
        return _admit_control(path, spec, prepared, parsed)

    role = parsed.get("role", DEFAULT_ROLE)
    if type(role) is not str or not _ROLE_TOKEN.fullmatch(role):
        raise _invalid("--role")
    if role in UNSUPPORTED_ROLES:
        raise _refused("--role", f"this node role is not supported by kli node {path[1]}", path=path)
    if role not in ROLES:
        raise _invalid("--role")
    # syntax of every option, and the published requirement (--expected-aid),
    # as INVALID_ARGUMENT/2 naming the canonical flag (the W-67 intake rule)
    catalog.validate_input(spec, parsed)
    if role in EXPLICIT_ROLES and "tcp" in parsed:
        raise _invalid("--tcp")                              # these roles never listen on TCP

    startup = DEFAULT_STARTUP_TIMEOUT
    if "startup_timeout" in parsed:
        startup = _seconds(parsed["startup_timeout"], "--startup-timeout", positive=True)
    duration = None
    if "duration" in parsed:
        duration = _seconds(parsed["duration"], "--duration", positive=True)
    ready_name = None
    if "ready_file" in parsed:
        ready_name = check_ready_name(parsed["ready_file"])
    lock_timeout = flags.lock_timeout
    if lock_timeout is not None and (not math.isfinite(lock_timeout) or lock_timeout < 0):
        raise _invalid("--lock-timeout")
    if parsed.get("yes") is not True:
        raise confirmation_required(path)
    if role in EXPLICIT_ROLES and not any(flag in flags.secret_flags for flag in ("passcode-file", "passcode-fd")):
        raise passcode_required(path, role)

    params = _parameters(spec)
    address = []
    for name, value in occurrences:
        if name in _ADDRESS_PARAMETERS:
            flag = params[name]["flags"][0]
            address.extend((flag,) if params[name]["arity"] == "0" else (flag, value))
    selector_env = {}
    for name in _SELECTOR_PARAMETERS:
        for env_name in params[name]["env"]:
            if env_name in environ:
                selector_env[env_name] = environ[env_name]
    return NodeRunRequest(path=path, parsed=prepared.parsed, role=role, expected_aid=parsed["expected_aid"],
                          startup_timeout_s=startup, duration_s=duration, ready_name=ready_name,
                          lock_timeout_s=lock_timeout, address_tokens=tuple(address),
                          selector_env=MappingProxyType(selector_env))


def _admit_control(path, spec, prepared, parsed):
    """status and stop: the explicit absolute head directory (the
    descriptor's pattern; no profile, environment or address), the bound,
    and for stop the lowercase hex32 generation and consent."""
    from . import catalog
    catalog.validate_input(spec, parsed)                 # head_dir (and generation) required, syntax of each
    head_dir = parsed["head_dir"]
    if not safe_head_dir(head_dir):
        raise _invalid("--head-dir")
    startup = DEFAULT_STARTUP_TIMEOUT
    if "startup_timeout" in parsed:
        startup = _seconds(parsed["startup_timeout"], "--startup-timeout", positive=True)
    generation = None
    if path == STOP_PATH:
        generation = parsed["generation"]
        if type(generation) is not str or not _HEX32.fullmatch(generation):
            raise _invalid("--generation")
        if parsed.get("yes") is not True:
            raise confirmation_required(path)
    return NodeControlRequest(path=path, parsed=prepared.parsed, head_dir=head_dir, startup_timeout_s=startup,
                              generation=generation)


# ---------------------------------------------------------------------------
# 2. Budget and 3. observers and call binding
# ---------------------------------------------------------------------------

def startup_budget(started, request):
    """The run's one budget: from the original main monotonic start through
    every ready flush, shared cancellation. In a detached child the parent's
    begin frame is authoritative: its origin and deadline, a fresh token."""
    from ..services.types import Cancellation, ExecutionBudget
    child = _CHILD.get()
    if child is not None:
        return child.budget(request)
    return ExecutionBudget(started=started, deadline=started + request.startup_timeout_s, cancel=Cancellation())


# ---------------------------------------------------------------------------
# The detached child's dispatch context (W-90/Q1 as amended #4268–4271)
# ---------------------------------------------------------------------------

def _seconds_value(value):
    return type(value) in (int, float) and math.isfinite(value)


class ChildBinding:
    """The M-local view of the S ``child_context()`` for one child dispatch
    of ``kli node run``. N/run.py's launcher takes the context once inside
    run_child's invoke and enters ``child(context)`` around kli.main. Custody
    of the secret pipe passes to this binding: it is closed exactly once,
    right after the resolver reads it, or when the binding ends."""

    __slots__ = ("started", "deadline", "secret_fd", "_publish", "_observe", "_cancel", "_admitted",
                 "_budgeted", "_secret_open")

    def __init__(self, context):
        self._secret_open = False
        secret_fd = getattr(context, "secret_fd", None)
        if type(secret_fd) is int and secret_fd > 2:
            self._secret_open = True                 # custody is ours from here, even if the rest is refused
        self.secret_fd = secret_fd
        started, deadline = getattr(context, "started", None), getattr(context, "deadline", None)
        publish, observe = getattr(context, "publish", None), getattr(context, "observe", None)
        if (not self._secret_open or not _seconds_value(started) or not _seconds_value(deadline)
                or not started < deadline or started > time.monotonic() or not callable(publish)
                or not callable(observe)):
            self.close_secret()
            raise _internal()
        self.started, self.deadline = float(started), float(deadline)
        self._publish, self._observe = publish, observe
        self._cancel = None
        self._admitted = False
        self._budgeted = False

    def __repr__(self):
        return "ChildBinding(<redacted>)"

    def check_admission(self, path, flags):
        """Only ``node run``, once, non-interactive, with the secret pipe as
        the sole explicit --passcode-fd."""
        if self._admitted or tuple(path) != RUN_PATH:
            raise _internal()
        self._admitted = True
        if (not flags.non_interactive or dict(flags.secret_flags) != {"passcode-fd": str(self.secret_fd)}
                or flags.controls.count("--passcode-fd") != 1 or "--passcode-file" in flags.controls):
            raise _internal()

    def budget(self, request):
        from ..services.types import Cancellation, ExecutionBudget
        if self._budgeted or request.path != RUN_PATH:
            raise _internal()
        self._budgeted = True
        self._cancel = Cancellation()
        return ExecutionBudget(started=self.started, deadline=self.deadline, cancel=self._cancel)

    def observer(self, observe):
        """The seam's observe() in the child: a parent cancel or stop marks
        the fresh token; only a real signal (or None) is ever returned."""
        cancel = self._cancel
        if cancel is None:
            raise _internal()

        def child_observe():
            try:
                requested = self._observe()
            except Exception:
                requested = True                     # an unreadable channel means drain, never keep serving
            if requested is not False:
                cancel.mark()
            return observe()

        return child_observe

    def publish(self, data):
        self._publish(data)                          # send only; raises on any failure

    def close_secret(self):
        if self._secret_open:
            self._secret_open = False
            try:
                os.close(self.secret_fd)
            except OSError:
                pass

    @property
    def secret_open(self):
        return self._secret_open


_CHILD = contextvars.ContextVar("kli_node_child", default=None)


@contextmanager
def child(context):
    """Bind the S child context to the one dispatch the launcher makes
    inside run_child's invoke. Reentry is refused; the binding is reset and
    the secret pipe closed (if still open) on every exit."""
    if _CHILD.get() is not None:
        raise _internal()
    binding = ChildBinding(context)
    token = _CHILD.set(binding)
    try:
        yield binding
    finally:
        _CHILD.reset(token)
        binding.close_secret()


def active_child():
    """The child binding of this dispatch, or None in every foreground call."""
    return _CHILD.get()


class SignalLatch:
    """The first observed SIGINT/SIGTERM of one run. ``observe`` is the
    seam's observe(); ``restore_failed`` says a previous handler could not be
    put back (recorded, never raised over a written terminal record)."""

    __slots__ = ("_cancel", "first", "restore_failed")

    def __init__(self, cancel):
        self._cancel = cancel
        self.first = None
        self.restore_failed = False

    def handle(self, signum, frame):
        # Flag-only: never raises into a library commit or a drain.
        if self.first is None:
            self.first = signum
        self._cancel.mark()

    def observe(self):
        return self.first


_SIGNALS = (signal.SIGINT, signal.SIGTERM)


@contextmanager
def signal_observer(cancel):
    """Flag-only SIGINT and SIGTERM observers on the main thread for the
    whole window (implementation loading, input, execution, rendering).
    Yields the SignalLatch. The previous handlers are restored on every exit,
    even after a sink or rendering failure, each in its own try."""
    latch = SignalLatch(cancel)
    previous = []
    try:
        if threading.current_thread() is threading.main_thread():
            for signum in _SIGNALS:
                previous.append((signum, signal.signal(signum, latch.handle)))
        yield latch
    finally:
        for signum, handler in reversed(previous):
            try:
                signal.signal(signum, handler)
            except (OSError, ValueError, TypeError):
                latch.restore_failed = True


@dataclass(frozen=True, repr=False)
class Invocation:
    request: object             # NodeRunRequest or NodeControlRequest
    observe: object

    def __repr__(self):
        return "Invocation(<redacted>)"


_BOUND = contextvars.ContextVar("kli_node_invocation", default=None)


@contextmanager
def bind(request, *, observe):
    """Bind the request and the observer to exactly one ``run_cli`` call. In
    a detached child the observer also carries the parent's cancel."""
    child = _CHILD.get()
    if child is not None:
        observe = child.observer(observe)
    token = _BOUND.set(Invocation(request=request, observe=observe))
    try:
        yield
    finally:
        _BOUND.reset(token)


def bound(path, parsed):
    """The invocation bound by the node branch for this leaf and this parse.
    Anything else (a direct call, another leaf, another parse) is internal."""
    invocation = _BOUND.get()
    if invocation is None or invocation.request.path != tuple(path) or invocation.request.parsed is not parsed:
        raise _internal()
    return invocation


# ---------------------------------------------------------------------------
# Packaged ready and stopped schemas (private, offline, fail closed)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Schemas:
    ready: object       # Draft 2020-12 validators over the admitted role's packaged documents
    stopped: object


def _schema_document(name, urn, digest):
    try:
        data = resources.files(SCHEMA_PACKAGE).joinpath(name).read_bytes()
    except (OSError, ValueError):
        raise _internal() from None
    if hashlib.sha256(data).hexdigest() != digest:
        raise _internal()
    try:
        doc = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise _internal() from None
    if not isinstance(doc, dict) or doc.get("$id") != urn:
        raise _internal()
    return doc


def _alternatives(kind):
    """Every packaged document of one kind, each verified by digest and $id,
    in BRANCH_ROLES order."""
    return tuple(_schema_document(*entry) for entry in SCHEMAS[kind])


def embedded(kind):
    """The exact descriptor form of one kind: ``{"anyOf": [v1, v2, v3, v4, v5]}``."""
    return {"anyOf": list(_alternatives(kind))}


def _branch(kind, embedded_schema, role):
    """Require a descriptor's embedded schema to be exactly the ordered
    packaged alternatives (no duplicate, swapped, missing, extra or
    substituted branch) and return a validator for the branch of the
    admitted role. Each branch resolves its own $defs under its own $id in an
    offline registry holding only these documents; nothing is retrieved or
    registered globally."""
    from jsonschema import Draft202012Validator
    from jsonschema.exceptions import SchemaError
    from referencing import Registry
    from referencing.jsonschema import DRAFT202012
    if role not in BRANCH_ROLES:
        raise _internal()
    documents = _alternatives(kind)
    if (not isinstance(embedded_schema, dict) or list(embedded_schema) != ["anyOf"]
            or embedded_schema["anyOf"] != list(documents)):
        raise _internal()
    try:
        for document in documents:
            Draft202012Validator.check_schema(document)
        Draft202012Validator.check_schema(embedded_schema)
    except SchemaError:
        raise _internal() from None
    registry = Registry().with_resources([(document["$id"], DRAFT202012.create_resource(document))
                                          for document in documents])
    return Draft202012Validator(documents[BRANCH_ROLES.index(role)], registry=registry)


def packaged_schemas(spec, role=DEFAULT_ROLE):
    """Verify every packaged resource of both kinds by digest, require the
    descriptor's embedded item and result schemas to be exactly their
    ordered ``anyOf`` alternatives, and return the validators of the admitted role's
    branches."""
    return Schemas(ready=_branch("ready", spec.get("item_schema"), role),
                   stopped=_branch("stopped", spec.get("result_schema"), role))


# D2: the closed inline result shapes of status and stop. The sidecars carry
# them; these are the adapters' own copies, and the descriptor must equal
# them, so a replaced sidecar cannot loosen what the adapter accepts.
_STATUS_STATES = ("absent", "unknown", "starting", "ready", "draining")
_HEX32_PATTERN = "^[0-9a-f]{32}(?![\\s\\S])"
_DRAFT = "https://json-schema.org/draft/2020-12/schema"
CONTROL_RESULTS = MappingProxyType({
    STATUS_PATH: {
        "$schema": _DRAFT, "type": "object", "additionalProperties": False,
        "required": ["schema_version", "kind", "state", "pid", "generation"],
        "properties": {"schema_version": {"const": "1"}, "kind": {"const": "keri.node.status"},
                       "state": {"enum": list(_STATUS_STATES)},
                       "pid": {"type": ["integer", "null"], "minimum": 1},
                       "generation": {"type": ["string", "null"], "pattern": _HEX32_PATTERN}},
        "oneOf": [{"properties": {"state": {"enum": ["absent", "unknown"]}, "pid": {"type": "null"},
                                  "generation": {"type": "null"}}},
                  {"properties": {"state": {"enum": ["starting", "ready", "draining"]}, "pid": {"type": "integer"},
                                  "generation": {"type": "string"}}}]},
    STOP_PATH: {
        "$schema": _DRAFT, "type": "object", "additionalProperties": False,
        "required": ["schema_version", "kind", "generation", "state"],
        "properties": {"schema_version": {"const": "1"}, "kind": {"const": "keri.node.stop"},
                       "generation": {"type": "string", "pattern": _HEX32_PATTERN}, "state": {"const": "stopped"}}},
})


def result_validator(spec, role=None):
    """The validator for a D leaf's success data, failing closed before any
    input or effect: start's result is the ``anyOf`` of packaged ready
    documents (verified by digest), checked against the admitted role's
    branch; status and stop carry their closed inline shapes and no role."""
    from jsonschema import Draft202012Validator
    from jsonschema.exceptions import SchemaError
    from referencing import Registry
    path = tuple(spec.get("path", ()))
    if path == START_PATH:
        if spec.get("item_schema") is not None:
            raise _internal()
        return _branch("ready", spec.get("result_schema"), DEFAULT_ROLE if role is None else role)
    if role is not None:
        raise _internal()                                  # status and stop are role-free
    if path in CONTROL_RESULTS:
        expected = CONTROL_RESULTS[path]
    else:
        raise _internal()
    if spec.get("result_schema") != expected or spec.get("item_schema") is not None:
        raise _internal()
    try:
        Draft202012Validator.check_schema(expected)
    except SchemaError:
        raise _internal() from None
    return Draft202012Validator(expected, registry=Registry())


# ---------------------------------------------------------------------------
# Input: the address (once) and the passcode (once)
# ---------------------------------------------------------------------------

def resolve_address(request):
    """The Step (b) parser over the address tokens only, for the admitted
    role, then one NodeAddress. The profile, if selected, is read exactly
    once here."""
    from ..services.node_planning import NodeAddress
    from .node_addressing import resolve_address as _resolve
    fields = _resolve(request.address_tokens, environ=dict(request.selector_env), role=request.role)
    try:
        return NodeAddress(**dict(fields))
    except (TypeError, ValueError):
        raise _internal() from None


class Passcode:
    """Single-use redacted capability for the run's keystore passcode. The
    call returns the guarded scalar once; a second call raises. It cannot be
    copied, pickled or compared by value."""

    __slots__ = ("_value", "_used")

    def __init__(self, value):
        if type(value) is not str or not value:
            raise TypeError("a passcode capability holds a nonempty str")
        self._value = value
        self._used = False

    def __call__(self):
        if self._used:
            raise RuntimeError("the passcode capability was already consumed")
        self._used = True
        value, self._value = self._value, None
        return value

    def discard(self):
        self._used = True
        self._value = None

    @property
    def consumed(self):
        return self._used

    def __repr__(self):
        return "Passcode(<redacted>)"

    __str__ = __repr__

    def __eq__(self, other):
        return self is other

    def __hash__(self):
        return id(self)

    def __reduce__(self):
        raise TypeError("a passcode capability cannot be serialized")

    def __reduce_ex__(self, protocol):
        raise TypeError("a passcode capability cannot be serialized")

    def __copy__(self):
        raise TypeError("a passcode capability cannot be copied")

    def __deepcopy__(self, memo):
        raise TypeError("a passcode capability cannot be copied")


def read_passcode(flags, budget):
    """The explicit --passcode-file / --passcode-fd source, read once through
    the guarded loaders (4096 bytes, strict framing, the budget's deadline
    and cancellation, no TTY, no output descriptor). No source is None; the
    environment is never consulted here (check_controls refused it). In a
    detached child the source is the private secret pipe, and its original
    descriptor is closed immediately after the read, whatever the result."""
    from . import secrets
    child = _CHILD.get()
    try:
        values = secrets.runtime_slot_values(flags.secret_flags)
        if not values:
            return None
        value, _ = secrets.resolve_slot("passcode", values, env={}, budget=budget)
        return None if value is None else Passcode(value)
    finally:
        if child is not None:
            child.close_secret()


# ---------------------------------------------------------------------------
# The ready sink and the terminal record
# ---------------------------------------------------------------------------

def _plain(value):
    """A JSON-compatible deep copy of mapping/sequence data; anything else is
    refused (no objects, bytes or nonfinite numbers reach a sink)."""
    from collections.abc import Mapping
    if value is None or isinstance(value, (bool, str)):
        return value
    if isinstance(value, int):
        return int(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise _internal()
        return value
    if isinstance(value, Mapping):
        out = {}
        for key, item in value.items():
            if type(key) is not str:
                raise _internal()
            out[key] = _plain(item)
        return out
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    raise _internal()


def controller_oobi(http_port, aid):
    return f"http://127.0.0.1:{http_port}/oobi/{aid}/controller"


def same(value, expected):
    """Equality with exact native JSON types at every level: a bool never
    equals an int, a float never equals an int, a tuple is not a list.
    (Draft 2020-12 counts 41.0 as an integer; this does not.)"""
    if type(value) is not type(expected):
        return False
    if isinstance(expected, dict):
        return set(value) == set(expected) and all(same(value[key], expected[key]) for key in expected)
    if isinstance(expected, list):
        return len(value) == len(expected) and all(same(a, b) for a, b in zip(value, expected))
    return value == expected


def _ports(address):
    return {"http": address.http_port, "tcp": address.tcp_port}


def _identity(data, request, address):
    """The fields every ready report of this invocation must carry exactly:
    the admitted role, the expected AID, the address's HTTP port, its TCP
    port (null except for a witness) and its OOBIs: the single controller
    OOBI, or none at all for a registrar or an observer."""
    return (same(data["role"], request.role) and same(data["aid"], request.expected_aid)
            and type(data["pid"]) is int and same(data["ports"], _ports(address))
            and same(data["oobis"], expected_oobis(request, address)))


def expected_oobis(request, address):
    """The exact ``oobis`` list a ready report of this invocation carries."""
    if request.role in NO_OOBI_ROLES:
        return []
    return [controller_oobi(address.http_port, request.expected_aid)]


def _human_oobi(data):
    return data["oobis"][0] if data["oobis"] else "none"


def _human_ready(data):
    tcp = data["ports"]["tcp"]
    return (f"{data['role']} ready: aid {data['aid']} http {data['ports']['http']} "
            f"tcp {'disabled' if tcp is None else tcp} oobi {_human_oobi(data)} generation {data['generation']}\n")


class ReadySink:
    """``publish(ready)`` for the frozen seam: validate one ready mapping
    against the packaged schema and this invocation, then flush it to the
    selected sink. NDJSON writes one item record, HUMAN one stdout line, and
    JSON keeps it for the final-only result. In a detached child ``forward``
    (the child context's send-only publish) replaces the renderer: the
    report goes only to the start parent, never to the child's stdout. Any
    refusal or write failure raises; a second call raises."""

    def __init__(self, renderer, *, address, request, validator, pid, forward=None):
        self._renderer = renderer
        self._address = address
        self._request = request
        self._validator = validator
        self._pid = pid
        self._forward = forward
        self._calls = 0
        self.published = None

    def __call__(self, ready):
        self._calls += 1
        if self._calls != 1:
            raise _internal()
        data = _plain(ready)
        if not isinstance(data, dict) or not self._validator.is_valid(data):
            raise _internal()
        if not _identity(data, self._request, self._address) or not same(data["pid"], self._pid):
            raise _internal()
        if self._forward is not None:
            self._forward(_plain(data))       # a fresh plain copy; raises on any send failure
            self.published = MappingProxyType(data)
            return
        renderer = self._renderer
        mode = renderer.mode.value
        if mode == "ndjson":
            renderer.item(data)              # raises OUTPUT_WRITE_FAILED (internal) on a broken stdout
        elif mode == "human":
            if not renderer._write(_human_ready(data)):
                raise errors.internal_error("OUTPUT_WRITE_FAILED")
        self.published = MappingProxyType(data)


def render_outcome(renderer, outcome, *, sink, validator, request, public_flags, public_names):
    """One terminal record for the drained ServiceOutcome. Success is only
    the duration-expired stopped object, consistent with the published ready
    item; anything else is the mapped failure with null data."""
    from ..services.types import ServiceOutcome
    if not isinstance(outcome, ServiceOutcome):
        return renderer.error(_internal())
    data, warnings, error = errors.finalize_outcome(outcome, public_flags=public_flags, public_names=public_names)
    if error is not None:
        return renderer.error(error)
    ready = sink.published
    try:
        data = _plain(data)
    except KliError:
        return renderer.error(_internal())
    if (ready is None or not isinstance(data, dict) or not validator.is_valid(data)
            or not same(data["role"], request.role) or not same(data["aid"], request.expected_aid)
            or not same(data["generation"], ready["generation"])):
        return renderer.error(_internal())
    if not renderer.mode.machine:
        for warning in warnings:
            renderer.diagnostic(f"kli: warning [{warning['code']}]: {warning['message']}")
        if not renderer._write(f"{data['role']} stopped: duration expired, generation {data['generation']}\n"):
            return errors.EXIT_CODES[Category.INTERNAL]
        return renderer.result(data)
    return renderer.result(data, warnings=warnings)


# ---------------------------------------------------------------------------
# D2: the one terminal record of start, status and stop
# ---------------------------------------------------------------------------

def _human_started(data):
    tcp = data["ports"]["tcp"]
    return (f"{data['role']} started: aid {data['aid']} pid {data['pid']} http {data['ports']['http']} "
            f"tcp {'disabled' if tcp is None else tcp} oobi {_human_oobi(data)} generation {data['generation']}\n")


def _human_status(data):
    if data["pid"] is None:
        return f"node status: {data['state']}\n"
    return f"node status: {data['state']}, pid {data['pid']}, generation {data['generation']}\n"


def _human_stopped(data):
    return f"node stopped: generation {data['generation']}\n"


def started_check(request, address):
    """start's success data is the committed child's ready report for exactly
    this request and address, from a process other than this one."""
    def check(data):
        return _identity(data, request, address) and data["pid"] != os.getpid()
    return check


def stopped_check(request):
    """stop's success data names exactly the targeted generation."""
    return lambda data: same(data["generation"], request.generation)


_HUMAN = MappingProxyType({START_PATH: _human_started, STATUS_PATH: _human_status, STOP_PATH: _human_stopped})


def render_result(renderer, outcome, *, path, validator, check, public_flags, public_names):
    """One terminal record for a finished start, status or stop. Success data
    must satisfy the leaf's closed shape and ``check``; anything else is
    internal with null data. Failures keep the frozen public mapping."""
    from ..services.types import ServiceOutcome
    if not isinstance(outcome, ServiceOutcome):
        return renderer.error(_internal())
    data, warnings, error = errors.finalize_outcome(outcome, public_flags=public_flags, public_names=public_names)
    if error is not None:
        return renderer.error(error)
    try:
        data = _plain(data)
    except KliError:
        return renderer.error(_internal())
    if not isinstance(data, dict) or not validator.is_valid(data) or not check(data):
        return renderer.error(_internal())
    if not renderer.mode.machine:
        for warning in warnings:
            renderer.diagnostic(f"kli: warning [{warning['code']}]: {warning['message']}")
        if not renderer._write(_HUMAN[path](data)):
            return errors.EXIT_CODES[Category.INTERNAL]
        return renderer.result(data)
    return renderer.result(data, warnings=warnings)
