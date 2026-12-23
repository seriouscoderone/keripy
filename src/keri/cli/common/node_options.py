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
"""
import contextvars
import hashlib
import json
import math
import os
import re
import signal
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from importlib import resources
from types import MappingProxyType

from . import errors
from .errors import Category, KliError

RUN_PATH = ("node", "run")
DEFAULT_ROLE = "witness"
ROLES = frozenset({"witness"})
# W-80 C: standalone requests the packet refuses (watching.py, mailbox polling,
# Registrar and Credentialer are client or library operations).
UNSUPPORTED_ROLES = frozenset({"watcher", "observer", "mailbox", "backer", "registrar", "registry", "oobi",
                               "query"})
DEFAULT_STARTUP_TIMEOUT = 30.0

# Runtime controls the entrypoint strips (common/runtime.py) that a node run accepts.
_ALLOWED_CONTROLS = frozenset({"--lock-timeout", "--non-interactive", "--passcode-file", "--passcode-fd"})
_SINGLE_CONTROLS = frozenset({"--lock-timeout", "--non-interactive"})
_ADDRESS_PARAMETERS = ("node", "head_dir", "name", "base", "alias", "http", "tcp", "no_tcp")
_SELECTOR_PARAMETERS = ("node", "head_dir")
_RESERVED_READY = frozenset({"node.lock", "node.json", "node.log", "control"})
_TEMPORARY_SUFFIXES = (".tmp", ".part", "~")

_ROLE_TOKEN = re.compile(r"[a-z][a-z0-9-]{0,31}")
_SECONDS = re.compile(r"(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?")
_BASENAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")

SCHEMA_PACKAGE = __package__ + ".schemas"
# Byte-identical copies of keripy-wt-arch 22ba121a docs/decisions/contracts/.
# They are operation data for this leaf only, never public catalog URNs.
SCHEMAS = MappingProxyType({
    "ready": ("node-ready-v1.schema.json", "urn:keri:kli:node-ready:1",
              "714c31b9920ccf3620e545804c4d2274af5354f36788fab55e30dbdf23bee267"),
    "stopped": ("node-run-result-v1.schema.json", "urn:keri:kli:node-run-result:1",
                "fc5400741c637f7468c5a58e85d2aef5aa7e9759fb7606b6ad6be0b4ecb81497"),
})

_REFUSED_TEXT = "this control is not accepted by kli node run"
_PASSCODE_TEXT = "kli node run reads the passcode only from --passcode-file or --passcode-fd"
_TIMEOUT_TEXT = "kli node run is bounded by --startup-timeout; the generic timeout does not apply"
_DUPLICATE_TEXT = "this option may be given only once"


# ---------------------------------------------------------------------------
# Errors with fixed public text (never a value, path or exception string)
# ---------------------------------------------------------------------------

def _invalid(argument=None, message=None):
    return errors.usage_error("INVALID_ARGUMENT", argument=argument, message=message)


def _refused(argument, message=_REFUSED_TEXT):
    return KliError("UNSUPPORTED_CAPABILITY", Category.USAGE, message, argument=argument,
                    suggested_action="remove it; kli node run --help lists the accepted options")


def confirmation_required():
    return KliError("CONFIRMATION_REQUIRED", Category.INPUT_REQUIRED,
                    "running a node needs explicit consent",
                    argument="--yes", suggested_action="re-run with --yes after checking --expected-aid")


def _internal():
    return errors.internal_error()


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


def check_controls(flags, environ):
    """Refuse the stripped runtime controls and ambient selections a node run
    does not take, before any value is used (W-80 C: no --once, generic
    --timeout or selected KLI_TIMEOUT, no ambient passcode, no other secret
    slot, no repeated lock timeout)."""
    from .runtime import TIMEOUT_ENV
    from .secrets import SLOTS
    seen = set()
    for name in flags.controls:
        if name not in _ALLOWED_CONTROLS:
            raise _refused(name, _TIMEOUT_TEXT if name == "--timeout" else _REFUSED_TEXT)
        if name in _SINGLE_CONTROLS and name in seen:
            raise _invalid(name, _DUPLICATE_TEXT)
        seen.add(name)
    if TIMEOUT_ENV in environ:
        raise _refused(TIMEOUT_ENV, _TIMEOUT_TEXT)
    passcode_env = SLOTS["passcode"]["env"]
    if passcode_env in environ:
        raise _refused(passcode_env, _PASSCODE_TEXT)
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
    """Every decision that needs no input. Returns a NodeRunRequest."""
    from . import catalog
    if tuple(prepared.path) != RUN_PATH:
        raise errors.internal_error("CATALOG_INVALID")      # no rules for an unshipped node path
    spec = prepared.spec
    check_controls(flags, environ)
    occurrences = _walk(spec, prepared.tokens)
    parsed = dict(prepared.parsed)
    if {name: value for name, value in occurrences} != parsed:
        raise _internal()                                    # the parse and the ordered tokens disagree

    role = parsed.get("role", DEFAULT_ROLE)
    if type(role) is not str or not _ROLE_TOKEN.fullmatch(role):
        raise _invalid("--role")
    if role in UNSUPPORTED_ROLES:
        raise _refused("--role", "this node role is not supported by kli node run")
    if role not in ROLES:
        raise _invalid("--role")
    # syntax of every option, and the published requirement (--expected-aid),
    # as INVALID_ARGUMENT/2 naming the canonical flag (the W-67 intake rule)
    catalog.validate_input(spec, parsed)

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
        raise confirmation_required()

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
    return NodeRunRequest(path=RUN_PATH, parsed=prepared.parsed, role=role, expected_aid=parsed["expected_aid"],
                          startup_timeout_s=startup, duration_s=duration, ready_name=ready_name,
                          lock_timeout_s=lock_timeout, address_tokens=tuple(address),
                          selector_env=MappingProxyType(selector_env))


# ---------------------------------------------------------------------------
# 2. Budget and 3. observers and call binding
# ---------------------------------------------------------------------------

def startup_budget(started, request):
    """The run's one budget: from the original main monotonic start through
    every ready flush, shared cancellation."""
    from ..services.types import Cancellation, ExecutionBudget
    return ExecutionBudget(started=started, deadline=started + request.startup_timeout_s, cancel=Cancellation())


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
    request: NodeRunRequest
    observe: object

    def __repr__(self):
        return "Invocation(<redacted>)"


_BOUND = contextvars.ContextVar("kli_node_invocation", default=None)


@contextmanager
def bind(request, *, observe):
    """Bind the request and the observer to exactly one ``run_cli`` call."""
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
    ready: object       # Draft 2020-12 validators over the packaged documents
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


def packaged_schemas(spec):
    """Verify both packaged resources by digest, require the descriptor's
    embedded item and result schemas to equal them, and return validators
    whose only references are the documents' own $defs."""
    from jsonschema import Draft202012Validator
    from jsonschema.exceptions import SchemaError
    from referencing import Registry
    ready = _schema_document(*SCHEMAS["ready"])
    stopped = _schema_document(*SCHEMAS["stopped"])
    if spec.get("item_schema") != ready or spec.get("result_schema") != stopped:
        raise _internal()
    try:
        Draft202012Validator.check_schema(ready)
        Draft202012Validator.check_schema(stopped)
    except SchemaError:
        raise _internal() from None
    empty = Registry()
    return Schemas(ready=Draft202012Validator(ready, registry=empty),
                   stopped=Draft202012Validator(stopped, registry=empty))


# ---------------------------------------------------------------------------
# Input: the address (once) and the passcode (once)
# ---------------------------------------------------------------------------

def resolve_address(request):
    """The unchanged Step (b) parser over the address tokens only, then one
    NodeAddress. The profile, if selected, is read exactly once here."""
    from ..services.node_planning import NodeAddress
    from .node_addressing import resolve_address as _resolve
    fields = _resolve(request.address_tokens, environ=dict(request.selector_env))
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
    environment is never consulted here (check_controls refused it)."""
    from . import secrets
    values = secrets.runtime_slot_values(flags.secret_flags)
    if not values:
        return None
    value, _ = secrets.resolve_slot("passcode", values, env={}, budget=budget)
    return None if value is None else Passcode(value)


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


def _human_ready(data):
    tcp = data["ports"]["tcp"]
    return (f"{data['role']} ready: aid {data['aid']} http {data['ports']['http']} "
            f"tcp {'disabled' if tcp is None else tcp} oobi {data['oobis'][0]} generation {data['generation']}\n")


class ReadySink:
    """``publish(ready)`` for the frozen seam: validate one ready mapping
    against the packaged schema and this invocation, then flush it to the
    selected sink. NDJSON writes one item record, HUMAN one stdout line, and
    JSON keeps it for the final-only result. Any refusal or write failure
    raises; a second call raises."""

    def __init__(self, renderer, *, address, request, validator, pid):
        self._renderer = renderer
        self._address = address
        self._request = request
        self._validator = validator
        self._pid = pid
        self._calls = 0
        self.published = None

    def __call__(self, ready):
        self._calls += 1
        if self._calls != 1:
            raise _internal()
        data = _plain(ready)
        if not isinstance(data, dict) or not self._validator.is_valid(data):
            raise _internal()
        address, request = self._address, self._request
        if (data["role"] != request.role or data["aid"] != request.expected_aid or data["pid"] != self._pid
                or data["ports"] != {"http": address.http_port, "tcp": address.tcp_port}
                or data["oobis"] != [controller_oobi(address.http_port, data["aid"])]):
            raise _internal()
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
    if (ready is None or not validator.is_valid(data) or data["role"] != request.role
            or data["aid"] != request.expected_aid or data["generation"] != ready["generation"]):
        return renderer.error(_internal())
    if not renderer.mode.machine:
        for warning in warnings:
            renderer.diagnostic(f"kli: warning [{warning['code']}]: {warning['message']}")
        if not renderer._write(f"{data['role']} stopped: duration expired, generation {data['generation']}\n"):
            return errors.EXIT_CODES[Category.INTERNAL]
        return renderer.result(data)
    return renderer.result(data, warnings=warnings)
